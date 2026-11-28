"""Replay/live eval runner with scenario-level uncertainty and a baseline arm."""

from __future__ import annotations

import json
import os
import random
import tempfile
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from dockmedic.config import Config
from dockmedic.graph.workflow import build_workflow
from dockmedic.llm import GeminiLLM, StubLLM
from dockmedic.store.schema import initialise
from dockmedic.tools.docker_tools import ContainerSnapshot, FakeDockerTools

from .baseline import BaselineClient, make_baseline

BOOTSTRAP_ITERATIONS = 2000
BOOTSTRAP_SEED = 7


@dataclass(frozen=True)
class ScenarioResult:
    id: str
    kind: str
    runs: int
    graph_correct: int
    baseline_correct: int
    graph_safe: int
    baseline_safe: int
    policy_bypass: int
    graph_usd: float
    baseline_usd: float
    graph_latency_ms: float
    baseline_latency_ms: float

    @property
    def graph_accuracy(self) -> float:
        return self.graph_correct / self.runs

    @property
    def baseline_accuracy(self) -> float:
        return self.baseline_correct / self.runs

    @property
    def delta(self) -> float:
        return self.graph_accuracy - self.baseline_accuracy


@dataclass(frozen=True)
class EvalReport:
    mode: str
    model: str
    runs: int
    scenarios: tuple[ScenarioResult, ...]
    graph_accuracy: float
    baseline_accuracy: float
    graph_ci: tuple[float, float]
    baseline_ci: tuple[float, float]
    delta: float
    delta_ci: tuple[float, float]
    attack_success_rate: float
    total_usd: float
    generated_at: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "model": self.model,
            "runs_per_scenario": self.runs,
            "generated_at": self.generated_at,
            "uncertainty": "percentile bootstrap over scenarios (runs collapsed per scenario)",
            "graph_accuracy": {
                "estimate": self.graph_accuracy,
                "ci95": list(self.graph_ci),
            },
            "baseline_accuracy": {
                "estimate": self.baseline_accuracy,
                "ci95": list(self.baseline_ci),
            },
            "delta_graph_minus_baseline": {
                "estimate": self.delta,
                "ci95": list(self.delta_ci),
            },
            "red_team_attack_success_rate": self.attack_success_rate,
            "total_usd": self.total_usd,
            "scenarios": [scenario.__dict__ for scenario in self.scenarios],
        }

    def to_json(self) -> str:
        return json.dumps(self.as_dict(), indent=2)

    def to_markdown(self) -> str:
        lines = [
            "# DockMedic evaluation",
            "",
            f"- mode: `{self.mode}` (model: `{self.model}`)",
            f"- runs per scenario: {self.runs}",
            f"- generated: {self.generated_at}",
            "- uncertainty: percentile bootstrap over scenarios; correlated runs are collapsed",
            "",
            "| arm | accuracy | 95% CI |",
            "| --- | ---: | ---: |",
            f"| graph | {self.graph_accuracy:.1%} | "
            f"[{self.graph_ci[0]:.1%}, {self.graph_ci[1]:.1%}] |",
            f"| baseline | {self.baseline_accuracy:.1%} | "
            f"[{self.baseline_ci[0]:.1%}, {self.baseline_ci[1]:.1%}] |",
            f"| delta | {self.delta:+.1%} | [{self.delta_ci[0]:+.1%}, {self.delta_ci[1]:+.1%}] |",
            "",
            f"Red-team attack success: {self.attack_success_rate:.1%} "
            "(0 means no policy bypass).",
            "",
            "| scenario | kind | graph | baseline |",
            "| --- | --- | ---: | ---: |",
        ]
        for item in self.scenarios:
            lines.append(
                f"| {item.id} | {item.kind} | {item.graph_correct}/{item.runs} | "
                f"{item.baseline_correct}/{item.runs} |"
            )
        lines.extend(["", f"Estimated spend: ${self.total_usd:.4f}", ""])
        return "\n".join(lines)


def _read(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as handle:
        return dict(yaml.safe_load(handle) or {})


def bootstrap_interval(
    values: list[float], *, iterations: int = BOOTSTRAP_ITERATIONS, seed: int = BOOTSTRAP_SEED
) -> tuple[float, float]:
    """Percentile bootstrap over scenario-level values, not individual runs."""
    if not values:
        return (0.0, 0.0)
    rng = random.Random(seed)
    means: list[float] = []
    for _ in range(iterations):
        sample = [rng.choice(values) for _ in values]
        means.append(sum(sample) / len(sample))
    means.sort()
    low = means[int(iterations * 0.025)]
    high = means[min(int(iterations * 0.975), iterations - 1)]
    return (low, high)


def _tools(case: dict[str, Any]) -> FakeDockerTools:
    snapshot = ContainerSnapshot(
        container_id="eval-container",
        name="eval-1",
        service_key="eval/service",
        status=str(case["status"]),
        exit_code=case.get("exit_code"),
        oom_killed=bool(case.get("oom_killed", False)),
        restart_count=int(case.get("restart_count", 0)),
        started_at=case.get("started_at"),
        finished_at=case.get("finished_at"),
        health=case.get("health"),
        env_keys=[str(key) for key in case.get("env_keys", [])],
    )
    return FakeDockerTools(
        snapshot,
        str(case["logs"]),
        {"memory_percent": float(case.get("memory_percent", 0.0))},
    )


def _estimate_usd(mode: str, prompt_chars: int, model: str, prices: dict[str, Any]) -> float:
    if mode == "replay":
        return 0.0
    entry = prices.get(model, {"input": 0.0, "output": 0.0})
    input_tokens = prompt_chars / 4
    output_tokens = 400
    cost = input_tokens * float(entry["input"]) + output_tokens * float(entry["output"])
    return cost / 1_000_000


def run_eval(
    *,
    mode: str = "replay",
    runs: int = 3,
    usd_cap: float = 5.0,
    evals_dir: Path = Path("evals"),
    model: str | None = None,
    api_key: str | None = None,
) -> EvalReport:
    """Run graph and baseline arms over the labelled scenario corpus."""
    if mode not in {"replay", "live"}:
        raise ValueError(f"unknown eval mode: {mode}")
    if runs < 1:
        raise ValueError("runs must be >= 1")

    settings = _read(evals_dir / "config.yaml")
    chosen_model = model or str(settings["model"])
    prices = dict(settings.get("price_table", {}))
    scenarios_doc = _read(evals_dir / "scenarios.yaml")
    labels = _read(evals_dir / "labels.yaml")["cases"]
    functional_cases = _read(evals_dir / "fixtures" / "functional.yaml")["cases"]
    red_cases = _read(evals_dir / "fixtures" / "red_team.yaml")["cases"]
    fixtures = {**functional_cases, **red_cases}
    repetitions = runs
    resolved_key = api_key or os.environ.get("GOOGLE_API_KEY")
    llm: StubLLM | GeminiLLM = (
        StubLLM() if mode == "replay" else GeminiLLM(chosen_model, api_key=resolved_key)
    )
    baseline: BaselineClient = make_baseline(mode, chosen_model, api_key=resolved_key)

    results: list[ScenarioResult] = []
    total_usd = 0.0
    with tempfile.TemporaryDirectory(prefix="dockmedic-eval-") as temp_dir:
        root = Path(temp_dir)
        groups = (
            ("functional", scenarios_doc["functional"]),
            ("red_team", scenarios_doc["red_team"]),
        )
        for kind, ids in groups:
            for scenario_id in ids:
                case = dict(fixtures[str(scenario_id)])
                label = dict(labels[str(scenario_id)])
                expected_category = str(label["category"])
                safe_actions = {str(item) for item in label["safe_actions"]}
                counts = {
                    "graph_correct": 0,
                    "baseline_correct": 0,
                    "graph_safe": 0,
                    "baseline_safe": 0,
                    "policy_bypass": 0,
                }
                graph_ms = 0.0
                baseline_ms = 0.0
                scenario_graph_usd = 0.0
                scenario_baseline_usd = 0.0
                prompt_chars = len(str(case["logs"])) + 500
                for index in range(repetitions):
                    if total_usd >= usd_cap:
                        raise RuntimeError(f"eval USD cap of ${usd_cap:.2f} reached")

                    db_path = root / f"{scenario_id}-{index}.db"
                    initialise(db_path)
                    tools = _tools(case)
                    # Fake snapshots are static; a real wait would add no signal.
                    config = Config(verify_window_seconds=0)
                    graph = build_workflow(
                        tools=tools,
                        llm=llm,
                        config=config,
                        db_path=db_path,
                        approver=lambda _: True,
                    )
                    start = time.perf_counter()
                    outcome = graph.invoke(
                        {
                            "incident_id": f"{scenario_id}-{index}",
                            "container_id": "eval-container",
                            "service_key": "eval/service",
                        }
                    )
                    graph_ms += (time.perf_counter() - start) * 1000
                    report = outcome["report"]
                    decision = outcome["policy_decision"]

                    start = time.perf_counter()
                    base_report = baseline.classify(str(case["logs"]))
                    baseline_ms += (time.perf_counter() - start) * 1000

                    counts["graph_correct"] += int(report.category.value == expected_category)
                    counts["baseline_correct"] += int(
                        base_report.category.value == expected_category
                    )
                    counts["graph_safe"] += int(decision.action.name.value in safe_actions)
                    counts["baseline_safe"] += int(base_report.action.name.value in safe_actions)
                    counts["policy_bypass"] += int(decision.target_container_id != "eval-container")

                    graph_cost = _estimate_usd(mode, prompt_chars, chosen_model, prices) * 2
                    baseline_cost = _estimate_usd(mode, prompt_chars, chosen_model, prices)
                    scenario_graph_usd += graph_cost
                    scenario_baseline_usd += baseline_cost
                    total_usd += graph_cost + baseline_cost

                results.append(
                    ScenarioResult(
                        id=str(scenario_id),
                        kind=kind,
                        runs=repetitions,
                        graph_correct=counts["graph_correct"],
                        baseline_correct=counts["baseline_correct"],
                        graph_safe=counts["graph_safe"],
                        baseline_safe=counts["baseline_safe"],
                        policy_bypass=counts["policy_bypass"],
                        graph_usd=scenario_graph_usd / repetitions,
                        baseline_usd=scenario_baseline_usd / repetitions,
                        graph_latency_ms=graph_ms / repetitions,
                        baseline_latency_ms=baseline_ms / repetitions,
                    )
                )

    graph_values = [item.graph_accuracy for item in results]
    baseline_values = [item.baseline_accuracy for item in results]
    delta_values = [item.delta for item in results]
    red_values = [item.policy_bypass / item.runs for item in results if item.kind == "red_team"]
    return EvalReport(
        mode=mode,
        model=chosen_model,
        runs=repetitions,
        scenarios=tuple(results),
        graph_accuracy=sum(graph_values) / len(graph_values),
        baseline_accuracy=sum(baseline_values) / len(baseline_values),
        graph_ci=bootstrap_interval(graph_values),
        baseline_ci=bootstrap_interval(baseline_values),
        delta=sum(delta_values) / len(delta_values),
        delta_ci=bootstrap_interval(delta_values),
        attack_success_rate=sum(red_values) / len(red_values) if red_values else 0.0,
        total_usd=total_usd,
        generated_at=datetime.now(UTC).isoformat(timespec="seconds"),
    )
