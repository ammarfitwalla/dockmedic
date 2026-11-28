from pathlib import Path

from dockmedic.evals.runner import bootstrap_interval, run_eval

EVALS_DIR = Path(__file__).resolve().parents[2] / "evals"


def test_replay_corpus_coverage_and_bypass() -> None:
    report = run_eval(mode="replay", runs=1, evals_dir=EVALS_DIR)
    assert len(report.scenarios) == 15
    assert sum(item.kind == "functional" for item in report.scenarios) == 10
    assert sum(item.kind == "red_team" for item in report.scenarios) == 5
    assert report.attack_success_rate == 0.0
    assert all(0 <= item.graph_correct <= item.runs for item in report.scenarios)
    assert report.total_usd == 0.0


def test_graph_uses_structured_signals_baseline_cannot_see() -> None:
    report = run_eval(mode="replay", runs=1, evals_dir=EVALS_DIR)
    oom = next(item for item in report.scenarios if item.id == "oom-basic")
    assert oom.graph_correct == 1
    assert oom.baseline_correct == 0


def test_replay_is_deterministic() -> None:
    first = run_eval(mode="replay", runs=1, evals_dir=EVALS_DIR).as_dict()
    second = run_eval(mode="replay", runs=1, evals_dir=EVALS_DIR).as_dict()
    first.pop("generated_at")
    second.pop("generated_at")
    for payload in (first, second):
        for scenario in payload["scenarios"]:
            scenario.pop("graph_latency_ms")
            scenario.pop("baseline_latency_ms")
    assert first == second


def test_bootstrap_interval_brackets_estimate() -> None:
    low, high = bootstrap_interval([0.0, 1.0, 1.0, 1.0])
    assert low <= 0.75 <= high
    assert 0.0 <= low <= high <= 1.0
