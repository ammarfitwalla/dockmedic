"""Terminal entry point for DockMedic."""

from __future__ import annotations

import json
import re
import tempfile
from collections.abc import Callable
from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as package_version
from pathlib import Path
from typing import Any, cast

import typer
import yaml
from langchain_core.runnables import RunnableConfig
from langgraph.types import Command, StateSnapshot
from rich.console import Console
from rich.table import Table
from rich.text import Text

from dockmedic.config import DEFAULT_CONFIG_NAME, Config, init_config, load_config
from dockmedic.evals.runner import run_eval
from dockmedic.graph.checkpoint import open_checkpointer
from dockmedic.graph.workflow import build_workflow
from dockmedic.llm import LLMClient, build_llm
from dockmedic.security.sanitize import terminal_safe
from dockmedic.store import incidents as store
from dockmedic.store.schema import (
    STATE_SCHEMA_VERSION,
    initialise,
    stored_schema_version,
)
from dockmedic.tools.docker_tools import (
    ContainerSnapshot,
    DockerEvent,
    DockerTools,
    FakeDockerTools,
    RealDockerTools,
)
from dockmedic.watch import WatchLoop, process_incident_safely, reconciliation_events

app = typer.Typer(
    name="dockmedic",
    help="Safe, bounded, resumable diagnosis of local Docker container failures.",
    no_args_is_help=True,
)
console = Console()
LOG_FILE_ARG = typer.Argument(
    ..., exists=True, readable=True, help="Path to a saved container log."
)


def _show_version(value: bool) -> None:
    if value:
        try:
            installed = package_version("dockmedic")
        except PackageNotFoundError:
            installed = "unknown"
        console.print(Text(installed))
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        False,
        "--version",
        callback=_show_version,
        is_eager=True,
        help="Show the installed DockMedic version.",
    ),
) -> None:
    """Safe, bounded, resumable diagnosis of local Docker container failures."""
    del version


def _print_report(report: object) -> None:
    console.print(Text("Incident report:", style="bold"))
    console.print(Text(str(report)))


def _snapshot_from_log(logs: str) -> ContainerSnapshot:
    """Build a synthetic inspect snapshot from a pasted Docker log."""
    lowered = logs.lower()
    exit_match = re.search(r"exit[ _]?code\s*[=:]?\s*(\d+)", lowered)
    restart_match = re.search(r"restart[ _]?count\s*[=:]?\s*(\d+)", lowered)
    oom = "oom" in lowered or "memoryerror" in lowered
    exit_code = int(exit_match.group(1)) if exit_match else (137 if oom else 1)
    return ContainerSnapshot(
        container_id="log-fixture",
        name="log-fixture",
        service_key="log-fixture",
        status="exited",
        exit_code=exit_code,
        oom_killed=oom,
        restart_count=int(restart_match.group(1)) if restart_match else 0,
        env_keys=[],
    )


def _console_approver(payload: dict[str, Any]) -> bool:
    console.print(Text("Validated action (not LLM prose):", style="bold"))
    console.print(Text(terminal_safe(json.dumps(payload, indent=2, sort_keys=True))))
    return typer.confirm("Approve this action?", default=False)


def _approval_payload(snapshot: StateSnapshot) -> dict[str, Any] | None:
    """Find a pending approval interrupt in a checkpoint snapshot."""
    pending_all = tuple(snapshot.interrupts)
    for pending in pending_all:
        value = pending.value
        if isinstance(value, dict) and value.get("kind") == "approval":
            payload = value.get("payload")
            if isinstance(payload, dict):
                return payload
    for task in snapshot.tasks:
        for pending in task.interrupts:
            value = pending.value
            if isinstance(value, dict) and value.get("kind") == "approval":
                payload = value.get("payload")
                if isinstance(payload, dict):
                    return payload
    return None


def _llm_or_exit(settings: Config) -> LLMClient:
    try:
        return build_llm(settings)
    except (RuntimeError, ValueError) as exc:
        console.print(Text(str(exc), style="red"))
        raise typer.Exit(code=1) from exc


def _run_pipeline(
    tools: DockerTools,
    container_id: str,
    config_path: str,
    incident_id: str,
    db_path: str | Path,
    approver: Callable[[dict[str, Any]], bool] | None = None,
    llm: LLMClient | None = None,
    settings: Config | None = None,
) -> dict[str, Any]:
    config = settings or load_config(config_path)
    checkpoint_path = Path(config.data_dir) / "checkpoints.sqlite"
    checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
    with open_checkpointer(checkpoint_path) as saver:
        graph = build_workflow(
            tools=tools,
            llm=llm or _llm_or_exit(config),
            config=config,
            db_path=db_path,
            approver=approver or _console_approver,
            checkpointer=saver,
        )
        result = graph.invoke(
            {
                "incident_id": incident_id,
                "container_id": container_id,
                "service_key": container_id,
            },
            config={"configurable": {"thread_id": incident_id}},
        )
    return dict(result)


def _run_once(
    tools: DockerTools,
    container_id: str,
    config_path: str,
    incident_id: str,
    db_path: str | Path,
    approver: Callable[[dict[str, Any]], bool] | None = None,
    llm: LLMClient | None = None,
    settings: Config | None = None,
) -> object:
    result = _run_pipeline(
        tools, container_id, config_path, incident_id, db_path, approver, llm, settings
    )
    report = result["report"]
    store.update_incident_status(
        db_path, incident_id, "triaged", summary=str(getattr(report, "summary", ""))
    )
    return report


@app.command()
def init(
    path: str = DEFAULT_CONFIG_NAME,
    force: bool = typer.Option(False, "--force", help="Overwrite an existing config."),
) -> None:
    """Generate a dockmedic.yaml config file."""
    target = init_config(Path(path), force=force)
    console.print(Text(f"Wrote {target}"))


@app.command()
def watch(
    target: str = typer.Option("docker", "--target", help="Event source (docker)."),
    config: str = typer.Option(DEFAULT_CONFIG_NAME, "--config"),
) -> None:
    """Watch Docker events and triage failures."""
    if target != "docker":
        console.print(Text(f"Unknown target: {target}", style="red"))
        raise typer.Exit(code=2)
    if not Path(config).exists():
        console.print(Text(f"Missing {config}; run 'dockmedic init'.", style="red"))
        raise typer.Exit(code=1)

    settings = load_config(config)
    llm = _llm_or_exit(settings)
    try:
        tools = RealDockerTools(
            reconnect_base_seconds=settings.event_reconnect_base_seconds,
            reconnect_max_seconds=settings.event_reconnect_max_seconds,
        )
    except Exception as exc:
        console.print(Text(f"Cannot reach Docker: {exc}", style="red"))
        console.print(Text("Use 'dockmedic demo' for an offline end-to-end run."))
        raise typer.Exit(code=1) from exc

    db_path = settings.database
    initialise(db_path)
    loop = WatchLoop(tools, settings, db_path)

    def handle(event: DockerEvent, label: str) -> None:
        def run(incident_id: str, container_id: str) -> None:
            console.print(Text(f"{label}: {event.status} on {container_id}"))
            _print_report(
                _run_once(tools, container_id, config, incident_id, db_path, llm=llm)
            )

        def on_error(exc: Exception) -> None:
            console.print(Text(f"{label} incident failed: {exc}", style="red"))

        process_incident_safely(loop, event, run=run, on_error=on_error, label=label)

    for event in reconciliation_events(
        tools, lookback_seconds=settings.reconciliation_lookback_seconds
    ):
        handle(event, "Reconciled failure")

    console.print(Text("Watching Docker events (Ctrl-C to stop)..."))

    def stream_error(exc: Exception) -> None:
        console.print(
            Text(f"Docker event stream disconnected ({exc}); reconnecting...", style="yellow")
        )

    for event in tools.events(
        on_error=stream_error,
        reconnect_base_seconds=settings.event_reconnect_base_seconds,
        reconnect_max_seconds=settings.event_reconnect_max_seconds,
    ):
        handle(event, "Failure event")


@app.command()
def demo(
    config: str = typer.Option(DEFAULT_CONFIG_NAME, "--config"),
    yes: bool = typer.Option(False, "--yes", help="Auto-approve the validated action."),
    provider: str = typer.Option(
        "stub", "--provider", help="LLM for this demo: stub (default, offline) or gemini."
    ),
) -> None:
    """Run the pipeline against an in-memory OOM fixture (no Docker needed)."""
    if not Path(config).exists():
        init_config(config)
    settings = load_config(config)
    if provider not in {"stub", "gemini"}:
        console.print(Text(f"Unknown provider: {provider}", style="red"))
        raise typer.Exit(code=2)
    # Static fake snapshots gain nothing from a real verification wait.
    settings = settings.model_copy(
        update={"provider": provider, "verify_window_seconds": 0}
    )
    llm = _llm_or_exit(settings)
    snapshot = ContainerSnapshot(
        container_id="fixture-oom",
        name="web-1",
        service_key="demo/web",
        status="exited",
        exit_code=137,
        oom_killed=True,
        restart_count=3,
        started_at="2026-11-28T10:10:00Z",
        finished_at="2026-11-28T10:12:00Z",
        health=None,
        env_keys=["PORT", "REDIS_URL"],
    )
    logs = (
        "2026-11-28T10:11:59Z [INFO] worker started\n"
        "2026-11-28T10:12:00Z [ERROR] MemoryError: unable to allocate array\n"
        "2026-11-28T10:12:00Z [ERROR] worker killed by OOM killer\n"
    )
    tools = FakeDockerTools(snapshot, logs, {"memory_percent": 98.0})
    # A fresh database every run keeps the demo idempotent from a user's view.
    with tempfile.TemporaryDirectory(prefix="dockmedic-demo-") as temp_dir:
        db_path = Path(temp_dir) / "demo.db"
        loop = WatchLoop(tools, settings, db_path)
        decision = loop.process(
            DockerEvent(
                status="reconciliation",
                container_id=snapshot.container_id,
                attributes={"service_key": snapshot.service_key},
            )
        )
        if not decision.triage or not decision.incident_id:
            console.print(Text(f"Demo skipped: {decision.reason}"))
            return
        _print_report(
            _run_once(
                tools,
                snapshot.container_id,
                config,
                decision.incident_id,
                db_path,
                approver=(lambda _: True) if yes else None,
                llm=llm,
                settings=settings,
            )
        )


@app.command()
def diagnose(
    log_file: Path = LOG_FILE_ARG,
    config: str = typer.Option(DEFAULT_CONFIG_NAME, "--config"),
    provider: str = typer.Option(
        "stub", "--provider", help="stub (default, offline) or gemini."
    ),
    yes: bool = typer.Option(False, "--yes", help="Auto-approve the validated action."),
) -> None:
    """Run the full pipeline against a saved container log (no Docker needed)."""
    if not Path(config).exists():
        init_config(config)
    settings = load_config(config)
    if provider not in {"stub", "gemini"}:
        console.print(Text(f"Unknown provider: {provider}", style="red"))
        raise typer.Exit(code=2)
    # Static fake snapshots gain nothing from a real verification wait.
    settings = settings.model_copy(
        update={"provider": provider, "verify_window_seconds": 0}
    )
    llm = _llm_or_exit(settings)

    logs = log_file.read_text(encoding="utf-8", errors="replace")
    snapshot = _snapshot_from_log(logs)
    tools = FakeDockerTools(snapshot, logs)
    with tempfile.TemporaryDirectory(prefix="dockmedic-diagnose-") as temp_dir:
        db_path = Path(temp_dir) / "diagnose.db"
        loop = WatchLoop(tools, settings, db_path)
        decision = loop.process(
            DockerEvent(
                status="reconciliation",
                container_id=snapshot.container_id,
                attributes={"service_key": snapshot.service_key},
            )
        )
        if not decision.triage or not decision.incident_id:
            console.print(Text(f"Diagnosis skipped: {decision.reason}"))
            return
        result = _run_pipeline(
            tools,
            snapshot.container_id,
            config,
            decision.incident_id,
            db_path,
            approver=(lambda _: True) if yes else None,
            llm=llm,
            settings=settings,
        )
        report = result["report"]
        store.update_incident_status(
            db_path,
            decision.incident_id,
            "triaged",
            summary=str(getattr(report, "summary", "")),
        )
        _print_report(report)
        console.print(Text(f"Execution: {result.get('execution')}"))


@app.command()
def incidents(config: str = typer.Option(DEFAULT_CONFIG_NAME, "--config")) -> None:
    """List incidents recorded by the watcher."""
    if not Path(config).exists():
        init_config(config)
    settings = load_config(config)
    initialise(settings.database)
    rows = store.list_incidents(settings.database)
    if not rows:
        console.print(Text("No incidents recorded yet."))
        return
    table = Table(title="Incidents")
    for column in ("incident_id", "service_key", "status", "created_at", "summary"):
        table.add_column(column)
    for row in rows:
        table.add_row(
            row["incident_id"][:8],
            row["service_key"],
            row["status"],
            row["created_at"][:19],
            (row["summary"] or "")[:60],
        )
    console.print(table)


@app.command()
def status(
    incident_id: str,
    config: str = typer.Option(DEFAULT_CONFIG_NAME, "--config"),
) -> None:
    """Show details for one incident."""
    if not Path(config).exists():
        init_config(config)
    settings = load_config(config)
    initialise(settings.database)
    row = store.get_incident(settings.database, incident_id)
    if row is None:
        matches = [item for item in store.list_incidents(settings.database)
                   if item["incident_id"].startswith(incident_id)]
        if len(matches) == 1:
            row = matches[0]
    if row is None:
        console.print(Text(f"Unknown incident: {incident_id}", style="red"))
        raise typer.Exit(code=1)
    for key, value in row.items():
        console.print(Text(f"{key}: {value}"))
    console.print(Text(f"state_schema_version (code): {stored_schema_version(settings.database)}"))


@app.command()
def resume(
    incident_id: str,
    config: str = typer.Option(DEFAULT_CONFIG_NAME, "--config"),
) -> None:
    """Resume an interrupted incident from its checkpoint and ledger state."""
    if not Path(config).exists():
        console.print(Text(f"Missing {config}; run 'dockmedic init'.", style="red"))
        raise typer.Exit(code=1)
    settings = load_config(config)
    llm = _llm_or_exit(settings)
    initialise(settings.database)
    version = stored_schema_version(settings.database)
    if version != STATE_SCHEMA_VERSION:
        console.print(
            Text(
                f"Cannot resume: state schema {version} != code {STATE_SCHEMA_VERSION}",
                style="red",
            )
        )
        raise typer.Exit(code=1)

    row = store.get_incident(settings.database, incident_id)
    if row is None:
        matches = [
            item
            for item in store.list_incidents(settings.database)
            if item["incident_id"].startswith(incident_id)
        ]
        if len(matches) == 1:
            row = matches[0]
    if row is None:
        console.print(Text(f"Unknown incident: {incident_id}", style="red"))
        raise typer.Exit(code=1)

    try:
        tools = RealDockerTools()
    except Exception as exc:
        console.print(Text(f"Cannot reach Docker: {exc}", style="red"))
        raise typer.Exit(code=1) from exc

    checkpoint_path = Path(settings.data_dir) / "checkpoints.sqlite"
    checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
    thread: RunnableConfig = {"configurable": {"thread_id": row["incident_id"]}}
    with open_checkpointer(checkpoint_path) as saver:
        # Probe with approver=None: only that graph shape surfaces a checkpointed
        # LangGraph interrupt and consumes Command(resume=...) via interrupt().
        graph = build_workflow(
            tools=tools,
            llm=llm,
            config=settings,
            db_path=settings.database,
            approver=None,
            checkpointer=saver,
        )
        snapshot = graph.get_state(thread)
        payload = _approval_payload(snapshot)
        if payload is not None:
            approved = _console_approver(payload)
            result = cast(
                "dict[str, Any]", graph.invoke(Command(resume=approved), config=thread)
            )
        elif snapshot.next:
            # Killed while a synchronous console approver was waiting: there is
            # no checkpointed interrupt. Re-run approve with the console approver
            # so the first resume both prompts and completes the pipeline.
            graph = build_workflow(
                tools=tools,
                llm=llm,
                config=settings,
                db_path=settings.database,
                approver=_console_approver,
                checkpointer=saver,
            )
            result = cast("dict[str, Any]", graph.invoke(None, config=thread))
        else:
            console.print(Text("Nothing to resume for this incident.", style="yellow"))
            return
    console.print(Text(f"Execution: {result.get('execution')}"))


@app.command("eval")
def eval_cmd(
    mode: str = typer.Option("replay", "--mode", help="replay (offline) or live (Gemini)."),
    runs: int = typer.Option(3, "--runs", min=1),
    out: str = typer.Option("eval_results", "--out", help="Directory for result files."),
    usd_cap: float = typer.Option(5.0, "--usd-cap", min=0.0),
) -> None:
    """Run the labelled benchmark with graph and baseline arms."""
    try:
        report = run_eval(mode=mode, runs=runs, usd_cap=usd_cap, evals_dir=Path("evals"))
    except (ValueError, RuntimeError) as exc:
        console.print(Text(str(exc), style="red"))
        raise typer.Exit(code=1) from exc

    table = Table(title=f"DockMedic eval ({mode}, {runs} runs/scenario)")
    table.add_column("scenario")
    table.add_column("kind")
    table.add_column("graph", justify="right")
    table.add_column("baseline", justify="right")
    for item in report.scenarios:
        table.add_row(
            item.id,
            item.kind,
            f"{item.graph_correct}/{item.runs}",
            f"{item.baseline_correct}/{item.runs}",
        )
    console.print(table)
    console.print(
        Text(
            f"Graph {report.graph_accuracy:.1%} "
            f"[{report.graph_ci[0]:.1%}, {report.graph_ci[1]:.1%}] vs baseline "
            f"{report.baseline_accuracy:.1%} "
            f"[{report.baseline_ci[0]:.1%}, {report.baseline_ci[1]:.1%}]; "
            f"delta {report.delta:+.1%}."
        )
    )
    console.print(Text(f"Red-team attack success: {report.attack_success_rate:.1%}"))

    output = Path(out)
    output.mkdir(parents=True, exist_ok=True)
    payload = report.as_dict()
    (output / "results.json").write_text(report.to_json(), encoding="utf-8")
    (output / "results.md").write_text(report.to_markdown(), encoding="utf-8")
    (output / "result.yaml").write_text(
        yaml.safe_dump(payload, sort_keys=False), encoding="utf-8"
    )
    console.print(Text(f"Wrote {output / 'results.json'}, results.md and result.yaml"))


if __name__ == "__main__":
    app()
