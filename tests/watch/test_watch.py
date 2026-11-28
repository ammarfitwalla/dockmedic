from datetime import UTC, datetime, timedelta

from dockmedic.config import Config
from dockmedic.store import incidents as store
from dockmedic.store.schema import initialise
from dockmedic.tools.docker_tools import ContainerSnapshot, DockerEvent, FakeDockerTools
from dockmedic.watch import (
    WatchLoop,
    failure_signature,
    is_intentional_stop,
    process_incident_safely,
    reconciliation_events,
)


def _snapshot(*, finished_at: str, exit_code: int = 137) -> ContainerSnapshot:
    return ContainerSnapshot(
        container_id="c1",
        name="web-1",
        service_key="demo/web",
        status="exited",
        exit_code=exit_code,
        oom_killed=True,
        restart_count=1,
        finished_at=finished_at,
        env_keys=[],
    )


def test_reconciliation_is_bounded(tmp_path) -> None:
    now = datetime.now(UTC)
    recent = _snapshot(finished_at=(now - timedelta(minutes=2)).isoformat())
    old = _snapshot(finished_at=(now - timedelta(hours=3)).isoformat()).model_copy(
        update={"container_id": "c2"}
    )
    tools = FakeDockerTools(recent, "[ERROR] crash", extra_snapshots=[old])

    events = reconciliation_events(tools, lookback_seconds=300, now=now)
    assert [event.container_id for event in events] == ["c1"]


def test_duplicate_and_cooldown(tmp_path) -> None:
    now = datetime.now(UTC)
    snapshot = _snapshot(finished_at=now.isoformat())
    db_path = tmp_path / "dockmedic.db"
    initialise(db_path)
    loop = WatchLoop(FakeDockerTools(snapshot, "[ERROR] crash"), Config(), db_path)
    event = DockerEvent(status="die", container_id="c1")

    first = loop.process(event, now=now)
    assert first.triage and first.incident_id
    second = loop.process(event, now=now + timedelta(seconds=1))
    assert not second.triage and second.reason == "duplicate-fingerprint"

    # Different signature, same service: cooldown still blocks.
    loop.tools._snapshots["c1"] = snapshot.model_copy(update={"exit_code": 139})
    third = loop.process(event, now=now + timedelta(seconds=2))
    assert not third.triage and third.reason == "cooldown"


def test_same_failure_on_a_later_run_is_not_a_duplicate(tmp_path) -> None:
    now = datetime.now(UTC)
    snapshot = _snapshot(finished_at=now.isoformat())
    later = snapshot.model_copy(
        update={
            "container_id": "c2",
            "finished_at": (now + timedelta(days=3)).isoformat(),
        }
    )
    tools = FakeDockerTools(snapshot, "[ERROR] crash", extra_snapshots=[later])
    loop = WatchLoop(tools, Config(), tmp_path / "dockmedic.db")

    first = loop.process(DockerEvent(status="die", container_id="c1"), now=now)
    later_decision = loop.process(
        DockerEvent(status="die", container_id="c2"), now=now + timedelta(days=3)
    )
    assert first.triage and later_decision.triage
    assert failure_signature("demo/web", "c1", "die", 137, True, None, snapshot.finished_at) != (
        failure_signature("demo/web", "c2", "die", 137, True, None, later.finished_at)
    )


def test_intentional_stop_filter() -> None:
    now = datetime.now(UTC)
    stop = DockerEvent(status="stop", container_id="c1", at_time=now)
    die = DockerEvent(status="die", container_id="c1", at_time=now + timedelta(seconds=1))
    window = Config().intentional_stop_window_seconds
    assert window == 15.0
    assert is_intentional_stop(die, [stop], window, now=now + timedelta(seconds=1))
    late = DockerEvent(status="die", container_id="c1", at_time=now + timedelta(seconds=20))
    assert not is_intentional_stop(late, [stop], window, now=now + timedelta(seconds=20))
    oom = DockerEvent(status="oom", container_id="c1", at_time=now)
    assert not is_intentional_stop(die, [stop, oom], window, now=now + timedelta(seconds=1))


def test_default_stop_window_covers_docker_default(tmp_path) -> None:
    now = datetime.now(UTC)
    snapshot = _snapshot(finished_at=now.isoformat())
    tools = FakeDockerTools(snapshot, "[ERROR] crash")
    loop = WatchLoop(tools, Config(), tmp_path / "dockmedic.db")
    stop = DockerEvent(status="stop", container_id="c1", at_time=now)
    loop.process(stop, now=now)
    decision = loop.process(
        DockerEvent(status="die", container_id="c1"), now=now + timedelta(seconds=12)
    )
    assert decision.reason == "intentional-stop"


def test_incident_runner_error_is_isolated(tmp_path) -> None:
    now = datetime.now(UTC)
    snapshot = _snapshot(finished_at=now.isoformat())
    tools = FakeDockerTools(snapshot, "[ERROR] crash")
    db_path = tmp_path / "dockmedic.db"
    loop = WatchLoop(tools, Config(), db_path)
    errors: list[Exception] = []

    def broken_run(incident_id: str, container_id: str) -> None:
        raise ValueError("LLM returned an invalid report")

    decision = process_incident_safely(
        loop,
        DockerEvent(status="die", container_id="c1"),
        run=broken_run,
        on_error=errors.append,
        label="Failure event",
        now=now,
    )

    assert decision.reason == "incident-error:Failure event"
    assert len(errors) == 1
    assert decision.incident_id
    row = store.get_incident(db_path, decision.incident_id)
    assert row is not None and row["status"] == "failed"
    assert "invalid report" in str(row["summary"])
