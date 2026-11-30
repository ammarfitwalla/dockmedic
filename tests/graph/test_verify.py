"""Verification must actually observe the configured window."""

from dockmedic.config import Config
from dockmedic.graph.verify import verify_outcome
from dockmedic.tools.docker_tools import ContainerSnapshot, FakeDockerTools


def _snapshot(**overrides: object) -> ContainerSnapshot:
    base = {
        "container_id": "c1",
        "name": "web-1",
        "service_key": "demo/web",
        "status": "running",
        "started_at": "2026-11-28T10:00:00Z",
        "restart_count": 1,
        "env_keys": [],
    }
    base.update(overrides)
    return ContainerSnapshot.model_validate(base)


def test_stable_is_only_returned_after_the_window() -> None:
    before = _snapshot()
    tools = FakeDockerTools(before, "ok")
    clock = [0.0]
    slept: list[float] = []

    def advance(seconds: float) -> None:
        slept.append(seconds)
        clock[0] += seconds

    result = verify_outcome(
        tools,
        "c1",
        before,
        Config(verify_window_seconds=3),
        sleep_fn=advance,
        clock=lambda: clock[0],
    )

    assert result.outcome == "stable"
    assert result.elapsed_seconds >= 3.0
    assert sum(slept) >= 3.0


def test_starting_healthcheck_is_not_reported_unhealthy() -> None:
    before = _snapshot(health="starting")
    tools = FakeDockerTools(before, "ok")
    clock = [0.0]
    slept: list[float] = []

    def advance(seconds: float) -> None:
        slept.append(seconds)
        clock[0] += seconds

    result = verify_outcome(
        tools,
        "c1",
        before,
        Config(verify_window_seconds=3),
        sleep_fn=advance,
        clock=lambda: clock[0],
    )

    assert result.outcome == "starting"
    assert result.elapsed_seconds >= 3.0
    assert sum(slept) >= 3.0


def test_starting_healthcheck_can_become_healthy() -> None:
    before = _snapshot(health="starting")
    tools = FakeDockerTools(before, "ok")
    inspect_calls = 0

    def inspect(container_id: str):  # type: ignore[no-untyped-def]
        nonlocal inspect_calls
        inspect_calls += 1
        if inspect_calls == 1:
            return before
        return before.model_copy(update={"health": "healthy"})

    tools.inspect = inspect  # type: ignore[method-assign]
    clock = [0.0]

    def advance(seconds: float) -> None:
        clock[0] += seconds

    result = verify_outcome(
        tools,
        "c1",
        before,
        Config(verify_window_seconds=2),
        sleep_fn=advance,
        clock=lambda: clock[0],
    )

    assert result.outcome == "healthy"
    assert result.elapsed_seconds >= 2.0


def test_unhealthy_short_circuits_the_window() -> None:
    before = _snapshot(health="healthy")
    tools = FakeDockerTools(_snapshot(health="unhealthy"), "ok")
    slept: list[float] = []

    result = verify_outcome(
        tools,
        "c1",
        before,
        Config(verify_window_seconds=30),
        sleep_fn=slept.append,
        clock=lambda: 0.0,
    )

    assert result.outcome == "unhealthy"
    assert slept == []
