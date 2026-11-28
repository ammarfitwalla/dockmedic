"""Post-action verification with a real observation window (section 7)."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from time import monotonic, sleep

from dockmedic.config import Config
from dockmedic.tools.docker_tools import ContainerSnapshot, DockerTools

POLL_INTERVAL_SECONDS = 1.0


@dataclass(frozen=True)
class VerifyResult:
    outcome: str
    elapsed_seconds: float


def _judge(current: ContainerSnapshot, before: ContainerSnapshot) -> str:
    if current.health is not None:
        return "healthy" if current.health == "healthy" else "unhealthy"
    stable = (
        current.status == "running"
        and current.started_at == before.started_at
        and current.restart_count == before.restart_count
    )
    return "stable" if stable else "failed"


def verify_outcome(
    tools: DockerTools,
    container_id: str,
    before: ContainerSnapshot,
    config: Config,
    *,
    sleep_fn: Callable[[float], None] | None = None,
    clock: Callable[[], float] | None = None,
) -> VerifyResult:
    """Observe the container for `verify_window_seconds` before calling it stable.

    Failures short-circuit; a healthy or stable result must survive the window.
    `sleep_fn` and `clock` are injectable so tests do not wait in real time.
    """
    do_sleep = sleep if sleep_fn is None else sleep_fn
    now_fn = monotonic if clock is None else clock
    started = now_fn()
    deadline = started + config.verify_window_seconds
    current = tools.inspect(container_id)
    while True:
        now = now_fn()
        outcome = _judge(current, before)
        if outcome not in {"healthy", "stable"} or now >= deadline:
            return VerifyResult(outcome, now - started)
        do_sleep(min(POLL_INTERVAL_SECONDS, max(0.0, deadline - now)))
        current = tools.inspect(container_id)
