"""Docker access behind a small interface, with a fake client for offline tests."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from time import sleep
from typing import Any, Protocol

import docker
from pydantic import BaseModel, ConfigDict

ContainerStats = dict[str, float]


class SimulatedCrash(RuntimeError):
    """Raised by fake-client kill hooks to simulate a killed process."""


class ContainerSnapshot(BaseModel):
    """The subset of inspect data DockMedic is allowed to look at."""

    model_config = ConfigDict(extra="forbid")

    container_id: str
    name: str
    service_key: str
    status: str
    exit_code: int | None = None
    oom_killed: bool = False
    restart_count: int = 0
    started_at: str | None = None
    finished_at: str | None = None
    health: str | None = None
    env_keys: list[str] = []


class DockerEvent(BaseModel):
    status: str
    container_id: str
    attributes: dict[str, str] = {}
    at_time: datetime | None = None


class DockerTools(Protocol):
    """Read-only diagnostics plus explicitly gated actions."""

    def events(
        self,
        *,
        on_error: Callable[[Exception], None] | None = None,
        sleep_fn: Callable[[float], None] | None = None,
        reconnect_base_seconds: float = 1.0,
        reconnect_max_seconds: float = 30.0,
    ) -> Iterator[DockerEvent]: ...
    def containers(self) -> list[ContainerSnapshot]: ...

    def logs(self, container_id: str, *, tail: int = 200) -> str: ...
    def inspect(self, container_id: str) -> ContainerSnapshot: ...
    def stats(self, container_id: str) -> ContainerStats: ...
    def restart(self, container_id: str) -> None: ...
    def stop(self, container_id: str) -> None: ...


class RealDockerTools:
    """Implementation backed by the official Docker SDK."""

    def __init__(
        self,
        *,
        reconnect_base_seconds: float = 1.0,
        reconnect_max_seconds: float = 30.0,
    ) -> None:
        self._client = docker.from_env()
        self.reconnect_base_seconds = reconnect_base_seconds
        self.reconnect_max_seconds = reconnect_max_seconds

    def _container(self, container_id: str) -> Any:
        return self._client.containers.get(container_id)

    def events(
        self,
        *,
        on_error: Callable[[Exception], None] | None = None,
        sleep_fn: Callable[[float], None] | None = None,
        reconnect_base_seconds: float = 1.0,
        reconnect_max_seconds: float = 30.0,
    ) -> Iterator[DockerEvent]:
        """Yield container events, reconnecting with capped exponential backoff."""
        do_sleep = sleep if sleep_fn is None else sleep_fn
        since: str | None = None
        failures = 0
        while True:
            kwargs: dict[str, Any] = {
                "decode": True,
                "filters": {"type": "container"},
            }
            if since is not None:
                kwargs["since"] = since
            try:
                for event in self._client.events(**kwargs):
                    failures = 0
                    timestamp = event.get("time") or event.get("timeNano")
                    if timestamp is not None:
                        since = str(timestamp)
                    actor = event.get("Actor") or {}
                    yield DockerEvent(
                        status=str(event.get("status", "")),
                        container_id=str(actor.get("ID") or event.get("id") or ""),
                        attributes={
                            str(k): str(v)
                            for k, v in (actor.get("Attributes") or {}).items()
                        },
                    )
                raise ConnectionError("Docker event stream ended")
            except Exception as exc:
                if on_error is not None:
                    on_error(exc)
                delay = min(
                    reconnect_base_seconds * (2**failures),
                    reconnect_max_seconds,
                )
                failures += 1
                do_sleep(delay)

    def containers(self) -> list[ContainerSnapshot]:
        return [self.inspect(str(item.id)) for item in self._client.containers.list(all=True)]

    def logs(self, container_id: str, *, tail: int = 200) -> str:
        # docker SDK's Container.logs forwards kwargs to API.logs, which has
        # no demux parameter. stdout+stderr are returned as one byte stream.
        raw = self._container(container_id).logs(
            stdout=True,
            stderr=True,
            timestamps=True,
            tail=tail,
        )
        if isinstance(raw, tuple):
            stdout, stderr = raw
            parts = [
                part.decode("utf-8", errors="replace") if isinstance(part, bytes) else str(part)
                for part in (stdout, stderr)
                if part
            ]
            return "".join(parts)
        if isinstance(raw, bytes):
            return raw.decode("utf-8", errors="replace")
        return str(raw)

    def inspect(self, container_id: str) -> ContainerSnapshot:
        attrs = self._container(container_id).attrs
        state = attrs.get("State") or {}
        labels = (attrs.get("Config") or {}).get("Labels") or {}
        env_keys = [
            item.split("=", 1)[0]
            for item in ((attrs.get("Config") or {}).get("Env") or [])
            if "=" in item
        ]
        project = labels.get("com.docker.compose.project", "")
        service = labels.get("com.docker.compose.service", "")
        name = (attrs.get("Name") or "").lstrip("/")
        service_key = f"{project}/{service}" if project and service else name
        health = None
        if state.get("Health"):
            health = state["Health"].get("Status")
        return ContainerSnapshot(
            container_id=attrs.get("Id", container_id),
            name=name,
            service_key=service_key,
            status=str(state.get("Status", "unknown")),
            exit_code=state.get("ExitCode"),
            oom_killed=bool(state.get("OOMKilled", False)),
            restart_count=int(state.get("RestartCount", 0)),
            started_at=state.get("StartedAt"),
            finished_at=state.get("FinishedAt"),
            health=health,
            env_keys=sorted(env_keys),
        )

    def stats(self, container_id: str) -> ContainerStats:
        raw = self._container(container_id).stats(stream=False, decode=True)
        memory = raw.get("memory_stats") or {}
        usage = float(memory.get("usage") or 0)
        limit = float(memory.get("limit") or 0)
        return {
            "memory_usage_bytes": usage,
            "memory_limit_bytes": limit,
            "memory_percent": (usage / limit * 100.0) if limit else 0.0,
        }

    def restart(self, container_id: str) -> None:
        self._container(container_id).restart(timeout=10)

    def stop(self, container_id: str) -> None:
        self._container(container_id).stop(timeout=10)


class FakeDockerTools:
    """In-memory client used for offline tests and replay fixtures."""

    def __init__(
        self,
        snapshot: ContainerSnapshot,
        logs: str,
        stats: ContainerStats | None = None,
        events: list[DockerEvent] | None = None,
        *,
        extra_snapshots: list[ContainerSnapshot] | None = None,
        logs_by_id: dict[str, str] | None = None,
    ) -> None:
        self._snapshots = {snapshot.container_id: snapshot}
        for extra in extra_snapshots or []:
            self._snapshots[extra.container_id] = extra
        self._logs = {snapshot.container_id: logs}
        self._logs.update(logs_by_id or {})
        self._stats = {snapshot.container_id: dict(stats or {})}
        self._events = list(events or [])
        self.restart_calls = 0
        self.stop_calls = 0
        self.log_calls = 0
        self.action_order: list[str] = []
        # Kill hooks let crash tests abort at precise ledger points.
        self.kill_hook: Callable[[str], None] | None = None

    def _hook(self, point: str) -> None:
        if self.kill_hook:
            self.kill_hook(point)

    def events(self, **kwargs: Any) -> Iterator[DockerEvent]:
        del kwargs  # the fake stream never disconnects
        yield from self._events

    def containers(self) -> list[ContainerSnapshot]:
        return [item.model_copy(deep=True) for item in self._snapshots.values()]

    def logs(self, container_id: str, *, tail: int = 200) -> str:
        if container_id not in self._logs:
            raise KeyError(container_id)
        self.log_calls += 1
        return "\n".join(self._logs[container_id].splitlines()[-tail:])

    def inspect(self, container_id: str) -> ContainerSnapshot:
        if container_id not in self._snapshots:
            raise KeyError(container_id)
        return self._snapshots[container_id].model_copy(deep=True)

    def stats(self, container_id: str) -> ContainerStats:
        if container_id not in self._snapshots:
            raise KeyError(container_id)
        return dict(self._stats.get(container_id, {}))

    def restart(self, container_id: str) -> None:
        if container_id not in self._snapshots:
            raise KeyError(container_id)
        self.restart_calls += 1
        self.action_order.append("restart")
        self._snapshots[container_id] = self._snapshots[container_id].model_copy(
            update={
                "started_at": datetime.now(UTC).isoformat(),
                "status": "running",
            }
        )

    def stop(self, container_id: str) -> None:
        if container_id not in self._snapshots:
            raise KeyError(container_id)
        self.stop_calls += 1
        self.action_order.append("stop")
        self._snapshots[container_id] = self._snapshots[container_id].model_copy(
            update={
                "finished_at": datetime.now(UTC).isoformat(),
                "status": "exited",
            }
        )
