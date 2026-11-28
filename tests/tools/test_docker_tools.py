from itertools import islice
from typing import Any

from dockmedic.tools.docker_tools import RealDockerTools


class _Container:
    def __init__(self, raw: Any) -> None:
        self.raw = raw
        self.kwargs: dict[str, Any] = {}

    def logs(self, **kwargs: Any) -> Any:
        self.kwargs = kwargs
        return self.raw


class _Containers:
    def __init__(self, container: _Container) -> None:
        self.container = container

    def get(self, container_id: str) -> _Container:
        assert container_id == "c1"
        return self.container


class _Client:
    def __init__(self, container: _Container) -> None:
        self.containers = _Containers(container)


def _tools(raw: Any) -> tuple[RealDockerTools, _Container]:
    container = _Container(raw)
    tools = object.__new__(RealDockerTools)
    tools._client = _Client(container)  # type: ignore[assignment]
    return tools, container


def test_real_logs_uses_supported_sdk_kwargs() -> None:
    tools, container = _tools(b"2026-11-28Z worker crashed\n")
    assert tools.logs("c1", tail=25) == "2026-11-28Z worker crashed\n"
    assert container.kwargs == {
        "stdout": True,
        "stderr": True,
        "timestamps": True,
        "tail": 25,
    }
    assert "demux" not in container.kwargs


def test_real_logs_handles_legacy_tuple_and_str() -> None:
    tools, _ = _tools((b"out\n", b"err\n"))
    assert tools.logs("c1") == "out\nerr\n"
    tools, _ = _tools("already decoded")
    assert tools.logs("c1") == "already decoded"


def test_event_stream_reconnects_with_since_cursor() -> None:
    class EventClient:
        def __init__(self) -> None:
            self.calls = 0
            self.kwargs: list[dict[str, Any]] = []

        def events(self, **kwargs: Any) -> Any:
            self.calls += 1
            self.kwargs.append(kwargs)
            if self.calls == 1:
                yield {"status": "die", "time": 100, "Actor": {"ID": "c1", "Attributes": {}}}
                raise ConnectionError("stream dropped")
            yield {"status": "oom", "time": 101, "Actor": {"ID": "c2", "Attributes": {}}}

    client = EventClient()
    tools = object.__new__(RealDockerTools)
    tools._client = client  # type: ignore[assignment]
    errors: list[Exception] = []
    delays: list[float] = []
    events = list(
        islice(
            tools.events(
                on_error=errors.append,
                sleep_fn=delays.append,
                reconnect_base_seconds=2.0,
                reconnect_max_seconds=5.0,
            ),
            2,
        )
    )

    assert [event.status for event in events] == ["die", "oom"]
    assert len(errors) == 1
    assert delays == [2.0]
    assert client.kwargs[1]["since"] == "100"
