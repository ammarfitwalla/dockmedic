"""Breaker counters must be populated by the graph and enforced by policy."""

import pytest

from dockmedic.config import Config
from dockmedic.graph.workflow import build_workflow
from dockmedic.llm import StubLLM
from dockmedic.models import ActionName, IncidentReport, ProposedAction, RootCauseCategory
from dockmedic.security.policy import decide
from dockmedic.store.schema import initialise
from dockmedic.tools.docker_tools import ContainerSnapshot, FakeDockerTools


def _snapshot() -> ContainerSnapshot:
    return ContainerSnapshot(
        container_id="c1",
        name="web-1",
        service_key="demo/web",
        status="exited",
        exit_code=137,
        oom_killed=True,
        env_keys=[],
    )


def _report() -> IncidentReport:
    return IncidentReport(
        category=RootCauseCategory.OOM,
        confidence=0.9,
        summary="OOM",
        action=ProposedAction(name=ActionName.RESTART_CONTAINER),
    )


def test_each_breaker_downgrades_to_report_only() -> None:
    cases = [
        ({"max_tool_calls": 2}, 3, 0, 0.0, "tool-call cap exceeded"),
        ({"token_cap": 10}, 0, 11, 0.0, "token cap exceeded"),
        ({"triage_timeout_seconds": 1}, 0, 0, 2.0, "time budget exceeded"),
    ]
    for overrides, tool_calls, tokens, elapsed, expected in cases:
        decision = decide(
            _report(),
            config=Config.model_validate(overrides),
            snapshot=_snapshot(),
            tool_calls=tool_calls,
            tokens_used=tokens,
            elapsed_seconds=elapsed,
        )
        assert not decision.allowed
        assert decision.action.name is ActionName.REPORT_ONLY
        assert expected in decision.reason


def test_graph_populates_breaker_counters(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_path = tmp_path / "dockmedic.db"
    initialise(db_path)
    from dockmedic.graph import nodes

    clock = iter([0.0, 0.01, 0.01, 0.03])
    monkeypatch.setattr(nodes.time, "monotonic", lambda: next(clock))
    graph = build_workflow(
        tools=FakeDockerTools(_snapshot(), "[ERROR] MemoryError OOM killer"),
        llm=StubLLM(),
        config=Config(),
        db_path=db_path,
        approver=lambda payload: True,
    )
    result = graph.invoke({"incident_id": "inc-1", "container_id": "c1"})
    assert result["tool_calls"] == 3
    assert result["tokens_used"] > 0
    assert result["elapsed_seconds"] == pytest.approx(0.03)


def test_read_fetch_cap_is_enforced_through_graph(tmp_path) -> None:
    db_path = tmp_path / "dockmedic.db"
    initialise(db_path)
    tools = FakeDockerTools(_snapshot(), "[ERROR] MemoryError OOM killer")
    graph = build_workflow(
        tools=tools,
        llm=StubLLM(),
        config=Config(max_tool_calls=2),
        db_path=db_path,
        approver=lambda payload: True,
    )
    result = graph.invoke({"incident_id": "inc-1", "container_id": "c1"})
    assert not result["policy_decision"].allowed
    assert "tool-call cap exceeded" in result["policy_decision"].reason
    assert tools.restart_calls == 0
