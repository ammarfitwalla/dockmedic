"""Resume must continue the checkpoint, not restart the LLM stages."""

from __future__ import annotations

import warnings

import pytest
from langgraph.types import Command

from dockmedic.config import Config
from dockmedic.graph import nodes
from dockmedic.graph.checkpoint import open_checkpointer
from dockmedic.graph.workflow import build_workflow
from dockmedic.llm import StubLLM
from dockmedic.models import IncidentReport
from dockmedic.store import ledger
from dockmedic.store.schema import initialise
from dockmedic.tools.docker_tools import ContainerSnapshot, FakeDockerTools, SimulatedCrash


class CountingLLM(StubLLM):
    def __init__(self) -> None:
        super().__init__()
        self.triage_calls = 0
        self.plan_calls = 0

    def triage(self, evidence: str, *, max_tokens: int) -> str:
        self.triage_calls += 1
        return super().triage(evidence, max_tokens=max_tokens)

    def plan(self, triage: str, *, max_tokens: int) -> IncidentReport:
        self.plan_calls += 1
        return super().plan(triage, max_tokens=max_tokens)


def test_approval_resume_does_not_repeat_triage_or_execution(tmp_path) -> None:
    snapshot = ContainerSnapshot(
        container_id="c1",
        name="web-1",
        service_key="demo/web",
        status="exited",
        exit_code=137,
        oom_killed=True,
        env_keys=[],
    )
    tools = FakeDockerTools(snapshot, "[ERROR] MemoryError OOM killer")
    db_path = tmp_path / "dockmedic.db"
    initialise(db_path)
    llm = CountingLLM()
    thread = {"configurable": {"thread_id": "inc-1"}}

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        with open_checkpointer(tmp_path / "checkpoints.sqlite") as saver:
            graph = build_workflow(
                tools=tools,
                llm=llm,
                config=Config(provider="stub"),
                db_path=db_path,
                approver=None,
                checkpointer=saver,
            )
            graph.invoke(
                {"incident_id": "inc-1", "container_id": "c1", "service_key": "demo/web"},
                config=thread,
            )
            state = graph.get_state(thread)
            assert state.next == ("approve",)
            assert (llm.triage_calls, llm.plan_calls) == (1, 1)
            assert ledger.latest_for_incident(db_path, "inc-1") is None

            result = graph.invoke(Command(resume=True), config=thread)

    assert not any("unregistered type" in str(item.message) for item in caught)
    assert (llm.triage_calls, llm.plan_calls) == (1, 1)
    assert result["execution"]["performed"] is True
    assert tools.restart_calls == 1
    record = ledger.latest_for_incident(db_path, "inc-1")
    assert record is not None and record.phase in {"executed", "verified"}


def test_crash_resume_continues_from_checkpoint(tmp_path) -> None:
    snapshot = ContainerSnapshot(
        container_id="c1",
        name="web-1",
        service_key="demo/web",
        status="exited",
        exit_code=137,
        oom_killed=True,
        env_keys=[],
    )
    tools = FakeDockerTools(snapshot, "[ERROR] MemoryError OOM killer")

    def crash(point: str) -> None:
        if point == "after_intent_before_docker":
            raise SimulatedCrash(point)

    tools.kill_hook = crash
    db_path = tmp_path / "dockmedic.db"
    initialise(db_path)
    thread = {"configurable": {"thread_id": "inc-1"}}

    with open_checkpointer(tmp_path / "checkpoints.sqlite") as saver:
        graph = build_workflow(
            tools=tools,
            llm=CountingLLM(),
            config=Config(provider="stub"),
            db_path=db_path,
            approver=lambda payload: True,
            checkpointer=saver,
        )
        with pytest.raises(SimulatedCrash, match="after_intent_before_docker"):
            graph.invoke(
                {"incident_id": "inc-1", "container_id": "c1", "service_key": "demo/web"},
                config=thread,
            )
        assert graph.get_state(thread).next == ("execute",)
        assert tools.restart_calls == 0

        tools.kill_hook = None
        result = graph.invoke(None, config=thread)

    assert result["execution"]["performed"] is True
    assert tools.restart_calls == 1


def test_stale_approval_loops_back_for_a_fresh_prompt(tmp_path, monkeypatch) -> None:
    snapshot = ContainerSnapshot(
        container_id="c1",
        name="web-1",
        service_key="demo/web",
        status="exited",
        exit_code=137,
        oom_killed=True,
        env_keys=[],
    )
    tools = FakeDockerTools(snapshot, "[ERROR] MemoryError OOM killer")
    db_path = tmp_path / "dockmedic.db"
    initialise(db_path)
    expiry_calls = 0

    def expiry_once(*args: object, **kwargs: object) -> bool:
        nonlocal expiry_calls
        expiry_calls += 1
        return expiry_calls == 1

    monkeypatch.setattr(nodes, "is_expired", expiry_once)
    prompts = 0

    def approver(payload: dict[str, object]) -> bool:
        nonlocal prompts
        prompts += 1
        return True

    graph = build_workflow(
        tools=tools,
        llm=CountingLLM(),
        config=Config(provider="stub"),
        db_path=db_path,
        approver=approver,
    )
    result = graph.invoke({"incident_id": "inc-1", "container_id": "c1"})

    assert prompts == 2
    assert tools.restart_calls == 1
    assert result["execution"]["performed"] is True


def test_declining_approval_does_not_prompt_again(tmp_path) -> None:
    snapshot = ContainerSnapshot(
        container_id="c1",
        name="web-1",
        service_key="demo/web",
        status="exited",
        exit_code=137,
        oom_killed=True,
        env_keys=[],
    )
    tools = FakeDockerTools(snapshot, "[ERROR] MemoryError OOM killer")
    db_path = tmp_path / "dockmedic.db"
    initialise(db_path)
    prompts = 0

    def approver(payload: dict[str, object]) -> bool:
        nonlocal prompts
        prompts += 1
        return False

    graph = build_workflow(
        tools=tools,
        llm=CountingLLM(),
        config=Config(provider="stub"),
        db_path=db_path,
        approver=approver,
    )
    result = graph.invoke({"incident_id": "inc-1", "container_id": "c1"})

    assert prompts == 1
    assert tools.restart_calls == 0
    assert result["execution"]["reason"] == "approval-declined"
    assert result["execution"]["outcome"] == "not_applicable"


def test_reapproval_loop_is_bounded(tmp_path, monkeypatch) -> None:
    snapshot = ContainerSnapshot(
        container_id="c1",
        name="web-1",
        service_key="demo/web",
        status="exited",
        exit_code=137,
        oom_killed=True,
        env_keys=[],
    )
    tools = FakeDockerTools(snapshot, "[ERROR] MemoryError OOM killer")
    db_path = tmp_path / "dockmedic.db"
    initialise(db_path)
    monkeypatch.setattr(nodes, "is_expired", lambda *args, **kwargs: True)
    prompts = 0

    def approver(payload: dict[str, object]) -> bool:
        nonlocal prompts
        prompts += 1
        return True

    graph = build_workflow(
        tools=tools,
        llm=CountingLLM(),
        config=Config(provider="stub"),
        db_path=db_path,
        approver=approver,
    )
    result = graph.invoke({"incident_id": "inc-1", "container_id": "c1"})

    assert prompts == 2
    assert tools.restart_calls == 0
    assert result["execution"]["performed"] is False
    assert result["execution"]["outcome"] == "not_applicable"
