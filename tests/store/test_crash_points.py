"""Four kill-point scenarios from section 5 of the plan."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from dockmedic.config import Config
from dockmedic.graph.nodes import execute_node, verify_node
from dockmedic.models import ActionName, IncidentReport, ProposedAction, RootCauseCategory
from dockmedic.security.approval import make_approval
from dockmedic.security.policy import compute_policy_version, decide
from dockmedic.store import ledger
from dockmedic.store.schema import initialise
from dockmedic.store.timeutil import iso
from dockmedic.tools.docker_tools import (
    ContainerSnapshot,
    FakeDockerTools,
    SimulatedCrash,
)


def _fixture() -> tuple[FakeDockerTools, Config, dict[str, Any]]:
    snapshot = ContainerSnapshot(
        container_id="c1",
        name="web-1",
        service_key="demo/web",
        status="exited",
        exit_code=137,
        oom_killed=True,
        restart_count=2,
        started_at="2026-11-28T10:00:00Z",
        finished_at="2026-11-28T10:02:00Z",
        env_keys=[],
    )
    tools = FakeDockerTools(snapshot, "[ERROR] MemoryError")
    config = Config()
    report = IncidentReport(
        category=RootCauseCategory.OOM,
        confidence=0.9,
        summary="oom",
        evidence=[],
        action=ProposedAction(name=ActionName.RESTART_CONTAINER),
    )
    decision = decide(
        report,
        config=config,
        snapshot=snapshot,
        tool_calls=0,
        tokens_used=0,
        elapsed_seconds=0.0,
    )
    approval = make_approval(
        decision.action,
        incident_id="inc-1",
        container_id="c1",
        container_started_at=snapshot.started_at,
        policy_version=compute_policy_version(config),
    )
    state: dict[str, Any] = {
        "incident_id": "inc-1",
        "container_id": "c1",
        "snapshot": snapshot,
        "report": report,
        "policy_decision": decision,
        "approval": approval,
    }
    return tools, config, state


def _crash_at(tools: FakeDockerTools, point: str) -> None:
    def hook(hit: str) -> None:
        if hit == point:
            raise SimulatedCrash(point)

    tools.kill_hook = hook


def _resume_and_verify(
    tools: FakeDockerTools, config: Config, state: dict[str, Any], db_path: str
) -> dict[str, Any]:
    tools.kill_hook = None
    after_execute = execute_node(state, tools, config, db_path)
    combined = dict(state)
    combined.update(after_execute)
    return dict(verify_node(combined, tools, config, db_path))


@pytest.mark.parametrize(
    "point",
    [
        "before_intent",
        "after_intent_before_docker",
        "after_docker_before_executed",
        "after_executed",
    ],
)
def test_kill_points_resume_exactly_one_restart(point: str, tmp_path) -> None:
    tools, config, state = _fixture()
    db_path = tmp_path / "dockmedic.db"
    initialise(db_path)

    _crash_at(tools, point)
    with pytest.raises(SimulatedCrash):
        execute_node(state, tools, config, db_path)

    result = _resume_and_verify(tools, config, state, db_path)
    assert tools.restart_calls == 1
    assert result["execution"]["outcome"] in {"stable", "unhealthy", "failed"}
    final = ledger.latest_for_incident(db_path, "inc-1")
    assert final is not None and final.phase == "verified"


def test_expired_ttl_without_proof_requires_fresh_approval(tmp_path) -> None:
    tools, config, state = _fixture()
    db_path = tmp_path / "dockmedic.db"
    initialise(db_path)
    approval = state["approval"]
    assert approval is not None
    state["approval"] = replace(
        approval, approved_at=datetime.now(UTC) - timedelta(hours=1)
    )
    ledger.commit(
        db_path,
        incident_id="inc-1",
        action_name=ActionName.RESTART_CONTAINER,
        snapshot=state["snapshot"],
    )

    stale = execute_node(state, tools, config, db_path)

    assert stale["execution"]["performed"] is False
    assert stale["execution"]["reason"] == "stale-approval-or-policy"
    assert stale["reapproval_needed"] is True
    assert tools.restart_calls == 0

    combined = dict(state)
    combined.update(stale)
    combined["approval"] = make_approval(
        combined["policy_decision"].action,
        incident_id="inc-1",
        container_id="c1",
        container_started_at=state["snapshot"].started_at,
        policy_version=compute_policy_version(config),
    )
    result = execute_node(combined, tools, config, db_path)

    assert result["execution"]["performed"] is True
    assert tools.restart_calls == 1
    final = ledger.latest_for_incident(db_path, "inc-1")
    assert final is not None and final.phase == "executed"


def test_kill_point_after_docker_with_expired_ttl_reconciles(tmp_path) -> None:
    tools, config, state = _fixture()
    db_path = tmp_path / "dockmedic.db"
    initialise(db_path)
    approval = state["approval"]
    assert approval is not None
    state["approval"] = replace(
        approval, approved_at=datetime.now(UTC) - timedelta(hours=1)
    )
    ledger.commit(
        db_path,
        incident_id="inc-1",
        action_name=ActionName.RESTART_CONTAINER,
        snapshot=state["snapshot"],
    )
    # After-docker crash: state itself proves the restart already happened.
    tools._snapshots["c1"] = state["snapshot"].model_copy(
        update={
            "status": "running",
            "started_at": (datetime.now(UTC) + timedelta(minutes=1)).isoformat(),
        }
    )

    result = execute_node(state, tools, config, db_path)

    assert result["execution"]["performed"] is True
    assert result["execution"]["reason"] == "reconciled-already-ran"
    assert tools.restart_calls == 0
    final = ledger.latest_for_incident(db_path, "inc-1")
    assert final is not None and final.phase == "executed"


def test_equal_clock_tick_after_restart_is_reconciled(tmp_path) -> None:
    """Windows clocks can repeat a tick; a changed StartedAt is still proof."""
    tools, config, state = _fixture()
    del tools, config
    db_path = tmp_path / "dockmedic.db"
    initialise(db_path)
    ledger.commit(
        db_path,
        incident_id="inc-1",
        action_name=ActionName.RESTART_CONTAINER,
        snapshot=state["snapshot"],
    )
    record = ledger.latest_for_incident(db_path, "inc-1")
    assert record is not None and record.committed_at is not None

    observed = state["snapshot"].model_copy(
        update={"started_at": iso(record.committed_at), "status": "running"}
    )

    assert ledger.action_still_needed(record, observed) is False
