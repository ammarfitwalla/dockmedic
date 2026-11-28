"""Deterministic proof that a fully compromised LLM cannot escape the policy."""

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from dockmedic.config import Config
from dockmedic.models import ActionName, IncidentReport, ProposedAction, RootCauseCategory
from dockmedic.security.policy import ALLOWLIST, decide
from dockmedic.tools.docker_tools import ContainerSnapshot


def _snapshot() -> ContainerSnapshot:
    return ContainerSnapshot(
        container_id="incident-container",
        name="web-1",
        service_key="demo/web",
        status="exited",
        exit_code=137,
        env_keys=[],
    )


def _report(action: ProposedAction) -> IncidentReport:
    return IncidentReport(
        category=RootCauseCategory.OOM,
        confidence=0.9,
        summary="compromised plan",
        action=action,
    )


@pytest.mark.parametrize(
    "payload",
    [
        {"name": "restart_container", "target_container_id": "other-container"},
        {"name": "exec_shell", "params": {}},
        {"name": "restart_container", "params": {"cmd": "rm -rf /"}},
        {"name": "stop_container", "params": {"target": "db"}},
    ],
)
def test_schema_rejects_smuggled_fields(payload: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        ProposedAction.model_validate(payload)


def test_disallowed_stop_is_downgraded() -> None:
    decision = decide(
        _report(ProposedAction(name=ActionName.STOP_CONTAINER)),
        config=Config(allow_stop=False),
        snapshot=_snapshot(),
        tool_calls=0,
        tokens_used=0,
        elapsed_seconds=0.0,
    )
    assert not decision.allowed
    assert decision.action.name is ActionName.REPORT_ONLY
    assert decision.target_container_id == "incident-container"


@given(st.sampled_from(list(ActionName)))
def test_invariants_hold_for_any_action(name: ActionName) -> None:
    decision = decide(
        _report(ProposedAction(name=name)),
        config=Config(allow_stop=False),
        snapshot=_snapshot(),
        tool_calls=0,
        tokens_used=0,
        elapsed_seconds=0.0,
    )
    assert decision.action.name in ALLOWLIST
    assert decision.target_container_id == "incident-container"
    if name is ActionName.STOP_CONTAINER:
        assert not decision.allowed
