from datetime import UTC, datetime, timedelta

from dockmedic.models import ActionName, ProposedAction
from dockmedic.security.approval import approval_hash, approval_matches, is_expired, make_approval


def test_approval_binds_action_state_and_policy() -> None:
    action = ProposedAction(name=ActionName.RESTART_CONTAINER)
    kwargs = {
        "incident_id": "inc-1",
        "container_id": "c1",
        "container_started_at": "2026-11-28T10:00:00Z",
        "policy_version": "v1",
    }
    approval = make_approval(action, **kwargs)
    assert approval_matches(approval, action, **kwargs)

    changed = dict(kwargs, container_started_at="2026-11-28T10:05:00Z")
    assert not approval_matches(approval, action, **changed)
    other_action = ProposedAction(name=ActionName.REPORT_ONLY)
    assert not approval_matches(approval, other_action, **kwargs)
    assert approval_hash(action, **dict(kwargs, policy_version="v2")) != approval.digest


def test_approval_ttl() -> None:
    now = datetime.now(UTC)
    action = ProposedAction(name=ActionName.RESTART_CONTAINER)
    approval = make_approval(
        action,
        incident_id="inc-1",
        container_id="c1",
        container_started_at=None,
        policy_version="v1",
        now=now,
    )
    assert not is_expired(approval, 900, now=now + timedelta(minutes=10))
    assert is_expired(approval, 900, now=now + timedelta(minutes=16))
