"""Approval binding: an approval is valid only for the exact action and state."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime

from dockmedic.models import ActionName, ProposedAction
from dockmedic.store.timeutil import utc_now


@dataclass(frozen=True)
class Approval:
    digest: str
    approved_at: datetime
    incident_id: str
    container_id: str
    action_name: ActionName


def approval_hash(
    action: ProposedAction,
    *,
    incident_id: str,
    container_id: str,
    container_started_at: str | None,
    policy_version: str,
) -> str:
    payload = {
        "action": action.model_dump(mode="json"),
        "incident_id": incident_id,
        "container_id": container_id,
        "container_started_at": container_started_at or "",
        "policy_version": policy_version,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def make_approval(
    action: ProposedAction,
    *,
    incident_id: str,
    container_id: str,
    container_started_at: str | None,
    policy_version: str,
    now: datetime | None = None,
) -> Approval:
    return Approval(
        digest=approval_hash(
            action,
            incident_id=incident_id,
            container_id=container_id,
            container_started_at=container_started_at,
            policy_version=policy_version,
        ),
        approved_at=now or utc_now(),
        incident_id=incident_id,
        container_id=container_id,
        action_name=action.name,
    )


def approval_matches(
    approval: Approval,
    action: ProposedAction,
    *,
    incident_id: str,
    container_id: str,
    container_started_at: str | None,
    policy_version: str,
) -> bool:
    return approval.digest == approval_hash(
        action,
        incident_id=incident_id,
        container_id=container_id,
        container_started_at=container_started_at,
        policy_version=policy_version,
    )


def is_expired(approval: Approval, ttl_seconds: int, *, now: datetime | None = None) -> bool:
    moment = now or utc_now()
    return (moment - approval.approved_at).total_seconds() > ttl_seconds
