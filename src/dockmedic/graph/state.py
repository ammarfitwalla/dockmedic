"""State passed through the LangGraph pipeline."""

from __future__ import annotations

from typing import Any, TypedDict

from dockmedic.models import IncidentReport
from dockmedic.security.approval import Approval
from dockmedic.security.policy import Decision
from dockmedic.tools.docker_tools import ContainerSnapshot


class IncidentState(TypedDict, total=False):
    incident_id: str
    container_id: str
    service_key: str
    snapshot: ContainerSnapshot
    stats: dict[str, float]
    raw_logs: str
    evidence: str
    triage: str
    report: IncidentReport
    policy_decision: Decision
    approval: Approval | None
    approval_snapshot: ContainerSnapshot | None
    approval_attempts: int
    reapproval_needed: bool
    approval_denied: bool
    execution: dict[str, Any] | None
    post_snapshot: ContainerSnapshot | None
    tool_calls: int
    tokens_used: int
    elapsed_seconds: float
    errors: list[str]
    graph_version: int
    extra: dict[str, Any]
