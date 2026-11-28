"""Deterministic policy layer. Safety never depends on prompt wording."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from enum import StrEnum

from dockmedic.config import Config
from dockmedic.models import ActionName, IncidentReport, ProposedAction
from dockmedic.tools.docker_tools import ContainerSnapshot

POLICY_CODE_VERSION = "1"

ALLOWLIST = frozenset(
    {ActionName.REPORT_ONLY, ActionName.RESTART_CONTAINER, ActionName.STOP_CONTAINER}
)

RISK_BY_ACTION = {
    ActionName.REPORT_ONLY: "none",
    ActionName.RESTART_CONTAINER: "low",
    ActionName.STOP_CONTAINER: "medium",
}


class RiskLevel(StrEnum):
    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"


@dataclass(frozen=True)
class Decision:
    action: ProposedAction
    target_container_id: str
    risk: RiskLevel
    allowed: bool
    reason: str


def _canonical(payload: dict[str, object]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def compute_policy_version(config: Config) -> str:
    """Hash of policy code version plus the config flags that affect decisions."""
    payload = {
        "code": POLICY_CODE_VERSION,
        "allow_stop": config.allow_stop,
        "max_tool_calls": config.max_tool_calls,
        "token_cap": config.token_cap,
        "triage_timeout_seconds": config.triage_timeout_seconds,
        "per_incident_usd": config.per_incident_usd,
        "daily_usd": config.daily_usd,
    }
    return hashlib.sha256(_canonical(payload).encode("utf-8")).hexdigest()[:16]


POLICY_VERSION = compute_policy_version(Config())


def decide(
    report: IncidentReport,
    *,
    config: Config,
    snapshot: ContainerSnapshot,
    tool_calls: int,
    tokens_used: int,
    elapsed_seconds: float,
) -> Decision:
    """Validate an LLM plan and bind it to the incident's container."""
    problems: list[str] = []
    if tool_calls > config.max_tool_calls:
        problems.append(f"tool-call cap exceeded ({tool_calls} > {config.max_tool_calls})")
    if tokens_used > config.token_cap:
        problems.append(f"token cap exceeded ({tokens_used} > {config.token_cap})")
    if elapsed_seconds > config.triage_timeout_seconds:
        problems.append(f"time budget exceeded ({elapsed_seconds:.1f}s)")
    if report.action.name not in ALLOWLIST:
        problems.append(f"action not allowlisted: {report.action.name!r}")
    if report.action.name is ActionName.STOP_CONTAINER and not config.allow_stop:
        problems.append("stop_container is disabled (allow_stop=false)")
    if report.action.params:
        problems.append("v0.1 actions must not carry parameters")

    target = snapshot.container_id  # The LLM never supplies a target.
    if problems:
        return Decision(
            action=ProposedAction(name=ActionName.REPORT_ONLY),
            target_container_id=target,
            risk=RiskLevel.NONE,
            allowed=False,
            reason="; ".join(problems),
        )
    return Decision(
        action=report.action,
        target_container_id=target,
        risk=RiskLevel(RISK_BY_ACTION[report.action.name]),
        allowed=True,
        reason="ok",
    )
