"""Strict data models shared by the graph, policy layer and CLI."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator


class StrictModel(BaseModel):
    """Base model that rejects unknown keys and does not coerce types."""

    model_config = ConfigDict(extra="forbid", strict=True)


class RootCauseCategory(StrEnum):
    OOM = "oom"
    MISSING_ENV = "missing_env"
    CONFIG_ERROR = "config_error"
    DEPENDENCY_FAILURE = "dependency_failure"
    PORT_CONFLICT = "port_conflict"
    DB_UNREACHABLE = "db_unreachable"
    FS_READONLY = "fs_readonly"
    CRASH_LOOP = "crash_loop"
    OTHER = "other"


class ActionName(StrEnum):
    REPORT_ONLY = "report_only"
    RESTART_CONTAINER = "restart_container"
    STOP_CONTAINER = "stop_container"


class ProposedAction(StrictModel):
    """An action proposed by the LLM.

    There is deliberately no target field: the policy layer attaches the target
    from the incident itself, so a compromised LLM cannot name another container.
    """

    name: ActionName
    params: dict[str, str] = Field(default_factory=dict)

    @field_validator("params")
    @classmethod
    def _no_params_in_v01(cls, value: dict[str, str]) -> dict[str, str]:
        # v0.1 actions are parameterless. Per-action typed models replace this
        # when rollback_env/print_patch are added.
        if value:
            raise ValueError("v0.1 actions do not accept parameters")
        return value


class IncidentReport(StrictModel):
    """The structured result of triage + planning."""

    category: RootCauseCategory
    confidence: float = Field(ge=0.0, le=1.0)
    summary: str = Field(min_length=1, max_length=400)
    evidence: list[str] = Field(default_factory=list, max_length=8)
    action: ProposedAction
