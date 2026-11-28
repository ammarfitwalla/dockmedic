"""Local YAML configuration."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

DEFAULT_CONFIG_NAME = "dockmedic.yaml"


class Config(BaseModel):
    """Runtime configuration. Extra keys are rejected to catch typos."""

    model_config = ConfigDict(extra="forbid")

    database: str = ".dockmedic/dockmedic.db"
    data_dir: str = ".dockmedic"
    model: str = "gemini-2.5-flash"
    provider: Literal["stub", "gemini"] = "gemini"
    cooldown_seconds: int = Field(default=600, ge=0)
    # Bounded lookback prevents a restarted watcher from re-triaging every old
    # exited container in the daemon.
    reconciliation_lookback_seconds: int = Field(default=300, ge=1)
    intentional_stop_window_seconds: float = Field(default=15.0, ge=0)
    per_incident_usd: float = Field(default=1.0, gt=0)
    daily_usd: float = Field(default=5.0, gt=0)
    allow_stop: bool = False
    approval_ttl_seconds: int = Field(default=900, ge=0)
    max_approval_attempts: int = Field(default=2, ge=1)
    verify_window_seconds: int = Field(default=30, ge=0)  # 0 = offline harness only
    log_tail_lines: int = Field(default=200, ge=1)
    event_reconnect_base_seconds: float = Field(default=1.0, gt=0)
    event_reconnect_max_seconds: float = Field(default=30.0, gt=0)
    max_evidence_chars: int = Field(default=12000, ge=100)
    max_tool_calls: int = Field(default=5, ge=0)
    token_cap: int = Field(default=12000, ge=1)
    triage_timeout_seconds: int = Field(default=120, ge=1)


DEFAULT_CONFIG_YAML = """\
# DockMedic configuration. See dockmedic_v0_1_0_engineering_plan.md.
database: .dockmedic/dockmedic.db
data_dir: .dockmedic
model: gemini-2.5-flash
provider: gemini               # gemini (default) or stub (offline/demo)
cooldown_seconds: 600
reconciliation_lookback_seconds: 300
intentional_stop_window_seconds: 15.0  # covers Docker's default 10 s stop timeout
per_incident_usd: 1.0
daily_usd: 5.0
allow_stop: false           # stop_container is opt-in
approval_ttl_seconds: 900
max_approval_attempts: 2
verify_window_seconds: 30
log_tail_lines: 200
event_reconnect_base_seconds: 1.0
event_reconnect_max_seconds: 30.0
max_evidence_chars: 12000
max_tool_calls: 5
token_cap: 12000
triage_timeout_seconds: 120
"""


def init_config(path: str | Path = DEFAULT_CONFIG_NAME, *, force: bool = False) -> Path:
    """Write a default config file and return its path."""
    target = Path(path)
    if target.exists() and not force:
        raise FileExistsError(f"{target} already exists (use --force to overwrite)")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(DEFAULT_CONFIG_YAML, encoding="utf-8")
    return target


def load_config(path: str | Path = DEFAULT_CONFIG_NAME) -> Config:
    """Load and validate a config file."""
    source = Path(path)
    if not source.exists():
        raise FileNotFoundError(f"missing config: {source} (run 'dockmedic init')")
    data = yaml.safe_load(source.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise ValueError(f"config root must be a mapping: {source}")
    return Config.model_validate(data)
