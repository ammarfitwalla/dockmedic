"""Execution ledger: the authoritative record of side effects.

Phases: committed (fsynced before any Docker call) -> executed -> verified.
A committed intent that is declined or cannot be re-approved becomes abandoned.
On resume, reconciliation decides whether the action already took effect.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from dockmedic.models import ActionName
from dockmedic.tools.docker_tools import ContainerSnapshot

from .schema import open_db
from .timeutil import parse_iso, utc_now_iso


@dataclass(frozen=True)
class LedgerRecord:
    id: int
    incident_id: str
    phase: str
    action_name: ActionName
    container_id: str
    committed_at: datetime | None
    pre_state: dict[str, Any]


def _to_record(row: Any) -> LedgerRecord:
    return LedgerRecord(
        id=int(row["id"]),
        incident_id=str(row["incident_id"]),
        phase=str(row["phase"]),
        action_name=ActionName(str(row["action_name"])),
        container_id=str(row["container_id"]),
        committed_at=parse_iso(row["committed_at"]),
        pre_state=json.loads(row["pre_state"] or "{}"),
    )


def commit(
    db_path: str | Path,
    *,
    incident_id: str,
    action_name: ActionName,
    snapshot: ContainerSnapshot,
) -> int:
    """Write an fsynced intent record before calling Docker."""
    now = utc_now_iso()
    pre_state = {
        "container_id": snapshot.container_id,
        "started_at": snapshot.started_at,
        "finished_at": snapshot.finished_at,
        "restart_count": snapshot.restart_count,
        "status": snapshot.status,
    }
    with open_db(db_path) as conn:
        cursor = conn.execute(
            """INSERT INTO ledger
               (incident_id, phase, action_name, container_id, committed_at,
                pre_state, created_at)
               VALUES (?, 'committed', ?, ?, ?, ?, ?)""",
            (
                incident_id,
                action_name.value,
                snapshot.container_id,
                now,
                json.dumps(pre_state, sort_keys=True),
                now,
            ),
        )
        conn.commit()
        row_id = cursor.lastrowid
    if row_id is None:
        raise RuntimeError("ledger commit returned no id")
    return int(row_id)


def mark_executed(db_path: str | Path, record_id: int) -> None:
    with open_db(db_path) as conn:
        conn.execute(
            "UPDATE ledger SET phase = 'executed' WHERE id = ? AND phase = 'committed'",
            (record_id,),
        )
        conn.commit()


def mark_abandoned(db_path: str | Path, record_id: int, reason: str) -> None:
    """Close a committed intent that will not be executed."""
    with open_db(db_path) as conn:
        conn.execute(
            """UPDATE ledger SET phase = 'abandoned', outcome = ?
               WHERE id = ? AND phase = 'committed'""",
            (reason, record_id),
        )
        conn.commit()


def mark_verified(db_path: str | Path, record_id: int, outcome: str) -> None:
    with open_db(db_path) as conn:
        conn.execute(
            """UPDATE ledger SET phase = 'verified', outcome = ?
               WHERE id = ? AND phase IN ('committed', 'executed')""",
            (outcome, record_id),
        )
        conn.commit()


def latest_for_incident(
    db_path: str | Path, incident_id: str, *, phase: str | None = None
) -> LedgerRecord | None:
    with open_db(db_path) as conn:
        if phase:
            row = conn.execute(
                """SELECT * FROM ledger WHERE incident_id = ? AND phase = ?
                   ORDER BY id DESC LIMIT 1""",
                (incident_id, phase),
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT * FROM ledger WHERE incident_id = ? ORDER BY id DESC LIMIT 1",
                (incident_id,),
            ).fetchone()
    return _to_record(row) if row else None


def snapshot_from_pre_state(record: LedgerRecord) -> ContainerSnapshot:
    """Rebuild the state that was inspected when the action was committed."""
    data = record.pre_state
    return ContainerSnapshot(
        container_id=str(data.get("container_id") or record.container_id),
        name="",
        service_key="",
        status=str(data.get("status") or "unknown"),
        restart_count=int(data.get("restart_count") or 0),
        started_at=data.get("started_at"),
        finished_at=data.get("finished_at"),
        env_keys=[],
    )


def action_still_needed(record: LedgerRecord, current: ContainerSnapshot) -> bool:
    """State guard: is the action still required after a crash/reconciliation?"""
    if record.action_name is ActionName.REPORT_ONLY:
        return False
    committed = record.committed_at
    if committed is None:
        return True
    if record.action_name is ActionName.RESTART_CONTAINER:
        started = parse_iso(current.started_at)
        before_started = parse_iso(str(record.pre_state.get("started_at") or ""))
        if started is not None and before_started is not None and started != before_started:
            # The container state changed after the intent was recorded. This is
            # the primary proof; wall clocks on Windows can return the same tick
            # for commit and restart, so a strict timestamp compare is unsafe.
            return False
        return not (started is not None and started >= committed)
    if record.action_name is ActionName.STOP_CONTAINER:
        finished = parse_iso(current.finished_at)
        before_finished = parse_iso(str(record.pre_state.get("finished_at") or ""))
        stopped = current.status not in {"running", "restarting"}
        if (
            stopped
            and finished is not None
            and before_finished is not None
            and finished != before_finished
        ):
            return False
        return not (stopped and finished is not None and finished >= committed)
    return False
