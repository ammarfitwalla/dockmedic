"""Incident records and persistent dedupe fingerprints."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

from .schema import STATE_SCHEMA_VERSION, open_db
from .timeutil import iso, parse_iso, utc_now_iso


def create_incident(
    db_path: str | Path,
    *,
    incident_id: str,
    service_key: str,
    container_id: str,
    fingerprint: str,
) -> None:
    now = utc_now_iso()
    with open_db(db_path) as conn:
        conn.execute(
            """INSERT INTO incidents
               (incident_id, service_key, container_id, fingerprint, status,
                created_at, updated_at, state_schema_version)
               VALUES (?, ?, ?, ?, 'pending', ?, ?, ?)""",
            (
                incident_id,
                service_key,
                container_id,
                fingerprint,
                now,
                now,
                STATE_SCHEMA_VERSION,
            ),
        )
        conn.commit()


def update_incident_status(
    db_path: str | Path,
    incident_id: str,
    status: str,
    *,
    summary: str | None = None,
) -> None:
    with open_db(db_path) as conn:
        if summary is None:
            conn.execute(
                "UPDATE incidents SET status = ?, updated_at = ? WHERE incident_id = ?",
                (status, utc_now_iso(), incident_id),
            )
        else:
            conn.execute(
                """UPDATE incidents
                   SET status = ?, summary = ?, updated_at = ?
                   WHERE incident_id = ?""",
                (status, summary, utc_now_iso(), incident_id),
            )
        conn.commit()


def get_incident(db_path: str | Path, incident_id: str) -> dict[str, Any] | None:
    with open_db(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)
        ).fetchone()
    return dict(row) if row else None


def list_incidents(db_path: str | Path) -> list[dict[str, Any]]:
    with open_db(db_path) as conn:
        rows = conn.execute(
            "SELECT * FROM incidents ORDER BY created_at DESC"
        ).fetchall()
    return [dict(row) for row in rows]


def recent_incident_exists(
    db_path: str | Path,
    service_key: str,
    cooldown_seconds: int,
    *,
    now: datetime,
) -> bool:
    """True if this service was triaged inside the cooldown window."""
    with open_db(db_path) as conn:
        row = conn.execute(
            """SELECT created_at FROM incidents
               WHERE service_key = ? ORDER BY created_at DESC LIMIT 1""",
            (service_key,),
        ).fetchone()
    if not row:
        return False
    created = parse_iso(row["created_at"])
    if created is None:
        return False
    return (now - created).total_seconds() < cooldown_seconds


def fingerprint_seen(db_path: str | Path, service_key: str, fingerprint: str) -> bool:
    """True if this exact failure signature was already recorded."""
    with open_db(db_path) as conn:
        row = conn.execute(
            """SELECT 1 FROM fingerprints
               WHERE service_key = ? AND fingerprint = ?""",
            (service_key, fingerprint),
        ).fetchone()
    return row is not None


def record_fingerprint(
    db_path: str | Path,
    service_key: str,
    fingerprint: str,
    *,
    seen_at: datetime | None = None,
) -> None:
    with open_db(db_path) as conn:
        conn.execute(
            """INSERT INTO fingerprints(service_key, fingerprint, last_seen_at)
               VALUES (?, ?, ?)
               ON CONFLICT(service_key, fingerprint)
               DO UPDATE SET last_seen_at = excluded.last_seen_at""",
            (service_key, fingerprint, iso(seen_at) if seen_at else utc_now_iso()),
        )
        conn.commit()

