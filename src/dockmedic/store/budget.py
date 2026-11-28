"""Atomic daily budget reservations.

Callers must reserve the worst-case estimate; settlement may only reduce it.
The transaction is BEGIN IMMEDIATE so concurrent incidents cannot both spend
the last dollars of the daily cap.
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from .schema import open_db
from .timeutil import parse_iso, utc_now, utc_now_iso


class BudgetExceeded(RuntimeError):
    """Raised when a reservation would exceed the daily cap."""


def reserve(
    db_path: str | Path,
    *,
    incident_id: str,
    stage: str,
    estimated_usd: float,
    daily_cap_usd: float,
    now: datetime | None = None,
) -> int:
    """Reserve estimated cost and return the reservation id."""
    if estimated_usd <= 0:
        raise ValueError("estimated_usd must be positive")
    moment = now or utc_now()
    day = moment.date().isoformat()

    with open_db(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            """SELECT COALESCE(SUM(
                   CASE WHEN settled = 1
                        THEN COALESCE(actual_usd, estimated_usd)
                        ELSE estimated_usd END), 0) AS spent
               FROM budget_reservations WHERE day = ?""",
            (day,),
        ).fetchone()
        spent = float(row["spent"])
        if spent + estimated_usd > daily_cap_usd:
            conn.rollback()
            raise BudgetExceeded(
                f"daily cap {daily_cap_usd:.2f} USD: spent/reserved {spent:.2f}, "
                f"wanted {estimated_usd:.2f}"
            )
        cursor = conn.execute(
            """INSERT INTO budget_reservations
               (incident_id, stage, day, estimated_usd, settled, created_at)
               VALUES (?, ?, ?, ?, 0, ?)""",
            (incident_id, stage, day, estimated_usd, utc_now_iso()),
        )
        row_id = cursor.lastrowid
        if row_id is None:
            conn.rollback()
            raise RuntimeError("budget reservation insert returned no id")
        reservation_id = int(row_id)
        conn.commit()
    return reservation_id


def settle(db_path: str | Path, reservation_id: int, actual_usd: float) -> None:
    """Record actual usage; it may not exceed the worst-case reservation."""
    if actual_usd < 0:
        raise ValueError("actual_usd cannot be negative")
    with open_db(db_path) as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT estimated_usd FROM budget_reservations WHERE id = ?",
            (reservation_id,),
        ).fetchone()
        if row is None:
            conn.rollback()
            raise KeyError(reservation_id)
        if actual_usd > float(row["estimated_usd"]) + 1e-9:
            conn.rollback()
            raise ValueError("actual cost exceeds reservation; reserve worst-case")
        conn.execute(
            """UPDATE budget_reservations
               SET actual_usd = ?, settled = 1
               WHERE id = ?""",
            (actual_usd, reservation_id),
        )
        conn.commit()


def daily_spend(db_path: str | Path, *, day: str | None = None) -> float:
    """Return settled + still-reserved spend for a UTC day."""
    target = day or utc_now().date().isoformat()
    with open_db(db_path) as conn:
        row = conn.execute(
            """SELECT COALESCE(SUM(
                   CASE WHEN settled = 1
                        THEN COALESCE(actual_usd, estimated_usd)
                        ELSE estimated_usd END), 0) AS spent
               FROM budget_reservations WHERE day = ?""",
            (target,),
        ).fetchone()
    return float(row["spent"])


def last_reservation_at(db_path: str | Path, *, day: str | None = None) -> datetime | None:
    target = day or utc_now().date().isoformat()
    with open_db(db_path) as conn:
        row = conn.execute(
            """SELECT created_at FROM budget_reservations
               WHERE day = ? ORDER BY id DESC LIMIT 1""",
            (target,),
        ).fetchone()
    return parse_iso(row["created_at"]) if row else None


__all__ = ["BudgetExceeded", "daily_spend", "last_reservation_at", "reserve", "settle"]
