"""Database schema and version markers."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

# Increment when persisted graph state changes incompatibly. `resume` checks
# the incident's recorded version against this value.
STATE_SCHEMA_VERSION = 1
LEDGER_SCHEMA_VERSION = 2  # adds the terminal `abandoned` ledger phase

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS incidents (
    incident_id TEXT PRIMARY KEY,
    service_key TEXT NOT NULL,
    container_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    state_schema_version INTEGER NOT NULL,
    summary TEXT
);

CREATE INDEX IF NOT EXISTS idx_incidents_service
    ON incidents(service_key, created_at);

-- Persistent dedupe beyond the in-memory cooldown. A fingerprint recorded
-- here stops `since=` event replay from opening a duplicate incident.
CREATE TABLE IF NOT EXISTS fingerprints (
    service_key TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    PRIMARY KEY (service_key, fingerprint)
);

CREATE TABLE IF NOT EXISTS budget_reservations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL,
    stage TEXT NOT NULL,
    day TEXT NOT NULL,
    estimated_usd REAL NOT NULL,
    actual_usd REAL,
    settled INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_budget_day ON budget_reservations(day, settled);

-- Created now; populated by the execution ledger in Week 4.
CREATE TABLE IF NOT EXISTS ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT NOT NULL,
    phase TEXT NOT NULL,
    action_name TEXT,
    container_id TEXT,
    committed_at TEXT,
    pre_state TEXT,
    outcome TEXT,
    created_at TEXT NOT NULL
);
"""


@contextmanager
def open_db(db_path: str | Path) -> Iterator[sqlite3.Connection]:
    """Open a connection with sane pragmas, always closing it on exit."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=FULL")  # committed ledger intent survives a crash
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def initialise(db_path: str | Path) -> None:
    """Create tables and stamp schema versions (idempotent)."""
    with open_db(db_path) as conn:
        conn.executescript(SCHEMA)
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(ledger)")}
        if "outcome" not in columns:
            conn.execute("ALTER TABLE ledger ADD COLUMN outcome TEXT")
        conn.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
            ("state_schema_version", str(STATE_SCHEMA_VERSION)),
        )
        conn.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)",
            ("ledger_schema_version", str(LEDGER_SCHEMA_VERSION)),
        )
        conn.commit()


def stored_schema_version(db_path: str | Path) -> int | None:
    """Return the persisted graph-state version, or None if uninitialised."""
    path = Path(db_path)
    if not path.exists():
        return None
    with open_db(path) as conn:
        row = conn.execute(
            "SELECT value FROM meta WHERE key = 'state_schema_version'"
        ).fetchone()
    return int(row["value"]) if row else None
