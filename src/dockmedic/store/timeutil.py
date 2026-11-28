"""Timestamp helpers for Docker and SQLite records."""

from __future__ import annotations

from datetime import UTC, datetime


def utc_now() -> datetime:
    return datetime.now(UTC)


def iso(value: datetime) -> str:
    return value.isoformat()


def utc_now_iso() -> str:
    return iso(utc_now())


def parse_iso(value: str | None) -> datetime | None:
    """Parse Docker/SQLite ISO-8601 strings, including nanosecond precision."""
    if not value or value in {"0001-01-01T00:00:00Z", "0000-01-01T00:00:00Z"}:
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    # Docker emits 9 fractional digits; Python accepts at most 6.
    if "." in text and "+" in text:
        head, tail = text.split(".", 1)
        digits, _, offset = tail.partition("+")
        text = f"{head}.{digits[:6]}+{offset}"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
