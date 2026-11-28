"""Event filtering, bounded reconciliation, service-level dedupe and cooldown."""

from __future__ import annotations

import hashlib
import json
import uuid
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from dockmedic.config import Config
from dockmedic.store import incidents as store
from dockmedic.store.schema import initialise
from dockmedic.store.timeutil import parse_iso, utc_now
from dockmedic.tools.docker_tools import DockerEvent, DockerTools

FAILURE_STATUSES = frozenset({"die", "oom", "health_status", "reconciliation"})
INTENTIONAL_STATUSES = frozenset({"stop", "kill"})


@dataclass(frozen=True)
class WatchDecision:
    triage: bool
    reason: str
    incident_id: str | None = None
    service_key: str = ""
    fingerprint: str = ""


def failure_signature(service_key: str, container_id: str, status: str, exit_code: int | None,
                      oom_killed: bool, health: str | None, failure_at: str | None = None) -> str:
    """Hash the failure run, excluding container ID but including its timestamp."""
    payload = {
        "service_key": service_key,
        "status": status,
        "exit_code": exit_code,
        "oom_killed": oom_killed,
        "health": health,
        "failure_at": failure_at or "",
        # container_id is excluded: recreating a container must not evade dedupe.
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()[:16]


def is_intentional_stop(
    event: DockerEvent,
    recent: list[DockerEvent],
    window_seconds: float,
    *,
    now: datetime,
) -> bool:
    """Heuristic: a die shortly after stop/kill, with no OOM, is intentional."""
    if event.status != "die":
        return False
    if any(item.status == "oom" and item.container_id == event.container_id for item in recent):
        return False
    for item in recent:
        if item.container_id == event.container_id and item.status in INTENTIONAL_STATUSES:
            if item.at_time is None:
                continue
            age = (now - item.at_time).total_seconds()
            if 0 <= age <= window_seconds:
                return True
    return False


def reconciliation_events(
    tools: DockerTools,
    *,
    lookback_seconds: int,
    now: datetime | None = None,
) -> list[DockerEvent]:
    """Find failures that occurred while the watcher was down, with a bound."""
    moment = now or utc_now()
    cutoff = moment - timedelta(seconds=lookback_seconds)
    events: list[DockerEvent] = []
    for snapshot in tools.containers():
        is_failed = (
            (snapshot.status == "exited" and snapshot.exit_code not in (0, None))
            or snapshot.health == "unhealthy"
            or snapshot.status == "restarting"
        )
        if not is_failed:
            continue
        stamp = snapshot.finished_at if snapshot.status == "exited" else snapshot.started_at
        changed = parse_iso(stamp)
        if changed is None or changed < cutoff:
            continue  # old state: never re-triage it just because we restarted
        events.append(
            DockerEvent(
                status="reconciliation",
                container_id=snapshot.container_id,
                attributes={
                    "service_key": snapshot.service_key,
                    "changed_at": str(stamp),
                },
            )
        )
    return events


class WatchLoop:
    """Turns raw Docker events into at-most-one triage decision per failure."""

    def __init__(self, tools: DockerTools, config: Config, db_path: str | Path) -> None:
        self.tools = tools
        self.config = config
        self.db_path = db_path
        self.recent: deque[DockerEvent] = deque(maxlen=100)
        initialise(db_path)

    def process(self, event: DockerEvent, *, now: datetime | None = None) -> WatchDecision:
        moment = now or utc_now()
        self.recent.append(
            DockerEvent(
                status=event.status,
                container_id=event.container_id,
                attributes=dict(event.attributes),
                at_time=moment,
            )
        )
        if event.status not in FAILURE_STATUSES or not event.container_id:
            return WatchDecision(False, "not-a-failure")

        if is_intentional_stop(
            event, list(self.recent), self.config.intentional_stop_window_seconds, now=moment
        ):
            return WatchDecision(False, "intentional-stop")

        try:
            snapshot = self.tools.inspect(event.container_id)
        except KeyError:
            return WatchDecision(False, "container-gone")

        service_key = (
            snapshot.service_key
            or event.attributes.get("service_key")
            or event.container_id
        )
        failure_at = (
            snapshot.finished_at
            or event.attributes.get("changed_at")
            or snapshot.started_at
        )
        fingerprint = failure_signature(
            service_key,
            event.container_id,
            event.status,
            snapshot.exit_code,
            snapshot.oom_killed,
            snapshot.health,
            failure_at,
        )
        if store.fingerprint_seen(self.db_path, service_key, fingerprint):
            return WatchDecision(False, "duplicate-fingerprint", service_key=service_key,
                                 fingerprint=fingerprint)
        if store.recent_incident_exists(
            self.db_path, service_key, self.config.cooldown_seconds, now=moment
        ):
            return WatchDecision(False, "cooldown", service_key=service_key,
                                 fingerprint=fingerprint)

        incident_id = str(uuid.uuid4())
        store.create_incident(
            self.db_path,
            incident_id=incident_id,
            service_key=service_key,
            container_id=event.container_id,
            fingerprint=fingerprint,
        )
        store.record_fingerprint(self.db_path, service_key, fingerprint, seen_at=moment)
        return WatchDecision(True, "triage", incident_id=incident_id,
                             service_key=service_key, fingerprint=fingerprint)


def process_incident_safely(
    loop: WatchLoop,
    event: DockerEvent,
    *,
    run: Callable[[str, str], object],
    on_error: Callable[[Exception], None],
    label: str = "event",
    now: datetime | None = None,
) -> WatchDecision:
    """Isolate one incident failure so the watcher survives a bad LLM reply."""
    incident_id: str | None = None
    try:
        decision = loop.process(event, now=now)
        if not decision.triage or not decision.incident_id:
            return decision
        incident_id = decision.incident_id
        run(incident_id, event.container_id)
        return decision
    except Exception as exc:
        on_error(exc)
        if incident_id:
            store.update_incident_status(
                loop.db_path, incident_id, "failed", summary=str(exc)[:500]
            )
        return WatchDecision(False, f"incident-error:{label}", incident_id=incident_id)
