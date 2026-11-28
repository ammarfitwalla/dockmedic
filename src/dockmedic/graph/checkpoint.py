"""Checkpoint storage with an explicit deserialization allowlist.

LangGraph warns when project types are deserialized without registration and
will block them in a future release. Registering them here keeps `resume`
working without weakening the serializer to allow arbitrary imports.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from langgraph.checkpoint.sqlite import SqliteSaver

from dockmedic.models import ActionName, IncidentReport, ProposedAction, RootCauseCategory
from dockmedic.security.approval import Approval
from dockmedic.security.policy import Decision, RiskLevel
from dockmedic.tools.docker_tools import ContainerSnapshot

CHECKPOINT_TYPES = (
    ContainerSnapshot,
    IncidentReport,
    ProposedAction,
    RootCauseCategory,
    ActionName,
    Decision,
    RiskLevel,
    Approval,
)
CHECKPOINT_MODULES = tuple((item.__module__, item.__name__) for item in CHECKPOINT_TYPES)


def _serializer() -> JsonPlusSerializer:
    return JsonPlusSerializer(
        allowed_json_modules=CHECKPOINT_MODULES,
        allowed_msgpack_modules=CHECKPOINT_MODULES,
    )


@contextmanager
def open_checkpointer(path: str | Path) -> Iterator[SqliteSaver]:
    """Yield a SQLite checkpointer configured for DockMedic state types."""
    connection = sqlite3.connect(
        str(path),
        # SqliteSaver does not require checkpoint access to stay on one thread.
        check_same_thread=False,
    )
    try:
        yield SqliteSaver(connection, serde=_serializer())
    finally:
        connection.close()
