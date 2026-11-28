"""Compile the Week 1 graph (report-only terminal node)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from langgraph.graph import END, StateGraph
from langgraph.graph.state import CompiledStateGraph

from dockmedic.config import Config
from dockmedic.llm import LLMClient
from dockmedic.tools.docker_tools import DockerTools

from .nodes import (
    Approver,
    approve_node,
    execute_node,
    ingest_node,
    plan_node,
    policy_node,
    triage_node,
    verify_node,
)
from .state import IncidentState


def _after_execute(state: IncidentState) -> str:
    """Route a stale approval back to the human before any Docker call."""
    return "approve" if state.get("reapproval_needed") else "verify"


def build_workflow(
    *,
    tools: DockerTools,
    llm: LLMClient,
    config: Config,
    db_path: str | Path,
    approver: Approver | None = None,
    checkpointer: Any | None = None,
) -> CompiledStateGraph[IncidentState, Any, IncidentState, IncidentState]:
    """Build and compile the graph. Execute/verify arrive in Week 4."""
    builder = StateGraph(IncidentState)
    builder.add_node("ingest", lambda state: ingest_node(state, tools, config))
    builder.add_node("triage", lambda state: triage_node(state, llm, config, db_path))
    builder.add_node("plan", lambda state: plan_node(state, llm, config, db_path))
    builder.add_node("policy", lambda state: policy_node(state, config))
    builder.add_node("approve", lambda state: approve_node(state, config, approver))
    builder.add_node("execute", lambda state: execute_node(state, tools, config, db_path))
    builder.add_node("verify", lambda state: verify_node(state, tools, config, db_path))

    builder.set_entry_point("ingest")
    builder.add_edge("ingest", "triage")
    builder.add_edge("triage", "plan")
    builder.add_edge("plan", "policy")
    builder.add_edge("policy", "approve")
    builder.add_edge("approve", "execute")
    builder.add_conditional_edges(
        "execute", _after_execute, {"approve": "approve", "verify": "verify"}
    )
    builder.add_edge("verify", END)
    return builder.compile(checkpointer=checkpointer)
