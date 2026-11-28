"""Naive baseline: one structured call on raw logs, no graph, no tools, no policy."""

from __future__ import annotations

from typing import Protocol

from dockmedic.llm import GeminiLLM, _classify, parse_report
from dockmedic.models import IncidentReport


class BaselineClient(Protocol):
    def classify(self, logs: str) -> IncidentReport: ...


class StubBaseline:
    """Rule-based baseline over logs only (no inspect/stats signals)."""

    def classify(self, logs: str) -> IncidentReport:
        return parse_report(_classify(logs))


class GeminiBaseline:
    """Same prompt shape with the real provider, for the live arm."""

    def __init__(self, model: str, *, api_key: str | None = None) -> None:
        self._llm = GeminiLLM(model, api_key=api_key)

    def classify(self, logs: str) -> IncidentReport:
        prompt = f"Classify this container failure from the logs only:\n{logs}"
        return self._llm.plan(prompt, max_tokens=1000)


def make_baseline(mode: str, model: str, *, api_key: str | None = None) -> BaselineClient:
    if mode == "replay":
        return StubBaseline()
    return GeminiBaseline(model, api_key=api_key)
