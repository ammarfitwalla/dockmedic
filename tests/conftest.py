"""Test-only clock: verify windows advance instantly but still exercise polling."""

from __future__ import annotations

import pytest

from dockmedic.graph import verify


@pytest.fixture(autouse=True)
def _fast_verify_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    clock = [0.0]

    def advance(seconds: float) -> None:
        clock[0] += seconds

    monkeypatch.setattr(verify, "sleep", advance)
    monkeypatch.setattr(verify, "monotonic", lambda: clock[0])
