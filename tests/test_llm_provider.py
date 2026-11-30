import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest
import yaml
from pydantic import ValidationError

from dockmedic.config import Config
from dockmedic.graph.workflow import build_workflow
from dockmedic.llm import (
    PRICE_INPUT_PER_MTOK,
    PRICE_OUTPUT_PER_MTOK,
    GeminiLLM,
    StubLLM,
    build_llm,
)
from dockmedic.models import ActionName, IncidentReport, ProposedAction, RootCauseCategory
from dockmedic.store import budget
from dockmedic.store.schema import initialise
from dockmedic.tools.docker_tools import ContainerSnapshot, FakeDockerTools


def test_default_provider_is_gemini_and_stub_is_explicit() -> None:
    assert Config().provider == "gemini"
    assert isinstance(build_llm(Config(provider="stub")), StubLLM)


def test_invalid_provider_is_rejected() -> None:
    with pytest.raises(ValidationError):
        Config.model_validate({"provider": "claude"})


def test_gemini_without_key_fails_clearly(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
    with pytest.raises(RuntimeError):
        GeminiLLM("gemini-2.5-flash")


class _PricedStub(StubLLM):
    def __init__(self) -> None:
        super().__init__()
        self.last_cost_usd = 0.1


def test_real_client_usage_is_settled_against_reservation(tmp_path) -> None:
    snapshot = ContainerSnapshot(
        container_id="c1",
        name="web-1",
        service_key="demo/web",
        status="exited",
        exit_code=137,
        oom_killed=True,
        env_keys=[],
    )
    tools = FakeDockerTools(snapshot, "[ERROR] MemoryError")
    db_path = tmp_path / "dockmedic.db"
    initialise(db_path)
    graph = build_workflow(
        tools=tools,
        llm=_PricedStub(),
        config=Config(),
        db_path=db_path,
        approver=lambda _: True,
    )
    graph.invoke({"incident_id": "inc-1", "container_id": "c1", "service_key": "demo/web"})
    # Two LLM stages each settled at $0.10 against a $0.50 worst-case reservation.
    assert budget.daily_spend(db_path) == pytest.approx(0.2)


def test_gemini_usage_accepts_langchain_dict() -> None:
    client = object.__new__(GeminiLLM)
    client.last_cost_usd = 0.0
    client.last_tokens_used = 0
    response = type(
        "Response",
        (),
        {"usage_metadata": {"input_tokens": 1_000, "output_tokens": 200, "total_tokens": 1_200}},
    )()
    client._record_usage(response)
    assert client.last_tokens_used == 1_200
    assert client.last_cost_usd == pytest.approx(
        (1_000 * 0.30 + 200 * 2.50) / 1_000_000
    )


def test_gemini_usage_accepts_object_attributes() -> None:
    client = object.__new__(GeminiLLM)
    client.last_cost_usd = 0.0
    client.last_tokens_used = 0
    usage = type("Usage", (), {"prompt_token_count": 500, "candidates_token_count": 100})()
    response = type("Response", (), {"usage_metadata": usage})()
    client._record_usage(response)
    assert client.last_tokens_used == 600
    assert client.last_cost_usd == pytest.approx((500 * 0.30 + 100 * 2.50) / 1_000_000)


class _CapturingChat:
    """Fake Google chat client that records provider invocation kwargs."""

    def __init__(self, report: IncidentReport | None = None) -> None:
        self.kwargs: list[dict[str, Any]] = []
        self._report = report

    def invoke(self, input: Any, **kwargs: Any) -> Any:
        self.kwargs.append(kwargs)
        if isinstance(input, str) and self._report is not None:
            return self._report
        return SimpleNamespace(
            content="categorised", usage_metadata={"input_tokens": 1, "output_tokens": 1}
        )

    def with_structured_output(self, _schema: Any) -> "_CapturingChat":
        return self


def test_gemini_passes_max_output_tokens_as_invocation_kwarg(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    report = IncidentReport(
        category=RootCauseCategory.OOM,
        confidence=0.9,
        summary="oom",
        evidence=[],
        action=ProposedAction(name=ActionName.RESTART_CONTAINER),
    )
    chat = _CapturingChat(report)
    fake_module = ModuleType("langchain_google_genai")
    fake_module.ChatGoogleGenerativeAI = lambda **_: chat  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "langchain_google_genai", fake_module)
    monkeypatch.setenv("GOOGLE_API_KEY", "test-key")
    client = GeminiLLM("gemini-2.5-flash")

    client.triage("evidence", max_tokens=111)
    client.plan("triage", max_tokens=222)

    assert chat.kwargs == [
        {"max_output_tokens": 111},
        {"max_output_tokens": 222},
    ]


def test_prices_match_pinned_eval_config() -> None:
    path = Path(__file__).parent.parent / "evals" / "config.yaml"
    settings = yaml.safe_load(path.read_text(encoding="utf-8"))
    prices = settings["price_table"]["gemini-2.5-flash"]
    assert prices == {"input": PRICE_INPUT_PER_MTOK, "output": PRICE_OUTPUT_PER_MTOK}
