import pytest
from pydantic import ValidationError

from dockmedic.config import Config
from dockmedic.graph.workflow import build_workflow
from dockmedic.llm import GeminiLLM, StubLLM, build_llm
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
    last_cost_usd = 0.1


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
