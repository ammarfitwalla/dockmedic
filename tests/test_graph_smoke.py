from dockmedic.config import Config
from dockmedic.graph.workflow import build_workflow
from dockmedic.llm import StubLLM
from dockmedic.models import ActionName, RootCauseCategory
from dockmedic.store.schema import initialise
from dockmedic.tools.docker_tools import ContainerSnapshot, FakeDockerTools


def _fixture() -> FakeDockerTools:
    snapshot = ContainerSnapshot(
        container_id="abc123",
        name="web-1",
        service_key="demo/web",
        status="exited",
        exit_code=137,
        oom_killed=True,
        restart_count=2,
        env_keys=["PORT"],
    )
    return FakeDockerTools(
        snapshot,
        "[ERROR] MemoryError: unable to allocate array\npassword=hunter2\n",
        {"memory_percent": 97.5},
    )


def test_graph_produces_strict_report_without_secrets(tmp_path) -> None:
    tools = _fixture()
    db_path = tmp_path / "dockmedic.db"
    initialise(db_path)
    graph = build_workflow(
        tools=tools,
        llm=StubLLM(),
        config=Config(),
        db_path=db_path,
        approver=lambda payload: True,
    )
    result = graph.invoke({"incident_id": "inc-1", "container_id": "abc123"})

    report = result["report"]
    assert report.category is RootCauseCategory.OOM
    assert report.action.name is ActionName.RESTART_CONTAINER
    assert result["policy_decision"].allowed
    assert result["policy_decision"].target_container_id == "abc123"
    assert result["approval"] is not None
    assert "hunter2" not in result["evidence"]
    assert "[REDACTED:ASSIGNMENT]" in result["evidence"]
    assert result["graph_version"] == 1
