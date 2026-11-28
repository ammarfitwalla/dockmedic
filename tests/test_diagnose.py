from pathlib import Path

from typer.testing import CliRunner

from dockmedic.cli import _snapshot_from_log, app

SAMPLE_LOG = Path(__file__).parent.parent / "demo" / "sample_container.log"


def test_snapshot_is_derived_from_log_text() -> None:
    snapshot = _snapshot_from_log(
        "[ERROR] MemoryError\nOOM killer, exit_code=137, restart_count=4\n"
    )
    assert snapshot.exit_code == 137
    assert snapshot.oom_killed
    assert snapshot.restart_count == 4


def test_diagnose_runs_offline_and_redacts_credentials(tmp_path: Path) -> None:
    config = tmp_path / "dockmedic.yaml"
    result = CliRunner().invoke(
        app,
        [
            "diagnose",
            str(SAMPLE_LOG),
            "--config",
            str(config),
            "--provider",
            "stub",
            "--yes",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "oom" in result.output.lower()
    assert "restart_container" in result.output
    assert "hunter2" not in result.output
