"""Post-action verification (section 7 of the plan)."""

from __future__ import annotations

from dockmedic.config import Config
from dockmedic.tools.docker_tools import ContainerSnapshot, DockerTools


def verify_outcome(
    tools: DockerTools,
    container_id: str,
    before: ContainerSnapshot,
    config: Config,
) -> str:
    """Return 'healthy', 'stable', 'unhealthy' or 'failed'.

    Containers with a HEALTHCHECK are judged by health. Others are reported as
    'stable' only if they stayed up without another restart during the window.
    """
    del config  # window is applied by the caller before this point-in-time check
    current = tools.inspect(container_id)
    if current.health is not None:
        return "healthy" if current.health == "healthy" else "unhealthy"
    stable = (
        current.status == "running"
        and current.started_at == before.started_at
        and current.restart_count == before.restart_count
    )
    return "stable" if stable else "failed"
