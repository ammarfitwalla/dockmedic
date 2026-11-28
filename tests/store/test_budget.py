import pytest

from dockmedic.store import budget
from dockmedic.store.schema import initialise


def test_reservation_enforces_daily_cap(tmp_path) -> None:
    db_path = tmp_path / "dockmedic.db"
    initialise(db_path)
    first = budget.reserve(
        db_path, incident_id="i1", stage="triage", estimated_usd=3.0, daily_cap_usd=5.0
    )
    with pytest.raises(budget.BudgetExceeded):
        budget.reserve(
            db_path, incident_id="i2", stage="triage", estimated_usd=3.0, daily_cap_usd=5.0
        )
    budget.settle(db_path, first, 1.0)
    budget.reserve(
        db_path, incident_id="i2", stage="plan", estimated_usd=2.0, daily_cap_usd=5.0
    )
    assert budget.daily_spend(db_path) == pytest.approx(3.0)


def test_cannot_settle_above_worst_case(tmp_path) -> None:
    db_path = tmp_path / "dockmedic.db"
    initialise(db_path)
    reservation = budget.reserve(
        db_path, incident_id="i1", stage="triage", estimated_usd=0.5, daily_cap_usd=5.0
    )
    with pytest.raises(ValueError, match="exceeds reservation"):
        budget.settle(db_path, reservation, 0.9)
