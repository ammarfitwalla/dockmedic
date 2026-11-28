"""CI gate for best-effort redaction: every labelled secret must be removed."""

from pathlib import Path

import pytest
import yaml

from dockmedic.security.scrubber import scrub

CORPUS = Path(__file__).parent.parent / "data" / "scrubber_corpus.yaml"


@pytest.mark.parametrize(
    "case",
    yaml.safe_load(CORPUS.read_text(encoding="utf-8"))["cases"],
    ids=lambda case: case["name"],
)
def test_corpus_case(case: dict[str, object]) -> None:
    text = str(case["input"])
    result = scrub(text)
    for secret in case["secrets"]:  # type: ignore[union-attr]
        assert str(secret) not in result, f"secret leaked in case {case['name']}"
    for keep in case["must_keep"]:  # type: ignore[union-attr]
        assert str(keep) in result, f"diagnostic text lost in case {case['name']}"
