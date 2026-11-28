from dockmedic.security.scrubber import scrub


def test_redacts_known_secret_shapes() -> None:
    text = (
        "key=AKIA1234567890ABCDEF "
        "Authorization: Bearer abcdefghijklmnopqrst "
        "contact admin@example.com "
        "password=hunter2"
    )
    redacted = scrub(text)
    assert "AKIA1234567890ABCDEF" not in redacted
    assert "abcdefghijklmnopqrst" not in redacted
    assert "admin@example.com" not in redacted
    assert "hunter2" not in redacted
    assert "[REDACTED:AWS_KEY]" in redacted
    assert "[REDACTED:EMAIL]" in redacted
    assert "[REDACTED:ASSIGNMENT]" in redacted


def test_preserves_diagnostic_text() -> None:
    text = "2026-11-28 [ERROR] MemoryError: unable to allocate array"
    assert scrub(text) == text
