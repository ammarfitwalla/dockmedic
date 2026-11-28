from dockmedic.security.sanitize import sanitize_text, terminal_safe


def test_strips_ansi_and_controls() -> None:
    text = "\x1b[31mERROR\x1b[0m\x07\tline"
    assert sanitize_text(text) == "ERROR\tline"


def test_strips_bidi_override() -> None:
    text = "approve \u202ereject\u202c"
    assert sanitize_text(text) == "approve reject"


def test_escapes_rich_markup() -> None:
    assert "\\[bold]" in terminal_safe("[bold]hello[/bold]")


def test_carriage_returns_are_normalised() -> None:
    assert sanitize_text("safe\runsafe\r\nnext") == "safe\nunsafe\nnext"
