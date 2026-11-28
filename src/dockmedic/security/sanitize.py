"""Strip terminal/anti-approval attack characters from untrusted text."""

from __future__ import annotations

import re
import unicodedata

from rich.markup import escape as escape_markup

# CSI (colour/cursor) and OSC (clipboard/title) sequences.
_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_OTHER_ESC_RE = re.compile(r"\x1b[@-Z\\-_]")


def sanitize_text(text: str, *, allow_newlines: bool = True) -> str:
    """Remove ANSI escapes, control characters and Unicode format characters.

    Format characters include bidirectional overrides (U+202A-E, U+2066-9),
    which can make an approval screen display something other than the action
    actually being approved.
    """
    text = _OSC_RE.sub("", text)
    text = _CSI_RE.sub("", text)
    text = _OTHER_ESC_RE.sub("", text)
    # A bare CR can overwrite a line on a terminal; normalise it to LF.
    text = text.replace("\r\n", "\n").replace("\r", "\n")

    kept: list[str] = []
    for char in text:
        if char in ("\n", "\t") and allow_newlines:
            kept.append(char)
            continue
        category = unicodedata.category(char)
        if category in {"Cc", "Cf", "Cs"}:
            continue
        kept.append(char)
    return "".join(kept)


def terminal_safe(text: str) -> str:
    """Sanitize text and neutralise Rich markup before printing it."""
    return escape_markup(sanitize_text(text))
