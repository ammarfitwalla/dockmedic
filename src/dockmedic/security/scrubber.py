"""Best-effort secret/PII redaction for untrusted container output.

This is NOT an injection defence: it reduces accidental leakage, while the
policy layer is what keeps a compromised LLM from causing harm.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Pattern:
    name: str
    regex: re.Pattern[str]
    replacement: str


def _compile(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


PATTERNS: tuple[Pattern, ...] = (
    Pattern("AWS_KEY", _compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED:AWS_KEY]"),
    Pattern(
        "GITHUB_TOKEN",
        _compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
        "[REDACTED:GITHUB_TOKEN]",
    ),
    Pattern(
        "JWT",
        _compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"),
        "[REDACTED:JWT]",
    ),
    Pattern(
        "BASIC_AUTH",
        _compile(r"\b(?P<scheme>Basic)\s+[A-Za-z0-9+/=]{8,}"),
        r"\g<scheme> [REDACTED:BASIC_AUTH]",
    ),
    Pattern("BEARER", _compile(r"\bBearer\s+[A-Za-z0-9._\-]{10,}"), "[REDACTED:BEARER]"),
    Pattern(
        "PRIVATE_KEY",
        _compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
        "[REDACTED:PRIVATE_KEY]",
    ),
    Pattern(
        "EMAIL",
        _compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED:EMAIL]",
    ),
    Pattern(
        "URL_CREDENTIALS",
        _compile(
            r"(?P<scheme>[a-zA-Z][a-zA-Z0-9+.\-]*://)"
            r"(?P<user>[^:/\s@]+):(?P<pw>[^@\s/]+)(?P<at>@)"
        ),
        r"\g<scheme>[REDACTED:USER]:[REDACTED:PASSWORD]\g<at>",
    ),
    Pattern(
        "ASSIGNMENT",
        _compile(
            r"(?P<key>\b(?:[A-Za-z][A-Za-z0-9_-]*)?"
            r"(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|"
            r"access[_-]?token|auth[_-]?token|private[_-]?key)"
            r"\b\s*[:=]\s*[\"']?)(?P<value>[^\s\"',;]{4,})"
        ),
        r"\g<key>[REDACTED:ASSIGNMENT]",
    ),
)


def scrub(text: str) -> str:
    """Replace known secret/PII patterns with labelled placeholders."""
    result = text
    for item in PATTERNS:
        result = item.regex.sub(item.replacement, result)
    return result
