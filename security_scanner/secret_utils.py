"""
Secret redaction helpers for exploitability reports.

Reports may include enough token shape to support remediation, but never the
full value. Values longer than 10 characters are shown as first 6 and last 4
characters only.
"""

from __future__ import annotations

import re
from typing import Any


SECRET_SHAPES = [
    re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*\b"),
    re.compile(r"\bsb_(?:publishable|secret)_[A-Za-z0-9_-]{12,}\b", re.IGNORECASE),
    re.compile(r"\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9_]{12,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
]

SECRET_ASSIGNMENT = re.compile(
    r"(?i)\b("
    r"[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY|JWT|"
    r"AUTHORIZATION|COOKIE|CAPTCHA|SESSION)[A-Z0-9_-]*"
    r"\s*[:=]\s*)(['\"]?)([^\s,'\"}]+)"
)


def redact_secret(value: Any) -> str:
    text = "" if value is None else str(value)
    if not text:
        return ""
    if len(text) <= 10:
        return "[redacted]"
    return f"{text[:6]}...{text[-4:]}"


def redact_text(value: Any, max_length: int = 1200) -> str:
    text = "" if value is None else str(value)

    def assignment_repl(match: re.Match[str]) -> str:
        return f"{match.group(1)}{match.group(2)}{redact_secret(match.group(3))}"

    text = SECRET_ASSIGNMENT.sub(assignment_repl, text)
    for pattern in SECRET_SHAPES:
        text = pattern.sub(lambda match: redact_secret(match.group(0)), text)
    if len(text) > max_length:
        return text[:max_length] + "..."
    return text

