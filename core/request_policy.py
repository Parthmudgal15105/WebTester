"""Shared state-changing request path policy helpers."""

from __future__ import annotations

import re
from collections.abc import Iterable
from urllib.parse import unquote, urlparse


GUI_SENSITIVE_STATE_PATH_KEYWORDS = (
    "payment",
    "checkout",
    "billing",
    "invoice",
    "charge",
    "refund",
    "subscription",
    "delete",
    "deletion",
    "destroy",
    "remove",
    "purge",
)


def blocked_state_path_keyword(url_or_path: str, keywords: Iterable[str]) -> str | None:
    """Return the matching policy keyword for a URL path, if any."""
    path = unquote(urlparse(str(url_or_path)).path).lower()
    parts = [part for part in re.split(r"[/_.-]+", path) if part]
    for keyword in (str(item).strip().lower() for item in keywords):
        if keyword and any(part.startswith(keyword) for part in parts):
            return keyword
    return None
