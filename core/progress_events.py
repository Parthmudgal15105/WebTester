"""Opt-in structured progress events emitted by the canonical CLI runner."""

from __future__ import annotations

import json
import os
from typing import Any

from core.evidence_store import redact_structure


PROGRESS_PREFIX = "WEBTESTER_PROGRESS "


def emit_progress_event(event: str, **values: Any) -> None:
    """Emit a machine event only for adapters that explicitly request it."""
    if os.environ.get("WEBTESTER_PROGRESS_JSON") != "1":
        return
    payload = redact_structure({"event": event, **values})
    print(PROGRESS_PREFIX + json.dumps(payload, separators=(",", ":"), sort_keys=True), flush=True)
