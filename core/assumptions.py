"""Explicit, non-observed hypotheses loaded from an optional YAML file."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from core.finding import Finding


def load_assumptions(path: str | Path | None) -> list[Finding]:
    if not path:
        return []
    source = Path(path)
    if not source.is_file():
        raise ValueError(f"assumptions file not found: {source}")
    document = yaml.safe_load(source.read_text(encoding="utf-8")) or {}
    if not isinstance(document, dict) or not isinstance(document.get("assumptions", []), list):
        raise ValueError("assumptions file must contain an 'assumptions' list")

    findings: list[Finding] = []
    seen: set[str] = set()
    for index, item in enumerate(document.get("assumptions", [])):
        if not isinstance(item, dict):
            raise ValueError(f"assumptions[{index}] must be a mapping")
        assumption_id = str(item.get("id") or "").strip()
        title = str(item.get("title") or "").strip()
        description = str(item.get("description") or "").strip()
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{2,79}", assumption_id):
            raise ValueError(f"assumptions[{index}].id is invalid")
        if assumption_id in seen:
            raise ValueError(f"duplicate assumption id: {assumption_id}")
        if not title or not description:
            raise ValueError(f"assumptions[{index}] requires title and description")
        method = str(item.get("method") or "GET").upper()
        if method not in {"GET", "HEAD", "OPTIONS"}:
            raise ValueError(f"assumptions[{index}].method must be GET, HEAD, or OPTIONS")
        endpoint = str(item.get("endpoint") or "")
        if endpoint and not endpoint.startswith("/"):
            raise ValueError(f"assumptions[{index}].endpoint must begin with '/'")
        seen.add(assumption_id)
        test_plan = [str(step) for step in item.get("test_plan", []) if str(step).strip()]
        findings.append(
            Finding(
                title=f"Unverified hypothesis: {title}",
                severity="Info",
                category="Manual Test Plan",
                description=description,
                evidence="No automated observation. This item was supplied by the operator as an assumption.",
                recommendation="Execute the bounded manual test plan and attach redacted evidence before changing confirmation status.",
                url=endpoint or None,
                confidence="Low",
                status="informational",
                verified=False,
                manual_verification_required=True,
                false_positive_risk="High",
                cwe_id=item.get("cwe_id"),
                scanner="assumptions",
                safe_check=True,
                verification_steps=test_plan,
                metadata={
                    "finding_kind": "unverified_hypothesis",
                    "assumption_id": assumption_id,
                    "request_method": method,
                    "expected_access": item.get("expected_access"),
                    "requested_severity": item.get("severity"),
                    "ci_eligible": False,
                },
            )
        )
    return findings
