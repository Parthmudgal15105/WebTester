"""Deterministic finding and operational diff between versioned reports."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from core.fingerprints import evidence_fingerprint, fingerprint_for_report_item, legacy_finding_fingerprint
from core.report_schema import report_schema_version, validate_report_document


def load_report(path: str | Path) -> dict[str, Any]:
    source = Path(path)
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"could not read report {source}: {exc}") from exc
    return validate_report_document(document)


def diff_reports(previous: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    previous = validate_report_document(previous)
    current = validate_report_document(current)
    legacy_match = report_schema_version(previous).startswith("1.")
    old = _by_fingerprint(previous, legacy=legacy_match)
    new = _by_fingerprint(current, legacy=legacy_match)
    new_ids = sorted(set(new) - set(old))
    fixed_ids = sorted(set(old) - set(new))
    persistent_ids = sorted(set(old) & set(new))

    persistent = []
    for fingerprint in persistent_ids:
        before = old[fingerprint]
        after = new[fingerprint]
        changes = {}
        for field in ("severity", "confidence", "status"):
            if before.get(field) != after.get(field):
                changes[field] = {"before": before.get(field), "after": after.get(field)}
        before_evidence = evidence_fingerprint(before)
        after_evidence = evidence_fingerprint(after)
        if before_evidence != after_evidence:
            changes["evidence"] = {"before": before_evidence, "after": after_evidence}
        persistent.append({"fingerprint": fingerprint, "finding": _summary(after), "changes": changes})

    previous_errors = _error_ids(previous)
    current_errors = _error_ids(current)
    return {
        "diff_schema_version": "1.0.0",
        "previous_report_schema": report_schema_version(previous),
        "current_report_schema": report_schema_version(current),
        "summary": {
            "new": len(new_ids),
            "fixed": len(fixed_ids),
            "persistent": len(persistent_ids),
            "severity_changes": sum("severity" in item["changes"] for item in persistent),
            "confidence_changes": sum("confidence" in item["changes"] for item in persistent),
            "evidence_changes": sum("evidence" in item["changes"] for item in persistent),
            "unverified": sum(item.get("verified") is not True for item in new.values()),
            "new_scanner_errors": len(current_errors - previous_errors),
            "resolved_scanner_errors": len(previous_errors - current_errors),
        },
        "new_findings": [_summary(new[item]) for item in new_ids],
        "fixed_findings": [_summary(old[item]) for item in fixed_ids],
        "persistent_findings": persistent,
        "unverified_findings": [_summary(item) for item in new.values() if item.get("verified") is not True],
        "scanner_execution_failures": {
            "new": sorted(current_errors - previous_errors),
            "resolved": sorted(previous_errors - current_errors),
            "current": sorted(current_errors),
        },
    }


def diff_report_files(previous_path: str | Path, current_path: str | Path) -> dict[str, Any]:
    return diff_reports(load_report(previous_path), load_report(current_path))


def write_diff_report(diff: dict[str, Any], output_path: str | Path) -> str:
    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(diff, indent=2), encoding="utf-8")
    return str(destination)


def _by_fingerprint(report: dict[str, Any], legacy: bool = False) -> dict[str, dict[str, Any]]:
    return {
        legacy_finding_fingerprint(item) if legacy else fingerprint_for_report_item(item): item
        for item in report.get("findings", [])
    }


def _summary(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "fingerprint": fingerprint_for_report_item(item),
        "title": item.get("title"),
        "severity": item.get("severity"),
        "confidence": item.get("confidence"),
        "status": item.get("status"),
        "verified": item.get("verified"),
        "scanner": item.get("scanner"),
        "category": item.get("category"),
        "url": item.get("url"),
    }


def _error_ids(report: dict[str, Any]) -> set[str]:
    return {
        f"{item.get('scanner_id', 'unknown')}:{item.get('error_type', 'error')}"
        for item in report.get("scan_errors", [])
        if isinstance(item, dict)
    }
