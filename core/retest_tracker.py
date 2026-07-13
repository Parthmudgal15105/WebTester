"""
Retest and fix tracking for JSON report histories.
"""

import json
from datetime import datetime
from pathlib import Path

from core.fingerprints import (
    evidence_fingerprint,
    finding_fingerprint,
    fingerprint_for_report_item,
    legacy_finding_fingerprint,
)
from core.report_schema import validate_report_document


def load_previous_report(path):
    if not path:
        return {}
    report_path = Path(path)
    if not report_path.exists():
        return {}
    try:
        return validate_report_document(json.loads(report_path.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return {}


def apply_retest_tracking(findings, previous_report=None, accepted=None, false_positives=None):
    previous = _previous_by_fingerprint(previous_report or {})
    now = datetime.utcnow().isoformat()
    accepted = set(accepted or [])
    false_positives = set(false_positives or [])

    current_fingerprints = set()
    for finding in findings or []:
        fingerprint = finding_fingerprint(finding)
        current_fingerprints.add(fingerprint)
        old = previous.get(fingerprint) or previous.get(legacy_finding_fingerprint(finding), {})
        finding.metadata["fingerprint"] = fingerprint
        finding.metadata["fingerprint_version"] = "1"
        finding.metadata["evidence_fingerprint"] = evidence_fingerprint(finding)
        finding.first_seen = old.get("first_seen") or old.get("timestamp") or getattr(finding, "timestamp", now)
        finding.last_seen = now
        if fingerprint in accepted:
            finding.workflow_status = "accepted"
        elif fingerprint in false_positives:
            finding.workflow_status = "false_positive"
            finding.status = "false_positive_suppressed"
            finding.verified = False
        else:
            finding.workflow_status = "open"
        finding.retest_status = "still_present" if old else "new"
    return findings


def fixed_fingerprints(findings, previous_report=None):
    current = {
        value
        for finding in findings or []
        for value in (finding_fingerprint(finding), legacy_finding_fingerprint(finding))
    }
    fixed = []
    for item in (previous_report or {}).get("findings", []):
        if finding_fingerprint(item) not in current and legacy_finding_fingerprint(item) not in current:
            fixed.append(finding_fingerprint(item))
    return sorted(set(fixed))


def retest_summary(findings, previous_report=None):
    previous = _previous_by_fingerprint(previous_report or {})
    current = {finding_fingerprint(finding): finding for finding in findings or []}
    fixed = fixed_fingerprints(findings, previous_report)
    return {
        "new": sum(getattr(item, "retest_status", "") == "new" for item in current.values()),
        "persistent": sum(getattr(item, "retest_status", "") == "still_present" for item in current.values()),
        "fixed": len(fixed),
        "fixed_fingerprints": fixed,
        "unverified": sum(getattr(item, "verified", False) is not True for item in current.values()),
    }


def _previous_by_fingerprint(report):
    result = {}
    for item in report.get("findings", []) if isinstance(report, dict) else []:
        fingerprint = fingerprint_for_report_item(item)
        result[fingerprint] = item
        result[legacy_finding_fingerprint(item)] = item
    return result
