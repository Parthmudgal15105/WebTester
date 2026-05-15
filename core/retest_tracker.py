"""
Retest and fix tracking for JSON report histories.
"""

import hashlib
import json
from datetime import datetime
from pathlib import Path


def finding_fingerprint(finding):
    parts = [
        getattr(finding, "title", ""),
        getattr(finding, "url", "") or "",
        getattr(finding, "cwe_id", "") or "",
        getattr(finding, "scanner", "") or "",
    ]
    return hashlib.sha256("|".join(parts).encode("utf-8", errors="ignore")).hexdigest()[:16]


def load_previous_report(path):
    if not path:
        return {}
    report_path = Path(path)
    if not report_path.exists():
        return {}
    try:
        return json.loads(report_path.read_text(encoding="utf-8"))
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
        old = previous.get(fingerprint, {})
        finding.metadata["fingerprint"] = fingerprint
        finding.first_seen = old.get("first_seen") or old.get("timestamp") or getattr(finding, "timestamp", now)
        finding.last_seen = now
        if fingerprint in accepted:
            finding.workflow_status = "accepted"
        elif fingerprint in false_positives:
            finding.workflow_status = "false_positive"
            finding.status = "false_positive_suppressed"
        else:
            finding.workflow_status = "open"
        finding.retest_status = "still_present" if old else "new"
    return findings


def fixed_fingerprints(findings, previous_report=None):
    previous = _previous_by_fingerprint(previous_report or {})
    current = {finding_fingerprint(finding) for finding in findings or []}
    return sorted(set(previous.keys()) - current)


def _previous_by_fingerprint(report):
    result = {}
    for item in report.get("findings", []) if isinstance(report, dict) else []:
        metadata = item.get("metadata") or {}
        fingerprint = metadata.get("fingerprint")
        if not fingerprint:
            raw = "|".join([
                item.get("title", ""),
                item.get("url", "") or "",
                item.get("cwe_id", "") or "",
                item.get("scanner", "") or "",
            ])
            fingerprint = hashlib.sha256(raw.encode("utf-8", errors="ignore")).hexdigest()[:16]
        result[fingerprint] = item
    return result
