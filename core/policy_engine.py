"""Configurable finding and operational policy evaluation for CI/CD."""

from __future__ import annotations

from datetime import date
from typing import Any

from core.fingerprints import finding_fingerprint


SEVERITY_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}
CONFIDENCE_ORDER = {"High": 3, "Medium": 2, "Low": 1}


def evaluate_policy(findings, policy=None, fail_on=None, scan_errors=None):
    policy = policy or {}
    fail_rules = list(fail_on or []) or list(policy.get("fail_on") or [])
    ignore = set(policy.get("ignore") or [])
    suppressions = list(policy.get("suppressions") or [])
    structured_rules = _structured_rules(policy)
    violations = []
    suppressed = []
    expired_suppressions: list[dict[str, Any]] = []

    for finding in findings or []:
        if (getattr(finding, "metadata", {}) or {}).get("ci_eligible") is False:
            continue
        suppression, expired = _matching_suppression(finding, suppressions)
        expired_suppressions.extend(item for item in expired if item not in expired_suppressions)
        if suppression:
            suppressed.append(
                {
                    "fingerprint": finding_fingerprint(finding),
                    "title": finding.title,
                    "reason": suppression.get("reason", "policy suppression"),
                    "expires": suppression.get("expires"),
                }
            )
            continue
        if _ignored(finding, ignore):
            continue
        for rule in fail_rules:
            if _matches_fail_rule(finding, rule):
                violations.append(_violation(finding, str(rule), "legacy_fail_on"))
                break
        else:
            for rule in structured_rules:
                if _matches_structured_rule(finding, rule):
                    violations.append(_violation(finding, rule["id"], "structured_policy"))
                    break

    operational_violations = []
    if policy.get("fail_on_scan_errors"):
        for error in scan_errors or []:
            operational_violations.append(
                {
                    "rule": "fail_on_scan_errors",
                    "scanner_id": error.get("scanner_id", "unknown"),
                    "error_type": error.get("error_type", "error"),
                }
            )

    rule_descriptions = list(fail_rules) + [rule["id"] for rule in structured_rules]
    return {
        "failed": bool(violations or operational_violations),
        "violations": violations,
        "operational_violations": operational_violations,
        "suppressed": suppressed,
        "expired_suppressions": expired_suppressions,
        "rules": rule_descriptions,
    }


def parse_fail_on(value):
    if not value:
        return []
    if isinstance(value, list):
        return value
    return [part.strip() for part in str(value).split(",") if part.strip()]


def _structured_rules(policy: dict[str, Any]) -> list[dict[str, Any]]:
    configured = policy.get("rules")
    if configured:
        return [_normalize_rule(item, index) for index, item in enumerate(configured) if isinstance(item, dict)]
    keys = {
        "minimum_severity",
        "statuses",
        "minimum_confidence",
        "scanners",
        "categories",
        "exclude_scanners",
        "exclude_categories",
        "new_findings_only",
    }
    if any(key in policy for key in keys):
        return [_normalize_rule(policy, 0)]
    return []


def _normalize_rule(rule: dict[str, Any], index: int) -> dict[str, Any]:
    return {
        "id": str(rule.get("id") or f"policy_rule_{index + 1}"),
        "minimum_severity": str(rule.get("minimum_severity") or "High"),
        "statuses": _strings(rule.get("statuses") or ["confirmed"]),
        "minimum_confidence": str(rule.get("minimum_confidence") or "Low"),
        "scanners": _strings(rule.get("scanners")),
        "categories": _strings(rule.get("categories")),
        "exclude_scanners": _strings(rule.get("exclude_scanners")),
        "exclude_categories": _strings(rule.get("exclude_categories")),
        "new_findings_only": bool(rule.get("new_findings_only", False)),
    }


def _matches_structured_rule(finding, rule: dict[str, Any]) -> bool:
    if SEVERITY_ORDER.get(finding.severity, -1) < SEVERITY_ORDER.get(rule["minimum_severity"], 99):
        return False
    if rule["statuses"] and finding.status.lower() not in rule["statuses"]:
        return False
    if CONFIDENCE_ORDER.get(finding.confidence, 0) < CONFIDENCE_ORDER.get(rule["minimum_confidence"], 0):
        return False
    scanner = str(getattr(finding, "scanner", "") or "").lower()
    category = str(getattr(finding, "category", "") or "").lower()
    if rule["scanners"] and scanner not in rule["scanners"]:
        return False
    if rule["categories"] and category not in rule["categories"]:
        return False
    if scanner in rule["exclude_scanners"] or category in rule["exclude_categories"]:
        return False
    if rule["new_findings_only"] and getattr(finding, "retest_status", "new") != "new":
        return False
    return True


def _matches_fail_rule(finding, rule):
    rule = str(rule).strip()
    if not rule:
        return False
    tokens = rule.split()
    severity = tokens[0]
    status = tokens[1] if len(tokens) > 1 else None
    if severity not in SEVERITY_ORDER:
        return False
    if SEVERITY_ORDER.get(finding.severity, -1) < SEVERITY_ORDER[severity]:
        return False
    if status and finding.status != status:
        return False
    return True


def _matching_suppression(finding, suppressions):
    expired = []
    for suppression in suppressions:
        if not isinstance(suppression, dict):
            continue
        if not _suppression_matches(finding, suppression):
            continue
        expires = suppression.get("expires")
        if expires:
            try:
                if date.fromisoformat(str(expires)) < date.today():
                    expired.append(
                        {
                            "fingerprint": suppression.get("fingerprint"),
                            "reason": suppression.get("reason"),
                            "expires": expires,
                        }
                    )
                    continue
            except ValueError:
                expired.append({"reason": "invalid suppression expiration", "expires": expires})
                continue
        return suppression, expired
    return None, expired


def _suppression_matches(finding, suppression):
    checks = {
        "fingerprint": finding_fingerprint(finding),
        "scanner": str(getattr(finding, "scanner", "") or ""),
        "category": str(getattr(finding, "category", "") or ""),
        "title": str(getattr(finding, "title", "") or ""),
    }
    criteria = 0
    for key, actual in checks.items():
        expected = suppression.get(key)
        if expected is None:
            continue
        criteria += 1
        if str(expected).lower() != actual.lower():
            return False
    return criteria > 0


def _violation(finding, rule: str, rule_type: str) -> dict[str, Any]:
    return {
        "rule": rule,
        "rule_type": rule_type,
        "fingerprint": finding_fingerprint(finding),
        "title": finding.title,
        "severity": finding.severity,
        "status": finding.status,
        "confidence": finding.confidence,
        "scanner": finding.scanner,
        "category": finding.category,
        "retest_status": finding.retest_status,
        "url": finding.url,
    }


def _ignored(finding, ignore):
    values = {
        getattr(finding, "scanner", ""),
        getattr(finding, "cwe_id", ""),
        getattr(finding, "title", ""),
        finding_fingerprint(finding),
    }
    normalized = {str(value).lower() for value in values if value}
    return any(str(item).lower() in normalized for item in ignore)


def _strings(value) -> list[str]:
    if not value:
        return []
    if isinstance(value, str):
        value = [value]
    return [str(item).lower() for item in value]
