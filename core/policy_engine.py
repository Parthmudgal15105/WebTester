"""
Scanner policy evaluation for CI/CD.
"""


SEVERITY_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}


def evaluate_policy(findings, policy=None, fail_on=None):
    policy = policy or {}
    fail_rules = list(fail_on or []) or list(policy.get("fail_on") or [])
    ignore = set(policy.get("ignore") or [])
    violations = []

    for finding in findings or []:
        if _ignored(finding, ignore):
            continue
        for rule in fail_rules:
            if _matches_fail_rule(finding, rule):
                violations.append({
                    "rule": rule,
                    "title": finding.title,
                    "severity": finding.severity,
                    "status": finding.status,
                    "confidence": finding.confidence,
                    "url": finding.url,
                })
                break

    return {
        "failed": bool(violations),
        "violations": violations,
        "rules": fail_rules,
    }


def parse_fail_on(value):
    if not value:
        return []
    if isinstance(value, list):
        return value
    return [part.strip() for part in str(value).split(",") if part.strip()]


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


def _ignored(finding, ignore):
    values = {
        getattr(finding, "scanner", ""),
        getattr(finding, "cwe_id", ""),
        getattr(finding, "title", ""),
        (getattr(finding, "metadata", {}) or {}).get("fingerprint", ""),
    }
    normalized = {str(value).lower() for value in values if value}
    return any(str(item).lower() in normalized for item in ignore)
