"""
CVSS-like risk scoring.

This is not a formal CVSS calculator. It is a deterministic prioritization
score tuned for WebTester evidence quality, exploitability, and business impact.
"""


SEVERITY_BASE = {
    "Critical": 9.0,
    "High": 7.2,
    "Medium": 5.0,
    "Low": 2.8,
    "Info": 0.0,
}

CONFIDENCE_WEIGHT = {
    "High": 0.5,
    "Medium": 0.0,
    "Low": -0.8,
}

SENSITIVITY_WEIGHT = {
    "critical": 0.8,
    "high": 0.5,
    "medium": 0.2,
    "low": 0.0,
}

BUSINESS_WEIGHT = {
    "critical": 0.6,
    "high": 0.4,
    "medium": 0.2,
    "low": 0.0,
}


def score_finding(finding):
    score = SEVERITY_BASE.get(getattr(finding, "severity", "Info"), 0.0)
    score += CONFIDENCE_WEIGHT.get(getattr(finding, "confidence", "Medium"), 0.0)

    if getattr(finding, "status", "") == "confirmed":
        score += 0.4
    elif getattr(finding, "status", "") == "suspected":
        score -= 0.5
    elif getattr(finding, "status", "") in {"informational", "false_positive_suppressed"}:
        score = min(score, 1.0)

    if not getattr(finding, "authenticated", False):
        score += 0.3
    if getattr(finding, "manual_verification_required", False):
        score -= 0.3

    metadata = getattr(finding, "metadata", {}) or {}
    score += SENSITIVITY_WEIGHT.get(str(metadata.get("data_sensitivity", "")).lower(), 0.0)
    score += BUSINESS_WEIGHT.get(str(metadata.get("business_criticality", "")).lower(), 0.0)

    if getattr(finding, "response_type", "") == "json_api":
        score += 0.2
    if getattr(finding, "false_positive_risk", "") == "High":
        score -= 0.5

    return round(max(0.0, min(10.0, score)), 1)


def severity_from_score(score):
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score > 0.0:
        return "Low"
    return "Info"
