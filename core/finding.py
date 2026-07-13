"""
Finding model and final report validation gates.
"""

from dataclasses import dataclass, asdict, field
from datetime import datetime
import re
from typing import Any, Dict, List, Optional

from core.response_classifier import ResponseType, is_html_fallback_type


SEVERITY_ORDER = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Low": 3,
    "Info": 4,
}

ALLOWED_STATUSES = {
    "confirmed",
    "suspected",
    "informational",
    "false_positive_suppressed",
}

ALLOWED_CONFIDENCES = {"High", "Medium", "Low"}


@dataclass
class Finding:
    title: str
    severity: str
    category: str
    description: str
    evidence: str
    recommendation: str
    url: Optional[str] = None
    confidence: str = "Medium"
    status: str = "suspected"
    verified: bool = False
    response_type: Optional[str] = None
    manual_verification_required: bool = False
    false_positive_risk: str = "Medium"
    cwe_id: Optional[str] = None
    owasp_category: Optional[str] = None
    owasp_top10: Optional[str] = None
    owasp_api: Optional[str] = None
    owasp_llm: Optional[str] = None
    asvs_control: Optional[str] = None
    risk_category: Optional[str] = None
    scanner: Optional[str] = None
    safe_check: bool = True
    auth_profile: str = "anonymous"
    authenticated: bool = False
    cvss_score: float = 0.0
    fix_owner: Optional[str] = None
    fix_deadline: Optional[str] = None
    workflow_status: str = "open"
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    retest_status: str = "not_retested"
    impact: Optional[str] = None
    request_sample: Optional[str] = None
    response_sample: Optional[str] = None
    evidence_screenshots: List[str] = field(default_factory=list)
    verification_steps: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=lambda: datetime.utcnow().isoformat())
    metasploit_matches: List[Dict[str, Any]] = field(default_factory=list)
    metasploit_mapping: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self):
        return asdict(self)

    def severity_rank(self):
        return SEVERITY_ORDER.get(self.severity, 99)

    def __repr__(self):
        return f"[{self.severity}] {self.title}"


def validate_finding(finding):
    """
    Apply final severity/status gates before reporting.

    The gate is intentionally conservative: Critical requires confirmed,
    high-confidence evidence, and HTML fallbacks are not allowed to become
    auth/API/exposure vulnerabilities.
    """
    if finding.confidence not in ALLOWED_CONFIDENCES:
        finding.confidence = "Low"

    if finding.status not in ALLOWED_STATUSES:
        finding.status = "suspected"

    evidence = (finding.evidence or "").strip()
    evidence_lower = evidence.lower()
    status_only = _is_status_only_evidence(evidence_lower)
    category_lower = (finding.category or "").lower()
    title_lower = (finding.title or "").lower()
    response_type = finding.response_type

    if finding.status == "false_positive_suppressed":
        finding.severity = "Info"
        finding.confidence = finding.confidence if finding.confidence in ALLOWED_CONFIDENCES else "High"
        finding.manual_verification_required = False
        return _apply_verified_state(finding)

    if status_only and finding.status == "confirmed":
        finding.status = "suspected"
        finding.manual_verification_required = True
        finding.false_positive_risk = "High"
        finding.confidence = "Low"

    if finding.severity == "Critical":
        if finding.status != "confirmed" or finding.confidence != "High" or status_only:
            finding.severity = "High" if not status_only else "Medium"
            finding.status = "suspected"
            finding.manual_verification_required = True
            finding.false_positive_risk = "High" if status_only else finding.false_positive_risk

    if finding.severity == "High" and status_only:
        finding.severity = "Medium"
        finding.status = "suspected"
        finding.manual_verification_required = True
        finding.false_positive_risk = "High"

    admin_login_observation = response_type == ResponseType.LOGIN_PAGE and "admin interface" in title_lower
    confirming_html_evidence = any(
        marker in evidence_lower
        for marker in (
            "matched file signature",
            "swagger ui",
            "actual api documentation",
            "valid openapi",
            "graphql-specific",
            "admin-specific",
            "debug markers",
        )
    )

    # Only apply HTML-fallback suppression to scanners that check API/auth endpoints,
    # not to header/cookie/CORS/JS checks that parse the HTML response directly.
    if is_html_fallback_type(response_type) and not admin_login_observation and not confirming_html_evidence:
        if _is_api_endpoint_finding(category_lower, title_lower):
            finding.severity = "Info"
            finding.status = "false_positive_suppressed"
            finding.confidence = "High"
            finding.manual_verification_required = False
            finding.false_positive_risk = "High"
        elif finding.severity in {"Critical", "High"} and _is_api_endpoint_finding(category_lower, title_lower):
            finding.severity = "Info"
            finding.status = "informational"
            finding.manual_verification_required = False
            finding.false_positive_risk = "High"

    if _is_auth_or_api_finding(category_lower, title_lower) and response_type == ResponseType.HTML_PAGE:
        finding.severity = "Info"
        finding.status = "false_positive_suppressed"
        finding.confidence = "High"
        finding.manual_verification_required = False
        finding.false_positive_risk = "High"

    if _is_exposure_finding(category_lower, title_lower):
        has_file_signature = (
            "matched file signature" in evidence_lower
            or "valid package json" in evidence_lower
            or "valid openapi" in evidence_lower
            or "swagger ui" in evidence_lower
            or "graphql" in evidence_lower
            or "matched indicators" in evidence_lower
            or "zip magic" in evidence_lower
            or "sql indicators" in evidence_lower
            or "directory listing indicators" in evidence_lower
            or finding.status in {"informational", "false_positive_suppressed"}
        )
        if finding.severity in {"Critical", "High"} and not has_file_signature:
            finding.severity = "Info"
            finding.status = "false_positive_suppressed"
            finding.confidence = "High"
            finding.manual_verification_required = False
            finding.false_positive_risk = "High"

    return _apply_verified_state(finding)


def validate_findings(findings):
    return [validate_finding(finding) for finding in findings]


def _is_status_only_evidence(evidence_lower):
    lines = [line.strip() for line in evidence_lower.splitlines() if line.strip()]
    if not lines:
        return False
    status_patterns = (
        r"^(?:http\s*)?status(?:_code)?\s*[:=]\s*\d{3}$",
        r"^http\s+\d{3}$",
        r"^content-type\s*:\s*[^;\s]+(?:;.*)?$",
        r"^response type\s*:\s*[a-z0-9_-]+$",
    )
    return all(any(re.fullmatch(pattern, line) for pattern in status_patterns) for line in lines)


def _is_auth_or_api_finding(category_lower, title_lower):
    # Only suppress findings that are genuinely about API authentication endpoints,
    # not header/CORS/secrets scanners that happen to mention "auth" in their title.
    return ("authentication" in category_lower and "api" in category_lower) or (
        "auth" in title_lower and "api" in title_lower
    )


def _is_api_endpoint_finding(category_lower, title_lower):
    """Returns True only for findings from scanners that probe API endpoints."""
    return (
        ("authentication" in category_lower and "api" in category_lower)
        or "api exposure" in category_lower
        or "api discovery" in category_lower
    )


def _is_exposure_finding(category_lower, title_lower):
    # Only apply file-signature gating to actual file exposure findings,
    # not to JS secrets or general info disclosure from headers.
    return (
        "file exposure" in category_lower
        or "backup exposure" in category_lower
        or "exposed files" in category_lower
        or "file exposed" in title_lower
    )


def _apply_verified_state(finding):
    from core.evidence_capture import enrich_finding_evidence
    from core.owasp_mapping import apply_mapping
    from core.risk_engine import score_finding

    finding.verified = finding.status == "confirmed"
    apply_mapping(finding)
    enrich_finding_evidence(finding)
    finding.cvss_score = score_finding(finding)
    return finding


def _default_cvss_like_score(finding):
    scores = {
        "Critical": 9.1,
        "High": 7.5,
        "Medium": 5.3,
        "Low": 3.1,
        "Info": 0.0,
    }
    score = scores.get(finding.severity, 0.0)
    if finding.status != "confirmed" and finding.severity in {"Critical", "High", "Medium"}:
        score = max(0.0, score - 1.0)
    if finding.confidence == "Low":
        score = max(0.0, score - 0.7)
    return round(score, 1)
