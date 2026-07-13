"""
Scanner: CSRF Context Checks
"""

from core.finding import Finding
from core.response_classifier import ResponseType, classify_response
from core.scanner_registry import scanner_metadata
from core.utils import join_url


SCANNER_METADATA = scanner_metadata("csrf")


def scan_csrf(client, base_url, endpoints=None, baseline_404=None):
    findings = []
    if not getattr(client, "auth_cookies", None):
        if _has_bearer_auth(client):
            return [
                Finding(
                    title="CSRF risk lower with bearer-token-only auth",
                    severity="Info",
                    category="CSRF",
                    description="The selected auth profile uses bearer/header credentials without cookies.",
                    evidence="No auth cookies were configured for this profile.",
                    recommendation="Continue avoiding ambient cookie credentials for state-changing API requests where practical.",
                    confidence="High",
                    status="informational",
                    response_type="not_applicable",
                    false_positive_risk="Low",
                    cwe_id="CWE-352",
                )
            ]
        return findings

    root = client.request("GET", base_url)
    if root:
        findings.extend(_cookie_samesite_findings(root, base_url))

    if not getattr(client, "allow_state_changing_requests", False):
        findings.append(
            Finding(
                title="CSRF state-changing probes skipped by safe mode",
                severity="Info",
                category="CSRF",
                description="Cookie-based auth is configured, but state-changing CSRF probes were not run.",
                evidence="Set --allow-state-changing-requests and configure csrf.state_changing_endpoints to run active CSRF checks.",
                recommendation="Run active CSRF checks only in an authorized test environment with disposable data.",
                confidence="High",
                status="informational",
                response_type="not_run",
                false_positive_risk="Low",
                cwe_id="CWE-352",
            )
        )
        return findings

    for endpoint in endpoints or []:
        url = join_url(base_url, endpoint)
        res = client.request(
            "POST",
            url,
            json={"webtester_csrf_probe": True},
            headers={"Accept": "application/json", "Origin": "https://csrf-probe.invalid"},
        )
        if not res:
            continue
        classification = classify_response(res, baseline_404)
        if res.status_code in (200, 201, 202, 204) and classification["type"] not in {
            ResponseType.UNAUTHORIZED,
            ResponseType.FORBIDDEN,
        }:
            findings.append(
                Finding(
                    title=f"State-changing endpoint accepted cookie request without CSRF token: {endpoint}",
                    severity="High",
                    category="CSRF",
                    description="A cookie-authenticated state-changing request was accepted without an explicit CSRF token.",
                    evidence=f"Status: {res.status_code}\nResponse Type: {classification['type']}\nOrigin sent: https://csrf-probe.invalid",
                    recommendation="Require CSRF tokens or strict Origin/Referer validation for cookie-authenticated state-changing requests.",
                    url=url,
                    confidence="Medium",
                    status="suspected",
                    response_type=classification["type"],
                    manual_verification_required=True,
                    false_positive_risk="Medium",
                    cwe_id="CWE-352",
                    owasp_category="A01:2021 Broken Access Control",
                )
            )
    return findings


def _cookie_samesite_findings(response, base_url):
    findings = []
    raw_headers = []
    headers = getattr(response, "headers", {}) or {}
    if hasattr(headers, "get_all"):
        raw_headers = headers.get_all("Set-Cookie") or []
    value = headers.get("Set-Cookie")
    if value:
        raw_headers.append(value)

    for cookie in raw_headers:
        lower = cookie.lower()
        if "samesite=" not in lower:
            findings.append(
                Finding(
                    title="Auth cookie missing SameSite attribute",
                    severity="Medium",
                    category="CSRF",
                    description="A Set-Cookie header did not include SameSite.",
                    evidence="Set-Cookie: [REDACTED]",
                    recommendation="Set SameSite=Lax or Strict on auth cookies unless cross-site usage is explicitly required.",
                    url=base_url,
                    confidence="Medium",
                    status="suspected",
                    response_type="headers",
                    false_positive_risk="Medium",
                    cwe_id="CWE-352",
                )
            )
    return findings


def _has_bearer_auth(client):
    headers = getattr(client, "auth_headers", {}) or {}
    return any(str(value).lower().startswith("bearer ") for value in headers.values())
