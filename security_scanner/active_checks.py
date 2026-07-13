from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlparse

from core.http_client import HttpClient
from .frontend_checks import classify_api_route
from .models import ObservedFinding


# SAFE-ACTIVE: this module uses HEAD, OPTIONS, and bounded GET requests only.
# LAB-ONLY exploit reproduction is intentionally not implemented.


@dataclass
class SafeHttpResult:
    route: str
    method: str
    status_code: int | None
    headers: dict[str, str]
    error: str = ""


class SafeHttpClient(HttpClient):
    """Compatibility adapter over the canonical hardened transport."""

    def __init__(
        self,
        timeout: float = 8.0,
        verify_ssl: bool = True,
        user_agent: str = "WebTester-SafeScanner/2.1",
        allowed_hosts=None,
        allow_private_targets: bool = False,
    ):
        super().__init__(
            timeout=timeout,
            delay_seconds=0.2,
            verify_ssl=verify_ssl,
            user_agent=user_agent,
            allowed_hosts=allowed_hosts,
            allow_private_targets=allow_private_targets,
        )

    def request(self, method: str, url: str) -> SafeHttpResult:
        method = method.upper()
        if method not in {"HEAD", "OPTIONS", "GET"}:
            return SafeHttpResult(
                route=url, method=method, status_code=None, headers={}, error="method blocked by safe scanner"
            )
        response = super().request(method, url, allow_redirects=False)
        if response is None:
            return SafeHttpResult(
                route=url, method=method, status_code=None, headers={}, error="request blocked or failed"
            )
        return SafeHttpResult(
            route=url, method=method, status_code=response.status_code, headers=dict(response.headers)
        )


def run_safe_api_checks(
    base_url: str,
    routes: list[str],
    client: Any | None = None,
    known_sensitive_routes: set[str] | None = None,
) -> list[ObservedFinding]:
    if not base_url or not routes:
        return []
    client = client or SafeHttpClient(allowed_hosts=[urlparse(base_url).hostname or ""])
    known_sensitive_routes = known_sensitive_routes or set()
    findings: list[ObservedFinding] = []

    for route in sorted(set(routes)):
        if "{" in route or ":" in route:
            continue
        url = urljoin(base_url.rstrip("/") + "/", route.lstrip("/"))
        options = _request(client, "OPTIONS", url)
        head = _request(client, "HEAD", url)
        get = None
        route_risk = classify_api_route(route)

        # SAFE-ACTIVE: GET is only used for route-level authorization indicators
        # on known sensitive read endpoints. No fuzzing or payloads are sent.
        if route in known_sensitive_routes or route_risk in {"file_download_view", "credential_or_result_handling"}:
            get = _request(client, "GET", url)

        findings.extend(_cors_findings(route, options))
        findings.extend(_security_header_findings(route, head))
        findings.extend(_auth_cache_findings(route, route_risk, head, get))
        findings.extend(_method_findings(route, options))

    return findings


def upload_download_checklist(routes: list[str]) -> list[ObservedFinding]:
    findings = []
    for route in sorted(set(routes)):
        route_risk = classify_api_route(route)
        if route_risk not in {"write_upload", "file_download_view"}:
            continue
        findings.append(
            ObservedFinding(
                finding_id=f"upload-download-checklist-{_slug(route)}",
                title=f"Safe validation checklist for {route}",
                attack_class="unsafe_file_upload" if route_risk == "write_upload" else "idor_bola",
                observed_evidence=f"Route `{route}` requires owned-object safe validation only.",
                source="safe_active_plan",
                severity="Medium",
                confidence="Medium",
                evidence_strength="inferred",
                proof_level="P1",
                impact=["file_disclosure", "data_exposure"],
                missing_controls=[
                    "signed URL expiry",
                    "file size limits",
                    "MIME and magic-byte validation",
                    "object key unpredictability",
                    "private object authorization",
                ],
                remediation=(
                    "Validate only with owned test objects. Confirm signed URLs expire quickly, uploaded files remain private, "
                    "and view/download routes enforce object-level authorization."
                ),
                owner="backend",
                priority="P2",
                metadata={
                    "route": route,
                    "safe_validation": [
                        "Use an owned test account and owned test object only.",
                        "Request an upload/download URL and record expiry duration without printing the signed URL.",
                        "Verify HEAD/GET after expiry returns 401/403/404.",
                        "Verify a second owned test user cannot access the first user's object.",
                    ],
                    "prohibited": [
                        "Do not test other users' objects.",
                        "Do not upload malware, web shells, or destructive files.",
                        "Do not brute-force object keys.",
                    ],
                },
            )
        )
    return findings


def sentry_scrubbing_checklist() -> ObservedFinding:
    return ObservedFinding(
        finding_id="sentry-scrubbing-checklist",
        title="Sentry/logging sensitive-field scrubbing checklist",
        attack_class="sensitive_logging_leakage",
        observed_evidence=(
            "Verify Authorization, apikey, cookie, password, captcha, session_id, enrollment, and result data are scrubbed."
        ),
        source="safe_active_plan",
        severity="Medium",
        confidence="Medium",
        evidence_strength="inferred",
        proof_level="P1",
        impact=["data_exposure"],
        missing_controls=["Sentry beforeSend scrubbers", "replay masking", "header denylist"],
        remediation="Add denylist scrubbers before event submission and verify with synthetic non-secret marker values.",
        owner="frontend",
        priority="P2",
    )


def auth_rate_limit_checklist(routes: list[str]) -> list[ObservedFinding]:
    targets = [route for route in sorted(set(routes)) if classify_api_route(route) == "credential_or_result_handling"]
    findings = []
    for route in targets:
        findings.append(
            ObservedFinding(
                finding_id=f"auth-rate-limit-checklist-{_slug(route)}",
                title=f"Auth/rate-limit safe validation checklist for {route}",
                attack_class="bruteforce_rate_limit",
                observed_evidence=f"Route `{route}` appears login/result/CAPTCHA/session-related.",
                source="safe_active_plan",
                severity="Medium",
                confidence="Medium",
                evidence_strength="inferred",
                proof_level="P1",
                impact=["account_takeover", "data_exposure"],
                missing_controls=["rate limits", "CAPTCHA/session replay protection", "generic errors"],
                remediation="Verify with a small, bounded number of owned-account attempts that rate limits, generic errors, and CAPTCHA/session binding are enforced.",
                owner="backend",
                priority="P2",
            )
        )
    return findings


def _request(client: Any, method: str, url: str) -> SafeHttpResult:
    if isinstance(client, SafeHttpClient):
        return client.request(method, url)
    try:
        response = client.request(method, url)
        if response is None:
            return SafeHttpResult(url, method, None, {}, "no response")
        return SafeHttpResult(
            url, method, getattr(response, "status_code", None), dict(getattr(response, "headers", {}) or {})
        )
    except Exception as exc:
        return SafeHttpResult(url, method, None, {}, f"{type(exc).__name__}: {exc}")


def _cors_findings(route: str, result: SafeHttpResult) -> list[ObservedFinding]:
    headers = _lower_headers(result.headers)
    origin = headers.get("access-control-allow-origin", "")
    credentials = headers.get("access-control-allow-credentials", "")
    if origin == "*" and credentials.lower() == "true":
        return [
            ObservedFinding(
                finding_id=f"cors-wildcard-credentials-{_slug(route)}",
                title="Dangerous CORS policy advertised",
                attack_class="excessive_cors",
                observed_evidence=f"{route}: Access-Control-Allow-Origin=* with credentials=true",
                source="safe_http",
                severity="High",
                confidence="High",
                evidence_strength="response_header",
                proof_level="P1",
                impact=["data_exposure"],
                missing_controls=["exact allowed origins", "credentialed CORS restrictions"],
                remediation="Use exact trusted origins and do not combine wildcard origins with credentialed requests.",
                owner="backend",
                priority="P1",
                metadata={"route": route},
            )
        ]
    return []


def _security_header_findings(route: str, result: SafeHttpResult) -> list[ObservedFinding]:
    headers = _lower_headers(result.headers)
    findings = []
    if result.status_code and result.status_code < 500:
        missing = [name for name in ("x-content-type-options", "content-security-policy") if name not in headers]
        if missing:
            findings.append(
                ObservedFinding(
                    finding_id=f"missing-security-headers-{_slug(route)}",
                    title="Security headers missing on API route",
                    attack_class="api_surface",
                    observed_evidence=f"{route}: missing {', '.join(missing)}",
                    source="safe_http",
                    severity="Low",
                    confidence="Medium",
                    evidence_strength="response_header",
                    proof_level="P1",
                    impact=["data_exposure"],
                    missing_controls=missing,
                    remediation="Set baseline security headers consistently on API responses.",
                    owner="backend",
                    priority="P3",
                    metadata={"route": route},
                )
            )
    return findings


def _auth_cache_findings(
    route: str, route_risk: str, head: SafeHttpResult, get: SafeHttpResult | None
) -> list[ObservedFinding]:
    findings = []
    response = get or head
    status = response.status_code
    headers = _lower_headers(response.headers)
    sensitive = route_risk in {"file_download_view", "credential_or_result_handling", "write_upload"}
    if sensitive and status is not None and 200 <= status < 300:
        findings.append(
            ObservedFinding(
                finding_id=f"public-sensitive-route-{_slug(route)}",
                title="Known-sensitive route appears publicly accessible",
                attack_class="idor_bola" if route_risk == "file_download_view" else "auth_session_weakness",
                observed_evidence=f"{route}: anonymous {response.method} returned HTTP {status}",
                source="safe_http",
                severity="High",
                confidence="Medium",
                evidence_strength="safe_active",
                proof_level="P1",
                impact=["data_exposure", "file_disclosure"]
                if route_risk == "file_download_view"
                else ["data_exposure", "account_takeover"],
                missing_controls=["auth-required check", "object-level authorization"],
                remediation="Require authentication and object-level authorization before returning sensitive data.",
                owner="backend",
                priority="P1",
                metadata={"route": route, "status_code": status},
            )
        )
    if sensitive:
        cache_control = headers.get("cache-control", "")
        if (
            status is not None
            and status < 500
            and not re.search(r"\b(no-store|private)\b", cache_control, re.IGNORECASE)
        ):
            findings.append(
                ObservedFinding(
                    finding_id=f"sensitive-route-cache-control-{_slug(route)}",
                    title="Sensitive route lacks strict cache-control indicators",
                    attack_class="sensitive_data_exposure",
                    observed_evidence=f"{route}: Cache-Control={cache_control or '<missing>'}",
                    source="safe_http",
                    severity="Medium",
                    confidence="Medium",
                    evidence_strength="response_header",
                    proof_level="P1",
                    impact=["data_exposure"],
                    missing_controls=["Cache-Control: no-store/private"],
                    remediation="Return Cache-Control: no-store for private result, credential, upload, view, and download responses.",
                    owner="backend",
                    priority="P2",
                    metadata={"route": route},
                )
            )
    return findings


def _method_findings(route: str, result: SafeHttpResult) -> list[ObservedFinding]:
    headers = _lower_headers(result.headers)
    methods = ",".join([headers.get("allow", ""), headers.get("access-control-allow-methods", "")]).upper()
    if any(method in methods for method in ("PUT", "DELETE", "PATCH")):
        return [
            ObservedFinding(
                finding_id=f"risky-methods-{_slug(route)}",
                title="Risky HTTP methods advertised",
                attack_class="api_surface",
                observed_evidence=f"{route}: advertised methods include {methods}",
                source="safe_http",
                severity="Medium",
                confidence="Medium",
                evidence_strength="response_header",
                proof_level="P1",
                impact=["data_exposure"],
                missing_controls=["method allowlist"],
                remediation="Only advertise and accept methods required by the route; enforce auth on state-changing methods.",
                owner="backend",
                priority="P2",
                metadata={"route": route, "methods": methods},
            )
        ]
    return []


def _lower_headers(headers: dict[str, str]) -> dict[str, str]:
    return {str(key).lower(): str(value) for key, value in (headers or {}).items()}


def _slug(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "-", value).strip("-").lower()[:80] or "route"
