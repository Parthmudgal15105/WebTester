"""
Scanner: Rate Limiting

This scanner uses a capped, low-rate probe. Lack of 429 after a small sample is
reported as suspected, not confirmed exploitation.
"""

import time

from core.finding import Finding
from core.scanner_registry import scanner_metadata
from core.utils import join_url


SCANNER_METADATA = scanner_metadata("rate_limit")

SENSITIVE_ENDPOINT_HINTS = ("login", "auth", "otp", "password", "reset", "contact", "signin", "signup")


def scan_rate_limit(
    client,
    base_url,
    endpoints,
    rate_limit_attempts=20,
    safe_delay_seconds=0.2,
    max_requests_per_endpoint=25,
):
    findings = []
    attempts = max(1, min(int(rate_limit_attempts), int(max_requests_per_endpoint)))
    safe_delay_seconds = max(0, float(safe_delay_seconds))

    for endpoint in endpoints:
        url = join_url(base_url, endpoint)
        sensitive = _is_sensitive_endpoint(endpoint)

        post_result = _probe(client, "POST", url, attempts, safe_delay_seconds)
        if post_result["throttled"]:
            findings.append(_rate_limit_active_finding("POST", endpoint, url, post_result))
        elif len(post_result["status_codes"]) >= attempts:
            severity = "Medium" if sensitive and attempts >= 20 else "Info"
            findings.append(
                Finding(
                    title=f"Rate limiting not observed on POST {endpoint}",
                    severity=severity,
                    category="Rate Limiting",
                    description=f"Sent {attempts} low-rate POST requests without a 429 response.",
                    evidence=f"Status codes: {post_result['status_codes']}\nAttempts: {attempts}\nSensitive endpoint: {sensitive}",
                    recommendation="Add rate limiting to sensitive endpoints such as login, OTP, password reset, and contact forms.",
                    url=url,
                    confidence="Medium" if severity == "Medium" else "Low",
                    status="suspected" if severity == "Medium" else "informational",
                    manual_verification_required=severity == "Medium",
                    false_positive_risk="Medium",
                    cwe_id="CWE-770" if severity == "Medium" else None,
                    owasp_category="A04:2021 Insecure Design" if severity == "Medium" else None,
                )
            )

        get_attempts = min(attempts, 10)
        get_result = _probe(client, "GET", url, get_attempts, safe_delay_seconds)
        if get_result["throttled"]:
            findings.append(_rate_limit_active_finding("GET", endpoint, url, get_result))
        elif len(get_result["status_codes"]) >= get_attempts and sensitive:
            findings.append(
                Finding(
                    title=f"Rate limiting not observed on GET {endpoint}",
                    severity="Low",
                    category="Rate Limiting",
                    description=f"Sent {get_attempts} low-rate GET requests without a 429 response.",
                    evidence=f"Status codes: {get_result['status_codes']}\nAttempts: {get_attempts}",
                    recommendation="Consider endpoint-level or global rate limits based on risk and traffic profile.",
                    url=url,
                    confidence="Low",
                    status="informational",
                    false_positive_risk="Medium",
                    cwe_id="CWE-770",
                )
            )

    return findings


def _probe(client, method, url, attempts, safe_delay_seconds):
    status_codes = []
    throttled = False

    for _ in range(attempts):
        kwargs = {}
        if method == "POST":
            kwargs["json"] = {
                "email": "ratelimit-test@example.com",
                "password": "TestOnly123!",
            }
        res = client.request(method, url, **kwargs)
        if not res:
            continue
        status_codes.append(res.status_code)
        if res.status_code == 429:
            throttled = True
            break
        if safe_delay_seconds:
            time.sleep(safe_delay_seconds)

    return {"status_codes": status_codes, "throttled": throttled}


def _rate_limit_active_finding(method, endpoint, url, result):
    return Finding(
        title=f"Rate limiting active on {method} {endpoint}",
        severity="Info",
        category="Rate Limiting",
        description="Rate limiting was observed.",
        evidence=f"Got 429 after {len(result['status_codes'])} requests\nStatus codes: {result['status_codes']}",
        recommendation="Ensure limits are tuned for endpoint sensitivity and user experience.",
        url=url,
        confidence="High",
        status="informational",
        false_positive_risk="Low",
    )


def _is_sensitive_endpoint(endpoint):
    endpoint_lower = endpoint.lower()
    return any(hint in endpoint_lower for hint in SENSITIVE_ENDPOINT_HINTS)
