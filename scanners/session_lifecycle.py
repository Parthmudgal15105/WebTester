"""
Scanner: Token and Session Lifecycle Checks
"""

import base64
import json
import time

import jwt

from core.finding import Finding
from core.response_classifier import ResponseType, classify_response
from core.scanner_registry import scanner_metadata
from core.utils import join_url


SCANNER_METADATA = scanner_metadata("session_lifecycle")


def scan_session_lifecycle(
    client, base_url, verify_endpoint="", token="", max_jwt_lifetime_seconds=86400, baseline_404=None
):
    findings = []
    token = token or _bearer_token(client)
    if token:
        findings.extend(_local_jwt_lifecycle(token, max_jwt_lifetime_seconds))
        if verify_endpoint:
            findings.extend(_network_token_rejection_checks(client, base_url, verify_endpoint, token, baseline_404))
    else:
        findings.append(
            Finding(
                title="Session lifecycle checks need a bearer token for active token tests",
                severity="Info",
                category="Session Management",
                description="No bearer token was available for JWT lifecycle checks.",
                evidence="Configured auth headers did not include Authorization: Bearer ...",
                recommendation="Provide a test bearer token to check expiry, modified-token rejection, and alg=none rejection.",
                confidence="High",
                status="informational",
                response_type="not_run",
                false_positive_risk="Low",
                cwe_id="CWE-613",
            )
        )
    findings.append(_lifecycle_workflow_template())
    return findings


def _local_jwt_lifecycle(token, max_lifetime):
    findings = []
    try:
        header = jwt.get_unverified_header(token)
        payload = jwt.decode(token, options={"verify_signature": False})
    except Exception as exc:
        return [
            Finding(
                title="Bearer token is not a decodable JWT",
                severity="Info",
                category="Session Management",
                description="JWT lifecycle checks were skipped because the bearer token is opaque or malformed.",
                evidence=str(exc)[:200],
                recommendation="Use server-side session lifecycle tests for opaque tokens.",
                confidence="High",
                status="informational",
                response_type="not_run",
                false_positive_risk="Low",
                cwe_id="CWE-613",
            )
        ]

    exp = payload.get("exp")
    iat = payload.get("iat")
    now = int(time.time())
    if not exp:
        findings.append(
            Finding(
                title="JWT missing expiry claim",
                severity="High",
                category="Session Management",
                description="The JWT does not include an exp claim.",
                evidence=f"JWT header alg: {header.get('alg')}; payload keys: {sorted(payload.keys())}",
                recommendation="Issue short-lived access tokens with exp and enforce expiry server-side.",
                confidence="High",
                status="confirmed",
                response_type="jwt",
                false_positive_risk="Low",
                cwe_id="CWE-613",
            )
        )
    elif iat and int(exp) - int(iat) > max_lifetime:
        findings.append(
            Finding(
                title="JWT lifetime appears too long",
                severity="Medium",
                category="Session Management",
                description="The JWT exp-iat lifetime exceeds the configured maximum.",
                evidence=f"Lifetime seconds: {int(exp) - int(iat)}; configured max: {max_lifetime}",
                recommendation="Use short-lived access tokens and rotate refresh tokens.",
                confidence="High",
                status="confirmed",
                response_type="jwt",
                false_positive_risk="Low",
                cwe_id="CWE-613",
            )
        )
    elif exp and int(exp) < now:
        findings.append(
            Finding(
                title="Configured JWT is expired",
                severity="Info",
                category="Session Management",
                description="The provided token is already expired, so authenticated scan results may be unreliable.",
                evidence=f"exp: {exp}; now: {now}",
                recommendation="Refresh credentials before running authenticated scans.",
                confidence="High",
                status="informational",
                response_type="jwt",
                false_positive_risk="Low",
                cwe_id="CWE-613",
            )
        )
    return findings


def _network_token_rejection_checks(client, base_url, verify_endpoint, token, baseline_404):
    findings = []
    checks = {
        "modified token": _modified_jwt(token),
        "alg=none token": _alg_none_jwt(token),
    }
    for name, test_token in checks.items():
        if not test_token:
            continue
        url = join_url(base_url, verify_endpoint)
        res = client.request(
            "GET", url, headers={"Accept": "application/json", "Authorization": f"Bearer {test_token}"}, use_auth=False
        )
        if not res:
            continue
        classification = classify_response(res, baseline_404)
        if res.status_code == 200 and classification["type"] == ResponseType.JSON_API:
            findings.append(
                Finding(
                    title=f"Session endpoint accepted {name}",
                    severity="Critical" if name == "alg=none token" else "High",
                    category="Session Management",
                    description=f"The auth verification endpoint returned JSON API data for a {name}.",
                    evidence=f"Status: {res.status_code}\nResponse Type: {classification['type']}",
                    recommendation="Validate token signature, algorithm, expiry, issuer, and audience on every request.",
                    url=url,
                    confidence="High",
                    status="confirmed",
                    response_type=classification["type"],
                    false_positive_risk="Low",
                    cwe_id="CWE-287",
                    owasp_category="API2:2023 Broken Authentication",
                )
            )
    return findings


def _bearer_token(client):
    for value in (getattr(client, "auth_headers", {}) or {}).values():
        value = str(value)
        if value.lower().startswith("bearer "):
            return value.split(None, 1)[1]
    return ""


def _modified_jwt(token):
    parts = token.split(".")
    if len(parts) != 3:
        return ""
    payload = _decode_segment(parts[1])
    if not isinstance(payload, dict):
        return ""
    payload["webtester_modified"] = True
    parts[1] = _encode_segment(payload)
    return ".".join(parts)


def _alg_none_jwt(token):
    parts = token.split(".")
    if len(parts) != 3:
        return ""
    return ".".join([_encode_segment({"alg": "none", "typ": "JWT"}), parts[1], ""])


def _decode_segment(segment):
    padded = segment + "=" * (-len(segment) % 4)
    try:
        return json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
    except Exception:
        return None


def _encode_segment(data):
    raw = json.dumps(data, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _lifecycle_workflow_template():
    return Finding(
        title="Session lifecycle workflow checks",
        severity="Info",
        category="Session Management",
        description="Additional lifecycle checks require application-specific state transitions.",
        evidence=(
            "Recommended workflows: logout invalidates session, refresh token rotation, session fixation prevention, "
            "same token rejected after password change, expired token rejected, repeated refresh token reuse rejected."
        ),
        recommendation="Configure disposable test accounts and capture logout/refresh/password-change endpoints to execute these checks safely.",
        confidence="High",
        status="informational",
        response_type="test_plan",
        false_positive_risk="Low",
        cwe_id="CWE-613",
        owasp_category="API2:2023 Broken Authentication",
    )
