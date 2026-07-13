"""
Scanner: Authentication Endpoints

Authentication findings require JSON API evidence with private/authenticated
data. A 200 HTML app shell, login page, or soft 404 is suppressed as a false
positive.
"""

import json

from core.finding import Finding
from core.response_classifier import ResponseType, classify_response, is_html_fallback_type
from core.scanner_registry import scanner_metadata
from core.utils import join_url


SCANNER_METADATA = scanner_metadata("auth")

PRIVATE_DATA_KEYS = {
    "id",
    "userid",
    "user_id",
    "email",
    "profile",
    "role",
    "roles",
    "permissions",
    "subscription",
    "account",
    "orders",
    "token",
}


def scan_auth(client, base_url, protected_endpoints, baseline_404=None, api_base_confirmed=True):
    findings = []
    suppressed_paths = set()
    fake_token = (
        "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlRlc3QiLCJpYXQiOjE1MTYyMzkwMjJ9."
    )

    tests = [
        (
            "missing auth",
            {},
            "Endpoint accessible without auth",
            "Require authentication middleware on all protected routes.",
            "CWE-306",
        ),
        (
            "fake bearer token",
            {"Authorization": f"Bearer {fake_token}"},
            "Endpoint accepts fake token",
            "Validate JWT signature, expiry, issuer, and audience on every request.",
            "CWE-287",
        ),
        (
            "invalid auth header",
            {"Authorization": "Bearer invalid_123"},
            "Endpoint accepts explicitly invalid auth header",
            "Reject malformed or invalid bearer tokens.",
            "CWE-287",
        ),
        (
            "invalid cookie",
            {"Cookie": "session=invalid_abc"},
            "Endpoint accepts invalid Cookie",
            "Validate session IDs server-side before returning protected data.",
            "CWE-287",
        ),
        (
            "empty auth header",
            {"Authorization": ""},
            "Endpoint accepts empty auth header",
            "Reject requests with missing or empty auth tokens.",
            "CWE-287",
        ),
    ]

    for endpoint in protected_endpoints:
        url = join_url(base_url, endpoint)

        for test_name, headers, title, recommendation, cwe_id in tests:
            request_headers = {"Accept": "application/json"}
            request_headers.update(headers)
            res = client.request("GET", url, headers=request_headers)
            if not res:
                continue

            classification = classify_response(res, baseline_404)
            response_type = classification["type"]

            if response_type in {ResponseType.UNAUTHORIZED, ResponseType.FORBIDDEN} or res.status_code in (401, 403):
                continue

            if res.status_code >= 500:
                findings.append(
                    Finding(
                        title=f"Invalid auth probe causes server error: {endpoint}",
                        severity="Medium",
                        category="Error Handling",
                        description="An authentication probe caused a server error instead of a clean 401/403.",
                        evidence=_evidence(res, classification, f"Auth test: {test_name}"),
                        recommendation="Return 401/403 for invalid credentials and handle token parsing errors safely.",
                        url=url,
                        confidence="Medium",
                        status="suspected",
                        response_type=response_type,
                        manual_verification_required=True,
                        false_positive_risk="Medium",
                        cwe_id="CWE-391",
                    )
                )
                continue

            if res.status_code != 200:
                continue

            if is_html_fallback_type(response_type):
                if endpoint not in suppressed_paths:
                    suppressed_paths.add(endpoint)
                    findings.append(_html_fallback_finding(endpoint, url, classification, api_base_confirmed))
                continue

            if response_type != ResponseType.JSON_API:
                continue

            parsed = _parse_json(res)
            private_keys = _private_data_keys(parsed)

            if private_keys:
                findings.append(
                    Finding(
                        title=f"Authentication bypass confirmed: {endpoint}",
                        severity="Critical",
                        category="Authentication",
                        description=f"Protected endpoint returned private JSON data during {test_name}.",
                        evidence=_evidence(
                            res,
                            classification,
                            f"Auth test: {test_name}; private JSON fields: {', '.join(private_keys)}",
                        ),
                        recommendation=recommendation,
                        url=url,
                        confidence="High",
                        status="confirmed",
                        response_type=response_type,
                        manual_verification_required=False,
                        false_positive_risk="Low",
                        cwe_id=cwe_id,
                        owasp_category="A07:2021 Identification and Authentication Failures",
                        verification_steps=[
                            f"curl -i -H 'Accept: application/json' '{url}'",
                        ],
                    )
                )
            else:
                findings.append(
                    Finding(
                        title=f"200 JSON response from protected endpoint needs review: {endpoint}",
                        severity="Medium",
                        category="Authentication",
                        description=f"Protected endpoint returned JSON during {test_name}, but private data indicators were not present.",
                        evidence=_evidence(
                            res, classification, f"Auth test: {test_name}; no private JSON data indicators found"
                        ),
                        recommendation="Manually confirm whether this endpoint is public. Require auth if it returns user-specific data.",
                        url=url,
                        confidence="Medium",
                        status="suspected",
                        response_type=response_type,
                        manual_verification_required=True,
                        false_positive_risk="Medium",
                        cwe_id="CWE-306",
                        owasp_category="A07:2021 Identification and Authentication Failures",
                    )
                )

    return findings


def scan_role_and_idor(client_by_profile, base_url, second_user_urls=None, admin_endpoints=None, baseline_404=None):
    """Compare normal-user access to second-user and admin JSON API resources."""
    findings: list[Finding] = []
    normal_client = (client_by_profile or {}).get("normal_user_1") or (client_by_profile or {}).get("normal_user")
    if not normal_client:
        return findings

    for path in second_user_urls or []:
        url = join_url(base_url, path)
        finding = _access_control_probe(
            normal_client,
            url,
            baseline_404,
            title="Possible IDOR: normal_user can access second_user resource",
            category="Authorization / IDOR",
            confirmed_severity="High",
            description="A normal user profile received JSON API data for a URL configured as owned by second_user.",
            recommendation="Enforce object-level authorization checks using the authenticated principal, not only object IDs in the URL.",
            cwe_id="CWE-639",
            owasp_category="A01:2021 Broken Access Control",
        )
        if finding:
            findings.append(finding)

    for path in admin_endpoints or []:
        url = join_url(base_url, path)
        finding = _access_control_probe(
            normal_client,
            url,
            baseline_404,
            title="Possible privilege escalation: normal_user can access admin endpoint",
            category="Authorization",
            confirmed_severity="Critical",
            description="A normal user profile received private JSON API data from an admin endpoint.",
            recommendation="Require server-side role checks for every admin endpoint and return 403 for non-admin principals.",
            cwe_id="CWE-862",
            owasp_category="A01:2021 Broken Access Control",
        )
        if finding:
            findings.append(finding)

    return findings


def _html_fallback_finding(endpoint, url, classification, api_base_confirmed):
    recommendation = "Use the actual backend API base URL for API tests."
    if not api_base_confirmed:
        recommendation += " Set target.api_base_url in config.yaml if the backend is on a different host."

    return Finding(
        title="API-like path returned HTML fallback",
        severity="Info",
        category="Authentication",
        description="The API-like path returned HTML instead of protected API JSON. This is not authentication bypass evidence.",
        evidence=(
            f"Response Type: {classification['type']}\n"
            f"Status: {classification['status_code']}\n"
            f"Content-Type: {classification['content_type']}\n"
            f"Reasons: {', '.join(classification['reasons']) or 'none'}\n"
            "No JSON API data was returned."
        ),
        recommendation=recommendation,
        url=url,
        confidence="High",
        status="false_positive_suppressed",
        response_type=classification["type"],
        manual_verification_required=False,
        false_positive_risk="High",
        metadata={"endpoint": endpoint},
    )


def _access_control_probe(
    client, url, baseline_404, title, category, confirmed_severity, description, recommendation, cwe_id, owasp_category
):
    res = client.request("GET", url, headers={"Accept": "application/json"})
    if not res:
        return None
    classification = classify_response(res, baseline_404)
    response_type = classification["type"]
    if res.status_code in (401, 403) or response_type in {ResponseType.UNAUTHORIZED, ResponseType.FORBIDDEN}:
        return None
    if res.status_code != 200 or response_type != ResponseType.JSON_API:
        return None

    parsed = _parse_json(res)
    private_keys = _private_data_keys(parsed)
    if not private_keys:
        return Finding(
            title=f"{title} needs review",
            severity="Medium",
            category=category,
            description="The endpoint returned JSON to normal_user, but private data indicators were not present.",
            evidence=_evidence(res, classification, "Access-control probe; no private JSON data indicators found"),
            recommendation="Manually confirm whether the endpoint is intentionally available to normal users.",
            url=url,
            confidence="Medium",
            status="suspected",
            response_type=response_type,
            manual_verification_required=True,
            false_positive_risk="Medium",
            cwe_id=cwe_id,
            owasp_category=owasp_category,
            auth_profile=getattr(client, "auth_profile_name", "normal_user"),
            authenticated=bool(getattr(client, "authenticated", False)),
        )

    return Finding(
        title=title,
        severity=confirmed_severity,
        category=category,
        description=description,
        evidence=_evidence(res, classification, f"Private JSON fields: {', '.join(private_keys)}"),
        recommendation=recommendation,
        url=url,
        confidence="High",
        status="confirmed",
        response_type=response_type,
        manual_verification_required=False,
        false_positive_risk="Low",
        cwe_id=cwe_id,
        owasp_category=owasp_category,
        auth_profile=getattr(client, "auth_profile_name", "normal_user"),
        authenticated=bool(getattr(client, "authenticated", False)),
    )


def _parse_json(response):
    try:
        return response.json()
    except ValueError:
        try:
            return json.loads(response.text)
        except ValueError:
            return None


def _private_data_keys(data):
    found = set()

    def walk(value):
        if isinstance(value, dict):
            if value.get("success") is True and isinstance(value.get("data"), (dict, list)):
                found.add("success with data object")
            for key, item in value.items():
                normalized = str(key).lower()
                if normalized in PRIVATE_DATA_KEYS:
                    found.add(str(key))
                walk(item)
        elif isinstance(value, list):
            for item in value[:20]:
                walk(item)

    walk(data)
    return sorted(found)


def _evidence(response, classification, detail):
    return (
        f"{detail}\n"
        f"Status: {response.status_code}\n"
        f"Content-Type: {classification['content_type']}\n"
        f"Response Type: {classification['type']}\n"
        f"JSON keys: {classification.get('json_keys', [])}\n"
        f"Reasons: {', '.join(classification['reasons']) or 'none'}"
    )
