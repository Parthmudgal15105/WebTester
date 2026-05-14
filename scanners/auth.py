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
    fake_token = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlRlc3QiLCJpYXQiOjE1MTYyMzkwMjJ9."

    tests = [
        ("missing auth", {}, "Endpoint accessible without auth", "Require authentication middleware on all protected routes.", "CWE-306"),
        ("fake bearer token", {"Authorization": f"Bearer {fake_token}"}, "Endpoint accepts fake token", "Validate JWT signature, expiry, issuer, and audience on every request.", "CWE-287"),
        ("invalid auth header", {"Authorization": "Bearer invalid_123"}, "Endpoint accepts explicitly invalid auth header", "Reject malformed or invalid bearer tokens.", "CWE-287"),
        ("invalid cookie", {"Cookie": "session=invalid_abc"}, "Endpoint accepts invalid Cookie", "Validate session IDs server-side before returning protected data.", "CWE-287"),
        ("empty auth header", {"Authorization": ""}, "Endpoint accepts empty auth header", "Reject requests with missing or empty auth tokens.", "CWE-287"),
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
                findings.append(Finding(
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
                ))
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
                findings.append(Finding(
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
                ))
            else:
                findings.append(Finding(
                    title=f"200 JSON response from protected endpoint needs review: {endpoint}",
                    severity="Medium",
                    category="Authentication",
                    description=f"Protected endpoint returned JSON during {test_name}, but private data indicators were not present.",
                    evidence=_evidence(res, classification, f"Auth test: {test_name}; no private JSON data indicators found"),
                    recommendation="Manually confirm whether this endpoint is public. Require auth if it returns user-specific data.",
                    url=url,
                    confidence="Medium",
                    status="suspected",
                    response_type=response_type,
                    manual_verification_required=True,
                    false_positive_risk="Medium",
                    cwe_id="CWE-306",
                    owasp_category="A07:2021 Identification and Authentication Failures",
                ))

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
