"""
Scanner: Safe resource consumption checks.
"""

from urllib.parse import urlencode

from core.finding import Finding
from core.response_classifier import ResponseType, classify_response
from core.scanner_registry import scanner_metadata
from core.utils import join_url


SCANNER_METADATA = scanner_metadata("resource_consumption")


def scan_resource_consumption(client, base_url, endpoints, baseline_404=None, max_limit_value=10000):
    findings = []
    for endpoint in endpoints or []:
        url = join_url(base_url, endpoint)
        findings.extend(_large_query_check(client, url, baseline_404))
        findings.extend(_pagination_limit_check(client, url, baseline_404, max_limit_value))
        if getattr(client, "allow_state_changing_requests", False):
            findings.extend(_deep_json_check(client, url, baseline_404))
    return findings


def _large_query_check(client, url, baseline_404):
    large_query = "q=" + ("A" * 4096)
    separator = "&" if "?" in url else "?"
    res = client.request("GET", f"{url}{separator}{large_query}", headers={"Accept": "application/json"})
    if not res:
        return []
    if res.status_code in (414, 400, 413, 431):
        return []
    classification = classify_response(res, baseline_404)
    if res.status_code >= 500:
        return [
            Finding(
                title="Large query string caused server error",
                severity="Medium",
                category="Resource Consumption",
                description="A large query string caused a server-side error.",
                evidence=f"Status: {res.status_code}\nResponse Type: {classification['type']}",
                recommendation="Reject oversized query strings early and enforce request size limits.",
                url=url,
                confidence="Medium",
                status="suspected",
                response_type=classification["type"],
                manual_verification_required=True,
                false_positive_risk="Medium",
                cwe_id="CWE-400",
                owasp_category="API4:2023 Unrestricted Resource Consumption",
            )
        ]
    return []


def _pagination_limit_check(client, url, baseline_404, max_limit_value):
    query = urlencode({"limit": max_limit_value, "pageSize": max_limit_value})
    separator = "&" if "?" in url else "?"
    res = client.request("GET", f"{url}{separator}{query}", headers={"Accept": "application/json"})
    if not res:
        return []
    classification = classify_response(res, baseline_404)
    if res.status_code == 200 and classification["type"] == ResponseType.JSON_API and len(res.text or "") > 500_000:
        return [
            Finding(
                title="Pagination limit may be unrestricted",
                severity="Medium",
                category="Resource Consumption",
                description="A very large limit/pageSize request returned a large JSON response.",
                evidence=f"Status: {res.status_code}\nBody length: {len(res.text or '')}\nLimit sent: {max_limit_value}",
                recommendation="Clamp pagination limits server-side and use bounded defaults.",
                url=url,
                confidence="Medium",
                status="suspected",
                response_type=classification["type"],
                manual_verification_required=True,
                false_positive_risk="Medium",
                cwe_id="CWE-770",
                owasp_category="API4:2023 Unrestricted Resource Consumption",
            )
        ]
    return []


def _deep_json_check(client, url, baseline_404):
    payload = current = {}
    for depth in range(40):
        current["nested"] = {}
        current = current["nested"]
    res = client.request("POST", url, json=payload, headers={"Accept": "application/json"})
    if not res:
        return []
    classification = classify_response(res, baseline_404)
    if res.status_code >= 500:
        return [
            Finding(
                title="Deep JSON payload caused server error",
                severity="Medium",
                category="Resource Consumption",
                description="A deeply nested JSON payload caused a server-side error.",
                evidence=f"Status: {res.status_code}\nResponse Type: {classification['type']}",
                recommendation="Enforce JSON depth limits and reject overly complex payloads early.",
                url=url,
                confidence="Medium",
                status="suspected",
                response_type=classification["type"],
                manual_verification_required=True,
                false_positive_risk="Medium",
                cwe_id="CWE-400",
                owasp_category="API4:2023 Unrestricted Resource Consumption",
            )
        ]
    return []
