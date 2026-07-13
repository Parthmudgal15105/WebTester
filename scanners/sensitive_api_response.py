"""
Scanner: Sensitive API Response Fields

Parses JSON recursively. It does not flag raw text matches because that creates
too many false positives in HTML bundles and SPA fallbacks.
"""

from core.finding import Finding
from core.response_classifier import ResponseType, classify_response
from core.response_diff import highest_sensitive_severity, sensitive_json_key_paths
from core.scanner_registry import scanner_metadata
from core.utils import join_url


SCANNER_METADATA = scanner_metadata("sensitive_api_response")


def scan_sensitive_api_responses(client, base_url, endpoints, baseline_404=None):
    findings = []
    for endpoint in endpoints or []:
        url = join_url(base_url, endpoint)
        res = client.request("GET", url, headers={"Accept": "application/json"})
        if not res:
            continue
        classification = classify_response(res, baseline_404)
        if classification["type"] != ResponseType.JSON_API:
            continue
        try:
            data = res.json()
        except ValueError:
            continue

        sensitive = sensitive_json_key_paths(data)
        if not sensitive:
            continue
        severity = highest_sensitive_severity(sensitive) or "High"
        findings.append(
            Finding(
                title=f"Sensitive fields returned in JSON response: {endpoint}",
                severity=severity,
                category="API Security",
                description="A JSON API response contains sensitive fields that should not be returned to clients.",
                evidence=(
                    f"Fields: {sorted(sensitive.keys())}\n"
                    f"Field severities: {sensitive}\n"
                    f"Status: {res.status_code}\n"
                    f"Content-Type: {classification['content_type']}"
                ),
                recommendation="Remove secrets, tokens, payment identifiers, password material, and private keys from API serializers.",
                url=url,
                confidence="High",
                status="confirmed",
                response_type=classification["type"],
                false_positive_risk="Low",
                cwe_id="CWE-200",
                owasp_category="API3:2023 Broken Object Property Level Authorization",
            )
        )
    return findings
