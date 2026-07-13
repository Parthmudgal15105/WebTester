"""
Scanner: GraphQL Security
"""

import json

from core.finding import Finding
from core.response_classifier import ResponseType, classify_response
from core.scanner_registry import scanner_metadata
from core.utils import join_url


SCANNER_METADATA = scanner_metadata("graphql")


def scan_graphql(client, base_url, paths=None, baseline_404=None):
    findings = []
    for path in paths or ["/graphql", "/api/graphql", "/graphiql"]:
        url = join_url(base_url, path)
        findings.extend(_playground_check(client, url, baseline_404))
        if getattr(client, "allow_state_changing_requests", False):
            findings.extend(_introspection_check(client, url, baseline_404))
            findings.extend(_deep_query_check(client, url, baseline_404))
    return findings


def _playground_check(client, url, baseline_404):
    res = client.request("GET", url)
    if not res:
        return []
    classification = classify_response(res, baseline_404)
    text = (res.text or "").lower()
    if res.status_code == 200 and any(
        marker in text for marker in ("graphiql", "graphql playground", "apollo sandbox")
    ):
        return [
            Finding(
                title="GraphQL playground exposed",
                severity="Medium",
                category="GraphQL",
                description="A GraphQL interactive UI appears exposed.",
                evidence=f"Status: {res.status_code}\nResponse Type: {classification['type']}",
                recommendation="Disable GraphQL playgrounds in production or protect them with authentication.",
                url=url,
                confidence="High",
                status="confirmed",
                response_type=classification["type"],
                false_positive_risk="Low",
                cwe_id="CWE-200",
                owasp_category="API5:2023 Broken Function Level Authorization",
            )
        ]
    return []


def _introspection_check(client, url, baseline_404):
    query = {"query": "{ __schema { types { name fields { name } } } }"}
    res = client.request("POST", url, json=query, headers={"Accept": "application/json"})
    if not res:
        return []
    classification = classify_response(res, baseline_404)
    if classification["type"] != ResponseType.JSON_API:
        return []
    if "__schema" in (res.text or ""):
        return [
            Finding(
                title="GraphQL introspection enabled",
                severity="Medium",
                category="GraphQL",
                description="GraphQL introspection returned schema information.",
                evidence=f"Status: {res.status_code}\nJSON keys: {classification.get('json_keys', [])}",
                recommendation="Disable production introspection unless explicitly required and authorized.",
                url=url,
                confidence="High",
                status="confirmed",
                response_type=classification["type"],
                false_positive_risk="Low",
                cwe_id="CWE-200",
                owasp_category="API5:2023 Broken Function Level Authorization",
            )
        ]
    return []


def _deep_query_check(client, url, baseline_404):
    nested = "id"
    for _ in range(12):
        nested = f"node {{ {nested} }}"
    res = client.request("POST", url, json={"query": "{ " + nested + " }"}, headers={"Accept": "application/json"})
    if not res:
        return []
    classification = classify_response(res, baseline_404)
    if res.status_code >= 500:
        return [
            Finding(
                title="Deep GraphQL query caused server error",
                severity="Medium",
                category="GraphQL",
                description="A deeply nested GraphQL query caused a server-side error.",
                evidence=f"Status: {res.status_code}\nResponse Type: {classification['type']}",
                recommendation="Enforce GraphQL depth, complexity, timeout, and cost limits.",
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
