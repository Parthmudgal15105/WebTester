"""
Scanner: API Discovery & Security
"""

import json

from core.finding import Finding
from core.response_classifier import ResponseType, classify_response, is_html_fallback_type
from core.scanner_registry import scanner_metadata
from core.utils import join_url


SCANNER_METADATA = scanner_metadata("api_discovery")

DOC_PATHS = ["/openapi.json", "/swagger", "/swagger-ui.html", "/api/docs", "/graphql", "/graphiql"]


def scan_api_discovery(client, base_url, endpoints, baseline_404=None):
    findings = []

    findings.extend(_scan_api_docs(client, base_url, baseline_404))
    findings.extend(_scan_graphql_introspection(client, base_url, baseline_404))
    findings.extend(_scan_method_tampering(client, base_url, endpoints, baseline_404))
    findings.extend(_scan_excessive_data(client, base_url, endpoints, baseline_404))

    return findings


def _scan_api_docs(client, base_url, baseline_404):
    findings = []

    for path in DOC_PATHS:
        url = join_url(base_url, path)
        method = "POST" if path == "/graphql" else "GET"
        kwargs = {"json": {"query": "{ __typename }"}} if method == "POST" else {}
        res = client.request(method, url, **kwargs)
        if not res:
            continue

        classification = classify_response(res, baseline_404)
        if is_html_fallback_type(classification["type"]) and classification["type"] != ResponseType.HTML_PAGE:
            continue

        evidence = _api_doc_evidence(path, res, classification)
        if not evidence:
            continue

        findings.append(
            Finding(
                title=f"API documentation exposed: {path}",
                severity="Medium",
                category="API Security",
                description="Public API documentation or GraphQL tooling was confirmed.",
                evidence=evidence,
                recommendation="Protect production API docs/tooling behind authentication or IP allowlists.",
                url=url,
                confidence="High",
                status="confirmed",
                response_type=classification["type"],
                false_positive_risk="Low",
                cwe_id="CWE-200",
                owasp_category="A05:2021 Security Misconfiguration",
            )
        )

    return findings


def _scan_graphql_introspection(client, base_url, baseline_404):
    findings = []
    introspection_query = {"query": "{ __schema { types { name } } }"}

    for path in ["/graphql", "/api/graphql"]:
        url = join_url(base_url, path)
        res = client.request("POST", url, json=introspection_query, headers={"Accept": "application/json"})
        if not res:
            continue

        classification = classify_response(res, baseline_404)
        if classification["type"] != ResponseType.JSON_API:
            continue

        try:
            data = res.json()
        except ValueError:
            continue

        if isinstance(data, dict) and "__schema" in json.dumps(data):
            findings.append(
                Finding(
                    title=f"GraphQL introspection enabled: {path}",
                    severity="Medium",
                    category="API Security",
                    description="GraphQL introspection reveals the API schema.",
                    evidence=f"GraphQL introspection returned __schema data\nStatus: {res.status_code}\nContent-Type: {classification['content_type']}",
                    recommendation="Disable introspection in production unless explicitly required.",
                    url=url,
                    confidence="High",
                    status="confirmed",
                    response_type=classification["type"],
                    false_positive_risk="Low",
                    cwe_id="CWE-200",
                    owasp_category="A05:2021 Security Misconfiguration",
                )
            )

    return findings


def _scan_method_tampering(client, base_url, endpoints, baseline_404):
    findings = []

    for endpoint in endpoints:
        url = join_url(base_url, endpoint)
        res = client.request("OPTIONS", url, headers={"Accept": "application/json"})
        if not res:
            continue

        allowed = res.headers.get("Allow") or res.headers.get("Access-Control-Allow-Methods") or ""
        advertised = [method for method in ["PUT", "PATCH", "DELETE"] if method in allowed.upper()]
        if not advertised:
            continue

        classification = classify_response(res, baseline_404)
        if classification["type"] in {ResponseType.SOFT_404, ResponseType.SPA_FALLBACK, ResponseType.LOGIN_PAGE}:
            continue

        findings.append(
            Finding(
                title=f"State-changing methods advertised on {endpoint}",
                severity="Low",
                category="API Security",
                description="The endpoint advertises state-changing HTTP methods. This scanner did not execute them.",
                evidence=f"OPTIONS Allow header: {allowed}\nAdvertised methods: {advertised}",
                recommendation="Allow only intended HTTP methods per endpoint and require authentication/authorization for state changes.",
                url=url,
                confidence="Medium",
                status="suspected",
                response_type=classification["type"],
                manual_verification_required=True,
                false_positive_risk="Medium",
                cwe_id="CWE-749",
            )
        )

    return findings


def _scan_excessive_data(client, base_url, endpoints, baseline_404):
    findings = []
    sensitive_fields = {"password", "hash", "secret", "token", "credit_card", "ssn", "private_key"}

    for endpoint in endpoints:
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

        found = sorted(_find_json_keys(data, sensitive_fields))
        if found:
            findings.append(
                Finding(
                    title=f"Excessive data exposure: {endpoint}",
                    severity="High",
                    category="API Security",
                    description="JSON response contains sensitive-looking field names.",
                    evidence=f"Fields found: {found}\nStatus: {res.status_code}\nContent-Type: {classification['content_type']}",
                    recommendation="Filter response data. Never return passwords, hashes, tokens, or secrets.",
                    url=url,
                    confidence="High",
                    status="confirmed",
                    response_type=classification["type"],
                    false_positive_risk="Low",
                    cwe_id="CWE-200",
                    owasp_category="A01:2021 Broken Access Control",
                )
            )

    return findings


def _api_doc_evidence(path, response, classification):
    text = response.text
    text_lower = text.lower()

    if path == "/openapi.json":
        try:
            data = response.json()
        except ValueError:
            return ""
        if isinstance(data, dict) and ("openapi" in data or "swagger" in data):
            return f"Valid OpenAPI JSON with openapi/swagger field\nStatus: {response.status_code}\nContent-Type: {classification['content_type']}"
        return ""

    if path in {"/swagger", "/swagger-ui.html"}:
        if "swagger ui" in text_lower or "swagger-ui" in text_lower:
            return f"Swagger UI markers found in HTML\nStatus: {response.status_code}\nContent-Type: {classification['content_type']}"
        return ""

    if path == "/api/docs":
        markers = [
            m
            for m in ("api documentation", "openapi", "swagger", "redoc", "endpoint", "request body", "response schema")
            if m in text_lower
        ]
        if len(markers) >= 2:
            return f"Actual API documentation markers found: {markers}\nStatus: {response.status_code}\nContent-Type: {classification['content_type']}"
        return ""

    if path in {"/graphql", "/graphiql"}:
        markers = [m for m in ("graphql", "graphiql", "__typename", "query", "mutation") if m in text_lower]
        if len(markers) >= 2:
            return f"GraphQL-specific response/UI markers found: {markers}\nStatus: {response.status_code}\nContent-Type: {classification['content_type']}"
        return ""

    return ""


def _find_json_keys(data, target_keys):
    found = set()

    def walk(value):
        if isinstance(value, dict):
            for key, item in value.items():
                normalized = str(key).lower()
                if normalized in target_keys:
                    found.add(str(key))
                walk(item)
        elif isinstance(value, list):
            for item in value[:50]:
                walk(item)

    walk(data)
    return found
