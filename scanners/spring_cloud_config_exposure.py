"""
Scanner: Spring Cloud Config and Spring Boot Actuator Exposure

Uses safe endpoint fingerprinting only. It does not send traversal payloads or
request local system files.
"""

import json

from core.baseline import is_same_as_homepage
from core.evidence_store import redact_evidence
from core.finding import Finding
from core.response_classifier import ResponseType, classify_response
from core.scanner_registry import scanner_metadata
from core.utils import join_url


SCANNER_METADATA = scanner_metadata("spring_cloud_config_exposure")

SPRING_PATHS = [
    "/",
    "/actuator",
    "/actuator/health",
    "/actuator/env",
    "/application/default",
    "/application/default/main",
    "/application/profile",
]


def scan_spring_cloud_config_exposure(client, base_url, baseline_404=None, homepage_response=None):
    findings = []
    seen_titles = set()

    for path in SPRING_PATHS:
        url = join_url(base_url, path)
        res = homepage_response if path == "/" and homepage_response is not None else client.request("GET", url)
        if not res or getattr(res, "status_code", None) != 200:
            continue

        classification = classify_response(res, baseline_404)
        if classification["type"] in {ResponseType.SOFT_404, ResponseType.SPA_FALLBACK}:
            continue
        if path != "/" and is_same_as_homepage(res, homepage_response):
            continue

        parsed = _parse_json(res)
        config_match = _is_config_response(parsed, getattr(res, "text", ""))
        actuator_match = _is_actuator_response(path, parsed, getattr(res, "text", ""))

        if config_match and "Spring Cloud Config endpoint exposed" not in seen_titles:
            seen_titles.add("Spring Cloud Config endpoint exposed")
            findings.append(
                Finding(
                    title="Spring Cloud Config endpoint exposed",
                    severity="Medium",
                    confidence="High",
                    category="Configuration Exposure",
                    description="A Spring Cloud Config-style JSON response was observed on a public endpoint.",
                    evidence=_evidence(path, res, classification, config_match),
                    recommendation="Require authentication, restrict network access, patch Spring Cloud Config, avoid storing plain secrets, and use a secret manager.",
                    url=url,
                    status="confirmed",
                    response_type=classification["type"],
                    false_positive_risk="Low",
                    cwe_id="CWE-200",
                    owasp_category="A05:2021 Security Misconfiguration",
                    scanner="spring_cloud_config_exposure",
                    safe_check=True,
                )
            )

        if actuator_match and "Spring Boot Actuator endpoint exposed" not in seen_titles:
            seen_titles.add("Spring Boot Actuator endpoint exposed")
            sensitive_endpoint = path.endswith("/env")
            findings.append(
                Finding(
                    title="Spring Boot Actuator endpoint exposed",
                    severity="Medium" if sensitive_endpoint else "Low",
                    confidence="High",
                    category="Configuration Exposure",
                    description="A Spring Boot Actuator endpoint returned actuator-specific JSON.",
                    evidence=_evidence(path, res, classification, actuator_match),
                    recommendation="Require authentication, restrict network access, disable unnecessary actuator endpoints, and avoid exposing environment details.",
                    url=url,
                    status="confirmed",
                    response_type=classification["type"],
                    false_positive_risk="Low",
                    cwe_id="CWE-200",
                    owasp_category="A05:2021 Security Misconfiguration",
                    scanner="spring_cloud_config_exposure",
                    safe_check=True,
                )
            )

    return findings


def _parse_json(response):
    try:
        return response.json()
    except (ValueError, AttributeError):
        try:
            return json.loads(getattr(response, "text", "") or "")
        except ValueError:
            return None


def _is_config_response(data, text):
    if isinstance(data, dict):
        keys = set(data.keys())
        if {"name", "profiles", "label", "propertySources"} & keys and "propertySources" in keys:
            return ["propertySources", *sorted(keys & {"name", "profiles", "label", "sources"})]
    text_lower = (text or "").lower()
    markers = [
        marker
        for marker in ("spring cloud config", "propertysources", "profiles", "label", "sources")
        if marker in text_lower
    ]
    return markers if len(markers) >= 2 else []


def _is_actuator_response(path, data, text):
    if isinstance(data, dict):
        keys = set(data.keys())
        if path.endswith("/health") and "status" in keys:
            return ["status"]
        if path.endswith("/env") and ("propertySources" in keys or "activeProfiles" in keys):
            return sorted(keys & {"propertySources", "activeProfiles"})
        if path.endswith("/actuator") and ("_links" in keys or "links" in keys):
            return ["_links" if "_links" in keys else "links"]
    text_lower = (text or "").lower()
    markers = [marker for marker in ("_links", "self", "health", "actuator", "propertysources") if marker in text_lower]
    return markers if len(markers) >= 2 else []


def _evidence(path, response, classification, matched):
    snippet = redact_evidence((getattr(response, "text", "") or "")[:260])
    return (
        f"Path checked: {path}\n"
        f"Status: {getattr(response, 'status_code', '')}\n"
        f"Content-Type: {classification.get('content_type', '')}\n"
        f"Matched indicators: {matched}\n"
        f"Snippet: {snippet}"
    )
