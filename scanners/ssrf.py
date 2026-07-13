"""
Scanner: SSRF-safe input discovery and manual verification guidance.

This module does not target internal metadata services. It identifies likely
URL-fetching endpoints/parameters and emits canary-style manual steps.
"""

from urllib.parse import parse_qsl, urlparse

from core.finding import Finding
from core.scanner_registry import scanner_metadata
from core.utils import join_url


SCANNER_METADATA = scanner_metadata("ssrf")

URL_PARAM_NAMES = {
    "url",
    "uri",
    "link",
    "target",
    "callback",
    "callback_url",
    "webhook",
    "webhook_url",
    "image",
    "image_url",
    "avatar",
    "document",
    "document_url",
    "website",
    "import_url",
    "feed",
    "source",
}


def scan_ssrf(client, base_url, endpoints=None):
    findings = []
    candidates = []
    for endpoint in endpoints or []:
        parsed = urlparse(endpoint)
        params = {name.lower() for name, _ in parse_qsl(parsed.query)}
        path_lower = parsed.path.lower()
        if params.intersection(URL_PARAM_NAMES) or any(
            marker in path_lower for marker in ("import", "webhook", "preview", "fetch", "callback")
        ):
            candidates.append(endpoint)

    if candidates:
        findings.append(
            Finding(
                title="Potential SSRF-capable URL input endpoints",
                severity="Medium",
                category="SSRF",
                description="Endpoints appear to accept URL-like inputs that may trigger server-side outbound requests.",
                evidence="Candidate endpoints:\n" + "\n".join(candidates[:30]),
                recommendation="Verify server-side URL fetchers use allowlists, block private networks, limit redirects, and use canary-only testing.",
                url=join_url(base_url, candidates[0]),
                confidence="Medium",
                status="suspected",
                response_type="test_plan",
                manual_verification_required=True,
                false_positive_risk="Medium",
                cwe_id="CWE-918",
                owasp_category="API7:2023 Server Side Request Forgery",
                verification_steps=[
                    "Configure a unique canary URL under a domain you control.",
                    "Submit the canary URL only to the identified URL input in a test environment.",
                    "Confirm whether the server, not the browser, makes the outbound request.",
                    "Do not probe cloud metadata, localhost, or private network targets automatically.",
                ],
                metadata={"method": "GET", "business_criticality": "high"},
            )
        )
    return findings
