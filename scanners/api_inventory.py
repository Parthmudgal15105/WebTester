"""
Scanner: API inventory and shadow API detection.
"""

from urllib.parse import urlparse

from core.finding import Finding
from core.scanner_registry import scanner_metadata


SCANNER_METADATA = scanner_metadata("api_inventory")


DEPRECATED_VERSION_MARKERS = ("/api/v0", "/api/v1", "/v0", "/v1", "/beta", "/deprecated")
INTERNAL_MARKERS = ("/internal", "/private", "/admin", "/debug")
DOC_MARKERS = ("/swagger", "/openapi", "/api/docs", "/graphiql", "/graphql")


def scan_api_inventory(discovered_targets=None, imported_endpoints=None, documented_paths=None):
    findings = []
    discovered_urls = sorted({getattr(t, "url", "") for t in discovered_targets or [] if getattr(t, "url", "")})
    imported_paths = sorted(
        {getattr(endpoint, "path", "") for endpoint in imported_endpoints or [] if getattr(endpoint, "path", "")}
    )
    documented = set(documented_paths or imported_paths)

    old_versions = [
        url
        for url in discovered_urls + imported_paths
        if any(marker in url.lower() for marker in DEPRECATED_VERSION_MARKERS)
    ]
    internal = [
        url for url in discovered_urls + imported_paths if any(marker in url.lower() for marker in INTERNAL_MARKERS)
    ]
    docs = [url for url in discovered_urls + imported_paths if any(marker in url.lower() for marker in DOC_MARKERS)]
    shadow = [url for url in discovered_urls if _path(url) and documented and _path(url) not in documented]

    if old_versions:
        findings.append(
            _finding(
                "Old or deprecated API versions are live",
                "Medium",
                old_versions,
                "Retire old API versions or document and protect them.",
            )
        )
    if internal:
        findings.append(
            _finding(
                "Internal/admin API paths exposed in inventory",
                "High",
                internal,
                "Move internal APIs behind private networks or strong authorization.",
            )
        )
    if docs:
        findings.append(
            _finding(
                "Public API documentation or GraphQL endpoints in inventory",
                "Medium",
                docs,
                "Protect production API docs/tooling if they expose sensitive schemas or admin operations.",
            )
        )
    if shadow:
        findings.append(
            _finding(
                "Shadow API endpoints found outside imported documentation",
                "Medium",
                shadow,
                "Update API inventory and test undocumented endpoints for auth, ownership, and data exposure.",
            )
        )

    if not findings:
        findings.append(
            Finding(
                title="API inventory generated",
                severity="Info",
                category="API Inventory",
                description="WebTester collected discovered and imported API endpoints.",
                evidence=f"Discovered targets: {len(discovered_urls)}\nImported endpoints: {len(imported_paths)}",
                recommendation="Review inventory coverage and import OpenAPI/Postman/HAR data for more complete testing.",
                confidence="High",
                status="informational",
                response_type="inventory",
                false_positive_risk="Low",
                cwe_id="CWE-1059",
            )
        )
    return findings


def _finding(title, severity, items, recommendation):
    return Finding(
        title=title,
        severity=severity,
        category="API Inventory",
        description="API inventory analysis found endpoints requiring ownership, documentation, or exposure review.",
        evidence="\n".join(items[:40]),
        recommendation=recommendation,
        confidence="Medium" if severity == "Medium" else "High",
        status="suspected" if severity != "Info" else "informational",
        response_type="inventory",
        manual_verification_required=True,
        false_positive_risk="Medium",
        cwe_id="CWE-1059",
        owasp_category="API9:2023 Improper Inventory Management",
    )


def _path(url):
    parsed = urlparse(url)
    return parsed.path if parsed.scheme else url.split("?", 1)[0]
