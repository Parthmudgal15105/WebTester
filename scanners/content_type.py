"""
Scanner: Content/MIME Type Security
Checks for MIME type mismatches and content sniffing risks.
"""

from urllib.parse import urljoin
from bs4 import BeautifulSoup
from core.finding import Finding
from core.scanner_registry import scanner_metadata


SCANNER_METADATA = scanner_metadata("content_type")


def scan_content_type(client, base_url):
    findings = []

    res = client.request("GET", base_url)
    if not res:
        return findings

    ct = res.headers.get("Content-Type", "")

    # Missing Content-Type
    if not ct:
        findings.append(
            Finding(
                title="Missing Content-Type header",
                severity="Medium",
                category="Content Security",
                description="No Content-Type header — browsers may sniff content type.",
                evidence="Content-Type: not set",
                recommendation="Always set Content-Type with charset: text/html; charset=utf-8",
                url=base_url,
                cwe_id="CWE-16",
            )
        )

    # Missing charset
    elif "charset" not in ct.lower():
        findings.append(
            Finding(
                title="Content-Type missing charset",
                severity="Low",
                category="Content Security",
                description="Missing charset declaration can lead to encoding-based attacks.",
                evidence=f"Content-Type: {ct}",
                recommendation="Add charset=utf-8 to Content-Type header.",
                url=base_url,
                cwe_id="CWE-16",
            )
        )

    # Check API endpoints for HTML responses (potential content injection)
    api_paths = ["/api", "/api/v1", "/api/v2"]
    for path in api_paths:
        url = urljoin(base_url, path)
        api_res = client.request("GET", url)
        if api_res and api_res.status_code == 200:
            api_ct = api_res.headers.get("Content-Type", "")
            if "text/html" in api_ct:
                findings.append(
                    Finding(
                        title=f"API returns HTML: {path}",
                        severity="Low",
                        category="Content Security",
                        description="API endpoint returns text/html instead of application/json.",
                        evidence=f"Content-Type: {api_ct}",
                        recommendation="API endpoints should return application/json.",
                        url=url,
                    )
                )

    return findings
