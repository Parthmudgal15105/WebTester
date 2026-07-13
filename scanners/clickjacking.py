"""
Scanner: Clickjacking
Checks if the site can be framed by testing X-Frame-Options and CSP frame-ancestors.
"""

from core.finding import Finding
from core.scanner_registry import scanner_metadata


SCANNER_METADATA = scanner_metadata("clickjacking")


def scan_clickjacking(client, base_url):
    findings = []

    res = client.request("GET", base_url)
    if not res:
        return findings

    headers = {k.lower(): v for k, v in res.headers.items()}

    xfo = headers.get("x-frame-options", "").lower()
    csp = headers.get("content-security-policy", "").lower()

    has_xfo = xfo in ["deny", "sameorigin"]
    has_frame_ancestors = "frame-ancestors" in csp

    if not has_xfo and not has_frame_ancestors:
        findings.append(
            Finding(
                title="Clickjacking protection missing",
                severity="Medium",
                category="Clickjacking",
                description="No X-Frame-Options or CSP frame-ancestors set. Site can be embedded in iframes.",
                evidence=f"X-Frame-Options: {xfo or 'not set'}, CSP frame-ancestors: {'not set' if not has_frame_ancestors else 'set'}",
                recommendation="Set X-Frame-Options: DENY and/or CSP frame-ancestors 'self'.",
                url=base_url,
                cwe_id="CWE-1021",
                owasp_category="A05:2021 Security Misconfiguration",
            )
        )

    return findings
