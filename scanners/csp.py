"""
Scanner: Content Security Policy evaluator.
"""

from core.finding import Finding
from core.scanner_registry import scanner_metadata


SCANNER_METADATA = scanner_metadata("csp")


def scan_csp(client, base_url):
    findings = []
    res = client.request("GET", base_url)
    if not res:
        return findings

    csp = res.headers.get("Content-Security-Policy", "")
    if not csp:
        return [
            Finding(
                title="Content Security Policy missing",
                severity="Medium",
                category="Content Security Policy",
                description="The response does not set a Content-Security-Policy header.",
                evidence=f"URL: {base_url}\nStatus: {res.status_code}\nContent-Type: {res.headers.get('Content-Type', '')}",
                recommendation="Set a restrictive CSP with script-src nonces/hashes, object-src 'none', and frame-ancestors.",
                url=base_url,
                confidence="High",
                status="confirmed",
                response_type="headers",
                cwe_id="CWE-693",
                metadata={"method": "GET", "business_criticality": "medium"},
            )
        ]

    directives = _parse_csp(csp)
    issues = []
    script_src = directives.get("script-src") or directives.get("default-src") or []
    default_src = directives.get("default-src") or []
    connect_src = directives.get("connect-src") or []

    if "'unsafe-inline'" in script_src:
        issues.append("script-src allows 'unsafe-inline'")
    if "'unsafe-eval'" in script_src:
        issues.append("script-src allows 'unsafe-eval'")
    if "*" in script_src:
        issues.append("script-src allows *")
    if "*" in default_src:
        issues.append("default-src allows *")
    if "*" in connect_src:
        issues.append("connect-src allows *")
    if "object-src" not in directives:
        issues.append("object-src missing")
    if "frame-ancestors" not in directives:
        issues.append("frame-ancestors missing")

    if issues:
        findings.append(
            Finding(
                title="Content Security Policy is weak",
                severity="Medium",
                category="Content Security Policy",
                description="The CSP exists but includes unsafe directives or missing protections.",
                evidence=f"Issues: {issues}\nCSP: {csp}",
                recommendation="Remove unsafe-inline/unsafe-eval/wildcards, set object-src 'none', and define frame-ancestors.",
                url=base_url,
                confidence="High",
                status="confirmed",
                response_type="headers",
                cwe_id="CWE-693",
                metadata={"method": "GET", "business_criticality": "medium"},
            )
        )

    return findings


def _parse_csp(csp):
    directives = {}
    for directive in (csp or "").split(";"):
        parts = directive.strip().split()
        if not parts:
            continue
        directives[parts[0].lower()] = parts[1:]
    return directives
