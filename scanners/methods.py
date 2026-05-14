"""
Scanner: HTTP Methods
Checks for risky HTTP methods like TRACE, CONNECT, PUT, DELETE.
"""

from core.finding import Finding


def scan_methods(client, base_url):
    findings = []
    res = client.request("OPTIONS", base_url)
    if not res:
        return findings

    allowed = res.headers.get("Allow") or res.headers.get("Access-Control-Allow-Methods")
    if not allowed:
        return findings

    risky_methods = ["PUT", "DELETE", "TRACE", "CONNECT", "PATCH"]
    found = [m for m in risky_methods if m in allowed.upper()]

    if "TRACE" in found:
        findings.append(Finding(
            title="HTTP TRACE method enabled",
            severity="High", category="HTTP Methods",
            description="TRACE can expose request data (Cross-Site Tracing).",
            evidence=f"Allowed: {allowed}",
            recommendation="Disable TRACE method on the web server.",
            url=base_url, cwe_id="CWE-693",
            owasp_category="A05:2021 Security Misconfiguration",
        ))
    elif found:
        findings.append(Finding(
            title="Potentially risky HTTP methods allowed",
            severity="Low", category="HTTP Methods",
            description=f"Non-standard methods allowed: {', '.join(found)}",
            evidence=f"Allowed: {allowed}",
            recommendation="Allow only required HTTP methods.",
            url=base_url, cwe_id="CWE-16",
        ))

    return findings
