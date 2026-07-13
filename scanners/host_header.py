"""
Scanner: Host Header Injection
Checks if the application trusts the Host header for redirects or link generation.
"""

from core.finding import Finding
from core.scanner_registry import scanner_metadata


SCANNER_METADATA = scanner_metadata("host_header")


def scan_host_header(client, base_url):
    findings = []

    evil_host = "evil-attacker-site.com"

    # Host header override
    res = client.request("GET", base_url, headers={"Host": evil_host})
    if res and evil_host in res.text:
        findings.append(
            Finding(
                title="Host header injection — value reflected",
                severity="High",
                category="Host Header Injection",
                description="The injected Host header value appears in the response.",
                evidence=f"Injected Host: {evil_host}, found in response body",
                recommendation="Validate the Host header. Use a server-side base URL config.",
                url=base_url,
                cwe_id="CWE-644",
                owasp_category="A05:2021 Security Misconfiguration",
            )
        )

    # X-Forwarded-Host override
    res2 = client.request("GET", base_url, headers={"X-Forwarded-Host": evil_host})
    if res2 and evil_host in res2.text:
        findings.append(
            Finding(
                title="X-Forwarded-Host injection — value reflected",
                severity="High",
                category="Host Header Injection",
                description="X-Forwarded-Host value appears in the response (password reset poisoning risk).",
                evidence=f"Injected X-Forwarded-Host: {evil_host}",
                recommendation="Ignore X-Forwarded-Host or validate against known hosts.",
                url=base_url,
                cwe_id="CWE-644",
            )
        )

    return findings
