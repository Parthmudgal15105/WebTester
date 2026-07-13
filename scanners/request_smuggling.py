"""
Scanner: HTTP Request Smuggling Indicators
Checks for CL-TE and TE-CL mismatches that may indicate smuggling risk.
"""

from core.finding import Finding
from core.scanner_registry import scanner_metadata


SCANNER_METADATA = scanner_metadata("request_smuggling")


def scan_request_smuggling(client, base_url):
    findings = []

    # Check if both Content-Length and Transfer-Encoding are processed
    # Send a request with conflicting headers
    headers_cl_te = {
        "Content-Length": "0",
        "Transfer-Encoding": "chunked",
    }

    res = client.request("POST", base_url, headers=headers_cl_te, data="0\r\n\r\n")

    if res and res.status_code not in [400, 501]:
        findings.append(
            Finding(
                title="HTTP request smuggling risk (CL-TE)",
                severity="Medium",
                category="Request Smuggling",
                description="Server accepted conflicting Content-Length and Transfer-Encoding headers.",
                evidence=f"Status: {res.status_code} (expected 400)",
                recommendation="Configure the web server to reject ambiguous requests. Use HTTP/2.",
                url=base_url,
                cwe_id="CWE-444",
                owasp_category="A05:2021 Security Misconfiguration",
            )
        )

    return findings
