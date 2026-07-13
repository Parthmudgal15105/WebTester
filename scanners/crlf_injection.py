"""
Scanner: CRLF Injection
Checks if CRLF characters in URL parameters can inject headers into the response.
"""

from urllib.parse import urljoin
from core.finding import Finding
from core.scanner_registry import scanner_metadata


SCANNER_METADATA = scanner_metadata("crlf")


def scan_crlf_injection(client, base_url):
    findings = []

    payloads = [
        "%0d%0aInjected-Header:%20true",
        "%0d%0a%0d%0a<html>injected</html>",
        "\\r\\nInjected-Header: true",
    ]

    test_paths = ["/", "/search", "/redirect", "/api"]

    for path in test_paths:
        for payload in payloads:
            url = f"{base_url.rstrip('/')}{path}?param={payload}"
            res = client.request("GET", url)
            if not res:
                continue

            if "injected-header" in {k.lower() for k in res.headers.keys()}:
                findings.append(
                    Finding(
                        title=f"CRLF injection on {path}",
                        severity="High",
                        category="CRLF Injection",
                        description="CRLF characters in input inject HTTP headers.",
                        evidence=f"Injected header found in response",
                        recommendation="Strip \\r\\n from all user input used in headers.",
                        url=url,
                        cwe_id="CWE-113",
                        owasp_category="A03:2021 Injection",
                    )
                )
                return findings  # One finding is enough

    return findings
