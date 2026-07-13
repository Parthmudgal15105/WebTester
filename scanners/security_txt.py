"""
Scanner: Security.txt Compliance
Checks for a valid security.txt file per RFC 9116.
"""

from urllib.parse import urljoin
from core.finding import Finding
from core.scanner_registry import scanner_metadata


SCANNER_METADATA = scanner_metadata("security_txt")


def scan_security_txt(client, base_url):
    findings = []

    paths = ["/.well-known/security.txt", "/security.txt"]

    for path in paths:
        url = urljoin(base_url, path)
        res = client.request("GET", url)

        if res and res.status_code == 200 and len(res.text.strip()) > 10:
            body = res.text.lower()

            if "contact:" not in body:
                findings.append(
                    Finding(
                        title="security.txt missing Contact field",
                        severity="Info",
                        category="Security Policy",
                        description="security.txt exists but lacks required Contact field (RFC 9116).",
                        evidence=f"Found at: {path}",
                        recommendation="Add a Contact field: Contact: mailto:security@yourdomain.com",
                        url=url,
                    )
                )

            if "expires:" not in body:
                findings.append(
                    Finding(
                        title="security.txt missing Expires field",
                        severity="Info",
                        category="Security Policy",
                        description="security.txt should include an Expires field.",
                        evidence=f"Found at: {path}",
                        recommendation="Add Expires field to indicate when the file should be considered stale.",
                        url=url,
                    )
                )

            findings.append(
                Finding(
                    title="security.txt found",
                    severity="Info",
                    category="Security Policy",
                    description="A security.txt file is present (good practice per RFC 9116).",
                    evidence=f"Found at: {path}",
                    recommendation="Keep security.txt updated with current contact info.",
                    url=url,
                )
            )
            return findings

    findings.append(
        Finding(
            title="No security.txt found",
            severity="Info",
            category="Security Policy",
            description="No security.txt at /.well-known/security.txt or /security.txt.",
            evidence="Both paths returned non-200 or empty",
            recommendation="Create a security.txt per RFC 9116 to help security researchers report issues.",
            url=base_url,
        )
    )

    return findings
