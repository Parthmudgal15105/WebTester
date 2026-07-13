"""
Scanner: Cookie Security
Checks for missing security flags on cookies.
"""

from core.finding import Finding
from core.scanner_registry import scanner_metadata


SCANNER_METADATA = scanner_metadata("cookies")


def scan_cookies(client, base_url):
    findings = []
    res = client.request("GET", base_url)

    if not res:
        return findings

    cookies = res.headers.get("Set-Cookie")
    if not cookies:
        return findings

    raw_cookies = cookies if isinstance(cookies, list) else [cookies]

    for raw_cookie in raw_cookies:
        cookie_lower = raw_cookie.lower()
        cookie_name = raw_cookie.split("=")[0].strip()

        if "httponly" not in cookie_lower:
            findings.append(
                Finding(
                    title=f"Cookie '{cookie_name}' missing HttpOnly",
                    severity="Medium",
                    category="Cookie Security",
                    description="Cookie accessible via JS, enabling XSS cookie theft.",
                    evidence=f"Cookie: {raw_cookie[:200]}",
                    recommendation="Set HttpOnly on all auth cookies.",
                    url=base_url,
                    cwe_id="CWE-1004",
                    owasp_category="A05:2021 Security Misconfiguration",
                )
            )

        if "secure" not in cookie_lower:
            findings.append(
                Finding(
                    title=f"Cookie '{cookie_name}' missing Secure",
                    severity="Medium",
                    category="Cookie Security",
                    description="Cookie transmittable over unencrypted HTTP.",
                    evidence=f"Cookie: {raw_cookie[:200]}",
                    recommendation="Set Secure flag for HTTPS-only transmission.",
                    url=base_url,
                    cwe_id="CWE-614",
                )
            )

        if "samesite" not in cookie_lower:
            findings.append(
                Finding(
                    title=f"Cookie '{cookie_name}' missing SameSite",
                    severity="Medium",
                    category="Cookie Security",
                    description="Without SameSite, cookie sent with cross-site requests (CSRF).",
                    evidence=f"Cookie: {raw_cookie[:200]}",
                    recommendation="Set SameSite=Lax or Strict.",
                    url=base_url,
                    cwe_id="CWE-352",
                )
            )

        if "samesite=none" in cookie_lower and "secure" not in cookie_lower:
            findings.append(
                Finding(
                    title=f"Cookie '{cookie_name}' SameSite=None without Secure",
                    severity="High",
                    category="Cookie Security",
                    description="Browsers reject SameSite=None without Secure flag.",
                    evidence=f"Cookie: {raw_cookie[:200]}",
                    recommendation="Always set Secure with SameSite=None.",
                    url=base_url,
                    cwe_id="CWE-614",
                )
            )

    return findings
