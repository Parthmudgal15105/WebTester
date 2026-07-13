"""
Scanner: Open Redirect

Confirmed only when the server returns a redirect status with a Location header
pointing to the attacker-controlled external origin.
"""

from urllib.parse import urlencode, urlparse

from core.finding import Finding
from core.scanner_registry import scanner_metadata


SCANNER_METADATA = scanner_metadata("open_redirect")


REDIRECT_STATUSES = {301, 302, 303, 307, 308}


def scan_open_redirect(client, base_url, redirect_params):
    findings = []
    attacker_origin = "https://evil-attacker-site.com"
    attacker_url = f"{attacker_origin}/phish"
    pages = ["/login", "/auth", "/signin", "/redirect", "/callback", "/oauth", "/sso"]
    base_host = urlparse(base_url).netloc.lower()

    for page in pages:
        for param in redirect_params:
            url = f"{base_url.rstrip('/')}{page}?{urlencode({param: attacker_url})}"
            res = client.request("GET", url, allow_redirects=False)
            if not res:
                continue

            location = res.headers.get("Location", "")
            if res.status_code not in REDIRECT_STATUSES or not location:
                continue

            parsed_location = urlparse(location)
            if not parsed_location.netloc:
                continue

            location_host = parsed_location.netloc.lower()
            if location_host == "evil-attacker-site.com" and location_host != base_host:
                findings.append(
                    Finding(
                        title=f"Open redirect via '{param}' on {page}",
                        severity="Medium",
                        category="Open Redirect",
                        description="Application returned a redirect Location header to an attacker-controlled external domain.",
                        evidence=f"Status: {res.status_code}\nLocation: {location}\nParam: {param}",
                        recommendation="Validate redirect URLs against an allowlist and prefer relative redirect targets.",
                        url=url,
                        confidence="High",
                        status="confirmed",
                        response_type="redirect",
                        false_positive_risk="Low",
                        cwe_id="CWE-601",
                        owasp_category="A01:2021 Broken Access Control",
                        verification_steps=[f"curl -I '{url}'"],
                    )
                )
                break

    return findings
