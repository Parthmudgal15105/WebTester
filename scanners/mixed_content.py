"""
Scanner: Mixed Content
Checks if HTTPS pages load HTTP (insecure) resources.
"""

import re
from bs4 import BeautifulSoup
from core.finding import Finding
from core.scanner_registry import scanner_metadata


SCANNER_METADATA = scanner_metadata("mixed_content")


def scan_mixed_content(client, base_url):
    findings = []

    if not base_url.startswith("https://"):
        return findings

    res = client.request("GET", base_url)
    if not res:
        return findings

    soup = BeautifulSoup(res.text, "html.parser")
    mixed = []

    # Check images
    for img in soup.find_all("img"):
        src = img.get("src", "")
        if src.startswith("http://"):
            mixed.append(("img", src))

    # Check scripts
    for script in soup.find_all("script"):
        src = script.get("src", "")
        if src.startswith("http://"):
            mixed.append(("script", src))

    # Check stylesheets
    for link in soup.find_all("link", rel="stylesheet"):
        href = link.get("href", "")
        if href.startswith("http://"):
            mixed.append(("stylesheet", href))

    # Check iframes
    for iframe in soup.find_all("iframe"):
        src = iframe.get("src", "")
        if src.startswith("http://"):
            mixed.append(("iframe", src))

    # Check forms
    for form in soup.find_all("form"):
        action = form.get("action", "")
        if action.startswith("http://"):
            mixed.append(("form", action))

    if mixed:
        active = [m for m in mixed if m[0] in ("script", "stylesheet", "iframe", "form")]
        passive = [m for m in mixed if m[0] not in ("script", "stylesheet", "iframe", "form")]

        if active:
            findings.append(
                Finding(
                    title="Active mixed content detected",
                    severity="High",
                    category="Mixed Content",
                    description=f"HTTPS page loads {len(active)} active HTTP resource(s).",
                    evidence=f"Resources: {[r[1][:80] for r in active[:3]]}",
                    recommendation="Serve all scripts, styles, and forms over HTTPS.",
                    url=base_url,
                    cwe_id="CWE-319",
                    owasp_category="A02:2021 Cryptographic Failures",
                )
            )

        if passive:
            findings.append(
                Finding(
                    title="Passive mixed content detected",
                    severity="Low",
                    category="Mixed Content",
                    description=f"HTTPS page loads {len(passive)} passive HTTP resource(s).",
                    evidence=f"Resources: {[r[1][:80] for r in passive[:3]]}",
                    recommendation="Serve all images and media over HTTPS.",
                    url=base_url,
                    cwe_id="CWE-319",
                )
            )

    return findings
