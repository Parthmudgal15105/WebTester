"""
Scanner: Source Map Exposure
Checks if .map files are publicly accessible, which can reveal original source code.
"""

from bs4 import BeautifulSoup
from urllib.parse import urljoin
from core.finding import Finding
from core.scanner_registry import scanner_metadata


SCANNER_METADATA = scanner_metadata("sourcemaps")


def scan_sourcemaps(client, base_url):
    findings = []

    res = client.request("GET", base_url)
    if not res:
        return findings

    soup = BeautifulSoup(res.text, "html.parser")
    script_urls = []

    for script in soup.find_all("script"):
        src = script.get("src")
        if src:
            script_urls.append(urljoin(base_url, src))

    for script_url in script_urls:
        map_url = script_url + ".map"
        map_res = client.request("GET", map_url)

        if map_res and map_res.status_code == 200 and "sources" in map_res.text[:1000]:
            findings.append(
                Finding(
                    title="Source map exposed",
                    severity="Medium",
                    category="Information Disclosure",
                    description="Source maps reveal original source code and internal file paths.",
                    evidence=f"Accessible: {map_url}",
                    recommendation="Disable source maps in production builds or restrict access.",
                    url=map_url,
                    cwe_id="CWE-540",
                    owasp_category="A05:2021 Security Misconfiguration",
                )
            )

    # Check CSS source maps too
    for link in soup.find_all("link", rel="stylesheet"):
        href = link.get("href")
        if href:
            css_map = urljoin(base_url, href) + ".map"
            map_res = client.request("GET", css_map)
            if map_res and map_res.status_code == 200 and "sources" in map_res.text[:1000]:
                findings.append(
                    Finding(
                        title="CSS source map exposed",
                        severity="Low",
                        category="Information Disclosure",
                        description="CSS source maps may reveal internal file structure.",
                        evidence=f"Accessible: {css_map}",
                        recommendation="Disable CSS source maps in production.",
                        url=css_map,
                    )
                )

    return findings
