"""
Scanner: WordPress-specific Security Checks
Detects WordPress installations and checks common misconfigurations.
"""

import re
from urllib.parse import urljoin

from core.baseline import is_same_as_homepage
from core.finding import Finding
from core.response_classifier import ResponseType, classify_response
from core.scanner_registry import scanner_metadata


SCANNER_METADATA = scanner_metadata("wordpress")


def scan_wordpress(client, base_url):
    findings = []

    res = client.request("GET", base_url)
    if not res:
        return findings

    detection = detect_wordpress(client, base_url, homepage_response=res)
    if not detection["detected"]:
        return findings

    findings.append(
        Finding(
            title="WordPress installation detected",
            severity="Info",
            category="CMS Detection",
            description="The website appears to run WordPress.",
            evidence=f"Matched indicators: {detection['indicators']}\nVersion hints: {detection['versions']}",
            recommendation="Keep WordPress and plugins updated. Use security plugins.",
            url=base_url,
            confidence="High" if len(detection["indicators"]) >= 2 else "Medium",
            status="informational",
            scanner="wordpress",
            safe_check=True,
        )
    )

    # Check wp-login
    login = client.request("GET", urljoin(base_url, "/wp-login.php"))
    if login and login.status_code == 200:
        findings.append(
            Finding(
                title="WordPress login page accessible",
                severity="Low",
                category="CMS Security",
                description="Default WP login page is publicly accessible.",
                evidence="wp-login.php returned 200",
                recommendation="Hide or rename the login page. Use 2FA and limit login attempts.",
                url=urljoin(base_url, "/wp-login.php"),
                scanner="wordpress",
                safe_check=True,
            )
        )

    # Check xmlrpc
    xmlrpc = client.request(
        "POST",
        urljoin(base_url, "/xmlrpc.php"),
        data="<?xml version='1.0'?><methodCall><methodName>system.listMethods</methodName></methodCall>",
        headers={"Content-Type": "text/xml"},
    )
    if xmlrpc and xmlrpc.status_code == 200 and "methodResponse" in xmlrpc.text:
        findings.append(
            Finding(
                title="WordPress XML-RPC enabled",
                severity="Medium",
                category="CMS Security",
                description="XML-RPC is enabled, which can be used for brute-force and DDoS amplification.",
                evidence="system.listMethods returned valid response",
                recommendation="Disable XML-RPC if not needed. Use wp-disable-xmlrpc plugin.",
                url=urljoin(base_url, "/xmlrpc.php"),
                cwe_id="CWE-749",
                scanner="wordpress",
                safe_check=True,
            )
        )

    # Check wp-json
    wpjson = client.request("GET", urljoin(base_url, "/wp-json/wp/v2/users"))
    if wpjson and wpjson.status_code == 200 and "slug" in wpjson.text:
        findings.append(
            Finding(
                title="WordPress user enumeration via REST API",
                severity="Medium",
                category="CMS Security",
                description="The WP REST API exposes user information including usernames.",
                evidence="wp-json/wp/v2/users returned user data",
                recommendation="Restrict the WP REST API. Disable user enumeration.",
                url=urljoin(base_url, "/wp-json/wp/v2/users"),
                cwe_id="CWE-200",
                scanner="wordpress",
                safe_check=True,
            )
        )

    return findings


def detect_wordpress(client, base_url, homepage_response=None, baseline_404=None):
    """Return WordPress detection indicators and version hints."""
    res = homepage_response or client.request("GET", base_url)
    indicators = []
    versions = []

    if res:
        classification = classify_response(res, baseline_404)
        if classification["type"] not in {ResponseType.SOFT_404, ResponseType.SPA_FALLBACK}:
            text = getattr(res, "text", "") or ""
            text_lower = text.lower()
            if "wp-content" in text_lower:
                indicators.append("wp-content path in HTML")
            if "wp-includes" in text_lower:
                indicators.append("wp-includes path in HTML")
            if "wordpress" in text_lower:
                indicators.append("WordPress keyword")
            versions.extend(extract_wordpress_versions(text))

    wp_json = client.request("GET", urljoin(base_url, "/wp-json/"))
    if wp_json and getattr(wp_json, "status_code", None) == 200:
        text_lower = (getattr(wp_json, "text", "") or "").lower()
        if "wp/v2" in text_lower or "wordpress" in text_lower or '"namespace"' in text_lower:
            indicators.append("wp-json REST API")

    readme = client.request("GET", urljoin(base_url, "/readme.html"))
    if readme and getattr(readme, "status_code", None) == 200:
        classification = classify_response(readme, baseline_404)
        if classification["type"] not in {ResponseType.SOFT_404, ResponseType.SPA_FALLBACK} and not is_same_as_homepage(
            readme, res
        ):
            version = extract_wordpress_version_from_readme(getattr(readme, "text", "") or "")
            if version:
                versions.append({"version": version, "source": "readme.html", "confidence": "Medium"})
                indicators.append("WordPress readme.html")

    return {
        "detected": bool(indicators),
        "indicators": sorted(set(indicators)),
        "versions": _dedupe_versions(versions),
    }


def extract_wordpress_versions(text):
    """Extract WordPress version hints from generator meta and asset query params."""
    versions = []
    generator = re.search(
        r"""(?is)<meta[^>]+name=["']generator["'][^>]+content=["']WordPress\s+([^"']+)["']""",
        text or "",
    )
    if generator:
        versions.append({"version": generator.group(1).strip(), "source": "generator meta", "confidence": "High"})

    for match in re.finditer(
        r"""(?i)(?:wp-(?:includes|content)[^"'<>?]+[?&]ver=)([0-9]+\.[0-9]+(?:\.[0-9]+)?)""", text or ""
    ):
        versions.append({"version": match.group(1), "source": "asset query parameter", "confidence": "Low"})

    return versions


def extract_wordpress_version_from_readme(text):
    match = re.search(r"(?i)<br\s*/?>\s*Version\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", text or "")
    if match:
        return match.group(1)
    match = re.search(r"(?i)Version\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", text or "")
    return match.group(1) if match else ""


def detect_plugin(client, base_url, plugin_slug, homepage_response=None, baseline_404=None):
    """Detect a WordPress plugin from safe public plugin/readme paths."""
    plugin_url = urljoin(base_url, f"/wp-content/plugins/{plugin_slug}/")
    root = client.request("GET", plugin_url)
    readme = fetch_plugin_readme(client, base_url, plugin_slug, baseline_404, homepage_response)
    indicators = []

    if root and getattr(root, "status_code", None) == 200:
        classification = classify_response(root, baseline_404)
        body = getattr(root, "text", "") or ""
        if classification["type"] not in {ResponseType.SOFT_404, ResponseType.SPA_FALLBACK} and not is_same_as_homepage(
            root, homepage_response
        ):
            if plugin_slug.lower() in body.lower() or "index of" in body.lower():
                indicators.append("plugin directory content")

    if readme:
        indicators.append("plugin readme")

    return {
        "detected": bool(indicators),
        "plugin_url": plugin_url,
        "readme": readme,
        "indicators": indicators,
        "version": extract_stable_tag_or_version(readme or ""),
    }


def fetch_plugin_readme(client, base_url, plugin_slug, baseline_404=None, homepage_response=None):
    for filename in ("readme.txt", "changelog.txt"):
        url = urljoin(base_url, f"/wp-content/plugins/{plugin_slug}/{filename}")
        res = client.request("GET", url)
        if not res or getattr(res, "status_code", None) != 200:
            continue
        classification = classify_response(res, baseline_404)
        if classification["type"] in {ResponseType.SOFT_404, ResponseType.SPA_FALLBACK}:
            continue
        if is_same_as_homepage(res, homepage_response):
            continue
        text = getattr(res, "text", "") or ""
        if (
            plugin_slug.lower().replace("-", " ") in text.lower()
            or "stable tag:" in text.lower()
            or "plugin name:" in text.lower()
        ):
            return text
    return ""


def extract_stable_tag_or_version(text):
    patterns = [
        r"(?im)^Stable tag:\s*([0-9]+(?:\.[0-9]+){1,3})\s*$",
        r"(?im)^Version:\s*([0-9]+(?:\.[0-9]+){1,3})\s*$",
        r"(?im)^=\s*([0-9]+(?:\.[0-9]+){1,3})\s*=",
    ]
    for pattern in patterns:
        match = re.search(pattern, text or "")
        if match:
            return match.group(1)
    return ""


def _dedupe_versions(versions):
    seen = set()
    result = []
    for item in versions:
        key = (item.get("version"), item.get("source"))
        if key in seen:
            continue
        seen.add(key)
        result.append(item)
    return result
