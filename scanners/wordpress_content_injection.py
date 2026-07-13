"""
Scanner: WordPress REST API Content Injection Version Risk

Safely detects WordPress and visible core versions associated with the
historical WordPress 4.7.0/4.7.1 REST API content injection vulnerability. It
does not send POST, PUT, PATCH, or DELETE requests and never modifies content.
"""

import json
import re
from urllib.parse import urljoin

from core.baseline import is_same_as_homepage
from core.evidence_store import redact_evidence
from core.finding import Finding
from core.response_classifier import ResponseType, classify_response
from core.scanner_registry import scanner_metadata
from scanners.wordpress import detect_wordpress


SCANNER_METADATA = scanner_metadata("wordpress_content_injection")
DEFAULT_VULNERABLE_VERSIONS = ["4.7.0", "4.7.1"]


def scan_wordpress_content_injection(
    client,
    base_url,
    vulnerable_versions=None,
    baseline_404=None,
    homepage_response=None,
):
    vulnerable_versions = set(vulnerable_versions or DEFAULT_VULNERABLE_VERSIONS)
    findings = []

    homepage = homepage_response or client.request("GET", base_url)
    detection = detect_wordpress(client, base_url, homepage_response=homepage, baseline_404=baseline_404)
    if not detection["detected"]:
        return findings

    version_hints = list(detection.get("versions", []))
    version_hints.extend(_versions_from_wp_json(client, base_url, baseline_404, homepage))
    version_hints.extend(_versions_from_posts_endpoint(client, base_url, baseline_404, homepage))
    version_hints = _dedupe_version_hints(version_hints)

    findings.append(_wordpress_detected_finding(base_url, detection, version_hints))

    best = _best_version_hint(version_hints)
    if best and best["version"] in vulnerable_versions and best.get("confidence") in {"High", "Medium"}:
        findings.append(
            Finding(
                title="Potentially vulnerable WordPress REST API content injection version detected",
                severity="High",
                confidence="High" if best.get("confidence") == "High" else "Medium",
                category="Vulnerable WordPress Core",
                description="The visible WordPress core version matches a historical REST API content injection risk version. This scanner did not attempt content modification.",
                evidence=_evidence(best, version_hints),
                recommendation="Upgrade WordPress immediately. Review post/page revision history for unauthorized changes and restrict REST API exposure if not needed.",
                url=base_url,
                status="confirmed" if best.get("confidence") == "High" else "suspected",
                verified=best.get("confidence") == "High",
                manual_verification_required=best.get("confidence") != "High",
                false_positive_risk="Low" if best.get("confidence") == "High" else "Medium",
                cwe_id="CWE-862",
                owasp_category="A01:2021-Broken Access Control",
                scanner="wordpress_content_injection",
                safe_check=True,
            )
        )

    return findings


def _wordpress_detected_finding(base_url, detection, version_hints):
    confidence = "High" if detection.get("indicators") and version_hints else "Medium"
    version_text = version_hints or "not confirmed"
    return Finding(
        title="WordPress installation detected",
        severity="Info",
        confidence=confidence,
        category="Technology Detection",
        description="WordPress was detected using safe public fingerprints. Version-specific risk is only reported when a vulnerable version is visible.",
        evidence=(
            f"Matched indicators: {detection.get('indicators', [])}\n"
            f"Version hints: {version_text}\n"
            "Methods used: GET only"
        ),
        recommendation="Keep WordPress core and plugins updated. If version is unknown, verify manually from authenticated admin or server inventory.",
        url=base_url,
        status="informational",
        false_positive_risk="Low" if confidence == "High" else "Medium",
        cwe_id="CWE-200",
        owasp_category="A05:2021-Security Misconfiguration",
        scanner="wordpress_content_injection",
        safe_check=True,
    )


def _versions_from_wp_json(client, base_url, baseline_404, homepage_response):
    versions = []
    res = client.request("GET", urljoin(base_url, "/wp-json/"))
    if not _usable_response(res, baseline_404, homepage_response):
        return versions

    text = getattr(res, "text", "") or ""
    try:
        data = res.json()
    except (ValueError, AttributeError):
        try:
            data = json.loads(text)
        except ValueError:
            data = None

    if isinstance(data, dict):
        for key in ("version", "generator"):
            value = data.get(key)
            version = _extract_version(str(value or ""))
            if version:
                versions.append({"version": version, "source": f"wp-json {key}", "confidence": "Medium"})

    version = _extract_version(text)
    if version and "wordpress" in text.lower():
        versions.append({"version": version, "source": "wp-json body", "confidence": "Medium"})

    return versions


def _versions_from_posts_endpoint(client, base_url, baseline_404, homepage_response):
    versions = []
    res = client.request("GET", urljoin(base_url, "/wp-json/wp/v2/posts"))
    if not _usable_response(res, baseline_404, homepage_response):
        return versions
    text = getattr(res, "text", "") or ""
    if "wp/v2" in text.lower() or text.strip().startswith("["):
        versions.append({"version": "", "source": "REST posts endpoint reachable", "confidence": "Low"})
    return versions


def _usable_response(response, baseline_404, homepage_response):
    if not response or getattr(response, "status_code", None) not in (200, 401, 403):
        return False
    classification = classify_response(response, baseline_404)
    if classification["type"] in {ResponseType.SOFT_404, ResponseType.SPA_FALLBACK}:
        return False
    if is_same_as_homepage(response, homepage_response):
        return False
    return True


def _best_version_hint(version_hints):
    usable = [hint for hint in version_hints if hint.get("version")]
    if not usable:
        return None
    priority = {"High": 0, "Medium": 1, "Low": 2}
    return sorted(usable, key=lambda hint: priority.get(hint.get("confidence"), 9))[0]


def _dedupe_version_hints(version_hints):
    seen = set()
    result = []
    for hint in version_hints:
        key = (hint.get("version"), hint.get("source"))
        if key in seen:
            continue
        seen.add(key)
        result.append(hint)
    return result


def _extract_version(text):
    match = re.search(r"\b([0-9]+\.[0-9]+(?:\.[0-9]+)?)\b", text or "")
    return match.group(1) if match else ""


def _evidence(best, version_hints):
    safe_hints = redact_evidence(str(version_hints), max_length=500)
    return (
        f"Exposed version: {best.get('version')}\n"
        f"Version source: {best.get('source')}\n"
        f"Version confidence: {best.get('confidence')}\n"
        f"All version hints: {safe_hints}\n"
        "Methods used: GET only; no post/page modification attempted."
    )
