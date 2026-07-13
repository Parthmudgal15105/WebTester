"""
Scanner: Legacy Framework and Management Interface Exposure

Safe fingerprinting for exposed Apache Axis2 and Cisco ASA/FTD web portals.
No traversal or file-read probes are sent.
"""

from core.baseline import is_same_as_homepage
from core.evidence_store import redact_evidence
from core.finding import Finding
from core.response_classifier import ResponseType, classify_response
from core.scanner_registry import scanner_metadata
from core.utils import join_url


SCANNER_METADATA = scanner_metadata("legacy_framework_exposure")

AXIS_PATHS = ["/axis2/", "/axis2/services/", "/axis2/services/listServices", "/axis2-admin/"]
AXIS_KEYWORDS = ("Axis2", "listServices", "Available services", "Apache Axis")
CISCO_KEYWORDS = ("Cisco ASA", "Cisco SSL VPN", "WebVPN", "+CSCOE+", "+CSCOU+", "ASA", "Firepower")


def scan_legacy_framework_exposure(client, base_url, baseline_404=None, homepage_response=None):
    findings = []
    findings.extend(_scan_axis2(client, base_url, baseline_404, homepage_response))
    cisco = _scan_cisco_portal(client, base_url, baseline_404, homepage_response)
    if cisco:
        findings.append(cisco)
    return findings


def _scan_axis2(client, base_url, baseline_404, homepage_response):
    findings = []
    for path in AXIS_PATHS:
        url = join_url(base_url, path)
        res = client.request("GET", url)
        if not res or getattr(res, "status_code", None) != 200:
            continue

        classification = classify_response(res, baseline_404)
        if classification["type"] in {ResponseType.SOFT_404, ResponseType.SPA_FALLBACK}:
            continue
        if path != "/" and is_same_as_homepage(res, homepage_response):
            continue

        matched = _matched_keywords(_response_haystack(res), AXIS_KEYWORDS)
        if not matched:
            continue

        severity = "Medium" if "listServices" in matched or "Available services" in matched else "Low"
        findings.append(
            Finding(
                title="Apache Axis2 service endpoint exposed",
                severity=severity,
                confidence="High",
                category="Legacy Framework Exposure",
                description="An Apache Axis2 endpoint appears publicly reachable based on product-specific page content.",
                evidence=_evidence(path, res, classification, matched),
                recommendation="Restrict Axis2 endpoints, remove unused Axis2 services, update Axis2, and avoid storing cleartext credentials in configuration files.",
                url=url,
                status="confirmed",
                response_type=classification["type"],
                false_positive_risk="Low",
                cwe_id="CWE-284",
                owasp_category="A01:2021 Broken Access Control",
                scanner="legacy_framework_exposure",
                safe_check=True,
            )
        )
        break
    return findings


def _scan_cisco_portal(client, base_url, baseline_404, homepage_response):
    res = homepage_response or client.request("GET", base_url)
    if not res or getattr(res, "status_code", None) != 200:
        return None

    classification = classify_response(res, baseline_404)
    if classification["type"] in {ResponseType.SOFT_404, ResponseType.SPA_FALLBACK}:
        return None

    matched = _matched_keywords(_response_haystack(res), CISCO_KEYWORDS)
    if not matched:
        return None

    strong = any(
        keyword in matched for keyword in ("Cisco ASA", "Cisco SSL VPN", "WebVPN", "+CSCOE+", "+CSCOU+", "Firepower")
    )
    return Finding(
        title="Cisco ASA/FTD web portal exposed",
        severity="Low" if strong else "Info",
        confidence="High" if strong else "Medium",
        category="Exposed Management/VPN Interface",
        description="The target homepage or headers contain Cisco ASA/FTD VPN or management portal fingerprints.",
        evidence=_evidence("/", res, classification, matched),
        recommendation="Restrict management/VPN interfaces to trusted networks, patch ASA/FTD, and monitor for traversal attempts.",
        url=base_url,
        status="confirmed" if strong else "informational",
        response_type=classification["type"],
        false_positive_risk="Low" if strong else "Medium",
        cwe_id="CWE-284",
        owasp_category="A01:2021 Broken Access Control",
        scanner="legacy_framework_exposure",
        safe_check=True,
    )


def _response_haystack(response):
    headers = " ".join(f"{key}: {value}" for key, value in getattr(response, "headers", {}).items())
    return f"{headers}\n{getattr(response, 'text', '') or ''}"


def _matched_keywords(text, keywords):
    text_lower = (text or "").lower()
    return [keyword for keyword in keywords if keyword.lower() in text_lower]


def _evidence(path, response, classification, matched):
    snippet = redact_evidence(getattr(response, "text", "")[:240])
    return (
        f"Path checked: {path}\n"
        f"Status: {getattr(response, 'status_code', '')}\n"
        f"Content-Type: {classification.get('content_type', '')}\n"
        f"Matched keywords: {matched}\n"
        f"Snippet: {snippet}"
    )
