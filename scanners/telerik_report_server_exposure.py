"""
Scanner: Telerik Report Server Exposure

Detects Telerik Report Server login/admin surfaces and optional configured
vulnerable versions. It does not bypass authentication, create users, call admin
modification APIs, use default credentials, or send exploit payloads.
"""

import re

from core.baseline import is_same_as_homepage
from core.evidence_store import redact_evidence
from core.finding import Finding
from core.response_classifier import ResponseType, classify_response
from core.scanner_registry import scanner_metadata
from core.utils import join_url


SCANNER_METADATA = scanner_metadata("telerik_report_server_exposure")

TELERIK_PATHS = ["/", "/Account/Login", "/ReportServer", "/ReportServer/Account/Login", "/api/"]
TELERIK_FINGERPRINTS = ("Telerik Report Server", "Report Server", "Telerik", "Progress Telerik", "reportserver")


def scan_telerik_report_server_exposure(
    client,
    base_url,
    vulnerable_versions=None,
    baseline_404=None,
    homepage_response=None,
):
    vulnerable_versions = set(vulnerable_versions or [])
    observations = []

    for path in TELERIK_PATHS:
        url = join_url(base_url, path)
        res = homepage_response if path == "/" and homepage_response is not None else client.request("GET", url)
        if not res or getattr(res, "status_code", None) not in (200, 401, 403):
            continue

        classification = classify_response(res, baseline_404)
        if classification["type"] in {ResponseType.SOFT_404, ResponseType.SPA_FALLBACK}:
            continue
        if path != "/" and is_same_as_homepage(res, homepage_response):
            continue

        matched = _matched_fingerprints(res)
        version = extract_telerik_report_server_version(res)
        if matched or version:
            observations.append(
                {
                    "path": path,
                    "url": url,
                    "response": res,
                    "classification": classification,
                    "matched": matched,
                    "version": version,
                }
            )

    if not observations:
        return []

    findings = [_telerik_exposure_finding(base_url, observations)]
    best_version = next((obs["version"] for obs in observations if obs["version"]), "")
    if best_version and best_version in vulnerable_versions:
        findings.append(_telerik_vulnerable_finding(base_url, observations, best_version))
    return findings


def extract_telerik_report_server_version(response):
    headers = getattr(response, "headers", {}) or {}
    haystack = " ".join(str(value) for value in headers.values()) + "\n" + (getattr(response, "text", "") or "")
    patterns = [
        r"(?i)(?:Telerik Report Server|Report Server|Progress Telerik)[/\s:-]*v?([0-9]+\.[0-9]+(?:\.[0-9]+){0,2})",
        r"(?i)reportserver[/_-]([0-9]+\.[0-9]+(?:\.[0-9]+){0,2})",
        r"(?i)[\"']version[\"']\s*:\s*[\"']([0-9]+\.[0-9]+(?:\.[0-9]+){0,2})",
    ]
    for pattern in patterns:
        match = re.search(pattern, haystack)
        if match:
            return match.group(1)
    return ""


def _matched_fingerprints(response):
    headers = getattr(response, "headers", {}) or {}
    haystack = (
        " ".join(f"{key}: {value}" for key, value in headers.items()) + "\n" + (getattr(response, "text", "") or "")
    )
    lower = haystack.lower()
    return [fingerprint for fingerprint in TELERIK_FINGERPRINTS if fingerprint.lower() in lower]


def _telerik_exposure_finding(base_url, observations):
    matched = sorted({item for obs in observations for item in obs["matched"]})
    versions = sorted({obs["version"] for obs in observations if obs["version"]})
    sample = observations[0]
    return Finding(
        title="Telerik Report Server interface exposed",
        severity="Medium",
        confidence="High" if matched else "Medium",
        category="Exposed Management Interface",
        description="Telerik Report Server fingerprints were observed on public login/admin paths. This scanner did not attempt authentication bypass.",
        evidence=_evidence(observations, matched, versions, "Exposure detection only; no auth bypass attempted."),
        recommendation="Restrict Telerik Report Server access to trusted networks, update to a patched version, enforce strong authentication, and monitor admin/API activity.",
        url=sample["url"] or base_url,
        status="confirmed" if matched else "suspected",
        verified=bool(matched),
        response_type=sample["classification"]["type"],
        manual_verification_required=not bool(matched),
        false_positive_risk="Low" if matched else "Medium",
        cwe_id="CWE-284",
        owasp_category="A01:2021-Broken Access Control",
        scanner="telerik_report_server_exposure",
        safe_check=True,
    )


def _telerik_vulnerable_finding(base_url, observations, version):
    sample = next((obs for obs in observations if obs["version"] == version), observations[0])
    return Finding(
        title="Potentially vulnerable Telerik Report Server version detected",
        severity="High",
        confidence="High",
        category="Vulnerable Application",
        description="A visible Telerik Report Server version matches the configured vulnerable version list. This scanner did not attempt authentication bypass.",
        evidence=_evidence(
            observations,
            sorted({item for obs in observations for item in obs["matched"]}),
            [version],
            "Exact configured version match.",
        ),
        recommendation="Upgrade Telerik Report Server according to vendor advisory and review logs for unauthorized admin/API access.",
        url=sample["url"] or base_url,
        status="confirmed",
        verified=True,
        response_type=sample["classification"]["type"],
        false_positive_risk="Low",
        cwe_id="CWE-1104",
        owasp_category="A06:2021-Vulnerable and Outdated Components",
        scanner="telerik_report_server_exposure",
        safe_check=True,
    )


def _evidence(observations, matched, versions, note):
    sample = observations[0]["response"]
    snippet = redact_evidence((getattr(sample, "text", "") or "")[:260])
    return (
        f"Paths checked: {[obs['path'] for obs in observations]}\n"
        f"Matched fingerprints: {matched}\n"
        f"Visible versions: {versions}\n"
        f"Note: {note}\n"
        f"Sample status: {getattr(sample, 'status_code', '')}\n"
        f"Sample snippet: {snippet}"
    )
