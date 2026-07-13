"""
Scanner: pretalx File-Read Risk Fingerprinting

Detects pretalx exposure and optional configured vulnerable versions related to
CVE-2023-28459. It does not attempt file-read, traversal, or private media
access.
"""

import re

from core.baseline import is_same_as_homepage
from core.evidence_store import redact_evidence
from core.finding import Finding
from core.response_classifier import ResponseType, classify_response
from core.scanner_registry import scanner_metadata
from core.utils import join_url


SCANNER_METADATA = scanner_metadata("pretalx_file_read")

PRETALX_PATHS = ["/", "/orga/", "/cfp/"]
PRETALX_FINGERPRINTS = ("pretalx", "pretalx.com", "/orga/", "/cfp/", "Call for Participation", "Powered by pretalx")


def scan_pretalx_file_read(
    client,
    base_url,
    vulnerable_versions=None,
    baseline_404=None,
    homepage_response=None,
):
    vulnerable_versions = set(vulnerable_versions or [])
    observations = []

    for path in PRETALX_PATHS:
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
        version = extract_pretalx_version(res)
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

    findings = [_pretalx_detected_finding(base_url, observations, bool(vulnerable_versions))]
    best_version = next((obs["version"] for obs in observations if obs["version"]), "")
    if best_version and best_version in vulnerable_versions:
        findings.append(_pretalx_vulnerable_finding(base_url, observations, best_version))
    return findings


def extract_pretalx_version(response):
    headers = getattr(response, "headers", {}) or {}
    haystack = " ".join(str(value) for value in headers.values()) + "\n" + (getattr(response, "text", "") or "")
    patterns = [
        r"(?i)\bpretalx[/\s:-]*v?([0-9]+\.[0-9]+(?:\.[0-9]+)?)",
        r"(?i)[\"']version[\"']\s*:\s*[\"']([0-9]+\.[0-9]+(?:\.[0-9]+)?)",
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
    return [fingerprint for fingerprint in PRETALX_FINGERPRINTS if fingerprint.lower() in lower]


def _pretalx_detected_finding(base_url, observations, has_vulnerable_config):
    matched = sorted({item for obs in observations for item in obs["matched"]})
    versions = sorted({obs["version"] for obs in observations if obs["version"]})
    sample = observations[0]
    note = (
        "Configured vulnerable version list is empty; no vulnerability claim is made."
        if not has_vulnerable_config
        else "Configured vulnerable versions will be checked against visible exact versions."
    )
    return Finding(
        title="pretalx instance detected",
        severity="Info",
        confidence="High" if len(matched) >= 2 or versions else "Medium",
        category="Technology Detection",
        description="pretalx fingerprints were observed in safe public responses.",
        evidence=_evidence(observations, matched, versions, note),
        recommendation="Ensure pretalx is updated and not exposing private files or admin paths.",
        url=sample["url"] or base_url,
        status="informational",
        response_type=sample["classification"]["type"],
        false_positive_risk="Low" if matched else "Medium",
        cwe_id="CWE-200",
        owasp_category="A05:2021-Security Misconfiguration",
        scanner="pretalx_file_read",
        safe_check=True,
    )


def _pretalx_vulnerable_finding(base_url, observations, version):
    sample = next((obs for obs in observations if obs["version"] == version), observations[0])
    return Finding(
        title="Potentially vulnerable pretalx version detected for CVE-2023-28459",
        severity="High",
        confidence="High",
        category="Vulnerable Application",
        description="A visible pretalx version matches the configured CVE-2023-28459 vulnerable version list. This scanner did not attempt file-read exploitation.",
        evidence=_evidence(
            observations,
            sorted({item for obs in observations for item in obs["matched"]}),
            [version],
            "Exact configured version match.",
        ),
        recommendation="Upgrade pretalx to a patched version, review file access logs, and rotate exposed secrets if file disclosure is suspected.",
        url=sample["url"] or base_url,
        status="confirmed",
        verified=True,
        response_type=sample["classification"]["type"],
        false_positive_risk="Low",
        cwe_id="CWE-22",
        owasp_category="A01:2021-Broken Access Control",
        scanner="pretalx_file_read",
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
