"""
Scanner: Grafana Exposure

Detects Grafana fingerprints and risky visible versions without attempting
plugin traversal or file reads.
"""

import json
import re

from core.baseline import is_same_as_homepage
from core.evidence_store import redact_evidence
from core.finding import Finding
from core.response_classifier import ResponseType, classify_response
from core.scanner_registry import scanner_metadata
from core.utils import join_url


SCANNER_METADATA = scanner_metadata("grafana_exposure")

GRAFANA_PATHS = ["/", "/login", "/public/build/", "/api/health"]
GRAFANA_KEYWORDS = ("Grafana", "grafana-app", "window.grafanaBootData", "X-Grafana")


def scan_grafana_exposure(client, base_url, baseline_404=None, homepage_response=None):
    observations = []

    for path in GRAFANA_PATHS:
        url = join_url(base_url, path)
        res = homepage_response if path == "/" and homepage_response is not None else client.request("GET", url)
        if not res or getattr(res, "status_code", None) not in (200, 401, 403):
            continue

        classification = classify_response(res, baseline_404)
        if classification["type"] in {ResponseType.SOFT_404, ResponseType.SPA_FALLBACK}:
            continue
        if path != "/" and is_same_as_homepage(res, homepage_response) and not _matched_keywords(res):
            continue

        matched = _matched_keywords(res)
        version = extract_grafana_version(res)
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

    findings = [_grafana_detected_finding(base_url, observations)]
    version = _best_version(observations)
    if version and is_vulnerable_grafana_version(version):
        findings.append(_grafana_version_finding(base_url, observations, version))
    return findings


def extract_grafana_version(response):
    text = getattr(response, "text", "") or ""
    headers = getattr(response, "headers", {}) or {}

    for value in headers.values():
        version = _extract_version_from_text(str(value))
        if version:
            return version

    if "application/json" in headers.get("Content-Type", "").lower():
        try:
            data = response.json()
        except (ValueError, AttributeError):
            try:
                data = json.loads(text)
            except ValueError:
                data = None
        if isinstance(data, dict):
            for key in ("version", "commit"):
                version = _extract_version_from_text(str(data.get(key, "")))
                if version:
                    return version

    return _extract_version_from_text(text)


def is_vulnerable_grafana_version(version):
    parsed = _version_tuple(version)
    if not parsed:
        return False
    major, minor, patch = parsed
    if major != 8:
        return False
    fixed_by_minor = {0: 7, 1: 8, 2: 7, 3: 1}
    if minor not in fixed_by_minor:
        return False
    return patch < fixed_by_minor[minor]


def _grafana_detected_finding(base_url, observations):
    strong = any(obs["matched"] or obs["version"] for obs in observations)
    matched = sorted({keyword for obs in observations for keyword in obs["matched"]})
    versions = sorted({obs["version"] for obs in observations if obs["version"]})
    sample = observations[0]
    return Finding(
        title="Grafana instance detected",
        severity="Info",
        confidence="High" if strong else "Medium",
        category="Technology Fingerprint",
        description="Grafana fingerprints were observed in safe public responses.",
        evidence=_evidence(observations, matched, versions),
        recommendation="Restrict Grafana access where possible, keep Grafana updated, and avoid exposing admin interfaces publicly.",
        url=sample["url"] or base_url,
        status="informational",
        response_type=sample["classification"]["type"],
        false_positive_risk="Low" if matched else "Medium",
        cwe_id="CWE-200",
        owasp_category="A05:2021 Security Misconfiguration",
        scanner="grafana_exposure",
        safe_check=True,
    )


def _grafana_version_finding(base_url, observations, version):
    sample = next((obs for obs in observations if obs["version"] == version), observations[0])
    return Finding(
        title="Potentially vulnerable Grafana version exposed",
        severity="Medium",
        confidence="High" if sample["matched"] else "Medium",
        category="Vulnerable and Outdated Components",
        description="A visible Grafana version is in a range associated with historical plugin traversal file disclosure risk.",
        evidence=_evidence(
            observations, sorted({keyword for obs in observations for keyword in obs["matched"]}), [version]
        ),
        recommendation="Upgrade Grafana to a fixed version, restrict public access, and rotate secrets if file disclosure is suspected.",
        url=sample["url"] or base_url,
        status="suspected",
        response_type=sample["classification"]["type"],
        manual_verification_required=True,
        false_positive_risk="Medium",
        cwe_id="CWE-1104",
        owasp_category="A06:2021 Vulnerable and Outdated Components",
        scanner="grafana_exposure",
        safe_check=True,
    )


def _matched_keywords(response):
    headers = getattr(response, "headers", {}) or {}
    haystack = (
        " ".join(f"{key}: {value}" for key, value in headers.items()) + "\n" + (getattr(response, "text", "") or "")
    )
    haystack_lower = haystack.lower()
    return [keyword for keyword in GRAFANA_KEYWORDS if keyword.lower() in haystack_lower]


def _best_version(observations):
    versions = [obs["version"] for obs in observations if obs["version"]]
    return versions[0] if versions else None


def _extract_version_from_text(text):
    patterns = [
        r"(?i)\bgrafana[/\s:-]*v?([0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.]+)?)",
        r"(?i)[\"']version[\"']\s*:\s*[\"']([0-9]+\.[0-9]+\.[0-9]+(?:-[A-Za-z0-9.]+)?)",
        r"(?i)\bv?([0-9]+\.[0-9]+\.[0-9]+(?:-beta[0-9]+)?)\b",
    ]
    for pattern in patterns:
        match = re.search(pattern, text or "")
        if match:
            return match.group(1)
    return ""


def _version_tuple(version):
    match = re.match(r"^([0-9]+)\.([0-9]+)\.([0-9]+)", version or "")
    if not match:
        return None
    return tuple(int(part) for part in match.groups())


def _evidence(observations, matched, versions):
    sample_paths = [obs["path"] for obs in observations[:5]]
    sample = observations[0]["response"]
    snippet = redact_evidence((getattr(sample, "text", "") or "")[:240])
    return (
        f"Paths checked: {sample_paths}\n"
        f"Matched keywords: {matched}\n"
        f"Visible versions: {versions}\n"
        f"Sample status: {getattr(sample, 'status_code', '')}\n"
        f"Sample snippet: {snippet}"
    )
