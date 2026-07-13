"""
Scanner: WordPress Backup and Migration Plugin Exposure

Safely detects public plugin presence and visible risky versions. It does not
download wp-config.php, parse wp_users hashes, crack hashes, or send traversal
payloads.
"""

from core.evidence_store import redact_evidence
from core.finding import Finding
from core.scanner_registry import scanner_metadata
from scanners.wordpress import detect_plugin, detect_wordpress, extract_stable_tag_or_version


SCANNER_METADATA = scanner_metadata("wordpress_backup_plugins")


PLUGIN_CHECKS = {
    "duplicator": {
        "display": "WordPress Duplicator",
        "detected_title": "WordPress Duplicator plugin detected",
        "vulnerable_title": "Potentially vulnerable WordPress Duplicator version detected",
        "is_vulnerable": lambda version: version_in_range(version, "1.3.24", "1.3.26"),
        "recommendation": "Update Duplicator immediately and check for exposed wp-config.php or backup archives. Rotate database credentials if exposure is suspected.",
    },
    "simple-backup": {
        "display": "WordPress Simple Backup",
        "detected_title": "WordPress Simple Backup plugin detected",
        "vulnerable_title": "Potentially vulnerable WordPress Simple Backup version detected",
        "is_vulnerable": lambda version: normalize_version(version) == normalize_version("2.7.10"),
        "recommendation": "Update Simple Backup immediately, remove exposed backups, and rotate credentials if backup exposure is suspected.",
    },
    "boldgrid-backup": {
        "display": "WordPress Total Upkeep/BoldGrid Backup",
        "detected_title": "WordPress Total Upkeep/BoldGrid Backup plugin detected",
        "vulnerable_title": "Potentially vulnerable Total Upkeep/BoldGrid Backup version detected",
        "is_vulnerable": lambda version: bool(normalize_version(version))
        and normalize_version(version) < normalize_version("1.14.10"),
        "recommendation": "Update plugin, move backups outside web root, block backup directories, and rotate credentials if backups were exposed.",
    },
}


def scan_wordpress_backup_plugins(client, base_url, baseline_404=None, homepage_response=None):
    wp = detect_wordpress(client, base_url, homepage_response=homepage_response, baseline_404=baseline_404)
    if not wp["detected"]:
        return []

    findings = []
    for slug, meta in PLUGIN_CHECKS.items():
        detected = detect_plugin(client, base_url, slug, homepage_response=homepage_response, baseline_404=baseline_404)
        if not detected["detected"]:
            continue

        version = detected["version"] or extract_stable_tag_or_version(detected["readme"])
        findings.append(_plugin_detected_finding(base_url, slug, meta, detected, version))

        if version and meta["is_vulnerable"](version):
            findings.append(_vulnerable_plugin_finding(base_url, slug, meta, detected, version))

    return findings


def version_in_range(version, lower, upper):
    parsed = normalize_version(version)
    return bool(parsed) and normalize_version(lower) <= parsed <= normalize_version(upper)


def normalize_version(version):
    parts = []
    for piece in (version or "").split("."):
        if not piece.isdigit():
            break
        parts.append(int(piece))
    if not parts:
        return ()
    while len(parts) < 4:
        parts.append(0)
    return tuple(parts[:4])


def _plugin_detected_finding(base_url, slug, meta, detected, version):
    return Finding(
        title=meta["detected_title"],
        severity="Info",
        confidence="High" if version else "Medium",
        category="WordPress Plugin Exposure",
        description=f"{meta['display']} appears to be publicly detectable from plugin paths.",
        evidence=_evidence(slug, detected, version),
        recommendation="Remove unused plugins, keep plugins updated, and block direct access to plugin metadata where practical.",
        url=detected["plugin_url"] or base_url,
        status="informational",
        false_positive_risk="Low" if version else "Medium",
        cwe_id="CWE-200",
        owasp_category="A05:2021 Security Misconfiguration",
        scanner="wordpress_backup_plugins",
        safe_check=True,
    )


def _vulnerable_plugin_finding(base_url, slug, meta, detected, version):
    return Finding(
        title=meta["vulnerable_title"],
        severity="High",
        confidence="High",
        category="Vulnerable and Outdated Components",
        description=f"A visible {meta['display']} version matches a known vulnerable range.",
        evidence=_evidence(slug, detected, version),
        recommendation=meta["recommendation"],
        url=detected["plugin_url"] or base_url,
        status="confirmed",
        false_positive_risk="Low",
        cwe_id="CWE-1104",
        owasp_category="A06:2021 Vulnerable and Outdated Components",
        scanner="wordpress_backup_plugins",
        safe_check=True,
    )


def _evidence(slug, detected, version):
    snippet = redact_evidence((detected.get("readme") or "")[:280])
    return (
        f"Plugin slug: {slug}\n"
        f"Indicators: {detected.get('indicators', [])}\n"
        f"Visible version: {version or 'not found'}\n"
        f"Snippet: {snippet}"
    )
