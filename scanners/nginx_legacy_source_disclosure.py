"""
Scanner: Legacy nginx Source Disclosure Risk

Checks only the Server header for legacy nginx versions associated with source
disclosure risk. It does not request source files.
"""

import re

from core.finding import Finding
from core.scanner_registry import scanner_metadata


SCANNER_METADATA = scanner_metadata("nginx_legacy_source_disclosure")


def scan_nginx_legacy_source_disclosure(client, base_url, homepage_response=None):
    res = homepage_response or client.request("GET", base_url)
    if not res:
        return []

    server = (getattr(res, "headers", {}) or {}).get("Server", "")
    version = extract_nginx_version(server)
    if not version or not is_vulnerable_nginx_version(version):
        return []

    return [
        Finding(
            title="Legacy nginx version exposed",
            severity="Medium",
            confidence="High",
            category="Outdated Server Version",
            description="The Server header exposes a legacy nginx version associated with historical source disclosure risk.",
            evidence=f"Server header: {server}\nDetected nginx version: {version}",
            recommendation="Upgrade nginx, hide version headers, review source exposure risk, and rotate secrets if source disclosure is suspected.",
            url=base_url,
            status="suspected",
            manual_verification_required=True,
            false_positive_risk="Medium",
            cwe_id="CWE-1104",
            owasp_category="A06:2021 Vulnerable and Outdated Components",
            scanner="nginx_legacy_source_disclosure",
            safe_check=True,
        )
    ]


def extract_nginx_version(server_header):
    match = re.search(r"nginx/([0-9]+\.[0-9]+\.[0-9]+)", server_header or "", flags=re.I)
    return match.group(1) if match else ""


def is_vulnerable_nginx_version(version):
    parsed = _version_tuple(version)
    if not parsed:
        return False
    return _in_range(parsed, (0, 7, 56), (0, 7, 65)) or _in_range(parsed, (0, 8, 33), (0, 8, 39))


def _version_tuple(version):
    match = re.match(r"^([0-9]+)\.([0-9]+)\.([0-9]+)$", version or "")
    if not match:
        return None
    return tuple(int(part) for part in match.groups())


def _in_range(value, lower, upper):
    return lower <= value <= upper
