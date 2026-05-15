"""
Scanner metadata and profile selection.

Profiles are intentionally conservative:
- passive: reads the target and linked public assets only.
- standard: adds low-risk checks that may request common public paths.
- aggressive: adds probe-based checks and requires explicit permission.
"""

from dataclasses import dataclass
from typing import Dict, Iterable, List, Mapping, Optional, Sequence


RISK_SAFE = "safe"
RISK_LOW = "low"
RISK_AGGRESSIVE = "aggressive"

SCAN_PASSIVE = "passive"
SCAN_ACTIVE = "active"


SCANNER_METADATA: Dict[str, Dict[str, str]] = {
    "https": {
        "name": "HTTPS & TLS Certificate",
        "risk_level": RISK_SAFE,
        "scan_type": SCAN_PASSIVE,
        "description": "Checks HTTPS usage, HTTP-to-HTTPS redirect, and TLS certificate metadata.",
    },
    "headers": {
        "name": "Security Headers",
        "risk_level": RISK_SAFE,
        "scan_type": SCAN_PASSIVE,
        "description": "Checks common browser security headers on the target response.",
    },
    "cookies": {
        "name": "Cookie Security",
        "risk_level": RISK_SAFE,
        "scan_type": SCAN_PASSIVE,
        "description": "Reviews Set-Cookie attributes for Secure, HttpOnly, and SameSite.",
    },
    "cors": {
        "name": "CORS Misconfiguration",
        "risk_level": RISK_LOW,
        "scan_type": SCAN_ACTIVE,
        "description": "Sends safe Origin headers to detect overly broad CORS policy.",
    },
    "methods": {
        "name": "HTTP Methods",
        "risk_level": RISK_LOW,
        "scan_type": SCAN_ACTIVE,
        "description": "Uses OPTIONS only to detect advertised risky HTTP methods.",
    },
    "http_put_detection": {
        "name": "HTTP PUT/Risky Method Detection",
        "risk_level": RISK_SAFE,
        "scan_type": SCAN_PASSIVE,
        "description": "Uses OPTIONS only to detect advertised PUT, TRACE, and other risky methods.",
    },
    "exposed_files": {
        "name": "Exposed Files & Paths",
        "risk_level": RISK_LOW,
        "scan_type": SCAN_ACTIVE,
        "description": "Requests known public paths and confirms exposure only with file-specific evidence.",
    },
    "auth": {
        "name": "Authentication",
        "risk_level": RISK_LOW,
        "scan_type": SCAN_ACTIVE,
        "description": "Checks configured protected API endpoints for safe authentication-denial behavior.",
    },
    "jwt": {
        "name": "JWT Analysis",
        "risk_level": RISK_SAFE,
        "scan_type": SCAN_PASSIVE,
        "description": "Locally inspects a configured JWT value without sending it to the target.",
    },
    "xss": {
        "name": "Reflected XSS Indicators",
        "risk_level": RISK_AGGRESSIVE,
        "scan_type": SCAN_ACTIVE,
        "description": "Probe-based reflection checks; disabled unless aggressive mode is authorized.",
    },
    "injection": {
        "name": "SQL/NoSQL Injection Indicators",
        "risk_level": RISK_AGGRESSIVE,
        "scan_type": SCAN_ACTIVE,
        "description": "Probe-based error-signature checks; disabled unless aggressive mode is authorized.",
    },
    "ssti": {
        "name": "Template Injection (SSTI)",
        "risk_level": RISK_AGGRESSIVE,
        "scan_type": SCAN_ACTIVE,
        "description": "Probe-based template-expression checks; disabled unless aggressive mode is authorized.",
    },
    "error_leakage": {
        "name": "Error Leakage & Stack Traces",
        "risk_level": RISK_LOW,
        "scan_type": SCAN_ACTIVE,
        "description": "Sends malformed but non-destructive inputs to look for technical error disclosure.",
    },
    "js_secrets": {
        "name": "JavaScript Secrets",
        "risk_level": RISK_SAFE,
        "scan_type": SCAN_PASSIVE,
        "description": "Fetches referenced JavaScript assets and looks for exposed client-side secrets.",
    },
    "sourcemaps": {
        "name": "Source Map Exposure",
        "risk_level": RISK_LOW,
        "scan_type": SCAN_ACTIVE,
        "description": "Checks for linked or predictable source map files.",
    },
    "rate_limit": {
        "name": "Rate Limiting",
        "risk_level": RISK_AGGRESSIVE,
        "scan_type": SCAN_ACTIVE,
        "description": "Runs capped low-rate request probes; disabled unless aggressive mode is authorized.",
    },
    "api_discovery": {
        "name": "API Discovery & Security",
        "risk_level": RISK_LOW,
        "scan_type": SCAN_ACTIVE,
        "description": "Looks for public API documentation and excessive JSON fields using safe requests.",
    },
    "sensitive_api_response": {
        "name": "Sensitive API Response Fields",
        "risk_level": RISK_LOW,
        "scan_type": SCAN_ACTIVE,
        "description": "Parses JSON recursively for sensitive response fields such as tokens, hashes, and payment identifiers.",
    },
    "response_diff": {
        "name": "Response Diff Authorization Matrix",
        "risk_level": RISK_LOW,
        "scan_type": SCAN_ACTIVE,
        "description": "Compares endpoint responses across anonymous, normal, second-user, and admin profiles.",
    },
    "authorization_matrix": {
        "name": "Authorization Matrix",
        "risk_level": RISK_LOW,
        "scan_type": SCAN_ACTIVE,
        "description": "Runs configured access-control checks across anonymous, normal-user, second-user, and admin profiles.",
    },
    "session_lifecycle": {
        "name": "Token/Session Lifecycle",
        "risk_level": RISK_LOW,
        "scan_type": SCAN_ACTIVE,
        "description": "Checks JWT lifetime and verifies modified/alg=none tokens are rejected.",
    },
    "csrf": {
        "name": "CSRF Context",
        "risk_level": RISK_LOW,
        "scan_type": SCAN_ACTIVE,
        "description": "Checks cookie-based auth CSRF posture and SameSite attributes.",
    },
    "resource_consumption": {
        "name": "Resource Consumption Limits",
        "risk_level": RISK_LOW,
        "scan_type": SCAN_ACTIVE,
        "description": "Runs safe request-size, pagination, and optional deep JSON limit checks.",
    },
    "business_logic": {
        "name": "Business Logic Test Templates",
        "risk_level": RISK_SAFE,
        "scan_type": SCAN_PASSIVE,
        "description": "Generates guided business logic testing workflows for domain-specific validation.",
    },
    "race_condition": {
        "name": "Race Condition Test Templates",
        "risk_level": RISK_SAFE,
        "scan_type": SCAN_PASSIVE,
        "description": "Generates safe duplicate-request and race-condition test plans.",
    },
    "api_inventory": {
        "name": "API Inventory and Shadow API Detection",
        "risk_level": RISK_SAFE,
        "scan_type": SCAN_PASSIVE,
        "description": "Analyzes discovered/imported endpoints for deprecated, internal, undocumented, and API-doc exposure.",
    },
    "csp": {
        "name": "Content Security Policy Evaluator",
        "risk_level": RISK_SAFE,
        "scan_type": SCAN_PASSIVE,
        "description": "Grades CSP quality beyond simple header presence.",
    },
    "ssrf": {
        "name": "SSRF Input Discovery",
        "risk_level": RISK_LOW,
        "scan_type": SCAN_ACTIVE,
        "description": "Safely identifies URL-fetching inputs and emits canary-style verification guidance.",
    },
    "ai_security": {
        "name": "AI/LLM Security Test Templates",
        "risk_level": RISK_SAFE,
        "scan_type": SCAN_PASSIVE,
        "description": "Detects AI-like features and emits OWASP LLM Top 10 aligned test guidance.",
    },
    "graphql": {
        "name": "GraphQL Security",
        "risk_level": RISK_LOW,
        "scan_type": SCAN_ACTIVE,
        "description": "Checks GraphQL playground exposure and optional introspection/depth behavior.",
    },
    "websocket": {
        "name": "WebSocket Security",
        "risk_level": RISK_SAFE,
        "scan_type": SCAN_PASSIVE,
        "description": "Detects WebSocket usage, insecure ws:// references, and emits room/IDOR test guidance.",
    },
    "mass_assignment": {
        "name": "Mass Assignment / Object Property Authorization",
        "risk_level": RISK_AGGRESSIVE,
        "scan_type": SCAN_ACTIVE,
        "description": "Sends configured state-changing probes for protected fields such as role, plan, and credits.",
    },
    "file_upload": {
        "name": "File Upload Security",
        "risk_level": RISK_AGGRESSIVE,
        "scan_type": SCAN_ACTIVE,
        "description": "Runs harmless configured upload validation probes for extension, MIME, SVG, filename, and size controls.",
    },
    "backend_discovery": {
        "name": "Automatic Backend/API Discovery",
        "risk_level": RISK_SAFE,
        "scan_type": SCAN_PASSIVE,
        "description": "Discovers likely backend/API targets from HTML, JavaScript, headers, robots, sitemaps, and OpenAPI docs using safe requests.",
    },
    "open_redirect": {
        "name": "Open Redirect",
        "risk_level": RISK_LOW,
        "scan_type": SCAN_ACTIVE,
        "description": "Checks configured redirect parameters for external Location redirects.",
    },
    "host_header": {
        "name": "Host Header Injection",
        "risk_level": RISK_LOW,
        "scan_type": SCAN_ACTIVE,
        "description": "Sends safe alternate host headers to detect reflection or trust issues.",
    },
    "crlf": {
        "name": "CRLF Injection",
        "risk_level": RISK_AGGRESSIVE,
        "scan_type": SCAN_ACTIVE,
        "description": "Probe-based CRLF checks; disabled unless aggressive mode is authorized.",
    },
    "subdomain": {
        "name": "Subdomain Enumeration",
        "risk_level": RISK_LOW,
        "scan_type": SCAN_ACTIVE,
        "description": "Resolves common subdomain names for the target domain.",
    },
    "clickjacking": {
        "name": "Clickjacking",
        "risk_level": RISK_SAFE,
        "scan_type": SCAN_PASSIVE,
        "description": "Checks frame-protection headers.",
    },
    "mixed_content": {
        "name": "Mixed Content",
        "risk_level": RISK_SAFE,
        "scan_type": SCAN_PASSIVE,
        "description": "Checks the page body for HTTP resources on HTTPS pages.",
    },
    "directory_traversal": {
        "name": "Directory Traversal",
        "risk_level": RISK_AGGRESSIVE,
        "scan_type": SCAN_ACTIVE,
        "description": "Traversal-awareness probes; disabled unless aggressive mode is authorized.",
    },
    "request_smuggling": {
        "name": "HTTP Request Smuggling",
        "risk_level": RISK_AGGRESSIVE,
        "scan_type": SCAN_ACTIVE,
        "description": "Ambiguous request probe; disabled unless aggressive mode is authorized.",
    },
    "security_txt": {
        "name": "Security.txt Compliance",
        "risk_level": RISK_LOW,
        "scan_type": SCAN_ACTIVE,
        "description": "Checks standard security.txt locations.",
    },
    "content_type": {
        "name": "Content Type Security",
        "risk_level": RISK_SAFE,
        "scan_type": SCAN_PASSIVE,
        "description": "Checks content type and MIME-sniffing related response behavior.",
    },
    "wordpress": {
        "name": "WordPress Security",
        "risk_level": RISK_LOW,
        "scan_type": SCAN_ACTIVE,
        "description": "Detects WordPress and common public WordPress exposure points.",
    },
    "frontend_code": {
        "name": "Frontend Codebase Static Review",
        "risk_level": RISK_SAFE,
        "scan_type": SCAN_PASSIVE,
        "description": "Locally reviews source files for frontend security risks.",
    },
    "external_tools": {
        "name": "External Tool Integrations",
        "risk_level": RISK_AGGRESSIVE,
        "scan_type": SCAN_ACTIVE,
        "description": "Runs allowlisted external tools only when explicitly enabled.",
    },
    "legacy_framework_exposure": {
        "name": "Legacy Framework Exposure",
        "risk_level": RISK_LOW,
        "scan_type": SCAN_ACTIVE,
        "description": "Safely fingerprints exposed Axis2 and Cisco ASA/FTD surfaces without traversal attempts.",
    },
    "grafana_exposure": {
        "name": "Grafana Exposure",
        "risk_level": RISK_LOW,
        "scan_type": SCAN_ACTIVE,
        "description": "Detects Grafana fingerprints and risky visible versions without plugin traversal.",
    },
    "spring_cloud_config_exposure": {
        "name": "Spring Cloud Config Exposure",
        "risk_level": RISK_LOW,
        "scan_type": SCAN_ACTIVE,
        "description": "Detects exposed Spring Cloud Config and Spring Boot Actuator endpoints using safe requests.",
    },
    "wordpress_backup_plugins": {
        "name": "WordPress Backup Plugin Exposure",
        "risk_level": RISK_LOW,
        "scan_type": SCAN_ACTIVE,
        "description": "Detects visible WordPress backup/migration plugins and known risky versions.",
    },
    "backup_exposure": {
        "name": "Backup Exposure",
        "risk_level": RISK_LOW,
        "scan_type": SCAN_ACTIVE,
        "description": "Confirms exposed backup files/directories with magic bytes, SQL markers, or listing evidence.",
    },
    "nginx_legacy_source_disclosure": {
        "name": "Legacy nginx Source Disclosure Risk",
        "risk_level": RISK_SAFE,
        "scan_type": SCAN_PASSIVE,
        "description": "Checks only the Server header for legacy nginx versions associated with source disclosure risk.",
    },
    "wordpress_content_injection": {
        "name": "WordPress Content Injection Version Check",
        "risk_level": RISK_SAFE,
        "scan_type": SCAN_PASSIVE,
        "description": "Detects WordPress 4.7.0/4.7.1 REST API content injection risk by visible version only.",
    },
    "pretalx_file_read": {
        "name": "pretalx File-Read Risk Fingerprint",
        "risk_level": RISK_SAFE,
        "scan_type": SCAN_PASSIVE,
        "description": "Detects pretalx exposure and configured CVE-2023-28459 vulnerable versions without file-read probes.",
    },
    "telerik_report_server_exposure": {
        "name": "Telerik Report Server Exposure",
        "risk_level": RISK_SAFE,
        "scan_type": SCAN_PASSIVE,
        "description": "Detects Telerik Report Server exposure and configured risky versions without auth-bypass attempts.",
    },
}


SCANNER_ALIASES = {
    "jwt_check": "jwt",
    "xss_reflection": "xss",
    "injection_check": "injection",
    "ssti_check": "ssti",
    "crlf_injection": "crlf",
    "sensitive_api": "sensitive_api_response",
}


DEFAULT_SCAN_PROFILES: Dict[str, List[str]] = {
    "passive": [
        "headers",
        "cookies",
        "https",
        "content_type",
        "clickjacking",
        "http_put_detection",
        "backend_discovery",
        "security_txt",
        "exposed_files",
        "frontend_code",
        "js_secrets",
        "sourcemaps",
        "wordpress",
        "wordpress_backup_plugins",
        "backup_exposure",
        "grafana_exposure",
        "spring_cloud_config_exposure",
        "legacy_framework_exposure",
        "nginx_legacy_source_disclosure",
        "wordpress_content_injection",
        "pretalx_file_read",
        "telerik_report_server_exposure",
        "business_logic",
        "race_condition",
        "api_inventory",
        "csp",
        "ai_security",
        "websocket",
    ],
    "standard": [
        "headers",
        "cookies",
        "https",
        "content_type",
        "clickjacking",
        "http_put_detection",
        "backend_discovery",
        "security_txt",
        "exposed_files",
        "frontend_code",
        "js_secrets",
        "sourcemaps",
        "wordpress",
        "wordpress_backup_plugins",
        "backup_exposure",
        "grafana_exposure",
        "spring_cloud_config_exposure",
        "legacy_framework_exposure",
        "nginx_legacy_source_disclosure",
        "wordpress_content_injection",
        "pretalx_file_read",
        "telerik_report_server_exposure",
        "cors",
        "methods",
        "sensitive_api_response",
        "response_diff",
        "authorization_matrix",
        "session_lifecycle",
        "csrf",
        "resource_consumption",
        "business_logic",
        "race_condition",
        "api_inventory",
        "csp",
        "ssrf",
        "ai_security",
        "graphql",
        "websocket",
        "open_redirect",
        "host_header",
        "error_leakage",
        "jwt",
    ],
    "aggressive": [
        "headers",
        "cookies",
        "https",
        "content_type",
        "clickjacking",
        "http_put_detection",
        "backend_discovery",
        "security_txt",
        "exposed_files",
        "frontend_code",
        "js_secrets",
        "sourcemaps",
        "wordpress",
        "wordpress_backup_plugins",
        "backup_exposure",
        "grafana_exposure",
        "spring_cloud_config_exposure",
        "legacy_framework_exposure",
        "nginx_legacy_source_disclosure",
        "wordpress_content_injection",
        "pretalx_file_read",
        "telerik_report_server_exposure",
        "cors",
        "methods",
        "sensitive_api_response",
        "response_diff",
        "authorization_matrix",
        "session_lifecycle",
        "csrf",
        "resource_consumption",
        "business_logic",
        "race_condition",
        "api_inventory",
        "csp",
        "ssrf",
        "ai_security",
        "graphql",
        "websocket",
        "open_redirect",
        "host_header",
        "error_leakage",
        "jwt",
        "directory_traversal",
        "crlf",
        "injection",
        "request_smuggling",
        "ssti",
        "xss",
        "rate_limit",
        "mass_assignment",
        "file_upload",
    ],
    "full": [
        "headers",
        "cookies",
        "https",
        "content_type",
        "clickjacking",
        "http_put_detection",
        "backend_discovery",
        "security_txt",
        "exposed_files",
        "frontend_code",
        "js_secrets",
        "sourcemaps",
        "wordpress",
        "wordpress_backup_plugins",
        "backup_exposure",
        "grafana_exposure",
        "spring_cloud_config_exposure",
        "legacy_framework_exposure",
        "nginx_legacy_source_disclosure",
        "wordpress_content_injection",
        "pretalx_file_read",
        "telerik_report_server_exposure",
        "cors",
        "methods",
        "sensitive_api_response",
        "response_diff",
        "authorization_matrix",
        "session_lifecycle",
        "csrf",
        "resource_consumption",
        "business_logic",
        "race_condition",
        "api_inventory",
        "csp",
        "ssrf",
        "ai_security",
        "graphql",
        "websocket",
        "open_redirect",
        "host_header",
        "error_leakage",
        "jwt",
        "directory_traversal",
        "crlf",
        "injection",
        "request_smuggling",
        "ssti",
        "xss",
        "rate_limit",
        "mass_assignment",
        "file_upload",
    ],
}


@dataclass
class ScannerSelection:
    active_scanners: List[str]
    blocked_scanners: List[str]
    invalid_scanners: List[str]
    profile: str


def scanner_metadata(scanner_key: str) -> Dict[str, str]:
    """Return a copy of metadata for a scanner module."""
    scanner_key = canonical_scanner_key(scanner_key)
    metadata = SCANNER_METADATA.get(scanner_key)
    if not metadata:
        return {
            "name": scanner_key,
            "risk_level": RISK_LOW,
            "scan_type": SCAN_ACTIVE,
            "description": "Scanner metadata not registered.",
        }
    return dict(metadata)


def scanner_label(scanner_key: str) -> str:
    return scanner_metadata(scanner_key)["name"]


def canonical_scanner_key(scanner_key: str) -> str:
    return SCANNER_ALIASES.get(scanner_key, scanner_key)


def merge_scan_profiles(config_profiles: Optional[Mapping[str, Sequence[str]]] = None) -> Dict[str, List[str]]:
    """Merge config.yaml scan profiles with safe defaults."""
    profiles = {name: list(scanners) for name, scanners in DEFAULT_SCAN_PROFILES.items()}
    for name, scanners in (config_profiles or {}).items():
        if isinstance(scanners, str):
            profiles[name] = _canonicalize_all(_split_csv(scanners))
        else:
            profiles[name] = _canonicalize_all(scanners or [])
    return profiles


def resolve_active_scanners(
    *,
    requested: str = "all",
    profile: str = "standard",
    config_profiles: Optional[Mapping[str, Sequence[str]]] = None,
    include_codebase: bool = False,
    include_external: bool = False,
    i_have_permission: bool = False,
) -> ScannerSelection:
    """Resolve active scanners and enforce the aggressive permission gate."""
    profiles = merge_scan_profiles(config_profiles)
    profile = profile or "standard"
    profile_scanners = profiles.get(profile, profiles["standard"])

    if requested == "all":
        selected = _canonicalize_all(profile_scanners)
    else:
        selected = _canonicalize_all(_split_csv(requested))
        # If they didn't specify 'all' but provided a custom list, we use that list.
        # If the requested list was empty (which shouldn't happen with the default='all'),
        # we would fall back to the profile scanners.

    if include_codebase and "frontend_code" not in selected:
        selected.append("frontend_code")
    if include_external and "external_tools" not in selected:
        selected.append("external_tools")

    selected = _dedupe(selected)
    invalid = [scanner for scanner in selected if scanner not in SCANNER_METADATA]
    valid = [scanner for scanner in selected if scanner not in invalid]

    blocked = [
        scanner for scanner in valid
        if SCANNER_METADATA[scanner]["risk_level"] == RISK_AGGRESSIVE and not i_have_permission
    ]
    active = [scanner for scanner in valid if scanner not in blocked]

    return ScannerSelection(
        active_scanners=active,
        blocked_scanners=blocked,
        invalid_scanners=invalid,
        profile=profile,
    )


def aggressive_scanners(scanners: Iterable[str]) -> List[str]:
    return [
        scanner for scanner in scanners
        if SCANNER_METADATA.get(scanner, {}).get("risk_level") == RISK_AGGRESSIVE
    ]


def _split_csv(value: str) -> List[str]:
    return [item.strip() for item in (value or "").split(",") if item.strip()]


def _dedupe(values: Iterable[str]) -> List[str]:
    seen = set()
    result = []
    for value in values:
        if value not in seen:
            result.append(value)
            seen.add(value)
    return result


def _canonicalize_all(values: Iterable[str]) -> List[str]:
    return [canonical_scanner_key(value) for value in values]
