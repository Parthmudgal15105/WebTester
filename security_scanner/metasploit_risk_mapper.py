from __future__ import annotations

import html
import ipaddress
import json
import re
import socket
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

from core.http_client import HttpClient

from .metasploit_indexer import TECHNOLOGY_KEYWORDS, load_index


WARNING_TEXT = "Only scan websites you own or have written permission to test."
DEFAULT_INDEX_PATH = Path(__file__).resolve().parents[1] / "security_knowledge" / "metasploit_modules_index.json"

SECURITY_HEADERS = (
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
)

SAFE_PATHS = (
    "/.env",
    "/.git/config",
    "/robots.txt",
    "/sitemap.xml",
    "/admin",
    "/login",
    "/api",
    "/api/docs",
    "/swagger",
    "/swagger-ui",
    "/openapi.json",
    "/wp-login.php",
    "/wp-json/",
    "/xmlrpc.php",
    "/phpmyadmin",
    "/server-status",
)

DEEP_SAFE_EXTRA_PATHS = (
    "/swagger-ui.html",
    "/openapi.yaml",
    "/administrator",
    "/dashboard",
    "/jenkins/login",
    "/actuator/health",
    "/graphql",
    "/graphiql",
)

ENV_MARKERS = (
    "DATABASE_URL=",
    "DB_PASSWORD=",
    "PASSWORD=",
    "JWT_SECRET=",
    "SECRET_KEY=",
    "API_KEY=",
    "AWS_ACCESS_KEY_ID=",
    "PRIVATE_KEY=",
)

KNOWN_VERSION_CVES = {
    ("apache", "2.4.49"): {"CVE-2021-41773"},
    ("apache", "2.4.50"): {"CVE-2021-42013"},
    ("wordpress", "4.7.0"): {"CVE-2017-1001000"},
    ("wordpress", "4.7.1"): {"CVE-2017-1001000"},
    ("struts", "2.5.16"): {"CVE-2018-11776"},
}

RANK_BONUS = {
    "excellent": 15,
    "great": 12,
    "good": 8,
    "normal": 5,
}

TECH_ALIASES = {
    "wp": "wordpress",
    "wp-json": "wordpress",
    "apache httpd": "apache",
    "apache struts": "struts",
    "struts2": "struts",
    "microsoft-iis": "iis",
    "nextjs": "next.js",
    "next": "next.js",
    "open api": "openapi",
    "swagger ui": "swagger",
}


class SafeHttpClient(HttpClient):
    """Metadata-mapper adapter over the canonical hardened transport."""

    def __init__(
        self,
        timeout: float = 8.0,
        delay_seconds: float = 0.2,
        max_requests: int = 32,
        user_agent: str = "WebTester-MetasploitRiskMapper/1.0",
        verify_ssl: bool = True,
        allowed_hosts: list[str] | None = None,
        allow_private_targets: bool = False,
    ) -> None:
        self.max_requests = max_requests
        self.check_log: list[dict[str, Any]] = []
        super().__init__(
            timeout=timeout,
            delay_seconds=delay_seconds,
            user_agent=user_agent,
            verify_ssl=verify_ssl,
            allowed_hosts=allowed_hosts,
            allow_private_targets=allow_private_targets,
            global_request_limit=max_requests,
            per_host_request_limit=max_requests,
            per_endpoint_request_limit=2,
        )

    def request(self, method: str, url: str, **kwargs: Any):
        method = (method or "GET").upper()
        if method not in {"GET", "HEAD"}:
            raise ValueError("Metasploit Risk Mapper only permits GET and HEAD requests")
        response = super().request(method, url, allow_redirects=False, **kwargs)
        if response is None:
            self.check_log.append({"method": method, "url": url, "blocked_or_failed": True})
            return None
        self.check_log.append({"method": method, "url": url, "status_code": response.status_code})
        return response


def run_metasploit_risk_mapper(
    url: str | None = None,
    mode: str = "safe",
    index_path: str | Path | None = DEFAULT_INDEX_PATH,
    modules: list[dict[str, Any]] | None = None,
    technologies: list[str] | None = None,
    versions: dict[str, str | list[str] | list[dict[str, Any]]] | None = None,
    allow_private_targets: bool = False,
    timeout: float = 8.0,
    delay_seconds: float = 0.2,
    max_matches: int = 10,
    http_client: Any | None = None,
) -> dict[str, Any]:
    mode = (mode or "safe").lower()
    if mode not in {"safe", "metadata-only", "deep-safe"}:
        raise ValueError("mode must be one of: safe, metadata-only, deep-safe")

    module_metadata = modules if modules is not None else load_metasploit_modules(index_path)
    if mode == "metadata-only":
        fingerprint = fingerprint_from_metadata(url or "metadata-only", technologies or [], versions or {})
    else:
        if not url:
            raise ValueError("url is required for safe and deep-safe modes")
        fingerprint = fingerprint_target(
            url,
            mode=mode,
            allow_private_targets=allow_private_targets,
            timeout=timeout,
            delay_seconds=delay_seconds,
            client=http_client,
        )

    matched_modules = match_metasploit_modules(fingerprint, module_metadata, max_matches=max_matches)
    findings = build_findings(fingerprint)
    summary = build_summary(fingerprint, findings, matched_modules)
    return {
        "target": fingerprint["target"],
        "warning": WARNING_TEXT,
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "mode": mode,
        "summary": summary,
        "matched_metasploit_modules": matched_modules,
        "findings": findings,
        "fingerprint": fingerprint,
        "scan_log": fingerprint.get("checks_performed", []),
        "safety_policy": {
            "metasploit_execution": "disabled",
            "prohibited": [
                "msfconsole",
                "exploit modules",
                "payload modules",
                "post modules",
                "credential dumping",
                "shell upload",
                "brute force",
                "destructive auxiliary modules",
            ],
        },
    }


def fingerprint_target(
    raw_url: str,
    mode: str = "safe",
    allow_private_targets: bool = False,
    timeout: float = 8.0,
    delay_seconds: float = 0.2,
    client: Any | None = None,
) -> dict[str, Any]:
    target = normalize_target_url(raw_url)
    assert_public_target(target, allow_private_targets=allow_private_targets)
    http = client or SafeHttpClient(
        timeout=timeout,
        delay_seconds=delay_seconds,
        allowed_hosts=[urlparse(target).hostname or ""],
        allow_private_targets=allow_private_targets,
    )
    paths = list(SAFE_PATHS)
    if mode == "deep-safe":
        paths.extend(path for path in DEEP_SAFE_EXTRA_PATHS if path not in paths)

    fingerprint: dict[str, Any] = {
        "target": target,
        "mode": mode,
        "tls_enabled": urlparse(target).scheme == "https",
        "root_status_code": None,
        "headers": {},
        "server_header": "",
        "x_powered_by": "",
        "cookies": [],
        "security_headers": {},
        "missing_security_headers": [],
        "technologies_detected": [],
        "technology_evidence": {},
        "versions": {},
        "cve_hints": [],
        "path_observations": [],
        "exposed_paths": [],
        "checks_performed": [],
    }

    root = http.request("GET", target)
    if root is not None:
        fingerprint["root_status_code"] = getattr(root, "status_code", None)
        headers = _headers_dict(root)
        fingerprint["headers"] = headers
        fingerprint["server_header"] = headers.get("server", "")
        fingerprint["x_powered_by"] = headers.get("x-powered-by", "")
        fingerprint["security_headers"] = {
            name: headers.get(name, "") for name in SECURITY_HEADERS if headers.get(name)
        }
        fingerprint["missing_security_headers"] = [name for name in SECURITY_HEADERS if not headers.get(name)]
        fingerprint["cookies"] = _cookie_observations(root)
        _detect_technologies_from_response(fingerprint, root, "root response")

    for path in paths:
        response = http.request("GET", _join_target_path(target, path))
        observation = _path_observation(path, response)
        fingerprint["path_observations"].append(observation)
        if response is not None:
            _detect_technologies_from_path(fingerprint, path, response, observation)
            if observation.get("exposed"):
                fingerprint["exposed_paths"].append(observation)

    fingerprint["checks_performed"] = list(getattr(http, "check_log", []))
    fingerprint["technologies_detected"] = sorted(fingerprint.get("technology_evidence", {}).keys())
    fingerprint["cve_hints"] = sorted(_cve_hints_from_versions(fingerprint["versions"]))
    return fingerprint


def fingerprint_from_metadata(
    target: str,
    technologies: list[str],
    versions: dict[str, str | list[str] | list[dict[str, Any]]],
) -> dict[str, Any]:
    normalized_tech = sorted({_normalize_tech(item) for item in technologies if item})
    version_data: dict[str, list[dict[str, str]]] = {}
    for tech, value in (versions or {}).items():
        normalized = _normalize_tech(tech)
        items = value if isinstance(value, list) else [value]
        version_data[normalized] = [
            item
            if isinstance(item, dict)
            else {"version": str(item), "source": "user-provided", "confidence": "Medium"}
            for item in items
            if item
        ]
    for tech in version_data:
        if tech not in normalized_tech:
            normalized_tech.append(tech)
    return {
        "target": target,
        "mode": "metadata-only",
        "tls_enabled": target.startswith("https://"),
        "root_status_code": None,
        "headers": {},
        "server_header": "",
        "x_powered_by": "",
        "cookies": [],
        "security_headers": {},
        "missing_security_headers": [],
        "technologies_detected": sorted(normalized_tech),
        "technology_evidence": {tech: ["user-provided"] for tech in normalized_tech},
        "versions": version_data,
        "cve_hints": sorted(_cve_hints_from_versions(version_data)),
        "path_observations": [],
        "exposed_paths": [],
        "checks_performed": [],
    }


def load_metasploit_modules(index_path: str | Path | None = DEFAULT_INDEX_PATH) -> list[dict[str, Any]]:
    return [_normalize_module(module) for module in load_index(index_path)]


def search_metasploit_modules(
    tech: str,
    index_path: str | Path | None = DEFAULT_INDEX_PATH,
    modules: list[dict[str, Any]] | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    normalized = _normalize_tech(tech)
    haystack_term = normalized.replace(".", "")
    results = []
    for module in modules if modules is not None else load_metasploit_modules(index_path):
        module = _normalize_module(module)
        keywords = {_normalize_tech(item) for item in module.get("technology_keywords", []) or []}
        haystack = _module_haystack(module)
        if normalized in keywords or haystack_term in haystack.replace(".", ""):
            results.append(_metadata_only_module(module))
    return results[:limit]


def match_metasploit_modules(
    fingerprint: dict[str, Any],
    modules: list[dict[str, Any]],
    max_matches: int = 10,
) -> list[dict[str, Any]]:
    scored = []
    for raw_module in modules or []:
        module = _normalize_module(raw_module)
        probability, confidence, evidence, reason = _score_module(fingerprint, module)
        if probability <= 0 and not evidence:
            continue
        category = module.get("category") or module.get("module_type") or "unknown"
        execution_policy = _execution_policy(category)
        safe_to_execute = execution_policy == "safe_http_check"
        recommended_fix = _recommended_fix(module, evidence)
        badges = _module_badges(module, category, execution_policy, evidence)
        scored.append(
            {
                "module_path": module.get("module_path", ""),
                "name": module.get("name", ""),
                "category": category,
                "matched_evidence": evidence,
                "probability": probability,
                "confidence": confidence,
                "safe_to_execute": safe_to_execute,
                "execution_policy": execution_policy,
                "reason": reason,
                "recommended_fix": recommended_fix,
                "badges": badges,
                "rank": module.get("rank", ""),
                "cves": module.get("cves", []) or [],
                "has_check_method": bool(module.get("check_method")),
            }
        )
    scored.sort(key=lambda item: (-item["probability"], item["module_path"]))
    return scored[:max_matches]


def build_findings(fingerprint: dict[str, Any]) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    if fingerprint.get("mode") != "metadata-only" and not fingerprint.get("tls_enabled"):
        findings.append(
            {
                "title": "TLS is not enabled",
                "severity": "Medium",
                "evidence": "Target URL uses http://",
                "impact": "Traffic can be observed or modified in transit.",
                "fix": "Serve the application over HTTPS and redirect HTTP to HTTPS.",
            }
        )

    missing = fingerprint.get("missing_security_headers", [])
    if missing:
        severity = "Low"
        if len(missing) >= 5:
            severity = "High"
        elif len(missing) >= 3:
            severity = "Medium"
        findings.append(
            {
                "title": "Security headers are missing",
                "severity": severity,
                "evidence": ", ".join(missing),
                "impact": "Missing browser hardening headers can increase exposure to clickjacking, content sniffing, downgrade, or injection risks.",
                "fix": "Set CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, and Permissions-Policy where appropriate.",
            }
        )

    weak_cookies = [cookie for cookie in fingerprint.get("cookies", []) if cookie.get("missing_flags")]
    if weak_cookies:
        findings.append(
            {
                "title": "Cookies missing security flags",
                "severity": "Low",
                "evidence": "; ".join(
                    f"{cookie.get('name')}: missing {','.join(cookie.get('missing_flags', []))}"
                    for cookie in weak_cookies[:5]
                ),
                "impact": "Session cookies without Secure, HttpOnly, or SameSite can be easier to steal or abuse.",
                "fix": "Set Secure, HttpOnly, and SameSite=Lax or Strict on sensitive cookies.",
            }
        )

    for observation in fingerprint.get("exposed_paths", []):
        path = observation.get("path", "")
        exposure_type = observation.get("type", "")
        if exposure_type == "env_file":
            findings.append(
                {
                    "title": ".env file exposed",
                    "severity": "Critical",
                    "evidence": observation.get("evidence", path),
                    "impact": "Environment files often contain database credentials, API keys, or signing secrets.",
                    "fix": "Remove the file from the web root, rotate exposed secrets, and deny dotfile access at the web server or CDN layer.",
                }
            )
        elif exposure_type == "git_config":
            findings.append(
                {
                    "title": ".git/config exposed",
                    "severity": "High",
                    "evidence": observation.get("evidence", path),
                    "impact": "Git metadata can reveal repository origins and may enable source disclosure if more Git objects are reachable.",
                    "fix": "Block access to .git paths and redeploy without repository metadata in the web root.",
                }
            )
        elif exposure_type in {"swagger", "openapi"}:
            findings.append(
                {
                    "title": "API documentation exposed",
                    "severity": "Medium",
                    "evidence": observation.get("evidence", path),
                    "impact": "Public API schemas reveal routes, parameters, models, and authentication surfaces.",
                    "fix": "Protect production API docs behind authentication, IP allowlists, or environment-based disabling.",
                }
            )
        elif exposure_type == "admin_panel":
            findings.append(
                {
                    "title": "Administrative or login surface is public",
                    "severity": "Medium",
                    "evidence": observation.get("evidence", path),
                    "impact": "Public administration surfaces increase password attack, enumeration, and vulnerability exposure risk.",
                    "fix": "Require MFA, rate limits, strong monitoring, and IP allowlists for administrative interfaces.",
                }
            )
        elif exposure_type == "wordpress_xmlrpc":
            findings.append(
                {
                    "title": "WordPress XML-RPC endpoint is reachable",
                    "severity": "Medium",
                    "evidence": observation.get("evidence", path),
                    "impact": "XML-RPC can increase brute-force and pingback abuse surface when enabled.",
                    "fix": "Disable XML-RPC if unused or restrict access and enforce rate limits.",
                }
            )
        elif exposure_type == "wordpress_login":
            findings.append(
                {
                    "title": "WordPress login page is reachable",
                    "severity": "Low",
                    "evidence": observation.get("evidence", path),
                    "impact": "A public default login route increases authentication attack surface.",
                    "fix": "Use MFA, rate limiting, bot controls, and monitoring on WordPress login flows.",
                }
            )
        elif exposure_type == "server_status":
            findings.append(
                {
                    "title": "Server status endpoint is reachable",
                    "severity": "High",
                    "evidence": observation.get("evidence", path),
                    "impact": "Status pages can reveal request paths, backend workers, client IPs, and server internals.",
                    "fix": "Disable public server-status or restrict it to trusted administrative networks.",
                }
            )
    return findings


def build_summary(
    fingerprint: dict[str, Any],
    findings: list[dict[str, str]],
    matched_modules: list[dict[str, Any]],
) -> dict[str, Any]:
    top_module_score = max([module.get("probability", 0) for module in matched_modules] or [0])
    severity_floor = max([_finding_score(finding.get("severity", "Info")) for finding in findings] or [0])
    overall = int(min(100, max(top_module_score, severity_floor)))
    return {
        "overall_risk_score": overall,
        "risk_level": _risk_level(overall),
        "technologies_detected": fingerprint.get("technologies_detected", []),
        "high_priority_findings": [
            finding["title"] for finding in findings if finding.get("severity") in {"Critical", "High"}
        ][:10],
    }


def write_metasploit_risk_exports(
    report: dict[str, Any], output_dir: str | Path = "reports/metasploit-risk"
) -> dict[str, str]:
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    paths = {
        "json": str(output / "metasploit-risk.json"),
        "markdown": str(output / "metasploit-risk.md"),
        "html": str(output / "metasploit-risk.html"),
    }
    Path(paths["json"]).write_text(json.dumps(report, indent=2), encoding="utf-8")
    Path(paths["markdown"]).write_text(render_metasploit_risk_markdown(report), encoding="utf-8")
    Path(paths["html"]).write_text(render_metasploit_risk_html(report), encoding="utf-8")
    return paths


def render_metasploit_risk_markdown(report: dict[str, Any]) -> str:
    summary = report.get("summary", {})
    lines = [
        "# Metasploit Risk Mapper",
        "",
        f"Target: `{report.get('target', '')}`",
        f"Mode: `{report.get('mode', '')}`",
        f"Warning: {WARNING_TEXT}",
        "",
        "## Summary",
        "",
        f"- Overall risk score: {summary.get('overall_risk_score', 0)}",
        f"- Risk level: {summary.get('risk_level', 'Low')}",
        f"- Technologies: {', '.join(summary.get('technologies_detected', [])) or 'None detected'}",
        "",
        "## Top Matched Metasploit Modules",
        "",
        "| Module | Category | Probability | Confidence | Policy | Evidence |",
        "| --- | --- | ---: | --- | --- | --- |",
    ]
    for module in report.get("matched_metasploit_modules", [])[:10]:
        lines.append(
            "| {module} | {category} | {probability} | {confidence} | {policy} | {evidence} |".format(
                module=_md(module.get("module_path", "")),
                category=_md(module.get("category", "")),
                probability=module.get("probability", 0),
                confidence=_md(module.get("confidence", "")),
                policy=_md(module.get("execution_policy", "")),
                evidence=_md("; ".join(module.get("matched_evidence", [])[:3])),
            )
        )
    if not report.get("matched_metasploit_modules"):
        lines.append("| No module metadata matched |  | 0 | Low | metadata_only |  |")

    lines.extend(["", "## Findings", ""])
    for finding in report.get("findings", []):
        lines.append(f"- **{finding.get('severity', 'Info')}** {finding.get('title', '')}: {finding.get('fix', '')}")
    if not report.get("findings"):
        lines.append("- No findings produced by safe fingerprinting.")
    lines.extend(
        [
            "",
            "## Safety",
            "",
            "- Metasploit is used as metadata only.",
            "- Exploit, payload, post-exploitation, brute-force, shell upload, and destructive modules are never executed.",
        ]
    )
    return "\n".join(lines) + "\n"


def render_metasploit_risk_html(report: dict[str, Any]) -> str:
    summary = report.get("summary", {})
    modules = report.get("matched_metasploit_modules", [])[:10]
    findings = report.get("findings", [])
    module_rows = "\n".join(_module_row(module) for module in modules) or (
        "<tr><td colspan='7'>No module metadata matched the current fingerprint.</td></tr>"
    )
    finding_rows = (
        "\n".join(
            "<tr><td>{severity}</td><td>{title}</td><td>{evidence}</td><td>{fix}</td></tr>".format(
                severity=html.escape(finding.get("severity", "")),
                title=html.escape(finding.get("title", "")),
                evidence=html.escape(finding.get("evidence", "")),
                fix=html.escape(finding.get("fix", "")),
            )
            for finding in findings
        )
        or "<tr><td colspan='4'>No findings produced by safe fingerprinting.</td></tr>"
    )
    technologies = ", ".join(summary.get("technologies_detected", [])) or "None detected"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Metasploit Risk Mapper</title>
  <style>
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; font-family: Segoe UI, Arial, sans-serif; background: #111827; color: #e5e7eb; }}
    main {{ max-width: 1180px; margin: 0 auto; padding: 28px; }}
    h1 {{ font-size: 28px; margin: 0 0 6px; letter-spacing: 0; }}
    h2 {{ font-size: 18px; margin: 28px 0 12px; }}
    .meta {{ color: #9ca3af; margin: 0 0 18px; }}
    .summary {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin: 18px 0; }}
    .metric {{ border: 1px solid #374151; background: #1f2937; border-radius: 8px; padding: 14px; }}
    .metric strong {{ display: block; font-size: 26px; }}
    .metric span {{ color: #9ca3af; font-size: 13px; text-transform: uppercase; }}
    .warning {{ border-left: 4px solid #f59e0b; background: #451a031f; padding: 12px 14px; border-radius: 4px; }}
    .table-wrap {{ overflow-x: auto; border: 1px solid #374151; border-radius: 8px; }}
    table {{ width: 100%; border-collapse: collapse; background: #1f2937; }}
    th, td {{ padding: 10px; border-bottom: 1px solid #374151; vertical-align: top; text-align: left; font-size: 13px; }}
    th {{ color: #9ca3af; background: #172033; text-transform: uppercase; font-size: 11px; }}
    code {{ color: #fbbf24; word-break: break-all; }}
    .badge {{ display: inline-block; margin: 0 4px 4px 0; padding: 2px 6px; border-radius: 4px; background: #374151; color: #d1d5db; font-size: 11px; font-weight: 700; }}
    .badge.safe {{ background: #065f46; color: #d1fae5; }}
    .badge.risk {{ background: #7c2d12; color: #ffedd5; }}
    .badge.stop {{ background: #7f1d1d; color: #fee2e2; }}
    .footer {{ margin-top: 28px; color: #6b7280; font-size: 12px; }}
  </style>
</head>
<body>
<main>
  <h1>Metasploit Risk Mapper</h1>
  <p class="meta">Target: {html.escape(report.get("target", ""))} | Mode: {html.escape(report.get("mode", ""))} | Generated: {html.escape(report.get("generated_at", ""))}</p>
  <p class="warning">{html.escape(WARNING_TEXT)} Metasploit modules are not executed by this report.</p>
  <section class="summary">
    <div class="metric"><strong>{summary.get("overall_risk_score", 0)}</strong><span>Overall Risk</span></div>
    <div class="metric"><strong>{html.escape(summary.get("risk_level", "Low"))}</strong><span>Risk Level</span></div>
    <div class="metric"><strong>{len(summary.get("technologies_detected", []))}</strong><span>Technologies</span></div>
    <div class="metric"><strong>{len(modules)}</strong><span>Top Matches</span></div>
  </section>
  <h2>Technologies Detected</h2>
  <p>{html.escape(technologies)}</p>
  <h2>Top 10 Matched Metasploit Modules</h2>
  <div class="table-wrap">
    <table>
      <thead><tr><th>Module</th><th>Category</th><th>Probability</th><th>Confidence</th><th>Policy</th><th>Evidence</th><th>Fix</th></tr></thead>
      <tbody>{module_rows}</tbody>
    </table>
  </div>
  <h2>Findings</h2>
  <div class="table-wrap">
    <table>
      <thead><tr><th>Severity</th><th>Title</th><th>Evidence</th><th>Fix</th></tr></thead>
      <tbody>{finding_rows}</tbody>
    </table>
  </div>
  <p class="footer">Execution policy: metadata-only for Metasploit, safe HTTP checks for WebTester fingerprinting, prohibited for exploit and payload execution.</p>
</main>
</body>
</html>"""


def normalize_target_url(raw_url: str) -> str:
    value = (raw_url or "").strip()
    if not value:
        raise ValueError("Target URL is required")
    if "://" not in value:
        value = f"https://{value}"
    parsed = urlparse(value)
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("Only http and https URLs are supported")
    if not parsed.netloc:
        raise ValueError("Target URL must include a hostname")
    path = parsed.path.rstrip("/")
    if path == "/":
        path = ""
    return urlunparse((parsed.scheme, parsed.netloc, path, "", "", ""))


def assert_public_target(url: str, allow_private_targets: bool = False) -> None:
    if allow_private_targets:
        return
    hostname = (urlparse(url).hostname or "").strip().lower()
    if not hostname:
        raise ValueError("Target URL must include a hostname")
    if hostname in {"localhost"} or hostname.endswith((".localhost", ".local", ".internal")):
        raise ValueError("Private or internal targets require explicit local authorized mode")
    addresses = _resolve_addresses(hostname)
    for address in addresses:
        if _is_private_address(address):
            raise ValueError("Private or internal IP ranges require explicit local authorized mode")


def _resolve_addresses(hostname: str) -> list[ipaddress._BaseAddress]:
    try:
        return [ipaddress.ip_address(hostname)]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return []
    addresses = []
    for info in infos:
        try:
            addresses.append(ipaddress.ip_address(info[4][0]))
        except ValueError:
            continue
    return addresses


def _is_private_address(address: ipaddress._BaseAddress) -> bool:
    return any(
        [
            address.is_private,
            address.is_loopback,
            address.is_link_local,
            address.is_multicast,
            address.is_reserved,
            address.is_unspecified,
        ]
    )


def _headers_dict(response: Any) -> dict[str, str]:
    return {str(key).lower(): str(value) for key, value in (getattr(response, "headers", {}) or {}).items()}


def _join_target_path(target: str, path: str) -> str:
    if not path or path == "/":
        return target.rstrip("/") + "/"
    return target.rstrip("/") + "/" + path.lstrip("/")


def _response_text(response: Any, max_chars: int = 200_000) -> str:
    text = getattr(response, "text", "") or ""
    return text[:max_chars]


def _cookie_observations(response: Any) -> list[dict[str, Any]]:
    header = _headers_dict(response).get("set-cookie", "")
    if not header:
        return []
    raw_cookies = re.split(r",\s*(?=[^;,]+=)", header)
    observations = []
    for raw in raw_cookies:
        parts = [part.strip() for part in raw.split(";") if part.strip()]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0]
        flags = {part.lower().split("=", 1)[0] for part in parts[1:]}
        missing = []
        if "secure" not in flags:
            missing.append("Secure")
        if "httponly" not in flags:
            missing.append("HttpOnly")
        if "samesite" not in flags:
            missing.append("SameSite")
        observations.append({"name": name, "missing_flags": missing})
    return observations


def _detect_technologies_from_response(fingerprint: dict[str, Any], response: Any, source: str) -> None:
    headers = _headers_dict(response)
    body = _response_text(response)
    body_lower = body.lower()
    server = headers.get("server", "")
    powered_by = headers.get("x-powered-by", "")

    _detect_header_technology(fingerprint, "apache", server, r"apache/?\s*([0-9]+(?:\.[0-9]+){1,3})?", source)
    _detect_header_technology(fingerprint, "nginx", server, r"nginx/?\s*([0-9]+(?:\.[0-9]+){1,3})?", source)
    _detect_header_technology(fingerprint, "iis", server, r"microsoft-iis/?\s*([0-9]+(?:\.[0-9]+){1,3})?", source)
    _detect_header_technology(fingerprint, "tomcat", server, r"tomcat/?\s*([0-9]+(?:\.[0-9]+){1,3})?", source)
    _detect_header_technology(
        fingerprint, "jenkins", headers.get("x-jenkins", ""), r"([0-9]+(?:\.[0-9]+){1,3})", "X-Jenkins header"
    )
    _detect_header_technology(
        fingerprint, "php", powered_by, r"php/?\s*([0-9]+(?:\.[0-9]+){1,3})?", "X-Powered-By header"
    )
    _detect_header_technology(fingerprint, "express", powered_by, r"express", "X-Powered-By header")
    _detect_header_technology(
        fingerprint, "next.js", powered_by, r"next\.?js/?\s*([0-9]+(?:\.[0-9]+){1,3})?", "X-Powered-By header"
    )
    _detect_header_technology(
        fingerprint, "asp.net", powered_by, r"asp\.net/?\s*([0-9]+(?:\.[0-9]+){1,3})?", "X-Powered-By header"
    )

    wordpress = re.search(r"""(?is)<meta[^>]+name=["']generator["'][^>]+content=["']WordPress\s+([^"']+)["']""", body)
    if wordpress:
        _add_technology(fingerprint, "wordpress", "generator meta", wordpress.group(1))
    elif any(marker in body_lower for marker in ("wp-content", "wp-includes", "wordpress")):
        _add_technology(fingerprint, "wordpress", "WordPress markers in HTML")

    drupal = re.search(r"""(?is)<meta[^>]+name=["']generator["'][^>]+content=["']Drupal\s+([^"']+)["']""", body)
    if drupal:
        _add_technology(fingerprint, "drupal", "generator meta", drupal.group(1))
    elif "drupal.settings" in body_lower or "/sites/default/" in body_lower:
        _add_technology(fingerprint, "drupal", "Drupal markers in HTML")

    joomla = re.search(r"""(?is)<meta[^>]+name=["']generator["'][^>]+content=["']Joomla!?\s*([^"']*)["']""", body)
    if joomla:
        _add_technology(fingerprint, "joomla", "generator meta", joomla.group(1).strip())
    elif "/media/system/js/" in body_lower or 'content="joomla' in body_lower:
        _add_technology(fingerprint, "joomla", "Joomla markers in HTML")

    if "__next_data__" in body_lower or "/_next/" in body_lower:
        _add_technology(fingerprint, "next.js", "Next.js markers in HTML")
    if 'id="root"' in body_lower and any(marker in body_lower for marker in ("react", "/assets/")):
        _add_technology(fingerprint, "react", "React-style root and assets")
    if re.search(r"""<script[^>]+type=["']module["']""", body_lower) and "/assets/" in body_lower:
        _add_technology(fingerprint, "vite", "Vite-style module assets")
    if "jenkins" in body_lower and any(marker in body_lower for marker in ("login", "dashboard", "x-jenkins")):
        _add_technology(fingerprint, "jenkins", "Jenkins markers in HTML")
    if "phpmyadmin" in body_lower:
        _add_technology(fingerprint, "phpmyadmin", "phpMyAdmin markers in HTML")
    if "apache struts" in body_lower or "struts2" in body_lower:
        _add_technology(fingerprint, "struts", "Struts markers in HTML")


def _detect_header_technology(
    fingerprint: dict[str, Any],
    tech: str,
    value: str,
    pattern: str,
    source: str,
) -> None:
    if not value:
        return
    match = re.search(pattern, value, re.IGNORECASE)
    if not match:
        return
    version = ""
    if match.groups():
        version = (match.group(1) or "").strip()
    _add_technology(fingerprint, tech, f"{source}: {value}", version)


def _detect_technologies_from_path(
    fingerprint: dict[str, Any],
    path: str,
    response: Any,
    observation: dict[str, Any],
) -> None:
    status = getattr(response, "status_code", None)
    body = _response_text(response)
    body_lower = body.lower()
    if path in {"/wp-login.php", "/wp-json/", "/xmlrpc.php"} and status in {200, 401, 403, 405}:
        _add_technology(fingerprint, "wordpress", f"{path} reachable")
    if path == "/wp-json/" and status == 200 and ("wp/v2" in body_lower or "wordpress" in body_lower):
        observation.update({"exposed": True, "type": "wordpress_api", "evidence": "wp-json REST API markers found"})
    if path == "/wp-login.php" and status == 200:
        observation.update({"exposed": True, "type": "wordpress_login", "evidence": "wp-login.php returned 200"})
    if path == "/xmlrpc.php" and status in {200, 405}:
        observation.update({"exposed": True, "type": "wordpress_xmlrpc", "evidence": f"xmlrpc.php returned {status}"})
    if path == "/phpmyadmin" and status in {200, 401, 403}:
        _add_technology(fingerprint, "phpmyadmin", "/phpmyadmin reachable")
        if "phpmyadmin" in body_lower or status in {401, 403}:
            observation.update(
                {"exposed": True, "type": "admin_panel", "evidence": f"phpMyAdmin path returned {status}"}
            )
    if path in {"/swagger", "/swagger-ui", "/swagger-ui.html"} and status == 200:
        if "swagger ui" in body_lower or "swagger-ui" in body_lower:
            _add_technology(fingerprint, "swagger", f"{path} markers")
            _add_technology(fingerprint, "api", f"{path} markers")
            observation.update({"exposed": True, "type": "swagger", "evidence": f"Swagger UI markers found at {path}"})
    if path in {"/openapi.json", "/openapi.yaml"} and status == 200:
        if "openapi" in body_lower or '"swagger"' in body_lower or "swagger:" in body_lower:
            _add_technology(fingerprint, "openapi", f"{path} markers")
            _add_technology(fingerprint, "api", f"{path} markers")
            observation.update({"exposed": True, "type": "openapi", "evidence": f"OpenAPI markers found at {path}"})
    if path in {"/api", "/api/docs"} and status in {200, 401, 403}:
        _add_technology(fingerprint, "api", f"{path} reachable")
        if status == 200 and any(
            marker in body_lower for marker in ("api documentation", "openapi", "swagger", "redoc", "endpoint")
        ):
            observation.update(
                {"exposed": True, "type": "openapi", "evidence": f"API documentation markers found at {path}"}
            )
    if path in {"/admin", "/login", "/administrator", "/dashboard", "/jenkins/login"} and status == 200:
        if any(marker in body_lower for marker in ("login", "admin", "dashboard", "jenkins", "sign in")):
            observation.update(
                {"exposed": True, "type": "admin_panel", "evidence": f"{path} returned login/admin markers"}
            )
    if path == "/.env" and status == 200:
        matched = [marker for marker in ENV_MARKERS if marker in body]
        if matched:
            observation.update({"exposed": True, "type": "env_file", "evidence": f".env markers found: {matched[:4]}"})
    if path == "/.git/config" and status == 200:
        if "[core]" in body_lower and "repositoryformatversion" in body_lower:
            _add_technology(fingerprint, "git", ".git/config exposed")
            observation.update({"exposed": True, "type": "git_config", "evidence": ".git/config core metadata found"})
    if path == "/server-status" and status == 200:
        if "apache server status" in body_lower or "server uptime" in body_lower:
            _add_technology(fingerprint, "apache", "/server-status exposed")
            observation.update(
                {"exposed": True, "type": "server_status", "evidence": "Apache server-status markers found"}
            )


def _path_observation(path: str, response: Any) -> dict[str, Any]:
    if response is None:
        return {"path": path, "status_code": None, "exposed": False}
    headers = _headers_dict(response)
    text = _response_text(response, max_chars=2000)
    return {
        "path": path,
        "status_code": getattr(response, "status_code", None),
        "content_type": headers.get("content-type", ""),
        "body_length": len(getattr(response, "text", "") or ""),
        "exposed": False,
        "evidence": "",
        "sample": text[:120],
    }


def _add_technology(fingerprint: dict[str, Any], tech: str, evidence: str, version: str = "") -> None:
    normalized = _normalize_tech(tech)
    if not normalized:
        return
    fingerprint.setdefault("technology_evidence", {}).setdefault(normalized, [])
    if evidence and evidence not in fingerprint["technology_evidence"][normalized]:
        fingerprint["technology_evidence"][normalized].append(evidence)
    if version:
        version = version.strip().strip("/")
        if version:
            fingerprint.setdefault("versions", {}).setdefault(normalized, [])
            item = {"version": version, "source": evidence, "confidence": "High"}
            if item not in fingerprint["versions"][normalized]:
                fingerprint["versions"][normalized].append(item)


def _normalize_tech(value: str) -> str:
    normalized = re.sub(r"\s+", " ", str(value or "").strip().lower())
    normalized = TECH_ALIASES.get(normalized, normalized)
    normalized = normalized.replace("_", "-")
    if normalized == "asp.net":
        return "asp.net"
    return normalized


def _cve_hints_from_versions(versions: dict[str, list[dict[str, Any]]]) -> set[str]:
    cves = set()
    for tech, items in (versions or {}).items():
        for item in items or []:
            version = str(item.get("version", "") if isinstance(item, dict) else item)
            cves.update(KNOWN_VERSION_CVES.get((_normalize_tech(tech), version), set()))
    return cves


def _normalize_module(module: dict[str, Any]) -> dict[str, Any]:
    normalized = dict(module or {})
    normalized["category"] = normalized.get("category") or normalized.get("module_type") or "unknown"
    normalized["module_type"] = normalized.get("module_type") or normalized["category"]
    normalized["cves"] = sorted({str(cve).upper() for cve in normalized.get("cves", []) or []})
    refs = normalized.get("references", []) or []
    for ref in refs:
        if isinstance(ref, dict) and str(ref.get("type", "")).upper() == "CVE":
            normalized["cves"] = sorted(set(normalized["cves"] + [str(ref.get("id", "")).upper()]))
    normalized["technology_keywords"] = sorted(
        {_normalize_tech(item) for item in (normalized.get("technology_keywords", []) or []) if item}
        | _keywords_from_module_haystack(normalized)
    )
    normalized["required_options"] = normalized.get("required_options") or [
        name
        for name, option in (normalized.get("default_options", {}) or {}).items()
        if isinstance(option, dict) and option.get("required") is True
    ]
    return normalized


def _keywords_from_module_haystack(module: dict[str, Any]) -> set[str]:
    haystack = _module_haystack(module)
    found = set()
    for keyword in TECHNOLOGY_KEYWORDS:
        normalized = _normalize_tech(keyword)
        if normalized and normalized.replace(".", "") in haystack.replace(".", ""):
            found.add(normalized)
    if "wp-" in haystack:
        found.add("wordpress")
    if "struts2" in haystack:
        found.add("struts")
    if "phpmyadmin" in haystack or "php my admin" in haystack:
        found.add("phpmyadmin")
    return found


def _module_haystack(module: dict[str, Any]) -> str:
    values = [
        module.get("module_path", ""),
        module.get("name", ""),
        module.get("description", ""),
        " ".join(module.get("cves", []) or []),
        " ".join(module.get("technology_keywords", []) or []),
        " ".join(module.get("version_hints", []) or []),
    ]
    return " ".join(str(value) for value in values).lower()


def _score_module(
    fingerprint: dict[str, Any],
    module: dict[str, Any],
) -> tuple[int, str, list[str], str]:
    module_keywords = {_normalize_tech(item) for item in module.get("technology_keywords", []) or []}
    fingerprint_tech = {_normalize_tech(item) for item in fingerprint.get("technologies_detected", []) or []}
    tech_matches = sorted(module_keywords.intersection(fingerprint_tech))
    haystack = _module_haystack(module)
    evidence: list[str] = []
    score = 0

    if tech_matches:
        score += 15
        evidence.append("Technology match: " + ", ".join(tech_matches))

    path_score, path_evidence = _path_match_score(fingerprint, module, haystack)
    if path_score:
        score += path_score
        evidence.extend(path_evidence)

    version_match = _version_matches_module(fingerprint, module)
    if version_match:
        score += 35
        evidence.append("Exact visible version/CVE match: " + version_match)

    base_match = bool(tech_matches or path_score or version_match)
    if not base_match:
        return 0, "Low", [], "No matching technology, path, or version evidence was found."

    missing_headers = fingerprint.get("missing_security_headers", []) or []
    if missing_headers:
        header_bonus = min(15, 5 * max(1, min(3, (len(missing_headers) + 1) // 2)))
        score += header_bonus
        evidence.append(f"Missing security headers: {len(missing_headers)}")

    cves = module.get("cves", []) or []
    if cves:
        score += 10
        evidence.append("Module has public CVE reference: " + ", ".join(cves[:3]))

    rank = str(module.get("rank", "") or "").lower().replace("ranking", "")
    for marker, bonus in RANK_BONUS.items():
        if marker in rank:
            score += bonus
            evidence.append(f"Module rank: {module.get('rank')}")
            break

    credentials_required = _credentials_required(module)
    if credentials_required:
        score -= 20
        evidence.append("Credentials required or authentication-dependent module")

    category = module.get("category") or module.get("module_type") or "unknown"
    if not tech_matches and not version_match and not any("Sensitive path exposed" in item for item in evidence):
        score = min(score, 10)
    if category == "exploit" and not version_match:
        score = min(score, 55)
        if tech_matches or path_score:
            evidence.append("Exploit probability capped because no exact vulnerable version was visible")

    score = int(max(0, min(100, score)))
    if score == 0 and not evidence:
        return 0, "Low", [], "No matching technology, path, or version evidence was found."

    confidence = "Low"
    if version_match or any("Sensitive path exposed" in item for item in evidence):
        confidence = "High"
    elif tech_matches and (path_score or cves):
        confidence = "Medium"
    reason = _reason(module, category, score, evidence)
    return score, confidence, evidence, reason


def _path_match_score(fingerprint: dict[str, Any], module: dict[str, Any], haystack: str) -> tuple[int, list[str]]:
    score = 0
    evidence = []
    exposed = fingerprint.get("exposed_paths", []) or []
    exposed_types = {item.get("type") for item in exposed}
    exposed_paths = {item.get("path") for item in exposed}

    if "wordpress" in haystack:
        if "/wp-login.php" in exposed_paths:
            score += 10
            evidence.append("Public admin/login endpoint detected: /wp-login.php")
        if "/xmlrpc.php" in exposed_paths or "wordpress_xmlrpc" in exposed_types:
            score += 10
            evidence.append("WordPress XML-RPC endpoint reachable")
    if "jenkins" in haystack and "admin_panel" in exposed_types:
        score += 10
        evidence.append("Public admin/login endpoint detected")
    if "phpmyadmin" in haystack and "admin_panel" in exposed_types:
        score += 10
        evidence.append("phpMyAdmin/admin endpoint reachable")
    if "git" in haystack and "git_config" in exposed_types:
        score += 25
        evidence.append("Sensitive path exposed: /.git/config")
    if any(term in haystack for term in ("swagger", "openapi", "api")) and exposed_types.intersection(
        {"swagger", "openapi"}
    ):
        score += 25
        evidence.append("Sensitive path exposed: API documentation")
    if "apache" in haystack and "server_status" in exposed_types:
        score += 25
        evidence.append("Sensitive path exposed: /server-status")
    if "admin" in haystack and "admin_panel" in exposed_types:
        score += 10
        evidence.append("Public admin/login endpoint detected")
    return score, evidence


def _version_matches_module(fingerprint: dict[str, Any], module: dict[str, Any]) -> str:
    haystack = _module_haystack(module)
    module_cves = {str(cve).upper() for cve in module.get("cves", []) or []}
    fingerprint_cves = {str(cve).upper() for cve in fingerprint.get("cve_hints", []) or []}
    vulnerable_versions = {str(version).lower() for version in (module.get("vulnerable_versions", []) or [])}
    version_hints = {str(version).lower() for version in (module.get("version_hints", []) or [])}
    for tech, items in (fingerprint.get("versions", {}) or {}).items():
        for item in items or []:
            version = str(item.get("version", "") if isinstance(item, dict) else item).strip()
            if not version:
                continue
            version_lower = version.lower()
            known_cves = KNOWN_VERSION_CVES.get((_normalize_tech(tech), version), set())
            if module_cves.intersection(known_cves) or module_cves.intersection(fingerprint_cves):
                return f"{tech} {version} references {', '.join(sorted(module_cves.intersection(known_cves or fingerprint_cves)))}"
            if version_lower in vulnerable_versions or version_lower in version_hints or version_lower in haystack:
                return f"{tech} {version}"
    return ""


def _credentials_required(module: dict[str, Any]) -> bool:
    if bool(module.get("authenticated")):
        return True
    required = " ".join(module.get("required_options", []) or []).lower()
    haystack = _module_haystack(module)
    return any(marker in required or marker in haystack for marker in ("username", "password", "credential", "login"))


def _execution_policy(category: str) -> str:
    category = (category or "unknown").lower()
    if category in {"scanner", "gather"}:
        return "safe_http_check"
    if category in {"exploit", "post", "payload"}:
        return "prohibited"
    return "metadata_only"


def _module_badges(module: dict[str, Any], category: str, execution_policy: str, evidence: list[str]) -> list[str]:
    badges = []
    if execution_policy == "safe_http_check":
        badges.append("SAFE SCANNER")
    if category in {"exploit", "post", "payload"}:
        badges.extend(["RISK ONLY", "DO NOT EXECUTE"])
    if _credentials_required(module):
        badges.append("CREDENTIALS REQUIRED")
    if category == "exploit" and any("capped" in item.lower() for item in evidence):
        badges.append("NEEDS VERSION CONFIRMATION")
    if module.get("dangerous_capabilities") and "DO NOT EXECUTE" not in badges:
        badges.append("DO NOT EXECUTE")
    return badges


def _reason(module: dict[str, Any], category: str, score: int, evidence: list[str]) -> str:
    if category == "exploit":
        prefix = "Risk-only exploit metadata matched observable surface; the module is prohibited and was not executed."
    elif category in {"scanner", "gather"}:
        prefix = "Scanner/gather metadata matched observable surface; only WebTester safe HTTP checks are allowed."
    else:
        prefix = "Metadata matched observable surface; Metasploit execution remains disabled."
    return f"{prefix} Probability {score}/100 based on: {'; '.join(evidence) if evidence else 'low-confidence metadata match'}."


def _recommended_fix(module: dict[str, Any], evidence: list[str]) -> str:
    haystack = _module_haystack(module)
    evidence_text = " ".join(evidence).lower()
    if ".git/config" in evidence_text or "git" in haystack:
        return "Block .git paths, remove repository metadata from the web root, and rotate exposed repository credentials if any."
    if "swagger" in evidence_text or "openapi" in evidence_text:
        return "Restrict production API documentation and remove unauthenticated schemas unless intentionally public."
    if "wordpress" in haystack:
        return "Patch WordPress core, themes, and plugins; enforce MFA and rate limits; disable XML-RPC if unused."
    if "jenkins" in haystack:
        return "Patch Jenkins, disable anonymous access, require SSO/MFA, and restrict administrative routes."
    if "apache" in haystack:
        return "Patch Apache and related applications, hide precise version headers, and restrict diagnostic endpoints."
    if "struts" in haystack:
        return "Patch Apache Struts to a fixed release and confirm affected actions are not exposed."
    if "phpmyadmin" in haystack:
        return "Restrict phpMyAdmin to trusted networks, require strong MFA, and keep it fully patched."
    return "Confirm the affected product and version, patch if applicable, and reduce public exposure for the matched surface."


def _metadata_only_module(module: dict[str, Any]) -> dict[str, Any]:
    return {
        "module_path": module.get("module_path", ""),
        "name": module.get("name", ""),
        "category": module.get("category", module.get("module_type", "")),
        "description": module.get("description", ""),
        "rank": module.get("rank", ""),
        "disclosure_date": module.get("disclosure_date", ""),
        "references": module.get("references", []) or [],
        "cves": module.get("cves", []) or [],
        "platform": module.get("platform", []) or [],
        "targets": module.get("targets", []) or [],
        "required_options": module.get("required_options", []) or [],
        "has_check_method": bool(module.get("check_method")),
        "technology_keywords": module.get("technology_keywords", []) or [],
        "execution_policy": _execution_policy(module.get("category", module.get("module_type", ""))),
    }


def _finding_score(severity: str) -> int:
    return {
        "Critical": 90,
        "High": 75,
        "Medium": 50,
        "Low": 25,
        "Info": 5,
    }.get(severity, 0)


def _risk_level(score: int) -> str:
    if score >= 90:
        return "Critical"
    if score >= 70:
        return "High"
    if score >= 40:
        return "Medium"
    return "Low"


def _module_row(module: dict[str, Any]) -> str:
    badges = "".join(
        "<span class='badge {klass}'>{text}</span>".format(
            klass="safe" if badge == "SAFE SCANNER" else "stop" if badge == "DO NOT EXECUTE" else "risk",
            text=html.escape(badge),
        )
        for badge in module.get("badges", [])
    )
    return """
<tr>
  <td><code>{path}</code><br>{name}<br>{badges}</td>
  <td>{category}</td>
  <td>{probability}</td>
  <td>{confidence}</td>
  <td>{policy}</td>
  <td>{evidence}</td>
  <td>{fix}</td>
</tr>
""".format(
        path=html.escape(module.get("module_path", "")),
        name=html.escape(module.get("name", "")),
        badges=badges,
        category=html.escape(module.get("category", "")),
        probability=html.escape(str(module.get("probability", 0))),
        confidence=html.escape(module.get("confidence", "")),
        policy=html.escape(module.get("execution_policy", "")),
        evidence=html.escape("; ".join(module.get("matched_evidence", [])[:4])),
        fix=html.escape(module.get("recommended_fix", "")),
    )


def _md(value: str) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")
