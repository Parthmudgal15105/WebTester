"""
WebTester v2.0
==============
A modular, non-destructive security scanning CLI.
Generates reports only — no exploitation, no brute-forcing, no token theft.

Usage:
    python main.py --config config.yaml
    python main.py --config config.yaml --scanners headers,cookies,cors
    python main.py --config config.yaml --output html
"""

import argparse
import json
import sys
import os
import time
import yaml
from urllib.parse import urlparse, urlunparse
from colorama import init, Fore, Style

from core.baseline import build_scan_baselines
from core.finding import Finding
from core.http_client import HttpClient
from core.reporter import save_json_report, save_html_report, print_summary
from core.scanner_registry import SCANNER_METADATA, resolve_active_scanners
from core.severity_engine import finalize_findings
from core.utils import discover_api_base_url
from core.verifier import verify_report

from scanners.exposed_files import scan_exposed_files
from scanners.headers import scan_headers
from scanners.https import scan_https
from scanners.cookies import scan_cookies
from scanners.cors import scan_cors
from scanners.methods import scan_methods
from scanners.http_put_detection import scan_http_put_detection
from scanners.auth import scan_auth
from scanners.jwt_check import scan_jwt
from scanners.xss_reflection import scan_xss_reflection
from scanners.error_leakage import scan_error_leakage
from scanners.js_secrets import scan_js_secrets
from scanners.sourcemaps import scan_sourcemaps
from scanners.rate_limit import scan_rate_limit
from scanners.api_discovery import scan_api_discovery
from scanners.open_redirect import scan_open_redirect
from scanners.host_header import scan_host_header
from scanners.crlf_injection import scan_crlf_injection
from scanners.subdomain_enum import scan_subdomain_enum
from scanners.clickjacking import scan_clickjacking
from scanners.mixed_content import scan_mixed_content
from scanners.injection_check import scan_injection_indicators
from scanners.ssti_check import scan_ssti
from scanners.directory_traversal import scan_directory_traversal
from scanners.request_smuggling import scan_request_smuggling
from scanners.security_txt import scan_security_txt
from scanners.content_type import scan_content_type
from scanners.wordpress import scan_wordpress
from scanners.frontend_code import scan_frontend_code
from scanners.external_tools import scan_external_tools
from scanners.legacy_framework_exposure import scan_legacy_framework_exposure
from scanners.grafana_exposure import scan_grafana_exposure
from scanners.spring_cloud_config_exposure import scan_spring_cloud_config_exposure
from scanners.wordpress_backup_plugins import scan_wordpress_backup_plugins
from scanners.backup_exposure import scan_backup_exposure
from scanners.nginx_legacy_source_disclosure import scan_nginx_legacy_source_disclosure
from scanners.wordpress_content_injection import scan_wordpress_content_injection
from scanners.pretalx_file_read import scan_pretalx_file_read
from scanners.telerik_report_server_exposure import scan_telerik_report_server_exposure
from scanners.backend_discovery import discover_backend_targets, scan_discovered_api_endpoint


SCANNER_REGISTRY = {key: meta["name"] for key, meta in SCANNER_METADATA.items()}


def load_config(path):
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def print_banner():
    banner = (
        f"\n{Fore.CYAN}" +
        "+" + "=" * 58 + "+\n" +
        "|" + " " * 58 + "|\n" +
        f"|   {Fore.WHITE}[*]  WebTester Authorized Web Security Scanner v2.0{Fore.CYAN}     |\n" +
        f"|   {Fore.WHITE}     Non-destructive - Report-only - Ethical{Fore.CYAN}           |\n" +
        "|" + " " * 58 + "|\n" +
        "+" + "=" * 58 + f"+{Style.RESET_ALL}\n"
    )
    print(banner)


def print_scanner_list(active_scanners):
    print(f"\n{Fore.CYAN}  Active Scanners ({len(active_scanners)}/{len(SCANNER_REGISTRY)}):{Style.RESET_ALL}")
    for key in active_scanners:
        meta = SCANNER_METADATA.get(key, {})
        name = meta.get("name", key)
        risk = meta.get("risk_level", "low")
        scan_type = meta.get("scan_type", "active")
        print(f"    {Fore.GREEN}[+]{Style.RESET_ALL} {name} [{risk}/{scan_type}]")
    print()


def run_scanner(name, label, func, *args, **kwargs):
    print(f"  {Fore.BLUE}>{Style.RESET_ALL} Scanning: {label}...", end="", flush=True)
    start = time.time()
    try:
        results = func(*args, **kwargs)
        results = _tag_scanner_findings(name, results)
        elapsed = time.time() - start
        count = len(results)
        if count > 0:
            print(f"  {Fore.YELLOW}!! {count} finding(s){Style.RESET_ALL} ({elapsed:.1f}s)")
        else:
            print(f"  {Fore.GREEN}[OK]{Style.RESET_ALL} ({elapsed:.1f}s)")
        return results
    except Exception as e:
        elapsed = time.time() - start
        print(f"  {Fore.RED}[X] Error: {e}{Style.RESET_ALL} ({elapsed:.1f}s)")
        return [Finding(
            title=f"Scanner failed: {label}",
            severity="Info",
            category="Scanner Warning",
            description="A scanner raised an exception. The full scan continued safely.",
            evidence=f"{type(e).__name__}: {e}",
            recommendation="Review scanner configuration, target availability, and scanner-specific logs before relying on this module.",
            confidence="High",
            status="informational",
            verified=False,
            false_positive_risk="Low",
            metadata={"scanner": name},
            scanner=name,
            safe_check=True,
        )]


def _tag_scanner_findings(name, findings):
    metadata = SCANNER_METADATA.get(name, {})
    safe_check = metadata.get("risk_level") != "aggressive"
    for finding in findings or []:
        had_scanner = bool(getattr(finding, "scanner", None))
        if not had_scanner:
            finding.scanner = name
        if not had_scanner or getattr(finding, "safe_check", None) is None:
            finding.safe_check = safe_check
    return findings or []


def print_discovered_targets(targets):
    if not targets:
        print(f"  {Fore.WHITE}Backend/API discovery:{Style.RESET_ALL} no in-scope targets found")
        return

    print(f"\n  {Fore.CYAN}Discovered backend/API targets:{Style.RESET_ALL}")
    for target in targets:
        scope = "in-scope" if target.in_scope else "external"
        print(
            f"    {target.confidence.upper():6s} {target.type:18s} "
            f"{Fore.YELLOW}{target.url}{Style.RESET_ALL} "
            f"source={target.source} {scope}"
        )
    print()


def scan_discovered_targets(client, discovered_targets, active_scanners, config, frontend_url, max_targets):
    """Run safe follow-up checks against discovered in-scope API/backend targets."""
    findings = []
    scanned_roots = set()
    endpoint_count = 0

    for target in discovered_targets:
        if endpoint_count >= max_targets:
            break
        if not target.in_scope or target.type == "external_dependency":
            continue
        if _same_url(target.url, frontend_url):
            continue

        if target.type in {"api_endpoint", "graphql", "wordpress_api", "auth"}:
            endpoint_count += 1
            findings += run_scanner(
                "backend_discovery",
                f"Discovered API Endpoint {target.url}",
                scan_discovered_api_endpoint,
                client,
                target,
            )

        root = _root_for_backend_target(target.url)
        if root in scanned_roots or _same_url(root, frontend_url):
            continue
        if target.type not in {"api_base", "graphql", "wordpress_api", "auth", "docs", "api_endpoint"}:
            continue

        scanned_roots.add(root)
        if "headers" in active_scanners:
            findings += run_scanner("headers", f"Security Headers ({root})", scan_headers, client, root)
        if "cookies" in active_scanners:
            findings += run_scanner("cookies", f"Cookie Security ({root})", scan_cookies, client, root)
        if "cors" in active_scanners:
            findings += run_scanner("cors", f"CORS ({root})", scan_cors, client, root)
        if "http_put_detection" in active_scanners:
            findings += run_scanner(
                "http_put_detection",
                f"HTTP PUT/Risky Methods ({root})",
                scan_http_put_detection,
                client,
                root,
                config.get("http_put_detection", {}).get("risky_methods"),
            )
        elif "methods" in active_scanners:
            findings += run_scanner("methods", f"HTTP Methods ({root})", scan_methods, client, root)

    return findings


def _choose_api_base(discovered_targets):
    for target_type in ("api_base", "graphql", "wordpress_api", "api_endpoint", "auth"):
        for target in discovered_targets:
            if target.in_scope and target.type == target_type:
                return _api_base_from_target(target.url)
    return ""


def _api_base_from_target(url):
    parsed = urlparse(url)
    segments = [part for part in parsed.path.split("/") if part]
    keep = []
    if segments and segments[0].lower() == "api":
        keep.append(segments[0])
        if len(segments) > 1 and segments[1].lower().startswith("v"):
            keep.append(segments[1])
    elif segments and segments[0].lower() in {"v1", "v2", "v3"}:
        keep.append(segments[0])
    return urlunparse((parsed.scheme, parsed.netloc, "/" + "/".join(keep) if keep else "", "", "", "")).rstrip("/")


def _root_for_backend_target(url):
    parsed = urlparse(url)
    return urlunparse((parsed.scheme, parsed.netloc, "", "", "", "")).rstrip("/")


def _same_url(left, right):
    return left.rstrip("/") == right.rstrip("/")


def main():
    os.environ.setdefault("PYTHONIOENCODING", "utf-8")
    init()  # Initialize colorama

    parser = argparse.ArgumentParser(
        description="WebTester authorized web security scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py --url https://example.com --profile passive
  python main.py --url https://example.com --profile passive --discover-subdomains
  python main.py --url https://example.com --profile standard
  python main.py --url https://example.com --profile aggressive --i-have-permission
  python main.py --config config.yaml
  python main.py --config config.yaml --scanners headers,cookies,cors
  python main.py --config config.yaml --scanners frontend_code --code-path .
  python main.py --config config.yaml --scanners external_tools --run-external-tools
  python main.py --config config.yaml --output html
  python main.py --config config.yaml --list-scanners
        """
    )
    parser.add_argument("--config", default="config.yaml", help="Path to config YAML file")
    parser.add_argument("--url", help="Target URL override. Use only for systems you own or have written permission to test.")
    parser.add_argument("--profile", default="standard", choices=["passive", "standard", "aggressive"], help="Scan profile to run")
    parser.add_argument("--scanners", default="all", help="Comma-separated list of scanners to run (or 'all')")
    parser.add_argument("--output", default="both", choices=["json", "html", "both"], help="Report format")
    parser.add_argument("--list-scanners", action="store_true", help="List available scanners")
    parser.add_argument("--verify-report", help="Safely re-run evidence checks for findings in an existing JSON report")
    parser.add_argument("--verify-index", type=int, help="Only verify one finding index from --verify-report")
    parser.add_argument("--code-path", help="Local frontend/backend code path for the frontend_code scanner")
    parser.add_argument("--run-external-tools", action="store_true", help="Run allowlisted external tools configured under external_tools")
    parser.add_argument("--i-have-permission", action="store_true", help="Required for aggressive profile or aggressive scanners")
    parser.add_argument("--no-auto-discover-backend", action="store_true", help="Disable automatic backend/API discovery from the frontend")
    parser.add_argument("--discover-subdomains", action="store_true", help="Try a small safe list of common same-domain backend subdomains")
    parser.add_argument("--include-external-linked", action="store_true", help="Include external API-like domains found in frontend code")
    parser.add_argument("--max-js-files", type=int, help="Maximum same-origin JavaScript files to parse for backend discovery")
    parser.add_argument("--max-discovered-targets", type=int, help="Maximum discovered backend/API targets to keep and report")
    args = parser.parse_args()

    print_banner()

    if args.list_scanners:
        print(f"  {Fore.CYAN}Available Scanners:{Style.RESET_ALL}\n")
        for key, meta in SCANNER_METADATA.items():
            print(f"    {Fore.GREEN}{key:25s}{Style.RESET_ALL} {meta['name']} [{meta['risk_level']}/{meta['scan_type']}]")
        sys.exit(0)

    config = load_config(args.config)

    target_cfg = config["target"]
    frontend_url = (args.url or target_cfg.get("frontend_url") or target_cfg.get("base_url")).rstrip("/")
    configured_api_base_url = "" if args.url else (target_cfg.get("api_base_url") or "").rstrip("/")
    api_base_url = configured_api_base_url
    scanner_cfg = config.get("scanner", {})
    auth_cfg = config.get("auth", {})
    paths_cfg = config.get("paths", {})
    api_cfg = config.get("api", {})
    codebase_cfg = config.get("codebase", {})
    external_tools_cfg = config.get("external_tools", {})

    print(f"  {Fore.WHITE}Frontend:{Style.RESET_ALL} {Fore.YELLOW}{frontend_url}{Style.RESET_ALL}")
    print(f"  {Fore.WHITE}Profile:{Style.RESET_ALL}  {args.profile}")
    print(f"  {Fore.YELLOW}Authorization:{Style.RESET_ALL} Scan only systems you own or have written permission to test.")
    print(f"  {Fore.WHITE}Delay:{Style.RESET_ALL}   {scanner_cfg.get('delay_seconds', 0.5)}s between requests")
    print(f"  {Fore.WHITE}Timeout:{Style.RESET_ALL} {scanner_cfg.get('timeout', 10)}s per request")

    selection = resolve_active_scanners(
        requested=args.scanners,
        profile=args.profile,
        config_profiles=config.get("scan_profiles"),
        include_codebase=bool(args.code_path or codebase_cfg.get("enabled", False)),
        include_external=bool(args.run_external_tools or external_tools_cfg.get("enabled", False)),
        i_have_permission=args.i_have_permission,
    )
    if selection.invalid_scanners:
        print(f"\n  {Fore.RED}Unknown scanners: {selection.invalid_scanners}{Style.RESET_ALL}")
        print(f"  Use --list-scanners to see available options.")
        sys.exit(1)
    if selection.blocked_scanners:
        print(f"\n  {Fore.RED}Aggressive scanner(s) require --i-have-permission:{Style.RESET_ALL} {selection.blocked_scanners}")
        print("  Only run aggressive checks on systems you own or have written permission to test.")
        sys.exit(2)

    active_scanners = selection.active_scanners

    print_scanner_list(active_scanners)

    client = HttpClient(
        timeout=scanner_cfg.get("timeout", 10),
        delay_seconds=scanner_cfg.get("delay_seconds", 0.5),
        user_agent=scanner_cfg.get("user_agent", "WebTester/2.0"),
        max_retries=scanner_cfg.get("max_retries", 2),
        verify_ssl=scanner_cfg.get("verify_ssl", True),
    )

    if args.verify_report:
        results = verify_report(client, args.verify_report, args.verify_index)
        print(json.dumps({"verification_results": results}, indent=2))
        sys.exit(0)

    findings = []
    total_start = time.time()
    discovered_targets = []
    backend_discovery_cfg = config.get("backend_discovery", {})
    max_js_files = args.max_js_files if args.max_js_files is not None else backend_discovery_cfg.get("max_js_files", 20)
    max_discovered_targets = (
        args.max_discovered_targets
        if args.max_discovered_targets is not None
        else backend_discovery_cfg.get("max_discovered_targets", 30)
    )

    auto_discover_backend = not args.no_auto_discover_backend and backend_discovery_cfg.get("enabled", True)
    if auto_discover_backend:
        print(f"  {Fore.WHITE}Backend/API discovery:{Style.RESET_ALL} parsing frontend and public metadata...")
        try:
            discovered_targets, discovery_findings = discover_backend_targets(
                client,
                frontend_url,
                include_external_linked=args.include_external_linked,
                discover_subdomains=args.discover_subdomains,
                max_js_files=max_js_files,
                max_discovered_targets=max_discovered_targets,
            )
            findings += _tag_scanner_findings("backend_discovery", discovery_findings)
            print_discovered_targets(discovered_targets)
        except Exception as e:
            print(f"  {Fore.RED}[X] Backend/API discovery failed: {e}{Style.RESET_ALL}")
            findings.append(Finding(
                title="Scanner failed: Automatic Backend/API Discovery",
                severity="Info",
                category="Scanner Warning",
                description="Backend/API discovery raised an exception. The full scan continued safely.",
                evidence=f"{type(e).__name__}: {e}",
                recommendation="Review target availability and backend discovery settings.",
                confidence="High",
                status="informational",
                verified=False,
                false_positive_risk="Low",
                scanner="backend_discovery",
                safe_check=True,
            ))

    discovered_api_base = _choose_api_base(discovered_targets)
    api_base_confirmed = bool(api_base_url)
    if not api_base_url and discovered_api_base:
        api_base_url = discovered_api_base
        api_base_confirmed = True
        print(f"  {Fore.WHITE}API Base:{Style.RESET_ALL} {Fore.YELLOW}{api_base_url}{Style.RESET_ALL} (auto-discovered)")
    if not api_base_url and any(s in active_scanners for s in ["auth", "api_discovery", "injection", "error_leakage", "rate_limit", "directory_traversal", "spring_cloud_config_exposure"]):
        print(f"  {Fore.WHITE}API Base:{Style.RESET_ALL} discovering from frontend bundles...")
        discovered = discover_api_base_url(
            client,
            frontend_url,
            auth_cfg.get("protected_endpoints", []) + api_cfg.get("endpoints", []),
        )
        if discovered:
            api_base_url = discovered
            api_base_confirmed = True
            print(f"  {Fore.WHITE}API Base:{Style.RESET_ALL} {Fore.YELLOW}{api_base_url}{Style.RESET_ALL} (discovered)")
        else:
            api_base_url = frontend_url
            api_base_confirmed = False
            print(f"  {Fore.WHITE}API Base:{Style.RESET_ALL} {Fore.YELLOW}{api_base_url}{Style.RESET_ALL} (not configured; API findings require confirmed JSON responses)")
    elif api_base_url:
        print(f"  {Fore.WHITE}API Base:{Style.RESET_ALL} {Fore.YELLOW}{api_base_url}{Style.RESET_ALL} (configured)")
    else:
        api_base_url = frontend_url

    print(f"{Fore.CYAN}{'-' * 60}{Style.RESET_ALL}")
    print(f"  {Fore.WHITE}Starting scan...{Style.RESET_ALL}\n")

    if "frontend_code" in active_scanners:
        code_path = args.code_path or codebase_cfg.get("path") or "."
        findings += run_scanner("frontend_code", "Frontend Codebase",
                                scan_frontend_code, code_path,
                                codebase_cfg.get("extensions"),
                                codebase_cfg.get("skip_dirs"),
                                codebase_cfg.get("max_file_bytes", 2_000_000),
                                codebase_cfg.get("include_low_confidence", False))

    if "external_tools" in active_scanners:
        if args.run_external_tools:
            external_tools_cfg["run_tools"] = True
        findings += run_scanner("external_tools", "External Tool Integrations",
                                scan_external_tools, frontend_url, external_tools_cfg)

    # Get homepage and 404 baselines for false-positive reduction.
    context = build_scan_baselines(client, frontend_url, api_base_url, api_base_confirmed)
    context.profile = args.profile
    context.i_have_permission = args.i_have_permission
    context.metadata["discovered_targets"] = [target.to_dict() for target in discovered_targets]
    frontend_baseline_404 = context.frontend_baseline_404
    api_baseline_404 = context.api_baseline_404

    # Run each active scanner
    if "https" in active_scanners:
        findings += run_scanner("https", "HTTPS & TLS", scan_https, client, frontend_url)

    if "headers" in active_scanners:
        findings += run_scanner("headers", "Security Headers", scan_headers, client, frontend_url)

    if "cookies" in active_scanners:
        findings += run_scanner("cookies", "Cookie Security", scan_cookies, client, frontend_url)

    if "cors" in active_scanners:
        findings += run_scanner("cors", "CORS", scan_cors, client, frontend_url)

    if "http_put_detection" in active_scanners:
        findings += run_scanner("http_put_detection", "HTTP PUT/Risky Methods",
                                scan_http_put_detection, client, frontend_url,
                                config.get("http_put_detection", {}).get("risky_methods"))

    if "methods" in active_scanners and "http_put_detection" not in active_scanners:
        findings += run_scanner("methods", "HTTP Methods", scan_methods, client, frontend_url)

    if "clickjacking" in active_scanners:
        findings += run_scanner("clickjacking", "Clickjacking", scan_clickjacking, client, frontend_url)

    if "content_type" in active_scanners:
        findings += run_scanner("content_type", "Content Type", scan_content_type, client, frontend_url)

    if "mixed_content" in active_scanners:
        findings += run_scanner("mixed_content", "Mixed Content", scan_mixed_content, client, frontend_url)

    if "legacy_framework_exposure" in active_scanners:
        findings += run_scanner("legacy_framework_exposure", "Legacy Framework Exposure",
                                scan_legacy_framework_exposure, client, frontend_url,
                                frontend_baseline_404, context.homepage_response)

    if "grafana_exposure" in active_scanners:
        findings += run_scanner("grafana_exposure", "Grafana Exposure",
                                scan_grafana_exposure, client, frontend_url,
                                frontend_baseline_404, context.homepage_response)

    if "spring_cloud_config_exposure" in active_scanners:
        findings += run_scanner("spring_cloud_config_exposure", "Spring Cloud Config Exposure",
                                scan_spring_cloud_config_exposure, client, api_base_url,
                                api_baseline_404, context.homepage_response if api_base_url == frontend_url else None)

    if "backup_exposure" in active_scanners:
        findings += run_scanner("backup_exposure", "Backup Exposure",
                                scan_backup_exposure, client, frontend_url,
                                frontend_baseline_404, context.homepage_response)

    if "nginx_legacy_source_disclosure" in active_scanners:
        findings += run_scanner("nginx_legacy_source_disclosure", "Legacy nginx Source Disclosure",
                                scan_nginx_legacy_source_disclosure, client, frontend_url,
                                context.homepage_response)

    if "wordpress_content_injection" in active_scanners:
        findings += run_scanner("wordpress_content_injection", "WordPress Content Injection Version",
                                scan_wordpress_content_injection, client, frontend_url,
                                config.get("wordpress_content_injection", {}).get("vulnerable_versions"),
                                frontend_baseline_404, context.homepage_response)

    if "pretalx_file_read" in active_scanners:
        pretalx_cfg = config.get("pretalx", {}).get("cve_2023_28459", {})
        findings += run_scanner("pretalx_file_read", "pretalx File-Read Risk",
                                scan_pretalx_file_read, client, frontend_url,
                                pretalx_cfg.get("vulnerable_versions", []),
                                frontend_baseline_404, context.homepage_response)

    if "telerik_report_server_exposure" in active_scanners:
        telerik_cfg = config.get("telerik_report_server", {}).get("auth_bypass", {})
        findings += run_scanner("telerik_report_server_exposure", "Telerik Report Server Exposure",
                                scan_telerik_report_server_exposure, client, frontend_url,
                                telerik_cfg.get("vulnerable_versions", []),
                                frontend_baseline_404, context.homepage_response)

    if "exposed_files" in active_scanners:
        findings += run_scanner("exposed_files", "Exposed Files",
                                scan_exposed_files, client, frontend_url,
                                paths_cfg.get("sensitive", []), frontend_baseline_404,
                                context.homepage_response)

    if "auth" in active_scanners:
        findings += run_scanner("auth", "Authentication",
                                scan_auth, client, api_base_url,
                                auth_cfg.get("protected_endpoints", []), api_baseline_404, api_base_confirmed)

    if "jwt" in active_scanners:
        findings += run_scanner("jwt", "JWT Analysis",
                                scan_jwt, auth_cfg.get("bearer_token", ""))

    if "xss" in active_scanners:
        findings += run_scanner("xss", "Reflected XSS",
                                scan_xss_reflection, client, frontend_url,
                                config.get("xss_pages", ["/search", "/products"]),
                                scanner_cfg.get("xss_playwright", False))

    if "injection" in active_scanners:
        findings += run_scanner("injection", "SQL/NoSQL Injection",
                                scan_injection_indicators, client, api_base_url,
                                api_cfg.get("endpoints", []), api_baseline_404)

    if "ssti" in active_scanners:
        findings += run_scanner("ssti", "Template Injection",
                                scan_ssti, client, frontend_url,
                                config.get("xss_pages", ["/search"]))

    if "error_leakage" in active_scanners:
        findings += run_scanner("error_leakage", "Error Leakage",
                                scan_error_leakage, client, api_base_url,
                                api_cfg.get("endpoints", []), api_baseline_404)

    if "directory_traversal" in active_scanners:
        findings += run_scanner("directory_traversal", "Directory Traversal",
                                scan_directory_traversal, client, api_base_url,
                                api_cfg.get("endpoints", []), api_baseline_404)

    if "js_secrets" in active_scanners:
        findings += run_scanner("js_secrets", "JS Secrets", scan_js_secrets, client, frontend_url)

    if "sourcemaps" in active_scanners:
        findings += run_scanner("sourcemaps", "Source Maps", scan_sourcemaps, client, frontend_url)

    if "rate_limit" in active_scanners:
        findings += run_scanner("rate_limit", "Rate Limiting",
                                scan_rate_limit, client, api_base_url,
                                api_cfg.get("endpoints", []),
                                scanner_cfg.get("rate_limit_attempts", 20),
                                scanner_cfg.get("safe_delay_seconds", 0.2),
                                scanner_cfg.get("max_requests_per_endpoint", 25))

    if "api_discovery" in active_scanners:
        findings += run_scanner("api_discovery", "API Discovery",
                                scan_api_discovery, client, api_base_url,
                                api_cfg.get("endpoints", []), api_baseline_404)

    if "open_redirect" in active_scanners:
        findings += run_scanner("open_redirect", "Open Redirect",
                                scan_open_redirect, client, frontend_url,
                                config.get("redirect_params", ["redirect", "url", "next"]))

    if "host_header" in active_scanners:
        findings += run_scanner("host_header", "Host Header Injection",
                                scan_host_header, client, frontend_url)

    if "crlf" in active_scanners:
        findings += run_scanner("crlf", "CRLF Injection",
                                scan_crlf_injection, client, frontend_url)

    if "request_smuggling" in active_scanners:
        findings += run_scanner("request_smuggling", "Request Smuggling",
                                scan_request_smuggling, client, frontend_url)

    if "subdomain" in active_scanners:
        findings += run_scanner("subdomain", "Subdomain Enumeration",
                                scan_subdomain_enum, client, frontend_url)

    if "security_txt" in active_scanners:
        findings += run_scanner("security_txt", "Security.txt",
                                scan_security_txt, client, frontend_url)

    if "wordpress" in active_scanners:
        findings += run_scanner("wordpress", "WordPress",
                                scan_wordpress, client, frontend_url)

    if "wordpress_backup_plugins" in active_scanners:
        findings += run_scanner("wordpress_backup_plugins", "WordPress Backup Plugins",
                                scan_wordpress_backup_plugins, client, frontend_url,
                                frontend_baseline_404, context.homepage_response)

    if auto_discover_backend and discovered_targets:
        in_scope_count = len([target for target in discovered_targets if target.in_scope and target.type != "external_dependency"])
        if in_scope_count:
            print(f"\n  {Fore.CYAN}Scanning {in_scope_count} discovered in-scope target(s) safely...{Style.RESET_ALL}")
            findings += scan_discovered_targets(
                client,
                discovered_targets,
                active_scanners,
                config,
                frontend_url,
                max_discovered_targets,
            )

    total_elapsed = time.time() - total_start

    findings = finalize_findings(findings)

    # Print results
    print_summary(findings)

    # Save reports
    if args.output in ["json", "both"]:
        json_path = save_json_report(findings, discovered_targets=discovered_targets)
        print(f"  {Fore.GREEN}[JSON] report:{Style.RESET_ALL} {json_path}")

    if args.output in ["html", "both"]:
        html_path = save_html_report(findings, discovered_targets=discovered_targets)
        print(f"  {Fore.GREEN}[HTML] report:{Style.RESET_ALL} {html_path}")

    # Stats
    stats = client.get_stats()
    print(f"\n  {Fore.CYAN}Stats:{Style.RESET_ALL}")
    print(f"    Total requests:  {stats['total_requests']}")
    print(f"    Errors:          {stats['errors']}")
    print(f"    Scan duration:   {total_elapsed:.1f}s")
    print(f"    Findings:        {len(findings)}")
    print()


if __name__ == "__main__":
    main()
