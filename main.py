"""
Advanced Defensive Web Security Auditor v2.0
=============================================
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
from colorama import init, Fore, Style

from core.http_client import HttpClient
from core.finding import validate_findings
from core.reporter import save_json_report, save_html_report, print_summary
from core.utils import discover_api_base_url, get_baseline_404
from core.verifier import verify_report

from scanners.exposed_files import scan_exposed_files
from scanners.headers import scan_headers
from scanners.https import scan_https
from scanners.cookies import scan_cookies
from scanners.cors import scan_cors
from scanners.methods import scan_methods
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


# All available scanner modules
SCANNER_REGISTRY = {
    "https":              "HTTPS & TLS Certificate",
    "headers":            "Security Headers",
    "cookies":            "Cookie Security",
    "cors":               "CORS Misconfiguration",
    "methods":            "HTTP Methods",
    "exposed_files":      "Exposed Files & Paths",
    "auth":               "Authentication",
    "jwt":                "JWT Analysis",
    "xss":                "Reflected XSS Indicators",
    "injection":          "SQL/NoSQL Injection Indicators",
    "ssti":               "Template Injection (SSTI)",
    "error_leakage":      "Error Leakage & Stack Traces",
    "js_secrets":         "JavaScript Secrets",
    "sourcemaps":         "Source Map Exposure",
    "rate_limit":         "Rate Limiting",
    "api_discovery":      "API Discovery & Security",
    "open_redirect":      "Open Redirect",
    "host_header":        "Host Header Injection",
    "crlf":               "CRLF Injection",
    "subdomain":          "Subdomain Enumeration",
    "clickjacking":       "Clickjacking",
    "mixed_content":      "Mixed Content",
    "directory_traversal":"Directory Traversal",
    "request_smuggling":  "HTTP Request Smuggling",
    "security_txt":       "Security.txt Compliance",
    "content_type":       "Content Type Security",
    "wordpress":          "WordPress Security",
    "frontend_code":      "Frontend Codebase Static Review",
    "external_tools":     "External Kali-style Tool Integrations",
}


def load_config(path):
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def print_banner():
    banner = (
        f"\n{Fore.CYAN}" +
        "+" + "=" * 58 + "+\n" +
        "|" + " " * 58 + "|\n" +
        f"|   {Fore.WHITE}[*]  Advanced Defensive Web Security Auditor  v2.0{Fore.CYAN}     |\n" +
        f"|   {Fore.WHITE}     Non-destructive - Report-only - Ethical{Fore.CYAN}           |\n" +
        "|" + " " * 58 + "|\n" +
        "+" + "=" * 58 + f"+{Style.RESET_ALL}\n"
    )
    print(banner)


def print_scanner_list(active_scanners):
    print(f"\n{Fore.CYAN}  Active Scanners ({len(active_scanners)}/{len(SCANNER_REGISTRY)}):{Style.RESET_ALL}")
    for key in active_scanners:
        name = SCANNER_REGISTRY.get(key, key)
        print(f"    {Fore.GREEN}[+]{Style.RESET_ALL} {name}")
    print()


def run_scanner(name, label, func, *args, **kwargs):
    print(f"  {Fore.BLUE}>{Style.RESET_ALL} Scanning: {label}...", end="", flush=True)
    start = time.time()
    try:
        results = func(*args, **kwargs)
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
        return []


def main():
    os.environ.setdefault("PYTHONIOENCODING", "utf-8")
    init()  # Initialize colorama

    parser = argparse.ArgumentParser(
        description="Advanced Defensive Web Security Auditor",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py --config config.yaml
  python main.py --config config.yaml --scanners headers,cookies,cors
  python main.py --config config.yaml --scanners frontend_code --code-path .
  python main.py --config config.yaml --scanners external_tools --run-external-tools
  python main.py --config config.yaml --output html
  python main.py --config config.yaml --list-scanners
        """
    )
    parser.add_argument("--config", default="config.yaml", help="Path to config YAML file")
    parser.add_argument("--scanners", default="all", help="Comma-separated list of scanners to run (or 'all')")
    parser.add_argument("--output", default="both", choices=["json", "html", "both"], help="Report format")
    parser.add_argument("--list-scanners", action="store_true", help="List available scanners")
    parser.add_argument("--verify-report", help="Safely re-run evidence checks for findings in an existing JSON report")
    parser.add_argument("--verify-index", type=int, help="Only verify one finding index from --verify-report")
    parser.add_argument("--code-path", help="Local frontend/backend code path for the frontend_code scanner")
    parser.add_argument("--run-external-tools", action="store_true", help="Run allowlisted external tools configured under external_tools")
    args = parser.parse_args()

    print_banner()

    if args.list_scanners:
        print(f"  {Fore.CYAN}Available Scanners:{Style.RESET_ALL}\n")
        for key, name in SCANNER_REGISTRY.items():
            print(f"    {Fore.GREEN}{key:25s}{Style.RESET_ALL} {name}")
        sys.exit(0)

    config = load_config(args.config)

    target_cfg = config["target"]
    frontend_url = (target_cfg.get("frontend_url") or target_cfg.get("base_url")).rstrip("/")
    configured_api_base_url = (target_cfg.get("api_base_url") or "").rstrip("/")
    api_base_url = configured_api_base_url
    scanner_cfg = config.get("scanner", {})
    auth_cfg = config.get("auth", {})
    paths_cfg = config.get("paths", {})
    api_cfg = config.get("api", {})
    codebase_cfg = config.get("codebase", {})
    external_tools_cfg = config.get("external_tools", {})

    print(f"  {Fore.WHITE}Frontend:{Style.RESET_ALL} {Fore.YELLOW}{frontend_url}{Style.RESET_ALL}")
    print(f"  {Fore.WHITE}Delay:{Style.RESET_ALL}   {scanner_cfg.get('delay_seconds', 0.5)}s between requests")
    print(f"  {Fore.WHITE}Timeout:{Style.RESET_ALL} {scanner_cfg.get('timeout', 10)}s per request")

    # Determine active scanners
    if args.scanners == "all":
        active_scanners = [key for key in SCANNER_REGISTRY.keys() if key not in {"frontend_code", "external_tools"}]
        if args.code_path or codebase_cfg.get("enabled", False):
            active_scanners.append("frontend_code")
        if args.run_external_tools or external_tools_cfg.get("enabled", False):
            active_scanners.append("external_tools")
    else:
        active_scanners = [s.strip() for s in args.scanners.split(",")]
        invalid = [s for s in active_scanners if s not in SCANNER_REGISTRY]
        if invalid:
            print(f"\n  {Fore.RED}Unknown scanners: {invalid}{Style.RESET_ALL}")
            print(f"  Use --list-scanners to see available options.")
            sys.exit(1)

    print_scanner_list(active_scanners)

    client = HttpClient(
        timeout=scanner_cfg.get("timeout", 10),
        delay_seconds=scanner_cfg.get("delay_seconds", 0.5),
        user_agent=scanner_cfg.get("user_agent", "DefensiveSecurityAuditor/1.0"),
        max_retries=scanner_cfg.get("max_retries", 2),
        verify_ssl=scanner_cfg.get("verify_ssl", True),
    )

    if args.verify_report:
        results = verify_report(client, args.verify_report, args.verify_index)
        print(json.dumps({"verification_results": results}, indent=2))
        sys.exit(0)

    api_base_confirmed = bool(api_base_url)
    if not api_base_url and any(s in active_scanners for s in ["auth", "api_discovery", "injection", "error_leakage", "rate_limit", "directory_traversal"]):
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

    findings = []
    total_start = time.time()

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

    # Get baseline 404 response
    frontend_baseline_404 = get_baseline_404(client, frontend_url)
    api_baseline_404 = frontend_baseline_404 if api_base_url == frontend_url else get_baseline_404(client, api_base_url)

    # Run each active scanner
    if "https" in active_scanners:
        findings += run_scanner("https", "HTTPS & TLS", scan_https, client, frontend_url)

    if "headers" in active_scanners:
        findings += run_scanner("headers", "Security Headers", scan_headers, client, frontend_url)

    if "cookies" in active_scanners:
        findings += run_scanner("cookies", "Cookie Security", scan_cookies, client, frontend_url)

    if "cors" in active_scanners:
        findings += run_scanner("cors", "CORS", scan_cors, client, frontend_url)

    if "methods" in active_scanners:
        findings += run_scanner("methods", "HTTP Methods", scan_methods, client, frontend_url)

    if "clickjacking" in active_scanners:
        findings += run_scanner("clickjacking", "Clickjacking", scan_clickjacking, client, frontend_url)

    if "content_type" in active_scanners:
        findings += run_scanner("content_type", "Content Type", scan_content_type, client, frontend_url)

    if "mixed_content" in active_scanners:
        findings += run_scanner("mixed_content", "Mixed Content", scan_mixed_content, client, frontend_url)

    if "exposed_files" in active_scanners:
        findings += run_scanner("exposed_files", "Exposed Files",
                                scan_exposed_files, client, frontend_url,
                                paths_cfg.get("sensitive", []), frontend_baseline_404)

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
                                api_cfg.get("endpoints", []))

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

    total_elapsed = time.time() - total_start

    findings = validate_findings(findings)

    # Print results
    print_summary(findings)

    # Save reports
    if args.output in ["json", "both"]:
        json_path = save_json_report(findings)
        print(f"  {Fore.GREEN}[JSON] report:{Style.RESET_ALL} {json_path}")

    if args.output in ["html", "both"]:
        html_path = save_html_report(findings)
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
