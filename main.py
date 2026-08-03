"""
WebTester v2.2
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
import re
import time
from contextlib import nullcontext

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass  # python-dotenv is optional but recommended
from pathlib import Path
from urllib.parse import urlparse, urlunparse
from colorama import init, Fore, Style

from core.auth import (
    mask_mapping,
    parse_cookie_string,
    parse_header_string,
    parse_multiple_headers,
    resolve_env_placeholders,
    validate_auth_config,
    verify_authentication,
    json_field_present,
)
from core.response_classifier import ResponseType, classify_response
from core.api_importer import endpoint_dicts, endpoint_paths, import_api_specs
from core.baseline import build_scan_baselines
from core.assumptions import load_assumptions
from core.config import ConfigurationError, load_yaml_config, validate_config
from core.endpoint_inventory import build_endpoint_inventory
from core.http_client import HttpClient
from core.reporter import (
    save_csv_report,
    save_html_report,
    save_junit_report,
    save_json_report,
    save_markdown_summary,
    save_sarif_report,
    print_summary,
)
from core.policy_engine import evaluate_policy, parse_fail_on
from core.progress_events import emit_progress_event
from core.retest_tracker import load_previous_report, retest_summary
from core.scanner_registry import SCANNER_METADATA, resolve_active_scanners
from core.scan_engine import ScanEngine
from core.scan_context import ScanContext
from core.scanner_contracts import SCANNER_CONTRACTS
from core.utils import discover_api_base_url
from core.utils import join_url
from core.verifier import verify_report
from core.version import __version__

from scanners.exposed_files import scan_exposed_files
from scanners.headers import scan_headers
from scanners.https import scan_https
from scanners.cookies import scan_cookies
from scanners.cors import scan_cors
from scanners.methods import scan_methods
from scanners.http_put_detection import scan_http_put_detection
from scanners.auth import scan_auth, scan_role_and_idor
from scanners.ai_security import scan_ai_security
from scanners.api_inventory import scan_api_inventory
from scanners.business_logic import scan_business_logic_templates
from scanners.csp import scan_csp
from scanners.csrf import scan_csrf
from scanners.jwt_check import scan_jwt
from scanners.file_upload_security import scan_file_upload_security
from scanners.graphql import scan_graphql
from scanners.mass_assignment import scan_mass_assignment
from scanners.resource_consumption import scan_resource_consumption
from scanners.response_diff import scan_response_diff
from scanners.authorization_matrix import scan_authorization_matrix
from scanners.race_condition import scan_race_condition_templates
from scanners.sensitive_api_response import scan_sensitive_api_responses
from scanners.session_lifecycle import scan_session_lifecycle
from scanners.ssrf import scan_ssrf
from scanners.websocket import scan_websocket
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
SCAN_ENGINE = ScanEngine()


def load_config(path, required=True):
    return load_yaml_config(path, required=required)


def print_banner():
    banner = (
        f"\n{Fore.CYAN}"
        + "+"
        + "=" * 58
        + "+\n"
        + "|"
        + " " * 58
        + "|\n"
        + f"|   {Fore.WHITE}[*]  WebTester Authorized Web Security Scanner v{__version__}{Fore.CYAN}   |\n"
        + f"|   {Fore.WHITE}     Non-destructive - Report-only - Ethical{Fore.CYAN}           |\n"
        + "|"
        + " " * 58
        + "|\n"
        + "+"
        + "=" * 58
        + f"+{Style.RESET_ALL}\n"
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
    scanner_name = str(SCANNER_METADATA.get(name, {}).get("name") or name)
    emit_progress_event("scanner_started", scanner_id=name, scanner_name=scanner_name)
    print(f"  {Fore.BLUE}>{Style.RESET_ALL} Scanning: {label}...", end="", flush=True)
    client = _extract_client(args)
    errors_before = len(SCAN_ENGINE.scan_errors)
    contract = SCANNER_CONTRACTS.get(name)
    request_context = client.scanner_context(contract) if client is not None and contract is not None else nullcontext()
    with request_context:
        results, elapsed = SCAN_ENGINE.execute(name, label, func, *args, **kwargs)
    execution = SCAN_ENGINE.scanner_executions[-1] if SCAN_ENGINE.scanner_executions else None
    stats = client.get_stats() if client is not None else {}
    emit_progress_event(
        "scanner_finished",
        scanner_id=name,
        scanner_name=scanner_name,
        status=getattr(execution, "status", "error"),
        finding_count=getattr(execution, "finding_count", 0),
        request_count=getattr(execution, "request_count", 0),
        elapsed_seconds=round(elapsed, 4),
        total_requests=int(stats.get("total_requests", 0)),
        blocked_requests=int(stats.get("blocked_requests", 0)),
        safe_mode_blocks=int(stats.get("blocked_state_changing_requests", 0)),
    )
    if len(SCAN_ENGINE.scan_errors) == errors_before:
        results = _tag_scanner_findings(name, results, client)
        count = len(results)
        if count > 0:
            print(f"  {Fore.YELLOW}!! {count} finding(s){Style.RESET_ALL} ({elapsed:.1f}s)")
        else:
            print(f"  {Fore.GREEN}[OK]{Style.RESET_ALL} ({elapsed:.1f}s)")
        return results
    print(f"  {Fore.RED}[X] Scanner error recorded separately{Style.RESET_ALL} ({elapsed:.1f}s)")
    return []


def _tag_scanner_findings(name, findings, client=None):
    metadata = SCANNER_METADATA.get(name, {})
    safe_check = metadata.get("risk_level") != "aggressive"
    for finding in findings or []:
        had_scanner = bool(getattr(finding, "scanner", None))
        if not had_scanner:
            finding.scanner = name
        if not had_scanner or getattr(finding, "safe_check", None) is None:
            finding.safe_check = safe_check
        if client is not None and not (getattr(finding, "metadata", {}) or {}).get("preserve_auth_profile"):
            finding.auth_profile = getattr(client, "auth_profile_name", "anonymous")
            finding.authenticated = bool(getattr(client, "authenticated", False))
    return findings or []


def _extract_client(args):
    for arg in args or []:
        if hasattr(arg, "request") and hasattr(arg, "auth_profile_name"):
            return arg
    return None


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


def _env_bool(name):
    value = os.environ.get(name)
    if value is None:
        return None
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def _first_value(*values):
    for value in values:
        if value is not None and value != "":
            return value
    return None


def _split_csv(value):
    if not value:
        return []
    if isinstance(value, list):
        return [str(item).strip() for item in value if str(item).strip()]
    return [part.strip() for part in str(value).split(",") if part.strip()]


def _profile_headers(profile):
    headers = profile.get("headers", {}) if profile else {}
    if isinstance(headers, dict):
        return dict(headers)
    if isinstance(headers, list):
        return parse_multiple_headers(headers)
    if isinstance(headers, str) and headers.strip():
        return parse_header_string(headers)
    return {}


def _profile_cookies(profile):
    cookies = profile.get("cookies", {}) if profile else {}
    if isinstance(cookies, dict):
        return dict(cookies)
    if isinstance(cookies, str):
        return parse_cookie_string(cookies)
    return {}


def _build_auth_material(config, args):
    auth_cfg = config.get("auth", {}) or {}
    profiles = config.get("auth_profiles", {}) or {}
    target_cfg = config.get("target", {}) or {}

    profile_name = _first_value(
        args.auth_profile,
        os.environ.get("WEBTESTER_AUTH_PROFILE"),
        auth_cfg.get("profile"),
        "anonymous",
    )
    profile = profiles.get(profile_name, {}) or {}

    auth_headers = _profile_headers(profile)
    auth_cookies = _profile_cookies(profile)

    legacy_header = auth_cfg.get("header")
    if legacy_header:
        auth_headers.update(parse_header_string(legacy_header))
    if auth_cfg.get("bearer_token") and "Authorization" not in auth_headers:
        auth_headers["Authorization"] = f"Bearer {auth_cfg.get('bearer_token')}"
    if auth_cfg.get("cookie"):
        auth_cookies.update(parse_cookie_string(auth_cfg.get("cookie")))

    env_header = os.environ.get("WEBTESTER_AUTH_HEADER")
    env_headers = os.environ.get("WEBTESTER_AUTH_HEADERS")
    if env_header or env_headers:
        env_values = []
        if env_header:
            env_values.append(env_header)
        if env_headers:
            env_values.extend([part for part in env_headers.splitlines() if part.strip()])
        auth_headers = parse_multiple_headers(env_values)

    env_cookie = os.environ.get("WEBTESTER_COOKIE")
    if env_cookie:
        auth_cookies = parse_cookie_string(env_cookie)

    if args.auth_header:
        auth_headers = parse_multiple_headers(args.auth_header)
    if args.cookie:
        auth_cookies = parse_cookie_string(args.cookie)

    auth_headers = {key: value for key, value in auth_headers.items() if str(value).strip()}
    auth_cookies = {key: value for key, value in auth_cookies.items() if str(value).strip()}

    allowed_domains = _split_csv(
        _first_value(
            os.environ.get("WEBTESTER_ALLOWED_AUTH_DOMAINS"),
            target_cfg.get("allowed_auth_domains"),
        )
    )

    return profile_name, auth_headers, auth_cookies, allowed_domains


def _auth_material_for_profile(config, profile_name):
    profiles = config.get("auth_profiles", {}) or {}
    aliases = {
        "normal_user": "normal_user_1",
        "second_user": "normal_user_2",
    }
    profile = profiles.get(profile_name)
    if profile is None:
        profile = profiles.get(aliases.get(profile_name, ""), {}) or {}
    headers = {key: value for key, value in _profile_headers(profile).items() if str(value).strip()}
    cookies = {key: value for key, value in _profile_cookies(profile).items() if str(value).strip()}
    return headers, cookies


def _make_client(
    scanner_cfg,
    profile_name,
    auth_headers,
    auth_cookies,
    allowed_auth_domains,
    allow_state_changing_requests,
    safe_mode,
    allowed_hosts=None,
    allow_private_targets=False,
):
    return HttpClient(
        timeout=scanner_cfg.get("timeout", 10),
        connect_timeout=scanner_cfg.get("connect_timeout"),
        read_timeout=scanner_cfg.get("read_timeout"),
        delay_seconds=scanner_cfg.get("delay_seconds", 0.5),
        jitter_seconds=scanner_cfg.get("jitter_seconds", 0),
        user_agent=scanner_cfg.get("user_agent", f"WebTester/{__version__}"),
        max_retries=scanner_cfg.get("max_retries", 2),
        max_redirects=scanner_cfg.get("max_redirects", 3),
        max_response_bytes=scanner_cfg.get("max_response_bytes", 2_000_000),
        global_request_limit=scanner_cfg.get("global_request_limit", 500),
        per_host_request_limit=scanner_cfg.get("per_host_request_limit", 400),
        per_endpoint_request_limit=scanner_cfg.get("per_endpoint_request_limit", 25),
        concurrency_limit=scanner_cfg.get("concurrency_limit", 4),
        scan_deadline_seconds=scanner_cfg.get("scan_deadline_seconds", 900),
        verify_ssl=scanner_cfg.get("verify_ssl", True),
        auth_headers=auth_headers,
        auth_cookies=auth_cookies,
        allowed_hosts=allowed_hosts,
        allowed_state_changing_methods=scanner_cfg.get("allowed_state_changing_methods"),
        blocked_state_changing_path_keywords=scanner_cfg.get("blocked_state_changing_path_keywords"),
        allowed_auth_domains=allowed_auth_domains,
        auth_profile_name=profile_name,
        allow_state_changing_requests=allow_state_changing_requests,
        safe_mode=safe_mode,
        allow_private_targets=allow_private_targets,
    )


def _make_profile_clients(
    config,
    scanner_cfg,
    allowed_auth_domains,
    allow_state_changing_requests,
    safe_mode,
    allowed_hosts=None,
    allow_private_targets=False,
):
    clients = {}
    for profile_name in ("anonymous", "normal_user_1", "normal_user_2", "admin_user", "normal_user", "second_user"):
        headers, cookies = _auth_material_for_profile(config, profile_name)
        if profile_name != "anonymous" and not headers and not cookies:
            continue
        clients[profile_name] = _make_client(
            scanner_cfg,
            profile_name,
            headers,
            cookies,
            allowed_auth_domains,
            allow_state_changing_requests,
            safe_mode,
            allowed_hosts,
            allow_private_targets,
        )
    return clients


def _available_auth_profile_names(config, selected_profile):
    names = []
    for profile_name in ("anonymous", "normal_user_1", "normal_user_2", "admin_user"):
        if profile_name == "anonymous":
            names.append(profile_name)
            continue
        headers, cookies = _auth_material_for_profile(config, profile_name)
        if headers or cookies:
            names.append(profile_name)
    if selected_profile and selected_profile not in names:
        names.append(selected_profile)
    return names


def _auth_scan_metadata(
    auth_enabled,
    auth_profile_name,
    auth_headers,
    auth_cookies,
    allowed_auth_domains,
    auth_verification_status,
    allow_state_changing_requests,
    safe_mode,
):
    return {
        "authenticated_scan_enabled": bool(auth_enabled and (auth_headers or auth_cookies)),
        "auth_profiles_used": auth_profile_name if isinstance(auth_profile_name, list) else [auth_profile_name],
        "auth_verification_status": auth_verification_status,
        "credentials_redacted": True,
        "state_changing_requests_enabled": bool(allow_state_changing_requests),
        "safe_mode": bool(safe_mode),
        "allowed_auth_domains": list(allowed_auth_domains or []),
        "csrf_context": _csrf_context(auth_headers, auth_cookies, allow_state_changing_requests),
    }


def _csrf_context(auth_headers, auth_cookies, allow_state_changing_requests):
    has_cookie_auth = bool(auth_cookies)
    auth_header_value = " ".join(str(value).lower() for value in (auth_headers or {}).values())
    has_bearer = "bearer " in auth_header_value
    if has_cookie_auth and allow_state_changing_requests:
        return "cookie_auth_state_changes_enabled_check_csrf_indicators"
    if has_cookie_auth:
        return "cookie_auth_present_state_changes_disabled"
    if has_bearer:
        return "bearer_token_auth_csrf_risk_lower_without_cookies"
    return "anonymous_or_no_auth_credentials"


def _masked_authorization_header(auth_headers):
    for key, value in (auth_headers or {}).items():
        if str(key).lower() == "authorization":
            return mask_mapping({key: value}).get(str(key), "[REDACTED]")
    return None


def _masked_cookie_summary(auth_cookies):
    masked = mask_mapping(auth_cookies or {})
    if not masked:
        return None
    return "; ".join(f"{key}={value}" for key, value in masked.items())


def _print_check_auth_failure(reason):
    print(f"Auth verification FAILED: {reason}")
    sys.exit(3)


def run_check_auth(
    config,
    args,
    frontend_url,
    api_base_url,
    scanner_cfg,
    auth_cfg,
    auth_profile_name,
    auth_headers,
    auth_cookies,
    allowed_auth_domains,
    allow_state_changing_requests,
    safe_mode,
):
    print("Auth configuration check")
    print(f"frontend_url: {frontend_url}")
    print(f"api_base_url: {api_base_url}")
    print(f"Selected auth profile: {auth_profile_name}")
    print(f"Allowed auth domains: {list(allowed_auth_domains or [])}")

    verify_endpoint = auth_cfg.get("verify_endpoint", "")
    verify_url = join_url(api_base_url, verify_endpoint) if api_base_url else ""
    print(f"Final verify URL: {verify_url}")

    masked_auth = _masked_authorization_header(auth_headers)
    if masked_auth:
        print(f"Auth header present: Yes, redacted ({masked_auth})")
    else:
        print("Auth header present: No")

    masked_cookies = _masked_cookie_summary(auth_cookies)
    if masked_cookies:
        print(f"Cookie present: Yes, redacted ({masked_cookies})")
    else:
        print("Cookie present: No")

    auth_enabled = bool(
        auth_cfg.get("enabled", False) and auth_profile_name != "anonymous" and (auth_headers or auth_cookies)
    )
    auth_validation_errors = (
        validate_auth_config(
            {
                **config,
                "auth": {**auth_cfg, "profile": auth_profile_name},
            }
        )
        if auth_cfg.get("enabled", False)
        else []
    )
    if not frontend_url:
        _print_check_auth_failure("target.frontend_url or target.base_url is not configured")
    if not api_base_url:
        _print_check_auth_failure("target.api_base_url is not configured")
    if not auth_cfg.get("enabled", False):
        _print_check_auth_failure("auth.enabled is false")
    if auth_profile_name == "anonymous":
        _print_check_auth_failure("selected auth profile is anonymous")
    if not auth_headers and not auth_cookies:
        _print_check_auth_failure("selected auth profile has no Authorization header or cookies")
    if auth_validation_errors:
        _print_check_auth_failure("; ".join(auth_validation_errors))
    if not verify_endpoint:
        _print_check_auth_failure("auth.verify_endpoint is not configured")

    client = _make_client(
        scanner_cfg,
        auth_profile_name,
        auth_headers,
        auth_cookies,
        allowed_auth_domains,
        allow_state_changing_requests,
        safe_mode,
        (config.get("target", {}) or {}).get("allowed_hosts"),
        bool(args.allow_private_targets or scanner_cfg.get("allow_private_targets", False)),
    )

    response = client.request("GET", verify_url, headers={"Accept": "application/json"})
    if response is None:
        _print_check_auth_failure("no response from auth verification endpoint")

    classification = classify_response(response)
    response_type = classification.get("type")
    content_type = response.headers.get("Content-Type", "")
    print(f"Status code: {response.status_code}")
    print(f"Content-Type: {content_type}")
    print(f"Response type: {response_type}")

    expected_status = int(auth_cfg.get("expected_status", 200) or 200)
    if response.status_code == expected_status:
        print(f"expected_status: passed ({expected_status})")
    else:
        _print_check_auth_failure(
            f"expected_status failed: expected HTTP {expected_status}, got {response.status_code}"
        )

    if response_type != ResponseType.JSON_API:
        _print_check_auth_failure(f"expected JSON API response, got {response_type}")

    try:
        parsed = response.json()
    except ValueError:
        _print_check_auth_failure("response body is not valid JSON")

    expected_fields = auth_cfg.get("expected_json_fields", []) or []
    missing_fields = [field for field in expected_fields if not json_field_present(parsed, field)]
    if missing_fields:
        _print_check_auth_failure(f"missing expected JSON field(s): {', '.join(missing_fields)}")
    if expected_fields:
        print(f"expected_json_fields: passed ({', '.join(expected_fields)})")
    else:
        print("expected_json_fields: skipped (none configured)")

    print("Auth verification PASSED")
    sys.exit(0)


def run_check_config(
    raw_config,
    config,
    args,
    frontend_url,
    api_base_url,
    scanner_cfg,
    auth_cfg,
    api_cfg,
    auth_profile_name,
    auth_headers,
    auth_cookies,
    allowed_auth_domains,
    allow_state_changing_requests,
    safe_mode,
):
    failures = []
    warnings = []

    client = _make_client(
        scanner_cfg,
        auth_profile_name,
        auth_headers if auth_headers or auth_cookies else {},
        auth_cookies,
        allowed_auth_domains,
        allow_state_changing_requests,
        safe_mode,
        (config.get("target", {}) or {}).get("allowed_hosts"),
        bool(args.allow_private_targets or scanner_cfg.get("allow_private_targets", False)),
    )

    print("Configuration check")

    frontend_status = _check_reachable(client, frontend_url, use_auth=False)
    _print_check_line("Frontend URL", frontend_status["ok"], frontend_status["detail"])
    if not frontend_status["ok"]:
        failures.append(f"frontend_url is not reachable: {frontend_status['detail']}")

    api_status = _check_reachable(client, api_base_url, headers={"Accept": "application/json"}, use_auth=False)
    _print_check_line("API Base URL", api_status["ok"], api_status["detail"])
    if not api_status["ok"]:
        failures.append(f"api_base_url is not reachable: {api_status['detail']}")

    auth_profile_ok = auth_profile_name in (config.get("auth_profiles", {}) or {})
    _print_check_line("Auth profile", auth_profile_ok, auth_profile_name)
    if auth_cfg.get("enabled", False) and not auth_profile_ok:
        failures.append(f"auth profile '{auth_profile_name}' is not defined under auth_profiles")

    masked_auth = _masked_authorization_header(auth_headers)
    if masked_auth:
        print(f"Authorization header: present, redacted ({masked_auth})")
    else:
        print("Authorization header: not present")
        if auth_cfg.get("enabled", False) and auth_profile_name != "anonymous" and not auth_cookies:
            failures.append(f"auth profile '{auth_profile_name}' has no Authorization header or cookies")

    masked_cookies = _masked_cookie_summary(auth_cookies)
    if masked_cookies:
        print(f"Cookie: present, redacted ({masked_cookies})")
    else:
        print("Cookie: not present")

    domains_ok, domain_issues = _validate_allowed_auth_domains(allowed_auth_domains, api_base_url)
    _print_check_line("Allowed auth domains", domains_ok, "OK" if domains_ok else "; ".join(domain_issues))
    if not domains_ok:
        failures.extend(domain_issues)

    missing_env = _missing_required_env_placeholders(
        raw_config, auth_profile_name, config.get("authorization_matrix", {}).get("enabled", False)
    )
    if missing_env:
        _print_check_line("Env variables", False, ", ".join(f"{item['var']} ({item['path']})" for item in missing_env))
        failures.append(
            "missing required environment variable(s): " + ", ".join(sorted({item["var"] for item in missing_env}))
        )
    else:
        _print_check_line("Env variables", True, "OK")

    duplicate_issues = _duplicate_api_prefix_issues(config, api_base_url)
    if duplicate_issues:
        print("API path prefixes: FAILED")
        for issue in duplicate_issues:
            print(f"  - {issue['section']}: {issue['path']}")
        print(
            f"  api_base_url already contains {urlparse(api_base_url).path.rstrip('/')}, but endpoint also starts with that prefix."
        )
        print(
            f"  This may create duplicate API paths. Suggested fix: use {duplicate_issues[0]['suggested']} instead of {duplicate_issues[0]['path']}."
        )
        failures.append("one or more endpoints duplicate the api_base_url path prefix")
    else:
        _print_check_line("API path prefixes", True, "OK")

    _print_check_line("Safe mode", bool(safe_mode), "ON" if safe_mode else "OFF")
    if not safe_mode:
        failures.append("scanner.safe_mode should be enabled for normal product use")

    reports_status = _check_reports_writable()
    _print_check_line("Reports folder", reports_status["ok"], reports_status["detail"])
    if not reports_status["ok"]:
        failures.append(f"reports folder is not writable: {reports_status['detail']}")

    endpoint_results = _classify_configured_endpoints(client, api_base_url, config, api_cfg)
    if endpoint_results:
        print("Endpoint validation:")
        for result in endpoint_results:
            marker = "OK" if result["valid_api"] else "WARN"
            print(f"  {result['path']} -> {result['response_type']} ({result['status_code']}) {marker}")
            if result.get("reason"):
                print(f"    {result['reason']}")
            if not result["valid_api"]:
                warnings.append(
                    f"{result['path']} classified as {result['response_type']} with HTTP {result['status_code']}"
                )
    else:
        print("Endpoint validation: skipped (no configured GET/HEAD endpoints)")

    if warnings:
        print("Warnings:")
        for warning in warnings:
            print(f"  - {warning}")

    if failures:
        print("Config status: FAILED")
        for failure in failures:
            print(f"  - {failure}")
        sys.exit(3)

    print("Config status: PASSED")
    sys.exit(0)


def _print_check_line(label, ok, detail=""):
    status = "OK" if ok else "FAILED"
    suffix = f" ({detail})" if detail else ""
    print(f"{label}: {status}{suffix}")


def _check_reachable(client, url, headers=None, use_auth=False):
    if not url:
        return {"ok": False, "detail": "not configured"}
    response = client.request("GET", url, headers=headers or {}, use_auth=use_auth)
    if response is None:
        return {"ok": False, "detail": "no response"}
    classification = classify_response(response)
    status_code = getattr(response, "status_code", None)
    ok = status_code is not None and status_code < 500
    return {
        "ok": ok,
        "detail": f"HTTP {status_code}, {classification.get('type', 'unknown')}",
        "response": response,
        "classification": classification,
    }


def _validate_allowed_auth_domains(allowed_auth_domains, api_base_url):
    issues = []
    domains = list(allowed_auth_domains or [])
    if not domains:
        return False, ["target.allowed_auth_domains is empty"]

    for domain in domains:
        text = str(domain).strip()
        parsed = urlparse(text)
        if parsed.scheme or parsed.path not in ("", text):
            issues.append(f"allowed_auth_domains entry should be a domain, not a URL: {text}")
        if not _domain_text_valid(text):
            issues.append(f"invalid allowed auth domain: {text}")

    api_host = (urlparse(api_base_url).hostname or "").lower()
    if api_host and not any(_domain_matches(api_host, domain) for domain in domains):
        issues.append(f"api_base_url host '{api_host}' is not covered by target.allowed_auth_domains")

    return not issues, issues


def _domain_text_valid(domain):
    text = str(domain or "").strip()
    if not text:
        return False
    if "/" in text or ":" in text:
        return False
    stripped = text[2:] if text.startswith("*.") else text[1:] if text.startswith(".") else text
    if stripped == "localhost":
        return True
    if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", stripped):
        return all(0 <= int(part) <= 255 for part in stripped.split("."))
    return bool(re.match(r"^[A-Za-z0-9.-]+$", stripped)) and "." in stripped


def _domain_matches(hostname, allowed_domain):
    allowed = (allowed_domain or "").lower().strip()
    if not allowed:
        return False
    if allowed.startswith("*."):
        suffix = allowed[1:]
        return hostname.endswith(suffix) and hostname != allowed[2:]
    if allowed.startswith("."):
        return hostname.endswith(allowed)
    return hostname == allowed


def _missing_required_env_placeholders(raw_config, auth_profile_name, matrix_enabled):
    required_prefixes = [
        "target.",
        "auth.",
        f"auth_profiles.{auth_profile_name}.",
    ]
    if matrix_enabled:
        required_prefixes.extend(
            [
                "authorization_matrix.variables.",
                "auth_profiles.normal_user_1.",
                "auth_profiles.normal_user_2.",
                "auth_profiles.admin_user.",
            ]
        )

    missing = []
    for item in _collect_env_placeholders(raw_config):
        path = item["path"]
        if any(path.startswith(prefix) for prefix in required_prefixes) and os.environ.get(item["var"]) is None:
            missing.append(item)
    return missing


def _collect_env_placeholders(value, path=""):
    found = []
    if isinstance(value, str):
        for match in re.finditer(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", value):
            found.append({"path": path, "var": match.group(1)})
    elif isinstance(value, dict):
        for key, item in value.items():
            child_path = f"{path}.{key}" if path else str(key)
            found.extend(_collect_env_placeholders(item, child_path))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            child_path = f"{path}[{index}]"
            found.extend(_collect_env_placeholders(item, child_path))
    return found


def _duplicate_api_prefix_issues(config, api_base_url):
    base_path = urlparse(api_base_url).path.strip("/")
    if not base_path:
        return []
    issues = []
    for section, path in _configured_endpoint_paths(config):
        route = str(path or "").strip()
        if not route.startswith("/"):
            continue
        stripped = route.strip("/")
        if stripped == base_path or stripped.startswith(base_path + "/"):
            suggested = "/" + stripped[len(base_path) :].lstrip("/")
            issues.append({"section": section, "path": route, "suggested": suggested or "/"})
    return issues


def _configured_endpoint_paths(config):
    paths = []
    auth = config.get("auth", {}) or {}
    if auth.get("verify_endpoint"):
        paths.append(("auth.verify_endpoint", auth.get("verify_endpoint")))
    for key in ("protected_endpoints", "admin_endpoints", "second_user_owned_urls"):
        for path in auth.get(key, []) or []:
            paths.append((f"auth.{key}", path))

    authorization = config.get("authorization", {}) or {}
    for path in authorization.get("diff_endpoints", []) or []:
        paths.append(("authorization.diff_endpoints", path))
    for path in authorization.get("mass_assignment_endpoints", []) or []:
        paths.append(("authorization.mass_assignment_endpoints", path))

    for path in (config.get("api", {}) or {}).get("endpoints", []) or []:
        paths.append(("api.endpoints", path))

    for endpoint in (config.get("authorization_matrix", {}) or {}).get("endpoints", []) or []:
        if isinstance(endpoint, dict):
            paths.append(("authorization_matrix.endpoints", endpoint.get("path")))

    for section in ("csrf", "resource_consumption", "file_upload", "graphql"):
        cfg = config.get(section, {}) or {}
        for key in ("endpoints", "state_changing_endpoints", "upload_endpoints", "paths"):
            for path in cfg.get(key, []) or []:
                paths.append((f"{section}.{key}", path))
    return paths


def _classify_configured_endpoints(client, api_base_url, config, api_cfg):
    candidates = []
    seen = set()
    matrix_variables = (config.get("authorization_matrix", {}) or {}).get("variables", {}) or {}
    for section, path in _configured_endpoint_paths({**config, "api": api_cfg}):
        if not path or str(path).startswith("http"):
            continue
        method = _endpoint_method(config, section, path)
        if method not in {"GET", "HEAD"}:
            continue
        if _endpoint_path_missing_variables(str(path), matrix_variables):
            continue
        resolved_path = _resolve_endpoint_variables(str(path), matrix_variables)
        if "{" in resolved_path or "}" in resolved_path:
            continue
        key = (method, resolved_path)
        if key in seen:
            continue
        seen.add(key)
        candidates.append((method, resolved_path))

    results = []
    for method, path in candidates[:25]:
        url = join_url(api_base_url, path)
        response = client.request(method, url, headers={"Accept": "application/json"})
        if response is None:
            results.append(
                {
                    "path": path,
                    "method": method,
                    "status_code": None,
                    "response_type": "no_response",
                    "valid_api": False,
                    "reason": "No response from endpoint.",
                }
            )
            continue
        classification = classify_response(response)
        response_type = classification.get("type", ResponseType.UNKNOWN)
        valid_api = response_type in {ResponseType.UNAUTHORIZED, ResponseType.FORBIDDEN} or (
            response_type == ResponseType.JSON_API and response.status_code < 400
        )
        results.append(
            {
                "path": path,
                "method": method,
                "status_code": response.status_code,
                "response_type": response_type,
                "valid_api": valid_api,
                "reason": _endpoint_classification_reason(response_type, response.status_code),
            }
        )
    return results


def _endpoint_method(config, section, path):
    if section == "authorization_matrix.endpoints":
        for endpoint in (config.get("authorization_matrix", {}) or {}).get("endpoints", []) or []:
            if isinstance(endpoint, dict) and endpoint.get("path") == path:
                return str(endpoint.get("method", "GET")).upper()
    return "GET"


def _resolve_endpoint_variables(path, variables):
    resolved = path
    for key, value in (variables or {}).items():
        resolved = resolved.replace("{" + key + "}", str(value))
    return resolved


def _endpoint_path_missing_variables(path, variables):
    for name in re.findall(r"\{([A-Za-z_][A-Za-z0-9_]*)\}", path or ""):
        value = (variables or {}).get(name)
        if value is None or str(value).strip() == "":
            return True
    return False


def _endpoint_classification_reason(response_type, status_code=None):
    if response_type == ResponseType.JSON_API:
        if status_code and status_code >= 400:
            return "JSON API error response; endpoint may be missing or requires a different path/profile."
        return "Real JSON API response."
    if response_type in {ResponseType.UNAUTHORIZED, ResponseType.FORBIDDEN}:
        return "Protected API-style response."
    if response_type == ResponseType.SPA_FALLBACK:
        return "SPA fallback returned 200; use the backend API route instead."
    if response_type == ResponseType.SOFT_404:
        return "Soft 404 response; endpoint may be invalid."
    if response_type == ResponseType.LOGIN_PAGE:
        return "Login page returned instead of API JSON."
    if response_type == ResponseType.HTML_PAGE:
        return "HTML page returned instead of API JSON."
    if response_type == ResponseType.STATIC_ASSET:
        return "Static asset returned instead of API JSON."
    return "Endpoint did not classify as a JSON API or protected API response."


def _check_reports_writable():
    try:
        reports_dir = Path("reports")
        reports_dir.mkdir(exist_ok=True)
        test_path = reports_dir / ".webtester_write_test"
        test_path.write_text("ok", encoding="utf-8")
        test_path.unlink(missing_ok=True)
        return {"ok": True, "detail": str(reports_dir.resolve())}
    except Exception as exc:
        return {"ok": False, "detail": f"{type(exc).__name__}: {exc}"}


def _warn_raw_jwt_in_config(args):
    """Warn if config.yaml appears to contain raw JWT tokens."""
    config_path = getattr(args, "config", "config.yaml")
    try:
        content = Path(config_path).read_text(encoding="utf-8")
    except (FileNotFoundError, OSError):
        return
    jwt_pattern = re.compile(r"eyJ[A-Za-z0-9_-]{10,}")
    if jwt_pattern.search(content):
        print(f"  {Fore.YELLOW}[!] WARNING: {config_path} appears to contain a raw JWT token.{Style.RESET_ALL}")
        print(
            f"  {Fore.YELLOW}    Move secrets to .env: python main.py auth add <profile> --bearer <token>{Style.RESET_ALL}"
        )


def _handle_subcommand(args):
    """Route to subcommand handlers and return an exit code, or None for scan."""
    command = getattr(args, "command", None)
    if command == "ui":
        from webtester_ui.server import run_ui

        return run_ui(args)
    if command == "setup":
        from cli.setup import run_setup

        run_setup()
        return 0
    if command == "auth":
        from cli.auth_manager import auth_add, auth_list, auth_remove

        auth_action = getattr(args, "auth_action", None)
        if auth_action == "add":
            auth_add(args.profile_name, bearer=args.bearer, cookie=args.auth_cookie)
        elif auth_action == "list":
            auth_list()
        elif auth_action == "remove":
            auth_remove(args.profile_name)
        else:
            print("Usage: python main.py auth {add,list,remove}")
        return 0
    if command == "endpoints":
        endpoints_action = getattr(args, "endpoints_action", None)
        if endpoints_action == "preview":
            from cli.endpoints import run_endpoints_preview

            run_endpoints_preview(args.config)
        else:
            print("Usage: python main.py endpoints preview")
        return 0
    if command == "diff":
        from core.report_diff import diff_report_files, write_diff_report

        try:
            result = diff_report_files(args.previous_report, args.current_report)
            path = write_diff_report(result, args.diff_output)
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return 3
        print(json.dumps({"summary": result["summary"], "report": path}, indent=2))
        return 0
    if command == "verify":
        forwarded = ["scan", "--config", args.config, "--verify-report", args.report]
        if args.target:
            forwarded.extend(["--target", args.target])
        if args.index is not None:
            forwarded.extend(["--verify-index", str(args.index)])
        if args.allow_private_targets:
            forwarded.append("--allow-private-targets")
        return main(forwarded)
    return None


def _add_scan_arguments(parser):
    """Add all scan-related arguments to a parser (shared between main and scan subcommand)."""
    parser.add_argument("--config", default="config.yaml", help="Path to config YAML file")
    parser.add_argument("--url", "--target", dest="url", help="Authorized target URL override")
    parser.add_argument("--api-base-url", help="API base URL override for API/auth scanners")
    parser.add_argument("--frontend-url", help="Frontend URL override for browser/page scanners")
    parser.add_argument(
        "--profile",
        default="standard",
        choices=["passive", "standard", "aggressive", "full"],
        help="Scan profile to run",
    )
    parser.add_argument(
        "--mode",
        default="scan",
        choices=["scan", "ci"],
        help="Run mode. ci defaults to machine-readable outputs and policy failure gates.",
    )
    parser.add_argument("--scanners", default="all", help="Comma-separated list of scanners to run (or 'all')")
    parser.add_argument(
        "--output",
        default="both",
        choices=["json", "html", "sarif", "md", "csv", "junit", "both", "all"],
        help="Report format",
    )
    parser.add_argument(
        "--reports-dir",
        default="reports",
        help="Directory for generated reports (default: reports)",
    )
    parser.add_argument("--list-scanners", action="store_true", help="List available scanners")
    parser.add_argument("--cookie", help="Cookie string for authenticated scanning (e.g. 'session=123')")
    parser.add_argument(
        "--auth-header", action="append", help="Auth header string, repeatable (e.g. 'Authorization: Bearer token')"
    )
    parser.add_argument("--auth-profile", help="Auth profile to use (anonymous, normal_user, second_user, admin_user)")
    parser.add_argument(
        "--check-config",
        action="store_true",
        help="Validate target, auth, endpoint, and report configuration before scanning",
    )
    parser.add_argument(
        "--check-auth", action="store_true", help="Verify configured authentication and exit before scanning"
    )
    parser.add_argument(
        "--allow-state-changing-requests",
        action="store_true",
        help="Allow POST/PUT/PATCH requests in scanners that use them",
    )
    parser.add_argument(
        "--safe-mode",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Enable safe request controls (default: enabled)",
    )
    parser.add_argument("--verify-report", help="Safely re-run evidence checks for findings in an existing JSON report")
    parser.add_argument("--verify-index", type=int, help="Only verify one finding index from --verify-report")
    parser.add_argument("--code-path", help="Local frontend/backend code path for the frontend_code scanner")
    parser.add_argument(
        "--run-external-tools",
        action="store_true",
        help="Run allowlisted external tools configured under external_tools",
    )
    parser.add_argument(
        "--i-have-permission", action="store_true", help="Required for aggressive profile or aggressive scanners"
    )
    parser.add_argument(
        "--no-auto-discover-backend",
        action="store_true",
        help="Disable automatic backend/API discovery from the frontend",
    )
    parser.add_argument(
        "--discover-subdomains",
        action="store_true",
        help="Try a small safe list of common same-domain backend subdomains",
    )
    parser.add_argument(
        "--include-external-linked",
        action="store_true",
        help="Include external API-like domains found in frontend code",
    )
    parser.add_argument(
        "--max-js-files", type=int, help="Maximum same-origin JavaScript files to parse for backend discovery"
    )
    parser.add_argument(
        "--max-discovered-targets", type=int, help="Maximum discovered backend/API targets to keep and report"
    )
    parser.add_argument(
        "--api-spec", action="append", help="Import OpenAPI/Swagger, Postman collection, HAR, or Burp request export"
    )
    parser.add_argument("--openapi", dest="api_spec", action="append", help="Alias for --api-spec")
    parser.add_argument("--assumptions-file", help="Optional YAML of unverified manual hypotheses; disabled by default")
    parser.add_argument(
        "--allow-private-targets",
        action="store_true",
        help="Explicitly allow private/local targets for an authorized local lab",
    )
    parser.add_argument("--ci", action="store_true", help="Alias for --mode ci")
    parser.add_argument("--fail-on", help="CI policy gate, e.g. 'Critical,High confirmed'")
    parser.add_argument("--previous-report", help="Previous WebTester JSON report for retest/fix tracking")
    parser.add_argument("--fix-owner", help="Default fix owner to stamp on new findings")


def main(argv=None):
    os.environ.setdefault("PYTHONIOENCODING", "utf-8")
    init()  # Initialize colorama

    parser = argparse.ArgumentParser(
        description="WebTester authorized web security scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py setup
  python main.py auth add normal_user_1 --bearer "<token>"
  python main.py auth list
  python main.py --check-auth
  python main.py scan --profile standard
  python main.py scan --profile full --i-have-permission
  python main.py endpoints preview
  python main.py --config config.yaml --scanners headers,cookies,cors
  python main.py --config config.yaml --check-config
  python main.py --config config.yaml --list-scanners
        """,
    )

    subparsers = parser.add_subparsers(dest="command")

    # Optional local web UI. Imports remain lazy so the base CLI stays lightweight.
    ui_parser = subparsers.add_parser("ui", help="Start the optional local web interface")
    ui_parser.add_argument("--host", default="127.0.0.1", help="UI bind host (default: 127.0.0.1)")
    ui_parser.add_argument("--port", type=int, default=8765, help="UI bind port (default: 8765)")
    ui_parser.add_argument(
        "--allow-remote-ui",
        action="store_true",
        help="Required for non-loopback binding; also requires UI credentials",
    )
    ui_parser.add_argument(
        "--ui-username",
        help="Remote UI username (or set WEBTESTER_UI_USERNAME)",
    )
    ui_parser.add_argument(
        "--ui-password-env",
        default="WEBTESTER_UI_PASSWORD",
        help="Environment variable containing the remote UI password",
    )
    ui_parser.add_argument(
        "--allowed-ui-host",
        action="append",
        help="Additional allowed Host header for remote UI access; repeatable",
    )
    ui_parser.add_argument(
        "--data-dir",
        help="Local UI history/report directory (default: ~/.webtester)",
    )
    ui_parser.add_argument("--ssl-certfile", help="TLS certificate for direct HTTPS serving")
    ui_parser.add_argument("--ssl-keyfile", help="TLS private key for direct HTTPS serving")

    # setup subcommand
    subparsers.add_parser("setup", help="Interactive setup wizard")

    # auth subcommand
    auth_parser = subparsers.add_parser("auth", help="Manage auth credentials")
    auth_sub = auth_parser.add_subparsers(dest="auth_action")

    auth_add_parser = auth_sub.add_parser("add", help="Add auth credentials for a profile")
    auth_add_parser.add_argument("profile_name", help="Profile name (e.g. normal_user_1, admin_user)")
    auth_add_parser.add_argument("--bearer", help="Bearer token value")
    auth_add_parser.add_argument(
        "--cookie", dest="auth_cookie", help="Cookie string (e.g. 'sessionid=abc; csrftoken=xyz')"
    )

    auth_sub.add_parser("list", help="List configured auth profiles")

    auth_remove_parser = auth_sub.add_parser("remove", help="Remove auth credentials for a profile")
    auth_remove_parser.add_argument("profile_name", help="Profile name to remove")

    # endpoints subcommand
    endpoints_parser = subparsers.add_parser("endpoints", help="Endpoint utilities")
    endpoints_parser.add_argument("--config", default="config.yaml", help="Path to config YAML file")
    endpoints_sub = endpoints_parser.add_subparsers(dest="endpoints_action")
    endpoints_sub.add_parser("preview", help="Preview resolved endpoint URLs")

    diff_parser = subparsers.add_parser("diff", help="Compare two versioned JSON reports")
    diff_parser.add_argument("previous_report")
    diff_parser.add_argument("current_report")
    diff_parser.add_argument("--output", dest="diff_output", default="reports/report-diff.json")

    verify_parser = subparsers.add_parser("verify", help="Safely retest evidence from a previous report")
    verify_parser.add_argument("--report", required=True)
    verify_parser.add_argument("--config", default="config.yaml")
    verify_parser.add_argument("--target")
    verify_parser.add_argument("--index", type=int)
    verify_parser.add_argument("--allow-private-targets", action="store_true")

    # scan subcommand (also the default when no subcommand is given)
    scan_parser = subparsers.add_parser("scan", help="Run security scan")
    _add_scan_arguments(scan_parser)

    # Add scan arguments to the root parser too for backward compatibility.
    _add_scan_arguments(parser)

    args = parser.parse_args(argv)

    # Route to subcommand handlers.
    subcommand_result = _handle_subcommand(args)
    if subcommand_result is not None:
        return subcommand_result

    # Warn if config.yaml contains raw JWT-looking strings.
    _warn_raw_jwt_in_config(args)

    if args.ci:
        args.mode = "ci"
    if args.mode == "ci" and args.output == "both":
        args.output = "all"

    print_banner()

    if args.list_scanners:
        print(f"  {Fore.CYAN}Available Scanners:{Style.RESET_ALL}\n")
        for key, meta in SCANNER_METADATA.items():
            print(
                f"    {Fore.GREEN}{key:25s}{Style.RESET_ALL} {meta['name']} [{meta['risk_level']}/{meta['scan_type']}]"
            )
        return 0

    config_required = not any((args.url, args.frontend_url, args.api_base_url))
    try:
        raw_config = load_config(args.config, required=config_required)
        config = resolve_env_placeholders(raw_config)
        validated_target = validate_config(
            config,
            frontend_override=args.frontend_url or args.url or os.environ.get("WEBTESTER_FRONTEND_URL", ""),
            api_override=(
                args.api_base_url
                or os.environ.get("WEBTESTER_API_BASE_URL", "")
                or (args.url if args.url and not args.api_base_url else "")
            ),
        )
        assumption_findings = load_assumptions(args.assumptions_file)
    except (ConfigurationError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 3

    target_cfg = config.setdefault("target", {})
    frontend_url = validated_target.frontend_url
    configured_api_base_url = validated_target.api_base_url
    target_cfg["frontend_url"] = frontend_url
    target_cfg["api_base_url"] = configured_api_base_url
    target_cfg["allowed_hosts"] = list(validated_target.allowed_hosts)
    api_base_url = configured_api_base_url
    scanner_cfg = config.get("scanner", {})
    auth_cfg = config.get("auth", {})
    paths_cfg = config.get("paths", {})
    api_cfg = config.get("api", {})
    codebase_cfg = config.get("codebase", {})
    external_tools_cfg = config.get("external_tools", {})
    api_import_cfg = config.get("api_import", {})
    if args.mode == "ci" and not args.fail_on and not config.get("policy"):
        args.fail_on = "Critical,High confirmed"
    imported_api_specs = import_api_specs((args.api_spec or []) + (api_import_cfg.get("files") or []))
    imported_get_paths = endpoint_paths(imported_api_specs, methods={"GET"})
    imported_all_paths = endpoint_paths(imported_api_specs)
    if imported_api_specs:
        api_cfg["endpoints"] = sorted(set((api_cfg.get("endpoints") or []) + imported_get_paths))
        print(f"  {Fore.WHITE}API imports:{Style.RESET_ALL} {len(imported_api_specs)} endpoint definition(s) loaded")
    allow_state_changing_requests = bool(
        args.allow_state_changing_requests
        or _env_bool("WEBTESTER_ALLOW_STATE_CHANGING_REQUESTS")
        or scanner_cfg.get("allow_state_changing_requests", False)
    )
    env_safe_mode = _env_bool("WEBTESTER_SAFE_MODE")
    safe_mode = (
        args.safe_mode
        if args.safe_mode is not None
        else (env_safe_mode if env_safe_mode is not None else scanner_cfg.get("safe_mode", True))
    )
    allow_private_targets = bool(args.allow_private_targets or scanner_cfg.get("allow_private_targets", False))

    auth_profile_name, auth_headers, auth_cookies, allowed_auth_domains = _build_auth_material(config, args)
    auth_enabled = bool(
        auth_cfg.get("enabled", False) and auth_profile_name != "anonymous" and (auth_headers or auth_cookies)
    )

    if args.check_config:
        run_check_config(
            raw_config,
            config,
            args,
            frontend_url,
            api_base_url,
            scanner_cfg,
            auth_cfg,
            api_cfg,
            auth_profile_name,
            auth_headers,
            auth_cookies,
            allowed_auth_domains,
            allow_state_changing_requests,
            safe_mode,
        )

    if args.check_auth:
        run_check_auth(
            config,
            args,
            frontend_url,
            api_base_url,
            scanner_cfg,
            auth_cfg,
            auth_profile_name,
            auth_headers,
            auth_cookies,
            allowed_auth_domains,
            allow_state_changing_requests,
            safe_mode,
        )

    print(f"  {Fore.WHITE}Frontend:{Style.RESET_ALL} {Fore.YELLOW}{frontend_url}{Style.RESET_ALL}")
    print(f"  {Fore.WHITE}Profile:{Style.RESET_ALL}  {args.profile}")
    print(
        f"  {Fore.WHITE}Auth profile:{Style.RESET_ALL} {auth_profile_name} ({'enabled' if auth_enabled else 'not enabled'})"
    )
    print(
        f"  {Fore.YELLOW}Authorization:{Style.RESET_ALL} Scan only systems you own or have written permission to test."
    )
    if allow_state_changing_requests:
        print(
            f"  {Fore.YELLOW}[!] State-changing scanner requests are enabled. DELETE is still blocked unless a scanner explicitly requires it and safe controls allow it.{Style.RESET_ALL}"
        )
    print(f"  {Fore.WHITE}Delay:{Style.RESET_ALL}   {scanner_cfg.get('delay_seconds', 0.5)}s between requests")
    print(f"  {Fore.WHITE}Timeout:{Style.RESET_ALL} {scanner_cfg.get('timeout', 10)}s per request")

    auth_validation_errors = (
        validate_auth_config(
            {
                **config,
                "auth": {**auth_cfg, "profile": auth_profile_name},
            }
        )
        if auth_enabled
        else []
    )
    if auth_validation_errors:
        print(f"\n  {Fore.RED}Invalid auth configuration:{Style.RESET_ALL}")
        for error in auth_validation_errors:
            print(f"    - {error}")
        sys.exit(3)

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
        print(
            f"\n  {Fore.RED}Aggressive scanner(s) require --i-have-permission:{Style.RESET_ALL} {selection.blocked_scanners}"
        )
        print("  Only run aggressive checks on systems you own or have written permission to test.")
        sys.exit(2)

    active_scanners = selection.active_scanners
    SCAN_ENGINE.reset()

    print_scanner_list(active_scanners)

    client = _make_client(
        scanner_cfg,
        auth_profile_name,
        auth_headers if auth_enabled else {},
        auth_cookies if auth_enabled else {},
        allowed_auth_domains,
        allow_state_changing_requests,
        safe_mode,
        validated_target.allowed_hosts,
        allow_private_targets,
    )

    if args.verify_report:
        results = verify_report(client, args.verify_report, args.verify_index)
        print(json.dumps({"verification_results": results}, indent=2))
        sys.exit(0)

    findings = []
    authorization_matrix_results = []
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
        findings += run_scanner(
            "backend_discovery",
            "Automatic Backend/API Discovery",
            discover_backend_targets,
            client,
            frontend_url,
            include_external_linked=args.include_external_linked,
            discover_subdomains=args.discover_subdomains,
            max_js_files=max_js_files,
            max_discovered_targets=max_discovered_targets,
        )
        discovered_targets = SCAN_ENGINE.scanner_artifacts.get("backend_discovery", {}).get("discovered_targets", [])
        print_discovered_targets(discovered_targets)

    discovered_api_base = _choose_api_base(discovered_targets)
    api_base_confirmed = bool(api_base_url)
    if not api_base_url and discovered_api_base:
        api_base_url = discovered_api_base
        api_base_confirmed = True
        print(
            f"  {Fore.WHITE}API Base:{Style.RESET_ALL} {Fore.YELLOW}{api_base_url}{Style.RESET_ALL} (auto-discovered)"
        )
    if not api_base_url and any(
        s in active_scanners
        for s in [
            "auth",
            "api_discovery",
            "api_inventory",
            "ssrf",
            "sensitive_api_response",
            "response_diff",
            "authorization_matrix",
            "session_lifecycle",
            "csrf",
            "resource_consumption",
            "graphql",
            "mass_assignment",
            "file_upload",
            "injection",
            "error_leakage",
            "rate_limit",
            "directory_traversal",
            "spring_cloud_config_exposure",
        ]
    ):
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
            print(
                f"  {Fore.WHITE}API Base:{Style.RESET_ALL} {Fore.YELLOW}{api_base_url}{Style.RESET_ALL} (not configured; API findings require confirmed JSON responses)"
            )
    elif api_base_url:
        print(f"  {Fore.WHITE}API Base:{Style.RESET_ALL} {Fore.YELLOW}{api_base_url}{Style.RESET_ALL} (configured)")
    else:
        api_base_url = frontend_url

    auth_verification_status = {"status": "skipped", "reason": "authenticated scanning is not enabled"}
    if auth_enabled:
        auth_verification_status = verify_authentication(
            client,
            api_base_url,
            auth_cfg.get("verify_endpoint", ""),
            auth_cfg.get("expected_status", 200),
            auth_cfg.get("expected_json_fields", []),
        )
        if auth_verification_status.get("status") != "passed":
            print(
                f"  {Fore.RED}[!] Auth verification failed:{Style.RESET_ALL} {auth_verification_status.get('reason')}"
            )
            print("  Authenticated scan disabled to avoid false security findings with invalid or expired credentials.")
            auth_enabled = False
            client = _make_client(
                scanner_cfg,
                "anonymous",
                {},
                {},
                allowed_auth_domains,
                allow_state_changing_requests,
                safe_mode,
                validated_target.allowed_hosts,
                allow_private_targets,
            )
        else:
            print(f"  {Fore.GREEN}[OK] Auth verification passed{Style.RESET_ALL} ({auth_profile_name})")

    profile_clients = _make_profile_clients(
        config,
        scanner_cfg,
        allowed_auth_domains,
        allow_state_changing_requests,
        safe_mode,
        validated_target.allowed_hosts,
        allow_private_targets,
    )
    if auth_enabled:
        profile_statuses = {}
        verified_clients = {}
        for profile_name, profile_client in profile_clients.items():
            if profile_name == "anonymous":
                verified_clients[profile_name] = profile_client
                profile_statuses[profile_name] = {"status": "skipped", "reason": "anonymous profile"}
                continue
            status = verify_authentication(
                profile_client,
                api_base_url,
                auth_cfg.get("verify_endpoint", ""),
                auth_cfg.get("expected_status", 200),
                auth_cfg.get("expected_json_fields", []),
            )
            profile_statuses[profile_name] = status
            if status.get("status") == "passed":
                verified_clients[profile_name] = profile_client
            else:
                print(
                    f"  {Fore.YELLOW}[!] Auth profile skipped:{Style.RESET_ALL} {profile_name} ({status.get('reason')})"
                )
        profile_clients = verified_clients
        auth_verification_status = {"selected": auth_verification_status, "profiles": profile_statuses}
    else:
        profile_clients = {"anonymous": profile_clients.get("anonymous") or client}

    print(f"{Fore.CYAN}{'-' * 60}{Style.RESET_ALL}")
    print(f"  {Fore.WHITE}Starting scan...{Style.RESET_ALL}\n")

    if "frontend_code" in active_scanners:
        code_path = args.code_path or codebase_cfg.get("path") or "."
        findings += run_scanner(
            "frontend_code",
            "Frontend Codebase",
            scan_frontend_code,
            code_path,
            codebase_cfg.get("extensions"),
            codebase_cfg.get("skip_dirs"),
            codebase_cfg.get("max_file_bytes", 2_000_000),
            codebase_cfg.get("include_low_confidence", False),
        )

    if "external_tools" in active_scanners:
        if args.run_external_tools:
            external_tools_cfg["run_tools"] = True
        external_tools_cfg["code_path"] = args.code_path or codebase_cfg.get("path") or "."
        findings += run_scanner(
            "external_tools", "External Tool Integrations", scan_external_tools, frontend_url, external_tools_cfg
        )

    if "business_logic" in active_scanners:
        findings += run_scanner(
            "business_logic",
            "Business Logic Templates",
            scan_business_logic_templates,
            config.get("business_logic", {}).get("templates"),
        )

    if "race_condition" in active_scanners:
        findings += run_scanner(
            "race_condition",
            "Race Condition Templates",
            scan_race_condition_templates,
            config.get("race_condition", {}).get("enabled", False),
            config.get("race_condition", {}).get("scenarios"),
        )

    if "ai_security" in active_scanners:
        findings += run_scanner(
            "ai_security",
            "AI/LLM Security",
            scan_ai_security,
            client,
            frontend_url,
            config.get("ai_security", {}).get("enabled", False),
            config.get("ai_security", {}).get("endpoints", []),
        )

    # Get homepage and 404 baselines for false-positive reduction.
    local_only_scanners = {"frontend_code", "api_inventory", "business_logic", "race_condition"}
    if set(active_scanners).issubset(local_only_scanners) and not auto_discover_backend:
        context = ScanContext(
            target_url=frontend_url,
            api_base_url=api_base_url,
            api_base_confirmed=api_base_confirmed,
        )
    else:
        context = build_scan_baselines(client, frontend_url, api_base_url, api_base_confirmed)
    SCAN_ENGINE.configure(context)
    context.profile = args.profile
    context.i_have_permission = args.i_have_permission
    context.metadata["discovered_targets"] = [target.to_dict() for target in discovered_targets]
    context.metadata["imported_api_endpoints"] = endpoint_dicts(imported_api_specs)
    frontend_baseline_404 = context.frontend_baseline_404
    api_baseline_404 = context.api_baseline_404

    # Run each active scanner
    if "https" in active_scanners:
        findings += run_scanner("https", "HTTPS & TLS", scan_https, client, frontend_url)

    if "headers" in active_scanners:
        findings += run_scanner("headers", "Security Headers", scan_headers, client, frontend_url)

    if "csp" in active_scanners:
        findings += run_scanner("csp", "Content Security Policy", scan_csp, client, frontend_url)

    if "cookies" in active_scanners:
        findings += run_scanner("cookies", "Cookie Security", scan_cookies, client, frontend_url)

    if "cors" in active_scanners:
        findings += run_scanner("cors", "CORS", scan_cors, client, frontend_url)

    if "http_put_detection" in active_scanners:
        findings += run_scanner(
            "http_put_detection",
            "HTTP PUT/Risky Methods",
            scan_http_put_detection,
            client,
            frontend_url,
            config.get("http_put_detection", {}).get("risky_methods"),
        )

    if "methods" in active_scanners and "http_put_detection" not in active_scanners:
        findings += run_scanner("methods", "HTTP Methods", scan_methods, client, frontend_url)

    if "clickjacking" in active_scanners:
        findings += run_scanner("clickjacking", "Clickjacking", scan_clickjacking, client, frontend_url)

    if "content_type" in active_scanners:
        findings += run_scanner("content_type", "Content Type", scan_content_type, client, frontend_url)

    if "mixed_content" in active_scanners:
        findings += run_scanner("mixed_content", "Mixed Content", scan_mixed_content, client, frontend_url)

    if "websocket" in active_scanners:
        findings += run_scanner(
            "websocket",
            "WebSocket Security",
            scan_websocket,
            client,
            frontend_url,
            config.get("websocket", {}).get("rooms", []),
        )

    if "legacy_framework_exposure" in active_scanners:
        findings += run_scanner(
            "legacy_framework_exposure",
            "Legacy Framework Exposure",
            scan_legacy_framework_exposure,
            client,
            frontend_url,
            frontend_baseline_404,
            context.homepage_response,
        )

    if "grafana_exposure" in active_scanners:
        findings += run_scanner(
            "grafana_exposure",
            "Grafana Exposure",
            scan_grafana_exposure,
            client,
            frontend_url,
            frontend_baseline_404,
            context.homepage_response,
        )

    if "spring_cloud_config_exposure" in active_scanners:
        findings += run_scanner(
            "spring_cloud_config_exposure",
            "Spring Cloud Config Exposure",
            scan_spring_cloud_config_exposure,
            client,
            api_base_url,
            api_baseline_404,
            context.homepage_response if api_base_url == frontend_url else None,
        )

    if "backup_exposure" in active_scanners:
        findings += run_scanner(
            "backup_exposure",
            "Backup Exposure",
            scan_backup_exposure,
            client,
            frontend_url,
            frontend_baseline_404,
            context.homepage_response,
        )

    if "nginx_legacy_source_disclosure" in active_scanners:
        findings += run_scanner(
            "nginx_legacy_source_disclosure",
            "Legacy nginx Source Disclosure",
            scan_nginx_legacy_source_disclosure,
            client,
            frontend_url,
            context.homepage_response,
        )

    if "wordpress_content_injection" in active_scanners:
        findings += run_scanner(
            "wordpress_content_injection",
            "WordPress Content Injection Version",
            scan_wordpress_content_injection,
            client,
            frontend_url,
            config.get("wordpress_content_injection", {}).get("vulnerable_versions"),
            frontend_baseline_404,
            context.homepage_response,
        )

    if "pretalx_file_read" in active_scanners:
        pretalx_cfg = config.get("pretalx", {}).get("cve_2023_28459", {})
        findings += run_scanner(
            "pretalx_file_read",
            "pretalx File-Read Risk",
            scan_pretalx_file_read,
            client,
            frontend_url,
            pretalx_cfg.get("vulnerable_versions", []),
            frontend_baseline_404,
            context.homepage_response,
        )

    if "telerik_report_server_exposure" in active_scanners:
        telerik_cfg = config.get("telerik_report_server", {}).get("auth_bypass", {})
        findings += run_scanner(
            "telerik_report_server_exposure",
            "Telerik Report Server Exposure",
            scan_telerik_report_server_exposure,
            client,
            frontend_url,
            telerik_cfg.get("vulnerable_versions", []),
            frontend_baseline_404,
            context.homepage_response,
        )

    if "exposed_files" in active_scanners:
        findings += run_scanner(
            "exposed_files",
            "Exposed Files",
            scan_exposed_files,
            client,
            frontend_url,
            paths_cfg.get("sensitive", []),
            frontend_baseline_404,
            context.homepage_response,
        )

    if "auth" in active_scanners:
        findings += run_scanner(
            "auth",
            "Authentication",
            scan_auth,
            client,
            api_base_url,
            auth_cfg.get("protected_endpoints", []),
            api_baseline_404,
            api_base_confirmed,
        )
        role_clients = profile_clients
        if ("normal_user_1" in role_clients or "normal_user" in role_clients) and (
            "normal_user_2" in role_clients or "second_user" in role_clients or auth_cfg.get("admin_endpoints")
        ):
            findings += run_scanner(
                "auth",
                "Role/IDOR Access",
                scan_role_and_idor,
                role_clients,
                api_base_url,
                auth_cfg.get("second_user_owned_urls", []),
                auth_cfg.get("admin_endpoints", []),
                api_baseline_404,
            )

    if "response_diff" in active_scanners and len(profile_clients) >= 2:
        findings += run_scanner(
            "response_diff",
            "Response Diff Authorization Matrix",
            scan_response_diff,
            profile_clients,
            api_base_url,
            config.get("authorization", {}).get("diff_endpoints") or api_cfg.get("endpoints", []),
            api_baseline_404,
        )

    if "authorization_matrix" in active_scanners:
        findings += run_scanner(
            "authorization_matrix",
            "Authorization Matrix",
            scan_authorization_matrix,
            client,
            api_base_url,
            config.get("auth_profiles", {}),
            config.get("authorization_matrix", {}),
            classify_response,
            authorization_matrix_results,
            api_baseline_404,
        )

    if "sensitive_api_response" in active_scanners:
        findings += run_scanner(
            "sensitive_api_response",
            "Sensitive API Response Fields",
            scan_sensitive_api_responses,
            client,
            api_base_url,
            api_cfg.get("endpoints", []),
            api_baseline_404,
        )

    if "session_lifecycle" in active_scanners:
        findings += run_scanner(
            "session_lifecycle",
            "Token/Session Lifecycle",
            scan_session_lifecycle,
            client,
            api_base_url,
            auth_cfg.get("verify_endpoint", ""),
            auth_cfg.get("bearer_token", ""),
            config.get("session_lifecycle", {}).get("max_jwt_lifetime_seconds", 86400),
            api_baseline_404,
        )

    if "csrf" in active_scanners:
        findings += run_scanner(
            "csrf",
            "CSRF Context",
            scan_csrf,
            client,
            api_base_url,
            config.get("csrf", {}).get("state_changing_endpoints", []),
            api_baseline_404,
        )

    if "mass_assignment" in active_scanners:
        findings += run_scanner(
            "mass_assignment",
            "Mass Assignment",
            scan_mass_assignment,
            client,
            api_base_url,
            config.get("authorization", {}).get("mass_assignment_endpoints", []),
            config.get("authorization", {}).get("mass_assignment_payload"),
            api_baseline_404,
        )

    if "jwt" in active_scanners:
        findings += run_scanner("jwt", "JWT Analysis", scan_jwt, auth_cfg.get("bearer_token", ""))

    if "xss" in active_scanners:
        findings += run_scanner(
            "xss",
            "Reflected XSS",
            scan_xss_reflection,
            client,
            frontend_url,
            config.get("xss_pages", ["/search", "/products"]),
            scanner_cfg.get("xss_playwright", False),
        )

    if "injection" in active_scanners:
        findings += run_scanner(
            "injection",
            "SQL/NoSQL Injection",
            scan_injection_indicators,
            client,
            api_base_url,
            api_cfg.get("endpoints", []),
            api_baseline_404,
        )

    if "ssti" in active_scanners:
        findings += run_scanner(
            "ssti", "Template Injection", scan_ssti, client, frontend_url, config.get("xss_pages", ["/search"])
        )

    if "error_leakage" in active_scanners:
        findings += run_scanner(
            "error_leakage",
            "Error Leakage",
            scan_error_leakage,
            client,
            api_base_url,
            api_cfg.get("endpoints", []),
            api_baseline_404,
        )

    if "directory_traversal" in active_scanners:
        findings += run_scanner(
            "directory_traversal",
            "Directory Traversal",
            scan_directory_traversal,
            client,
            api_base_url,
            api_cfg.get("endpoints", []),
            api_baseline_404,
        )

    if "js_secrets" in active_scanners:
        findings += run_scanner("js_secrets", "JS Secrets", scan_js_secrets, client, frontend_url)

    if "sourcemaps" in active_scanners:
        findings += run_scanner("sourcemaps", "Source Maps", scan_sourcemaps, client, frontend_url)

    if "rate_limit" in active_scanners:
        findings += run_scanner(
            "rate_limit",
            "Rate Limiting",
            scan_rate_limit,
            client,
            api_base_url,
            api_cfg.get("endpoints", []),
            scanner_cfg.get("rate_limit_attempts", 20),
            scanner_cfg.get("safe_delay_seconds", 0.2),
            scanner_cfg.get("max_requests_per_endpoint", 25),
        )

    if "api_discovery" in active_scanners:
        findings += run_scanner(
            "api_discovery",
            "API Discovery",
            scan_api_discovery,
            client,
            api_base_url,
            api_cfg.get("endpoints", []),
            api_baseline_404,
        )

    if "api_inventory" in active_scanners:
        findings += run_scanner(
            "api_inventory",
            "API Inventory",
            scan_api_inventory,
            discovered_targets,
            imported_api_specs,
            endpoint_paths(imported_api_specs),
        )

    if "ssrf" in active_scanners:
        findings += run_scanner(
            "ssrf",
            "SSRF Input Discovery",
            scan_ssrf,
            client,
            api_base_url,
            (api_cfg.get("endpoints", []) or []) + imported_all_paths,
        )

    if "resource_consumption" in active_scanners:
        findings += run_scanner(
            "resource_consumption",
            "Resource Consumption",
            scan_resource_consumption,
            client,
            api_base_url,
            config.get("resource_consumption", {}).get("endpoints") or api_cfg.get("endpoints", []),
            api_baseline_404,
            config.get("resource_consumption", {}).get("max_limit_value", 10000),
        )

    if "graphql" in active_scanners:
        findings += run_scanner(
            "graphql",
            "GraphQL",
            scan_graphql,
            client,
            api_base_url,
            config.get("graphql", {}).get("paths", ["/graphql", "/api/graphql", "/graphiql"]),
            api_baseline_404,
        )

    if "file_upload" in active_scanners:
        findings += run_scanner(
            "file_upload",
            "File Upload Security",
            scan_file_upload_security,
            client,
            api_base_url,
            config.get("file_upload", {}).get("upload_endpoints", []),
            api_baseline_404,
        )

    if "open_redirect" in active_scanners:
        findings += run_scanner(
            "open_redirect",
            "Open Redirect",
            scan_open_redirect,
            client,
            frontend_url,
            config.get("redirect_params", ["redirect", "url", "next"]),
        )

    if "host_header" in active_scanners:
        findings += run_scanner("host_header", "Host Header Injection", scan_host_header, client, frontend_url)

    if "crlf" in active_scanners:
        findings += run_scanner("crlf", "CRLF Injection", scan_crlf_injection, client, frontend_url)

    if "request_smuggling" in active_scanners:
        findings += run_scanner("request_smuggling", "Request Smuggling", scan_request_smuggling, client, frontend_url)

    if "subdomain" in active_scanners:
        findings += run_scanner("subdomain", "Subdomain Enumeration", scan_subdomain_enum, client, frontend_url)

    if "security_txt" in active_scanners:
        findings += run_scanner("security_txt", "Security.txt", scan_security_txt, client, frontend_url)

    if "wordpress" in active_scanners:
        findings += run_scanner("wordpress", "WordPress", scan_wordpress, client, frontend_url)

    if "wordpress_backup_plugins" in active_scanners:
        findings += run_scanner(
            "wordpress_backup_plugins",
            "WordPress Backup Plugins",
            scan_wordpress_backup_plugins,
            client,
            frontend_url,
            frontend_baseline_404,
            context.homepage_response,
        )

    if auto_discover_backend and discovered_targets:
        in_scope_count = len(
            [target for target in discovered_targets if target.in_scope and target.type != "external_dependency"]
        )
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

    emit_progress_event("stage", stage="finalizing")
    previous_report = load_previous_report(args.previous_report)
    findings = SCAN_ENGINE.finalize(
        findings,
        previous_report,
        accepted=config.get("retest", {}).get("accepted", []),
        false_positives=config.get("retest", {}).get("false_positives", []),
    )
    if args.fix_owner:
        for finding in findings:
            finding.fix_owner = finding.fix_owner or args.fix_owner
    elif config.get("retest", {}).get("default_fix_owner"):
        for finding in findings:
            finding.fix_owner = finding.fix_owner or config.get("retest", {}).get("default_fix_owner")

    scan_metadata = _auth_scan_metadata(
        auth_enabled,
        _available_auth_profile_names(config, getattr(client, "auth_profile_name", auth_profile_name)),
        auth_headers if auth_enabled else {},
        auth_cookies if auth_enabled else {},
        allowed_auth_domains,
        auth_verification_status,
        allow_state_changing_requests,
        safe_mode,
    )
    scan_metadata["imported_api_endpoints_count"] = len(imported_api_specs)
    scan_metadata["imported_api_sources"] = sorted({Path(endpoint.source).name for endpoint in imported_api_specs})
    scan_metadata["endpoint_inventory"] = build_endpoint_inventory(
        imported_api_specs,
        discovered_targets,
        findings,
        validated_target.allowed_hosts,
    )
    scan_metadata["retest"] = retest_summary(findings, previous_report)
    scan_metadata["fixed_finding_fingerprints"] = scan_metadata["retest"]["fixed_fingerprints"]
    scan_metadata["baseline_fingerprints"] = {
        name: {key: value for key, value in (fingerprint or {}).items() if key != "normalized_body"}
        for name, fingerprint in (context.metadata.get("baseline_fingerprints") or {}).items()
    }
    scan_metadata["authorization_matrix"] = authorization_matrix_results
    scan_metadata["assumptions"] = [item.to_dict() for item in assumption_findings]
    scan_metadata.update(SCAN_ENGINE.metadata())
    stats = client.get_stats()
    scan_metadata["request_statistics"] = stats
    scan_metadata["transport_limits"] = {
        "global_request_limit": scanner_cfg.get("global_request_limit", 500),
        "per_host_request_limit": scanner_cfg.get("per_host_request_limit", 400),
        "per_endpoint_request_limit": scanner_cfg.get("per_endpoint_request_limit", 25),
        "concurrency_limit": scanner_cfg.get("concurrency_limit", 4),
        "max_response_bytes": scanner_cfg.get("max_response_bytes", 2_000_000),
        "max_redirects": scanner_cfg.get("max_redirects", 3),
        "scan_deadline_seconds": scanner_cfg.get("scan_deadline_seconds", 900),
    }
    scan_metadata["blocked_requests"] = list(getattr(client, "blocked_requests", []))
    scan_metadata["state_changing_requests"] = list(getattr(client, "state_changing_requests", []))
    policy_result = evaluate_policy(
        findings,
        config.get("policy", {}),
        fail_on=parse_fail_on(args.fail_on),
        scan_errors=scan_metadata.get("scan_errors", []),
    )
    scan_metadata["policy"] = policy_result

    # Print results
    print_summary(findings)

    # Save reports
    reports_dir = Path(args.reports_dir).expanduser()
    if args.output in ["json", "both", "all"]:
        json_path = save_json_report(
            findings,
            str(reports_dir / "report.json"),
            discovered_targets=discovered_targets,
            scan_metadata=scan_metadata,
        )
        print(f"  {Fore.GREEN}[JSON] report:{Style.RESET_ALL} {json_path}")

    if args.output in ["html", "both", "all"]:
        html_path = save_html_report(
            findings,
            str(reports_dir / "report.html"),
            discovered_targets=discovered_targets,
            scan_metadata=scan_metadata,
        )
        print(f"  {Fore.GREEN}[HTML] report:{Style.RESET_ALL} {html_path}")

    if args.output in ["sarif", "all"]:
        sarif_path = save_sarif_report(
            findings,
            str(reports_dir / "report.sarif"),
            discovered_targets=discovered_targets,
            scan_metadata=scan_metadata,
        )
        print(f"  {Fore.GREEN}[SARIF] report:{Style.RESET_ALL} {sarif_path}")

    if args.output in ["md", "all"]:
        md_path = save_markdown_summary(
            findings,
            str(reports_dir / "summary.md"),
            discovered_targets=discovered_targets,
            scan_metadata=scan_metadata,
        )
        print(f"  {Fore.GREEN}[MD] summary:{Style.RESET_ALL} {md_path}")

    if args.output in ["csv", "all"]:
        csv_path = save_csv_report(
            findings,
            str(reports_dir / "report.csv"),
            discovered_targets=discovered_targets,
            scan_metadata=scan_metadata,
        )
        print(f"  {Fore.GREEN}[CSV] report:{Style.RESET_ALL} {csv_path}")

    if args.output in ["junit", "all"]:
        junit_path = save_junit_report(
            findings,
            str(reports_dir / "report.junit.xml"),
            discovered_targets=discovered_targets,
            scan_metadata=scan_metadata,
        )
        print(f"  {Fore.GREEN}[JUnit] report:{Style.RESET_ALL} {junit_path}")

    emit_progress_event(
        "stage",
        stage="completed",
        total_requests=int(stats.get("total_requests", 0)),
        blocked_requests=int(stats.get("blocked_requests", 0)),
        safe_mode_blocks=int(stats.get("blocked_state_changing_requests", 0)),
    )

    if policy_result["rules"]:
        print(
            f"  {Fore.WHITE}Policy:{Style.RESET_ALL} rules={policy_result['rules']} violations={len(policy_result['violations'])}"
        )

    # Stats
    print(f"\n  {Fore.CYAN}Stats:{Style.RESET_ALL}")
    print(f"    Total requests:  {stats['total_requests']}")
    print(f"    Errors:          {stats['errors']}")
    print(f"    Safe-mode blocks:{stats.get('blocked_state_changing_requests', 0)}")
    print(f"    Scope/budget blocks:{stats.get('blocked_requests', 0)}")
    print(f"    Scanner errors:  {len(SCAN_ENGINE.scan_errors)}")
    print(f"    Scan duration:   {total_elapsed:.1f}s")
    print(f"    Findings:        {len(findings)}")
    print()

    if args.mode == "ci" and policy_result["failed"]:
        sys.exit(10)


if __name__ == "__main__":
    raise SystemExit(main())
