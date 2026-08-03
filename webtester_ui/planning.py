"""Validated Simple/Advanced scan planning for the local GUI."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
import importlib.util
import os
from pathlib import Path
import re
from threading import Lock, Timer
import time
from typing import Any, Mapping
from urllib.parse import urlparse

import yaml

from core.config import ConfigurationError, DOMAIN_RE, NUMERIC_LIMITS, validate_config
from core.request_policy import GUI_SENSITIVE_STATE_PATH_KEYWORDS, blocked_state_path_keyword
from core.scanner_contracts import SCANNER_CONTRACTS
from core.scanner_registry import SCANNER_METADATA, resolve_active_scanners
from webtester_ui.models import UiConfigurationError, UiImportFile, UiScanRequest, validate_target_url


SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
GUI_STATE_METHODS = {"POST", "PUT", "PATCH"}
CONFIRMATION_PHRASE = "RUN AUTHORIZED SCAN"
MAX_IMPORT_FILES = 5
MAX_IMPORT_BYTES = 10 * 1024 * 1024
IMPORT_SUFFIXES = {".json", ".yaml", ".yml", ".har"}
ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
VARIABLE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


@dataclass(frozen=True)
class ScanPreset:
    key: str
    label: str
    profile: str
    max_requests: int
    concurrency: int
    delay_seconds: float
    deadline_seconds: int
    depth: str
    state_changing: bool = False


SCAN_PRESETS = {
    "quick": ScanPreset("quick", "Quick", "passive", 150, 2, 0.25, 600, "Surface coverage"),
    "standard": ScanPreset("standard", "Standard", "standard", 500, 4, 0.25, 900, "Broad coverage"),
    "full_safe": ScanPreset("full_safe", "Full Safe", "full", 1000, 4, 0.30, 1800, "Deep safe coverage"),
    "full_authorized": ScanPreset(
        "full_authorized",
        "Full Authorized",
        "full",
        1500,
        3,
        0.35,
        2400,
        "Deep authorized coverage",
        state_changing=True,
    ),
}


class PlanValidationError(ValueError):
    def __init__(self, errors: list[str]):
        self.errors = tuple(dict.fromkeys(errors))
        super().__init__("; ".join(self.errors))


@dataclass(frozen=True)
class ScopePreview:
    scanned_hosts: tuple[str, ...]
    excluded_discovered_hosts: tuple[str, ...]
    authentication_hosts: tuple[str, ...]
    maximum_requests: int
    allowed_methods: tuple[str, ...]
    browser_automation: bool
    state_changing_requests: bool
    estimated_depth: str
    scanner_count: int
    endpoint_count: int
    state_endpoint_count: int


@dataclass(frozen=True)
class UiScanPlan:
    mode: str
    scan_type: str
    request: UiScanRequest
    preview: ScopePreview
    state_endpoints: tuple[str, ...] = ()
    confirmation_phrase: str = CONFIRMATION_PHRASE

    @property
    def requires_typed_confirmation(self) -> bool:
        return self.preview.state_changing_requests


@dataclass
class _PendingPlan:
    plan: UiScanPlan
    session_token: str = field(repr=False)
    expires_at: float


class PendingPlanStore:
    """Short-lived in-memory plans; uploaded request files never enter SQLite."""

    def __init__(self, ttl_seconds: int = 30 * 60):
        self.ttl_seconds = max(300, int(ttl_seconds))
        self._plans: dict[str, _PendingPlan] = {}
        self._timers: dict[str, Timer] = {}
        self._lock = Lock()

    def put(self, plan_id: str, session_token: str, plan: UiScanPlan) -> None:
        with self._lock:
            self._prune()
            self._plans[plan_id] = _PendingPlan(plan, session_token, time.time() + self.ttl_seconds)
            timer = Timer(self.ttl_seconds, self._expire, args=(plan_id,))
            timer.daemon = True
            self._timers[plan_id] = timer
            timer.start()

    def get(self, plan_id: str, session_token: str) -> UiScanPlan | None:
        with self._lock:
            self._prune()
            item = self._plans.get(plan_id)
            if not item or item.session_token != session_token:
                return None
            return item.plan

    def pop(self, plan_id: str, session_token: str) -> UiScanPlan | None:
        with self._lock:
            self._prune()
            item = self._plans.get(plan_id)
            if not item or item.session_token != session_token:
                return None
            self._plans.pop(plan_id, None)
            timer = self._timers.pop(plan_id, None)
            if timer:
                timer.cancel()
            return item.plan

    def _prune(self) -> None:
        now = time.time()
        for plan_id in [key for key, item in self._plans.items() if item.expires_at <= now]:
            self._plans.pop(plan_id, None)
            timer = self._timers.pop(plan_id, None)
            if timer:
                timer.cancel()

    def _expire(self, plan_id: str) -> None:
        with self._lock:
            self._plans.pop(plan_id, None)
            self._timers.pop(plan_id, None)


def build_simple_plan(
    form: Any,
    imports: tuple[UiImportFile, ...] = (),
    *,
    environment: Mapping[str, str] | None = None,
) -> UiScanPlan:
    env = environment if environment is not None else os.environ
    errors: list[str] = []
    target = _url_value(form, "target", "Target website", errors)
    scan_type = _value(form, "scan_type", "standard")
    preset = SCAN_PRESETS.get(scan_type)
    if not preset:
        errors.append("Choose Quick, Standard, Full Safe, or Full Authorized.")
        preset = SCAN_PRESETS["standard"]

    if not _checked(form, "i_have_permission"):
        errors.append("Confirm that you own this site or have written authorization to assess it.")

    separate_api = _checked(form, "separate_api_host")
    api_base_url = _url_value(form, "api_base_url", "Separate API host", errors) if separate_api else target
    if separate_api and api_base_url and _host(api_base_url) == _host(target):
        errors.append("The separate API host is the same as the target. Turn this option off or enter its other host.")

    login_required = _checked(form, "login_required")
    if login_required and not (env.get("WEBTESTER_AUTH_HEADER") or env.get("WEBTESTER_COOKIE")):
        errors.append(
            "Login is required, but no test-account credential is configured. Set WEBTESTER_AUTH_HEADER or "
            "WEBTESTER_COOKIE before starting the UI, or use Advanced mode."
        )

    declared_import = _checked(form, "has_api_spec")
    if declared_import and not imports:
        errors.append("Choose an OpenAPI, HAR, or Postman file, or turn off the import option.")
    _validate_imports(imports, errors)

    allowed_hosts = _dedupe(_host(value) for value in (target, api_base_url) if value)
    auth_hosts = tuple(allowed_hosts if login_required else ())
    discovered_hosts = _discover_import_hosts(imports, errors)
    excluded_hosts = tuple(sorted(set(discovered_hosts) - set(allowed_hosts)))

    config = _base_config(
        target=target,
        api_base_url=api_base_url,
        allowed_hosts=allowed_hosts,
        auth_hosts=auth_hosts,
        profile=preset.profile,
        max_requests=preset.max_requests,
        concurrency=preset.concurrency,
        delay_seconds=preset.delay_seconds,
        deadline_seconds=preset.deadline_seconds,
        login_required=login_required,
        state_changing=preset.state_changing,
        browser_automation=False,
    )
    _validate_generated_config(config, env, errors)
    if errors:
        raise PlanValidationError(errors)

    request = UiScanRequest(
        target=target,
        api_base_url=api_base_url,
        profile=preset.profile,
        uploaded_specs=imports,
        generated_config=config,
        output_format="json",
        i_have_permission=True,
        allow_state_changing_requests=preset.state_changing,
        auto_discover_backend=True,
    ).validate()
    preview = _preview(
        request,
        allowed_hosts,
        excluded_hosts,
        auth_hosts,
        preset.max_requests,
        preset.depth,
        browser_automation=False,
        endpoint_count=0,
        state_endpoint_count=0,
    )
    return UiScanPlan("simple", preset.label, request, preview)


def build_advanced_plan(
    form: Any,
    imports: tuple[UiImportFile, ...] = (),
    *,
    environment: Mapping[str, str] | None = None,
    playwright_available: bool | None = None,
) -> UiScanPlan:
    env = environment if environment is not None else os.environ
    errors: list[str] = []
    target = _url_value(form, "target", "Target website", errors)
    api_base_url = _url_value(form, "api_base_url", "API base URL", errors) or target
    target_host = _host(target)
    api_host = _host(api_base_url)

    allowed_hosts = tuple(_domain_lines(form, "allowed_hosts", "allowed hosts", errors))
    if not allowed_hosts:
        errors.append(f"Add at least one allowed host. Start with {target_host or 'the target hostname'}.")
    if target_host and allowed_hosts and not _covered(target_host, allowed_hosts):
        errors.append(f"The target host {target_host} is outside allowed_hosts. Add it only when it is in scope.")
    if api_host and allowed_hosts and not _covered(api_host, allowed_hosts):
        errors.append(
            f"The configured API host {api_host} is outside allowed_hosts. "
            "Add it only when you are authorized to assess that host."
        )

    login_required = _checked(form, "login_required")
    auth_hosts = tuple(_domain_lines(form, "authentication_domains", "authentication domains", errors))
    if login_required and not auth_hosts:
        errors.append("Login is enabled. Add the exact hostnames that are permitted to receive authentication.")
    for host in auth_hosts:
        auth_is_allowed = host in allowed_hosts or (not host.startswith("*.") and _covered(host, allowed_hosts))
        if allowed_hosts and not auth_is_allowed:
            errors.append(f"Authentication host {host} must also be present in allowed_hosts.")

    profile = _value(form, "profile", "standard")
    if profile not in {"passive", "standard", "aggressive", "full"}:
        errors.append("Choose a supported scan profile.")
        profile = "standard"
    scanners = tuple(dict.fromkeys(_getlist(form, "scanner")))
    invalid_scanners = sorted(set(scanners) - set(SCANNER_METADATA))
    if invalid_scanners:
        errors.append(f"Unknown scanners: {', '.join(invalid_scanners)}.")

    maximum_requests = _number(form, "global_request_limit", NUMERIC_LIMITS["global_request_limit"], errors, int)
    per_host_limit = _number(form, "per_host_request_limit", NUMERIC_LIMITS["per_host_request_limit"], errors, int)
    per_endpoint_limit = _number(
        form, "per_endpoint_request_limit", NUMERIC_LIMITS["per_endpoint_request_limit"], errors, int
    )
    concurrency = _number(form, "concurrency_limit", NUMERIC_LIMITS["concurrency_limit"], errors, int)
    delay_seconds = _number(form, "delay_seconds", NUMERIC_LIMITS["delay_seconds"], errors, float)
    deadline_seconds = _number(form, "scan_deadline_seconds", NUMERIC_LIMITS["scan_deadline_seconds"], errors, int)

    endpoint_paths = tuple(_endpoint_lines(form, "endpoint_allowlist", errors))
    state_changing = _checked(form, "allow_state_changing_requests")
    cleanup_requirements = _value(form, "cleanup_requirements")
    disposable_ids = _key_value_lines(form, "disposable_object_ids", "disposable object ID", errors)
    state_endpoints = tuple(_state_endpoint_lines(form, errors))
    if state_changing and len(cleanup_requirements.strip()) < 12:
        errors.append("State-changing scans require a concrete cleanup requirement of at least 12 characters.")
    if state_endpoints and not state_changing:
        errors.append("State-changing endpoints are listed. Enable state-changing requests or remove those endpoints.")
    if state_endpoints and not disposable_ids:
        errors.append("State-changing endpoints require at least one disposable object ID.")

    authorization_matrix = _checked(form, "authorization_matrix")
    if authorization_matrix and not endpoint_paths and not state_endpoints:
        errors.append("Authorization matrix testing needs at least one endpoint allowlist entry.")
    if state_endpoints and not authorization_matrix:
        errors.append("Enable the authorization matrix to use the state-changing endpoint allowlist.")

    browser_automation = _checked(form, "playwright_crawl")
    browser_capable = _playwright_available() if playwright_available is None else playwright_available
    if browser_automation and not browser_capable:
        errors.append(
            "Playwright browser verification is not installed. Leave it off or install the optional browser capability."
        )
    if browser_automation and scanners and "xss" not in scanners:
        errors.append("Playwright verification requires the XSS scanner in the custom scanner selection.")

    auth_profile = _value(form, "auth_profile", "normal_user_1") if login_required else "anonymous"
    auth_profiles = _auth_profiles(form, env, errors)
    auth_profiles.setdefault("anonymous", {"headers": {}, "cookies": {}})
    global_auth_available = bool(env.get("WEBTESTER_AUTH_HEADER") or env.get("WEBTESTER_COOKIE"))
    if login_required and auth_profile not in auth_profiles and not global_auth_available:
        errors.append(
            f"Login uses {auth_profile}, but that profile has no environment-backed credential. "
            "Configure it below without pasting the credential itself."
        )
    if login_required and auth_profile not in auth_profiles:
        auth_profiles[auth_profile] = {"headers": {}, "cookies": {}}

    suppressions = _suppression_lines(form, errors)
    policy_statuses = tuple(_getlist(form, "policy_status")) or ("confirmed",)
    valid_statuses = {"confirmed", "suspected", "informational", "false_positive_suppressed"}
    if set(policy_statuses) - valid_statuses:
        errors.append("Policy statuses contain an unsupported value.")
    report_format = _value(form, "report_format", "json")
    if report_format not in {"json", "both", "all"}:
        errors.append("Choose JSON, JSON + HTML, or all report formats.")

    if not _checked(form, "i_have_permission"):
        errors.append("Confirm that you own this site or have written authorization to assess it.")
    _validate_imports(imports, errors)
    discovered_hosts = _discover_import_hosts(imports, errors)
    excluded_hosts = tuple(sorted(set(discovered_hosts) - set(allowed_hosts)))

    matrix_endpoints = [{"path": path, "method": "GET", "expected": {}} for path in endpoint_paths]
    matrix_endpoints.extend({"path": path, "method": method, "expected": {}} for method, path in state_endpoints)
    config = {
        "target": {
            "frontend_url": target,
            "api_base_url": api_base_url,
            "allowed_hosts": list(allowed_hosts),
            "allowed_auth_domains": list(auth_hosts),
        },
        "scanner": {
            "timeout": 10,
            "connect_timeout": 3,
            "read_timeout": 10,
            "delay_seconds": delay_seconds,
            "max_retries": 2,
            "max_redirects": 3,
            "max_response_bytes": 2_000_000,
            "global_request_limit": maximum_requests,
            "per_host_request_limit": per_host_limit,
            "per_endpoint_request_limit": per_endpoint_limit,
            "concurrency_limit": concurrency,
            "scan_deadline_seconds": deadline_seconds,
            "verify_ssl": True,
            "safe_mode": True,
            "allow_private_targets": _checked(form, "allow_private_targets"),
            "allow_state_changing_requests": state_changing,
            "allowed_state_changing_methods": sorted(GUI_STATE_METHODS),
            "blocked_state_changing_path_keywords": list(GUI_SENSITIVE_STATE_PATH_KEYWORDS),
            "xss_playwright": browser_automation,
        },
        "auth": {
            "enabled": login_required,
            "profile": auth_profile,
            "verify_endpoint": _value(form, "auth_verify_endpoint"),
            "expected_status": 200,
            "expected_json_fields": [],
            "protected_endpoints": list(endpoint_paths),
        },
        "auth_profiles": auth_profiles,
        "backend_discovery": {
            "enabled": _checked(form, "auto_discover_backend"),
            "max_js_files": 20,
            "max_discovered_targets": 30,
        },
        "api": {"endpoints": list(endpoint_paths)},
        "authorization_matrix": {
            "enabled": authorization_matrix,
            "variables": disposable_ids,
            "endpoints": matrix_endpoints,
        },
        "authorization": {"diff_endpoints": list(endpoint_paths), "mass_assignment_endpoints": []},
        "file_upload": {"upload_endpoints": []},
        "policy": {
            "minimum_severity": _value(form, "policy_minimum_severity", "High"),
            "statuses": list(policy_statuses),
            "minimum_confidence": _value(form, "policy_minimum_confidence", "Medium"),
            "new_findings_only": _checked(form, "policy_new_only"),
            "fail_on_scan_errors": _checked(form, "policy_fail_on_scan_errors"),
            "suppressions": suppressions,
        },
        "ui_safety": {
            "state_changing_endpoint_allowlist": [f"{method} {path}" for method, path in state_endpoints],
            "cleanup_requirements": cleanup_requirements,
            "payment_endpoints_excluded": True,
            "delete_method_excluded": True,
        },
    }
    _validate_generated_config(config, env, errors)
    if errors:
        raise PlanValidationError(errors)

    request = UiScanRequest(
        target=target,
        api_base_url=api_base_url,
        profile=profile,
        scanners=scanners,
        auth_profile=auth_profile if login_required else "",
        uploaded_specs=imports,
        generated_config=config,
        output_format=report_format,
        allow_private_targets=_checked(form, "allow_private_targets"),
        i_have_permission=True,
        allow_state_changing_requests=state_changing,
        auto_discover_backend=_checked(form, "auto_discover_backend"),
    ).validate()
    depth = {
        "passive": "Surface coverage",
        "standard": "Broad coverage",
        "aggressive": "Deep active coverage",
        "full": "Deep full coverage",
    }[profile]
    preview = _preview(
        request,
        allowed_hosts,
        excluded_hosts,
        auth_hosts,
        int(maximum_requests),
        depth,
        browser_automation=browser_automation,
        endpoint_count=len(endpoint_paths),
        state_endpoint_count=len(state_endpoints),
    )
    return UiScanPlan(
        "advanced",
        f"Advanced {profile.capitalize()}",
        request,
        preview,
        tuple(f"{method} {path}" for method, path in state_endpoints),
    )


def _base_config(
    *,
    target: str,
    api_base_url: str,
    allowed_hosts: tuple[str, ...],
    auth_hosts: tuple[str, ...],
    profile: str,
    max_requests: int,
    concurrency: int,
    delay_seconds: float,
    deadline_seconds: int,
    login_required: bool,
    state_changing: bool,
    browser_automation: bool,
) -> dict[str, Any]:
    auth_profiles: dict[str, Any] = {"anonymous": {"headers": {}, "cookies": {}}}
    if login_required:
        auth_profiles["normal_user_1"] = {"headers": {}, "cookies": {}}
    return {
        "target": {
            "frontend_url": target,
            "api_base_url": api_base_url,
            "allowed_hosts": list(allowed_hosts),
            "allowed_auth_domains": list(auth_hosts),
        },
        "scanner": {
            "timeout": 10,
            "connect_timeout": 3,
            "read_timeout": 10,
            "delay_seconds": delay_seconds,
            "max_retries": 2,
            "max_redirects": 3,
            "max_response_bytes": 2_000_000,
            "global_request_limit": max_requests,
            "per_host_request_limit": max_requests,
            "per_endpoint_request_limit": 25,
            "concurrency_limit": concurrency,
            "scan_deadline_seconds": deadline_seconds,
            "verify_ssl": True,
            "safe_mode": True,
            "allow_private_targets": False,
            "allow_state_changing_requests": state_changing,
            "allowed_state_changing_methods": sorted(GUI_STATE_METHODS),
            "blocked_state_changing_path_keywords": list(GUI_SENSITIVE_STATE_PATH_KEYWORDS),
            "xss_playwright": browser_automation,
        },
        "auth": {
            "enabled": login_required,
            "profile": "normal_user_1" if login_required else "anonymous",
            "verify_endpoint": "",
            "expected_status": 200,
            "expected_json_fields": [],
            "protected_endpoints": [],
        },
        "auth_profiles": auth_profiles,
        "backend_discovery": {"enabled": True, "max_js_files": 20, "max_discovered_targets": 30},
        "api": {"endpoints": []},
        "policy": {
            "minimum_severity": "High",
            "statuses": ["confirmed"],
            "minimum_confidence": "Medium",
            "new_findings_only": False,
            "fail_on_scan_errors": False,
            "suppressions": [],
        },
        "ui_safety": {
            "profile": profile,
            "payment_endpoints_excluded": True,
            "delete_method_excluded": True,
        },
    }


def _preview(
    request: UiScanRequest,
    allowed_hosts: tuple[str, ...],
    excluded_hosts: tuple[str, ...],
    auth_hosts: tuple[str, ...],
    maximum_requests: int,
    depth: str,
    *,
    browser_automation: bool,
    endpoint_count: int,
    state_endpoint_count: int,
) -> ScopePreview:
    requested = ",".join(request.scanners) if request.scanners else "all"
    selection = resolve_active_scanners(
        requested=requested,
        profile=request.profile,
        i_have_permission=request.i_have_permission,
    )
    methods: set[str] = set()
    for scanner_id in selection.active_scanners:
        methods.update(SCANNER_CONTRACTS[scanner_id].allowed_methods)
    permitted_methods = SAFE_METHODS | (GUI_STATE_METHODS if request.allow_state_changing_requests else set())
    methods &= permitted_methods
    return ScopePreview(
        scanned_hosts=tuple(allowed_hosts),
        excluded_discovered_hosts=tuple(excluded_hosts),
        authentication_hosts=tuple(auth_hosts),
        maximum_requests=int(maximum_requests),
        allowed_methods=tuple(sorted(methods, key=_method_sort_key)),
        browser_automation=browser_automation,
        state_changing_requests=request.allow_state_changing_requests,
        estimated_depth=depth,
        scanner_count=len(selection.active_scanners),
        endpoint_count=endpoint_count,
        state_endpoint_count=state_endpoint_count,
    )


def _auth_profiles(form: Any, env: Mapping[str, str], errors: list[str]) -> dict[str, Any]:
    profiles: dict[str, Any] = {}
    for profile in ("normal_user_1", "normal_user_2", "admin_user"):
        header_env = _value(form, f"{profile}_header_env")
        cookie_env = _value(form, f"{profile}_cookie_env")
        for variable in (header_env, cookie_env):
            if variable and not ENV_NAME_RE.fullmatch(variable):
                errors.append(f"{profile} credential environment variable has an invalid name: {variable}.")
            elif variable and not env.get(variable):
                errors.append(f"Environment variable {variable} is not set for {profile}.")
        if not header_env and not cookie_env:
            continue
        profile_data: dict[str, Any] = {"headers": {}, "cookies": {}}
        if header_env:
            profile_data["headers"] = {"Authorization": f"${{{header_env}}}"}
        if cookie_env:
            profile_data["cookies"] = f"${{{cookie_env}}}"
        profiles[profile] = profile_data
    return profiles


def _validate_generated_config(config: dict[str, Any], env: Mapping[str, str], errors: list[str]) -> None:
    if errors:
        return
    try:
        validate_config(_resolve_for_validation(config, env))
    except ConfigurationError as exc:
        errors.extend(_friendly_core_error(error) for error in exc.errors)


def _friendly_core_error(error: str) -> str:
    if error == "target.allowed_auth_domains is required when auth.enabled=true":
        return "Login is enabled. Add at least one hostname that is permitted to receive authentication."
    if "is not covered by target.allowed_hosts" in error:
        return error.replace("target.allowed_hosts", "allowed_hosts") + "."
    if error.startswith("scanner."):
        return "Request limit configuration is invalid: " + error.removeprefix("scanner.") + "."
    return error.rstrip(".") + "."


def _resolve_for_validation(value: Any, env: Mapping[str, str]) -> Any:
    if isinstance(value, str):
        return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", lambda m: env.get(m.group(1), m.group(0)), value)
    if isinstance(value, list):
        return [_resolve_for_validation(item, env) for item in value]
    if isinstance(value, dict):
        return {key: _resolve_for_validation(item, env) for key, item in value.items()}
    return value


def _validate_imports(imports: tuple[UiImportFile, ...], errors: list[str]) -> None:
    if len(imports) > MAX_IMPORT_FILES:
        errors.append(f"Choose no more than {MAX_IMPORT_FILES} API import files.")
    for item in imports:
        suffix = Path(item.name).suffix.lower()
        if suffix not in IMPORT_SUFFIXES:
            errors.append(f"{item.name} is not an OpenAPI, HAR, Postman, YAML, or JSON file.")
        if not item.content:
            errors.append(f"{item.name} is empty.")
        elif len(item.content) > MAX_IMPORT_BYTES:
            errors.append(f"{item.name} exceeds the 10 MB local import limit.")


def _discover_import_hosts(imports: tuple[UiImportFile, ...], errors: list[str]) -> tuple[str, ...]:
    hosts: set[str] = set()
    for item in imports:
        if not item.content or len(item.content) > MAX_IMPORT_BYTES:
            continue
        try:
            document = yaml.safe_load(item.content.decode("utf-8"))
        except (UnicodeDecodeError, yaml.YAMLError):
            errors.append(f"{item.name} could not be read as OpenAPI, HAR, or Postman data.")
            continue
        if not isinstance(document, dict):
            errors.append(f"{item.name} must contain a structured API definition or collection.")
            continue
        _collect_openapi_hosts(document, hosts)
        _collect_har_hosts(document, hosts)
        _collect_postman_hosts(document.get("item") or [], hosts)
    return tuple(sorted(hosts))


def _collect_openapi_hosts(document: dict[str, Any], hosts: set[str]) -> None:
    for server in document.get("servers") or []:
        if isinstance(server, dict):
            _add_url_host(server.get("url"), hosts)
    swagger_host = document.get("host")
    if swagger_host and isinstance(swagger_host, str) and "/" not in swagger_host:
        hosts.add(swagger_host.lower().rstrip("."))


def _collect_har_hosts(document: dict[str, Any], hosts: set[str]) -> None:
    log = document.get("log") or {}
    for entry in log.get("entries") or [] if isinstance(log, dict) else []:
        if isinstance(entry, dict):
            request = entry.get("request") or {}
            if isinstance(request, dict):
                _add_url_host(request.get("url"), hosts)


def _collect_postman_hosts(items: Any, hosts: set[str]) -> None:
    if not isinstance(items, list):
        return
    for item in items:
        if not isinstance(item, dict):
            continue
        request = item.get("request") or {}
        if isinstance(request, dict):
            url = request.get("url")
            if isinstance(url, dict):
                url = url.get("raw")
            _add_url_host(url, hosts)
        _collect_postman_hosts(item.get("item") or [], hosts)


def _add_url_host(value: Any, hosts: set[str]) -> None:
    if not isinstance(value, str) or "{{" in value:
        return
    host = _host(value)
    if host:
        hosts.add(host)


def _url_value(form: Any, name: str, label: str, errors: list[str]) -> str:
    value = _value(form, name).rstrip("/")
    if not value:
        errors.append(f"{label} is required.")
        return ""
    try:
        validate_target_url(value, label)
    except UiConfigurationError as exc:
        errors.append(str(exc) + ".")
    return value


def _domain_lines(form: Any, name: str, label: str, errors: list[str]) -> list[str]:
    result = []
    for value in _lines(form, name):
        host = value.lower().rstrip(".")
        if "://" in host or "/" in host or not DOMAIN_RE.fullmatch(host):
            errors.append(f"{value} is not a valid hostname in {label}. Enter hostnames without https:// or paths.")
            continue
        if host not in result:
            result.append(host)
    return result


def _endpoint_lines(form: Any, name: str, errors: list[str]) -> list[str]:
    paths = []
    for value in _lines(form, name):
        if not _valid_endpoint_path(value):
            errors.append(f"Endpoint {value} must be a relative path beginning with / and must not contain a query.")
            continue
        if value not in paths:
            paths.append(value)
    return paths


def _state_endpoint_lines(form: Any, errors: list[str]) -> list[tuple[str, str]]:
    result = []
    for value in _lines(form, "state_changing_endpoint_allowlist"):
        parts = value.split(None, 1)
        if len(parts) != 2:
            errors.append(f"State-changing entry '{value}' must use METHOD /relative/path.")
            continue
        method, path = parts[0].upper(), parts[1].strip()
        if method == "DELETE":
            errors.append(f"DELETE is excluded from GUI scans. Remove {value}.")
            continue
        if method not in GUI_STATE_METHODS:
            errors.append(f"{method} is not allowed here. Use POST, PUT, or PATCH.")
            continue
        if not _valid_endpoint_path(path):
            errors.append(f"State-changing endpoint {path} must be a relative path without a query.")
            continue
        if blocked_state_path_keyword(path, GUI_SENSITIVE_STATE_PATH_KEYWORDS):
            errors.append(f"Payment or deletion-like endpoint {path} is excluded from GUI scans.")
            continue
        item = (method, path)
        if item not in result:
            result.append(item)
    return result


def _key_value_lines(form: Any, name: str, label: str, errors: list[str]) -> dict[str, str]:
    result = {}
    for value in _lines(form, name):
        if "=" not in value:
            errors.append(f"{label.capitalize()} '{value}' must use name=value.")
            continue
        key, item = (part.strip() for part in value.split("=", 1))
        if not VARIABLE_RE.fullmatch(key) or not item:
            errors.append(f"{label.capitalize()} '{value}' needs a valid name and non-empty disposable value.")
            continue
        result[key] = item
    return result


def _suppression_lines(form: Any, errors: list[str]) -> list[dict[str, Any]]:
    result = []
    for value in _lines(form, "policy_suppressions"):
        parts = [part.strip() for part in value.split("|")]
        selector = parts[0] if parts else ""
        reason = parts[1] if len(parts) > 1 else ""
        expires = parts[2] if len(parts) > 2 else ""
        if "=" not in selector:
            errors.append(f"Suppression '{value}' must begin with fingerprint=, scanner=, category=, or title=.")
            continue
        key, selected = (part.strip() for part in selector.split("=", 1))
        if key not in {"fingerprint", "scanner", "category", "title"} or not selected:
            errors.append(f"Suppression selector '{selector}' is not supported.")
            continue
        if not reason:
            errors.append(f"Suppression '{selector}' needs a reason after |.")
            continue
        item: dict[str, Any] = {key: selected, "reason": reason}
        if expires:
            try:
                date.fromisoformat(expires)
            except ValueError:
                errors.append(f"Suppression expiry for '{selector}' must use YYYY-MM-DD.")
                continue
            item["expires"] = expires
        result.append(item)
    return result


def _number(
    form: Any,
    name: str,
    bounds: tuple[float, float],
    errors: list[str],
    number_type: type[int] | type[float],
) -> int | float:
    raw = _value(form, name)
    minimum, maximum = bounds
    try:
        value = number_type(raw)
    except (TypeError, ValueError):
        errors.append(f"{name.replace('_', ' ').capitalize()} must be a number.")
        return number_type(minimum)
    if not minimum <= value <= maximum:
        errors.append(f"{name.replace('_', ' ').capitalize()} must be between {minimum:g} and {maximum:g}.")
    return value


def _playwright_available() -> bool:
    return importlib.util.find_spec("playwright") is not None


def playwright_available() -> bool:
    return _playwright_available()


def _value(form: Any, name: str, default: str = "") -> str:
    value = form.get(name, default) if hasattr(form, "get") else default
    return str(value or default).strip()


def _checked(form: Any, name: str) -> bool:
    return _value(form, name).lower() in {"1", "true", "yes", "on"}


def _getlist(form: Any, name: str) -> list[str]:
    if hasattr(form, "getlist"):
        return [str(item).strip() for item in form.getlist(name) if str(item).strip()]
    value = form.get(name, []) if hasattr(form, "get") else []
    if isinstance(value, (list, tuple)):
        return [str(item).strip() for item in value if str(item).strip()]
    return [str(value).strip()] if str(value).strip() else []


def _lines(form: Any, name: str) -> list[str]:
    return [line.strip() for line in _value(form, name).splitlines() if line.strip()]


def _host(url: str) -> str:
    return (urlparse(url).hostname or "").lower().rstrip(".") if url else ""


def _covered(host: str, allowed_hosts: tuple[str, ...]) -> bool:
    for allowed in allowed_hosts:
        if allowed.startswith("*."):
            suffix = allowed[1:]
            if host.endswith(suffix) and host != allowed[2:]:
                return True
        elif host == allowed:
            return True
    return False


def _valid_endpoint_path(value: str) -> bool:
    return bool(value.startswith("/") and not urlparse(value).scheme and "?" not in value and "#" not in value)


def _dedupe(values: Any) -> tuple[str, ...]:
    return tuple(dict.fromkeys(value for value in values if value))


def _method_sort_key(method: str) -> tuple[int, str]:
    order = {"GET": 0, "HEAD": 1, "OPTIONS": 2, "POST": 3, "PUT": 4, "PATCH": 5}
    return order.get(method, 99), method


def safe_form_values(form: Any) -> dict[str, Any]:
    """Return non-secret values suitable for re-rendering after validation."""
    secret_fields = {"csrf_token", "api_files"}
    values: dict[str, Any] = {}
    keys = form.keys() if hasattr(form, "keys") else []
    for key in keys:
        if key in secret_fields or key.endswith("_header_env") or key.endswith("_cookie_env"):
            continue
        items = _getlist(form, key)
        values[key] = items if len(items) > 1 else (items[0] if items else "")
    return values
