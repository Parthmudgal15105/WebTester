"""Stable contracts for every scanner registered before the P0 refactor."""

from __future__ import annotations

from dataclasses import dataclass
from importlib import import_module
from typing import Any, Callable, Protocol, runtime_checkable

from core.scanner_registry import SCANNER_METADATA


@dataclass(frozen=True)
class ScannerContract:
    scanner_id: str
    module: str
    callable_name: str
    allowed_methods: frozenset[str]
    default_request_budget: int = 25
    required_inputs: tuple[str, ...] = ("target",)
    authentication_may_be_attached: bool = False
    browser_execution_required: bool = False
    state_changing_possible: bool = False
    behavior: str = "active"

    @property
    def metadata(self) -> dict:
        return dict(SCANNER_METADATA[self.scanner_id])

    def load_callable(self) -> Callable:
        return getattr(import_module(self.module), self.callable_name)


@dataclass(frozen=True)
class ScannerInvocation:
    args: tuple[Any, ...] = ()
    kwargs: dict[str, Any] | None = None
    scan_context: Any = None


@dataclass(frozen=True)
class ScannerResult:
    findings: list[Any]
    artifacts: dict[str, Any] | None = None


@runtime_checkable
class Scanner(Protocol):
    metadata: ScannerContract

    def supports(self, context: Any) -> bool: ...

    def run(self, invocation: ScannerInvocation) -> ScannerResult: ...


@dataclass(frozen=True)
class FunctionScannerAdapter:
    metadata: ScannerContract
    function: Callable[..., list[Any]]

    def supports(self, context: Any) -> bool:
        if context is None:
            return True
        if "target" in self.metadata.required_inputs and not getattr(context, "target_url", ""):
            return False
        return True

    def run(self, invocation: ScannerInvocation) -> ScannerResult:
        result = self.function(*invocation.args, **(invocation.kwargs or {}))
        if self.metadata.scanner_id == "backend_discovery" and isinstance(result, tuple):
            targets, findings = result
            return ScannerResult(list(findings or []), {"discovered_targets": list(targets or [])})
        return ScannerResult(list(result or []))


IMPLEMENTATIONS = {
    "https": ("scanners.https", "scan_https"),
    "headers": ("scanners.headers", "scan_headers"),
    "cookies": ("scanners.cookies", "scan_cookies"),
    "cors": ("scanners.cors", "scan_cors"),
    "methods": ("scanners.methods", "scan_methods"),
    "http_put_detection": ("scanners.http_put_detection", "scan_http_put_detection"),
    "exposed_files": ("scanners.exposed_files", "scan_exposed_files"),
    "auth": ("scanners.auth", "scan_auth"),
    "jwt": ("scanners.jwt_check", "scan_jwt"),
    "xss": ("scanners.xss_reflection", "scan_xss_reflection"),
    "injection": ("scanners.injection_check", "scan_injection_indicators"),
    "ssti": ("scanners.ssti_check", "scan_ssti"),
    "error_leakage": ("scanners.error_leakage", "scan_error_leakage"),
    "js_secrets": ("scanners.js_secrets", "scan_js_secrets"),
    "sourcemaps": ("scanners.sourcemaps", "scan_sourcemaps"),
    "rate_limit": ("scanners.rate_limit", "scan_rate_limit"),
    "api_discovery": ("scanners.api_discovery", "scan_api_discovery"),
    "sensitive_api_response": ("scanners.sensitive_api_response", "scan_sensitive_api_responses"),
    "response_diff": ("scanners.response_diff", "scan_response_diff"),
    "authorization_matrix": ("scanners.authorization_matrix", "scan_authorization_matrix"),
    "session_lifecycle": ("scanners.session_lifecycle", "scan_session_lifecycle"),
    "csrf": ("scanners.csrf", "scan_csrf"),
    "resource_consumption": ("scanners.resource_consumption", "scan_resource_consumption"),
    "business_logic": ("scanners.business_logic", "scan_business_logic_templates"),
    "race_condition": ("scanners.race_condition", "scan_race_condition_templates"),
    "api_inventory": ("scanners.api_inventory", "scan_api_inventory"),
    "csp": ("scanners.csp", "scan_csp"),
    "ssrf": ("scanners.ssrf", "scan_ssrf"),
    "ai_security": ("scanners.ai_security", "scan_ai_security"),
    "graphql": ("scanners.graphql", "scan_graphql"),
    "websocket": ("scanners.websocket", "scan_websocket"),
    "mass_assignment": ("scanners.mass_assignment", "scan_mass_assignment"),
    "file_upload": ("scanners.file_upload_security", "scan_file_upload_security"),
    "backend_discovery": ("scanners.backend_discovery", "discover_backend_targets"),
    "open_redirect": ("scanners.open_redirect", "scan_open_redirect"),
    "host_header": ("scanners.host_header", "scan_host_header"),
    "crlf": ("scanners.crlf_injection", "scan_crlf_injection"),
    "subdomain": ("scanners.subdomain_enum", "scan_subdomain_enum"),
    "clickjacking": ("scanners.clickjacking", "scan_clickjacking"),
    "mixed_content": ("scanners.mixed_content", "scan_mixed_content"),
    "directory_traversal": ("scanners.directory_traversal", "scan_directory_traversal"),
    "request_smuggling": ("scanners.request_smuggling", "scan_request_smuggling"),
    "security_txt": ("scanners.security_txt", "scan_security_txt"),
    "content_type": ("scanners.content_type", "scan_content_type"),
    "wordpress": ("scanners.wordpress", "scan_wordpress"),
    "frontend_code": ("scanners.frontend_code", "scan_frontend_code"),
    "external_tools": ("scanners.external_tools", "scan_external_tools"),
    "legacy_framework_exposure": ("scanners.legacy_framework_exposure", "scan_legacy_framework_exposure"),
    "grafana_exposure": ("scanners.grafana_exposure", "scan_grafana_exposure"),
    "spring_cloud_config_exposure": ("scanners.spring_cloud_config_exposure", "scan_spring_cloud_config_exposure"),
    "wordpress_backup_plugins": ("scanners.wordpress_backup_plugins", "scan_wordpress_backup_plugins"),
    "backup_exposure": ("scanners.backup_exposure", "scan_backup_exposure"),
    "nginx_legacy_source_disclosure": (
        "scanners.nginx_legacy_source_disclosure",
        "scan_nginx_legacy_source_disclosure",
    ),
    "wordpress_content_injection": ("scanners.wordpress_content_injection", "scan_wordpress_content_injection"),
    "pretalx_file_read": ("scanners.pretalx_file_read", "scan_pretalx_file_read"),
    "telerik_report_server_exposure": (
        "scanners.telerik_report_server_exposure",
        "scan_telerik_report_server_exposure",
    ),
}


METHODS = {
    "https": {"GET"},
    "headers": {"GET"},
    "cookies": {"GET"},
    "cors": {"GET"},
    "methods": {"OPTIONS"},
    "http_put_detection": {"OPTIONS"},
    "exposed_files": {"GET"},
    "auth": {"GET"},
    "jwt": set(),
    "xss": {"GET"},
    "injection": {"GET", "POST"},
    "ssti": {"GET"},
    "error_leakage": {"POST"},
    "js_secrets": {"GET"},
    "sourcemaps": {"GET"},
    "rate_limit": {"GET", "POST"},
    "api_discovery": {"GET", "OPTIONS", "POST"},
    "sensitive_api_response": {"GET"},
    "response_diff": {"GET"},
    "authorization_matrix": {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"},
    "session_lifecycle": {"GET"},
    "csrf": {"GET", "POST"},
    "resource_consumption": {"GET", "POST"},
    "business_logic": set(),
    "race_condition": set(),
    "api_inventory": set(),
    "csp": {"GET"},
    "ssrf": set(),
    "ai_security": {"GET"},
    "graphql": {"GET", "POST"},
    "websocket": {"GET"},
    "mass_assignment": {"PATCH"},
    "file_upload": {"POST"},
    "backend_discovery": {"GET", "HEAD"},
    "open_redirect": {"GET"},
    "host_header": {"GET"},
    "crlf": {"GET"},
    "subdomain": set(),
    "clickjacking": {"GET"},
    "mixed_content": {"GET"},
    "directory_traversal": {"GET"},
    "request_smuggling": {"POST"},
    "security_txt": {"GET"},
    "content_type": {"GET"},
    "wordpress": {"GET", "POST"},
    "frontend_code": set(),
    "external_tools": set(),
    "legacy_framework_exposure": {"GET"},
    "grafana_exposure": {"GET"},
    "spring_cloud_config_exposure": {"GET"},
    "wordpress_backup_plugins": {"GET"},
    "backup_exposure": {"GET"},
    "nginx_legacy_source_disclosure": {"GET"},
    "wordpress_content_injection": {"GET"},
    "pretalx_file_read": {"GET"},
    "telerik_report_server_exposure": {"GET"},
}


AUTH_SCANNERS = {
    "auth",
    "response_diff",
    "authorization_matrix",
    "session_lifecycle",
    "csrf",
    "resource_consumption",
    "mass_assignment",
    "file_upload",
    "rate_limit",
}
TEST_PLAN_SCANNERS = {"business_logic", "race_condition"}
HYBRID_SCANNERS = {"ai_security", "ssrf", "file_upload"}


SCANNER_CONTRACTS = {
    scanner_id: ScannerContract(
        scanner_id=scanner_id,
        module=IMPLEMENTATIONS[scanner_id][0],
        callable_name=IMPLEMENTATIONS[scanner_id][1],
        allowed_methods=frozenset(METHODS[scanner_id]),
        default_request_budget=25,
        authentication_may_be_attached=scanner_id in AUTH_SCANNERS,
        browser_execution_required=scanner_id == "xss",
        state_changing_possible=bool(METHODS[scanner_id] - {"GET", "HEAD", "OPTIONS"}),
        behavior=(
            "test_plan" if scanner_id in TEST_PLAN_SCANNERS else "hybrid" if scanner_id in HYBRID_SCANNERS else "active"
        ),
    )
    for scanner_id in SCANNER_METADATA
}


def scanner_contract(scanner_id: str) -> ScannerContract:
    return SCANNER_CONTRACTS[scanner_id]


def scanner_adapter(scanner_id: str) -> FunctionScannerAdapter:
    contract = scanner_contract(scanner_id)
    return FunctionScannerAdapter(metadata=contract, function=contract.load_callable())
