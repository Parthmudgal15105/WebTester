"""Typed UI configuration and scan request models."""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
from pathlib import Path
import re
from typing import Any
from urllib.parse import urlparse

from core.evidence_store import redact_url
from core.scanner_registry import SCANNER_METADATA


TERMINAL_SCAN_STATES = {
    "completed",
    "completed_with_policy_failure",
    "failed",
    "cancelled",
    "interrupted",
}
ACTIVE_SCAN_STATES = {"queued", "running"}
ALL_SCAN_STATES = ACTIVE_SCAN_STATES | TERMINAL_SCAN_STATES
PROFILES = {"passive", "standard", "aggressive", "full"}
HOSTNAME_RE = re.compile(r"^[A-Za-z0-9.-]+$")


class UiConfigurationError(ValueError):
    """Raised before the UI binds or a scan is queued."""


@dataclass(frozen=True)
class UiImportFile:
    """Bounded in-memory API import that is materialized only for one scan."""

    name: str
    content: bytes = field(repr=False)


@dataclass(frozen=True)
class UiSettings:
    host: str = "127.0.0.1"
    port: int = 8765
    allow_remote_ui: bool = False
    data_dir: Path = field(default_factory=lambda: Path.home() / ".webtester")
    working_dir: Path = field(default_factory=Path.cwd)
    remote_username: str = ""
    remote_password: str = field(default="", repr=False)
    allowed_ui_hosts: tuple[str, ...] = ()
    ssl_certfile: str = ""
    ssl_keyfile: str = ""
    session_ttl_seconds: int = 8 * 60 * 60

    def __post_init__(self) -> None:
        if not 1 <= int(self.port) <= 65535:
            raise UiConfigurationError("UI port must be between 1 and 65535")
        if self.session_ttl_seconds < 300:
            raise UiConfigurationError("UI session TTL must be at least 300 seconds")
        try:
            ip = ipaddress.ip_address(self.host)
        except ValueError:
            ip = None
        if not ip and not HOSTNAME_RE.fullmatch(self.host):
            raise UiConfigurationError("UI host is malformed")
        if self.remote_binding and not self.allow_remote_ui:
            raise UiConfigurationError("Non-loopback UI binding requires --allow-remote-ui")
        if self.remote_binding and (not self.remote_username or not self.remote_password):
            raise UiConfigurationError(
                "Remote UI binding requires WEBTESTER_UI_USERNAME and the configured password environment variable"
            )
        if bool(self.ssl_certfile) != bool(self.ssl_keyfile):
            raise UiConfigurationError("Both --ssl-certfile and --ssl-keyfile are required when either is set")
        object.__setattr__(self, "data_dir", self.data_dir.expanduser().resolve())
        object.__setattr__(self, "working_dir", self.working_dir.expanduser().resolve())

    @property
    def remote_binding(self) -> bool:
        try:
            return not ipaddress.ip_address(self.host).is_loopback
        except ValueError:
            return self.host.lower() != "localhost"

    @property
    def secure_cookies(self) -> bool:
        return bool(self.ssl_certfile and self.ssl_keyfile)

    @property
    def database_path(self) -> Path:
        return self.data_dir / "history.sqlite3"

    @property
    def scans_dir(self) -> Path:
        return self.data_dir / "scans"

    def host_allowed(self, host_header: str) -> bool:
        hostname = _header_hostname(host_header)
        if not hostname:
            return False
        allowed = {"127.0.0.1", "localhost", "::1", self.host.lower()}
        allowed.update(value.lower().rstrip(".") for value in self.allowed_ui_hosts)
        if hostname in allowed:
            return True
        if self.remote_binding:
            try:
                return bool(ipaddress.ip_address(hostname))
            except ValueError:
                return False
        return False


@dataclass(frozen=True)
class UiScanRequest:
    target: str = ""
    api_base_url: str = ""
    profile: str = "standard"
    scanners: tuple[str, ...] = ()
    config_path: str = ""
    auth_profile: str = ""
    api_specs: tuple[str, ...] = ()
    uploaded_specs: tuple[UiImportFile, ...] = field(default=(), repr=False)
    generated_config: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)
    output_format: str = "json"
    allow_private_targets: bool = False
    i_have_permission: bool = False
    allow_state_changing_requests: bool = False
    auto_discover_backend: bool = True

    def validate(self) -> UiScanRequest:
        if self.profile not in PROFILES:
            raise UiConfigurationError(f"Unknown scan profile: {self.profile}")
        if not self.target and not self.config_path:
            raise UiConfigurationError("Provide an authorized target URL or a local config path")
        if self.target:
            validate_target_url(self.target, "target")
        if self.api_base_url:
            validate_target_url(self.api_base_url, "API base URL")
        invalid = sorted(set(self.scanners) - set(SCANNER_METADATA))
        if invalid:
            raise UiConfigurationError(f"Unknown scanners: {', '.join(invalid)}")
        if not self.i_have_permission:
            raise UiConfigurationError("Confirm that you own the target or have written permission to assess it")
        if self.config_path and self.generated_config:
            raise UiConfigurationError("Use either a local config file or GUI configuration, not both")
        if self.output_format not in {"json", "both", "all"}:
            raise UiConfigurationError("Report format must be JSON, JSON + HTML, or all formats")
        _validate_local_file(self.config_path, "config")
        for path in self.api_specs:
            _validate_local_file(path, "API specification")
        return self

    @property
    def target_display(self) -> str:
        return redact_url(self.target) if self.target else "Target from local config"

    @property
    def scanner_display(self) -> str:
        return ",".join(self.scanners) if self.scanners else "profile defaults"

    def cli_arguments(
        self,
        reports_dir: Path,
        *,
        config_path: str = "",
        api_spec_paths: tuple[str, ...] = (),
    ) -> list[str]:
        args = ["scan", "--output", self.output_format, "--reports-dir", str(reports_dir)]
        if self.target:
            args.extend(["--target", self.target])
        if self.api_base_url:
            args.extend(["--api-base-url", self.api_base_url])
        resolved_config_path = config_path or self.config_path
        if resolved_config_path:
            args.extend(["--config", str(Path(resolved_config_path).expanduser().resolve())])
        args.extend(["--profile", self.profile])
        if self.scanners:
            args.extend(["--scanners", ",".join(self.scanners)])
        if self.auth_profile:
            args.extend(["--auth-profile", self.auth_profile])
        for path in self.api_specs:
            args.extend(["--api-spec", str(Path(path).expanduser().resolve())])
        for path in api_spec_paths:
            args.extend(["--api-spec", str(Path(path).expanduser().resolve())])
        if self.allow_private_targets:
            args.append("--allow-private-targets")
        if self.i_have_permission:
            args.append("--i-have-permission")
        if self.allow_state_changing_requests:
            args.append("--allow-state-changing-requests")
        if not self.auto_discover_backend:
            args.append("--no-auto-discover-backend")
        return args


def validate_target_url(value: str, label: str = "target") -> None:
    try:
        parsed = urlparse(value)
        port = parsed.port
    except ValueError as exc:
        raise UiConfigurationError(f"{label} URL is malformed") from exc
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or port is None and not parsed.netloc:
        raise UiConfigurationError(f"{label} must be an http or https URL")
    if parsed.username or parsed.password:
        raise UiConfigurationError(f"{label} must not contain embedded credentials")
    if parsed.query or parsed.fragment:
        raise UiConfigurationError(f"{label} must not contain query values or fragments")


def _validate_local_file(value: str, label: str) -> None:
    if not value:
        return
    path = Path(value).expanduser()
    if not path.is_file():
        raise UiConfigurationError(f"{label} file not found: {path}")


def _header_hostname(value: str) -> str:
    try:
        return (urlparse(f"//{value}").hostname or "").lower().rstrip(".")
    except ValueError:
        return ""
