"""Typed, request-free configuration validation for WebTester."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlparse

import yaml

from core.scanner_registry import SCANNER_METADATA, canonical_scanner_key


PLACEHOLDER_RE = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*\}")
DOMAIN_RE = re.compile(
    r"^(?:\*\.)?(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)
NUMERIC_LIMITS = {
    "timeout": (0.1, 300),
    "connect_timeout": (0.1, 120),
    "read_timeout": (0.1, 300),
    "delay_seconds": (0, 60),
    "jitter_seconds": (0, 60),
    "max_retries": (0, 10),
    "max_redirects": (0, 20),
    "max_response_bytes": (1024, 100_000_000),
    "global_request_limit": (1, 1_000_000),
    "per_host_request_limit": (1, 1_000_000),
    "per_endpoint_request_limit": (1, 100_000),
    "concurrency_limit": (1, 128),
    "scan_deadline_seconds": (1, 86_400),
}
STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


class ConfigurationError(ValueError):
    """Raised before network activity when configuration is unsafe or invalid."""

    def __init__(self, errors: list[str]):
        self.errors = errors
        super().__init__("Invalid configuration:\n- " + "\n- ".join(errors))


@dataclass(frozen=True)
class ValidatedTarget:
    frontend_url: str
    api_base_url: str
    allowed_hosts: tuple[str, ...]
    allowed_auth_domains: tuple[str, ...]


def load_yaml_config(path: str | Path, *, required: bool = True) -> dict[str, Any]:
    config_path = Path(path)
    if not config_path.exists():
        if required:
            raise ConfigurationError([f"configuration file not found: {config_path}"])
        return {}
    try:
        loaded = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigurationError([f"could not read {config_path}: {exc}"]) from exc
    if not isinstance(loaded, dict):
        raise ConfigurationError(["configuration root must be a YAML mapping"])
    return loaded


def validate_config(
    config: Mapping[str, Any] | None,
    *,
    frontend_override: str = "",
    api_override: str = "",
) -> ValidatedTarget:
    """Validate all request-affecting fields without making a request."""
    config = dict(config or {})
    errors: list[str] = []
    _find_placeholders(config, errors)

    target = config.get("target") or {}
    if not isinstance(target, Mapping):
        errors.append("target must be a mapping")
        target = {}

    frontend_url = str(frontend_override or target.get("frontend_url") or target.get("base_url") or "").rstrip("/")
    api_base_url = str(api_override or target.get("api_base_url") or frontend_url).rstrip("/")
    for label, value in (("target.frontend_url", frontend_url), ("target.api_base_url", api_base_url)):
        _validate_http_url(label, value, errors)

    configured_hosts = target.get("allowed_hosts") or []
    if not configured_hosts:
        configured_hosts = [urlparse(value).hostname for value in (frontend_url, api_base_url) if value]
    allowed_hosts = _validate_domains("target.allowed_hosts", configured_hosts, errors)
    allowed_auth_domains = _validate_domains(
        "target.allowed_auth_domains", target.get("allowed_auth_domains") or [], errors
    )

    for label, url in (("frontend", frontend_url), ("API", api_base_url)):
        host = _normalized_hostname(url)
        if host and allowed_hosts and not any(_domain_matches(host, item) for item in allowed_hosts):
            errors.append(f"{label} host '{host}' is not covered by target.allowed_hosts")

    scanner = config.get("scanner") or {}
    if not isinstance(scanner, Mapping):
        errors.append("scanner must be a mapping")
        scanner = {}
    for name, (minimum, maximum) in NUMERIC_LIMITS.items():
        if name not in scanner:
            continue
        value = scanner[name]
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not minimum <= value <= maximum:
            errors.append(f"scanner.{name} must be between {minimum} and {maximum}")
    allowed_state_methods = scanner.get("allowed_state_changing_methods")
    if allowed_state_methods is not None:
        if not isinstance(allowed_state_methods, list):
            errors.append("scanner.allowed_state_changing_methods must be a list")
        else:
            invalid_methods = {str(method).upper() for method in allowed_state_methods} - STATE_CHANGING_METHODS
            if invalid_methods:
                errors.append(
                    "scanner.allowed_state_changing_methods contains unsupported methods: "
                    + ", ".join(sorted(invalid_methods))
                )
    blocked_state_keywords = scanner.get("blocked_state_changing_path_keywords")
    if blocked_state_keywords is not None:
        if not isinstance(blocked_state_keywords, list):
            errors.append("scanner.blocked_state_changing_path_keywords must be a list")
        elif any(
            not isinstance(keyword, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{1,63}", keyword)
            for keyword in blocked_state_keywords
        ):
            errors.append("scanner.blocked_state_changing_path_keywords must contain lowercase path keywords")

    profiles = config.get("scan_profiles") or {}
    if profiles and not isinstance(profiles, Mapping):
        errors.append("scan_profiles must be a mapping")
    elif isinstance(profiles, Mapping):
        for profile_name, scanners in profiles.items():
            if not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", str(profile_name)):
                errors.append(f"invalid scan profile name: {profile_name}")
            values = scanners.split(",") if isinstance(scanners, str) else scanners
            if not isinstance(values, list):
                errors.append(f"scan_profiles.{profile_name} must be a list or comma-separated string")
                continue
            for scanner_name in values:
                canonical = canonical_scanner_key(str(scanner_name).strip())
                if canonical not in SCANNER_METADATA:
                    errors.append(f"scan_profiles.{profile_name} contains unknown scanner '{scanner_name}'")

    for path, value in _walk(config):
        leaf = path.rsplit(".", 1)[-1]
        if leaf in {"verify_endpoint", "path"} or path.endswith("_endpoints[]") or path.endswith("endpoints[]"):
            if isinstance(value, str) and value and (not value.startswith("/") or urlparse(value).scheme):
                errors.append(f"{path} must be a relative path beginning with '/'")

    auth = config.get("auth") or {}
    auth_profiles = config.get("auth_profiles") or {}
    if auth.get("enabled"):
        selected = str(auth.get("profile") or "")
        if not selected or selected not in auth_profiles:
            errors.append(f"auth profile '{selected or '<empty>'}' is not defined under auth_profiles")
        api_host = _normalized_hostname(api_base_url)
        if not allowed_auth_domains:
            errors.append("target.allowed_auth_domains is required when auth.enabled=true")
        elif api_host and not any(_domain_matches(api_host, item) for item in allowed_auth_domains):
            errors.append(f"API host '{api_host}' is not covered by target.allowed_auth_domains")

    _validate_policy(config.get("policy") or {}, errors)

    if errors:
        raise ConfigurationError(errors)
    return ValidatedTarget(frontend_url, api_base_url, tuple(allowed_hosts), tuple(allowed_auth_domains))


def _find_placeholders(value: Any, errors: list[str], path: str = "config") -> None:
    if isinstance(value, str) and PLACEHOLDER_RE.search(value):
        errors.append(f"{path} contains an unresolved environment placeholder")
    elif isinstance(value, Mapping):
        for key, item in value.items():
            _find_placeholders(item, errors, f"{path}.{key}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _find_placeholders(item, errors, f"{path}[{index}]")


def _validate_http_url(label: str, value: str, errors: list[str]) -> None:
    if not value:
        errors.append(f"{label} is required")
        return
    try:
        parsed = urlparse(value)
        _ = parsed.port
    except ValueError:
        errors.append(f"{label} is malformed")
        return
    if parsed.scheme not in {"http", "https"}:
        errors.append(f"{label} must use http or https")
    if not parsed.hostname:
        errors.append(f"{label} must include a hostname")
    if parsed.username is not None or parsed.password is not None:
        errors.append(f"{label} must not contain embedded credentials")


def _validate_domains(label: str, values: Any, errors: list[str]) -> list[str]:
    if isinstance(values, str):
        values = [values]
    if not isinstance(values, list):
        errors.append(f"{label} must be a list of hostnames")
        return []
    normalized: list[str] = []
    for value in values:
        text = str(value or "").strip().lower().rstrip(".")
        if not text or "://" in text or "/" in text or not DOMAIN_RE.fullmatch(text):
            errors.append(f"invalid hostname pattern in {label}: {value}")
            continue
        if text not in normalized:
            normalized.append(text)
    return normalized


def _walk(value: Any, path: str = ""):
    if isinstance(value, Mapping):
        for key, item in value.items():
            child = f"{path}.{key}" if path else str(key)
            yield from _walk(item, child)
    elif isinstance(value, list):
        for item in value:
            yield from _walk(item, f"{path}[]")
    else:
        yield path, value


def _normalized_hostname(url: str) -> str:
    host = (urlparse(url).hostname or "").rstrip(".").lower()
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return ""


def _domain_matches(hostname: str, allowed: str) -> bool:
    if allowed.startswith("*."):
        suffix = allowed[1:]
        return hostname.endswith(suffix) and hostname != allowed[2:]
    return hostname == allowed


def _validate_policy(policy: Any, errors: list[str]) -> None:
    if not isinstance(policy, Mapping):
        errors.append("policy must be a mapping")
        return
    rules = policy.get("rules") or []
    if rules and not isinstance(rules, list):
        errors.append("policy.rules must be a list")
        rules = []
    candidates = [policy] + [item for item in rules if isinstance(item, Mapping)]
    for index, rule in enumerate(candidates):
        prefix = "policy" if index == 0 else f"policy.rules[{index - 1}]"
        severity = rule.get("minimum_severity")
        confidence = rule.get("minimum_confidence")
        statuses = rule.get("statuses") or []
        if severity and severity not in {"Critical", "High", "Medium", "Low", "Info"}:
            errors.append(f"{prefix}.minimum_severity is invalid")
        if confidence and confidence not in {"High", "Medium", "Low"}:
            errors.append(f"{prefix}.minimum_confidence is invalid")
        if isinstance(statuses, str):
            statuses = [statuses]
        if any(
            status not in {"confirmed", "suspected", "informational", "false_positive_suppressed"}
            for status in statuses
        ):
            errors.append(f"{prefix}.statuses contains an invalid status")
        scanners = rule.get("scanners") or []
        if isinstance(scanners, str):
            scanners = [scanners]
        for scanner_name in scanners:
            if canonical_scanner_key(str(scanner_name)) not in SCANNER_METADATA:
                errors.append(f"{prefix}.scanners contains unknown scanner '{scanner_name}'")
    suppressions = policy.get("suppressions") or []
    if suppressions and not isinstance(suppressions, list):
        errors.append("policy.suppressions must be a list")
        return
    for index, suppression in enumerate(suppressions):
        if not isinstance(suppression, Mapping):
            errors.append(f"policy.suppressions[{index}] must be a mapping")
            continue
        if not any(suppression.get(key) for key in ("fingerprint", "scanner", "category", "title")):
            errors.append(f"policy.suppressions[{index}] needs a fingerprint, scanner, category, or title")
        if not str(suppression.get("reason") or "").strip():
            errors.append(f"policy.suppressions[{index}].reason is required")
        expires = suppression.get("expires")
        if expires:
            try:
                date.fromisoformat(str(expires))
            except ValueError:
                errors.append(f"policy.suppressions[{index}].expires must use YYYY-MM-DD")
