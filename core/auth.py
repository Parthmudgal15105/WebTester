"""
Authentication configuration helpers.

This module intentionally keeps credentials as plain strings only in memory.
Callers must use the masking helpers before logging or serializing auth data.
"""

import os
import re
from http.cookies import SimpleCookie
from urllib.parse import urljoin
from typing import Any, Dict, Iterable, List

from core.response_classifier import ResponseType, classify_response


ENV_PLACEHOLDER = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
SECRET_REPLACEMENT = "[REDACTED]"


def parse_cookie_string(cookie_str) -> Dict[str, str]:
    """Parse a browser-style Cookie header value into a dict."""
    if not cookie_str:
        return {}

    cookie = SimpleCookie()
    try:
        cookie.load(str(cookie_str))
        return {key: morsel.value for key, morsel in cookie.items()}
    except Exception:
        parsed = {}
        for part in str(cookie_str).split(";"):
            part = part.strip()
            if not part or "=" not in part:
                continue
            key, value = part.split("=", 1)
            key = key.strip()
            if key:
                parsed[key] = value.strip()
        return parsed


def parse_header_string(header_str) -> Dict[str, str]:
    """Parse one `Name: value` header string into a dict."""
    if not header_str:
        return {}
    if ":" not in str(header_str):
        raise ValueError("Expected auth header format 'Name: value'.")
    key, value = str(header_str).split(":", 1)
    key = key.strip()
    if not key:
        raise ValueError("Auth header name cannot be empty.")
    return {key: value.strip()}


def parse_multiple_headers(headers: Iterable[str]) -> Dict[str, str]:
    """Parse repeated CLI/config auth headers, later values overriding earlier ones."""
    parsed = {}
    for header in headers or []:
        parsed.update(parse_header_string(header))
    return parsed


def mask_secret(value) -> str:
    """Return a stable redacted representation without exposing the raw value."""
    if value is None:
        return ""
    text = str(value)
    if not text:
        return ""
    if len(text) <= 8:
        return SECRET_REPLACEMENT
    return f"{text[:2]}...{text[-2:]} ({len(text)} chars)"


def resolve_env_placeholders(value):
    """Resolve `${ENV_NAME}` placeholders in nested config values."""
    if isinstance(value, str):
        return ENV_PLACEHOLDER.sub(
            lambda match: os.environ.get(match.group(1), match.group(0)),
            value,
        )
    if isinstance(value, list):
        return [resolve_env_placeholders(item) for item in value]
    if isinstance(value, dict):
        return {key: resolve_env_placeholders(item) for key, item in value.items()}
    return value


def validate_auth_config(config) -> List[str]:
    """Return auth configuration validation errors."""
    errors = []
    config = config or {}
    target = config.get("target", {}) or {}
    auth = config.get("auth", {}) or {}
    profiles = config.get("auth_profiles", {}) or {}

    if auth.get("enabled"):
        allowed_domains = target.get("allowed_auth_domains") or []
        if not allowed_domains:
            errors.append("target.allowed_auth_domains is required when auth.enabled=true.")
        selected = auth.get("profile") or auth.get("auth_profile") or "normal_user"
        if selected not in profiles:
            errors.append(f"auth profile '{selected}' is not defined under auth_profiles.")
        verify_endpoint = auth.get("verify_endpoint")
        if verify_endpoint and not str(verify_endpoint).startswith("/"):
            errors.append("auth.verify_endpoint must start with '/'.")

    for name, profile in profiles.items():
        if profile is None:
            continue
        if not isinstance(profile, dict):
            errors.append(f"auth_profiles.{name} must be a mapping.")
            continue
        headers = profile.get("headers", {})
        if isinstance(headers, str):
            try:
                parse_header_string(headers)
            except ValueError as exc:
                errors.append(f"auth_profiles.{name}.headers: {exc}")
        elif isinstance(headers, list):
            for header in headers:
                try:
                    parse_header_string(header)
                except ValueError as exc:
                    errors.append(f"auth_profiles.{name}.headers: {exc}")
        elif headers and not isinstance(headers, dict):
            errors.append(f"auth_profiles.{name}.headers must be a mapping, list, or header string.")

    return errors


def mask_mapping(values: Dict[str, Any]) -> Dict[str, str]:
    return {str(key): mask_secret(value) for key, value in (values or {}).items()}


def json_field_present(data, field):
    return _json_field_present(data, field)


def verify_authentication(client, api_base_url, verify_endpoint, expected_status=200, expected_json_fields=None):
    """Verify that an auth profile returns expected JSON API data."""
    if not verify_endpoint:
        return {
            "status": "skipped",
            "reason": "auth.verify_endpoint is not configured",
            "response_type": None,
            "http_status": None,
        }

    url = urljoin(api_base_url.rstrip("/") + "/", verify_endpoint.lstrip("/"))
    response = client.request("GET", url, headers={"Accept": "application/json"})
    if response is None:
        return {
            "status": "failed",
            "reason": "no response from auth verification endpoint",
            "response_type": None,
            "http_status": None,
            "url": url,
        }

    classification = classify_response(response)
    response_type = classification["type"]
    if response.status_code != int(expected_status or 200):
        return {
            "status": "failed",
            "reason": f"expected HTTP {expected_status}, got {response.status_code}",
            "response_type": response_type,
            "http_status": response.status_code,
            "url": url,
        }

    if response_type != ResponseType.JSON_API:
        return {
            "status": "failed",
            "reason": f"expected JSON API response, got {response_type}",
            "response_type": response_type,
            "http_status": response.status_code,
            "url": url,
        }

    try:
        parsed = response.json()
    except ValueError:
        parsed = None

    missing = [field for field in (expected_json_fields or []) if not json_field_present(parsed, field)]
    if missing:
        return {
            "status": "failed",
            "reason": f"missing expected JSON field(s): {', '.join(missing)}",
            "response_type": response_type,
            "http_status": response.status_code,
            "url": url,
        }

    return {
        "status": "passed",
        "reason": "auth verification succeeded",
        "response_type": response_type,
        "http_status": response.status_code,
        "url": url,
    }


def _json_field_present(data, field):
    if data is None:
        return False
    parts = str(field).split(".")
    current = data
    for part in parts:
        if isinstance(current, dict) and part in current:
            current = current[part]
            continue
        return _json_key_present_anywhere(data, part if len(parts) == 1 else field)
    return True


def _json_key_present_anywhere(data, key):
    if isinstance(data, dict):
        if key in data:
            return True
        return any(_json_key_present_anywhere(value, key) for value in data.values())
    if isinstance(data, list):
        return any(_json_key_present_anywhere(item, key) for item in data)
    return False
