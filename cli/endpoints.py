"""
Endpoint preview command for WebTester.

Shows final resolved URLs before scanning and warns about
duplicate API prefixes.
"""

import sys
from urllib.parse import urlparse

import yaml

from core.auth import resolve_env_placeholders


def run_endpoints_preview(config_path="config.yaml"):
    """Load config and print resolved endpoint URLs."""
    try:
        with open(config_path, "r", encoding="utf-8") as f:
            raw_config = yaml.safe_load(f)
    except FileNotFoundError:
        print(f"ERROR: Config file not found: {config_path}")
        print("Fix: python main.py setup")
        sys.exit(1)

    config = resolve_env_placeholders(raw_config)
    target_cfg = config.get("target", {})
    api_base_url = (
        target_cfg.get("api_base_url") or target_cfg.get("frontend_url") or target_cfg.get("base_url") or ""
    ).rstrip("/")

    if not api_base_url:
        print("ERROR: No api_base_url or frontend_url configured.")
        sys.exit(1)

    print(f"\n  API Base URL:")
    print(f"    {api_base_url}")
    print()

    # Collect all configured endpoint paths.
    all_endpoints = _collect_all_endpoints(config)

    if not all_endpoints:
        print("  No endpoints configured.")
        return

    base_path = urlparse(api_base_url).path.strip("/")

    print(f"  Resolved endpoints:")
    print(f"  {'-' * 60}")
    warnings = []

    for section, method, path in all_endpoints:
        if not path or not path.startswith("/"):
            continue
        full_url = api_base_url.rstrip("/") + path
        print(f"    {method:6s} {path:30s} -> {full_url}")

        # Check for duplicate prefix.
        stripped = path.strip("/")
        if base_path and (stripped == base_path or stripped.startswith(base_path + "/")):
            suggested = "/" + stripped[len(base_path) :].lstrip("/")
            warnings.append(
                {
                    "section": section,
                    "path": path,
                    "suggested": suggested or "/",
                }
            )

    if warnings:
        print()
        print(f"  WARNINGS:")
        print(f"  {'-' * 60}")
        for w in warnings:
            print(f"    {w['section']}: {w['path']}")
            print(f"      api_base_url already contains /{base_path},")
            print(f"      but endpoint also starts with that prefix.")
            print(f"      This may create duplicate paths like /{base_path}/{base_path}/...")
            print(f"      Suggested fix: use {w['suggested']} instead of {w['path']}")
            print()

    print()


def _collect_all_endpoints(config):
    """Collect all endpoint paths from all config sections."""
    endpoints = []

    # Auth endpoints.
    auth_cfg = config.get("auth", {}) or {}
    if auth_cfg.get("verify_endpoint"):
        endpoints.append(("auth.verify_endpoint", "GET", auth_cfg["verify_endpoint"]))
    for path in auth_cfg.get("protected_endpoints", []) or []:
        endpoints.append(("auth.protected_endpoints", "GET", path))
    for path in auth_cfg.get("admin_endpoints", []) or []:
        endpoints.append(("auth.admin_endpoints", "GET", path))

    # Authorization diff endpoints.
    authorization_cfg = config.get("authorization", {}) or {}
    for path in authorization_cfg.get("diff_endpoints", []) or []:
        endpoints.append(("authorization.diff_endpoints", "GET", path))

    # Authorization matrix endpoints.
    matrix_cfg = config.get("authorization_matrix", {}) or {}
    for entry in matrix_cfg.get("endpoints", []) or []:
        if isinstance(entry, dict):
            method = str(entry.get("method", "GET")).upper()
            endpoints.append(("authorization_matrix", method, entry.get("path", "")))

    # API endpoints.
    api_cfg = config.get("api", {}) or {}
    for path in api_cfg.get("endpoints", []) or []:
        endpoints.append(("api.endpoints", "GET", path))

    # CSRF endpoints.
    csrf_cfg = config.get("csrf", {}) or {}
    for path in csrf_cfg.get("state_changing_endpoints", []) or []:
        endpoints.append(("csrf.state_changing_endpoints", "POST", path))

    # Resource consumption endpoints.
    resource_cfg = config.get("resource_consumption", {}) or {}
    for path in resource_cfg.get("endpoints", []) or []:
        endpoints.append(("resource_consumption.endpoints", "GET", path))

    # File upload endpoints.
    upload_cfg = config.get("file_upload", {}) or {}
    for path in upload_cfg.get("upload_endpoints", []) or []:
        endpoints.append(("file_upload.upload_endpoints", "POST", path))

    # GraphQL paths.
    graphql_cfg = config.get("graphql", {}) or {}
    for path in graphql_cfg.get("paths", []) or []:
        endpoints.append(("graphql.paths", "POST", path))

    # Deduplicate while preserving order.
    seen = set()
    unique = []
    for section, method, path in endpoints:
        key = (method, path)
        if key not in seen:
            seen.add(key)
            unique.append((section, method, path))

    return unique
