"""
Interactive setup wizard for WebTester.

Guides the user through initial configuration, generates config.yaml
with safe defaults and stores secrets in .env.
"""

import getpass
import os
import re
import sys
from pathlib import Path

import yaml

from cli.auth_manager import ensure_gitignore, auth_add


CONFIG_FILE = Path("config.yaml")
ENV_FILE = Path(".env")


def _prompt(message, default=None):
    """Prompt user with optional default value."""
    if default:
        raw = input(f"  {message} [{default}]: ").strip()
        return raw if raw else default
    raw = input(f"  {message}: ").strip()
    return raw


def _prompt_yes_no(message, default=True):
    """Prompt user for yes/no with default."""
    suffix = "[Y/n]" if default else "[y/N]"
    raw = input(f"  {message} {suffix}: ").strip().lower()
    if not raw:
        return default
    return raw in ("y", "yes")


def _prompt_secret(message):
    """Prompt for a secret value without echoing."""
    return getpass.getpass(f"  {message}: ")


def _prompt_csv(message, default=None):
    """Prompt for comma-separated values."""
    default_str = ", ".join(default) if default else ""
    raw = _prompt(message, default_str)
    if not raw:
        return default or []
    return [item.strip() for item in raw.split(",") if item.strip()]


def _warn_raw_jwt_in_config():
    """Warn if config.yaml appears to contain raw JWT tokens."""
    if not CONFIG_FILE.exists():
        return
    content = CONFIG_FILE.read_text(encoding="utf-8")
    jwt_pattern = re.compile(r"eyJ[A-Za-z0-9_-]{10,}")
    if jwt_pattern.search(content):
        print("\n  WARNING: config.yaml appears to contain a raw JWT token.")
        print("  Move secrets to .env using: python main.py auth add <profile> --bearer <token>")


def run_setup():
    """Run the interactive setup wizard."""
    print("\n  WebTester Setup Wizard")
    print("  " + "=" * 40)
    print()

    # Target URLs
    print("  Target Configuration")
    print("  " + "-" * 30)
    frontend_url = _prompt("Frontend URL", "https://example.com")
    api_base_url = _prompt("API base URL", frontend_url)

    # Extract domains for allowed_auth_domains
    from urllib.parse import urlparse

    frontend_host = urlparse(frontend_url).hostname or ""
    api_host = urlparse(api_base_url).hostname or ""
    allowed_domains = sorted(set(filter(None, [frontend_host, api_host])))

    print()

    # Auth configuration
    print("  Authentication")
    print("  " + "-" * 30)
    auth_enabled = _prompt_yes_no("Enable authentication?", True)

    auth_type = "none"
    profile_name = "anonymous"
    verify_endpoint = "/auth/me"
    expected_fields = ["data.id", "data.email"]
    protected_endpoints = ["/auth/me", "/user/profile"]
    admin_endpoints = ["/admin", "/users"]

    if auth_enabled:
        auth_type = _prompt("Auth type (bearer/cookie/none)", "bearer")
        profile_name = _prompt("Auth profile name", "normal_user_1")
        verify_endpoint = _prompt("Verify endpoint (relative to API base)", "/auth/me")
        expected_fields = _prompt_csv("Expected JSON fields", ["data.id", "data.email"])
        protected_endpoints = _prompt_csv("Protected endpoints", ["/auth/me", "/user/profile"])
        admin_endpoints = _prompt_csv("Admin endpoints", ["/admin", "/users"])

        # Collect the secret
        if auth_type == "bearer":
            token = _prompt_secret("Bearer token (input hidden)")
            if token:
                auth_add(profile_name, bearer=token)
        elif auth_type == "cookie":
            cookie = _prompt_secret("Cookie string (input hidden)")
            if cookie:
                auth_add(profile_name, cookie=cookie)

    print()

    # Scanner settings
    print("  Scanner Settings")
    print("  " + "-" * 30)
    safe_mode = _prompt_yes_no("Enable safe mode? (blocks POST/PUT/DELETE)", True)

    # Build config dict
    config = _build_config(
        frontend_url=frontend_url,
        api_base_url=api_base_url,
        allowed_domains=allowed_domains,
        auth_enabled=auth_enabled,
        auth_type=auth_type,
        profile_name=profile_name,
        verify_endpoint=verify_endpoint,
        expected_fields=expected_fields,
        protected_endpoints=protected_endpoints,
        admin_endpoints=admin_endpoints,
        safe_mode=safe_mode,
    )

    # Write config.yaml
    if CONFIG_FILE.exists():
        overwrite = _prompt_yes_no(f"{CONFIG_FILE} already exists. Overwrite?", False)
        if not overwrite:
            print("  Setup cancelled. Existing config.yaml preserved.")
            return
    CONFIG_FILE.write_text(yaml.dump(config, default_flow_style=False, sort_keys=False), encoding="utf-8")
    ensure_gitignore()

    print()
    print("  " + "=" * 40)
    print("  Setup complete!")
    print()
    print(f"  Configuration saved to: {CONFIG_FILE}")
    print(f"  Secrets saved to: {ENV_FILE}")
    print()
    print("  Next steps:")
    if auth_enabled and auth_type != "none":
        print(f"    python main.py --check-auth")
    print(f"    python main.py --check-config")
    print(f"    python main.py scan")
    print()

    _warn_raw_jwt_in_config()


def _build_config(
    frontend_url,
    api_base_url,
    allowed_domains,
    auth_enabled,
    auth_type,
    profile_name,
    verify_endpoint,
    expected_fields,
    protected_endpoints,
    admin_endpoints,
    safe_mode,
):
    """Build a clean config dictionary."""
    auth_profiles = {"anonymous": {"headers": {}, "cookies": ""}}
    if auth_enabled and profile_name != "anonymous":
        env_prefix = profile_name.upper().replace("-", "_")
        auth_profiles[profile_name] = {
            "headers": ({"Authorization": f"${{WEBTESTER_{env_prefix}_AUTH_HEADER}}"} if auth_type == "bearer" else {}),
            "cookies": f"${{WEBTESTER_{env_prefix}_COOKIE}}" if auth_type == "cookie" else "",
        }
    return {
        "target": {
            "frontend_url": frontend_url,
            "api_base_url": api_base_url,
            "base_url": frontend_url,
            "allowed_hosts": allowed_domains,
            "allowed_auth_domains": allowed_domains,
        },
        "scanner": {
            "timeout": 10,
            "delay_seconds": 0.5,
            "user_agent": "WebTester/2.2.0",
            "max_retries": 2,
            "verify_ssl": True,
            "safe_mode": safe_mode,
            "allow_state_changing_requests": False,
            "rate_limit_attempts": 20,
            "safe_delay_seconds": 0.2,
            "max_requests_per_endpoint": 25,
            "max_redirects": 3,
            "max_response_bytes": 2000000,
            "global_request_limit": 500,
            "per_host_request_limit": 400,
            "per_endpoint_request_limit": 25,
            "concurrency_limit": 4,
            "scan_deadline_seconds": 900,
            "allow_private_targets": False,
            "xss_playwright": False,
        },
        "backend_discovery": {
            "enabled": True,
            "max_js_files": 20,
            "max_discovered_targets": 30,
        },
        "auth": {
            "enabled": auth_enabled,
            "profile": profile_name if auth_enabled else "anonymous",
            "verify_endpoint": verify_endpoint,
            "expected_status": 200,
            "expected_json_fields": expected_fields,
            "bearer_token": "",
            "cookie": "",
            "header": "",
            "protected_endpoints": protected_endpoints,
            "admin_endpoints": admin_endpoints,
        },
        "auth_profiles": auth_profiles,
        "api": {
            "endpoints": protected_endpoints[:],
        },
        "paths": {
            "sensitive": [
                "/.env",
                "/env",
                "/.git/config",
                "/.git/HEAD",
                "/config.json",
                "/package.json",
                "/package-lock.json",
                "/.htaccess",
                "/.htpasswd",
                "/robots.txt",
                "/sitemap.xml",
                "/admin",
                "/admin/login",
                "/api/docs",
                "/swagger-ui.html",
                "/openapi.json",
                "/graphql",
                "/graphiql",
            ],
        },
    }
