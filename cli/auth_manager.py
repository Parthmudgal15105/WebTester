"""
Auth credential manager for WebTester.

Manages bearer tokens and cookies in .env files, keeping secrets
out of config.yaml. Provides add, list, and remove operations.
"""

import os
import re
from pathlib import Path
from core.auth import mask_secret


ENV_FILE = Path(".env")
GITIGNORE_FILE = Path(".gitignore")

# Maps profile names to env var names.
PROFILE_ENV_MAP = {
    "normal_user_1": {
        "header": "WEBTESTER_NORMAL_USER_1_AUTH_HEADER",
        "cookie": "WEBTESTER_NORMAL_USER_1_COOKIE",
    },
    "normal_user_2": {
        "header": "WEBTESTER_NORMAL_USER_2_AUTH_HEADER",
        "cookie": "WEBTESTER_NORMAL_USER_2_COOKIE",
    },
    "admin_user": {
        "header": "WEBTESTER_ADMIN_AUTH_HEADER",
        "cookie": "WEBTESTER_ADMIN_COOKIE",
    },
    # Legacy aliases
    "normal_user": {
        "header": "WEBTESTER_NORMAL_USER_AUTH_HEADER",
        "cookie": "WEBTESTER_NORMAL_USER_COOKIE",
    },
    "second_user": {
        "header": "WEBTESTER_SECOND_USER_AUTH_HEADER",
        "cookie": "WEBTESTER_SECOND_USER_COOKIE",
    },
}

KNOWN_PROFILES = list(PROFILE_ENV_MAP.keys())


def _env_vars_for_profile(profile_name):
    """Return the env var names for a profile, with fallback for custom names."""
    if profile_name in PROFILE_ENV_MAP:
        return PROFILE_ENV_MAP[profile_name]
    # Generate names for unknown profiles.
    upper = profile_name.upper().replace("-", "_")
    return {
        "header": f"WEBTESTER_{upper}_AUTH_HEADER",
        "cookie": f"WEBTESTER_{upper}_COOKIE",
    }


def _read_env_file():
    """Read .env file into an ordered list of (key, value, raw_line) tuples."""
    entries = []
    if not ENV_FILE.exists():
        return entries
    for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            entries.append((None, None, line))
            continue
        match = re.match(r'^([A-Za-z_][A-Za-z0-9_]*)=(.*)$', stripped)
        if match:
            key = match.group(1)
            value = match.group(2).strip('"').strip("'")
            entries.append((key, value, line))
        else:
            entries.append((None, None, line))
    return entries


def _write_env_file(entries):
    """Write entries back to .env file."""
    lines = []
    for key, value, raw_line in entries:
        if key is not None:
            # Quote value if it contains spaces or special chars.
            if " " in value or ";" in value or "=" in value:
                lines.append(f'{key}="{value}"')
            else:
                lines.append(f"{key}={value}")
        else:
            lines.append(raw_line)
    ENV_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _set_env_value(key, value):
    """Set a key=value in the .env file (update existing or append)."""
    entries = _read_env_file()
    found = False
    for i, (k, v, raw) in enumerate(entries):
        if k == key:
            entries[i] = (key, value, "")
            found = True
            break
    if not found:
        entries.append((key, value, ""))
    _write_env_file(entries)


def _remove_env_key(key):
    """Remove a key from the .env file."""
    entries = _read_env_file()
    entries = [(k, v, raw) for k, v, raw in entries if k != key]
    _write_env_file(entries)


def _get_env_value(key):
    """Get a value from the .env file without loading into os.environ."""
    for k, v, _ in _read_env_file():
        if k == key:
            return v
    return None


def ensure_gitignore():
    """Make sure .env is in .gitignore."""
    if not GITIGNORE_FILE.exists():
        GITIGNORE_FILE.write_text(".env\n", encoding="utf-8")
        return
    content = GITIGNORE_FILE.read_text(encoding="utf-8")
    if ".env" not in content.splitlines():
        with open(GITIGNORE_FILE, "a", encoding="utf-8") as f:
            if not content.endswith("\n"):
                f.write("\n")
            f.write(".env\n")


def auth_add(profile_name, bearer=None, cookie=None):
    """Add or update auth credentials for a profile in .env."""
    env_vars = _env_vars_for_profile(profile_name)
    ensure_gitignore()

    if bearer:
        token = bearer.strip()
        # Add Bearer prefix if missing.
        if not token.lower().startswith("bearer "):
            token = f"Bearer {token}"
        _set_env_value(env_vars["header"], token)
        masked = mask_secret(token)
        print(f"Saved {env_vars['header']} to .env")
        print(f"  Profile: {profile_name}")
        print(f"  Type: Bearer token")
        print(f"  Value: {masked}")

    if cookie:
        cookie_str = cookie.strip()
        _set_env_value(env_vars["cookie"], cookie_str)
        masked = mask_secret(cookie_str)
        print(f"Saved {env_vars['cookie']} to .env")
        print(f"  Profile: {profile_name}")
        print(f"  Type: Cookie")
        print(f"  Value: {masked}")

    if not bearer and not cookie:
        print("ERROR: Provide --bearer or --cookie.")
        print("  Example: python main.py auth add normal_user_1 --bearer \"eyJ...\"")
        return False

    print()
    print("Next steps:")
    print("  python main.py --check-auth")
    print("  python main.py scan")
    return True


def auth_list():
    """List all configured auth profiles with masked values."""
    print("Configured auth profiles:\n")
    any_configured = False

    for profile_name in KNOWN_PROFILES:
        env_vars = _env_vars_for_profile(profile_name)
        header_val = _get_env_value(env_vars["header"]) or os.environ.get(env_vars["header"])
        cookie_val = _get_env_value(env_vars["cookie"]) or os.environ.get(env_vars["cookie"])

        parts = []
        if header_val and header_val.strip():
            parts.append(f"Bearer token: {mask_secret(header_val)}")
            any_configured = True
        if cookie_val and cookie_val.strip():
            parts.append(f"Cookie: {mask_secret(cookie_val)}")
            any_configured = True

        if parts:
            print(f"  {profile_name}: {', '.join(parts)}")
        else:
            print(f"  {profile_name}: not configured")

    if not any_configured:
        print("\nNo credentials configured.")
        print("Add one with:")
        print('  python main.py auth add normal_user_1 --bearer "<your-token>"')

    return any_configured


def auth_remove(profile_name):
    """Remove auth credentials for a profile from .env."""
    env_vars = _env_vars_for_profile(profile_name)
    removed = []

    for key_type, key in env_vars.items():
        if _get_env_value(key) is not None:
            _remove_env_key(key)
            removed.append(key)

    if removed:
        print(f"Removed from .env: {', '.join(removed)}")
        print(f"Profile '{profile_name}' credentials cleared.")
    else:
        print(f"No credentials found for profile '{profile_name}' in .env.")

    return bool(removed)
