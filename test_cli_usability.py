"""
Tests for WebTester CLI usability features.

Covers setup wizard, auth add/list/remove, endpoints preview,
.env handling, and secret masking.
"""

import os
import sys
import pytest
from pathlib import Path
from unittest.mock import patch, MagicMock

# Make sure project root is importable.
sys.path.insert(0, str(Path(__file__).parent))

from cli.auth_manager import (
    auth_add,
    auth_list,
    auth_remove,
    ensure_gitignore,
    _read_env_file,
    _set_env_value,
    _get_env_value,
    _remove_env_key,
    ENV_FILE,
    GITIGNORE_FILE,
)
from core.auth import mask_secret


@pytest.fixture(autouse=True)
def clean_env_files(tmp_path, monkeypatch):
    """Run tests in a temp directory to avoid polluting the project."""
    monkeypatch.chdir(tmp_path)
    # Patch module-level Path references.
    import cli.auth_manager as am

    monkeypatch.setattr(am, "ENV_FILE", tmp_path / ".env")
    monkeypatch.setattr(am, "GITIGNORE_FILE", tmp_path / ".gitignore")
    yield tmp_path


class TestAuthAdd:
    def test_bearer_adds_prefix(self, clean_env_files, capsys):
        auth_add("normal_user_1", bearer="eyJhbGciOiJIUzI1NiJ9.test")
        import cli.auth_manager as am

        value = _get_env_value("WEBTESTER_NORMAL_USER_1_AUTH_HEADER")
        assert value is not None
        assert value.startswith("Bearer ")
        assert "eyJhbGciOiJIUzI1NiJ9.test" in value
        output = capsys.readouterr().out
        # Full token should never appear in output.
        assert "eyJhbGciOiJIUzI1NiJ9.test" not in output

    def test_bearer_does_not_double_prefix(self, clean_env_files):
        auth_add("normal_user_1", bearer="Bearer eyJhbG123")
        value = _get_env_value("WEBTESTER_NORMAL_USER_1_AUTH_HEADER")
        assert value == "Bearer eyJhbG123"
        assert not value.startswith("Bearer Bearer")

    def test_cookie_saves_correctly(self, clean_env_files, capsys):
        auth_add("normal_user_1", cookie="sessionid=abc123; csrftoken=xyz456")
        import cli.auth_manager as am

        value = _get_env_value("WEBTESTER_NORMAL_USER_1_COOKIE")
        assert value == "sessionid=abc123; csrftoken=xyz456"
        output = capsys.readouterr().out
        # Full cookie should never appear in output.
        assert "sessionid=abc123; csrftoken=xyz456" not in output

    def test_no_args_prints_error(self, clean_env_files, capsys):
        result = auth_add("normal_user_1")
        assert result is False
        output = capsys.readouterr().out
        assert "ERROR" in output


class TestAuthList:
    def test_masks_secrets(self, clean_env_files, capsys):
        _set_env_value("WEBTESTER_NORMAL_USER_1_AUTH_HEADER", "Bearer eyJhbGciOiJIUzI1NiJ9.longtoken")
        auth_list()
        output = capsys.readouterr().out
        assert "normal_user_1" in output
        # Full token should never appear.
        assert "eyJhbGciOiJIUzI1NiJ9.longtoken" not in output
        # Masked version should appear.
        assert "..." in output

    def test_shows_not_configured(self, clean_env_files, capsys):
        auth_list()
        output = capsys.readouterr().out
        assert "not configured" in output


class TestAuthRemove:
    def test_removes_from_env(self, clean_env_files, capsys):
        _set_env_value("WEBTESTER_NORMAL_USER_1_AUTH_HEADER", "Bearer test123")
        auth_remove("normal_user_1")
        assert _get_env_value("WEBTESTER_NORMAL_USER_1_AUTH_HEADER") is None
        output = capsys.readouterr().out
        assert "Removed" in output

    def test_remove_nonexistent(self, clean_env_files, capsys):
        auth_remove("nonexistent_profile")
        output = capsys.readouterr().out
        assert "No credentials found" in output


class TestEnsureGitignore:
    def test_creates_gitignore_with_env(self, clean_env_files):
        import cli.auth_manager as am

        ensure_gitignore()
        content = am.GITIGNORE_FILE.read_text(encoding="utf-8")
        assert ".env" in content

    def test_does_not_duplicate(self, clean_env_files):
        import cli.auth_manager as am

        am.GITIGNORE_FILE.write_text(".env\n__pycache__/\n", encoding="utf-8")
        ensure_gitignore()
        content = am.GITIGNORE_FILE.read_text(encoding="utf-8")
        assert content.count(".env") == 1


class TestMaskSecret:
    def test_short_secret_fully_redacted(self):
        assert mask_secret("abc") == "[REDACTED]"

    def test_long_secret_shows_ends(self):
        masked = mask_secret("Bearer eyJhbGciOiJIUzI1NiJ9.test")
        assert "..." in masked
        assert "Be" in masked  # First 2 chars.


class TestEndpointsPreview:
    def test_detects_duplicate_prefix(self, clean_env_files, capsys):
        import yaml
        import cli.auth_manager as am

        config = {
            "target": {
                "frontend_url": "https://example.com",
                "api_base_url": "https://example.com/api/v1",
            },
            "auth": {
                "verify_endpoint": "/api/v1/auth/me",
                "protected_endpoints": ["/api/v1/users"],
            },
            "api": {"endpoints": ["/api/v1/auth/me"]},
        }
        config_path = clean_env_files / "config.yaml"
        config_path.write_text(yaml.dump(config), encoding="utf-8")

        from cli.endpoints import run_endpoints_preview

        run_endpoints_preview(str(config_path))
        output = capsys.readouterr().out
        assert "WARNING" in output or "duplicate" in output.lower() or "Suggested fix" in output


class TestEnvFile:
    def test_set_and_get(self, clean_env_files):
        _set_env_value("MY_KEY", "my_value")
        assert _get_env_value("MY_KEY") == "my_value"

    def test_update_existing(self, clean_env_files):
        _set_env_value("MY_KEY", "old")
        _set_env_value("MY_KEY", "new")
        assert _get_env_value("MY_KEY") == "new"

    def test_remove_key(self, clean_env_files):
        _set_env_value("MY_KEY", "val")
        _remove_env_key("MY_KEY")
        assert _get_env_value("MY_KEY") is None

    def test_env_in_gitignore(self, clean_env_files):
        """Verify .env is always added to .gitignore on auth operations."""
        import cli.auth_manager as am

        auth_add("normal_user_1", bearer="test_token")
        content = am.GITIGNORE_FILE.read_text(encoding="utf-8")
        assert ".env" in content
