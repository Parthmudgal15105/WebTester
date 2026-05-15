import os
import unittest
from unittest.mock import patch

from main import (
    _collect_env_placeholders,
    _duplicate_api_prefix_issues,
    _missing_required_env_placeholders,
    _validate_allowed_auth_domains,
)


class CheckConfigTests(unittest.TestCase):
    def test_duplicate_api_prefix_detects_endpoint_mistake(self):
        config = {
            "auth": {"verify_endpoint": "/api/v1/auth/me"},
            "authorization_matrix": {
                "endpoints": [
                    {"path": "/auth/me", "method": "GET"},
                    {"path": "/api/v1/users", "method": "GET"},
                ],
            },
        }

        issues = _duplicate_api_prefix_issues(config, "https://api.example.com/api/v1")

        self.assertEqual([issue["path"] for issue in issues], ["/api/v1/auth/me", "/api/v1/users"])
        self.assertEqual(issues[0]["suggested"], "/auth/me")
        self.assertEqual(issues[1]["suggested"], "/users")

    def test_duplicate_api_prefix_ignores_correct_relative_paths(self):
        config = {
            "auth": {"verify_endpoint": "/auth/me"},
            "authorization": {"diff_endpoints": ["/users", "/admin"]},
        }

        issues = _duplicate_api_prefix_issues(config, "https://api.example.com/api/v1")

        self.assertEqual(issues, [])

    def test_missing_required_env_placeholders_scopes_to_selected_profile(self):
        raw_config = {
            "auth": {"enabled": True, "profile": "normal_user_1"},
            "auth_profiles": {
                "normal_user_1": {"headers": {"Authorization": "${NORMAL_USER_1_AUTH_HEADER}"}},
                "normal_user_2": {"headers": {"Authorization": "${NORMAL_USER_2_AUTH_HEADER}"}},
            },
        }

        with patch.dict(os.environ, {}, clear=True):
            missing = _missing_required_env_placeholders(raw_config, "normal_user_1", matrix_enabled=False)

        self.assertEqual([item["var"] for item in missing], ["NORMAL_USER_1_AUTH_HEADER"])

    def test_missing_required_env_placeholders_includes_matrix_profiles_and_variables(self):
        raw_config = {
            "auth_profiles": {
                "normal_user_1": {"headers": {"Authorization": "${NORMAL_USER_1_AUTH_HEADER}"}},
                "normal_user_2": {"headers": {"Authorization": "${NORMAL_USER_2_AUTH_HEADER}"}},
                "admin_user": {"headers": {"Authorization": "${ADMIN_USER_AUTH_HEADER}"}},
            },
            "authorization_matrix": {
                "variables": {"normal_user_2_id": "${NORMAL_USER_2_ID}"},
            },
        }

        with patch.dict(os.environ, {"NORMAL_USER_1_AUTH_HEADER": "Bearer ok"}, clear=True):
            missing = _missing_required_env_placeholders(raw_config, "normal_user_1", matrix_enabled=True)

        self.assertEqual(
            sorted(item["var"] for item in missing),
            ["ADMIN_USER_AUTH_HEADER", "NORMAL_USER_2_AUTH_HEADER", "NORMAL_USER_2_ID"],
        )

    def test_allowed_auth_domains_validate_api_host_coverage(self):
        ok, issues = _validate_allowed_auth_domains(
            ["api.example.com", "*.internal.example.com"],
            "https://api.example.com/api/v1",
        )

        self.assertTrue(ok)
        self.assertEqual(issues, [])

    def test_allowed_auth_domains_reject_url_entries(self):
        ok, issues = _validate_allowed_auth_domains(
            ["https://api.example.com"],
            "https://api.example.com/api/v1",
        )

        self.assertFalse(ok)
        self.assertTrue(any("not a URL" in issue for issue in issues))

    def test_collect_env_placeholders_reports_paths(self):
        found = _collect_env_placeholders({"auth": {"header": "${TOKEN}"}})

        self.assertEqual(found, [{"path": "auth.header", "var": "TOKEN"}])


if __name__ == "__main__":
    unittest.main()
