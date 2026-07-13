import json
import unittest

from core.response_classifier import classify_response
from scanners.authorization_matrix import scan_authorization_matrix


class FakeResponse:
    def __init__(self, status_code=200, body=None, content_type="application/json", url="https://api.example.com/test"):
        self.status_code = status_code
        self.text = body if isinstance(body, str) else json.dumps(body if body is not None else {})
        self.headers = {"Content-Type": content_type}
        self.url = url

    def json(self):
        return json.loads(self.text)

    def __bool__(self):
        return self.status_code < 400


class FakeClient:
    def __init__(self, responses):
        self.responses = responses
        self.allowed_auth_domains = ["api.example.com"]
        self.allow_state_changing_requests = False
        self.auth_profile_name = "normal_user_1"
        self.authenticated = True

    def request(self, method, url, **kwargs):
        profile = self._profile(kwargs.get("headers") or {})
        key = (url, profile)
        if key in self.responses:
            return self.responses[key]
        return FakeResponse(404, {"error": "not found"}, url=url)

    def _profile(self, headers):
        token = headers.get("Authorization")
        if token == "Bearer user1":
            return "normal_user_1"
        if token == "Bearer user2":
            return "normal_user_2"
        if token == "Bearer admin":
            return "admin_user"
        return "anonymous"


AUTH_PROFILES = {
    "anonymous": {"headers": {}, "cookies": ""},
    "normal_user_1": {"headers": {"Authorization": "Bearer user1"}, "cookies": ""},
    "normal_user_2": {"headers": {"Authorization": "Bearer user2"}, "cookies": ""},
    "admin_user": {"headers": {"Authorization": "Bearer admin"}, "cookies": ""},
}


def run_matrix(endpoint, responses, variables=None):
    rows = []
    findings = scan_authorization_matrix(
        FakeClient(responses),
        "https://api.example.com/api/v1",
        AUTH_PROFILES,
        {"enabled": True, "endpoints": [endpoint], "variables": variables or {}},
        classify_response,
        rows,
    )
    return findings, rows


class AuthorizationMatrixTests(unittest.TestCase):
    def test_expected_statuses_are_safe(self):
        url = "https://api.example.com/api/v1/auth/me"
        endpoint = {
            "path": "/auth/me",
            "method": "GET",
            "expected": {
                "anonymous": [401, 403],
                "normal_user_1": [200],
                "normal_user_2": [200],
                "admin_user": [200],
            },
        }
        responses = {
            (url, "anonymous"): FakeResponse(401, {"error": "unauthorized"}, url=url),
            (url, "normal_user_1"): FakeResponse(200, {"id": "u1", "email": "u1@example.com"}, url=url),
            (url, "normal_user_2"): FakeResponse(200, {"id": "u2", "email": "u2@example.com"}, url=url),
            (url, "admin_user"): FakeResponse(200, {"id": "a1", "email": "admin@example.com"}, url=url),
        }

        findings, rows = run_matrix(endpoint, responses)

        self.assertEqual(findings, [])
        self.assertEqual(rows[0]["finding"], "Safe")

    def test_anonymous_private_json_is_critical_auth_bypass(self):
        url = "https://api.example.com/api/v1/auth/me"
        endpoint = {
            "path": "/auth/me",
            "expected": {"anonymous": [401, 403], "normal_user_1": [200]},
        }
        responses = {
            (url, "anonymous"): FakeResponse(200, {"id": "u1", "email": "u1@example.com"}, url=url),
            (url, "normal_user_1"): FakeResponse(200, {"id": "u1", "email": "u1@example.com"}, url=url),
        }

        findings, rows = run_matrix(endpoint, responses)

        self.assertTrue(any(f.title == "Authentication bypass in authorization matrix" for f in findings))
        self.assertTrue(any(f.severity == "Critical" and f.status == "confirmed" for f in findings))
        self.assertEqual(rows[0]["finding"], "Auth bypass")

    def test_normal_user_admin_json_is_critical_role_bypass(self):
        url = "https://api.example.com/api/v1/admin"
        endpoint = {
            "path": "/admin",
            "expected": {
                "anonymous": [401, 403],
                "normal_user_1": [401, 403],
                "admin_user": [200],
            },
        }
        responses = {
            (url, "anonymous"): FakeResponse(401, {"error": "unauthorized"}, url=url),
            (url, "normal_user_1"): FakeResponse(200, {"id": "u1", "role": "user"}, url=url),
            (url, "admin_user"): FakeResponse(200, {"id": "a1", "role": "admin"}, url=url),
        }

        findings, rows = run_matrix(endpoint, responses)

        self.assertTrue(any("role bypass" in f.title.lower() and f.severity == "Critical" for f in findings))
        self.assertEqual(rows[0]["finding"], "Role bypass")

    def test_cross_user_object_access_is_critical_idor(self):
        url = "https://api.example.com/api/v1/users/u2"
        endpoint = {
            "path": "/users/{normal_user_2_id}",
            "expected": {
                "anonymous": [401, 403],
                "normal_user_1": [401, 403, 404],
                "normal_user_2": [200],
                "admin_user": [200],
            },
        }
        responses = {
            (url, "anonymous"): FakeResponse(401, {"error": "unauthorized"}, url=url),
            (url, "normal_user_1"): FakeResponse(200, {"id": "u2", "email": "u2@example.com"}, url=url),
            (url, "normal_user_2"): FakeResponse(200, {"id": "u2", "email": "u2@example.com"}, url=url),
            (url, "admin_user"): FakeResponse(200, {"id": "u2", "email": "u2@example.com"}, url=url),
        }

        findings, rows = run_matrix(endpoint, responses, {"normal_user_2_id": "u2"})

        self.assertTrue(any("IDOR/BOLA" in f.title and f.severity == "Critical" for f in findings))
        self.assertEqual(rows[0]["finding"], "IDOR/BOLA suspected")

    def test_spa_fallback_is_false_positive_suppressed(self):
        url = "https://api.example.com/api/v1/admin"
        endpoint = {"path": "/admin", "expected": {"normal_user_1": [401, 403]}}
        html = '<html><body><div id="root"></div><script src="/assets/index-vite.js"></script></body></html>'
        responses = {
            (url, "normal_user_1"): FakeResponse(200, html, "text/html", url=url),
        }

        findings, rows = run_matrix(endpoint, responses)

        self.assertTrue(any(f.status == "false_positive_suppressed" for f in findings))
        self.assertEqual(rows[0]["finding"], "False positive suppressed")

    def test_soft_404_is_false_positive_suppressed(self):
        url = "https://api.example.com/api/v1/admin"
        endpoint = {"path": "/admin", "expected": {"normal_user_1": [401, 403]}}
        html = "<html><title>404</title><body>Page not found</body></html>"
        responses = {
            (url, "normal_user_1"): FakeResponse(200, html, "text/html", url=url),
        }

        findings, rows = run_matrix(endpoint, responses)

        self.assertTrue(
            any(f.response_type == "soft_404" and f.status == "false_positive_suppressed" for f in findings)
        )
        self.assertEqual(rows[0]["finding"], "False positive suppressed")

    def test_sensitive_password_hash_is_high_exposure(self):
        url = "https://api.example.com/api/v1/auth/me"
        endpoint = {"path": "/auth/me", "expected": {"normal_user_1": [200]}}
        responses = {
            (url, "normal_user_1"): FakeResponse(200, {"id": "u1", "passwordHash": "hash"}, url=url),
        }

        findings, rows = run_matrix(endpoint, responses)

        self.assertTrue(
            any(f.title == "Sensitive fields exposed in API response" and f.severity == "High" for f in findings)
        )
        self.assertEqual(rows[0]["finding"], "Sensitive exposure")


if __name__ == "__main__":
    unittest.main()
