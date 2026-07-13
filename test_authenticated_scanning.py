import json
import unittest

from core.auth import (
    mask_secret,
    parse_cookie_string,
    parse_multiple_headers,
    verify_authentication,
)
from core.http_client import HttpClient


def public_resolver(_host, port, **_kwargs):
    return [(2, 1, 6, "", ("93.184.216.34", port))]


class FakeResponse:
    def __init__(self, status_code=200, text="", headers=None, url="https://api.example.com/me"):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}
        self.url = url

    def json(self):
        return json.loads(self.text)


class AuthenticatedScanningTests(unittest.TestCase):
    def test_parse_cookie_string_correctly(self):
        self.assertEqual(
            parse_cookie_string("session=abc123; theme=light; csrftoken=xyz"),
            {"session": "abc123", "theme": "light", "csrftoken": "xyz"},
        )

    def test_parse_repeated_auth_headers_correctly(self):
        headers = parse_multiple_headers(
            [
                "Authorization: Bearer one",
                "X-CSRF-Token: token",
                "Authorization: Bearer two",
            ]
        )
        self.assertEqual(headers["Authorization"], "Bearer two")
        self.assertEqual(headers["X-CSRF-Token"], "token")

    def test_masks_secrets_correctly(self):
        masked = mask_secret("Bearer very-secret-token")
        self.assertNotIn("very-secret-token", masked)
        self.assertTrue(masked.startswith("Be..."))

    def test_does_not_send_auth_to_external_domain(self):
        seen = []
        client = HttpClient(
            delay_seconds=0,
            auth_headers={"Authorization": "Bearer secret"},
            auth_cookies={"session": "secret"},
            allowed_auth_domains=["api.example.com"],
            auth_profile_name="normal_user",
            resolver=public_resolver,
        )

        def fake_request(**kwargs):
            seen.append(kwargs)
            return FakeResponse(url=kwargs["url"])

        client.session.request = fake_request
        client.request("GET", "https://evil.example.net/profile")

        self.assertNotIn("Authorization", seen[0].get("headers") or {})
        self.assertFalse(seen[0].get("cookies"))

    def test_auth_verification_passes_with_valid_mock_token(self):
        client = HttpClient(
            delay_seconds=0,
            auth_headers={"Authorization": "Bearer valid"},
            allowed_auth_domains=["api.example.com"],
            auth_profile_name="normal_user",
            resolver=public_resolver,
        )

        def fake_request(**kwargs):
            auth = (kwargs.get("headers") or {}).get("Authorization")
            if auth == "Bearer valid":
                return FakeResponse(
                    200,
                    json.dumps({"id": 1, "email": "u@example.com"}),
                    {"Content-Type": "application/json"},
                    kwargs["url"],
                )
            return FakeResponse(
                401, json.dumps({"error": "invalid token"}), {"Content-Type": "application/json"}, kwargs["url"]
            )

        client.session.request = fake_request
        result = verify_authentication(client, "https://api.example.com", "/me", 200, ["id", "email"])
        self.assertEqual(result["status"], "passed")

    def test_auth_verification_fails_with_invalid_token(self):
        client = HttpClient(
            delay_seconds=0,
            auth_headers={"Authorization": "Bearer invalid"},
            allowed_auth_domains=["api.example.com"],
            auth_profile_name="normal_user",
            resolver=public_resolver,
        )
        client.session.request = lambda **kwargs: FakeResponse(
            401,
            json.dumps({"error": "invalid token"}),
            {"Content-Type": "application/json"},
            kwargs["url"],
        )

        result = verify_authentication(client, "https://api.example.com", "/me", 200, ["id"])
        self.assertEqual(result["status"], "failed")

    def test_200_react_spa_fallback_is_not_auth_success(self):
        html = '<html><body><div id="root"></div><script src="/assets/index-vite.js"></script></body></html>'
        client = HttpClient(
            delay_seconds=0,
            auth_headers={"Authorization": "Bearer valid"},
            allowed_auth_domains=["api.example.com"],
            auth_profile_name="normal_user",
            resolver=public_resolver,
        )
        client.session.request = lambda **kwargs: FakeResponse(200, html, {"Content-Type": "text/html"}, kwargs["url"])

        result = verify_authentication(client, "https://api.example.com", "/me", 200, ["id"])
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["response_type"], "spa_fallback")

    def test_200_json_profile_is_auth_success(self):
        client = HttpClient(
            delay_seconds=0,
            auth_headers={"Authorization": "Bearer valid"},
            allowed_auth_domains=["api.example.com"],
            auth_profile_name="normal_user",
            resolver=public_resolver,
        )
        client.session.request = lambda **kwargs: FakeResponse(
            200,
            json.dumps({"profile": {"id": 1}, "email": "u@example.com"}),
            {"Content-Type": "application/json"},
            kwargs["url"],
        )

        result = verify_authentication(client, "https://api.example.com", "/me", 200, ["profile.id", "email"])
        self.assertEqual(result["status"], "passed")

    def test_safe_mode_blocks_post_put_delete(self):
        client = HttpClient(delay_seconds=0, safe_mode=True, allow_state_changing_requests=False)
        called = []
        client.session.request = lambda **kwargs: called.append(kwargs) or FakeResponse(url=kwargs["url"])

        self.assertIsNone(client.request("POST", "https://api.example.com/items"))
        self.assertIsNone(client.request("PUT", "https://api.example.com/items/1"))
        self.assertIsNone(client.request("DELETE", "https://api.example.com/items/1"))
        self.assertEqual(called, [])
        self.assertEqual(client.get_stats()["blocked_state_changing_requests"], 3)


if __name__ == "__main__":
    unittest.main()
