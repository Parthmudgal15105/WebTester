import json
import unittest

from scanners.api_discovery import scan_api_discovery
from scanners.auth import scan_auth
from scanners.error_leakage import scan_error_leakage
from scanners.exposed_files import scan_exposed_files
from scanners.open_redirect import scan_open_redirect
from scanners.ssti_check import scan_ssti


BASE = "https://example.com"


class FakeResponse:
    def __init__(self, status_code=200, text="", headers=None, url=BASE):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}
        self.url = url

    def json(self):
        return json.loads(self.text)


class FakeClient:
    def __init__(self, handler):
        self.handler = handler

    def request(self, method, url, **kwargs):
        return self.handler(method, url, **kwargs)


class ReliabilityRegressionTests(unittest.TestCase):
    def test_react_app_shell_api_path_is_not_auth_bypass(self):
        html = '<html><body><div id="root"></div><script src="/assets/index-vite.js"></script></body></html>'
        client = FakeClient(lambda method, url, **kwargs: FakeResponse(200, html, {"Content-Type": "text/html"}, url))

        findings = scan_auth(client, BASE, ["/api/v1/auth/me"])

        self.assertTrue(findings)
        self.assertTrue(all(f.severity != "Critical" for f in findings))
        self.assertEqual(findings[0].status, "false_positive_suppressed")
        self.assertEqual(findings[0].response_type, "spa_fallback")

    def test_custom_404_for_env_is_not_critical(self):
        html = "<html><head><title>404 Not Found</title></head><body>Oops page not found return home</body></html>"
        baseline = FakeResponse(200, html, {"Content-Type": "text/html"}, BASE + "/missing")
        client = FakeClient(lambda method, url, **kwargs: FakeResponse(200, html, {"Content-Type": "text/html"}, url))

        findings = scan_exposed_files(client, BASE, ["/.env"], baseline)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].title, "Soft 404 behavior detected on missing paths")
        self.assertEqual(findings[0].severity, "Info")

    def test_json_user_profile_without_auth_is_critical(self):
        body = json.dumps({"id": 1, "email": "user@example.com", "profile": {"role": "user"}})
        client = FakeClient(
            lambda method, url, **kwargs: FakeResponse(200, body, {"Content-Type": "application/json"}, url)
        )

        findings = scan_auth(client, BASE, ["/api/v1/user/profile"])

        self.assertTrue(any(f.severity == "Critical" and f.status == "confirmed" for f in findings))

    def test_401_invalid_token_is_safe(self):
        body = json.dumps({"error": "invalid token"})
        client = FakeClient(
            lambda method, url, **kwargs: FakeResponse(401, body, {"Content-Type": "application/json"}, url)
        )

        findings = scan_auth(client, BASE, ["/api/v1/user/profile"])

        self.assertEqual(findings, [])

    def test_openapi_html_fallback_not_exposed_docs(self):
        html = '<html><body><div id="root"></div><script src="/assets/index-vite.js"></script></body></html>'
        client = FakeClient(lambda method, url, **kwargs: FakeResponse(200, html, {"Content-Type": "text/html"}, url))

        findings = scan_api_discovery(client, BASE, [], None)

        self.assertEqual(findings, [])

    def test_valid_openapi_json_is_medium(self):
        def handler(method, url, **kwargs):
            if url.endswith("/openapi.json"):
                return FakeResponse(
                    200, json.dumps({"openapi": "3.0.0", "paths": {}}), {"Content-Type": "application/json"}, url
                )
            return FakeResponse(404, "not found", {"Content-Type": "text/plain"}, url)

        findings = scan_api_discovery(FakeClient(handler), BASE, [], None)

        self.assertTrue(any(f.severity == "Medium" and "openapi" in f.evidence.lower() for f in findings))

    def test_open_redirect_requires_external_location_header(self):
        def external_handler(method, url, **kwargs):
            if "/login?" in url:
                return FakeResponse(302, "", {"Location": "https://evil-attacker-site.com/phish"}, url)
            return FakeResponse(200, "", {}, url)

        def reflected_only_handler(method, url, **kwargs):
            return FakeResponse(200, "https://evil-attacker-site.com/phish", {"Content-Type": "text/html"}, url)

        self.assertTrue(scan_open_redirect(FakeClient(external_handler), BASE, ["next"]))
        self.assertEqual(scan_open_redirect(FakeClient(reflected_only_handler), BASE, ["next"]), [])

    def test_ssti_generic_49_is_not_confirmed(self):
        def handler(method, url, **kwargs):
            if "{{7%2A7}}" in url or "%7B%7B7%2A7%7D%7D" in url:
                return FakeResponse(200, "result 49", {"Content-Type": "text/html"}, url)
            return FakeResponse(200, "normal page", {"Content-Type": "text/html"}, url)

        findings = scan_ssti(FakeClient(handler), BASE, ["/search"])

        self.assertTrue(findings)
        self.assertTrue(all(f.severity != "Critical" for f in findings))
        self.assertEqual(findings[0].status, "suspected")

    def test_error_leakage_requires_technical_pattern(self):
        generic = FakeClient(
            lambda method, url, **kwargs: FakeResponse(
                200, "<html>404 New Relic</html>", {"Content-Type": "text/html"}, url
            )
        )
        self.assertEqual(scan_error_leakage(generic, BASE, ["/api/search"]), [])

        stack = FakeClient(
            lambda method, url, **kwargs: FakeResponse(
                500, "TypeError: bad\n    at app (/app/src/server.js:10:2)", {"Content-Type": "text/plain"}, url
            )
        )
        findings = scan_error_leakage(stack, BASE, ["/api/search"])
        self.assertTrue(any(f.status == "confirmed" for f in findings))

    def test_package_json_requires_valid_package_fields(self):
        invalid = FakeClient(
            lambda method, url, **kwargs: FakeResponse(
                200, "<html>not package</html>", {"Content-Type": "text/html"}, url
            )
        )
        self.assertEqual(scan_exposed_files(invalid, BASE, ["/package.json"], None), [])

        valid_body = json.dumps(
            {
                "name": "app",
                "version": "1.0.0",
                "scripts": {"build": "vite build"},
                "dependencies": {"vite": "^5.0.0"},
            }
        )
        valid = FakeClient(
            lambda method, url, **kwargs: FakeResponse(200, valid_body, {"Content-Type": "application/json"}, url)
        )
        findings = scan_exposed_files(valid, BASE, ["/package.json"], None)
        self.assertTrue(any(f.severity == "Low" for f in findings))


if __name__ == "__main__":
    unittest.main()
