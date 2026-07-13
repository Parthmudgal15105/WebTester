import json

from core.api_importer import endpoint_paths, import_api_specs
from core.reporter import save_sarif_report
from core.response_diff import compare_response_matrix, sensitive_json_key_paths
from core.scanner_registry import resolve_active_scanners
from core.finding import Finding
from scanners.cors import scan_cors
from scanners.mass_assignment import scan_mass_assignment
from scanners.sensitive_api_response import scan_sensitive_api_responses


BASE = "https://api.example.com"


class FakeResponse:
    def __init__(self, status_code=200, text="", headers=None, url=BASE):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}
        self.url = url

    def json(self):
        return json.loads(self.text)


class FakeClient:
    def __init__(self, handler, allow_state_changing_requests=False, auth_headers=None, auth_cookies=None):
        self.handler = handler
        self.allow_state_changing_requests = allow_state_changing_requests
        self.auth_headers = auth_headers or {}
        self.auth_cookies = auth_cookies or {}
        self.auth_profile_name = "normal_user_1"
        self.authenticated = bool(self.auth_headers or self.auth_cookies)

    def request(self, method, url, **kwargs):
        if method.upper() in {"POST", "PUT", "PATCH", "DELETE"} and not self.allow_state_changing_requests:
            return None
        return self.handler(method, url, **kwargs)


def test_sensitive_json_keys_are_recursive_and_not_text_based():
    data = {"user": {"passwordHash": "x", "tokens": [{"refreshToken": "r"}]}, "safe": "password"}
    sensitive = sensitive_json_key_paths(data)

    assert "user.passwordHash" in sensitive
    assert "user.tokens.refreshToken" in sensitive
    assert "safe" not in sensitive


def test_sensitive_api_response_scanner_confirms_json_only():
    body = json.dumps({"id": 1, "security": {"resetToken": "secret"}})
    client = FakeClient(
        lambda method, url, **kwargs: FakeResponse(200, body, {"Content-Type": "application/json"}, url)
    )

    findings = scan_sensitive_api_responses(client, BASE, ["/me"])

    assert len(findings) == 1
    assert findings[0].severity == "Critical"
    assert findings[0].status == "confirmed"


def test_openapi_import_discovers_methods_and_paths(tmp_path):
    spec = {
        "openapi": "3.0.0",
        "paths": {
            "/users/{id}": {
                "get": {"parameters": [{"name": "id", "in": "path"}]},
                "patch": {"security": [{"bearerAuth": []}], "requestBody": {"content": {}}},
            }
        },
    }
    path = tmp_path / "openapi.json"
    path.write_text(json.dumps(spec), encoding="utf-8")

    endpoints = import_api_specs([str(path)])

    assert endpoint_paths(endpoints, methods={"GET"}) == ["/users/{id}"]
    assert {endpoint.method for endpoint in endpoints} == {"GET", "PATCH"}


def test_response_diff_flags_anonymous_private_json():
    anon = FakeResponse(200, json.dumps({"id": 1, "email": "a@example.com"}), {"Content-Type": "application/json"})
    normal = FakeResponse(401, json.dumps({"error": "unauthorized"}), {"Content-Type": "application/json"})

    diff = compare_response_matrix({"anonymous": anon, "normal_user_1": normal})

    assert diff["anonymous_json_private_data"] is True
    assert diff["profiles_with_200_json"] == ["anonymous"]


def test_cors_critical_requires_sensitive_json_data():
    headers = {
        "Access-Control-Allow-Origin": "https://evil-attacker-site.com",
        "Access-Control-Allow-Credentials": "true",
        "Content-Type": "application/json",
    }
    body = json.dumps({"ok": True})
    client = FakeClient(lambda method, url, **kwargs: FakeResponse(200, body, headers, url))

    findings = scan_cors(client, BASE)

    credentialed = [finding for finding in findings if finding.title == "CORS with credentials for arbitrary origin"][0]
    assert credentialed.severity == "High"
    assert credentialed.status == "suspected"


def test_cors_critical_when_sensitive_json_data_is_returned():
    headers = {
        "Access-Control-Allow-Origin": "https://evil-attacker-site.com",
        "Access-Control-Allow-Credentials": "true",
        "Content-Type": "application/json",
    }
    body = json.dumps({"id": 1, "email": "a@example.com"})
    client = FakeClient(lambda method, url, **kwargs: FakeResponse(200, body, headers, url))

    findings = scan_cors(client, BASE)

    credentialed = [finding for finding in findings if finding.title == "CORS with credentials for arbitrary origin"][0]
    assert credentialed.severity == "Critical"
    assert credentialed.status == "confirmed"


def test_mass_assignment_skips_without_state_change_permission():
    client = FakeClient(
        lambda method, url, **kwargs: FakeResponse(200, "{}", {"Content-Type": "application/json"}, url)
    )

    findings = scan_mass_assignment(client, BASE, ["/me"])

    assert findings[0].status == "informational"
    assert "skipped" in findings[0].title.lower()


def test_new_standard_profile_includes_safe_industry_scanners():
    selection = resolve_active_scanners(profile="standard", requested="all")

    assert "sensitive_api_response" in selection.active_scanners
    assert "response_diff" in selection.active_scanners
    assert "mass_assignment" not in selection.active_scanners
    assert selection.blocked_scanners == []


def test_sarif_export_redacts_and_writes_rules(tmp_path):
    finding = Finding(
        title="Sensitive token returned",
        severity="High",
        category="API Security",
        description="Token returned.",
        evidence="Authorization: Bearer secret-token",
        recommendation="Remove it.",
        cwe_id="CWE-200",
        status="confirmed",
        confidence="High",
    )
    output = tmp_path / "report.sarif"

    save_sarif_report([finding], str(output))
    data = json.loads(output.read_text(encoding="utf-8"))

    assert data["version"] == "2.1.0"
    assert "[REDACTED]" in data["runs"][0]["results"][0]["message"]["text"]
