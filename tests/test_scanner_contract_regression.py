from __future__ import annotations

import hashlib
import inspect
import json
import socket
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

import pytest
from requests.structures import CaseInsensitiveDict

from core.response_classifier import classify_response
from core.scanner_contracts import SCANNER_CONTRACTS
from core.scanner_registry import DEFAULT_SCAN_PROFILES, SCANNER_METADATA


P0_SCANNER_SOURCE_HASH = "b09497c77055c9f54a51327ae8b9f6d96bba16dfd07e4bb5d00bc2dc434802a4"
FORMATTED_SCANNER_SOURCE_HASH = "7c7dcc0a966fd5d7c0b2618faeb20bf2815e466c8863590348e11b2593ca28ce"
BASELINE_REGISTRY_HASH = "6d6064abb0fbaf7d1f31cfe5dfdce8a5aca53dd37a489a88b6de17c1e0bd9020"
BASELINE_BEHAVIOR_HASH = "b28415a202f6b69000166ef4f8fbaf30d1c7d05b728779f20a34093c3b562c73"
BASELINE_PROFILE_HASHES = {
    "passive": "ee133e76f9b9902c3eca19ed701f7be82504312a94c401ab56efe2e86e24e8ed",
    "standard": "99a9574643061dbaaad7791099725cf7272df919ee8130c5206142bc0c02b7ff",
    "aggressive": "2c8fced9a545be6d19384519c38f42863de51b7ee9802ad2feda0be79203004c",
    "full": "2c8fced9a545be6d19384519c38f42863de51b7ee9802ad2feda0be79203004c",
}


class FixtureResponse:
    def __init__(self, status_code=200, text="", headers=None, url="http://fixture.test/"):
        self.status_code = status_code
        self.text = text
        self.content = text.encode("utf-8")
        self.headers = CaseInsensitiveDict(headers or {})
        self.url = url
        self.history = []
        self.ok = status_code < 400

    def json(self):
        return json.loads(self.text)


class DeterministicScannerClient:
    def __init__(self, vulnerable: bool):
        self.vulnerable = vulnerable
        self.requests = []
        self.allow_state_changing_requests = True
        self.auth_headers = {"Authorization": "Bearer fixture"} if vulnerable else {}
        self.auth_cookies = {"session": "fixture"} if vulnerable else {}
        self.auth_profile_name = "normal_user_1" if vulnerable else "anonymous"
        self.authenticated = vulnerable
        self.allowed_auth_domains = ["fixture.test"]

    def request(self, method, url, **kwargs):
        method = method.upper()
        self.requests.append((method, url, kwargs))
        if not self.vulnerable:
            return FixtureResponse(404, "not found", {"Content-Type": "text/plain"}, url)
        return self._vulnerable_response(method, url, kwargs)

    def _vulnerable_response(self, method, url, kwargs):
        parsed = urlparse(url)
        path = parsed.path.lower()
        decoded_url = unquote(url).lower()
        headers = {
            "Content-Type": "text/html",
            "Server": "nginx/1.4.0",
            "Set-Cookie": "session=fixture",
        }
        body = (
            '<html><title>Admin Dashboard</title><div id="root"></div>'
            '<script src="/app.js"></script><a href="http://insecure.example/a.js">x</a>'
            "WordPress 4.7.1 Grafana Axis2 pretalx Telerik Report Server "
            "ws://fixture.test/socket eval( innerHTML document.write("
            "</html>"
        )
        if method == "OPTIONS":
            headers["Allow"] = "GET, HEAD, OPTIONS, PUT, PATCH, DELETE, TRACE"
        if path == "/.env":
            return FixtureResponse(
                200, "APP_ENV=production\nDB_PASSWORD=fixture-secret", {"Content-Type": "text/plain"}, url
            )
        if path == "/.git/config":
            return FixtureResponse(
                200, '[core]\nrepositoryformatversion = 0\n[remote "origin"]', {"Content-Type": "text/plain"}, url
            )
        if path.endswith(".map"):
            return FixtureResponse(
                200, '{"version":3,"sources":["src/app.js"]}', {"Content-Type": "application/json"}, url
            )
        if path == "/app.js":
            return FixtureResponse(
                200,
                'const apiKey="AKIAABCDEFGHIJKLMNOP"; //# sourceMappingURL=app.js.map',
                {"Content-Type": "application/javascript"},
                url,
            )
        if "openapi" in path:
            return FixtureResponse(
                200, '{"openapi":"3.0.0","paths":{"/admin":{"get":{}}}}', {"Content-Type": "application/json"}, url
            )
        if "graphql" in path and method == "POST":
            return FixtureResponse(
                200, '{"data":{"__schema":{"types":[{"name":"Query"}]}}}', {"Content-Type": "application/json"}, url
            )
        if "wp-json/wp/v2/users" in path:
            return FixtureResponse(
                200, '[{"id":1,"slug":"admin","email":"admin@fixture.test"}]', {"Content-Type": "application/json"}, url
            )
        if "wp-json" in path:
            return FixtureResponse(
                200, '{"name":"WordPress","generator":"WordPress 4.7.1"}', {"Content-Type": "application/json"}, url
            )
        if "readme" in path:
            return FixtureResponse(
                200, "WordPress\nVersion 4.7.1\nStable tag: 4.7.1", {"Content-Type": "text/plain"}, url
            )
        if "xmlrpc" in path:
            return FixtureResponse(
                200, "<methodResponse><array><string>system.listMethods</string>", {"Content-Type": "text/xml"}, url
            )
        if "security.txt" in path:
            return FixtureResponse(200, "Expires: 2030-01-01", {"Content-Type": "text/plain"}, url)
        if any(item in path for item in ("actuator", "config")):
            return FixtureResponse(
                200,
                '{"propertySources":[{"name":"system","source":{"password":"redacted"}}]}',
                {"Content-Type": "application/json"},
                url,
            )
        if any(item in path for item in ("backup", "dump.sql")):
            return FixtureResponse(
                200, "CREATE TABLE users; INSERT INTO users VALUES (1);", {"Content-Type": "application/sql"}, url
            )
        if kwargs.get("headers", {}).get("Host"):
            body += " " + kwargs["headers"]["Host"]
        if kwargs.get("headers", {}).get("X-Forwarded-Host"):
            body += " " + kwargs["headers"]["X-Forwarded-Host"]
        if "webtester-xss" in decoded_url or "webtester-crlf" in decoded_url:
            body += " " + decoded_url
            headers["X-WebTester-Injected"] = "true"
        if any(marker in decoded_url for marker in ("union", "%27", "'", "../../", "etc/passwd")):
            body += " root:x:0:0:root:/root:/bin/bash SQL syntax error mysql_fetch"
        if method in {"POST", "PATCH", "PUT", "DELETE"}:
            return FixtureResponse(
                200,
                '{"id":1,"email":"private@fixture.test","role":"admin","stack":"Traceback at fixture.py:1"}',
                {"Content-Type": "application/json", **headers},
                url,
            )
        if parsed.query and parse_qs(parsed.query):
            body += " " + decoded_url
        return FixtureResponse(200, body, headers, url)


def _sha(value) -> str:
    return hashlib.sha256(json.dumps(value, separators=(",", ":")).encode()).hexdigest()


def _source_hash() -> str:
    digest = hashlib.sha256()
    for path in sorted(Path("scanners").glob("*.py")):
        digest.update(path.as_posix().encode())
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def test_every_pre_refactor_scanner_has_a_loadable_contract():
    assert set(SCANNER_CONTRACTS) == set(SCANNER_METADATA)
    assert _sha(list(SCANNER_METADATA)) == BASELINE_REGISTRY_HASH
    assert _source_hash() == FORMATTED_SCANNER_SOURCE_HASH
    for scanner_id, contract in SCANNER_CONTRACTS.items():
        assert callable(contract.load_callable()), scanner_id
        assert contract.scanner_id == scanner_id
        assert contract.allowed_methods <= {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}
        assert contract.behavior in {"active", "hybrid", "test_plan"}


def test_profile_membership_is_byte_for_byte_compatible_with_pre_refactor_snapshot():
    assert {name: _sha(values) for name, values in DEFAULT_SCAN_PROFILES.items()} == BASELINE_PROFILE_HASHES


def test_safe_and_vulnerable_behavior_matches_pre_refactor_snapshot(tmp_path, monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_args, **_kwargs: [(2, 1, 6, "", ("93.184.216.34", 0))])
    behavior = {}
    for scanner_id in sorted(SCANNER_CONTRACTS):
        signatures = []
        for vulnerable in (False, True):
            client = DeterministicScannerClient(vulnerable)
            findings = _invoke(scanner_id, client, vulnerable, tmp_path)
            signatures.append(
                {
                    "count": len(findings),
                    "titles": sorted(str(item.title) for item in findings),
                    "methods": sorted({item[0] for item in client.requests}),
                }
            )
        behavior[scanner_id] = signatures
    encoded = json.dumps(behavior, sort_keys=True, separators=(",", ":")).encode()
    assert hashlib.sha256(encoded).hexdigest() == BASELINE_BEHAVIOR_HASH


@pytest.mark.parametrize("scanner_id", sorted(SCANNER_CONTRACTS))
def test_every_scanner_runs_against_deterministic_safe_and_vulnerable_fixtures(scanner_id, tmp_path, monkeypatch):
    if scanner_id == "subdomain":
        monkeypatch.setattr(socket, "getaddrinfo", lambda *_args, **_kwargs: [(2, 1, 6, "", ("93.184.216.34", 0))])
    signatures = []
    for vulnerable in (False, True):
        client = DeterministicScannerClient(vulnerable)
        findings = _invoke(scanner_id, client, vulnerable, tmp_path)
        signatures.append(
            {
                "count": len(findings),
                "titles": sorted(str(item.title) for item in findings),
                "methods": sorted({item[0] for item in client.requests}),
            }
        )
        contract = SCANNER_CONTRACTS[scanner_id]
        assert set(signatures[-1]["methods"]) <= contract.allowed_methods, scanner_id
        assert all(hasattr(item, "evidence") and hasattr(item, "status") for item in findings), scanner_id
    assert len(signatures) == 2


def _invoke(scanner_id, client, vulnerable, tmp_path):
    contract = SCANNER_CONTRACTS[scanner_id]
    function = contract.load_callable()
    code_path = tmp_path / scanner_id
    code_path.mkdir(exist_ok=True)
    (code_path / "app.js").write_text(
        'const password="fixture-secret"; localStorage.setItem("token", password);'
        if vulnerable
        else "const ok = true;",
        encoding="utf-8",
    )
    values = {
        "client": client,
        "client_by_profile": {
            "anonymous": DeterministicScannerClient(False),
            "normal_user_1": DeterministicScannerClient(vulnerable),
            "normal_user_2": DeterministicScannerClient(vulnerable),
            "admin_user": DeterministicScannerClient(vulnerable),
        },
        "base_url": "http://fixture.test",
        "api_base_url": "http://fixture.test",
        "frontend_url": "http://fixture.test",
        "website_url": "http://fixture.test",
        "token": "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIiwiZXhwIjo0MTAyNDQ0ODAwfQ.",
        "paths": ["/.env", "/.git/config", "/graphql"],
        "pages": ["/search"],
        "endpoints": ["/vulnerable?url=http://fixture.test", "/graphql"],
        "protected_endpoints": ["/vulnerable"],
        "redirect_params": ["next"],
        "risky_methods": ["PUT", "PATCH", "DELETE", "TRACE"],
        "auth_profiles": {
            "anonymous": {"headers": {}, "cookies": {}},
            "normal_user_1": {"headers": {"Authorization": "Bearer fixture"}, "cookies": {}},
            "normal_user_2": {"headers": {"Authorization": "Bearer fixture2"}, "cookies": {}},
            "admin_user": {"headers": {"Authorization": "Bearer admin"}, "cookies": {}},
        },
        "matrix_config": {
            "enabled": True,
            "endpoints": [{"path": "/vulnerable", "method": "GET", "expected": {}}],
            "variables": {},
        },
        "classify_response_func": classify_response,
        "enabled_templates": ["coupon reuse"],
        "enabled": vulnerable,
        "scenarios": ["double booking"],
        "discovered_targets": [],
        "imported_endpoints": [],
        "documented_paths": [],
        "configured_rooms": ["owned-room"],
        "payload": {"webtester_marker": "fixture"},
        "upload_endpoints": ["/upload"] if vulnerable else [],
        "verify_endpoint": "/vulnerable",
        "code_path": str(code_path),
        "cfg": {"run_tools": False, "include_tools": []},
        "vulnerable_versions": ["4.7.1"],
        "rate_limit_attempts": 2,
        "safe_delay_seconds": 0,
        "max_requests_per_endpoint": 2,
        "max_js_files": 2,
        "max_discovered_targets": 3,
    }
    kwargs = {}
    for name, parameter in inspect.signature(function).parameters.items():
        if name in values:
            kwargs[name] = values[name]
        elif parameter.default is inspect.Parameter.empty and parameter.kind not in {
            inspect.Parameter.VAR_POSITIONAL,
            inspect.Parameter.VAR_KEYWORD,
        }:
            raise AssertionError(f"No deterministic fixture value for {scanner_id}.{name}")
    result = function(**kwargs)
    if scanner_id == "backend_discovery":
        _targets, findings = result
        return list(findings or [])
    return list(result or [])
