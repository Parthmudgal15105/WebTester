import json

from core.baseline import is_same_as_homepage, looks_like_soft_404, looks_like_spa_fallback
from core.finding import Finding
from core.reporter import save_json_report
from core.scanner_registry import resolve_active_scanners
from main import SCAN_ENGINE, run_scanner
from scanners.exposed_files import file_content_match, scan_exposed_files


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


def test_passive_profile_excludes_aggressive_scanners():
    selection = resolve_active_scanners(profile="passive", requested="all")

    assert "headers" in selection.active_scanners
    assert "xss" not in selection.active_scanners
    assert "injection" not in selection.active_scanners
    assert selection.blocked_scanners == []


def test_aggressive_profile_requires_permission():
    blocked = resolve_active_scanners(profile="aggressive", requested="all", i_have_permission=False)
    allowed = resolve_active_scanners(profile="aggressive", requested="all", i_have_permission=True)

    assert "xss" in blocked.blocked_scanners
    assert "request_smuggling" in blocked.blocked_scanners
    assert "xss" in allowed.active_scanners
    assert allowed.blocked_scanners == []


def test_soft_404_detection():
    baseline = FakeResponse(
        200,
        "<html><head><title>404 Not Found</title></head><body>Page not found return home</body></html>",
        {"Content-Type": "text/html"},
        BASE + "/missing",
    )
    response = FakeResponse(
        200,
        "<html><head><title>404 Not Found</title></head><body>Page not found return home</body></html>",
        {"Content-Type": "text/html"},
        BASE + "/.env",
    )

    assert looks_like_soft_404(response, baseline)


def test_spa_fallback_detection():
    response = FakeResponse(
        200,
        '<html><body><div id="root"></div><script src="/assets/index-abc.js"></script></body></html>',
        {"Content-Type": "text/html"},
        BASE + "/.git/config",
    )

    assert looks_like_spa_fallback(response)


def test_env_homepage_fallback_is_not_reported_as_exposed_file():
    homepage = FakeResponse(
        200,
        "<html><body><h1>Welcome</h1><p>Normal homepage</p></body></html>",
        {"Content-Type": "text/html"},
        BASE,
    )

    client = FakeClient(lambda method, url, **kwargs: FakeResponse(200, homepage.text, homepage.headers, url))
    findings = scan_exposed_files(client, BASE, ["/.env"], baseline_404=None, homepage_response=homepage)

    assert not any(f.severity in {"Critical", "High"} for f in findings)
    assert is_same_as_homepage(FakeResponse(200, homepage.text, homepage.headers), homepage)


def test_env_requires_sensitive_keyword():
    matched, _ = file_content_match("/.env", "DB_HOST=localhost\nAPP_ENV=production")

    assert matched is False


def test_git_config_verification_requires_git_markers():
    valid = '[core]\n\trepositoryformatversion = 0\n[remote "origin"]\n\turl = https://github.com/example/repo.git'
    invalid = "<html><body>Not a git config</body></html>"

    assert file_content_match("/.git/config", valid)[0] is True
    assert file_content_match("/.git/config", invalid)[0] is False


def test_scanner_failure_isolation_records_operational_error_not_finding():
    def broken():
        raise RuntimeError("boom")

    findings = run_scanner("broken", "Broken Scanner", broken)

    assert findings == []
    assert SCAN_ENGINE.scan_errors[-1].scanner_id == "broken"
    assert SCAN_ENGINE.scan_errors[-1].error_type == "RuntimeError"


def test_json_report_redacts_sensitive_evidence(tmp_path):
    finding = Finding(
        title="Env exposed",
        severity="High",
        category="Exposure",
        description="Test finding",
        evidence="DB_PASSWORD=supersecret\nAuthorization: Bearer abc.def.ghi",
        recommendation="Remove the file.",
        confidence="High",
        status="confirmed",
    )
    report_path = tmp_path / "report.json"

    save_json_report([finding], str(report_path))
    report = json.loads(report_path.read_text(encoding="utf-8"))
    evidence = report["findings"][0]["evidence"]

    assert "supersecret" not in evidence
    assert "abc.def.ghi" not in evidence
    assert "[REDACTED]" in evidence
