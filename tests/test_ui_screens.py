from __future__ import annotations

from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import re

from fastapi.testclient import TestClient
import pytest

from core.api_importer import EndpointSpec
from core.endpoint_inventory import build_endpoint_inventory
from core.finding import Finding
from core.fingerprints import fingerprint_for_report_item
from core.progress_events import PROGRESS_PREFIX, emit_progress_event
from core.reporter import save_json_report
from webtester_ui.app import create_app
from webtester_ui.models import UiScanRequest, UiSettings
from webtester_ui.store import ScanHistoryStore


class FakeWorker:
    def submit(self, _scan_id: str, _request: UiScanRequest) -> None:
        return None

    def cancel(self, _scan_id: str) -> bool:
        return True

    def close(self) -> None:
        return None


def test_reporter_preserves_redacted_endpoint_inventory(tmp_path):
    output = tmp_path / "report.json"
    save_json_report(
        [],
        output,
        scan_metadata={
            "endpoint_inventory": [
                {
                    "endpoint": "https://authorized.example/api/projects?token=secret-value",
                    "source": "fixture.har",
                    "method": "GET",
                    "parameters": ["token"],
                    "response_type": "json_api",
                    "auth_required": True,
                    "tested_scanners": ["authorization_matrix"],
                    "untested_risks": [],
                    "scope": "first_party",
                    "confidence": "high",
                }
            ]
        },
    )

    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["endpoint_inventory"][0]["endpoint"].endswith("token=%5BREDACTED%5D")
    assert "secret-value" not in json.dumps(report)


def test_endpoint_inventory_and_progress_events_are_bounded_and_redacted(monkeypatch):
    finding = Finding(
        title="Fixture endpoint evidence",
        severity="Low",
        category="Fixture",
        description="Fixture",
        evidence="Matched fixture marker",
        recommendation="Keep the fixture bounded.",
        url="https://authorized.example/api/items?token=secret-value",
        scanner="headers",
        response_type="json_api",
        confidence="High",
    )
    inventory = build_endpoint_inventory(
        [
            EndpointSpec(
                method="GET",
                path="/api/items?token=secret-value",
                source="C:/private/fixture.har",
                auth_required=True,
                parameters=["token"],
                host="authorized.example",
            )
        ],
        [],
        [finding],
        ["authorized.example"],
    )
    serialized = json.dumps(inventory)
    assert inventory[0]["source"] == "fixture.har"
    assert inventory[0]["scope"] == "first_party"
    assert inventory[0]["tested_scanners"] == ["headers"]
    assert "secret-value" not in serialized

    monkeypatch.delenv("WEBTESTER_PROGRESS_JSON", raising=False)
    default_output = io.StringIO()
    with redirect_stdout(default_output):
        emit_progress_event("stage", stage="scanning")
    assert default_output.getvalue() == ""

    monkeypatch.setenv("WEBTESTER_PROGRESS_JSON", "1")
    opted_in_output = io.StringIO()
    with redirect_stdout(opted_in_output):
        emit_progress_event("scanner_started", scanner_name="Authorization: Bearer secret-value")
    assert opted_in_output.getvalue().startswith(PROGRESS_PREFIX)
    assert "secret-value" not in opted_in_output.getvalue()


def test_dashboard_and_live_scan_show_canonical_metrics(screen_client):
    client, _store, _scan_id, _fingerprint = screen_client

    dashboard = client.get("/")
    assert dashboard.status_code == 200
    for text in (
        "Finding trends",
        "New findings",
        "Fixed findings",
        "Persistent findings",
        "Total requests",
        "Blocked requests",
        "Current target coverage",
    ):
        assert text in dashboard.text

    live = client.get("/scans/scan-current")
    assert live.status_code == 200
    for text in (
        "Active scanner",
        "Completed scanners",
        "Skipped scanners",
        "Failed scanners",
        "Safe-mode blocks",
        "Elapsed time",
        "Redacted scan log",
    ):
        assert text in live.text


def test_findings_filters_groups_detail_and_suppression_preparation(screen_client):
    client, _store, scan_id, fingerprint = screen_client

    findings = client.get(
        f"/findings?scan_id={scan_id}&severity=High&confidence=High&status=confirmed"
        "&scanner=authorization_matrix&cwe=CWE-639&owasp=A01&host=authorized.example"
        "&endpoint=/api/projects&auth_profile=normal_user_1"
    )
    assert findings.status_code == 200
    assert "Confirmed findings" in findings.text
    assert "Suspected findings" in findings.text
    assert "Manual plans" in findings.text
    assert "2 duplicates grouped" in findings.text
    assert "Possible debug route" not in findings.text

    unfiltered = client.get(f"/findings?scan_id={scan_id}")
    assert "Workflow abuse validation plan" in unfiltered.text
    assert "manual test-plan generator" in unfiltered.text

    detail = client.get(f"/findings/{scan_id}/{fingerprint}")
    assert detail.status_code == 200
    for text in (
        "Why WebTester believes this exists",
        "Why it might be a false positive",
        "Baseline comparison",
        "Verification instructions",
        "Remediation",
        "WSTG mapping",
        "Retest status",
        "Prepare policy suppression",
    ):
        assert text in detail.text
    assert "secret-value" not in detail.text

    token = _csrf_token(detail.text)
    prepared = client.post(
        f"/findings/{scan_id}/{fingerprint}/prepare-suppression",
        data={"csrf_token": token, "reason": "Accepted fixture behavior", "expires": "2099-01-01"},
    )
    assert prepared.status_code == 200
    assert "Suppression prepared" in prepared.text
    assert f"fingerprint={fingerprint}" in prepared.text
    assert "canonical policy engine" in prepared.text


def test_coverage_endpoint_auth_report_and_diagnostics_screens(screen_client):
    client, _store, scan_id, _fingerprint = screen_client

    coverage = client.get(f"/coverage?scan_id={scan_id}")
    assert coverage.status_code == 200
    for text in (
        "Tested",
        "Partially tested",
        "Manual",
        "Skipped",
        "Not configured",
        "Failed",
        "Not applicable",
    ):
        assert text in coverage.text
    assert "No scanner emitted this outcome" in coverage.text

    endpoints = client.get(f"/endpoints?scan_id={scan_id}")
    assert endpoints.status_code == 200
    for text in (
        "/api/projects",
        "fixture.har",
        "authorization_matrix",
        "first party",
        "Authentication/authorization coverage not recorded",
    ):
        assert text in endpoints.text

    auth = client.get(f"/auth-profiles?scan_id={scan_id}")
    assert auth.status_code == 200
    for profile in ("Anonymous", "Normal user 1", "Normal user 2", "Admin"):
        assert profile in auth.text
    assert "Secrets are never displayed" in auth.text
    assert "passed" in auth.text

    reports = client.get("/reports")
    assert reports.status_code == 200
    for text in ("HTML", "JSON", "SARIF", "JUnit", "CSV", "Markdown", "Diff report", "Executive summary"):
        assert text in reports.text

    settings = client.get("/settings")
    assert settings.status_code == 200
    for text in (
        "Tool version",
        "Browser dependency",
        "Optional integrations",
        "Test suite status",
        "Report directory",
        "Transport limits",
        "Failed scanner diagnostics",
        "Not run by the GUI",
    ):
        assert text in settings.text


def test_runtime_store_tracks_typed_scanner_outcomes_without_console_parsing(tmp_path):
    store = ScanHistoryStore(tmp_path / "history.sqlite3")
    request = UiScanRequest(target="https://authorized.example", profile="standard", i_have_permission=True)
    store.create_scan("runtime", request)
    store.mark_running("runtime")
    store.update_runtime(
        "runtime",
        stage="scanning",
        active_scanner="headers",
        request_count=12,
        blocked_request_count=3,
        safe_mode_block_count=1,
    )
    store.record_scanner_outcome(
        "runtime",
        scanner_id="headers",
        scanner_name="Security Headers",
        status="completed",
        finding_count=1,
        request_count=2,
        elapsed_seconds=0.2,
    )

    record = store.get_scan("runtime")
    assert record is not None
    assert record.stage == "scanning"
    assert record.active_scanner == "headers"
    assert record.request_count == 12
    assert record.blocked_request_count == 3
    assert record.safe_mode_block_count == 1
    assert store.scanner_outcomes("runtime")[0].status == "completed"


def _write_screen_report(path: Path) -> str:
    confirmed = Finding(
        title="Project ownership bypass",
        severity="High",
        category="Authorization",
        description="A lower-privileged fixture role received another fixture project's record.",
        evidence="Status: 200\nResponse Type: json_api\nMatched owner mismatch marker",
        recommendation="Enforce object ownership checks on every project lookup.",
        url="https://authorized.example/api/projects?id=secret-value",
        confidence="High",
        status="confirmed",
        response_type="json_api",
        cwe_id="CWE-639",
        owasp_category="A01:2021 Broken Access Control",
        asvs_control="ASVS v5 Access Control",
        scanner="authorization_matrix",
        auth_profile="normal_user_1",
        authenticated=True,
        retest_status="new",
        first_seen="2026-07-12T00:00:00",
        last_seen="2026-07-13T00:00:00",
        verification_steps=["Repeat the bounded GET with the two configured fixture roles."],
        metadata={
            "method": "GET",
            "baseline_comparison": {"similarity": 0.42, "changed": True},
        },
    )
    suspected = Finding(
        title="Possible debug route",
        severity="Medium",
        category="Security Misconfiguration",
        description="A debug-like route returned a distinct response.",
        evidence="Status: 200\nResponse Type: json_api\nDistinct response fingerprint",
        recommendation="Confirm the route is intended and access controlled.",
        url="https://authorized.example/debug",
        confidence="Medium",
        status="suspected",
        scanner="api_discovery",
        manual_verification_required=True,
    )
    manual_plan = Finding(
        title="Workflow abuse validation plan",
        severity="Info",
        category="Business Logic",
        description="Review the configured workflow manually with disposable fixture data.",
        evidence="Manual plan only; no vulnerability was automatically validated.",
        recommendation="Follow the bounded manual validation plan.",
        url="https://authorized.example/workflow",
        confidence="Low",
        status="suspected",
        scanner="business_logic",
        manual_verification_required=True,
    )
    save_json_report(
        [confirmed, confirmed, suspected, manual_plan],
        path,
        scan_metadata={
            "request_statistics": {
                "total_requests": 42,
                "blocked_requests": 3,
                "blocked_state_changing_requests": 1,
            },
            "retest": {"new": 1, "persistent": 1, "fixed": 1, "fixed_fingerprints": ["fixed-one"]},
            "scanner_executions": [
                {
                    "scanner_id": "authorization_matrix",
                    "scanner_name": "Authorization Matrix",
                    "status": "completed",
                    "finding_count": 2,
                    "request_count": 12,
                    "elapsed_seconds": 0.5,
                },
                {
                    "scanner_id": "ai_security",
                    "scanner_name": "AI Security",
                    "status": "completed",
                    "finding_count": 0,
                    "request_count": 1,
                    "elapsed_seconds": 0.1,
                },
                {
                    "scanner_id": "business_logic",
                    "scanner_name": "Business Logic",
                    "status": "completed",
                    "finding_count": 0,
                    "request_count": 0,
                    "elapsed_seconds": 0.1,
                },
                {
                    "scanner_id": "injection",
                    "scanner_name": "Injection",
                    "status": "error",
                    "finding_count": 0,
                    "request_count": 1,
                    "elapsed_seconds": 0.1,
                },
            ],
            "skipped_scanners": [{"scanner_id": "xss", "reason": "browser verification unavailable"}],
            "scan_errors": [
                {
                    "scanner_id": "injection",
                    "scanner_name": "Injection",
                    "error_type": "RuntimeError",
                    "message": "fixture scanner failed without Authorization: Bearer secret-value",
                }
            ],
            "assumptions": [
                {
                    "title": "Review payment workflow",
                    "description": "Manual validation only",
                    "finding_kind": "unverified_hypothesis",
                }
            ],
            "endpoint_inventory": [
                {
                    "endpoint": "https://authorized.example/api/projects",
                    "source": "fixture.har",
                    "method": "GET",
                    "parameters": ["id"],
                    "response_type": "json_api",
                    "auth_required": True,
                    "tested_scanners": ["authorization_matrix"],
                    "untested_risks": ["Authentication/authorization coverage not recorded"],
                    "scope": "first_party",
                    "confidence": "high",
                }
            ],
            "auth_profiles_used": ["anonymous", "normal_user_1"],
            "auth_verification_status": {
                "selected": {"status": "passed"},
                "profiles": {
                    "anonymous": {"status": "skipped", "reason": "anonymous profile"},
                    "normal_user_1": {"status": "passed"},
                },
            },
            "credentials_redacted": True,
            "transport_limits": {
                "global_request_limit": 500,
                "per_host_request_limit": 400,
                "per_endpoint_request_limit": 25,
                "concurrency_limit": 4,
                "max_response_bytes": 2_000_000,
            },
        },
    )
    report = json.loads(path.read_text(encoding="utf-8"))
    return fingerprint_for_report_item(report["findings"][0])


def _csrf_token(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match
    return match.group(1)


@pytest.fixture
def screen_client(tmp_path):
    settings = UiSettings(data_dir=tmp_path / "data", working_dir=tmp_path)
    store = ScanHistoryStore(settings.database_path)
    request = UiScanRequest(target="https://authorized.example", profile="standard", i_have_permission=True)
    scan_id = "scan-fixture"
    store.create_scan(scan_id, request)
    reports = settings.scans_dir / scan_id / "reports"
    reports.mkdir(parents=True)
    fingerprint = _write_screen_report(reports / "report.json")
    (reports / "report.html").write_text("<html><body>redacted report</body></html>", encoding="utf-8")
    store.mark_finished(scan_id, state="completed", exit_code=0, report_path=str(reports / "report.json"))

    current = UiScanRequest(target="https://current.authorized.example", profile="full", i_have_permission=True)
    store.create_scan("scan-current", current)
    store.mark_running("scan-current")
    store.update_runtime(
        "scan-current",
        stage="scanning",
        active_scanner="headers",
        request_count=8,
        blocked_request_count=2,
        safe_mode_block_count=1,
    )
    store.record_scanner_outcome(
        "scan-current",
        scanner_id="https",
        scanner_name="HTTPS & TLS",
        status="completed",
        finding_count=0,
        request_count=1,
        elapsed_seconds=0.1,
    )

    app = create_app(settings, store=store, worker=FakeWorker())
    with TestClient(app, base_url="http://127.0.0.1") as client:
        yield client, store, scan_id, fingerprint
