from __future__ import annotations

import json
from pathlib import Path
import re
import time

import pytest
from fastapi.testclient import TestClient

from webtester_ui.app import create_app
from webtester_ui.models import UiImportFile, UiScanRequest, UiSettings
from webtester_ui.planning import (
    CONFIRMATION_PHRASE,
    PlanValidationError,
    build_advanced_plan,
    build_simple_plan,
)
from webtester_ui.store import ScanHistoryStore
from webtester_ui.worker import CanonicalScanWorker


class MultiForm(dict):
    def getlist(self, name: str):
        value = self.get(name, [])
        return value if isinstance(value, list) else [value]


class FakeWorker:
    def __init__(self):
        self.submissions: list[tuple[str, UiScanRequest]] = []

    def submit(self, scan_id: str, request: UiScanRequest) -> None:
        self.submissions.append((scan_id, request))

    def cancel(self, _scan_id: str) -> bool:
        return True

    def close(self) -> None:
        return None


def test_simple_mode_derives_scope_and_excludes_import_discovered_third_party():
    collection = {
        "item": [
            {"request": {"url": "https://api.authorized.example/v1/projects"}},
            {"request": {"url": "https://analytics.third-party.example/collect"}},
        ]
    }
    form = MultiForm(
        target="https://app.authorized.example",
        scan_type="standard",
        i_have_permission="on",
        separate_api_host="on",
        api_base_url="https://api.authorized.example",
        has_api_spec="on",
    )
    imports = (UiImportFile("collection.json", json.dumps(collection).encode()),)

    plan = build_simple_plan(form, imports, environment={})

    assert plan.preview.scanned_hosts == ("app.authorized.example", "api.authorized.example")
    assert plan.preview.excluded_discovered_hosts == ("analytics.third-party.example",)
    assert plan.preview.authentication_hosts == ()
    assert plan.preview.maximum_requests == 500
    assert set(plan.preview.allowed_methods) <= {"GET", "HEAD", "OPTIONS"}
    assert plan.preview.state_changing_requests is False
    assert plan.request.generated_config["scanner"]["allowed_state_changing_methods"] == ["PATCH", "POST", "PUT"]
    assert "payment" in plan.request.generated_config["scanner"]["blocked_state_changing_path_keywords"]
    assert "delete" in plan.request.generated_config["scanner"]["blocked_state_changing_path_keywords"]


def test_simple_login_requires_environment_backed_test_credential():
    with pytest.raises(PlanValidationError) as exc:
        build_simple_plan(
            MultiForm(
                target="https://authorized.example",
                scan_type="quick",
                login_required="on",
                i_have_permission="on",
            ),
            environment={},
        )
    assert "no test-account credential is configured" in str(exc.value)


def test_full_authorized_plan_requires_typed_confirmation_and_excludes_delete():
    plan = build_simple_plan(
        MultiForm(
            target="https://authorized.example",
            scan_type="full_authorized",
            i_have_permission="on",
        ),
        environment={},
    )
    assert plan.requires_typed_confirmation is True
    assert plan.confirmation_phrase == CONFIRMATION_PHRASE
    assert {"POST", "PUT", "PATCH"} & set(plan.preview.allowed_methods)
    assert "DELETE" not in plan.preview.allowed_methods


def test_advanced_mode_auth_disabled_does_not_require_auth_domain():
    plan = build_advanced_plan(_advanced_form(), environment={}, playwright_available=False)
    assert plan.preview.authentication_hosts == ()
    assert plan.request.generated_config["auth"]["enabled"] is False


def test_advanced_mode_reports_out_of_scope_api_host_in_plain_language():
    form = _advanced_form()
    form["api_base_url"] = "https://classisai-api.azurewebsites.net"
    with pytest.raises(PlanValidationError) as exc:
        build_advanced_plan(form, environment={}, playwright_available=False)
    assert (
        "The configured API host classisai-api.azurewebsites.net is outside allowed_hosts. "
        "Add it only when you are authorized to assess that host."
    ) in exc.value.errors
    assert all("target.allowed_auth_domains is empty" not in error for error in exc.value.errors)


@pytest.mark.parametrize(
    "entry, expected",
    [
        ("DELETE /api/test-projects/{project_id}", "DELETE is excluded from GUI scans"),
        ("POST /api/payment/refund", "Payment or deletion-like endpoint"),
    ],
)
def test_advanced_mode_blocks_deletion_and_payment_state_endpoints(entry, expected):
    form = _advanced_form()
    form.update(
        allow_state_changing_requests="on",
        authorization_matrix="on",
        disposable_object_ids="project_id=fixture-project",
        cleanup_requirements="Restore the fixture project after the scan.",
        state_changing_endpoint_allowlist=entry,
    )
    with pytest.raises(PlanValidationError) as exc:
        build_advanced_plan(form, environment={}, playwright_available=False)
    assert expected in str(exc.value)


def test_advanced_state_change_plan_requires_cleanup_and_disposable_ids():
    form = _advanced_form()
    form.update(
        allow_state_changing_requests="on",
        authorization_matrix="on",
        state_changing_endpoint_allowlist="PATCH /api/test-projects/{project_id}",
        disposable_object_ids="project_id=fixture-project",
        cleanup_requirements="Restore the fixture project after the scan.",
    )
    plan = build_advanced_plan(form, environment={}, playwright_available=False)
    assert plan.preview.state_endpoint_count == 1
    assert plan.state_endpoints == ("PATCH /api/test-projects/{project_id}",)
    assert "DELETE" not in plan.preview.allowed_methods
    assert plan.request.generated_config["ui_safety"]["payment_endpoints_excluded"] is True


def test_advanced_auth_profile_stores_only_environment_reference():
    form = _advanced_form()
    form.update(
        login_required="on",
        authentication_domains="authorized.example",
        auth_profile="normal_user_1",
        normal_user_1_header_env="FIXTURE_AUTH",
    )
    plan = build_advanced_plan(
        form,
        environment={"FIXTURE_AUTH": "Bearer never-persist-this-value"},
        playwright_available=False,
    )
    serialized = json.dumps(plan.request.generated_config)
    assert "${FIXTURE_AUTH}" in serialized
    assert "never-persist-this-value" not in serialized


def test_simple_route_reviews_scope_before_queuing(tmp_path):
    settings = UiSettings(data_dir=tmp_path, working_dir=tmp_path)
    store = ScanHistoryStore(settings.database_path)
    worker = FakeWorker()
    app = create_app(settings, store=store, worker=worker)

    with TestClient(app, base_url="http://127.0.0.1") as client:
        page = client.get("/scans/new")
        token = _csrf_token(page.text)
        preview = client.post(
            "/scans/preview",
            data={
                "csrf_token": token,
                "mode": "simple",
                "target": "https://authorized.example",
                "scan_type": "standard",
                "i_have_permission": "on",
            },
        )
        assert preview.status_code == 200
        assert "Review the final scan scope" in preview.text
        assert "authorized.example" in preview.text
        assert worker.submissions == []
        action = re.search(r'action="(/scans/run/[a-f0-9]+)"', preview.text)
        assert action

        blocked = client.post(action.group(1), data={"csrf_token": token}, follow_redirects=False)
        assert blocked.status_code == 422
        queued = client.post(
            action.group(1),
            data={"csrf_token": token, "scope_reviewed": "on"},
            follow_redirects=False,
        )
        assert queued.status_code == 303
        assert len(worker.submissions) == 1


def test_full_authorized_route_rejects_missing_typed_phrase(tmp_path):
    settings = UiSettings(data_dir=tmp_path, working_dir=tmp_path)
    worker = FakeWorker()
    app = create_app(settings, worker=worker)

    with TestClient(app, base_url="http://127.0.0.1") as client:
        page = client.get("/scans/new")
        token = _csrf_token(page.text)
        preview = client.post(
            "/scans/preview",
            data={
                "csrf_token": token,
                "mode": "simple",
                "target": "https://authorized.example",
                "scan_type": "full_authorized",
                "i_have_permission": "on",
            },
        )
        action = re.search(r'action="(/scans/run/[a-f0-9]+)"', preview.text)
        assert action
        blocked = client.post(
            action.group(1),
            data={"csrf_token": token, "scope_reviewed": "on", "typed_confirmation": "yes"},
            follow_redirects=False,
        )
        assert blocked.status_code == 422
        assert CONFIRMATION_PHRASE in blocked.text
        assert worker.submissions == []


def test_worker_removes_materialized_imports_and_generated_config(tmp_path):
    (tmp_path / "app.js").write_text("const fixture = true;", encoding="utf-8")
    settings = UiSettings(data_dir=tmp_path / "ui-data", working_dir=tmp_path)
    store = ScanHistoryStore(settings.database_path)
    worker = CanonicalScanWorker(settings, store)
    plan = build_simple_plan(
        MultiForm(target="https://authorized.example", scan_type="quick", i_have_permission="on"),
        imports=(
            UiImportFile(
                "openapi.json",
                json.dumps({"openapi": "3.0.0", "info": {"title": "Fixture", "version": "1"}, "paths": {}}).encode(),
            ),
        ),
        environment={},
    )
    request = UiScanRequest(
        **{
            **plan.request.__dict__,
            "scanners": ("frontend_code",),
            "auto_discover_backend": False,
        }
    ).validate()
    store.create_scan("planned-worker", request)
    worker.submit("planned-worker", request)

    deadline = time.time() + 30
    record = store.get_scan("planned-worker")
    while record and record.state in {"queued", "running"} and time.time() < deadline:
        time.sleep(0.1)
        record = store.get_scan("planned-worker")
    worker.close()

    assert record is not None
    assert record.state == "completed", record.error
    assert not (settings.scans_dir / "planned-worker" / "inputs").exists()
    database_bytes = b"".join(path.read_bytes() for path in settings.data_dir.glob("history.sqlite3*"))
    assert b"openapi" not in database_bytes


def _advanced_form() -> MultiForm:
    return MultiForm(
        target="https://authorized.example",
        api_base_url="https://authorized.example",
        allowed_hosts="authorized.example",
        authentication_domains="",
        profile="standard",
        global_request_limit="500",
        per_host_request_limit="400",
        per_endpoint_request_limit="25",
        concurrency_limit="4",
        delay_seconds="0.25",
        scan_deadline_seconds="900",
        auto_discover_backend="on",
        policy_minimum_severity="High",
        policy_minimum_confidence="Medium",
        policy_status=["confirmed"],
        report_format="json",
        i_have_permission="on",
    )


def _csrf_token(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match
    return match.group(1)
