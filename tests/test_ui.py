from __future__ import annotations

import json
from pathlib import Path
import re
import time
import tomllib

import pytest
from fastapi.testclient import TestClient

from webtester_ui.app import create_app
from webtester_ui.models import UiConfigurationError, UiScanRequest, UiSettings
from webtester_ui.store import ScanHistoryStore
from webtester_ui.worker import CanonicalScanWorker


class FakeWorker:
    def __init__(self):
        self.submissions: list[tuple[str, UiScanRequest]] = []
        self.cancelled: list[str] = []
        self.closed = False

    def submit(self, scan_id: str, request: UiScanRequest) -> None:
        self.submissions.append((scan_id, request))

    def cancel(self, scan_id: str) -> bool:
        self.cancelled.append(scan_id)
        return True

    def close(self) -> None:
        self.closed = True


def test_web_dependencies_are_optional_and_assets_are_packaged():
    config = tomllib.loads(Path("pyproject.toml").read_text(encoding="utf-8"))
    runtime = "\n".join(config["project"]["dependencies"]).lower()
    web = "\n".join(config["project"]["optional-dependencies"]["web"]).lower()
    assert "fastapi" not in runtime
    assert "uvicorn" not in runtime
    assert "fastapi" in web
    assert "uvicorn" in web
    assert config["tool"]["setuptools"]["package-data"]["webtester_ui"]


def test_ui_settings_block_remote_binding_without_explicit_auth(tmp_path):
    with pytest.raises(UiConfigurationError, match="--allow-remote-ui"):
        UiSettings(host="0.0.0.0", data_dir=tmp_path)
    with pytest.raises(UiConfigurationError, match="requires WEBTESTER_UI_USERNAME"):
        UiSettings(host="0.0.0.0", allow_remote_ui=True, data_dir=tmp_path)

    settings = UiSettings(
        host="0.0.0.0",
        allow_remote_ui=True,
        data_dir=tmp_path,
        remote_username="operator",
        remote_password="fixture-password",
        allowed_ui_hosts=("scanner.lan",),
    )
    assert settings.remote_binding is True
    assert settings.host_allowed("192.168.1.10:8765")
    assert settings.host_allowed("scanner.lan:8765")
    assert not settings.host_allowed("attacker.example")


def test_ui_scan_request_requires_authorization_and_rejects_secret_urls(tmp_path):
    with pytest.raises(UiConfigurationError, match="query values"):
        UiScanRequest(target="https://authorized.example/?token=secret", i_have_permission=True).validate()
    with pytest.raises(UiConfigurationError, match="written permission"):
        UiScanRequest(target="https://authorized.example").validate()

    request = UiScanRequest(
        target="https://authorized.example",
        scanners=("frontend_code",),
        i_have_permission=True,
        auto_discover_backend=False,
    ).validate()
    arguments = request.cli_arguments(tmp_path / "reports")
    assert arguments[:3] == ["scan", "--output", "json"]
    assert "--reports-dir" in arguments
    assert "--no-auto-discover-backend" in arguments
    assert "--scanners" in arguments


def test_sqlite_history_is_redacted_and_does_not_persist_scan_inputs(tmp_path):
    config_path = tmp_path / "private-config.yaml"
    config_path.write_text("auth:\n  token: never-store-this-token\n", encoding="utf-8")
    store = ScanHistoryStore(tmp_path / "history.sqlite3")
    request = UiScanRequest(config_path=str(config_path), i_have_permission=True).validate()
    store.create_scan("scan-1", request)
    store.add_event(
        "scan-1",
        "info",
        "Authorization: Bearer super-secret-token\nCookie: session=complete-cookie\n"
        "https://authorized.example/file?X-Amz-Signature=signed-value",
    )

    events = store.events_after("scan-1")
    combined = "\n".join(event.message for event in events)
    assert "super-secret-token" not in combined
    assert "complete-cookie" not in combined
    assert "signed-value" not in combined
    assert "[REDACTED]" in combined

    database_bytes = b"".join(path.read_bytes() for path in tmp_path.glob("history.sqlite3*"))
    assert b"never-store-this-token" not in database_bytes
    assert str(config_path).encode() not in database_bytes


def test_local_ui_enforces_host_csrf_and_queues_canonical_job(tmp_path):
    settings = UiSettings(data_dir=tmp_path, working_dir=tmp_path)
    store = ScanHistoryStore(settings.database_path)
    worker = FakeWorker()
    app = create_app(settings, store=store, worker=worker)

    with TestClient(app, base_url="http://127.0.0.1") as client:
        response = client.get("/scans/new")
        assert response.status_code == 200
        assert response.headers["content-security-policy"].startswith("default-src 'self'")
        assert "HttpOnly" in response.headers["set-cookie"]
        assert "/static/app.css" in response.text
        assert "/static/app.js" in response.text
        assert "cdn." not in response.text.lower()
        token = _csrf_token(response.text)

        blocked = client.post(
            "/scans",
            data={"target": "https://authorized.example", "i_have_permission": "on"},
            follow_redirects=False,
        )
        assert blocked.status_code == 403

        bad_host = client.get("/", headers={"host": "attacker.example"})
        assert bad_host.status_code == 400

        queued = client.post(
            "/scans",
            data={
                "csrf_token": token,
                "target": "https://authorized.example",
                "profile": "standard",
                "scanner": "frontend_code",
                "i_have_permission": "on",
            },
            follow_redirects=False,
        )
        assert queued.status_code == 303
        scan_id = queued.headers["location"].rsplit("/", 1)[-1]
        assert worker.submissions[0][0] == scan_id
        assert worker.submissions[0][1].scanners == ("frontend_code",)
        assert store.get_scan(scan_id).target == "https://authorized.example"

        store.add_event(scan_id, "info", "fixture finished")
        store.mark_finished(scan_id, state="completed", exit_code=0)
        stream = client.get(f"/api/scans/{scan_id}/events")
        assert stream.status_code == 200
        assert "event: scan_finished" in stream.text

    assert worker.closed is True


def test_remote_ui_requires_login_and_same_origin_csrf(tmp_path):
    settings = UiSettings(
        host="0.0.0.0",
        allow_remote_ui=True,
        data_dir=tmp_path,
        remote_username="operator",
        remote_password="remote-fixture-password",
        allowed_ui_hosts=("testserver",),
        ssl_certfile="fixture-cert.pem",
        ssl_keyfile="fixture-key.pem",
    )
    store = ScanHistoryStore(settings.database_path)
    worker = FakeWorker()
    app = create_app(settings, store=store, worker=worker)

    with TestClient(app, base_url="https://testserver") as client:
        protected = client.get("/", follow_redirects=False)
        assert protected.status_code == 303
        assert protected.headers["location"] == "/login"
        assert "Secure" in protected.headers["set-cookie"]
        assert protected.headers["strict-transport-security"] == "max-age=31536000"

        login_page = client.get("/login")
        token = _csrf_token(login_page.text)
        cross_origin = client.post(
            "/login",
            data={"csrf_token": token, "username": "operator", "password": "remote-fixture-password"},
            headers={"origin": "http://attacker.example"},
        )
        assert cross_origin.status_code == 403

        authenticated = client.post(
            "/login",
            data={"csrf_token": token, "username": "operator", "password": "remote-fixture-password"},
            follow_redirects=False,
        )
        assert authenticated.status_code == 303
        assert client.get("/").status_code == 200

    database_bytes = b"".join(path.read_bytes() for path in tmp_path.glob("history.sqlite3*"))
    assert b"remote-fixture-password" not in database_bytes


def test_background_worker_runs_canonical_static_scan_and_records_report(tmp_path):
    (tmp_path / "app.js").write_text("const fixture = true;", encoding="utf-8")
    settings = UiSettings(data_dir=tmp_path / "ui-data", working_dir=tmp_path)
    store = ScanHistoryStore(settings.database_path)
    worker = CanonicalScanWorker(settings, store)
    request = UiScanRequest(
        target="https://authorized.example",
        profile="standard",
        scanners=("frontend_code",),
        i_have_permission=True,
        auto_discover_backend=False,
    ).validate()
    store.create_scan("canonical-worker", request)
    worker.submit("canonical-worker", request)

    deadline = time.time() + 30
    record = store.get_scan("canonical-worker")
    while record and record.state in {"queued", "running"} and time.time() < deadline:
        time.sleep(0.1)
        record = store.get_scan("canonical-worker")
    worker.close()

    assert record is not None
    assert record.state == "completed", record.error
    assert record.report_path
    report = json.loads(Path(record.report_path).read_text(encoding="utf-8"))
    assert report["meta"]["tool"] == "WebTester"
    assert any(item["scanner_id"] == "frontend_code" for item in report["scanner_executions"])


def _csrf_token(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match
    return match.group(1)
