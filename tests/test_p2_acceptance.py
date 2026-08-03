from __future__ import annotations

import json
import io
import socket
from pathlib import Path

import yaml
from requests import Response

from core.api_importer import endpoint_dicts, import_api_specs
from core.finding import Finding
from core.fingerprints import finding_fingerprint
from core.http_client import HttpClient
from core.policy_engine import evaluate_policy
from core.report_diff import diff_reports
from core.reporter import (
    save_csv_report,
    save_html_report,
    save_json_report,
    save_junit_report,
    save_markdown_summary,
    save_sarif_report,
)
from core.report_schema import REPORT_SCHEMA_VERSION
from core.scanner_registry import DEFAULT_SCAN_PROFILES, SCANNER_METADATA
from core.scan_engine import ScanEngine
from scanners.auth import scan_auth
from security_scanner.known_findings import modeled_known_findings


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]


def _client(app, **overrides):
    options = {
        "delay_seconds": 0,
        "max_retries": 0,
        "allowed_hosts": ["127.0.0.1"],
        "allow_private_targets": True,
        "global_request_limit": 50,
        "per_host_request_limit": 50,
        "per_endpoint_request_limit": 10,
    }
    options.update(overrides)
    return HttpClient(**options)


def _finding(title="Confirmed issue", **overrides):
    values = {
        "title": title,
        "severity": "High",
        "category": "Authorization",
        "description": "Private data was returned.",
        "evidence": "Private field names were observed.",
        "recommendation": "Enforce authorization.",
        "url": "https://authorized.example/users/123",
        "confidence": "High",
        "status": "confirmed",
        "scanner": "auth",
        "cwe_id": "CWE-639",
    }
    values.update(overrides)
    return Finding(**values)


def _response(status: int, url: str, *, location: str | None = None) -> Response:
    response = Response()
    response.status_code = status
    response.url = url
    response._content = b"redirect" if location else b"ok"
    response.raw = io.BytesIO(response._content)
    response.headers["Content-Type"] = "text/plain"
    if location:
        response.headers["Location"] = location
    return response


def _public_resolver(_host, port, **_kwargs):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]


def test_default_installation_has_no_real_target_or_modeled_application_assumptions():
    # A developer is expected to be able to keep an ignored local config.yaml.
    # The distributable/source defaults are safe when that file is untracked,
    # ignored, and the committed example contains only reserved example hosts.
    ignored_entries = {
        line.strip()
        for line in (REPOSITORY_ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    }
    assert "config.yaml" in ignored_entries
    config = yaml.safe_load((REPOSITORY_ROOT / "config.example.yaml").read_text(encoding="utf-8"))
    target = config["target"]
    assert target["frontend_url"] == "https://authorized.example"
    assert target["api_base_url"] == "https://api.authorized.example"
    assert all(host.endswith(".example") or host == "authorized.example" for host in target["allowed_hosts"])

    assert modeled_known_findings() == []
    assert not {"classis", "student", "supabase"} & set(SCANNER_METADATA)
    assert not {"classis", "student", "supabase"} & set(DEFAULT_SCAN_PROFILES["standard"])


def test_postman_and_har_import_are_read_only_and_drop_secret_query_values(tmp_path):
    postman = tmp_path / "collection.json"
    postman.write_text(
        json.dumps(
            {
                "info": {"name": "fixture"},
                "item": [
                    {
                        "name": "List users",
                        "request": {
                            "method": "GET",
                            "url": {
                                "raw": "https://authorized.example/users?token=postman-secret&page=2",
                                "path": ["users"],
                                "query": [
                                    {"key": "token", "value": "postman-secret"},
                                    {"key": "page", "value": "2"},
                                ],
                            },
                            "auth": {"type": "bearer", "bearer": [{"key": "token", "value": "secret"}]},
                        },
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    har = tmp_path / "traffic.har"
    har.write_text(
        json.dumps(
            {
                "log": {
                    "entries": [
                        {
                            "request": {
                                "method": "POST",
                                "url": "https://authorized.example/orders?signature=har-secret&expand=user",
                                "headers": [{"name": "Authorization", "value": "Bearer har-token"}],
                                "queryString": [
                                    {"name": "signature", "value": "har-secret"},
                                    {"name": "expand", "value": "user"},
                                ],
                                "postData": {"text": "private-body"},
                            }
                        }
                    ]
                }
            }
        ),
        encoding="utf-8",
    )

    endpoints = import_api_specs([str(postman), str(har)])
    serialized = json.dumps(endpoint_dicts(endpoints))

    assert {(item.method, item.path.split("?", 1)[0]) for item in endpoints} == {
        ("GET", "/users"),
        ("POST", "/orders"),
    }
    assert all(item.auth_required for item in endpoints)
    assert {"token", "page"} == set(endpoints[0].parameters)
    assert {"signature", "expand"} == set(endpoints[1].parameters)
    assert "postman-secret" not in serialized
    assert "har-secret" not in serialized
    assert "har-token" not in serialized
    assert "private-body" not in serialized


def test_anonymous_200_login_page_is_not_authentication_bypass(local_security_app):
    client = _client(local_security_app)
    findings = scan_auth(client, local_security_app.base_url, ["/login"])

    assert not any("Authentication bypass confirmed" in item.title for item in findings)
    assert all(item.status != "confirmed" for item in findings)
    assert any(item.status == "false_positive_suppressed" for item in findings)


def test_redirect_to_private_address_is_blocked_even_when_host_is_in_scope():
    client = HttpClient(
        delay_seconds=0,
        max_retries=0,
        allowed_hosts=["authorized.example", "169.254.169.254"],
        resolver=_public_resolver,
    )
    seen = []

    def request(**kwargs):
        seen.append(kwargs)
        return _response(
            302,
            "https://authorized.example/start",
            location="http://169.254.169.254/latest/meta-data",
        )

    client.session.request = request

    assert client.request("GET", "https://authorized.example/start") is None
    assert len(seen) == 1
    assert "cloud metadata" in client.blocked_requests[-1]["reason"]


def test_authentication_is_never_forwarded_to_redirected_out_of_scope_host():
    client = HttpClient(
        delay_seconds=0,
        max_retries=0,
        allowed_hosts=["authorized.example"],
        allowed_auth_domains=["authorized.example"],
        auth_headers={"Authorization": "Bearer acceptance-secret"},
        auth_cookies={"session": "acceptance-cookie"},
        resolver=_public_resolver,
    )
    seen = []

    def request(**kwargs):
        seen.append(kwargs)
        return _response(302, "https://authorized.example/start", location="https://outside.example/collect")

    client.session.request = request

    assert client.request("GET", "https://authorized.example/start") is None
    assert len(seen) == 1
    assert seen[0]["headers"]["Authorization"] == "Bearer acceptance-secret"
    assert "outside the authorized scope" in client.blocked_requests[-1]["reason"]


def test_scanner_exception_is_reported_operationally_not_as_vulnerability(tmp_path):
    engine = ScanEngine()

    def broken_scanner():
        raise RuntimeError("acceptance failure")

    findings, _elapsed = engine.execute("broken", "Broken scanner", broken_scanner)
    report_path = tmp_path / "report.json"
    save_json_report(findings, str(report_path), scan_metadata=engine.metadata())
    report = json.loads(report_path.read_text(encoding="utf-8"))

    assert report["findings"] == []
    assert report["summary"]["total_vulnerabilities"] == 0
    assert report["scan_errors"][0]["error_type"] == "RuntimeError"


def test_all_report_exporters_remove_tokens_cookies_signed_urls_and_private_values(tmp_path):
    token = "acceptance-raw-token"
    cookie = "acceptance-complete-cookie"
    signature = "acceptance-raw-signature"
    private_email = "private-person@example.test"
    private_query = "acceptance-private-query-value"
    finding = _finding(
        url=(f"https://authorized.example/download?X-Amz-Signature={signature}&token={token}&user={private_query}"),
        evidence=(f'Authorization: Bearer {token}\nCookie: session={cookie}\n{{"email":"{private_email}"}}'),
        metadata={
            "token": token,
            "http_evidence": {"redacted_response_snippet": f'{{"email":"{private_email}"}}'},
        },
    )
    engine = ScanEngine()
    findings = engine.finalize([finding])
    outputs = [
        tmp_path / "report.json",
        tmp_path / "report.html",
        tmp_path / "report.sarif",
        tmp_path / "report.csv",
        tmp_path / "report.junit.xml",
        tmp_path / "report.md",
    ]

    save_json_report(findings, str(outputs[0]))
    save_html_report(findings, str(outputs[1]))
    save_sarif_report(findings, str(outputs[2]))
    save_csv_report(findings, str(outputs[3]))
    save_junit_report(findings, str(outputs[4]))
    save_markdown_summary(findings, str(outputs[5]))

    combined = "\n".join(path.read_text(encoding="utf-8") for path in outputs)
    for secret in (token, cookie, signature, private_email, private_query):
        assert secret not in combined
    assert "[REDACTED]" in combined


def test_repeated_fingerprint_fixed_diff_and_new_only_ci_policy():
    engine = ScanEngine()
    previous = engine.finalize([_finding(url="https://authorized.example/users/123?token=first")])
    current = engine.finalize([_finding(url="https://authorized.example/users/999?token=second")])
    assert finding_fingerprint(previous[0]) == finding_fingerprint(current[0])

    previous_report = {
        "schema_version": REPORT_SCHEMA_VERSION,
        "findings": [
            previous[0].to_dict(),
            _finding(title="Fixed issue", url="https://authorized.example/fixed").to_dict(),
        ],
    }
    current_report = {"schema_version": REPORT_SCHEMA_VERSION, "findings": [current[0].to_dict()]}
    result = diff_reports(previous_report, current_report)
    assert result["summary"]["persistent"] == 1
    assert result["summary"]["fixed"] == 1

    new_high = _finding(title="New confirmed high")
    new_high.retest_status = "new"
    persistent_high = _finding(title="Persistent confirmed high")
    persistent_high.retest_status = "still_present"
    assumption = _finding(
        title="Manual assumption",
        severity="Info",
        status="informational",
        confidence="Low",
        scanner="assumptions",
        metadata={"finding_kind": "unverified_hypothesis", "ci_eligible": False},
    )
    informational = _finding(
        title="Informational mapping",
        severity="Info",
        status="informational",
        confidence="Low",
    )

    policy = evaluate_policy(
        [new_high, persistent_high, assumption, informational],
        {
            "minimum_severity": "High",
            "statuses": ["confirmed"],
            "minimum_confidence": "High",
            "new_findings_only": True,
        },
    )
    assert policy["failed"] is True
    assert [item["title"] for item in policy["violations"]] == ["New confirmed high"]
