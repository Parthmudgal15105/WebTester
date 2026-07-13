from __future__ import annotations

import json

import pytest

from core.baseline import build_scan_baselines
from core.config import ConfigurationError, validate_config
from core.finding import Finding
from core.fingerprints import evidence_fingerprint, finding_fingerprint
from core.policy_engine import evaluate_policy
from core.report_diff import diff_reports
from core.report_schema import REPORT_SCHEMA_VERSION, ReportSchemaError, validate_report_document
from core.reporter import save_json_report
from core.response_classifier import ResponseType, classify_response, compare_response_fingerprints
from core.scan_context import ScanContext
from core.scan_engine import ScanEngine
from core.scanner_contracts import Scanner, scanner_adapter
from main import main


class Response:
    def __init__(self, status=200, text="", content_type="text/html", url="https://authorized.example/", headers=None):
        self.status_code = status
        self.text = text
        self.content = text.encode()
        self.url = url
        self.headers = {"Content-Type": content_type, **(headers or {})}

    def json(self):
        return json.loads(self.text)


class SequenceClient:
    def __init__(self, responses):
        self.responses = list(responses)
        self.request_count = 0

    def request(self, _method, _url, **_kwargs):
        self.request_count += 1
        return self.responses.pop(0)

    def get_stats(self):
        return {"total_requests": self.request_count}


def _finding(title="Issue", url="https://authorized.example/users/123?token=secret", **overrides):
    values = {
        "title": title,
        "severity": "High",
        "category": "Authorization",
        "description": "Private data returned.",
        "evidence": "Private JSON fields: id, email",
        "recommendation": "Enforce object authorization.",
        "url": url,
        "confidence": "High",
        "status": "confirmed",
        "scanner": "auth",
        "cwe_id": "CWE-639",
    }
    values.update(overrides)
    return Finding(**values)


def _report(findings, errors=None):
    return {
        "schema_version": REPORT_SCHEMA_VERSION,
        "meta": {"report_schema_version": REPORT_SCHEMA_VERSION},
        "findings": [item.to_dict() if hasattr(item, "to_dict") else item for item in findings],
        "scan_errors": errors or [],
    }


def test_scanner_interface_loads_registered_function_adapter():
    adapter = scanner_adapter("headers")
    assert isinstance(adapter, Scanner)
    assert adapter.metadata.scanner_id == "headers"
    assert adapter.supports(ScanContext("https://authorized.example", "https://authorized.example"))


def test_scan_engine_records_adapter_execution_and_finalizes_stable_identity():
    engine = ScanEngine()
    engine.configure(ScanContext("https://authorized.example", "https://authorized.example"))
    client = SequenceClient([Response(200, "ok")])

    def scanner(client, _url):
        client.request("GET", _url)
        return [_finding()]

    results, _elapsed = engine.execute("headers", "Headers variant", scanner, client, "https://authorized.example")
    finalized = engine.finalize(results)

    execution = engine.metadata()["scanner_executions"][0]
    assert execution["status"] == "completed"
    assert execution["request_count"] == 1
    assert finalized[0].metadata["fingerprint"].startswith("wtf1_")
    assert finalized[0].metadata["evidence_fingerprint"]


def test_scan_engine_preserves_backend_discovery_artifacts():
    engine = ScanEngine()
    target = object()

    def discovery():
        return [target], [_finding(title="Discovered API")]

    findings, _elapsed = engine.execute("backend_discovery", "Discovery", discovery)

    assert len(findings) == 1
    assert engine.scanner_artifacts["backend_discovery"]["discovered_targets"] == [target]


@pytest.mark.parametrize(
    ("response", "expected"),
    [
        (Response(204, "", "text/plain"), ResponseType.EMPTY),
        (Response(429, "slow down", "application/json"), ResponseType.RATE_LIMIT),
        (Response(503, "unavailable", "text/html"), ResponseType.SERVER_ERROR),
        (
            Response(
                200, "%PDF fixture", "application/pdf", headers={"Content-Disposition": "attachment; filename=x.pdf"}
            ),
            ResponseType.FILE_DOWNLOAD,
        ),
        (
            Response(
                403,
                "Access denied by web application firewall Cloudflare",
                "text/html",
                headers={"Server": "cloudflare", "CF-Ray": "x"},
            ),
            ResponseType.WAF_BLOCK,
        ),
    ],
)
def test_shared_classifier_handles_operational_response_types(response, expected):
    assert classify_response(response)["type"] == expected


def test_baseline_fingerprints_and_similarity_are_deterministic():
    homepage = Response(200, "<html><title>Home</title><body>Welcome 123</body></html>")
    missing_front = Response(200, "<html><title>Not Found</title>Page not found 123</html>")
    missing_api = Response(404, '{"error":"not found"}', "application/json")
    client = SequenceClient([homepage, missing_front, missing_api])

    context = build_scan_baselines(client, "https://authorized.example", "https://api.authorized.example")
    fingerprints = context.metadata["baseline_fingerprints"]
    comparison = compare_response_fingerprints(
        Response(200, "<html><title>Not Found</title>Page not found 999</html>"),
        {**fingerprints["frontend_missing_path"], "normalized_body": "not found page not found n"},
    )

    assert fingerprints["homepage"]["normalized_hash"]
    assert fingerprints["api_missing_path"]["classification"] == ResponseType.JSON_API
    assert comparison["same_status"] is True
    assert comparison["similarity"] > 0.5


def test_finding_fingerprint_ignores_volatile_ids_tokens_and_timestamps():
    first = _finding(
        url="https://authorized.example/users/123?token=one", evidence="Observed at 2026-01-01T10:00:00Z token=one"
    )
    second = _finding(
        url="https://authorized.example/users/999?token=two", evidence="Observed at 2026-05-05T12:30:00Z token=two"
    )

    assert finding_fingerprint(first) == finding_fingerprint(second)
    assert evidence_fingerprint(first) == evidence_fingerprint(second)
    assert finding_fingerprint(first) != finding_fingerprint(_finding(title="Different semantic issue"))


def test_json_report_has_versioned_schema_and_fingerprint(tmp_path):
    engine = ScanEngine()
    findings = engine.finalize([_finding()])
    output = tmp_path / "report.json"
    save_json_report(findings, str(output), scan_metadata={"scanner_executions": []})
    report = json.loads(output.read_text(encoding="utf-8"))

    assert report["schema_version"] == REPORT_SCHEMA_VERSION
    assert report["meta"]["report_schema_version"] == REPORT_SCHEMA_VERSION
    assert report["findings"][0]["metadata"]["fingerprint"].startswith("wtf1_")
    assert validate_report_document(report) is report
    assert validate_report_document({"findings": []})["findings"] == []
    with pytest.raises(ReportSchemaError):
        validate_report_document({"schema_version": "3.0.0", "findings": []})


def test_report_diff_tracks_new_fixed_persistent_and_evidence_changes():
    engine = ScanEngine()
    persistent_old = engine.finalize([_finding(evidence="old evidence", severity="Medium")])[0]
    fixed = engine.finalize([_finding(title="Fixed issue", url="https://authorized.example/fixed")])[0]
    persistent_new = engine.finalize([_finding(evidence="new direct evidence", severity="High")])[0]
    new = engine.finalize([_finding(title="New issue", url="https://authorized.example/new", status="suspected")])[0]

    result = diff_reports(
        _report([persistent_old, fixed], [{"scanner_id": "old", "error_type": "Timeout"}]),
        _report([persistent_new, new], [{"scanner_id": "new", "error_type": "RuntimeError"}]),
    )

    assert result["summary"]["new"] == 1
    assert result["summary"]["fixed"] == 1
    assert result["summary"]["persistent"] == 1
    assert result["summary"]["severity_changes"] == 1
    assert result["summary"]["evidence_changes"] == 1
    assert result["summary"]["new_scanner_errors"] == 1


def test_structured_ci_policy_supports_new_only_filters_and_expiring_suppressions():
    new = _finding()
    new.retest_status = "new"
    persistent = _finding(title="Persistent", url="https://authorized.example/persistent")
    persistent.retest_status = "still_present"
    policy = {
        "minimum_severity": "High",
        "statuses": ["confirmed"],
        "minimum_confidence": "High",
        "scanners": ["auth"],
        "new_findings_only": True,
        "suppressions": [{"fingerprint": finding_fingerprint(new), "reason": "accepted", "expires": "2099-01-01"}],
    }
    suppressed = evaluate_policy([new, persistent], policy)
    assert suppressed["failed"] is False
    assert len(suppressed["suppressed"]) == 1

    policy["suppressions"][0]["expires"] = "2000-01-01"
    expired = evaluate_policy([new, persistent], policy)
    assert expired["failed"] is True
    assert len(expired["expired_suppressions"]) == 1


def test_config_rejects_invalid_structured_policy():
    config = {
        "target": {"frontend_url": "https://authorized.example", "api_base_url": "https://authorized.example"},
        "policy": {
            "minimum_severity": "Urgent",
            "statuses": ["proved"],
            "suppressions": [{"reason": "missing selector", "expires": "tomorrow"}],
        },
    }
    with pytest.raises(ConfigurationError) as captured:
        validate_config(config)
    assert "minimum_severity" in str(captured.value)
    assert "invalid status" in str(captured.value)
    assert "needs a fingerprint" in str(captured.value)


def test_diff_cli_writes_machine_readable_report(tmp_path):
    engine = ScanEngine()
    old_path = tmp_path / "old.json"
    new_path = tmp_path / "new.json"
    output = tmp_path / "diff.json"
    old_path.write_text(json.dumps(_report(engine.finalize([_finding()]))), encoding="utf-8")
    new_path.write_text(json.dumps(_report(engine.finalize([_finding(), _finding(title="New")]))), encoding="utf-8")

    assert main(["diff", str(old_path), str(new_path), "--output", str(output)]) == 0
    assert json.loads(output.read_text(encoding="utf-8"))["summary"]["new"] == 1
