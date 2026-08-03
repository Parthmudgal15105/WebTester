from __future__ import annotations

import json

import pytest

from core.assumptions import load_assumptions
from core.config import ConfigurationError, validate_config
from core.finding import Finding, validate_finding
from core.policy_engine import evaluate_policy
from core.reporter import save_json_report
from core.scan_engine import ScanEngine
from security_scanner.known_findings import modeled_known_findings
from security_scanner.cli import main as compatibility_main


def _config():
    return {
        "target": {
            "frontend_url": "https://authorized.example",
            "api_base_url": "https://api.authorized.example",
            "allowed_hosts": ["authorized.example", "api.authorized.example"],
            "allowed_auth_domains": ["api.authorized.example"],
        },
        "scanner": {"max_redirects": 3, "max_response_bytes": 2048},
        "auth": {"enabled": False, "profile": "anonymous"},
        "auth_profiles": {"anonymous": {"headers": {}, "cookies": {}}},
        "api": {"endpoints": ["/health"]},
    }


def test_config_rejects_placeholder_bad_path_and_unknown_scanner():
    config = _config()
    config["auth_profiles"]["user"] = {"headers": {"Authorization": "${MISSING_TOKEN}"}}
    config["api"]["endpoints"] = ["https://evil.example/path"]
    config["scan_profiles"] = {"standard": ["not-a-scanner"]}

    with pytest.raises(ConfigurationError) as captured:
        validate_config(config)

    message = str(captured.value)
    assert "unresolved environment placeholder" in message
    assert "relative path" in message
    assert "unknown scanner" in message


def test_auth_domain_mismatch_is_a_configuration_error():
    config = _config()
    config["auth"] = {"enabled": True, "profile": "user"}
    config["auth_profiles"]["user"] = {"headers": {"Authorization": "Bearer test"}}
    config["target"]["allowed_auth_domains"] = ["authorized.example"]

    with pytest.raises(ConfigurationError, match="not covered"):
        validate_config(config)


def test_sensitive_state_path_policy_requires_bounded_lowercase_keywords():
    config = _config()
    config["scanner"]["blocked_state_changing_path_keywords"] = ["payment", "DELETE /everything"]

    with pytest.raises(ConfigurationError, match="lowercase path keywords"):
        validate_config(config)


def test_scanner_errors_are_not_findings():
    engine = ScanEngine()

    def broken():
        raise RuntimeError("boom")

    findings, _elapsed = engine.execute("broken", "Broken Scanner", broken)

    assert findings == []
    assert engine.metadata()["scan_errors"][0]["error_type"] == "RuntimeError"


def test_status_only_evidence_cannot_be_confirmed():
    finding = Finding(
        title="Status-only claim",
        severity="Medium",
        category="Authorization",
        description="Test",
        evidence="Status: 200\nContent-Type: application/json",
        recommendation="Verify the response body and expected access.",
        confidence="High",
        status="confirmed",
    )

    validate_finding(finding)

    assert finding.status == "suspected"
    assert finding.verified is False
    assert finding.manual_verification_required is True


def test_assumptions_are_explicit_separate_and_ci_ineligible(tmp_path):
    path = tmp_path / "assumptions.yaml"
    path.write_text(
        """
schema_version: "1.0"
assumptions:
  - id: manual-admin-check
    title: Review admin boundary
    description: Owner expects this route to be admin-only.
    endpoint: /admin
    method: GET
    severity: High
    test_plan: [Compare authorized owned roles.]
""".strip(),
        encoding="utf-8",
    )

    assumptions = load_assumptions(path)
    policy = evaluate_policy(assumptions, fail_on=["High"])

    assert assumptions[0].metadata["finding_kind"] == "unverified_hypothesis"
    assert assumptions[0].metadata["ci_eligible"] is False
    assert assumptions[0].severity == "Info"
    assert policy["failed"] is False
    assert modeled_known_findings() == []


def test_assumption_output_is_json_serializable(tmp_path):
    source = tmp_path / "a.yaml"
    source.write_text(
        "assumptions: [{id: abc, title: Review, description: Manual review, endpoint: /x}]",
        encoding="utf-8",
    )
    assert json.dumps([item.to_dict() for item in load_assumptions(source)])


def test_operational_metadata_is_redacted_and_structurally_separate(tmp_path):
    output = tmp_path / "report.json"
    save_json_report(
        [],
        str(output),
        scan_metadata={
            "scan_errors": [{"scanner_id": "x", "message": "Authorization: Bearer secret-value"}],
            "assumptions": [{"title": "manual plan", "token": "secret-value"}],
            "blocked_requests": [{"url": "https://example.test/path", "reason": "blocked"}],
        },
    )
    report = json.loads(output.read_text(encoding="utf-8"))

    assert "secret-value" not in json.dumps(report)
    assert report["scan_errors"][0]["message"].endswith("[REDACTED]")
    assert report["assumptions"][0]["token"] == "[REDACTED]"
    assert "scan_errors" not in report["meta"]


def test_security_scanner_module_uses_canonical_cli_for_normal_scans():
    assert compatibility_main(["--list-scanners"]) == 0


def test_legacy_metadata_mapper_command_remains_metadata_only(tmp_path):
    assert (
        compatibility_main(
            [
                "--mode",
                "metadata-only",
                "--tech",
                "wordpress",
                "--reports-dir",
                str(tmp_path),
            ]
        )
        == 0
    )
    report = json.loads((tmp_path / "metasploit-risk.json").read_text(encoding="utf-8"))
    assert report["safety_policy"]["metasploit_execution"] == "disabled"
