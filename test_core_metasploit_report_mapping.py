import json

from core.finding import Finding
from core.metasploit_mapper import build_metasploit_risk_summary
from core.reporter import save_html_report, save_json_report
from core.severity_engine import finalize_findings


BASE = "https://example.com"


def make_finding(**overrides):
    data = {
        "title": "Test finding",
        "severity": "Medium",
        "category": "Exposure",
        "description": "Test description",
        "evidence": "Confirmed test evidence",
        "recommendation": "Fix it.",
        "confidence": "High",
        "status": "confirmed",
        "url": BASE,
    }
    data.update(overrides)
    return Finding(**data)


def test_security_headers_get_metadata_only_metasploit_mapping():
    finding = make_finding(
        title="Missing security header: content-security-policy",
        severity="High",
        category="Security Headers",
        evidence="Checked URL: https://example.com\nHeader 'content-security-policy' was not present.",
    )

    mapped = finalize_findings([finding])[0]

    assert mapped.metasploit_matches
    assert mapped.metasploit_matches[0]["module_path"] == "metadata/web/security_headers"
    assert mapped.metasploit_matches[0]["execution_policy"] == "metadata_only"
    assert mapped.metasploit_matches[0]["probability"] == 25
    assert mapped.metasploit_mapping["direct_metasploit_module"] is False


def test_frontend_secrets_get_information_disclosure_mapping():
    finding = make_finding(
        title="API Key found in JavaScript",
        severity="High",
        category="Frontend Secrets",
        evidence="Pattern 'API Key' matched in: https://example.com/app.js\nMatch count: 1",
    )

    mapped = finalize_findings([finding])[0]

    match = mapped.metasploit_matches[0]
    assert match["module_path"] == "metadata/web/client_side_secret_disclosure"
    assert match["category"] == "information_disclosure"
    assert match["probability"] == 75
    assert match["confidence"] == "High"


def test_wordpress_finding_maps_to_wordpress_scanner():
    finding = make_finding(
        title="WordPress installation detected",
        severity="Info",
        category="CMS Detection",
        status="informational",
        evidence="Matched indicators: ['wp-content path in HTML']\nVersion hints: []",
    )

    mapped = finalize_findings([finding])[0]

    assert any(
        match["module_path"] == "modules/auxiliary/scanner/http/wordpress_scanner.rb"
        and match["execution_policy"] == "safe_http_check"
        for match in mapped.metasploit_matches
    )


def test_exposed_admin_and_swagger_contribute_to_metasploit_summary():
    findings = finalize_findings(
        [
            make_finding(
                title="Admin interface reachable: /admin",
                category="Exposure",
                evidence="Admin path returned a login page with admin-specific markers",
                url=f"{BASE}/admin",
            ),
            make_finding(
                title="API documentation exposed: /swagger",
                category="API Security",
                evidence="Swagger UI markers found in HTML",
                url=f"{BASE}/swagger",
            ),
        ]
    )

    summary = build_metasploit_risk_summary(findings)
    module_paths = set(summary["matched_module_paths"])

    assert summary["total_matched_modules"] >= 3
    assert "modules/auxiliary/scanner/http/dir_scanner.rb" in module_paths
    assert "metadata/web/api_documentation_disclosure" in module_paths


def test_final_json_contains_metasploit_matches(tmp_path):
    path = tmp_path / "report.json"
    finding = make_finding(
        title="Missing security header: content-security-policy",
        severity="High",
        category="Security Headers",
        evidence="Header 'content-security-policy' was not present.",
    )

    save_json_report([finding], str(path))
    report = json.loads(path.read_text(encoding="utf-8"))

    assert "metasploit_risk_summary" in report
    assert "matched_metasploit_modules" in report
    assert "metasploit_matches" in report["findings"][0]
    assert report["findings"][0]["metasploit_matches"][0]["module_path"] == "metadata/web/security_headers"


def test_html_report_renders_metasploit_mapping_section(tmp_path):
    path = tmp_path / "report.html"
    finding = make_finding(
        title="API Key found in JavaScript",
        severity="High",
        category="Frontend Secrets",
        evidence="Pattern 'API Key' matched in: https://example.com/app.js\nMatch count: 1",
    )

    save_html_report([finding], str(path))
    html = path.read_text(encoding="utf-8")

    assert "Metasploit Risk Summary" in html
    assert "Metasploit Mapping:" in html
    assert "Client-side Secret Disclosure" in html
    assert "metadata/web/client_side_secret_disclosure" in html
