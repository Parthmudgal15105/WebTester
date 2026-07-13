import json
import xml.etree.ElementTree as ET

from core.finding import Finding, validate_finding
from core.policy_engine import evaluate_policy
from core.reporter import save_csv_report, save_junit_report
from core.retest_tracker import apply_retest_tracking
from scanners.csp import scan_csp
from scanners.ssrf import scan_ssrf
from scanners.ai_security import scan_ai_security


class FakeResponse:
    def __init__(self, status_code=200, text="", headers=None, url="https://example.com"):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}
        self.url = url

    def json(self):
        return json.loads(self.text)


class FakeClient:
    auth_profile_name = "anonymous"
    authenticated = False

    def __init__(self, response):
        self.response = response

    def request(self, method, url, **kwargs):
        self.response.url = url
        return self.response


def test_mapping_scoring_and_structured_evidence_are_added():
    finding = Finding(
        title="Broken Object Level Authorization",
        severity="Critical",
        category="Authorization / IDOR",
        description="User A accessed User B data.",
        evidence="Status: 200\nContent-Type: application/json\nResponse Type: json_api\nReturned JSON fields: id, email",
        recommendation="Enforce object-level authorization.",
        url="https://example.com/api/users/2",
        confidence="High",
        status="confirmed",
    )

    validate_finding(finding)

    assert finding.owasp_api == "API1:2023 Broken Object Level Authorization"
    assert finding.asvs_control
    assert finding.cwe_id == "CWE-639"
    assert finding.cvss_score >= 9.0
    assert finding.metadata["http_evidence"]["status"] == 200
    assert finding.verification_steps


def test_policy_engine_fails_on_high_confirmed():
    finding = Finding(
        title="Confirmed issue",
        severity="High",
        category="API Security",
        description="Confirmed.",
        evidence="Status: 200\nContent-Type: application/json\nReturned JSON fields: id",
        recommendation="Fix.",
        confidence="High",
        status="confirmed",
    )
    validate_finding(finding)

    result = evaluate_policy([finding], fail_on=["High confirmed"])

    assert result["failed"] is True
    assert result["violations"][0]["title"] == "Confirmed issue"


def test_retest_tracking_marks_still_present():
    finding = Finding(
        title="Same issue",
        severity="Medium",
        category="CORS",
        description="Issue.",
        evidence="Status: 200\nContent-Type: application/json\nReturned JSON fields: id",
        recommendation="Fix.",
        url="https://example.com",
    )
    previous = {
        "findings": [
            {
                "title": "Same issue",
                "url": "https://example.com",
                "cwe_id": "",
                "scanner": "",
                "first_seen": "2026-01-01T00:00:00",
            }
        ]
    }

    apply_retest_tracking([finding], previous)

    assert finding.retest_status == "still_present"
    assert finding.first_seen == "2026-01-01T00:00:00"


def test_csp_evaluator_flags_unsafe_policy():
    client = FakeClient(
        FakeResponse(200, "<html></html>", {"Content-Security-Policy": "default-src *; script-src 'unsafe-inline'"})
    )

    findings = scan_csp(client, "https://example.com")

    assert any(f.title == "Content Security Policy is weak" for f in findings)


def test_ssrf_scanner_generates_manual_candidate():
    findings = scan_ssrf(
        FakeClient(FakeResponse()), "https://example.com", ["/api/import?url=https://example.org/feed"]
    )

    assert len(findings) == 1
    assert findings[0].manual_verification_required is True
    assert findings[0].cwe_id == "CWE-918"


def test_ai_security_detects_frontend_markers():
    client = FakeClient(
        FakeResponse(200, "<script>window.chatbot=true; const prompt='x'</script>", {"Content-Type": "text/html"})
    )

    findings = scan_ai_security(client, "https://example.com")

    assert findings
    assert "LLM" in findings[0].title


def test_csv_and_junit_reports_write(tmp_path):
    finding = Finding(
        title="Confirmed high",
        severity="High",
        category="API Security",
        description="Confirmed.",
        evidence="Status: 200\nContent-Type: application/json\nReturned JSON fields: id",
        recommendation="Fix.",
        confidence="High",
        status="confirmed",
    )
    validate_finding(finding)
    csv_path = tmp_path / "report.csv"
    junit_path = tmp_path / "report.junit.xml"

    save_csv_report([finding], str(csv_path))
    save_junit_report([finding], str(junit_path))

    assert "owasp_top10" in csv_path.read_text(encoding="utf-8")
    root = ET.parse(junit_path).getroot()
    assert root.attrib["failures"] == "1"
