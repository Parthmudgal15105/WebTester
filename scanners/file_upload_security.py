"""
Scanner: File Upload Security
"""

from io import BytesIO

from core.finding import Finding
from core.response_classifier import classify_response
from core.scanner_registry import scanner_metadata
from core.utils import join_url


SCANNER_METADATA = scanner_metadata("file_upload")


TEST_FILES = [
    ("webtester.txt", b"webtester harmless text file\n", "text/plain"),
    ("webtester.svg", b"<svg xmlns='http://www.w3.org/2000/svg'><title>webtester</title></svg>", "image/svg+xml"),
    ("webtester.jpg.txt", b"webtester double extension\n", "text/plain"),
    ("webtester-<svg-onload-alert-1>.txt", b"filename xss marker\n", "text/plain"),
]


def scan_file_upload_security(client, base_url, upload_endpoints=None, baseline_404=None):
    if not upload_endpoints:
        return [_template()]
    if not getattr(client, "allow_state_changing_requests", False):
        return [
            Finding(
                title="File upload probes skipped by safe mode",
                severity="Info",
                category="File Upload",
                description="Upload validation probes require explicit state-changing request permission.",
                evidence="Set --allow-state-changing-requests and configure file_upload.upload_endpoints to run.",
                recommendation="Run upload probes only against disposable test storage.",
                confidence="High",
                status="informational",
                response_type="not_run",
                false_positive_risk="Low",
            )
        ]

    findings = []
    for endpoint in upload_endpoints:
        url = join_url(base_url, endpoint)
        accepted = []
        for filename, content, content_type in TEST_FILES:
            res = client.request(
                "POST",
                url,
                files={"file": (filename, BytesIO(content), content_type)},
                headers={"Accept": "application/json,text/html"},
            )
            if not res:
                continue
            classification = classify_response(res, baseline_404)
            if res.status_code in (200, 201, 202):
                accepted.append((filename, res.status_code, classification["type"]))
        if accepted:
            findings.append(
                Finding(
                    title=f"Upload endpoint accepted risky test filenames or types: {endpoint}",
                    severity="Medium",
                    category="File Upload",
                    description="The upload endpoint accepted harmless files that exercise extension, MIME, SVG, and filename-XSS controls.",
                    evidence=f"Accepted files: {accepted}",
                    recommendation="Verify extension/MIME allowlists, SVG handling, filename encoding, file size limits, private access control, and signed URL expiry.",
                    url=url,
                    confidence="Medium",
                    status="suspected",
                    response_type="upload_probe",
                    manual_verification_required=True,
                    false_positive_risk="Medium",
                    cwe_id="CWE-434",
                    owasp_category="A05:2021 Security Misconfiguration",
                )
            )
    return findings


def _template():
    return Finding(
        title="File upload security test template",
        severity="Info",
        category="File Upload",
        description="No upload endpoints were configured, so WebTester generated a safe upload test checklist.",
        evidence=(
            "Check extension validation, MIME validation, file size limit, double extension handling, "
            "SVG handling, filename XSS, private upload authorization, and signed URL expiry."
        ),
        recommendation="Configure file_upload.upload_endpoints with disposable test upload endpoints to run active checks.",
        confidence="High",
        status="informational",
        response_type="test_plan",
        false_positive_risk="Low",
        cwe_id="CWE-434",
    )
