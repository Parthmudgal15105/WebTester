"""
Scanner: Error Leakage & Stack Trace Detection
"""

import re

from core.finding import Finding
from core.response_classifier import ResponseType, classify_response
from core.scanner_registry import scanner_metadata
from core.utils import join_url


SCANNER_METADATA = scanner_metadata("error_leakage")

TECHNICAL_ERROR_PATTERNS = [
    r"\bTraceback \(most recent call last\)",
    r"\bstack trace\b",
    r"\bat\s+[\w.$<>]+\s*\([^)]*:\d+:\d+\)",
    r"\bTypeError\b",
    r"\bReferenceError\b",
    r"\bMongoError\b",
    r"\bCastError\b",
    r"\bSequelizeDatabaseError\b",
    r"\bPrismaClientKnownRequestError\b",
    r"\bSQL syntax\b",
    r"\bpostgres(?:ql)? error\b",
    r"\bmysql error\b",
    r"\bjava\.lang\.",
    r"\bNullPointerException\b",
    r"/app/src/[^\s<>'\"]+",
    r"[A-Z]:\\[^\s<>'\"]+",
]


def scan_error_leakage(client, base_url, endpoints, baseline_404=None):
    findings = []

    test_inputs = [
        "'",
        '"',
        "<test>",
        "A" * 3000,
        "null",
        "undefined",
        "0",
        "-1",
        '{"unexpected":"type"}',
        "[]",
        "{}",
    ]

    for endpoint in endpoints:
        url = join_url(base_url, endpoint)
        endpoint_flagged = False

        for test_input in test_inputs:
            if endpoint_flagged:
                break

            res = client.request("POST", url, json={"input": test_input}, headers={"Accept": "application/json"})
            if not res:
                continue

            classification = classify_response(res, baseline_404)
            if classification["type"] in {ResponseType.SOFT_404, ResponseType.SPA_FALLBACK}:
                continue

            matched = _technical_error_matches(res.text)
            if matched:
                findings.append(
                    Finding(
                        title=f"Technical error leakage on {endpoint}",
                        severity="Medium",
                        category="Error Handling",
                        description="Response contains stack trace, database error, file path, or runtime exception details.",
                        evidence=(
                            f"Matched technical indicators: {matched}\n"
                            f"Status: {res.status_code}\n"
                            f"Input: {test_input[:50]}\n"
                            f"Response Type: {classification['type']}\n"
                            f"Preview: {res.text[:240]}"
                        ),
                        recommendation="Return generic errors to clients and log technical details server-side only.",
                        url=url,
                        confidence="High",
                        status="confirmed",
                        response_type=classification["type"],
                        false_positive_risk="Low",
                        cwe_id="CWE-209",
                        owasp_category="A05:2021 Security Misconfiguration",
                    )
                )
                endpoint_flagged = True

    return findings


def _technical_error_matches(text):
    matches = []
    for pattern in TECHNICAL_ERROR_PATTERNS:
        if re.search(pattern, text or "", flags=re.I):
            matches.append(pattern)
    return matches
