"""
Structured, redacted request/response evidence helpers.
"""

import json
import re
from urllib.parse import urlparse

from core.evidence_store import redact_evidence


STATUS_RE = re.compile(r"(?im)^Status:\s*(\d{3})")
CONTENT_TYPE_RE = re.compile(r"(?im)^Content-Type:\s*([^\n]+)")
RESPONSE_TYPE_RE = re.compile(r"(?im)^Response Type:\s*([^\n]+)")


def capture_http_evidence(
    method, url, response=None, client=None, matched_evidence="", request_headers=None, request_body=None
):
    parsed = urlparse(url or "")
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    auth_profile = getattr(client, "auth_profile_name", "anonymous") if client else "anonymous"
    status = getattr(response, "status_code", None)
    content_type = ""
    response_type = ""
    response_text = ""
    if response is not None:
        content_type = (getattr(response, "headers", {}) or {}).get("Content-Type", "")
        response_text = getattr(response, "text", "") or ""

    data = {
        "request": f"{str(method or 'GET').upper()} {path}",
        "url": url,
        "auth_profile": auth_profile,
        "authenticated": bool(getattr(client, "authenticated", False)) if client else False,
        "status": status,
        "content_type": content_type,
        "response_type": response_type,
        "matched_evidence": redact_evidence(matched_evidence, max_length=600),
        "redacted_response_snippet": redact_evidence(response_text[:1000], max_length=1000),
        "redacted": True,
    }
    if request_headers:
        data["request_headers"] = redact_evidence(json.dumps(request_headers, sort_keys=True), max_length=600)
    if request_body:
        data["request_body"] = redact_evidence(request_body, max_length=600)
    return data


def enrich_finding_evidence(finding):
    if getattr(finding, "status", "") not in {"confirmed", "suspected"}:
        return finding

    evidence = getattr(finding, "evidence", "") or ""
    status = _match_int(STATUS_RE, evidence)
    content_type = _match_text(CONTENT_TYPE_RE, evidence)
    response_type = getattr(finding, "response_type", None) or _match_text(RESPONSE_TYPE_RE, evidence)
    method = (getattr(finding, "metadata", {}) or {}).get("method", "GET")
    url = getattr(finding, "url", "") or ""
    parsed = urlparse(url)
    path = parsed.path or url or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    structured = {
        "request": f"{str(method).upper()} {path}",
        "url": url,
        "auth_profile": getattr(finding, "auth_profile", "anonymous"),
        "authenticated": bool(getattr(finding, "authenticated", False)),
        "status": status,
        "content_type": content_type,
        "response_type": response_type,
        "matched_evidence": redact_evidence(evidence, max_length=700),
        "redacted": True,
    }
    existing = (getattr(finding, "metadata", {}) or {}).get("http_evidence")
    if isinstance(existing, dict):
        structured.update(existing)
    finding.metadata["http_evidence"] = structured
    if not getattr(finding, "request_sample", None):
        finding.request_sample = structured["request"]
    if not getattr(finding, "response_sample", None):
        finding.response_sample = redact_evidence(
            json.dumps(
                {
                    "status": status,
                    "content_type": content_type,
                    "response_type": response_type,
                    "matched_evidence": structured["matched_evidence"],
                },
                sort_keys=True,
            ),
            max_length=900,
        )
    if not getattr(finding, "verification_steps", None):
        finding.verification_steps = safe_reproduction_steps(finding, structured)
    return finding


def safe_reproduction_steps(finding, evidence):
    request = evidence.get("request") or "Send the same non-destructive request"
    expected = "Expected result should be an authorization denial, validation error, or sanitized response."
    if (
        "auth" in (getattr(finding, "category", "") or "").lower()
        or getattr(finding, "auth_profile", "") == "anonymous"
    ):
        expected = "Expected result should be 401 Unauthorized or 403 Forbidden."
    return [
        f"Send {request} using the stated auth profile: {evidence.get('auth_profile', 'anonymous')}.",
        f"Observe response status {evidence.get('status', 'unknown')} and response type {evidence.get('response_type', 'unknown')}.",
        "Confirm the matched evidence is present without relying on a browser fallback or soft 404.",
        expected,
    ]


def _match_int(pattern, text):
    match = pattern.search(text or "")
    if not match:
        return None
    try:
        return int(match.group(1))
    except ValueError:
        return None


def _match_text(pattern, text):
    match = pattern.search(text or "")
    return match.group(1).strip() if match else ""
