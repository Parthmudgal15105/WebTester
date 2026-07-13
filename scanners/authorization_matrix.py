"""
Scanner: Authorization Matrix

Sends configured endpoints as each auth profile and compares status codes,
response types, JSON shape, private-data indicators, and sensitive fields.
"""

import json
import re
from urllib.parse import urlparse

from core.auth import parse_cookie_string, parse_header_string, parse_multiple_headers
from core.finding import Finding
from core.response_classifier import ResponseType, is_html_fallback_type
from core.response_diff import compare_response_summaries, summarize_response
from core.scanner_registry import scanner_metadata
from core.utils import join_url


SCANNER_METADATA = scanner_metadata("authorization_matrix")
PROFILES = ["anonymous", "normal_user_1", "normal_user_2", "admin_user"]
SAFE_METHODS = {"GET", "HEAD"}
VARIABLE_PATTERN = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")


def resolve_variables(text: str, variables: dict) -> str:
    result = text
    for key, value in (variables or {}).items():
        result = result.replace("{" + key + "}", str(value))
    return result


def build_url(api_base_url: str, path: str) -> str:
    return join_url(api_base_url, path)


def get_profile_headers(auth_profiles: dict, profile_name: str) -> dict:
    profile = auth_profiles.get(profile_name, {}) or {}
    headers = profile.get("headers", {}) or {}
    if isinstance(headers, dict):
        return {str(key): value for key, value in headers.items() if str(value).strip()}
    if isinstance(headers, list):
        return {key: value for key, value in parse_multiple_headers(headers).items() if str(value).strip()}
    if isinstance(headers, str) and headers.strip():
        return parse_header_string(headers)
    return {}


def get_profile_cookies(auth_profiles: dict, profile_name: str):
    profile = auth_profiles.get(profile_name, {}) or {}
    cookies = profile.get("cookies", "") or ""
    if isinstance(cookies, dict):
        return {str(key): value for key, value in cookies.items() if str(value).strip()}
    if isinstance(cookies, str):
        return parse_cookie_string(cookies)
    return {}


def send_request(client, method: str, url: str, headers: dict, cookies):
    method = method.upper()
    request_headers = {"Accept": "application/json"}
    request_headers.update(headers or {})
    kwargs = {
        "headers": request_headers,
        "use_auth": False,
    }
    if cookies:
        kwargs["cookies"] = cookies
    return client.request(method, url, **kwargs)


def expected_status_ok(actual_status: int, expected_map: dict, profile_name: str) -> bool:
    expected = expected_map.get(profile_name)
    if not expected:
        return True
    return actual_status in expected


def private_json_returned(summary: dict) -> bool:
    return (
        summary.get("status_code") == 200
        and summary.get("response_type") == ResponseType.JSON_API
        and bool(summary.get("private_keys_present") or summary.get("private_keys"))
    )


def scan_authorization_matrix(
    client,
    api_base_url: str,
    auth_profiles: dict,
    matrix_config: dict,
    classify_response_func,
    matrix_results=None,
    baseline_404=None,
):
    findings = []
    if not matrix_config.get("enabled", False):
        return findings

    endpoints = matrix_config.get("endpoints", []) or []
    variables = matrix_config.get("variables", {}) or {}
    matrix_results = matrix_results if matrix_results is not None else []

    for endpoint in endpoints:
        raw_path = endpoint.get("path", "")
        method = (endpoint.get("method", "GET") or "GET").upper()
        expected = endpoint.get("expected", {}) or {}
        row = _new_matrix_row(raw_path, method)

        missing_variables = _missing_variables(raw_path, variables)
        if missing_variables:
            row["finding"] = f"Skipped: missing variable(s) {', '.join(missing_variables)}"
            matrix_results.append(row)
            continue

        if method not in SAFE_METHODS and not getattr(client, "allow_state_changing_requests", False):
            row["finding"] = f"Skipped: {method} requires allow_state_changing_requests=true"
            matrix_results.append(row)
            continue

        path = resolve_variables(raw_path, variables)
        url = build_url(api_base_url, path)
        row["resolved_path"] = path
        row["url"] = url

        profile_results = {}
        endpoint_findings = []
        already_flagged_profiles = set()

        for profile_name in PROFILES:
            if profile_name not in (auth_profiles or {}):
                row["profiles"][profile_name] = _skipped_cell("not_configured")
                continue

            headers = get_profile_headers(auth_profiles, profile_name)
            cookies = get_profile_cookies(auth_profiles, profile_name)
            if profile_name != "anonymous" and not (headers or cookies):
                row["profiles"][profile_name] = _skipped_cell("not_configured")
                continue
            if profile_name != "anonymous" and not _auth_allowed_for_url(client, url):
                row["profiles"][profile_name] = _skipped_cell("auth_domain_blocked")
                continue

            response = send_request(client, method, url, headers, cookies)
            if response is None:
                row["profiles"][profile_name] = _skipped_cell("no_response")
                continue

            classification = _classify_response(classify_response_func, response, baseline_404)
            summary = summarize_response(response, classification)
            profile_results[profile_name] = summary
            row["profiles"][profile_name] = _summary_cell(summary)

        if not profile_results:
            row["finding"] = "Incomplete"
            matrix_results.append(row)
            continue

        diff = compare_response_summaries(profile_results)

        anonymous_summary = profile_results.get("anonymous")
        if anonymous_summary and private_json_returned(anonymous_summary):
            endpoint_findings.append(
                _finding(
                    title="Authentication bypass in authorization matrix",
                    severity="Critical",
                    category="Authorization Matrix",
                    description="Anonymous request received 200 JSON response containing private-data indicators.",
                    evidence={
                        "url": url,
                        "method": method,
                        "profile": "anonymous",
                        "status": anonymous_summary["status_code"],
                        "private_keys": anonymous_summary.get("private_keys_present", []),
                        "response_type": anonymous_summary["response_type"],
                        "diff": diff,
                    },
                    recommendation="Require authentication middleware on this endpoint.",
                    url=url,
                    response_type=anonymous_summary["response_type"],
                    cwe_id="CWE-306",
                    owasp_category="A01:2021 Broken Access Control",
                    auth_profile="anonymous",
                    authenticated=False,
                )
            )
            already_flagged_profiles.add("anonymous")

        for user_profile in ["normal_user_1", "normal_user_2"]:
            summary = profile_results.get(user_profile)
            expected_statuses = expected.get(user_profile, [])
            if not summary or not expected_statuses or 200 in expected_statuses or summary.get("status_code") != 200:
                continue

            if private_json_returned(summary):
                idor = _looks_like_object_ownership_bypass(raw_path, expected, user_profile)
                endpoint_findings.append(
                    _finding(
                        title="Possible IDOR/BOLA in authorization matrix"
                        if idor
                        else "Possible role bypass in authorization matrix",
                        severity="Critical",
                        category="Authorization Matrix",
                        description=(
                            f"{user_profile} received 200 JSON private-data response for an object it was expected not to access."
                            if idor
                            else f"{user_profile} received 200 JSON private-data response from an endpoint where access was not expected."
                        ),
                        evidence={
                            "url": url,
                            "method": method,
                            "profile": user_profile,
                            "expected": expected_statuses,
                            "actual": summary["status_code"],
                            "private_keys": summary.get("private_keys_present", []),
                            "response_type": summary["response_type"],
                            "diff": diff,
                        },
                        recommendation=(
                            "Enforce object ownership checks on the backend for every user-controlled object identifier."
                            if idor
                            else "Enforce backend role checks. Do not rely on frontend route hiding."
                        ),
                        url=url,
                        response_type=summary["response_type"],
                        cwe_id="CWE-639" if idor else "CWE-862",
                        owasp_category="API1:2023 Broken Object Level Authorization"
                        if idor
                        else "A01:2021 Broken Access Control",
                        auth_profile=user_profile,
                        authenticated=True,
                    )
                )
                already_flagged_profiles.add(user_profile)

        for profile_name, summary in profile_results.items():
            if profile_name in already_flagged_profiles:
                continue
            if expected_status_ok(summary["status_code"], expected, profile_name):
                continue
            if _is_false_positive_response(summary):
                endpoint_findings.append(
                    _suppressed_finding(
                        url,
                        method,
                        profile_name,
                        expected.get(profile_name),
                        summary,
                    )
                )
                continue
            endpoint_findings.append(
                Finding(
                    title="Authorization matrix status mismatch",
                    severity="Medium",
                    category="Authorization Matrix",
                    description=f"{profile_name} received an unexpected status code.",
                    evidence=_evidence(
                        {
                            "url": url,
                            "method": method,
                            "profile": profile_name,
                            "expected": expected.get(profile_name),
                            "actual": summary["status_code"],
                            "response_type": summary["response_type"],
                            "diff": diff,
                        }
                    ),
                    recommendation="Review the expected authorization behavior for this endpoint.",
                    url=url,
                    confidence="Medium",
                    status="suspected",
                    response_type=summary["response_type"],
                    manual_verification_required=True,
                    false_positive_risk="Medium",
                    cwe_id="CWE-863",
                    owasp_category="A01:2021 Broken Access Control",
                    auth_profile=profile_name,
                    authenticated=profile_name != "anonymous",
                    scanner="authorization_matrix",
                    metadata={"preserve_auth_profile": True, "matrix_endpoint": raw_path},
                )
            )

        for profile_name, summary in profile_results.items():
            if summary.get("sensitive_keys_present") and summary.get("has_json"):
                endpoint_findings.append(
                    Finding(
                        title="Sensitive fields exposed in API response",
                        severity="High",
                        category="Excessive Data Exposure",
                        description="API response contains sensitive-looking fields.",
                        evidence=_evidence(
                            {
                                "url": url,
                                "method": method,
                                "profile": profile_name,
                                "sensitive_keys": summary["sensitive_keys_present"],
                                "response_type": summary["response_type"],
                            }
                        ),
                        recommendation="Remove sensitive fields from API responses. Never return secrets, password hashes, reset tokens, or private keys.",
                        url=url,
                        confidence="High",
                        status="confirmed",
                        response_type=summary["response_type"],
                        manual_verification_required=False,
                        false_positive_risk="Low",
                        cwe_id="CWE-200",
                        owasp_category="API3:2023 Broken Object Property Level Authorization",
                        auth_profile=profile_name,
                        authenticated=profile_name != "anonymous",
                        scanner="authorization_matrix",
                        metadata={"preserve_auth_profile": True, "matrix_endpoint": raw_path},
                    )
                )

        findings.extend(endpoint_findings)
        row["finding"] = _row_finding(endpoint_findings, row)
        matrix_results.append(row)

    return findings


def _new_matrix_row(path, method):
    return {
        "endpoint": path,
        "resolved_path": path,
        "method": method,
        "url": "",
        "profiles": {profile: _skipped_cell("not_run") for profile in PROFILES},
        "finding": "Safe",
    }


def _summary_cell(summary):
    status = summary.get("status_code")
    response_type = summary.get("response_type", "unknown")
    return {
        "status_code": status,
        "response_type": response_type,
        "body_length": summary.get("body_length", 0),
        "cell": f"{status} {response_type}",
    }


def _skipped_cell(reason):
    return {
        "status_code": None,
        "response_type": "skipped",
        "cell": f"skipped ({reason})",
        "reason": reason,
    }


def _missing_variables(path, variables):
    missing = []
    for name in VARIABLE_PATTERN.findall(path or ""):
        value = (variables or {}).get(name)
        if value is None or str(value).strip() == "" or str(value).strip().startswith("${"):
            missing.append(name)
    return missing


def _auth_allowed_for_url(client, url):
    hostname = (urlparse(url).hostname or "").lower()
    if not hostname:
        return False
    return any(_domain_matches(hostname, allowed) for allowed in getattr(client, "allowed_auth_domains", []) or [])


def _domain_matches(hostname, allowed_domain):
    allowed = (allowed_domain or "").lower().strip()
    if not allowed:
        return False
    if allowed.startswith("*."):
        suffix = allowed[1:]
        return hostname.endswith(suffix) and hostname != allowed[2:]
    if allowed.startswith("."):
        return hostname.endswith(allowed)
    return hostname == allowed


def _looks_like_object_ownership_bypass(raw_path, expected, profile_name):
    if "{normal_user_2_id}" in raw_path and profile_name == "normal_user_1":
        return True
    if "{normal_user_1_id}" in raw_path and profile_name == "normal_user_2":
        return True
    if profile_name == "normal_user_1":
        return 200 not in expected.get("normal_user_1", []) and 200 in expected.get("normal_user_2", [])
    if profile_name == "normal_user_2":
        return 200 not in expected.get("normal_user_2", []) and 200 in expected.get("normal_user_1", [])
    return False


def _is_false_positive_response(summary):
    return summary.get("status_code") == 200 and (is_html_fallback_type(summary.get("response_type")))


def _classify_response(classify_response_func, response, baseline_404):
    try:
        return classify_response_func(response, baseline_404)
    except TypeError:
        return classify_response_func(response)


def _suppressed_finding(url, method, profile_name, expected, summary):
    return Finding(
        title="Authorization matrix response suppressed as non-API content",
        severity="Info",
        category="Authorization Matrix",
        description="The endpoint returned 200, but response classification indicates fallback, login, redirect, or non-API content.",
        evidence=_evidence(
            {
                "url": url,
                "method": method,
                "profile": profile_name,
                "expected": expected,
                "actual": summary.get("status_code"),
                "response_type": summary.get("response_type"),
            }
        ),
        recommendation="Confirm the configured endpoint path is an API route and not a frontend route fallback.",
        url=url,
        confidence="High",
        status="false_positive_suppressed",
        response_type=summary.get("response_type"),
        manual_verification_required=False,
        false_positive_risk="High",
        cwe_id="CWE-863",
        owasp_category="A01:2021 Broken Access Control",
        auth_profile=profile_name,
        authenticated=profile_name != "anonymous",
        scanner="authorization_matrix",
        metadata={"preserve_auth_profile": True},
    )


def _finding(
    title,
    severity,
    category,
    description,
    evidence,
    recommendation,
    url,
    response_type,
    cwe_id,
    owasp_category,
    auth_profile,
    authenticated,
):
    return Finding(
        title=title,
        severity=severity,
        category=category,
        description=description,
        evidence=_evidence(evidence),
        recommendation=recommendation,
        url=url,
        confidence="High",
        status="confirmed",
        response_type=response_type,
        manual_verification_required=False,
        false_positive_risk="Low",
        cwe_id=cwe_id,
        owasp_category=owasp_category,
        auth_profile=auth_profile,
        authenticated=authenticated,
        scanner="authorization_matrix",
        metadata={"preserve_auth_profile": True, "matrix_endpoint": evidence.get("url", url)},
    )


def _row_finding(endpoint_findings, row):
    if any(f.title == "Authentication bypass in authorization matrix" for f in endpoint_findings):
        return "Auth bypass"
    if any("IDOR/BOLA" in f.title for f in endpoint_findings):
        return "IDOR/BOLA suspected"
    if any("role bypass" in f.title.lower() for f in endpoint_findings):
        return "Role bypass"
    if any("Sensitive fields" in f.title for f in endpoint_findings):
        return "Sensitive exposure"
    if any(f.status == "suspected" for f in endpoint_findings):
        return "Status mismatch"
    if any(f.status == "false_positive_suppressed" for f in endpoint_findings):
        return "False positive suppressed"
    if any(cell.get("response_type") == "skipped" for cell in row["profiles"].values()):
        return "Incomplete"
    return "Safe"


def _evidence(data):
    return json.dumps(data, indent=2, sort_keys=True)
