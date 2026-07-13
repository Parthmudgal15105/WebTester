"""
Non-destructive finding verification helpers.

This is intentionally not an exploitation framework. It reruns the same safe
evidence checks used by the scanner so owners can confirm whether reported
findings still reproduce.
"""

from urllib.parse import urlparse

from core.fingerprints import fingerprint_for_report_item
from core.report_diff import load_report
from core.response_classifier import ResponseType, classify_response
from scanners.auth import _parse_json, _private_data_keys
from scanners.exposed_files import file_content_match


def verify_report(client, report_path, finding_index=None):
    report = load_report(report_path)
    findings = report.get("findings", [])
    if finding_index is not None:
        findings = [findings[int(finding_index)]]

    results = []
    for idx, finding in enumerate(findings):
        result = verify_finding(client, finding)
        result["index"] = int(finding_index) if finding_index is not None else idx
        results.append(result)
    return results


def verify_finding(client, finding):
    url = finding.get("url")
    if not url:
        return _result(finding, "not_verifiable", "Finding has no URL.")

    category = (finding.get("category") or "").lower()
    title = (finding.get("title") or "").lower()

    if "open redirect" in category or "open redirect" in title:
        return _verify_open_redirect(client, finding)

    if "authentication" in category:
        return _verify_auth(client, finding)

    if "exposure" in category or "information disclosure" in category or "exposed" in title:
        return _verify_exposure(client, finding)

    return _verify_basic_response(client, finding)


def _verify_open_redirect(client, finding):
    url = finding.get("url")
    res = client.request("GET", url, allow_redirects=False)
    if not res:
        return _result(finding, "not_reproduced", "No response.")

    location = res.headers.get("Location", "")
    host = urlparse(location).netloc.lower()
    if res.status_code in {301, 302, 303, 307, 308} and host == "evil-attacker-site.com":
        return _result(finding, "reproduced", f"Redirect status {res.status_code} with external Location: {location}")
    return _result(finding, "not_reproduced", f"Status {res.status_code}, Location: {location or '<none>'}")


def _verify_auth(client, finding):
    url = finding.get("url")
    res = client.request("GET", url, headers={"Accept": "application/json"})
    if not res:
        return _result(finding, "not_reproduced", "No response.")

    classification = classify_response(res)
    if res.status_code in {401, 403} or classification["type"] in {ResponseType.UNAUTHORIZED, ResponseType.FORBIDDEN}:
        return _result(finding, "not_reproduced", f"Endpoint now denies unauthenticated access: {res.status_code}.")

    if res.status_code == 200 and classification["type"] == ResponseType.JSON_API:
        private_keys = _private_data_keys(_parse_json(res))
        if private_keys:
            return _result(finding, "reproduced", f"200 JSON with private fields: {private_keys}")
        return _result(
            finding, "needs_manual_review", "200 JSON returned, but private data indicators were not present."
        )

    return _result(finding, "not_reproduced", f"Response type {classification['type']} with status {res.status_code}.")


def _verify_exposure(client, finding):
    url = finding.get("url")
    res = client.request("GET", url)
    if not res:
        return _result(finding, "not_reproduced", "No response.")

    path = urlparse(url).path
    matched, evidence = file_content_match(path, res.text)
    if res.status_code == 200 and matched:
        return _result(finding, "reproduced", evidence)
    return _result(finding, "not_reproduced", f"Status {res.status_code}; no file-specific signature matched.")


def _verify_basic_response(client, finding):
    url = finding.get("url")
    res = client.request("GET", url)
    if not res:
        return _result(finding, "not_reproduced", "No response.")
    classification = classify_response(res)
    return _result(finding, "observed", f"Status {res.status_code}; response type {classification['type']}.")


def _result(finding, status, evidence):
    return {
        "fingerprint": fingerprint_for_report_item(finding),
        "title": finding.get("title"),
        "url": finding.get("url"),
        "verification_status": status,
        "evidence": evidence,
        "safe_mode": True,
    }
