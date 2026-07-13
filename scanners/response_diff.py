"""
Scanner: Response Diff Matrix

Compares the same endpoint across anonymous, normal, second-user, and admin
profiles to identify suspicious authorization differences.
"""

import json

from core.finding import Finding
from core.response_classifier import ResponseType
from core.response_diff import compare_response_matrix
from core.scanner_registry import scanner_metadata
from core.utils import join_url


SCANNER_METADATA = scanner_metadata("response_diff")


def scan_response_diff(client_by_profile, base_url, endpoints, baseline_404=None):
    findings = []
    if not client_by_profile or not endpoints:
        return findings

    for endpoint in endpoints:
        responses = {}
        url = join_url(base_url, endpoint)
        for profile, client in client_by_profile.items():
            res = client.request("GET", url, headers={"Accept": "application/json"}, use_auth=(profile != "anonymous"))
            if res:
                responses[profile] = res

        diff = compare_response_matrix(responses, baseline_404)
        summaries = diff["summaries"]
        if not summaries:
            continue

        if diff["anonymous_json_private_data"]:
            findings.append(
                Finding(
                    title=f"Anonymous access returned private JSON data: {endpoint}",
                    severity="Critical",
                    category="Authorization",
                    description="The endpoint returned 200 JSON API data with private-data indicators to an anonymous request.",
                    evidence=_evidence(diff),
                    recommendation="Require authentication before returning user/account JSON data.",
                    url=url,
                    confidence="High",
                    status="confirmed",
                    response_type=ResponseType.JSON_API,
                    false_positive_risk="Low",
                    cwe_id="CWE-306",
                    owasp_category="API1:2023 Broken Object Level Authorization",
                    auth_profile="anonymous",
                    authenticated=False,
                )
            )
            continue

        if diff["normal_and_admin_same_json"]:
            findings.append(
                Finding(
                    title=f"Normal user and admin receive same JSON shape: {endpoint}",
                    severity="Medium",
                    category="Authorization",
                    description="A normal user and admin profile both received 200 JSON with the same field set from an authorization-sensitive endpoint.",
                    evidence=_evidence(diff),
                    recommendation="Confirm role-specific fields and endpoints enforce server-side authorization.",
                    url=url,
                    confidence="Medium",
                    status="suspected",
                    response_type=ResponseType.JSON_API,
                    manual_verification_required=True,
                    false_positive_risk="Medium",
                    cwe_id="CWE-862",
                    owasp_category="API5:2023 Broken Function Level Authorization",
                )
            )

        if diff["normal_user_1_matches_user_2"]:
            findings.append(
                Finding(
                    title=f"Two normal users received identical JSON body: {endpoint}",
                    severity="High",
                    category="Authorization / IDOR",
                    description="normal_user_1 and normal_user_2 received identical 200 JSON response bodies.",
                    evidence=_evidence(diff),
                    recommendation="Verify object ownership checks and avoid exposing user-owned resources by predictable IDs.",
                    url=url,
                    confidence="Medium",
                    status="suspected",
                    response_type=ResponseType.JSON_API,
                    manual_verification_required=True,
                    false_positive_risk="Medium",
                    cwe_id="CWE-639",
                    owasp_category="API1:2023 Broken Object Level Authorization",
                )
            )

    return findings


def _evidence(diff):
    return json.dumps(diff, indent=2, sort_keys=True)
