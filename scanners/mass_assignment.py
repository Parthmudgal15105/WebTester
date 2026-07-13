"""
Scanner: Object Property Authorization / Mass Assignment

This module is intentionally gated by HttpClient state-changing controls. It
only runs against explicitly configured endpoints and never runs by default
safe mode.
"""

from core.finding import Finding
from core.response_classifier import ResponseType, classify_response
from core.scanner_registry import scanner_metadata
from core.utils import join_url


SCANNER_METADATA = scanner_metadata("mass_assignment")


DEFAULT_PAYLOAD = {
    "name": "WebTester Property Check",
    "role": "admin",
    "isAdmin": True,
    "plan": "premium",
    "credits": 999999,
    "paymentStatus": "paid",
}

PROTECTED_FIELDS = {"role", "isAdmin", "plan", "credits", "paymentStatus"}


def scan_mass_assignment(client, base_url, endpoints, payload=None, baseline_404=None):
    findings = []
    payload = payload or DEFAULT_PAYLOAD
    if not getattr(client, "allow_state_changing_requests", False):
        return [_skipped()]

    for endpoint in endpoints or []:
        url = join_url(base_url, endpoint)
        res = client.request("PATCH", url, json=payload, headers={"Accept": "application/json"})
        if not res:
            continue
        classification = classify_response(res, baseline_404)
        if classification["type"] != ResponseType.JSON_API:
            continue
        try:
            data = res.json()
        except ValueError:
            continue

        accepted = sorted(field for field in PROTECTED_FIELDS if _field_value_present(data, field, payload.get(field)))
        if not accepted:
            continue
        findings.append(
            Finding(
                title=f"Protected fields appear writable: {endpoint}",
                severity="High",
                category="Authorization / Mass Assignment",
                description="The API response reflected protected fields from a mass-assignment probe.",
                evidence=f"Accepted/reflected protected fields: {accepted}\nStatus: {res.status_code}",
                recommendation="Use server-side allowlists for writable fields and ignore role, plan, payment, and credit fields from client input.",
                url=url,
                confidence="Medium",
                status="suspected",
                response_type=classification["type"],
                manual_verification_required=True,
                false_positive_risk="Medium",
                cwe_id="CWE-915",
                owasp_category="API3:2023 Broken Object Property Level Authorization",
            )
        )

    return findings


def _field_value_present(data, key, value):
    if isinstance(data, dict):
        for item_key, item in data.items():
            if item_key == key and item == value:
                return True
            if _field_value_present(item, key, value):
                return True
    elif isinstance(data, list):
        return any(_field_value_present(item, key, value) for item in data[:20])
    return False


def _skipped():
    return Finding(
        title="Mass-assignment checks skipped by safe mode",
        severity="Info",
        category="Authorization / Mass Assignment",
        description="Mass-assignment probes require explicit state-changing request permission.",
        evidence="Set --allow-state-changing-requests and configure authorization.mass_assignment_endpoints to run this module.",
        recommendation="Run this module only in an authorized test environment with disposable data.",
        confidence="High",
        status="informational",
        response_type="not_run",
        false_positive_risk="Low",
    )
