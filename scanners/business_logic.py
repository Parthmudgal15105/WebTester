"""
Scanner: Business Logic Test Templates

These are guided test plans, not automated exploitation. They make report scope
explicit and give testers repeatable workflows for cases normal DAST misses.
"""

from core.finding import Finding
from core.scanner_registry import scanner_metadata


SCANNER_METADATA = scanner_metadata("business_logic")


TEMPLATES = {
    "coupon reuse": "Create a coupon, redeem it once, then retry redemption from the same and second account. Confirm server rejects repeat use.",
    "payment amount tampering": "Capture create-order/confirm-payment APIs and confirm amount, currency, plan, and tax are calculated server-side.",
    "plan upgrade without payment": "Attempt upgrade flow interruption before payment confirmation and verify plan remains unchanged.",
    "credit balance manipulation": "Attempt client-side credit/coin balance changes and confirm server ignores client-provided credit fields.",
    "free trial reset": "Create trial, cancel/re-register, and confirm trial eligibility is server-side and abuse resistant.",
    "order status manipulation": "Attempt status changes like paid/shipped/refunded from non-admin accounts and confirm authorization.",
    "booking unavailable slot": "Attempt booking unavailable or already-reserved slots and confirm server-side availability checks.",
    "duplicate form submission": "Submit same state-changing request twice and confirm idempotency or duplicate prevention.",
    "race condition on limited resource": "Run controlled concurrent requests against a limited item and confirm no over-allocation.",
    "referral abuse": "Attempt self-referral, duplicate referral, and referral from disposable accounts; confirm anti-abuse checks.",
}


def scan_business_logic_templates(enabled_templates=None):
    enabled = enabled_templates or list(TEMPLATES.keys())
    selected = {name: TEMPLATES[name] for name in enabled if name in TEMPLATES}
    if not selected:
        selected = TEMPLATES

    evidence = "\n".join(f"- {name}: {steps}" for name, steps in selected.items())
    return [
        Finding(
            title="Business logic test templates",
            severity="Info",
            category="Business Logic",
            description="Guided workflows for high-value business logic testing that requires domain context.",
            evidence=evidence,
            recommendation="Execute these workflows manually with disposable test accounts and record request/response evidence.",
            confidence="High",
            status="informational",
            response_type="test_plan",
            false_positive_risk="Low",
            owasp_category="WSTG-BUSL Business Logic Testing",
        )
    ]
