"""
Scanner: race-condition test templates.

Active concurrent request testing is intentionally not automated by default.
"""

from core.finding import Finding
from core.scanner_registry import scanner_metadata


SCANNER_METADATA = scanner_metadata("race_condition")


SCENARIOS = {
    "double coupon apply": "Apply the same coupon twice concurrently with the same account and verify only one redemption is counted.",
    "double payment callback": "Replay two authorized test payment callbacks concurrently and verify idempotent handling.",
    "double signup reward": "Trigger signup/referral reward issuance concurrently and verify a single reward grant.",
    "double booking": "Submit two booking requests for the same limited slot and verify only one succeeds.",
    "double credit redemption": "Redeem credits twice concurrently and verify balance cannot go negative.",
}


def scan_race_condition_templates(enabled=False, scenarios=None):
    if not enabled:
        return [
            Finding(
                title="Race-condition tests disabled by policy",
                severity="Info",
                category="Race Condition",
                description="Controlled duplicate-request tests are disabled by default and should run only in staging or with explicit authorization.",
                evidence="Enable race_condition.enabled=true for a staging run after configuring disposable workflows.",
                recommendation="Use the generated scenarios as manual/staging test plans for idempotency and locking controls.",
                confidence="High",
                status="informational",
                response_type="test_plan",
                false_positive_risk="Low",
                cwe_id="CWE-362",
            )
        ]

    selected = scenarios or list(SCENARIOS.keys())
    evidence = "\n".join(f"- {name}: {SCENARIOS.get(name, name)}" for name in selected)
    return [
        Finding(
            title="Race-condition controlled test plan",
            severity="Info",
            category="Race Condition",
            description="Run these duplicate-request tests only with disposable state and explicit authorization.",
            evidence=evidence,
            recommendation="Execute controlled concurrent requests in staging and confirm server-side idempotency, locks, and transaction boundaries.",
            confidence="High",
            status="informational",
            response_type="test_plan",
            false_positive_risk="Low",
            cwe_id="CWE-362",
        )
    ]
