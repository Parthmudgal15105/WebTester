from __future__ import annotations

from .models import ObservedFinding, ProbabilityScore


EXPOSURE_WEIGHTS = {
    "public_internet": 1.0,
    "authenticated_only": 0.65,
    "internal_only": 0.35,
    "local_only": 0.2,
}

EXPLOIT_MATURITY_WEIGHTS = {
    "metasploit": 1.0,
    "public_poc": 0.8,
    "documented_technique": 0.55,
    "theoretical": 0.35,
    "none": 0.2,
}

EVIDENCE_WEIGHTS = {
    "direct_code": 0.9,
    "response_header": 0.8,
    "response_body": 0.8,
    "safe_active": 0.85,
    "authenticated_safe": 0.9,
    "inferred": 0.45,
}

IMPACT_WEIGHTS = {
    "code_execution": 1.0,
    "account_takeover": 0.9,
    "privilege_escalation": 0.85,
    "file_disclosure": 0.75,
    "data_exposure": 0.7,
    "auth_bypass": 0.85,
    "service_disruption": 0.6,
}

CONFIDENCE_FACTORS = {
    "High": 1.0,
    "Medium": 0.88,
    "Low": 0.72,
}

PRECONDITION_PENALTIES = {
    "auth required": 0.12,
    "specific version required": 0.14,
    "user interaction required": 0.12,
    "owned test object required": 0.08,
    "lab only": 0.2,
}

CONTROL_CREDITS = {
    "rls": 0.08,
    "authz": 0.1,
    "authorization": 0.1,
    "rate limit": 0.07,
    "mime": 0.06,
    "magic": 0.06,
    "signed url": 0.08,
    "csp": 0.06,
    "waf": 0.06,
    "scrubbing": 0.06,
}


def score_finding(finding: ObservedFinding) -> ProbabilityScore:
    exposure = EXPOSURE_WEIGHTS.get(finding.exposure, 0.55)
    maturity = EXPLOIT_MATURITY_WEIGHTS.get(finding.exploit_maturity, 0.35)
    evidence = EVIDENCE_WEIGHTS.get(finding.evidence_strength, 0.45)
    impact = max([IMPACT_WEIGHTS.get(item, 0.45) for item in finding.impact] or [0.45])
    missing_controls = min(1.0, 0.35 + 0.1 * len(finding.missing_controls))
    precondition_penalty = _precondition_penalty(finding.preconditions)
    control_credit = _control_credit(finding.compensating_controls)

    weighted = (
        exposure * 0.22
        + maturity * 0.18
        + max(0.1, 1.0 - precondition_penalty) * 0.14
        + evidence * 0.18
        + impact * 0.18
        + missing_controls * 0.10
    )
    probability = weighted - control_credit
    probability *= CONFIDENCE_FACTORS.get(finding.confidence, 0.88)
    probability = round(max(0.0, min(1.0, probability)), 2)

    explanation = (
        f"Score uses exposure={finding.exposure}, maturity={finding.exploit_maturity}, "
        f"evidence={finding.evidence_strength}, impact={','.join(finding.impact) or 'unspecified'}, "
        f"missing_controls={len(finding.missing_controls)}, controls={len(finding.compensating_controls)}, "
        f"confidence={finding.confidence}."
    )
    return ProbabilityScore(
        probability=probability,
        confidence=finding.confidence,
        proof_level=finding.proof_level,
        explanation=explanation,
        factors={
            "exposure": exposure,
            "exploit_maturity": maturity,
            "precondition_penalty": round(precondition_penalty, 2),
            "evidence_strength": evidence,
            "impact": impact,
            "missing_controls": missing_controls,
            "compensating_control_credit": round(control_credit, 2),
        },
        increase_score_conditions=_increase_conditions(finding),
        decrease_score_conditions=_decrease_conditions(finding),
    )


def _precondition_penalty(preconditions: list[str]) -> float:
    penalty = 0.0
    joined = " | ".join(preconditions).lower()
    for marker, value in PRECONDITION_PENALTIES.items():
        if marker in joined:
            penalty += value
    return min(0.45, penalty)


def _control_credit(controls: list[str]) -> float:
    credit = 0.0
    joined_controls = [control.lower() for control in controls]
    for marker, value in CONTROL_CREDITS.items():
        if any(marker in control for control in joined_controls):
            credit += value
    return min(0.3, credit)


def _increase_conditions(finding: ObservedFinding) -> list[str]:
    conditions = []
    if finding.evidence_strength == "inferred":
        conditions.append("Direct code evidence or safe response evidence confirms the behavior.")
    if finding.exploit_maturity in {"theoretical", "none"}:
        conditions.append("A public PoC, CVE, or Metasploit metadata match is identified.")
    if finding.proof_level == "P0":
        conditions.append("Safe active validation (P1/P2) confirms the route or control gap.")
    if finding.exposure != "public_internet":
        conditions.append("The affected route or asset is reachable from the public internet.")
    return conditions or ["More sensitive impact or fewer compensating controls are confirmed."]


def _decrease_conditions(finding: ObservedFinding) -> list[str]:
    conditions = []
    if not finding.compensating_controls:
        conditions.append(
            "RLS, object-level authorization, signed URLs, rate limits, or logging scrubbers are verified."
        )
    if finding.exposure == "public_internet":
        conditions.append("The affected surface is confirmed to require authentication or is internal-only.")
    conditions.append(
        "The finding is shown to be a test fixture, unreachable code path, or intentionally public low-risk data."
    )
    return conditions
