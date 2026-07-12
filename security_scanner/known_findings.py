from __future__ import annotations

from .frontend_checks import classify_api_routes
from .models import ObservedFinding


KNOWN_APP_ROUTES = {
    "/api/results",
    "/api/upload",
    "/api/view",
    "/api/download",
    "/api/pfp/:username",
    "/api/subjects",
    "/api/courses",
}


def modeled_known_findings() -> list[ObservedFinding]:
    """Represent user-supplied current findings as assumptions, not confirmed defects."""
    findings = classify_api_routes(KNOWN_APP_ROUTES, source="known_model")
    findings.extend([
        ObservedFinding(
            finding_id="known-upload-flow-server-issued-url-direct-put",
            title="Upload flow uses server-issued upload URL and direct PUT",
            attack_class="unsafe_file_upload",
            observed_evidence=(
                "Known architecture: server issues upload URL/key, browser uploads with direct PUT, "
                "then records metadata through Supabase insert."
            ),
            source="known_model",
            severity="Medium",
            confidence="Medium",
            evidence_strength="inferred",
            proof_level="P0",
            impact=["file_disclosure", "data_exposure"],
            missing_controls=[
                "signed URL expiry verification",
                "MIME validation",
                "magic-byte validation",
                "object key unpredictability",
                "post-upload authorization checks",
            ],
            remediation=(
                "Issue short-lived signed upload URLs only after authentication and authorization, "
                "validate content server-side, and keep uploaded objects private unless explicitly published."
            ),
            owner="backend",
            priority="P2",
        ),
        ObservedFinding(
            finding_id="known-student-result-sensitive-flow",
            title="Application handles student/result credentials and private academic data",
            attack_class="sensitive_data_exposure",
            observed_evidence=(
                "Known data classes include usernames, passwords, CAPTCHA/session IDs, enrollment numbers, "
                "student/result data, and uploaded files."
            ),
            source="known_model",
            severity="Medium",
            confidence="Medium",
            evidence_strength="inferred",
            proof_level="P0",
            impact=["data_exposure", "account_takeover"],
            missing_controls=[
                "strict logging scrubbing",
                "browser storage minimization",
                "rate limiting",
                "generic errors",
                "object-level authorization",
            ],
            remediation=(
                "Treat result/student flows as sensitive. Minimize client persistence, scrub telemetry, "
                "rate-limit lookup flows, and verify object-level authorization on every data access."
            ),
            owner="application-security",
            priority="P1",
        ),
    ])
    return findings

