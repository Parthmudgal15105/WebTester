from __future__ import annotations

from .models import CorrelatedFinding


def evaluate_ci_gates(findings: list[CorrelatedFinding]) -> list[dict[str, str]]:
    failures: list[dict[str, str]] = []
    for finding in findings:
        metadata = finding.metadata or {}
        key_class = str(metadata.get("key_class", "")).lower()
        source = finding.source
        title = finding.title.lower()
        route_risk = str(metadata.get("route_risk", "")).lower()

        if source == "frontend_static" and key_class in {"service_role_or_private", "private", "service_role"}:
            failures.append(_failure(finding, "service_role/private Supabase key in frontend"))
        elif (
            source == "frontend_static"
            and finding.attack_class == "exposed_frontend_secrets"
            and finding.severity == "Critical"
        ):
            failures.append(_failure(finding, "hardcoded private credential in frontend"))
        elif (
            source == "frontend_static" and "senddefaultpii=true" in " ".join(metadata.get("unsafe_flags", [])).lower()
        ):
            failures.append(_failure(finding, "Sentry sendDefaultPii enabled"))
        elif source == "frontend_static" and finding.attack_class == "sensitive_browser_storage":
            failures.append(_failure(finding, "sensitive browser storage key"))
        elif source == "safe_http" and finding.finding_id.startswith("public-sensitive-route"):
            failures.append(_failure(finding, "public unauthenticated access to known-sensitive route"))
        elif (
            source == "safe_http"
            and route_risk in {"write_upload", "file_download_view"}
            and "auth" in title
            and finding.severity in {"High", "Critical"}
        ):
            failures.append(_failure(finding, "missing auth checks on upload/download route"))
        elif (
            finding.attack_class == "vulnerable_dependency_cve"
            and finding.severity == "Critical"
            and finding.exploit_maturity in {"metasploit", "public_poc"}
        ):
            failures.append(_failure(finding, "critical dependency CVE with public exploit maturity"))
    return failures


def _failure(finding: CorrelatedFinding, reason: str) -> dict[str, str]:
    return {
        "finding_id": finding.finding_id,
        "title": finding.title,
        "reason": reason,
        "priority": finding.priority,
    }
