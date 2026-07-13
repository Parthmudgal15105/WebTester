from __future__ import annotations

import re
from typing import Any

from .models import CorrelatedFinding, ObservedFinding
from .probability import score_finding
from .taxonomy import taxonomy_for


NO_DIRECT_MATCH = "No direct Metasploit module match; assessed through web application attack taxonomy."


def correlate_findings(
    findings: list[ObservedFinding],
    metasploit_modules: list[dict[str, Any]] | None = None,
    max_matches: int = 5,
) -> list[CorrelatedFinding]:
    modules = metasploit_modules or []
    correlated = []
    for finding in findings:
        matches = _match_modules(finding, modules, max_matches=max_matches)
        if matches and finding.exploit_maturity in {"theoretical", "none"}:
            finding.exploit_maturity = "metasploit"
        score = score_finding(finding)
        direct = bool(matches)
        correlated.append(
            CorrelatedFinding(
                finding_id=finding.finding_id,
                title=finding.title,
                severity=finding.severity,
                source=finding.source,
                attack_class=finding.attack_class,
                observed_evidence=finding.observed_evidence,
                matching_metasploit_modules=matches,
                cves=sorted(set(finding.cves + [cve for match in matches for cve in match.get("cves", [])])),
                exploit_maturity=finding.exploit_maturity,
                preconditions=finding.preconditions,
                safe_validation_steps=_safe_validation_steps(finding, direct),
                prohibited_validation_steps=_prohibited_steps(finding),
                probability=score.probability,
                confidence=score.confidence,
                proof_level=score.proof_level,
                probability_explanation=score.explanation,
                remediation=finding.remediation,
                owner=finding.owner,
                priority=finding.priority,
                direct_metasploit_match=direct,
                metasploit_correlation_note="" if direct else NO_DIRECT_MATCH,
                metadata={
                    **finding.metadata,
                    "probability_factors": score.factors,
                    "increase_score_conditions": score.increase_score_conditions,
                    "decrease_score_conditions": score.decrease_score_conditions,
                },
            )
        )
    return correlated


def _match_modules(finding: ObservedFinding, modules: list[dict[str, Any]], max_matches: int) -> list[dict[str, Any]]:
    if not modules:
        return []
    taxonomy = taxonomy_for(finding.attack_class)
    finding_cves = {cve.upper() for cve in finding.cves}
    keywords = set(taxonomy.metasploit_keywords)
    keywords.update(_keywords_from_text(finding.title))
    keywords.update(_keywords_from_text(" ".join(finding.impact)))
    if finding.attack_class in {
        "exposed_frontend_secrets",
        "sensitive_browser_storage",
        "sensitive_logging_leakage",
        "auth_session_weakness",
        "username_profile_enumeration",
        "api_surface",
        "api_surface_public_read",
    }:
        return []

    scored = []
    for module in modules:
        haystack = " ".join(
            [
                str(module.get("module_path", "")),
                str(module.get("name", "")),
                str(module.get("description", "")),
                " ".join(module.get("cves", []) or []),
                " ".join(service for service in module.get("required_services_ports", []) or []),
            ]
        ).lower()
        score = 0
        module_cves = {str(cve).upper() for cve in module.get("cves", []) or []}
        if finding_cves and finding_cves.intersection(module_cves):
            score += 10
        for keyword in keywords:
            keyword = keyword.lower().strip()
            if keyword and keyword in haystack:
                score += 1
        if finding.attack_class == "unsafe_file_upload" and any(
            term in haystack for term in ("upload", "file", "web shell")
        ):
            score += 2
        if finding.attack_class == "ssrf" and "ssrf" in haystack:
            score += 4
        if finding.attack_class == "xss" and ("xss" in haystack or "cross site scripting" in haystack):
            score += 4
        if finding.attack_class == "vulnerable_dependency_cve" and module_cves:
            score += 2
        if score > 0:
            scored.append((score, module))

    scored.sort(key=lambda item: (-item[0], item[1].get("module_path", "")))
    return [_safe_module_summary(module, score) for score, module in scored[:max_matches]]


def _safe_module_summary(module: dict[str, Any], score: int) -> dict[str, Any]:
    return {
        "module_path": module.get("module_path", ""),
        "name": module.get("name", ""),
        "rank": module.get("rank", ""),
        "cves": module.get("cves", []) or [],
        "disclosure_date": module.get("disclosure_date", ""),
        "check_method": bool(module.get("check_method")),
        "remote": bool(module.get("remote")),
        "authenticated": bool(module.get("authenticated")),
        "required_services_ports": module.get("required_services_ports", []) or [],
        "correlation_score": score,
    }


def _safe_validation_steps(finding: ObservedFinding, direct_metasploit_match: bool) -> list[str]:
    steps = [
        "Confirm the observed evidence in source code, configuration, or safe response metadata.",
        "Verify compensating controls with read-only or owned-object tests only.",
    ]
    if direct_metasploit_match:
        steps.append(
            "Use Metasploit metadata only to identify affected products, CVEs, references, rank, and conceptual check prerequisites."
        )
        steps.append(
            "If a module has a check method, model the defensive signal conceptually; do not invoke it outside an explicitly owned lab target."
        )
    if finding.proof_level == "P2":
        steps.append("Use explicitly provided owned credentials and avoid printing or storing secret values.")
    if finding.attack_class == "idor_bola":
        steps.append("Validate with two owned test users and owned test objects only.")
    if finding.attack_class == "unsafe_file_upload":
        steps.append("Use harmless test files only and verify policy decisions without uploading executable payloads.")
    return steps


def _prohibited_steps(finding: ObservedFinding) -> list[str]:
    steps = [
        "Do not execute exploit payloads against real public targets.",
        "Do not run destructive checks or brute-force object identifiers.",
        "Do not print, persist, or exfiltrate secrets.",
    ]
    if finding.attack_class == "unsafe_file_upload":
        steps.append("Do not upload malware, web shells, persistence mechanisms, or bypass tooling.")
    if finding.attack_class == "idor_bola":
        steps.append("Do not access objects belonging to real users or third parties.")
    return steps


def _keywords_from_text(text: str) -> set[str]:
    stop = {"the", "and", "with", "route", "api", "detected", "client", "side"}
    return {word for word in re.findall(r"[A-Za-z][A-Za-z0-9_-]{2,}", text or "") if word.lower() not in stop}
