from __future__ import annotations

import csv
import json
from pathlib import Path

from .models import CorrelatedFinding, SecurityReport
from .taxonomy import taxonomy_for


def write_reports(report: SecurityReport, output_dir: str | Path = "reports/security") -> dict[str, str]:
    output = Path(output_dir)
    output.mkdir(parents=True, exist_ok=True)
    paths = {
        "json": str(output / "security-report.json"),
        "markdown": str(output / "security-report.md"),
        "csv": str(output / "attack-probability-matrix.csv"),
        "checklist": str(output / "remediation-checklist.md"),
    }
    Path(paths["json"]).write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    Path(paths["markdown"]).write_text(render_markdown_report(report), encoding="utf-8")
    write_probability_matrix(report.findings, paths["csv"])
    Path(paths["checklist"]).write_text(render_remediation_checklist(report.findings), encoding="utf-8")
    return paths


def render_markdown_report(report: SecurityReport) -> str:
    findings = sorted(report.findings, key=lambda f: (-f.probability, f.priority, f.finding_id))
    lines = [
        "# Security Report",
        "",
        "## Executive summary",
        "",
        f"- Generated: {report.generated_at}",
        f"- Safe mode: `{str(report.safe_mode).lower()}`",
        f"- Lab mode: `{str(report.lab_mode).lower()}`",
        f"- Findings assessed: {len(findings)}",
        f"- CI gate failures: {len(report.ci_failures)}",
        "",
        "This report estimates exploitability probability from observed evidence, prerequisites, impact, exploit maturity, and compensating controls. It does not claim exploit certainty.",
        "",
        "## Confirmed findings",
        "",
    ]
    confirmed = [f for f in findings if f.confidence == "High" and f.proof_level in {"P0", "P1", "P2"}]
    if not confirmed:
        lines.append("- No high-confidence confirmed exploitability findings were produced by the safe scanner.")
    for finding in confirmed:
        lines.append(_finding_bullet(finding))

    lines.extend(["", "## Likely attack paths", ""])
    attack_paths = _likely_attack_paths(findings)
    lines.extend(
        [f"- {path}" for path in attack_paths]
        or ["- No likely multi-step path could be established from current evidence."]
    )

    lines.extend(["", "## Metasploit correlation", ""])
    for finding in findings:
        if finding.direct_metasploit_match:
            modules = ", ".join(module.get("module_path", "") for module in finding.matching_metasploit_modules[:3])
            lines.append(f"- `{finding.finding_id}` maps to metadata: {modules}")
        else:
            lines.append(f"- `{finding.finding_id}`: {finding.metasploit_correlation_note}")

    lines.extend(["", "## Probability matrix", ""])
    lines.append("| Finding | Attack class | Probability | Confidence | Proof | Maturity | Priority |")
    lines.append("| --- | --- | ---: | --- | --- | --- | --- |")
    for finding in findings:
        lines.append(
            f"| {_md(finding.title)} | `{finding.attack_class}` | {finding.probability:.2f} | "
            f"{finding.confidence} | {finding.proof_level} | {finding.exploit_maturity} | {finding.priority} |"
        )

    lines.extend(["", "## Required fixes", ""])
    required = [f for f in findings if f.priority in {"P0", "P1", "P2"}]
    for finding in required:
        lines.append(f"- **{finding.priority}** {_md(finding.title)}: {_md(finding.remediation)}")
    if not required:
        lines.append("- No P0-P2 fixes were produced by current evidence.")

    lines.extend(["", "## Verification checklist", ""])
    for finding in findings:
        lines.append(
            f"- `{finding.finding_id}`: {finding.safe_validation_steps[0] if finding.safe_validation_steps else 'Review evidence safely.'}"
        )

    lines.extend(["", "## False positives / assumptions", ""])
    for assumption in report.assumptions:
        lines.append(f"- {_md(assumption)}")
    if not report.assumptions:
        lines.append(
            "- Static source findings may include unreachable code unless build reachability is separately confirmed."
        )
    lines.append(
        "- Metasploit correlation is metadata-only and does not imply a module is applicable to this application."
    )

    lines.extend(["", "## Safe retest plan", ""])
    lines.extend(
        [
            "- Re-run static checks after remediation and confirm no private/service_role keys, sensitive localStorage keys, or unsafe Sentry flags remain.",
            "- Use HEAD/OPTIONS and bounded GET requests only for unauthenticated checks.",
            "- Use owned test accounts and owned test objects only for IDOR, upload, view, and download validation.",
            "- Keep LAB_MODE disabled unless testing an isolated owned lab system.",
            "- Do not run P4 destructive/prohibited validation steps.",
            "",
        ]
    )
    return "\n".join(lines)


def write_probability_matrix(findings: list[CorrelatedFinding], output_path: str | Path) -> None:
    fields = [
        "finding_id",
        "title",
        "attack_class",
        "probability",
        "confidence",
        "proof_level",
        "exploit_maturity",
        "priority",
        "owner",
        "cves",
        "metasploit_modules",
    ]
    with Path(output_path).open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for finding in sorted(findings, key=lambda item: -item.probability):
            writer.writerow(
                {
                    "finding_id": finding.finding_id,
                    "title": finding.title,
                    "attack_class": finding.attack_class,
                    "probability": f"{finding.probability:.2f}",
                    "confidence": finding.confidence,
                    "proof_level": finding.proof_level,
                    "exploit_maturity": finding.exploit_maturity,
                    "priority": finding.priority,
                    "owner": finding.owner,
                    "cves": ";".join(finding.cves),
                    "metasploit_modules": ";".join(
                        module.get("module_path", "") for module in finding.matching_metasploit_modules
                    ),
                }
            )


def render_remediation_checklist(findings: list[CorrelatedFinding]) -> str:
    lines = ["# Remediation Checklist", ""]
    for finding in sorted(findings, key=lambda f: (f.priority, -f.probability)):
        taxonomy = taxonomy_for(finding.attack_class)
        lines.extend(
            [
                f"- [ ] **{finding.priority}** {finding.title}",
                f"  - Owner: `{finding.owner}`",
                f"  - Attack class: {taxonomy.label}",
                f"  - Fix: {finding.remediation}",
                f"  - Safe validation: {finding.safe_validation_steps[0] if finding.safe_validation_steps else 'Review evidence and retest safely.'}",
            ]
        )
    if not findings:
        lines.append("- [ ] No findings to remediate.")
    lines.append("")
    return "\n".join(lines)


def _finding_bullet(finding: CorrelatedFinding) -> str:
    return (
        f"- **{finding.severity}** `{finding.finding_id}` {finding.title} "
        f"(probability {finding.probability:.2f}, confidence {finding.confidence}, proof {finding.proof_level})"
    )


def _likely_attack_paths(findings: list[CorrelatedFinding]) -> list[str]:
    classes = {finding.attack_class for finding in findings}
    paths = []
    if "exposed_frontend_secrets" in classes and ("weak_supabase_rls_storage" in classes or "idor_bola" in classes):
        paths.append(
            "Client-visible Supabase key plus weak RLS/storage or object authorization could expose private student/result data."
        )
    if "sensitive_browser_storage" in classes and "xss" in classes:
        paths.append(
            "Browser storage of sensitive data combined with XSS-capable sinks could expose tokens or private result data."
        )
    if "sensitive_logging_leakage" in classes:
        paths.append(
            "Unsafe Sentry/logging configuration could capture Authorization headers, CAPTCHA/session IDs, enrollment numbers, or result data."
        )
    if "unsafe_file_upload" in classes and "idor_bola" in classes:
        paths.append("Direct upload plus weak view/download authorization could expose uploaded files across users.")
    if "bruteforce_rate_limit" in classes or "auth_session_weakness" in classes:
        paths.append(
            "Result lookup or login-like routes need rate limits, generic errors, and CAPTCHA/session replay protection."
        )
    return paths


def _md(value: str) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")
