"""
Reporter — generates JSON and HTML security audit reports.
"""

import json
import csv
from pathlib import Path
from datetime import datetime
from html import escape
from xml.etree.ElementTree import Element, SubElement, ElementTree
from typing import Any
from colorama import Fore, Style
from core.evidence_store import redact_evidence, redacted_finding_dict, redact_structure, redact_url
from core.metasploit_mapper import build_metasploit_risk_summary, collect_metasploit_matches
from core.severity_engine import finalize_findings
from core.utils import severity_color
from core.version import __version__
from core.report_schema import REPORT_SCHEMA_VERSION


def _ensure_output_parent(output_path: str | Path) -> None:
    Path(output_path).expanduser().parent.mkdir(parents=True, exist_ok=True)


def _report_findings(findings):
    """Finalize legacy direct-reporter input while preserving engine-finalized results."""
    items = list(findings or [])
    if items and all((getattr(item, "metadata", {}) or {}).get("fingerprint_version") == "1" for item in items):
        return items
    return finalize_findings(items)


def save_json_report(findings, output_path="reports/report.json", discovered_targets=None, scan_metadata=None):
    """Save findings as a structured JSON report."""
    _ensure_output_parent(output_path)
    findings = _report_findings(findings)
    summary = _build_summary(findings)
    metasploit_summary = build_metasploit_risk_summary(findings)
    scan_metadata = redact_structure(scan_metadata or {})
    section_keys = {
        "authorization_matrix",
        "assumptions",
        "scan_errors",
        "blocked_requests",
        "scanner_executions",
        "skipped_scanners",
        "policy",
        "retest",
        "baseline_fingerprints",
        "endpoint_inventory",
    }
    meta_metadata = {key: value for key, value in scan_metadata.items() if key not in section_keys}

    report = {
        "schema_version": REPORT_SCHEMA_VERSION,
        "meta": {
            "tool": "WebTester",
            "version": __version__,
            "report_schema_version": REPORT_SCHEMA_VERSION,
            "generated_at": datetime.utcnow().isoformat(),
            "total_findings": len(findings),
            "total_vulnerabilities": summary.get("total_vulnerabilities", 0),
            **meta_metadata,
        },
        "summary": summary,
        "metasploit_risk_summary": metasploit_summary,
        "matched_metasploit_modules": collect_metasploit_matches(findings),
        "discovered_targets": _serialize_discovered_targets(discovered_targets),
        "authorization_matrix": scan_metadata.get("authorization_matrix", []),
        "assumptions": scan_metadata.get("assumptions", []),
        "scan_errors": scan_metadata.get("scan_errors", []),
        "blocked_requests": scan_metadata.get("blocked_requests", []),
        "scanner_executions": scan_metadata.get("scanner_executions", []),
        "skipped_scanners": scan_metadata.get("skipped_scanners", []),
        "policy": scan_metadata.get("policy", {}),
        "retest": scan_metadata.get("retest", {}),
        "baseline_fingerprints": scan_metadata.get("baseline_fingerprints", {}),
        "endpoint_inventory": scan_metadata.get("endpoint_inventory", []),
        "findings": [redacted_finding_dict(f) for f in findings],
    }

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    return output_path


def save_html_report(findings, output_path="reports/report.html", discovered_targets=None, scan_metadata=None):
    """Generate a styled HTML security report."""
    _ensure_output_parent(output_path)
    findings = _report_findings(findings)
    discovered_targets = _serialize_discovered_targets(discovered_targets)

    summary = _build_summary(findings)
    metasploit_summary = build_metasploit_risk_summary(findings)
    scan_metadata = redact_structure(scan_metadata or {})
    generated_at = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")

    severity_colors = {
        "Critical": "#dc2626",
        "High": "#ea580c",
        "Medium": "#d97706",
        "Low": "#2563eb",
        "Info": "#6b7280",
    }

    findings_html = ""
    for f in sorted(findings, key=lambda x: x.severity_rank()):
        color = severity_colors.get(f.severity, "#6b7280")
        cwe = f"<span class='tag'>CWE: {escape(f.cwe_id)}</span>" if f.cwe_id else ""
        owasp = (
            f"<span class='tag'>OWASP: {escape(f.owasp_top10 or f.owasp_category or '')}</span>"
            if (f.owasp_top10 or f.owasp_category)
            else ""
        )
        api = f"<span class='tag'>API: {escape(f.owasp_api)}</span>" if f.owasp_api else ""
        asvs = f"<span class='tag'>ASVS: {escape(f.asvs_control)}</span>" if f.asvs_control else ""
        safe_url = redact_url(f.url)
        url_line = (
            f"<p class='url'><strong>URL:</strong> <a href='{escape(safe_url)}'>{escape(safe_url)}</a></p>"
            if safe_url
            else ""
        )
        location = _finding_location(f)
        location_line = f"<p><strong>Location:</strong> {escape(location)}</p>" if location else ""
        response_type = f"<span class='tag'>Response: {escape(f.response_type)}</span>" if f.response_type else ""
        scanner = f"<span class='tag'>Scanner: {escape(f.scanner)}</span>" if getattr(f, "scanner", None) else ""
        auth = f"<span class='tag'>Auth: {escape(getattr(f, 'auth_profile', 'anonymous'))}</span>"
        safe_check = "Yes" if getattr(f, "safe_check", True) else "No"
        manual = "Yes" if f.manual_verification_required else "No"
        verified = "Yes" if f.verified else "No"
        evidence = redact_evidence(f.evidence, max_length=800)
        metasploit_mapping = _finding_metasploit_mapping_html(f)

        findings_html += f"""
        <div class="finding">
            <div class="finding-header">
                <span class="severity-badge" style="background-color: {color};">{f.severity}</span>
                <span class="finding-title">{escape(f.title)}</span>
                {cwe}{owasp}{api}{asvs}{response_type}{scanner}{auth}
            </div>
            <div class="finding-body">
                <p><strong>Status:</strong> {escape(f.status)} &bull; <strong>Confidence:</strong> {escape(f.confidence)} &bull; <strong>Score:</strong> {escape(str(getattr(f, "cvss_score", 0.0)))} &bull; <strong>Authenticated:</strong> {"Yes" if getattr(f, "authenticated", False) else "No"} &bull; <strong>Verified:</strong> {verified} &bull; <strong>Safe check:</strong> {safe_check} &bull; <strong>Manual verification:</strong> {manual}</p>
                <p><strong>Category:</strong> {escape(f.category)}</p>
                <p><strong>Description:</strong> {escape(f.description)}</p>
                {url_line}
                {location_line}
                <div class="evidence"><strong>Evidence:</strong><br><code>{escape(evidence)}</code></div>
                <div class="recommendation"><strong>Recommendation:</strong> {escape(f.recommendation)}</div>
                {metasploit_mapping}
            </div>
        </div>
        """

    metadata_html = ""
    if scan_metadata:
        rows = ""
        for key, value in scan_metadata.items():
            if key in {"authorization_matrix", "assumptions", "scan_errors", "blocked_requests"}:
                continue
            rows += f"<tr><td>{escape(str(key))}</td><td>{escape(json.dumps(value) if isinstance(value, (dict, list)) else str(value))}</td></tr>"
        if rows:
            metadata_html = f"""
            <h2>Scan Metadata</h2>
            <div class="table-wrap">
                <table>
                    <tbody>{rows}</tbody>
                </table>
            </div>
            """

    authorization_matrix_html = _authorization_matrix_html(scan_metadata.get("authorization_matrix", []))
    assumptions_html = _record_section_html(
        "Manual Test Plans / Unverified Hypotheses",
        scan_metadata.get("assumptions", []),
        "These operator-supplied assumptions are not observed findings and are excluded from CI policy.",
    )
    scan_errors_html = _record_section_html(
        "Scanner Errors",
        scan_metadata.get("scan_errors", []),
        "Operational failures are reported separately and do not represent vulnerabilities.",
    )
    blocked_requests_html = _record_section_html(
        "Blocked Requests",
        scan_metadata.get("blocked_requests", []),
        "The local safety policy prevented these requests before they could leave the authorized boundary.",
    )
    metasploit_risk_summary_html = _metasploit_risk_summary_html(metasploit_summary)
    metasploit_risk_html = _metasploit_risk_mapper_html(scan_metadata.get("metasploit_risk_mapper"))

    discovered_html = ""
    if discovered_targets:
        rows = ""
        for target in discovered_targets:
            rows += f"""
            <tr>
                <td><span class="tag">{escape(target.get("confidence", ""))}</span></td>
                <td>{escape(target.get("type", ""))}</td>
                <td><a href="{escape(target.get("url", ""))}">{escape(target.get("url", ""))}</a></td>
                <td>{escape(target.get("source", ""))}</td>
                <td>{"Yes" if target.get("in_scope") else "No"}</td>
                <td>{escape(target.get("evidence", ""))}</td>
            </tr>
            """
        discovered_html = f"""
        <h2>Discovered Backend/API Targets</h2>
        <div class="table-wrap">
            <table>
                <thead>
                    <tr>
                        <th>Confidence</th>
                        <th>Type</th>
                        <th>URL</th>
                        <th>Source</th>
                        <th>In Scope</th>
                        <th>Evidence</th>
                    </tr>
                </thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
        """

    summary_cards = ""
    for sev in ["Critical", "High", "Medium", "Low", "Info"]:
        count = summary.get(sev, 0)
        color = severity_colors.get(sev, "#6b7280")
        summary_cards += f"""
        <div class="summary-card" style="border-left: 4px solid {color};">
            <div class="count">{count}</div>
            <div class="label">{sev}</div>
        </div>
        """

    reliability_cards = ""
    for key, label in [
        ("confirmed_critical", "Confirmed Critical"),
        ("confirmed_high", "Confirmed High"),
        ("suspected_findings", "Suspected"),
        ("informational_observations", "Informational"),
        ("false_positives_suppressed", "FP Suppressed"),
        ("verified_true", "Verified"),
        ("verified_false", "Unverified"),
        ("confidence_high", "High Confidence"),
        ("soft_404_paths_count", "Soft 404 Paths"),
        ("spa_fallback_paths_count", "SPA Fallbacks"),
        ("workflow_open", "Open"),
        ("workflow_accepted", "Accepted"),
    ]:
        reliability_cards += f"""
        <div class="summary-card">
            <div class="count">{summary.get(key, 0)}</div>
            <div class="label">{label}</div>
        </div>
        """

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security Audit Report</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, sans-serif;
            background: #0f172a;
            color: #e2e8f0;
            padding: 2rem;
            line-height: 1.6;
        }}
        .container {{ max-width: 1100px; margin: 0 auto; }}
        h1 {{
            font-size: 2rem;
            background: linear-gradient(135deg, #3b82f6, #8b5cf6);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            margin-bottom: 0.5rem;
        }}
        .meta {{ color: #94a3b8; margin-bottom: 2rem; font-size: 0.9rem; }}
        .summary {{
            display: flex;
            gap: 1rem;
            margin-bottom: 2rem;
            flex-wrap: wrap;
        }}
        .summary-card {{
            background: #1e293b;
            border-radius: 8px;
            padding: 1rem 1.5rem;
            min-width: 120px;
            text-align: center;
        }}
        .summary-card .count {{ font-size: 2rem; font-weight: 700; }}
        .summary-card .label {{ font-size: 0.85rem; color: #94a3b8; text-transform: uppercase; }}
        h2 {{ font-size: 1.2rem; margin: 1.5rem 0 0.75rem; color: #e2e8f0; }}
        .table-wrap {{ overflow-x: auto; margin-bottom: 2rem; border: 1px solid #334155; border-radius: 8px; }}
        table {{ width: 100%; border-collapse: collapse; background: #1e293b; }}
        th, td {{ padding: 0.75rem; border-bottom: 1px solid #334155; text-align: left; vertical-align: top; font-size: 0.85rem; }}
        th {{ color: #94a3b8; background: #1a2332; text-transform: uppercase; font-size: 0.72rem; }}
        td a {{ color: #60a5fa; text-decoration: none; word-break: break-all; }}
        .finding {{
            background: #1e293b;
            border-radius: 10px;
            margin-bottom: 1rem;
            overflow: hidden;
            border: 1px solid #334155;
            transition: border-color 0.2s;
        }}
        .finding:hover {{ border-color: #3b82f6; }}
        .finding-header {{
            display: flex;
            align-items: center;
            gap: 0.75rem;
            padding: 1rem 1.25rem;
            background: #1a2332;
            flex-wrap: wrap;
        }}
        .severity-badge {{
            padding: 0.25rem 0.75rem;
            border-radius: 4px;
            font-size: 0.75rem;
            font-weight: 700;
            color: white;
            text-transform: uppercase;
            letter-spacing: 0.05em;
        }}
        .finding-title {{ font-weight: 600; font-size: 1rem; }}
        .tag {{
            background: #334155;
            padding: 0.15rem 0.5rem;
            border-radius: 4px;
            font-size: 0.7rem;
            color: #94a3b8;
        }}
        .matrix-cell {{ white-space: nowrap; }}
        .finding-body {{ padding: 1rem 1.25rem; }}
        .finding-body p {{ margin-bottom: 0.5rem; }}
        .evidence {{
            background: #0f172a;
            padding: 0.75rem;
            border-radius: 6px;
            margin: 0.75rem 0;
            font-size: 0.85rem;
            overflow-x: auto;
        }}
        .evidence code {{ color: #fbbf24; word-break: break-all; }}
        .recommendation {{
            background: #0c4a6e22;
            border-left: 3px solid #0ea5e9;
            padding: 0.75rem;
            border-radius: 0 6px 6px 0;
            margin-top: 0.5rem;
            font-size: 0.9rem;
        }}
        .metasploit-mapping {{
            background: #18181b;
            border-left: 3px solid #a78bfa;
            padding: 0.75rem;
            border-radius: 0 6px 6px 0;
            margin-top: 0.75rem;
            font-size: 0.9rem;
        }}
        .metasploit-mapping table {{ margin-top: 0.5rem; }}
        .metasploit-mapping th, .metasploit-mapping td {{ font-size: 0.78rem; }}
        .url a {{ color: #60a5fa; text-decoration: none; }}
        .url a:hover {{ text-decoration: underline; }}
        .footer {{
            margin-top: 3rem;
            text-align: center;
            color: #475569;
            font-size: 0.8rem;
        }}
    </style>
</head>
<body>
    <div class="container">
        <h1>Security Audit Report</h1>
        <p class="meta">Generated: {generated_at} &bull; Total Report Items: {len(findings)} &bull; Vulnerabilities: {summary.get("total_vulnerabilities", 0)}</p>
        <div class="summary">{summary_cards}</div>
        <div class="summary">{reliability_cards}</div>
        {metadata_html}
        {assumptions_html}
        {scan_errors_html}
        {blocked_requests_html}
        {authorization_matrix_html}
        {metasploit_risk_summary_html}
        {metasploit_risk_html}
        {discovered_html}
        {findings_html}
        <div class="footer">
            WebTester v{__version__} &mdash; Report-only, non-destructive scanning
        </div>
    </div>
</body>
</html>"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)

    return output_path


def save_sarif_report(findings, output_path="reports/report.sarif", discovered_targets=None, scan_metadata=None):
    """Save findings in SARIF 2.1.0 for GitHub code scanning style ingestion."""
    _ensure_output_parent(output_path)
    findings = _report_findings(findings)
    scan_metadata = redact_structure(scan_metadata or {})
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for finding in findings:
        rule_id = finding.cwe_id or finding.scanner or finding.category.replace(" ", "_")
        rules.setdefault(
            rule_id,
            {
                "id": rule_id,
                "name": finding.category,
                "shortDescription": {"text": finding.title[:120]},
                "fullDescription": {"text": finding.description},
                "help": {"text": finding.recommendation},
                "properties": {
                    "severity": finding.severity,
                    "confidence": finding.confidence,
                    "owasp": finding.owasp_category,
                    "owasp_top10": finding.owasp_top10,
                    "owasp_api": finding.owasp_api,
                    "owasp_llm": finding.owasp_llm,
                    "asvs": finding.asvs_control,
                    "cvss_like_score": finding.cvss_score,
                },
            },
        )
        location = {
            "physicalLocation": {
                "artifactLocation": {"uri": redact_url(finding.url) or "webtester://finding"},
            }
        }
        results.append(
            {
                "ruleId": rule_id,
                "level": _sarif_level(finding.severity),
                "message": {"text": redact_evidence(finding.evidence, max_length=500)},
                "locations": [location],
                "properties": {
                    "status": finding.status,
                    "confidence": finding.confidence,
                    "response_type": finding.response_type,
                    "auth_profile": finding.auth_profile,
                    "authenticated": finding.authenticated,
                    "retest_status": finding.retest_status,
                    "metasploit_matches": getattr(finding, "metasploit_matches", []) or [],
                    "metasploit_mapping": getattr(finding, "metasploit_mapping", {}) or {},
                },
            }
        )

    report = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "WebTester",
                        "semanticVersion": __version__,
                        "rules": list(rules.values()),
                    }
                },
                "invocations": [{"executionSuccessful": True, "properties": scan_metadata or {}}],
                "results": results,
            }
        ],
    }
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    return output_path


def save_markdown_summary(
    findings, output_path="reports/executive_summary.md", discovered_targets=None, scan_metadata=None
):
    """Save a concise Markdown executive summary."""
    _ensure_output_parent(output_path)
    findings = _report_findings(findings)
    scan_metadata = redact_structure(scan_metadata or {})
    summary = _build_summary(findings)
    metasploit_summary = build_metasploit_risk_summary(findings)
    lines = [
        "# WebTester Executive Summary",
        "",
        f"Generated: {datetime.utcnow().isoformat()} UTC",
        f"Total findings: {len(findings)}",
        f"Total vulnerabilities: {summary.get('total_vulnerabilities', 0)}",
        "",
        "## Summary",
        "",
    ]
    for severity in ["Critical", "High", "Medium", "Low", "Info"]:
        lines.append(f"- {severity}: {summary.get(severity, 0)}")
    lines.extend(
        [
            "",
            "## Metasploit Risk Summary",
            "",
            f"- Total matched modules: {metasploit_summary.get('total_matched_modules', 0)}",
            f"- Safe scanner modules: {metasploit_summary.get('safe_scanner_modules', 0)}",
            f"- Risk-only exploit modules: {metasploit_summary.get('risk_only_exploit_modules', 0)}",
            f"- High-probability matches: {metasploit_summary.get('high_probability_matches', 0)}",
            f"- Modules requiring manual verification: {metasploit_summary.get('modules_requiring_manual_verification', 0)}",
        ]
    )
    lines.extend(["", "## Top Findings", ""])
    for finding in sorted(findings, key=lambda f: f.severity_rank())[:15]:
        if finding.severity == "Info":
            continue
        mapping = getattr(finding, "metasploit_mapping", {}) or {}
        top_match = (getattr(finding, "metasploit_matches", []) or [{}])[0]
        module_text = top_match.get("name") or "No direct Metasploit module matched"
        lines.append(
            f"- **{finding.severity}** `{finding.status}` {finding.title} "
            f"(confidence: {finding.confidence}, score: {finding.cvss_score}; "
            f"Metasploit: {mapping.get('matched_modules_count', 0)} match(es), {module_text})"
        )
    if scan_metadata:
        matrix_rows = scan_metadata.get("authorization_matrix", [])
        if matrix_rows:
            lines.extend(["", "## Authorization Matrix", ""])
            lines.append("| Endpoint | Method | Anonymous | Normal User 1 | Normal User 2 | Admin | Finding |")
            lines.append("| --- | --- | --- | --- | --- | --- | --- |")
            for row in matrix_rows:
                profiles = row.get("profiles", {})
                lines.append(
                    "| {endpoint} | {method} | {anonymous} | {normal_user_1} | {normal_user_2} | {admin_user} | {finding} |".format(
                        endpoint=_md_escape(row.get("resolved_path") or row.get("endpoint", "")),
                        method=_md_escape(row.get("method", "")),
                        anonymous=_md_escape(_matrix_cell_text(profiles.get("anonymous"))),
                        normal_user_1=_md_escape(_matrix_cell_text(profiles.get("normal_user_1"))),
                        normal_user_2=_md_escape(_matrix_cell_text(profiles.get("normal_user_2"))),
                        admin_user=_md_escape(_matrix_cell_text(profiles.get("admin_user"))),
                        finding=_md_escape(row.get("finding", "")),
                    )
                )
        lines.extend(["", "## Scan Metadata", ""])
        for key, value in scan_metadata.items():
            if key == "authorization_matrix":
                continue
            lines.append(f"- {key}: `{json.dumps(value) if isinstance(value, (dict, list)) else value}`")
    with open(output_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return output_path


def save_csv_report(findings, output_path="reports/report.csv", discovered_targets=None, scan_metadata=None):
    """Save a flat CSV report for spreadsheet triage."""
    _ensure_output_parent(output_path)
    findings = _report_findings(findings)
    fields = [
        "severity",
        "cvss_score",
        "status",
        "confidence",
        "workflow_status",
        "retest_status",
        "title",
        "url",
        "scanner",
        "cwe_id",
        "owasp_top10",
        "owasp_api",
        "owasp_llm",
        "asvs_control",
        "risk_category",
        "fix_owner",
        "fix_deadline",
        "auth_profile",
        "authenticated",
    ]
    with open(output_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for finding in findings:
            row = {field: getattr(finding, field, "") for field in fields}
            row["url"] = redact_url(row.get("url"))
            writer.writerow(row)
    return output_path


def save_junit_report(findings, output_path="reports/report.junit.xml", discovered_targets=None, scan_metadata=None):
    """Save JUnit XML where confirmed High/Critical findings fail tests."""
    _ensure_output_parent(output_path)
    findings = _report_findings(findings)
    failures = [f for f in findings if f.severity in {"Critical", "High"} and f.status == "confirmed"]
    suite = Element(
        "testsuite",
        {
            "name": "WebTester",
            "tests": str(len(findings)),
            "failures": str(len(failures)),
        },
    )
    for finding in findings:
        case = SubElement(
            suite,
            "testcase",
            {
                "classname": finding.scanner or finding.category,
                "name": finding.title[:200],
            },
        )
        if finding in failures:
            failure = SubElement(
                case,
                "failure",
                {
                    "message": f"{finding.severity} confirmed finding",
                    "type": finding.cwe_id or "security",
                },
            )
            failure.text = redact_evidence(finding.evidence, max_length=1200)
    ElementTree(suite).write(output_path, encoding="utf-8", xml_declaration=True)
    return output_path


def print_summary(findings):
    """Print a colored terminal summary of all findings."""
    findings = _report_findings(findings)
    counts = _build_summary(findings)

    print(f"\n{Fore.CYAN}{'=' * 60}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}  [*]  SECURITY AUDIT SUMMARY{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'=' * 60}{Style.RESET_ALL}")

    for severity in ["Critical", "High", "Medium", "Low", "Info"]:
        count = counts.get(severity, 0)
        color = severity_color(severity)
        bar = "#" * count + "." * max(0, 20 - count)
        print(
            f"  {color}{severity:>10}{Style.RESET_ALL}: {color}{count:>3}{Style.RESET_ALL}  {color}{bar}{Style.RESET_ALL}"
        )

    print(f"\n  {Fore.WHITE}Confirmed Critical:{Style.RESET_ALL} {counts.get('confirmed_critical', 0)}")
    print(f"  {Fore.WHITE}Confirmed High:{Style.RESET_ALL}     {counts.get('confirmed_high', 0)}")
    print(f"  {Fore.WHITE}Suspected:{Style.RESET_ALL}          {counts.get('suspected_findings', 0)}")
    print(f"  {Fore.WHITE}Informational:{Style.RESET_ALL}      {counts.get('informational_observations', 0)}")
    print(f"  {Fore.WHITE}FP Suppressed:{Style.RESET_ALL}      {counts.get('false_positives_suppressed', 0)}")
    print(f"  {Fore.WHITE}Verified:{Style.RESET_ALL}           {counts.get('verified_true', 0)}")

    print(f"\n{Fore.CYAN}{'-' * 60}{Style.RESET_ALL}")
    print(f"  {Fore.WHITE}DETAILED FINDINGS{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'-' * 60}{Style.RESET_ALL}")

    sorted_findings = sorted(findings, key=lambda f: f.severity_rank())

    for finding in sorted_findings:
        color = severity_color(finding.severity)
        print(f"\n  {color}[{finding.severity:>8}]{Style.RESET_ALL} {finding.title}")
        print(
            f"           {Fore.WHITE}Status:{Style.RESET_ALL} {finding.status} | Confidence: {finding.confidence} | Score: {getattr(finding, 'cvss_score', 0.0)}"
        )
        if finding.url:
            print(f"           {Fore.BLUE}URL:{Style.RESET_ALL} {redact_url(finding.url)}")
        location = _finding_location(finding)
        if location:
            print(f"           {Fore.BLUE}Location:{Style.RESET_ALL} {location}")
        if finding.response_type:
            print(f"           {Fore.WHITE}Response:{Style.RESET_ALL} {finding.response_type}")
        if getattr(finding, "scanner", None):
            print(
                f"           {Fore.WHITE}Scanner:{Style.RESET_ALL} {finding.scanner} | Safe check: {getattr(finding, 'safe_check', True)}"
            )
        print(
            f"           {Fore.WHITE}Auth:{Style.RESET_ALL} {getattr(finding, 'auth_profile', 'anonymous')} | Authenticated: {getattr(finding, 'authenticated', False)}"
        )
        if finding.cwe_id:
            print(f"           {Fore.MAGENTA}CWE:{Style.RESET_ALL} {finding.cwe_id}")
        print(f"           {Fore.GREEN}Fix:{Style.RESET_ALL} {finding.recommendation}")
        print(f"  {Fore.CYAN}{'.' * 56}{Style.RESET_ALL}")

    print(f"\n{Fore.CYAN}{'=' * 60}{Style.RESET_ALL}\n")


def _build_summary(findings):
    """Build severity and reliability count summary."""
    counts = {
        "confirmed_critical": 0,
        "confirmed_high": 0,
        "suspected_findings": 0,
        "informational_observations": 0,
        "false_positives_suppressed": 0,
        "verified_true": 0,
        "verified_false": 0,
        "confidence_high": 0,
        "confidence_medium": 0,
        "confidence_low": 0,
        "soft_404_paths_count": 0,
        "spa_fallback_paths_count": 0,
        "total_vulnerabilities": 0,
        "workflow_open": 0,
        "workflow_accepted": 0,
        "workflow_fixed": 0,
        "workflow_false_positive": 0,
    }
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        confidence_key = f"confidence_{str(f.confidence).lower()}"
        counts[confidence_key] = counts.get(confidence_key, 0) + 1
        if getattr(f, "verified", False):
            counts["verified_true"] = counts.get("verified_true", 0) + 1
        else:
            counts["verified_false"] = counts.get("verified_false", 0) + 1
        if f.status == "confirmed" and f.severity == "Critical":
            counts["confirmed_critical"] += 1
        if f.status == "confirmed" and f.severity == "High":
            counts["confirmed_high"] += 1
        if f.status == "suspected":
            counts["suspected_findings"] += 1
        if f.status == "informational":
            counts["informational_observations"] += 1
        if f.status == "false_positive_suppressed":
            counts["false_positives_suppressed"] += 1
        if f.response_type == "soft_404":
            counts["soft_404_paths_count"] += _metadata_count(f)
        if f.response_type == "spa_fallback":
            counts["spa_fallback_paths_count"] += _metadata_count(f)
        if f.status != "false_positive_suppressed" and f.severity in {"Critical", "High", "Medium", "Low"}:
            counts["total_vulnerabilities"] += 1
        workflow_key = f"workflow_{getattr(f, 'workflow_status', 'open')}"
        counts[workflow_key] = counts.get(workflow_key, 0) + 1
    return counts


def _serialize_discovered_targets(discovered_targets):
    serialized = []
    for target in discovered_targets or []:
        if hasattr(target, "to_dict"):
            data = target.to_dict()
        else:
            data = dict(target)
            data["evidence"] = redact_evidence(data.get("evidence", ""), max_length=500)
        serialized.append(redact_structure(data))

    confidence_order = {"High": 0, "Medium": 1, "Low": 2}
    serialized.sort(key=lambda t: confidence_order.get(t.get("confidence", "Medium"), 99))
    return serialized


def _authorization_matrix_html(matrix_rows):
    if not matrix_rows:
        return ""

    rows = ""
    for row in matrix_rows:
        profiles = row.get("profiles", {})
        rows += f"""
        <tr>
            <td><a href="{escape(row.get("url", ""))}">{escape(row.get("resolved_path") or row.get("endpoint", ""))}</a></td>
            <td>{escape(row.get("method", ""))}</td>
            <td class="matrix-cell">{escape(_matrix_cell_text(profiles.get("anonymous")))}</td>
            <td class="matrix-cell">{escape(_matrix_cell_text(profiles.get("normal_user_1")))}</td>
            <td class="matrix-cell">{escape(_matrix_cell_text(profiles.get("normal_user_2")))}</td>
            <td class="matrix-cell">{escape(_matrix_cell_text(profiles.get("admin_user")))}</td>
            <td>{escape(row.get("finding", ""))}</td>
        </tr>
        """

    return f"""
    <h2>Authorization Matrix</h2>
    <div class="table-wrap">
        <table>
            <thead>
                <tr>
                    <th>Endpoint</th>
                    <th>Method</th>
                    <th>Anonymous</th>
                    <th>Normal User 1</th>
                    <th>Normal User 2</th>
                    <th>Admin</th>
                    <th>Finding</th>
                </tr>
            </thead>
            <tbody>{rows}</tbody>
        </table>
    </div>
    """


def _record_section_html(title, records, description):
    if not records:
        return ""
    rows = ""
    for record in records:
        safe_record = json.loads(redact_evidence(json.dumps(record, default=str), max_length=4000))
        label = (
            safe_record.get("title")
            or safe_record.get("scanner_name")
            or safe_record.get("method")
            or safe_record.get("assumption_id")
            or "Record"
        )
        rows += (
            "<tr>"
            f"<td>{escape(str(label))}</td>"
            f"<td><code>{escape(json.dumps(safe_record, sort_keys=True))}</code></td>"
            "</tr>"
        )
    return f"""
    <h2>{escape(title)}</h2>
    <p>{escape(description)}</p>
    <div class="table-wrap"><table><tbody>{rows}</tbody></table></div>
    """


def _metasploit_risk_summary_html(summary):
    return f"""
    <h2>Metasploit Risk Summary</h2>
    <div class="summary">
        <div class="summary-card">
            <div class="count">{escape(str(summary.get("total_matched_modules", 0)))}</div>
            <div class="label">Total Matched Modules</div>
        </div>
        <div class="summary-card">
            <div class="count">{escape(str(summary.get("safe_scanner_modules", 0)))}</div>
            <div class="label">Safe Scanner Modules</div>
        </div>
        <div class="summary-card">
            <div class="count">{escape(str(summary.get("risk_only_exploit_modules", 0)))}</div>
            <div class="label">Risk-Only Exploit Modules</div>
        </div>
        <div class="summary-card">
            <div class="count">{escape(str(summary.get("high_probability_matches", 0)))}</div>
            <div class="label">High-Probability Matches</div>
        </div>
        <div class="summary-card">
            <div class="count">{escape(str(summary.get("modules_requiring_manual_verification", 0)))}</div>
            <div class="label">Manual Verification</div>
        </div>
    </div>
    """


def _finding_metasploit_mapping_html(finding):
    matches = getattr(finding, "metasploit_matches", []) or []
    mapping = getattr(finding, "metasploit_mapping", {}) or {}
    direct = "Yes" if mapping.get("direct_metasploit_module") else "No"
    risk_mapping = "Yes" if mapping.get("risk_category_mapping", True) else "No"
    rows = ""
    for match in matches:
        rows += f"""
        <tr>
            <td>{escape(match.get("name", ""))}</td>
            <td><code>{escape(match.get("module_path", ""))}</code></td>
            <td>{escape(str(match.get("category", "")))}</td>
            <td>{escape(str(match.get("probability", 0)))}</td>
            <td>{escape(match.get("confidence", ""))}</td>
            <td>{escape(match.get("execution_policy", ""))}</td>
            <td>{escape(match.get("reason", ""))}</td>
        </tr>
        """

    if rows:
        details = f"""
        <div class="table-wrap">
            <table>
                <thead>
                    <tr>
                        <th>Module Name</th>
                        <th>Module Path</th>
                        <th>Category</th>
                        <th>Probability</th>
                        <th>Confidence</th>
                        <th>Execution Policy</th>
                        <th>Reason</th>
                    </tr>
                </thead>
                <tbody>{rows}</tbody>
            </table>
        </div>
        """
    else:
        details = f"""
        <p>No direct Metasploit module matched.</p>
        <p><strong>Risk Category:</strong> {escape(mapping.get("risk_category", "Web misconfiguration / information disclosure"))}</p>
        <p><strong>Reason:</strong> {escape(mapping.get("reason", "This finding improves attack surface but does not directly prove a known exploit module applies."))}</p>
        """

    return f"""
    <div class="metasploit-mapping">
        <p><strong>Metasploit Mapping:</strong></p>
        <p><strong>Direct Metasploit module:</strong> {direct} &bull; <strong>Risk category mapping:</strong> {risk_mapping} &bull; <strong>Matched Modules:</strong> {escape(str(len(matches)))} &bull; <strong>Exploit probability:</strong> {escape(str(mapping.get("exploit_probability", 0)))} &bull; <strong>Confidence:</strong> {escape(mapping.get("confidence", ""))}</p>
        {details}
    </div>
    """


def _metasploit_risk_mapper_html(report):
    if not report:
        return ""
    summary = report.get("summary", {})
    modules = report.get("matched_metasploit_modules", [])[:10]
    module_rows = ""
    for module in modules:
        badges = "".join(f"<span class='tag'>{escape(str(badge))}</span>" for badge in module.get("badges", []))
        module_rows += f"""
        <tr>
            <td><code>{escape(module.get("module_path", ""))}</code><br>{escape(module.get("name", ""))}<br>{badges}</td>
            <td>{escape(module.get("category", ""))}</td>
            <td>{escape(str(module.get("probability", 0)))}</td>
            <td>{escape(module.get("confidence", ""))}</td>
            <td>{escape(module.get("execution_policy", ""))}</td>
            <td>{escape("; ".join(module.get("matched_evidence", [])[:4]))}</td>
            <td>{escape(module.get("recommended_fix", ""))}</td>
        </tr>
        """
    if not module_rows:
        module_rows = "<tr><td colspan='7'>No module metadata matched the current fingerprint.</td></tr>"

    technologies = ", ".join(summary.get("technologies_detected", [])) or "None detected"
    return f"""
    <h2>Metasploit Risk Mapper</h2>
    <div class="summary">
        <div class="summary-card">
            <div class="count">{escape(str(summary.get("overall_risk_score", 0)))}</div>
            <div class="label">Risk Score</div>
        </div>
        <div class="summary-card">
            <div class="count">{escape(summary.get("risk_level", "Low"))}</div>
            <div class="label">Risk Level</div>
        </div>
    </div>
    <p><strong>Technologies:</strong> {escape(technologies)}</p>
    <div class="table-wrap">
        <table>
            <thead>
                <tr>
                    <th>Module</th>
                    <th>Category</th>
                    <th>Probability</th>
                    <th>Confidence</th>
                    <th>Policy</th>
                    <th>Evidence</th>
                    <th>Fix</th>
                </tr>
            </thead>
            <tbody>{module_rows}</tbody>
        </table>
    </div>
    """


def _matrix_cell_text(cell):
    if not cell:
        return "not_run"
    return cell.get("cell") or f"{cell.get('status_code')} {cell.get('response_type')}"


def _md_escape(value):
    return str(value).replace("|", "\\|")


def _metadata_count(finding):
    try:
        return int(finding.metadata.get("affected_paths_count") or finding.metadata.get("paths_count") or 1)
    except (TypeError, ValueError):
        return 1


def _finding_location(finding):
    metadata = finding.metadata or {}
    path = metadata.get("relative_file") or metadata.get("file")
    if not path:
        return ""
    line = metadata.get("line")
    return f"{path}:{line}" if line else str(path)


def _sarif_level(severity):
    if severity in {"Critical", "High"}:
        return "error"
    if severity == "Medium":
        return "warning"
    return "note"
