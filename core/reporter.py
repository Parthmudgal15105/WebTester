"""
Reporter — generates JSON and HTML security audit reports.
"""

import json
from pathlib import Path
from datetime import datetime
from html import escape
from colorama import Fore, Style
from core.finding import validate_findings
from core.utils import severity_color


def save_json_report(findings, output_path="reports/report.json"):
    """Save findings as a structured JSON report."""
    Path("reports").mkdir(exist_ok=True)
    findings = validate_findings(findings)
    summary = _build_summary(findings)

    report = {
        "meta": {
            "tool": "Advanced Defensive Web Security Auditor",
            "version": "2.0.0",
            "generated_at": datetime.utcnow().isoformat(),
            "total_findings": len(findings),
            "total_vulnerabilities": summary.get("total_vulnerabilities", 0),
        },
        "summary": summary,
        "findings": [f.to_dict() for f in findings],
    }

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    return output_path


def save_html_report(findings, output_path="reports/report.html"):
    """Generate a styled HTML security report."""
    Path("reports").mkdir(exist_ok=True)
    findings = validate_findings(findings)

    summary = _build_summary(findings)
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
        owasp = f"<span class='tag'>OWASP: {escape(f.owasp_category)}</span>" if f.owasp_category else ""
        url_line = f"<p class='url'><strong>URL:</strong> <a href='{escape(f.url)}'>{escape(f.url)}</a></p>" if f.url else ""
        location = _finding_location(f)
        location_line = f"<p><strong>Location:</strong> {escape(location)}</p>" if location else ""
        response_type = f"<span class='tag'>Response: {escape(f.response_type)}</span>" if f.response_type else ""
        manual = "Yes" if f.manual_verification_required else "No"

        findings_html += f"""
        <div class="finding">
            <div class="finding-header">
                <span class="severity-badge" style="background-color: {color};">{f.severity}</span>
                <span class="finding-title">{escape(f.title)}</span>
                {cwe}{owasp}{response_type}
            </div>
            <div class="finding-body">
                <p><strong>Status:</strong> {escape(f.status)} &bull; <strong>Confidence:</strong> {escape(f.confidence)} &bull; <strong>Manual verification:</strong> {manual}</p>
                <p><strong>Category:</strong> {escape(f.category)}</p>
                <p><strong>Description:</strong> {escape(f.description)}</p>
                {url_line}
                {location_line}
                <div class="evidence"><strong>Evidence:</strong><br><code>{escape(f.evidence[:800])}</code></div>
                <div class="recommendation"><strong>Recommendation:</strong> {escape(f.recommendation)}</div>
            </div>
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
        ("soft_404_paths_count", "Soft 404 Paths"),
        ("spa_fallback_paths_count", "SPA Fallbacks"),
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
        {findings_html}
        <div class="footer">
            Advanced Defensive Web Security Auditor v2.0.0 &mdash; Report-only, non-destructive scanning
        </div>
    </div>
</body>
</html>"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)

    return output_path


def print_summary(findings):
    """Print a colored terminal summary of all findings."""
    findings = validate_findings(findings)
    counts = _build_summary(findings)

    print(f"\n{Fore.CYAN}{'=' * 60}{Style.RESET_ALL}")
    print(f"{Fore.CYAN}  [*]  SECURITY AUDIT SUMMARY{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'=' * 60}{Style.RESET_ALL}")

    for severity in ["Critical", "High", "Medium", "Low", "Info"]:
        count = counts.get(severity, 0)
        color = severity_color(severity)
        bar = "#" * count + "." * max(0, 20 - count)
        print(f"  {color}{severity:>10}{Style.RESET_ALL}: {color}{count:>3}{Style.RESET_ALL}  {color}{bar}{Style.RESET_ALL}")

    print(f"\n  {Fore.WHITE}Confirmed Critical:{Style.RESET_ALL} {counts.get('confirmed_critical', 0)}")
    print(f"  {Fore.WHITE}Confirmed High:{Style.RESET_ALL}     {counts.get('confirmed_high', 0)}")
    print(f"  {Fore.WHITE}Suspected:{Style.RESET_ALL}          {counts.get('suspected_findings', 0)}")
    print(f"  {Fore.WHITE}Informational:{Style.RESET_ALL}      {counts.get('informational_observations', 0)}")
    print(f"  {Fore.WHITE}FP Suppressed:{Style.RESET_ALL}      {counts.get('false_positives_suppressed', 0)}")

    print(f"\n{Fore.CYAN}{'-' * 60}{Style.RESET_ALL}")
    print(f"  {Fore.WHITE}DETAILED FINDINGS{Style.RESET_ALL}")
    print(f"{Fore.CYAN}{'-' * 60}{Style.RESET_ALL}")

    sorted_findings = sorted(findings, key=lambda f: f.severity_rank())

    for finding in sorted_findings:
        color = severity_color(finding.severity)
        print(f"\n  {color}[{finding.severity:>8}]{Style.RESET_ALL} {finding.title}")
        print(f"           {Fore.WHITE}Status:{Style.RESET_ALL} {finding.status} | Confidence: {finding.confidence}")
        if finding.url:
            print(f"           {Fore.BLUE}URL:{Style.RESET_ALL} {finding.url}")
        location = _finding_location(finding)
        if location:
            print(f"           {Fore.BLUE}Location:{Style.RESET_ALL} {location}")
        if finding.response_type:
            print(f"           {Fore.WHITE}Response:{Style.RESET_ALL} {finding.response_type}")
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
        "soft_404_paths_count": 0,
        "spa_fallback_paths_count": 0,
        "total_vulnerabilities": 0,
    }
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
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
    return counts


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
