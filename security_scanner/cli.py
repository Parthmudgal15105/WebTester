from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import yaml

from .active_checks import auth_rate_limit_checklist, run_safe_api_checks, sentry_scrubbing_checklist, upload_download_checklist
from .ci import evaluate_ci_gates
from .correlator import correlate_findings
from .frontend_checks import extract_api_routes, scan_frontend
from .known_findings import KNOWN_APP_ROUTES, modeled_known_findings
from .metasploit_indexer import build_metasploit_index, load_index
from .metasploit_risk_mapper import run_metasploit_risk_mapper, write_metasploit_risk_exports
from .models import ObservedFinding, SecurityReport
from .reports import write_reports
from .supabase_checks import run_supabase_readonly_checks


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Safe exploitability-aware WebTester scanner")
    parser.add_argument("--config", default="config.yaml", help="Optional WebTester config YAML")
    parser.add_argument("--code-path", default=".", help="Frontend/source path to scan")
    parser.add_argument("--url", help="Authorized target URL for the Metasploit Risk Mapper")
    parser.add_argument("--mode", choices=["safe", "metadata-only", "deep-safe"], help="Run the Metasploit Risk Mapper mode")
    parser.add_argument("--tech", action="append", help="Technology for metadata-only mode. Repeat or comma-separate values.")
    parser.add_argument("--version", action="append", help="Version hint for metadata-only mode, formatted as tech=version")
    parser.add_argument("--target-url", help="Base URL for optional safe HTTP checks")
    parser.add_argument("--api-base-url", help="API base URL for optional safe HTTP checks")
    parser.add_argument("--reports-dir", default="reports/security", help="Report output directory")
    parser.add_argument("--metasploit-repo", default=os.getenv("METASPLOIT_FRAMEWORK_PATH", ""), help="Local metasploit-framework clone path")
    parser.add_argument("--metasploit-index", default="security_knowledge/metasploit_modules_index.json", help="Metasploit metadata index JSON")
    parser.add_argument("--index-metasploit", action="store_true", help="Build the Metasploit metadata index before scanning")
    parser.add_argument("--index-only", action="store_true", help="Only build the Metasploit metadata index")
    parser.add_argument("--run-http-checks", action="store_true", help="Run safe HEAD/OPTIONS/bounded GET checks against configured owned target")
    parser.add_argument("--include-known-model", action=argparse.BooleanOptionalAction, default=True, help="Include user-supplied known app findings as assumptions")
    parser.add_argument("--safe-mode", action=argparse.BooleanOptionalAction, default=_env_bool("SAFE_MODE", True), help="Safe mode must remain enabled by default")
    parser.add_argument("--lab-mode", action="store_true", default=_env_bool("LAB_MODE", False), help="Opt-in lab mode marker for isolated owned lab validation")
    parser.add_argument("--allow-private-targets", action="store_true", default=_env_bool("WEBTESTER_ALLOW_PRIVATE_TARGETS", False), help="Allow localhost/private ranges for explicitly authorized local testing")
    parser.add_argument("--timeout", type=float, default=8.0, help="Per-request timeout for Metasploit Risk Mapper safe HTTP checks")
    parser.add_argument("--delay", type=float, default=0.2, help="Delay between Metasploit Risk Mapper safe HTTP checks")
    parser.add_argument("--ci", action="store_true", help="Evaluate CI failure gates")
    args = parser.parse_args(argv)

    if not args.safe_mode:
        print("SAFE_MODE=false was requested. This scanner still will not run exploit payloads or destructive checks.", file=sys.stderr)

    if args.mode or args.url:
        return _run_metasploit_risk_mapper_cli(args)

    config = _load_config(args.config)
    code_path = args.code_path or config.get("codebase", {}).get("path") or "."
    api_base_url = args.api_base_url or config.get("target", {}).get("api_base_url") or args.target_url or ""

    if args.index_metasploit or args.index_only:
        if not args.metasploit_repo:
            raise SystemExit("--metasploit-repo or METASPLOIT_FRAMEWORK_PATH is required to build the index")
        build_metasploit_index(args.metasploit_repo, args.metasploit_index)
        if args.index_only:
            return 0

    observed: list[ObservedFinding] = []
    observed.extend(scan_frontend(code_path))
    if args.include_known_model:
        observed.extend(modeled_known_findings())

    routes = _routes_from_findings(observed)
    observed.append(sentry_scrubbing_checklist())
    observed.extend(upload_download_checklist(routes))
    observed.extend(auth_rate_limit_checklist(routes))
    observed.extend(run_supabase_readonly_checks())

    if args.run_http_checks and api_base_url:
        observed.extend(run_safe_api_checks(api_base_url, routes, known_sensitive_routes=KNOWN_APP_ROUTES))

    metasploit_modules = load_index(args.metasploit_index)
    correlated = correlate_findings(observed, metasploit_modules)
    ci_failures = evaluate_ci_gates(correlated) if args.ci else []
    report = SecurityReport(
        safe_mode=bool(args.safe_mode),
        lab_mode=bool(args.lab_mode),
        findings=correlated,
        assumptions=[
            "Known-model findings are user-supplied assumptions until confirmed through code or safe active checks.",
            "Optional HTTP checks are disabled unless --run-http-checks is supplied for an owned target.",
            "Supabase read-only checks require explicit SECURITY_SCANNER_ALLOW_SUPABASE_READONLY=true credentials.",
        ],
        metasploit_index_source=args.metasploit_index if Path(args.metasploit_index).exists() else "",
        ci_failures=ci_failures,
    )
    paths = write_reports(report, args.reports_dir)
    print(f"Wrote safe exploitability reports to {args.reports_dir}")
    for label, path in paths.items():
        print(f"  {label}: {path}")
    if ci_failures:
        print("CI gate failures:")
        for failure in ci_failures:
            print(f"  - {failure['finding_id']}: {failure['reason']}")
        return 20
    return 0


def _run_metasploit_risk_mapper_cli(args) -> int:
    if args.index_metasploit or args.index_only:
        if not args.metasploit_repo:
            raise SystemExit("--metasploit-repo or METASPLOIT_FRAMEWORK_PATH is required to build the index")
        build_metasploit_index(args.metasploit_repo, args.metasploit_index)
        if args.index_only:
            return 0

    mode = args.mode or "safe"
    technologies = _split_csv(args.tech or [])
    versions = _parse_versions(args.version or [])
    report = run_metasploit_risk_mapper(
        url=args.url,
        mode=mode,
        index_path=args.metasploit_index,
        technologies=technologies,
        versions=versions,
        allow_private_targets=args.allow_private_targets,
        timeout=args.timeout,
        delay_seconds=args.delay,
    )
    paths = write_metasploit_risk_exports(report, args.reports_dir)
    print(json.dumps({
        "target": report["target"],
        "overall_risk_score": report["summary"]["overall_risk_score"],
        "risk_level": report["summary"]["risk_level"],
        "technologies_detected": report["summary"]["technologies_detected"],
        "matched_modules": len(report["matched_metasploit_modules"]),
        "reports": paths,
    }, indent=2))
    return 0


def _split_csv(values: list[str]) -> list[str]:
    result: list[str] = []
    for value in values:
        result.extend(part.strip() for part in str(value).split(",") if part.strip())
    return result


def _parse_versions(values: list[str]) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for value in values:
        if "=" not in value:
            continue
        tech, version = value.split("=", 1)
        if tech.strip() and version.strip():
            parsed[tech.strip()] = version.strip()
    return parsed


def _routes_from_findings(findings: list[ObservedFinding]) -> list[str]:
    routes = set()
    for finding in findings:
        route = (finding.metadata or {}).get("route")
        if route:
            routes.add(str(route))
        routes.update(extract_api_routes(finding.observed_evidence))
    return sorted(routes)


def _load_config(path: str) -> dict:
    config_path = Path(path)
    if not config_path.exists():
        return {}
    try:
        return yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
    except Exception:
        return {}


def _env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return str(value).lower() in {"1", "true", "yes", "on"}


if __name__ == "__main__":
    raise SystemExit(main())
