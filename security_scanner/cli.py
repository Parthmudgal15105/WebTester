"""Compatibility module that enters WebTester's canonical CLI pipeline."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Sequence


def main(argv: Sequence[str] | None = None) -> int:
    values = list(argv) if argv is not None else sys.argv[1:]
    legacy_mode = _option_value(values, "--mode")
    if legacy_mode in {"safe", "metadata-only", "deep-safe"}:
        return _metadata_mapper_main(values)

    from main import main as canonical_main

    return canonical_main(values)


def _metadata_mapper_main(argv: list[str]) -> int:
    """Compatibility path for the metadata-only risk mapper, never exploit execution."""
    from .metasploit_indexer import build_metasploit_index
    from .metasploit_risk_mapper import run_metasploit_risk_mapper, write_metasploit_risk_exports

    parser = argparse.ArgumentParser(description="WebTester defensive Metasploit metadata mapper")
    parser.add_argument("--url")
    parser.add_argument("--mode", choices=["safe", "metadata-only", "deep-safe"], required=True)
    parser.add_argument("--tech", action="append", default=[])
    parser.add_argument("--version", action="append", default=[])
    parser.add_argument("--reports-dir", default="reports/metasploit-risk")
    parser.add_argument("--metasploit-index", default="security_knowledge/metasploit_modules_index.json")
    parser.add_argument("--metasploit-repo", default=os.getenv("METASPLOIT_FRAMEWORK_PATH", ""))
    parser.add_argument("--index-metasploit", action="store_true")
    parser.add_argument("--index-only", action="store_true")
    parser.add_argument("--allow-private-targets", action="store_true")
    parser.add_argument("--timeout", type=float, default=8.0)
    parser.add_argument("--delay", type=float, default=0.2)
    args = parser.parse_args(argv)
    if args.index_metasploit or args.index_only:
        if not args.metasploit_repo:
            parser.error("--metasploit-repo or METASPLOIT_FRAMEWORK_PATH is required")
        build_metasploit_index(args.metasploit_repo, args.metasploit_index)
        if args.index_only:
            return 0

    technologies = [part.strip() for value in args.tech for part in value.split(",") if part.strip()]
    versions = {}
    for value in args.version:
        if "=" in value:
            name, version = value.split("=", 1)
            if name.strip() and version.strip():
                versions[name.strip()] = version.strip()
    report = run_metasploit_risk_mapper(
        url=args.url,
        mode=args.mode,
        index_path=args.metasploit_index,
        technologies=technologies,
        versions=versions,
        allow_private_targets=args.allow_private_targets,
        timeout=args.timeout,
        delay_seconds=args.delay,
    )
    paths = write_metasploit_risk_exports(report, args.reports_dir)
    print(
        json.dumps(
            {
                "target": report["target"],
                "risk_level": report["summary"]["risk_level"],
                "matched_modules": len(report["matched_metasploit_modules"]),
                "metasploit_execution": "disabled",
                "reports": paths,
            },
            indent=2,
        )
    )
    return 0


def _option_value(values: list[str], option: str) -> str:
    try:
        return values[values.index(option) + 1]
    except (ValueError, IndexError):
        return ""


if __name__ == "__main__":
    raise SystemExit(main())
