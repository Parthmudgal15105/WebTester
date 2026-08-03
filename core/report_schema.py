"""Versioned JSON report schema compatibility helpers."""

from __future__ import annotations

from typing import Any, Mapping


REPORT_SCHEMA_VERSION = "2.0.0"
LEGACY_REPORT_SCHEMA_VERSION = "1.0.0"
SUPPORTED_REPORT_SCHEMA_MAJORS = {1, 2}


class ReportSchemaError(ValueError):
    pass


def report_schema_version(report: Mapping[str, Any]) -> str:
    return str(
        report.get("schema_version")
        or (report.get("meta") or {}).get("report_schema_version")
        or LEGACY_REPORT_SCHEMA_VERSION
    )


def validate_report_document(report: Any) -> dict[str, Any]:
    if not isinstance(report, dict):
        raise ReportSchemaError("report root must be an object")
    version = report_schema_version(report)
    try:
        major = int(version.split(".", 1)[0])
    except (TypeError, ValueError) as exc:
        raise ReportSchemaError(f"invalid report schema version: {version}") from exc
    if major not in SUPPORTED_REPORT_SCHEMA_MAJORS:
        raise ReportSchemaError(f"unsupported report schema major version: {major}")
    findings = report.get("findings", [])
    if not isinstance(findings, list):
        raise ReportSchemaError("report.findings must be an array")
    endpoint_inventory = report.get("endpoint_inventory", [])
    if not isinstance(endpoint_inventory, list):
        raise ReportSchemaError("report.endpoint_inventory must be an array")
    return report
