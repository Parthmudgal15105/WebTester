"""Typed, evidence-backed view models for local GUI screens."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from typing import Any, Mapping
from urllib.parse import urlparse

from core.evidence_store import redact_evidence, redact_url
from core.fingerprints import fingerprint_for_report_item
from core.scanner_contracts import SCANNER_CONTRACTS
from core.scanner_registry import SCANNER_METADATA
from webtester_ui.report_repository import ReportBundle
from webtester_ui.store import ScanRecord, ScannerOutcome


COVERAGE_OUTCOMES = (
    "tested",
    "partially_tested",
    "manual",
    "skipped",
    "not_configured",
    "failed",
    "not_applicable",
)


@dataclass(frozen=True)
class FindingFilters:
    severity: str = ""
    confidence: str = ""
    status: str = ""
    scanner: str = ""
    cwe: str = ""
    owasp: str = ""
    host: str = ""
    endpoint: str = ""
    auth_profile: str = ""

    @classmethod
    def from_mapping(cls, values: Mapping[str, Any]) -> FindingFilters:
        return cls(**{name: str(values.get(name) or "").strip()[:200] for name in cls.__dataclass_fields__})


@dataclass(frozen=True)
class FindingView:
    scan_id: str
    fingerprint: str
    title: str
    severity: str
    confidence: str
    status: str
    scanner: str
    category: str
    affected_url: str
    host: str
    endpoint: str
    method: str
    response_classification: str
    evidence: str
    baseline_comparison: str
    why_exists: str
    false_positive_explanation: str
    verification_steps: tuple[str, ...]
    remediation: str
    cwe: str
    owasp: str
    wstg: str
    asvs: str
    first_seen: str
    last_seen: str
    retest_status: str
    auth_profile: str
    duplicate_count: int = 1


@dataclass(frozen=True)
class CoverageRow:
    scanner_id: str
    category: str
    outcome: str
    reason: str
    request_count: int = 0
    finding_count: int = 0


@dataclass(frozen=True)
class EndpointRow:
    endpoint: str
    host: str
    source: str
    method: str
    parameters: str
    response_type: str
    auth_requirement: str
    tested_scanners: tuple[str, ...]
    untested_risks: tuple[str, ...]
    scope: str
    confidence: str


@dataclass(frozen=True)
class RuntimeView:
    stage: str
    active_scanner: str
    completed: int
    skipped: int
    failed: int
    request_count: int
    scope_blocks: int
    safe_mode_blocks: int
    elapsed_seconds: int
    outcomes: tuple[ScannerOutcome, ...] = field(default_factory=tuple)


def build_findings(bundle: ReportBundle, filters: FindingFilters | None = None) -> list[FindingView]:
    filters = filters or FindingFilters()
    grouped: dict[str, list[dict[str, Any]]] = {}
    for item in bundle.document.get("findings", []):
        if isinstance(item, dict):
            grouped.setdefault(fingerprint_for_report_item(item), []).append(item)
    views = [_finding_view(bundle.scan.scan_id, fingerprint, items) for fingerprint, items in grouped.items()]
    return sorted((view for view in views if _matches(view, filters)), key=_finding_sort_key)


def find_finding(bundle: ReportBundle, fingerprint: str) -> FindingView | None:
    return next((item for item in build_findings(bundle) if item.fingerprint == fingerprint), None)


def split_findings(findings: list[FindingView]) -> dict[str, list[FindingView]]:
    manual = [
        item
        for item in findings
        if item.scanner in SCANNER_CONTRACTS and SCANNER_CONTRACTS[item.scanner].behavior == "test_plan"
    ]
    automated = [item for item in findings if item not in manual]
    return {
        "confirmed": [item for item in automated if item.status == "confirmed"],
        "suspected": [item for item in automated if item.status == "suspected"],
        "informational": [item for item in automated if item.status in {"informational", "false_positive_suppressed"}],
        "manual": manual,
    }


def build_coverage(bundle: ReportBundle) -> tuple[list[CoverageRow], dict[str, int]]:
    executions = {
        str(item.get("scanner_id") or ""): item
        for item in bundle.document.get("scanner_executions", [])
        if isinstance(item, dict)
    }
    skipped = {
        str(item.get("scanner_id") or ""): str(item.get("reason") or "Scanner reported a skip.")
        for item in bundle.document.get("skipped_scanners", [])
        if isinstance(item, dict)
    }
    rows = []
    for scanner_id, metadata in SCANNER_METADATA.items():
        execution = executions.get(scanner_id)
        contract = SCANNER_CONTRACTS[scanner_id]
        if scanner_id in skipped or (execution and execution.get("status") == "skipped"):
            outcome = "skipped"
            reason = skipped.get(scanner_id, "Canonical scanner execution reported skipped.")
        elif execution and execution.get("status") == "error":
            outcome = "failed"
            reason = "Canonical scanner execution recorded an operational error."
        elif execution:
            if contract.behavior == "test_plan":
                outcome = "manual"
                reason = "This scanner generates a manual validation plan by contract."
            elif contract.behavior == "hybrid":
                outcome = "partially_tested"
                reason = "This hybrid scanner combines automated evidence with manual validation."
            else:
                outcome = "tested"
                reason = "The canonical engine recorded a completed scanner execution."
        else:
            outcome = "not_configured"
            reason = "No execution outcome was stored for this scanner in the selected report."
        rows.append(
            CoverageRow(
                scanner_id,
                str(metadata.get("name") or scanner_id),
                outcome,
                reason,
                int((execution or {}).get("request_count") or 0),
                int((execution or {}).get("finding_count") or 0),
            )
        )
    counts = Counter(row.outcome for row in rows)
    return rows, {outcome: counts.get(outcome, 0) for outcome in COVERAGE_OUTCOMES}


def build_endpoints(bundle: ReportBundle) -> list[EndpointRow]:
    rows = []
    for item in bundle.document.get("endpoint_inventory", []):
        if not isinstance(item, dict):
            continue
        raw_endpoint = str(item.get("endpoint") or "/")
        parsed = urlparse(raw_endpoint)
        host = str(item.get("host") or parsed.hostname or "")
        endpoint = parsed.path or raw_endpoint
        auth_required = item.get("auth_required")
        auth_requirement = (
            "Required" if auth_required is True else "Not declared" if auth_required is False else "Unknown"
        )
        rows.append(
            EndpointRow(
                redact_url(endpoint),
                host,
                str(item.get("source") or "unknown"),
                str(item.get("method") or "Not recorded"),
                ", ".join(str(value) for value in item.get("parameters") or []) or "None recorded",
                str(item.get("response_type") or "Not recorded"),
                auth_requirement,
                tuple(str(value) for value in item.get("tested_scanners") or []),
                tuple(str(value) for value in item.get("untested_risks") or []),
                str(item.get("scope") or "unknown").replace("_", " "),
                str(item.get("confidence") or "unknown"),
            )
        )
    return rows


def build_runtime(scan: ScanRecord, outcomes: list[ScannerOutcome]) -> RuntimeView:
    counts = Counter(item.status for item in outcomes)
    safe_blocks = scan.safe_mode_block_count
    return RuntimeView(
        stage=scan.stage,
        active_scanner=scan.active_scanner or "None",
        completed=counts.get("completed", 0),
        skipped=counts.get("skipped", 0),
        failed=counts.get("error", 0),
        request_count=scan.request_count,
        scope_blocks=max(0, scan.blocked_request_count - safe_blocks),
        safe_mode_blocks=safe_blocks,
        elapsed_seconds=_elapsed(scan),
        outcomes=tuple(outcomes),
    )


def report_summary(bundle: ReportBundle) -> str:
    summary = bundle.document.get("summary") or {}
    retest = bundle.document.get("retest") or {}
    return (
        f"{int(summary.get('total_vulnerabilities', 0) or 0)} evidence-gated vulnerabilities; "
        f"{int(retest.get('new', 0) or 0)} new, {int(retest.get('persistent', 0) or 0)} persistent, "
        f"and {int(retest.get('fixed', 0) or 0)} fixed."
    )


def _finding_view(scan_id: str, fingerprint: str, items: list[dict[str, Any]]) -> FindingView:
    item = items[0]
    raw_metadata = item.get("metadata")
    metadata: dict[str, Any] = raw_metadata if isinstance(raw_metadata, dict) else {}
    raw_http_evidence = metadata.get("http_evidence")
    http_evidence: dict[str, Any] = raw_http_evidence if isinstance(raw_http_evidence, dict) else {}
    url = redact_url(item.get("url") or http_evidence.get("url") or "")
    parsed = urlparse(url)
    method = str(metadata.get("method") or "")
    if not method:
        request_line = str(http_evidence.get("request") or item.get("request_sample") or "")
        method = request_line.split(None, 1)[0] if request_line else "Not recorded"
    baseline = metadata.get("baseline_comparison") or metadata.get("baseline_diff")
    baseline_text = (
        json.dumps(baseline, sort_keys=True) if isinstance(baseline, (dict, list)) else str(baseline or "Not stored")
    )
    evidence = redact_evidence(item.get("evidence") or http_evidence.get("matched_evidence") or "", 1200)
    status = str(item.get("status") or "suspected")
    response_type = str(item.get("response_type") or http_evidence.get("response_type") or "Not recorded")
    why_exists = str(item.get("description") or "The scanner stored matched evidence for this finding.")
    false_positive = _false_positive_explanation(item, response_type)
    owasp = str(item.get("owasp_top10") or item.get("owasp_category") or "Not mapped")
    wstg = str(metadata.get("wstg_mapping") or metadata.get("wstg") or "")
    if not wstg and owasp.upper().startswith("WSTG"):
        wstg = owasp
    return FindingView(
        scan_id=scan_id,
        fingerprint=fingerprint,
        title=str(item.get("title") or "Untitled finding"),
        severity=str(item.get("severity") or "Info"),
        confidence=str(item.get("confidence") or "Low"),
        status=status,
        scanner=str(item.get("scanner") or "unknown"),
        category=str(item.get("category") or "Uncategorized"),
        affected_url=url or "Not recorded",
        host=parsed.hostname or "",
        endpoint=parsed.path or "",
        method=method,
        response_classification=response_type,
        evidence=evidence or "No displayable evidence was stored.",
        baseline_comparison=baseline_text,
        why_exists=why_exists,
        false_positive_explanation=false_positive,
        verification_steps=tuple(
            redact_evidence(step, 500) for step in item.get("verification_steps") or [] if str(step).strip()
        ),
        remediation=str(item.get("recommendation") or "No remediation text was stored."),
        cwe=str(item.get("cwe_id") or "Not mapped"),
        owasp=owasp,
        wstg=wstg or "Not mapped in canonical report",
        asvs=str(item.get("asvs_control") or "Not mapped"),
        first_seen=str(item.get("first_seen") or item.get("timestamp") or "Not recorded"),
        last_seen=str(item.get("last_seen") or "Not recorded"),
        retest_status=str(item.get("retest_status") or "not_retested").replace("_", " "),
        auth_profile=str(item.get("auth_profile") or http_evidence.get("auth_profile") or "anonymous"),
        duplicate_count=len(items),
    )


def _false_positive_explanation(item: dict[str, Any], response_type: str) -> str:
    risk = str(item.get("false_positive_risk") or "Not recorded")
    if item.get("manual_verification_required"):
        return f"Manual verification is required. Stored false-positive risk: {risk}."
    if str(item.get("status")) == "false_positive_suppressed":
        return f"The evidence gate suppressed this result. Response classification: {response_type}."
    return f"No scanner-specific false-positive rationale was stored. Stored false-positive risk: {risk}."


def _matches(item: FindingView, filters: FindingFilters) -> bool:
    comparisons = {
        "severity": item.severity,
        "confidence": item.confidence,
        "status": item.status,
        "scanner": item.scanner,
        "cwe": item.cwe,
        "owasp": item.owasp,
        "host": item.host,
        "endpoint": item.endpoint,
        "auth_profile": item.auth_profile,
    }
    return all(
        not getattr(filters, key) or getattr(filters, key).lower() in value.lower()
        for key, value in comparisons.items()
    )


def _finding_sort_key(item: FindingView) -> tuple[int, str]:
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
    return order.get(item.severity, 99), item.title.lower()


def _elapsed(scan: ScanRecord) -> int:
    start_value = scan.started_at or scan.created_at
    end_value = scan.finished_at or datetime.now(timezone.utc).isoformat()
    try:
        start = datetime.fromisoformat(start_value)
        end = datetime.fromisoformat(end_value)
    except ValueError:
        return 0
    return max(0, int((end - start).total_seconds()))
