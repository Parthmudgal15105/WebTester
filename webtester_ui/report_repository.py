"""Safe read-only access to canonical reports stored by the local UI."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any, Sequence

from core.evidence_store import redact_structure
from core.report_diff import diff_reports
from core.report_schema import validate_report_document
from webtester_ui.store import ScanHistoryStore, ScanRecord


REPORT_EXPORTS = {
    "html": ("HTML", "report.html", "text/html"),
    "json": ("JSON", "report.json", "application/json"),
    "sarif": ("SARIF", "report.sarif", "application/sarif+json"),
    "junit": ("JUnit", "report.junit.xml", "application/xml"),
    "csv": ("CSV", "report.csv", "text/csv"),
    "markdown": ("Markdown", "summary.md", "text/markdown"),
}


@dataclass(frozen=True)
class ReportBundle:
    scan: ScanRecord
    document: dict[str, Any]


@dataclass(frozen=True)
class ReportExport:
    key: str
    label: str
    filename: str
    available: bool
    path: Path | None = None
    media_type: str = "application/octet-stream"


class ReportRepository:
    def __init__(self, store: ScanHistoryStore, scans_root: Path):
        self.store = store
        self.scans_root = scans_root.resolve()

    def get(self, scan_id: str) -> ReportBundle | None:
        scan = self.store.get_scan(scan_id)
        if scan is None:
            return None
        document = self._load(scan)
        return ReportBundle(scan, document) if document is not None else None

    def list(self, limit: int = 50) -> list[ReportBundle]:
        bundles = []
        for scan in self.store.list_scans(limit):
            document = self._load(scan)
            if document is not None:
                bundles.append(ReportBundle(scan, document))
        return bundles

    def latest(self) -> ReportBundle | None:
        bundles = self.list(50)
        return bundles[0] if bundles else None

    def exports(self, scan_id: str) -> Sequence[ReportExport]:
        scan = self.store.get_scan(scan_id)
        report_dir = self._report_directory(scan)
        exports = []
        for key, (label, filename, media_type) in REPORT_EXPORTS.items():
            path = (report_dir / filename).resolve() if report_dir else None
            available = bool(path and path.is_file() and path.is_relative_to(self.scans_root))
            exports.append(ReportExport(key, label, filename, available, path if available else None, media_type))
        return exports

    def export(self, scan_id: str, export_key: str) -> ReportExport | None:
        return next((item for item in self.exports(scan_id) if item.key == export_key and item.available), None)

    def latest_diff(self) -> tuple[ReportBundle, ReportBundle, dict[str, Any]] | None:
        bundles = self.list(50)
        if len(bundles) < 2:
            return None
        current, previous = bundles[0], bundles[1]
        return previous, current, redact_structure(diff_reports(previous.document, current.document))

    def diff(self, previous_id: str, current_id: str) -> dict[str, Any] | None:
        previous = self.get(previous_id)
        current = self.get(current_id)
        if previous is None or current is None:
            return None
        return redact_structure(diff_reports(previous.document, current.document))

    def _load(self, scan: ScanRecord) -> dict[str, Any] | None:
        if not scan.report_path:
            return None
        path = Path(scan.report_path).resolve()
        if not path.is_file() or not path.is_relative_to(self.scans_root):
            return None
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
            return redact_structure(validate_report_document(document))
        except (OSError, ValueError, json.JSONDecodeError):
            return None

    def _report_directory(self, scan: ScanRecord | None) -> Path | None:
        if scan is None or not scan.report_path:
            return None
        report_path = Path(scan.report_path).resolve()
        if not report_path.is_relative_to(self.scans_root):
            return None
        return report_path.parent
