"""SQLite-backed, redacted local scan history."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
import re
import sqlite3
from typing import Any

from core.evidence_store import redact_evidence
from webtester_ui.models import ACTIVE_SCAN_STATES, ALL_SCAN_STATES, UiScanRequest


ANSI_ESCAPE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


@dataclass(frozen=True)
class ScanRecord:
    scan_id: str
    created_at: str
    started_at: str | None
    finished_at: str | None
    state: str
    target: str
    profile: str
    scanners: str
    exit_code: int | None
    report_path: str | None
    error: str | None
    cancel_requested: bool
    stage: str
    active_scanner: str
    request_count: int
    blocked_request_count: int
    safe_mode_block_count: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ScanEvent:
    event_id: int
    scan_id: str
    created_at: str
    level: str
    message: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ScannerOutcome:
    scan_id: str
    scanner_id: str
    scanner_name: str
    status: str
    finding_count: int
    request_count: int
    elapsed_seconds: float
    updated_at: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class ScanHistoryStore:
    def __init__(self, path: Path):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")
        return connection

    def _initialize(self) -> None:
        with self._connect() as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY,
                    created_at TEXT NOT NULL,
                    started_at TEXT,
                    finished_at TEXT,
                    state TEXT NOT NULL,
                    target TEXT NOT NULL,
                    profile TEXT NOT NULL,
                    scanners TEXT NOT NULL,
                    exit_code INTEGER,
                    report_path TEXT,
                    error TEXT,
                    cancel_requested INTEGER NOT NULL DEFAULT 0,
                    stage TEXT NOT NULL DEFAULT 'queued',
                    active_scanner TEXT NOT NULL DEFAULT '',
                    request_count INTEGER NOT NULL DEFAULT 0,
                    blocked_request_count INTEGER NOT NULL DEFAULT 0,
                    safe_mode_block_count INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS scan_events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
                    created_at TEXT NOT NULL,
                    level TEXT NOT NULL,
                    message TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_scan_events_scan_id
                    ON scan_events(scan_id, event_id);
                CREATE INDEX IF NOT EXISTS idx_scans_created_at
                    ON scans(created_at DESC);
                """
            )
            _ensure_column(connection, "scans", "stage", "TEXT NOT NULL DEFAULT 'queued'")
            _ensure_column(connection, "scans", "active_scanner", "TEXT NOT NULL DEFAULT ''")
            _ensure_column(connection, "scans", "request_count", "INTEGER NOT NULL DEFAULT 0")
            _ensure_column(connection, "scans", "blocked_request_count", "INTEGER NOT NULL DEFAULT 0")
            _ensure_column(connection, "scans", "safe_mode_block_count", "INTEGER NOT NULL DEFAULT 0")
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS scanner_outcomes (
                    scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
                    scanner_id TEXT NOT NULL,
                    scanner_name TEXT NOT NULL,
                    status TEXT NOT NULL,
                    finding_count INTEGER NOT NULL DEFAULT 0,
                    request_count INTEGER NOT NULL DEFAULT 0,
                    elapsed_seconds REAL NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (scan_id, scanner_id)
                );
                CREATE INDEX IF NOT EXISTS idx_scanner_outcomes_scan_id
                    ON scanner_outcomes(scan_id, status, scanner_id);
                PRAGMA user_version = 2;
                """
            )
            now = _now()
            connection.execute(
                """
                UPDATE scans
                SET state = 'interrupted', finished_at = ?,
                    error = 'The local UI stopped before this scan finished.'
                WHERE state IN ('queued', 'running')
                """,
                (now,),
            )

    def create_scan(self, scan_id: str, request: UiScanRequest) -> ScanRecord:
        created_at = _now()
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO scans (
                    scan_id, created_at, state, target, profile, scanners
                ) VALUES (?, ?, 'queued', ?, ?, ?)
                """,
                (scan_id, created_at, request.target_display, request.profile, request.scanner_display),
            )
        self.add_event(scan_id, "info", "Scan queued for the canonical WebTester engine.")
        record = self.get_scan(scan_id)
        if record is None:
            raise RuntimeError("scan history insert failed")
        return record

    def get_scan(self, scan_id: str) -> ScanRecord | None:
        with self._connect() as connection:
            row = connection.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
        return _scan_record(row) if row else None

    def list_scans(self, limit: int = 50) -> list[ScanRecord]:
        bounded_limit = max(1, min(int(limit), 200))
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM scans ORDER BY created_at DESC LIMIT ?", (bounded_limit,)
            ).fetchall()
        return [_scan_record(row) for row in rows]

    def summary_counts(self) -> dict[str, int]:
        with self._connect() as connection:
            rows = connection.execute("SELECT state, COUNT(*) AS count FROM scans GROUP BY state").fetchall()
        counts = {str(row["state"]): int(row["count"]) for row in rows}
        return {
            "total": sum(counts.values()),
            "active": sum(counts.get(state, 0) for state in ACTIVE_SCAN_STATES),
            "completed": counts.get("completed", 0) + counts.get("completed_with_policy_failure", 0),
            "failed": counts.get("failed", 0) + counts.get("interrupted", 0),
        }

    def mark_running(self, scan_id: str) -> None:
        self._update(scan_id, state="running", stage="preflight", started_at=_now(), error=None)
        self.add_event(scan_id, "info", "Canonical scan process started.")

    def mark_finished(
        self,
        scan_id: str,
        *,
        state: str,
        exit_code: int | None,
        report_path: str | None = None,
        error: str | None = None,
    ) -> None:
        if state not in ALL_SCAN_STATES - ACTIVE_SCAN_STATES:
            raise ValueError(f"invalid terminal scan state: {state}")
        self._update(
            scan_id,
            state=state,
            stage=state,
            active_scanner="",
            finished_at=_now(),
            exit_code=exit_code,
            report_path=report_path,
            error=_redact_log(error) if error else None,
        )

    def request_cancel(self, scan_id: str) -> bool:
        with self._connect() as connection:
            result = connection.execute(
                "UPDATE scans SET cancel_requested = 1 WHERE scan_id = ? AND state IN ('queued', 'running')",
                (scan_id,),
            )
        if result.rowcount:
            self.add_event(scan_id, "warning", "Cancellation requested by the local UI operator.")
        return bool(result.rowcount)

    def add_event(self, scan_id: str, level: str, message: str) -> int:
        safe_level = level if level in {"debug", "info", "warning", "error"} else "info"
        safe_message = _redact_log(message)
        if not safe_message:
            return 0
        with self._connect() as connection:
            cursor = connection.execute(
                "INSERT INTO scan_events (scan_id, created_at, level, message) VALUES (?, ?, ?, ?)",
                (scan_id, _now(), safe_level, safe_message),
            )
            return int(cursor.lastrowid or 0)

    def update_runtime(
        self,
        scan_id: str,
        *,
        stage: str,
        active_scanner: str = "",
        request_count: int = 0,
        blocked_request_count: int = 0,
        safe_mode_block_count: int = 0,
    ) -> None:
        allowed_stages = {
            "queued",
            "preflight",
            "scanning",
            "finalizing",
            "completed",
            "completed_with_policy_failure",
            "failed",
            "cancelled",
            "interrupted",
        }
        if stage not in allowed_stages:
            raise ValueError(f"invalid runtime stage: {stage}")
        scanner_id = str(active_scanner or "")[:64]
        if scanner_id and not re.fullmatch(r"[a-z0-9_-]+", scanner_id):
            raise ValueError("invalid active scanner ID")
        self._update(
            scan_id,
            stage=stage,
            active_scanner=scanner_id,
            request_count=max(0, int(request_count)),
            blocked_request_count=max(0, int(blocked_request_count)),
            safe_mode_block_count=max(0, int(safe_mode_block_count)),
        )

    def record_scanner_outcome(
        self,
        scan_id: str,
        *,
        scanner_id: str,
        scanner_name: str,
        status: str,
        finding_count: int,
        request_count: int,
        elapsed_seconds: float,
    ) -> None:
        if not re.fullmatch(r"[a-z0-9_-]{1,64}", scanner_id):
            raise ValueError("invalid scanner outcome ID")
        if status not in {"running", "completed", "skipped", "error"}:
            raise ValueError(f"invalid scanner outcome status: {status}")
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO scanner_outcomes (
                    scan_id, scanner_id, scanner_name, status, finding_count,
                    request_count, elapsed_seconds, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(scan_id, scanner_id) DO UPDATE SET
                    scanner_name = excluded.scanner_name,
                    status = excluded.status,
                    finding_count = excluded.finding_count,
                    request_count = excluded.request_count,
                    elapsed_seconds = excluded.elapsed_seconds,
                    updated_at = excluded.updated_at
                """,
                (
                    scan_id,
                    scanner_id,
                    _redact_log(scanner_name)[:160],
                    status,
                    max(0, int(finding_count)),
                    max(0, int(request_count)),
                    max(0.0, float(elapsed_seconds)),
                    _now(),
                ),
            )

    def scanner_outcomes(self, scan_id: str) -> list[ScannerOutcome]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT * FROM scanner_outcomes
                WHERE scan_id = ?
                ORDER BY updated_at ASC, scanner_id ASC
                """,
                (scan_id,),
            ).fetchall()
        return [
            ScannerOutcome(
                scan_id=str(row["scan_id"]),
                scanner_id=str(row["scanner_id"]),
                scanner_name=str(row["scanner_name"]),
                status=str(row["status"]),
                finding_count=int(row["finding_count"]),
                request_count=int(row["request_count"]),
                elapsed_seconds=float(row["elapsed_seconds"]),
                updated_at=str(row["updated_at"]),
            )
            for row in rows
        ]

    def events_after(self, scan_id: str, after: int = 0, limit: int = 200) -> list[ScanEvent]:
        bounded_limit = max(1, min(int(limit), 500))
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT event_id, scan_id, created_at, level, message
                FROM scan_events
                WHERE scan_id = ? AND event_id > ?
                ORDER BY event_id ASC
                LIMIT ?
                """,
                (scan_id, max(0, int(after)), bounded_limit),
            ).fetchall()
        return [
            ScanEvent(
                event_id=int(row["event_id"]),
                scan_id=str(row["scan_id"]),
                created_at=str(row["created_at"]),
                level=str(row["level"]),
                message=str(row["message"]),
            )
            for row in rows
        ]

    def _update(self, scan_id: str, **values: Any) -> None:
        allowed = {
            "started_at",
            "finished_at",
            "state",
            "exit_code",
            "report_path",
            "error",
            "cancel_requested",
            "stage",
            "active_scanner",
            "request_count",
            "blocked_request_count",
            "safe_mode_block_count",
        }
        invalid = set(values) - allowed
        if invalid:
            raise ValueError(f"invalid scan fields: {sorted(invalid)}")
        if "state" in values and values["state"] not in ALL_SCAN_STATES:
            raise ValueError(f"invalid scan state: {values['state']}")
        assignments = ", ".join(f"{key} = ?" for key in values)
        parameters = [values[key] for key in values]
        parameters.append(scan_id)
        with self._connect() as connection:
            connection.execute(f"UPDATE scans SET {assignments} WHERE scan_id = ?", parameters)


def _scan_record(row: sqlite3.Row) -> ScanRecord:
    return ScanRecord(
        scan_id=str(row["scan_id"]),
        created_at=str(row["created_at"]),
        started_at=row["started_at"],
        finished_at=row["finished_at"],
        state=str(row["state"]),
        target=str(row["target"]),
        profile=str(row["profile"]),
        scanners=str(row["scanners"]),
        exit_code=row["exit_code"],
        report_path=row["report_path"],
        error=row["error"],
        cancel_requested=bool(row["cancel_requested"]),
        stage=str(row["stage"]),
        active_scanner=str(row["active_scanner"]),
        request_count=int(row["request_count"]),
        blocked_request_count=int(row["blocked_request_count"]),
        safe_mode_block_count=int(row["safe_mode_block_count"]),
    )


def _ensure_column(connection: sqlite3.Connection, table: str, column: str, definition: str) -> None:
    existing = {str(row[1]) for row in connection.execute(f"PRAGMA table_info({table})")}
    if column not in existing:
        connection.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def _redact_log(value: Any) -> str:
    without_ansi = ANSI_ESCAPE.sub("", str(value or ""))
    return redact_evidence(without_ansi, max_length=1500).strip()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()
