"""Canonical adapter-driven scanner execution and result finalization."""

from __future__ import annotations

import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

from core.scanner_contracts import FunctionScannerAdapter, SCANNER_CONTRACTS, ScannerInvocation


@dataclass(frozen=True)
class ScanError:
    scanner_id: str
    scanner_name: str
    error_type: str
    message: str
    occurred_at: str
    elapsed_seconds: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ScannerExecution:
    scanner_id: str
    scanner_name: str
    status: str
    finding_count: int
    request_count: int
    elapsed_seconds: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanEngine:
    """One execution boundary for adapters, errors, finalization, and statistics."""

    scan_errors: list[ScanError] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    skipped_scanners: list[dict[str, str]] = field(default_factory=list)
    scanner_executions: list[ScannerExecution] = field(default_factory=list)
    scanner_artifacts: dict[str, dict[str, Any]] = field(default_factory=dict)
    context: Any = None

    def reset(self) -> None:
        self.scan_errors.clear()
        self.warnings.clear()
        self.skipped_scanners.clear()
        self.scanner_executions.clear()
        self.scanner_artifacts.clear()
        self.context = None

    def configure(self, context: Any) -> None:
        self.context = context

    def execute(
        self,
        scanner_id: str,
        scanner_name: str,
        function: Callable[..., list[Any]],
        *args: Any,
        **kwargs: Any,
    ) -> tuple[list[Any], float]:
        """Run a function through its scanner adapter; retained as the compatibility API."""
        contract = SCANNER_CONTRACTS.get(scanner_id)
        adapter = FunctionScannerAdapter(contract, function) if contract is not None else None
        started = time.monotonic()
        client = _find_client(args)
        requests_before = _request_count(client)
        if adapter is not None and not adapter.supports(self.context):
            elapsed = time.monotonic() - started
            self.skipped_scanners.append({"scanner_id": scanner_id, "reason": "required inputs unavailable"})
            self.scanner_executions.append(
                ScannerExecution(scanner_id, scanner_name, "skipped", 0, 0, round(elapsed, 4))
            )
            return [], elapsed
        try:
            if adapter is not None:
                scanner_result = adapter.run(ScannerInvocation(tuple(args), dict(kwargs), self.context))
                results = scanner_result.findings
                if scanner_result.artifacts:
                    self.scanner_artifacts[scanner_id] = scanner_result.artifacts
            else:
                results = list(function(*args, **kwargs) or [])
            elapsed = time.monotonic() - started
            self.scanner_executions.append(
                ScannerExecution(
                    scanner_id=scanner_id,
                    scanner_name=scanner_name,
                    status="completed",
                    finding_count=len(results),
                    request_count=max(0, _request_count(client) - requests_before),
                    elapsed_seconds=round(elapsed, 4),
                )
            )
            return results, elapsed
        except (KeyboardInterrupt, SystemExit):
            raise
        except Exception as exc:  # scanner isolation boundary
            elapsed = time.monotonic() - started
            self.record_error(scanner_id, scanner_name, exc, elapsed)
            self.scanner_executions.append(
                ScannerExecution(
                    scanner_id=scanner_id,
                    scanner_name=scanner_name,
                    status="error",
                    finding_count=0,
                    request_count=max(0, _request_count(client) - requests_before),
                    elapsed_seconds=round(elapsed, 4),
                )
            )
            return [], elapsed

    def finalize(self, findings, previous_report=None, accepted=None, false_positives=None):
        """Apply stable retest identity and final evidence/severity gates once."""
        from core.retest_tracker import apply_retest_tracking
        from core.severity_engine import finalize_findings

        finalized = finalize_findings(findings)
        return apply_retest_tracking(
            finalized,
            previous_report,
            accepted=accepted,
            false_positives=false_positives,
        )

    def record_error(self, scanner_id: str, scanner_name: str, exc: Exception, elapsed: float = 0.0) -> None:
        self.scan_errors.append(
            ScanError(
                scanner_id=scanner_id,
                scanner_name=scanner_name,
                error_type=type(exc).__name__,
                message=str(exc)[:500],
                occurred_at=datetime.now(timezone.utc).isoformat(),
                elapsed_seconds=round(elapsed, 4),
            )
        )

    def metadata(self) -> dict[str, Any]:
        return {
            "scan_errors": [item.to_dict() for item in self.scan_errors],
            "warnings": list(self.warnings),
            "skipped_scanners": list(self.skipped_scanners),
            "scanner_executions": [item.to_dict() for item in self.scanner_executions],
        }


def _find_client(args):
    for value in args:
        if hasattr(value, "request") and hasattr(value, "get_stats"):
            return value
    return None


def _request_count(client) -> int:
    if client is None:
        return 0
    return int(getattr(client, "request_count", 0) or 0)
