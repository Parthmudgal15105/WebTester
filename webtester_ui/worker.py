"""Background worker that runs the canonical WebTester engine in isolated processes."""

from __future__ import annotations

import json
import os
from pathlib import Path
import queue
import subprocess
import sys
from threading import Event, Lock, Thread
from typing import Protocol

import yaml

from core.progress_events import PROGRESS_PREFIX
from webtester_ui.models import UiScanRequest, UiSettings
from webtester_ui.store import ScanHistoryStore


class ScanWorker(Protocol):
    def submit(self, scan_id: str, request: UiScanRequest) -> None: ...

    def cancel(self, scan_id: str) -> bool: ...

    def close(self) -> None: ...


class CanonicalScanWorker:
    """
    Execute the supported CLI composition root in a child process.

    `python -m security_scanner scan` delegates to `main.main`, which builds the
    canonical ScanEngine, HttpClient, registry, finding gates, policy, and report
    exporters. Process isolation prevents mutable engine/auth state from leaking
    between UI jobs without creating a second scanner implementation.
    """

    def __init__(self, settings: UiSettings, store: ScanHistoryStore):
        self.settings = settings
        self.store = store
        self._cleanup_stale_inputs()
        self._queue: queue.Queue[tuple[str, UiScanRequest] | None] = queue.Queue()
        self._closed = Event()
        self._cancelled: set[str] = set()
        self._processes: dict[str, subprocess.Popen[str]] = {}
        self._lock = Lock()
        self._thread = Thread(target=self._run, name="webtester-ui-worker", daemon=True)
        self._thread.start()

    def submit(self, scan_id: str, request: UiScanRequest) -> None:
        if self._closed.is_set():
            raise RuntimeError("scan worker is closed")
        self._queue.put((scan_id, request))

    def cancel(self, scan_id: str) -> bool:
        requested = self.store.request_cancel(scan_id)
        if not requested:
            return False
        with self._lock:
            self._cancelled.add(scan_id)
            process = self._processes.get(scan_id)
        if process and process.poll() is None:
            process.terminate()
        return True

    def close(self) -> None:
        if self._closed.is_set():
            return
        self._closed.set()
        with self._lock:
            processes = list(self._processes.values())
        for process in processes:
            if process.poll() is None:
                process.terminate()
        self._queue.put(None)
        self._thread.join(timeout=5)

    def _run(self) -> None:
        while not self._closed.is_set():
            item = self._queue.get()
            if item is None:
                return
            scan_id, request = item
            try:
                self._execute(scan_id, request)
            except Exception as exc:  # worker boundary, never a vulnerability
                self.store.add_event(scan_id, "error", f"UI worker failure: {type(exc).__name__}: {exc}")
                self.store.mark_finished(scan_id, state="failed", exit_code=None, error=str(exc))

    def _execute(self, scan_id: str, request: UiScanRequest) -> None:
        with self._lock:
            if scan_id in self._cancelled:
                self.store.mark_finished(scan_id, state="cancelled", exit_code=None)
                self.store.add_event(scan_id, "warning", "Scan cancelled before execution.")
                return

        reports_dir = self.settings.scans_dir / scan_id / "reports"
        reports_dir.mkdir(parents=True, exist_ok=True)
        input_dir, config_path, imported_paths = self._materialize_inputs(scan_id, request)
        working_dir = (
            Path(request.config_path).expanduser().resolve().parent
            if request.config_path
            else self.settings.working_dir
        )
        arguments = request.cli_arguments(
            reports_dir,
            config_path=str(config_path) if config_path else "",
            api_spec_paths=tuple(str(path) for path in imported_paths),
        )
        command = [sys.executable, "-m", "security_scanner", *arguments]
        environment = os.environ.copy()
        environment.update({"PYTHONUNBUFFERED": "1", "NO_COLOR": "1", "WEBTESTER_PROGRESS_JSON": "1"})
        creationflags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0

        try:
            self.store.mark_running(scan_id)
            process = subprocess.Popen(
                command,
                cwd=working_dir,
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                shell=False,
                creationflags=creationflags,
            )
            with self._lock:
                self._processes[scan_id] = process

            last_error = ""
            if process.stdout:
                for line in process.stdout:
                    message = line.strip()
                    if not message:
                        continue
                    if message.startswith(PROGRESS_PREFIX):
                        self._record_progress(scan_id, message.removeprefix(PROGRESS_PREFIX))
                        continue
                    level = "error" if "error" in message.lower() or "[x]" in message.lower() else "info"
                    self.store.add_event(scan_id, level, message)
                    if level == "error":
                        last_error = message
            exit_code = process.wait()

            with self._lock:
                self._processes.pop(scan_id, None)
                cancelled = scan_id in self._cancelled
                self._cancelled.discard(scan_id)

            report_path = reports_dir / "report.json"
            stored_report = str(report_path) if report_path.is_file() else None
            if cancelled:
                state = "cancelled"
                error = None
                self.store.add_event(scan_id, "warning", "Scan process cancelled.")
            elif exit_code == 0:
                state = "completed"
                error = None
                self.store.add_event(scan_id, "info", "Scan completed and report finalized.")
            elif exit_code == 10 and stored_report:
                state = "completed_with_policy_failure"
                error = "The configured CI policy reported a failure."
                self.store.add_event(scan_id, "warning", error)
            else:
                state = "failed"
                error = last_error or f"Canonical scan process exited with code {exit_code}."
                self.store.add_event(scan_id, "error", error)

            self.store.mark_finished(
                scan_id,
                state=state,
                exit_code=exit_code,
                report_path=stored_report,
                error=error,
            )
        finally:
            self._remove_materialized_inputs(input_dir, config_path, imported_paths)

    def _record_progress(self, scan_id: str, serialized: str) -> None:
        try:
            payload = json.loads(serialized)
        except json.JSONDecodeError:
            self.store.add_event(scan_id, "warning", "Malformed structured progress event ignored.")
            return
        if not isinstance(payload, dict):
            self.store.add_event(scan_id, "warning", "Invalid structured progress event ignored.")
            return
        event = payload.get("event")
        record = self.store.get_scan(scan_id)
        if record is None:
            return
        if event == "scanner_started":
            scanner_id = str(payload.get("scanner_id") or "")
            scanner_name = str(payload.get("scanner_name") or scanner_id)
            self.store.record_scanner_outcome(
                scan_id,
                scanner_id=scanner_id,
                scanner_name=scanner_name,
                status="running",
                finding_count=0,
                request_count=0,
                elapsed_seconds=0,
            )
            self.store.update_runtime(
                scan_id,
                stage="scanning",
                active_scanner=scanner_id,
                request_count=record.request_count,
                blocked_request_count=record.blocked_request_count,
                safe_mode_block_count=record.safe_mode_block_count,
            )
            self.store.add_event(scan_id, "info", f"Scanner started: {scanner_name}.")
            return
        if event == "scanner_finished":
            scanner_id = str(payload.get("scanner_id") or "")
            scanner_name = str(payload.get("scanner_name") or scanner_id)
            status = str(payload.get("status") or "error")
            self.store.record_scanner_outcome(
                scan_id,
                scanner_id=scanner_id,
                scanner_name=scanner_name,
                status=status,
                finding_count=int(payload.get("finding_count") or 0),
                request_count=int(payload.get("request_count") or 0),
                elapsed_seconds=float(payload.get("elapsed_seconds") or 0),
            )
            self.store.update_runtime(
                scan_id,
                stage="scanning",
                active_scanner="",
                request_count=int(payload.get("total_requests") or 0),
                blocked_request_count=int(payload.get("blocked_requests") or 0),
                safe_mode_block_count=int(payload.get("safe_mode_blocks") or 0),
            )
            level = "error" if status == "error" else "warning" if status == "skipped" else "info"
            self.store.add_event(scan_id, level, f"Scanner {status}: {scanner_name}.")
            return
        if event == "stage" and payload.get("stage") in {"preflight", "scanning", "finalizing", "completed"}:
            self.store.update_runtime(
                scan_id,
                stage=str(payload["stage"]),
                active_scanner="",
                request_count=int(payload.get("total_requests") or record.request_count),
                blocked_request_count=int(payload.get("blocked_requests") or record.blocked_request_count),
                safe_mode_block_count=int(payload.get("safe_mode_blocks") or record.safe_mode_block_count),
            )

    def _materialize_inputs(
        self, scan_id: str, request: UiScanRequest
    ) -> tuple[Path | None, Path | None, tuple[Path, ...]]:
        if not request.generated_config and not request.uploaded_specs:
            return None, None, ()
        input_dir = (self.settings.scans_dir / scan_id / "inputs").resolve()
        scans_root = self.settings.scans_dir.resolve()
        if not input_dir.is_relative_to(scans_root):
            raise RuntimeError("scan input directory escaped the UI data root")
        input_dir.mkdir(parents=True, exist_ok=True)
        config_path = None
        if request.generated_config:
            config_path = input_dir / "webtester-ui-config.yaml"
            config_path.write_text(
                yaml.safe_dump(request.generated_config, sort_keys=False, allow_unicode=True),
                encoding="utf-8",
            )
        imported_paths = []
        for index, item in enumerate(request.uploaded_specs):
            safe_name = _safe_import_name(item.name, index)
            path = input_dir / safe_name
            path.write_bytes(item.content)
            imported_paths.append(path)
        return input_dir, config_path, tuple(imported_paths)

    def _remove_materialized_inputs(
        self,
        input_dir: Path | None,
        config_path: Path | None,
        imported_paths: tuple[Path, ...],
    ) -> None:
        if input_dir is None:
            return
        input_root = input_dir.resolve()
        scans_root = self.settings.scans_dir.resolve()
        if not input_root.is_relative_to(scans_root):
            return
        for path in (*imported_paths, config_path):
            if path is not None and path.resolve().is_relative_to(input_root):
                path.unlink(missing_ok=True)
        try:
            input_root.rmdir()
        except OSError:
            pass

    def _cleanup_stale_inputs(self) -> None:
        scans_root = self.settings.scans_dir.resolve()
        if not scans_root.exists():
            return
        for input_dir in scans_root.glob("*/inputs"):
            input_root = input_dir.resolve()
            if not input_root.is_relative_to(scans_root):
                continue
            for path in input_root.iterdir():
                if path.is_file() and path.resolve().is_relative_to(input_root):
                    path.unlink(missing_ok=True)
            try:
                input_root.rmdir()
            except OSError:
                pass


def _safe_import_name(name: str, index: int) -> str:
    candidate = Path(name or f"import-{index}.json").name
    cleaned = "".join(
        character if character.isalnum() or character in {".", "-", "_"} else "_" for character in candidate
    )
    return f"{index:02d}-{cleaned[:120] or 'import.json'}"
