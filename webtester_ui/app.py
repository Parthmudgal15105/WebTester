"""FastAPI application for WebTester's optional local interface."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from datetime import date
import json
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from uuid import uuid4

from fastapi import FastAPI, Request
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
    StreamingResponse,
)
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from core.scanner_registry import SCANNER_METADATA
from core.version import __version__
from webtester_ui.models import TERMINAL_SCAN_STATES, UiConfigurationError, UiImportFile, UiScanRequest, UiSettings
from webtester_ui.planning import (
    MAX_IMPORT_BYTES,
    MAX_IMPORT_FILES,
    SCAN_PRESETS,
    PendingPlanStore,
    PlanValidationError,
    build_advanced_plan,
    build_simple_plan,
    playwright_available,
    safe_form_values,
)
from webtester_ui.report_repository import ReportRepository
from webtester_ui.screen_models import (
    FindingFilters,
    build_coverage,
    build_endpoints,
    build_findings,
    build_runtime,
    find_finding,
    report_summary,
    split_findings,
)
from webtester_ui.security import SESSION_COOKIE, SAFE_METHODS, SessionManager, same_origin, security_headers
from webtester_ui.store import ScanHistoryStore
from webtester_ui.worker import CanonicalScanWorker, ScanWorker


PACKAGE_DIR = Path(__file__).resolve().parent


def create_app(
    settings: UiSettings,
    *,
    store: ScanHistoryStore | None = None,
    worker: ScanWorker | None = None,
) -> FastAPI:
    settings.data_dir.mkdir(parents=True, exist_ok=True)
    settings.scans_dir.mkdir(parents=True, exist_ok=True)
    history = store or ScanHistoryStore(settings.database_path)
    scan_worker = worker or CanonicalScanWorker(settings, history)
    sessions = SessionManager(settings)
    pending_plans = PendingPlanStore()
    report_repository = ReportRepository(history, settings.scans_dir)
    templates = Jinja2Templates(directory=str(PACKAGE_DIR / "templates"))

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        scan_worker.close()

    app = FastAPI(
        title="WebTester Local UI",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.settings = settings
    app.state.store = history
    app.state.worker = scan_worker
    app.state.pending_plans = pending_plans
    app.state.report_repository = report_repository
    app.mount("/static", StaticFiles(directory=str(PACKAGE_DIR / "static")), name="static")

    @app.middleware("http")
    async def ui_security(request: Request, call_next):
        host = request.headers.get("host", "")
        if not settings.host_allowed(host):
            return PlainTextResponse("Invalid UI Host header", status_code=400)

        session, new_session = sessions.get_or_create(request.cookies.get(SESSION_COOKIE))
        request.state.ui_session = session
        request.state.csrf_token = session.csrf_token

        public_path = request.url.path in {"/login", "/health"} or request.url.path.startswith("/static/")
        response: Response
        if settings.remote_binding and not session.authenticated and not public_path:
            if request.url.path.startswith("/api/"):
                response = JSONResponse({"detail": "authentication required"}, status_code=401)
            else:
                response = RedirectResponse("/login", status_code=303)
        elif request.method not in SAFE_METHODS and not same_origin(
            host, request.headers.get("origin") or request.headers.get("referer", "")
        ):
            response = PlainTextResponse("Cross-origin request blocked", status_code=403)
        else:
            response = await call_next(request)

        if new_session:
            response.set_cookie(
                SESSION_COOKIE,
                session.token,
                httponly=True,
                secure=settings.secure_cookies,
                samesite="strict",
                max_age=settings.session_ttl_seconds,
                path="/",
            )
        for name, value in security_headers().items():
            response.headers[name] = value
        if settings.secure_cookies:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    @app.get("/health")
    async def health() -> JSONResponse:
        return JSONResponse({"status": "ok", "service": "webtester-ui"})

    @app.get("/login", response_class=HTMLResponse)
    async def login_form(request: Request) -> Response:
        if not settings.remote_binding:
            return RedirectResponse("/", status_code=303)
        return templates.TemplateResponse(request, "login.html", _context(request))

    @app.post("/login", response_class=HTMLResponse)
    async def login(request: Request) -> Response:
        form = await request.form()
        if not _csrf_ok(request, str(form.get("csrf_token") or ""), sessions):
            return PlainTextResponse("CSRF validation failed", status_code=403)
        username = str(form.get("username") or "")
        password = str(form.get("password") or "")
        if not sessions.authenticate(request.state.ui_session, username, password):
            return templates.TemplateResponse(
                request,
                "login.html",
                _context(request, error="Invalid UI credentials."),
                status_code=401,
            )
        return RedirectResponse("/", status_code=303)

    @app.post("/logout", response_model=None)
    async def logout(request: Request) -> RedirectResponse | PlainTextResponse:
        form = await request.form()
        if not _csrf_ok(request, str(form.get("csrf_token") or ""), sessions):
            return PlainTextResponse("CSRF validation failed", status_code=403)
        sessions.revoke(request.state.ui_session.token)
        response = RedirectResponse("/login" if settings.remote_binding else "/", status_code=303)
        response.delete_cookie(SESSION_COOKIE, path="/")
        return response

    @app.get("/", response_class=HTMLResponse)
    async def dashboard(request: Request) -> HTMLResponse:
        bundles = report_repository.list(20)
        latest = bundles[0] if bundles else None
        latest_document = latest.document if latest else {}
        request_stats = latest_document.get("meta", {}).get("request_statistics", {}) if latest else {}
        retest = latest_document.get("retest", {}) if latest else {}
        coverage_counts = build_coverage(latest)[1] if latest else {}
        trends = [
            {
                "scan_id": bundle.scan.scan_id,
                "target": bundle.scan.target,
                "created_at": bundle.scan.created_at,
                "confirmed": sum(item.get("status") == "confirmed" for item in bundle.document.get("findings", [])),
                "suspected": sum(item.get("status") == "suspected" for item in bundle.document.get("findings", [])),
            }
            for bundle in reversed(bundles[:8])
        ]
        return templates.TemplateResponse(
            request,
            "dashboard.html",
            _context(
                request,
                scans=history.list_scans(30),
                counts=history.summary_counts(),
                latest=latest,
                request_stats=request_stats,
                retest=retest,
                coverage_counts=coverage_counts,
                trends=trends,
            ),
        )

    @app.get("/scans/new", response_class=HTMLResponse)
    async def new_scan(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(request, "simple_scan.html", _simple_form_context(request))

    @app.get("/scans/advanced", response_class=HTMLResponse)
    async def advanced_scan(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(request, "advanced_scan.html", _advanced_form_context(request))

    @app.get("/findings", response_class=HTMLResponse)
    async def findings_screen(request: Request, scan_id: str = "") -> HTMLResponse:
        bundle = _selected_report(report_repository, scan_id)
        filters = FindingFilters.from_mapping(request.query_params)
        all_findings = build_findings(bundle) if bundle else []
        filtered = build_findings(bundle, filters) if bundle else []
        return templates.TemplateResponse(
            request,
            "findings.html",
            _context(
                request,
                bundle=bundle,
                reports=report_repository.list(50),
                groups=split_findings(filtered),
                manual_plans=(bundle.document.get("assumptions", []) if bundle else []),
                filters=filters,
                filter_options=_finding_filter_options(all_findings),
            ),
        )

    @app.get("/findings/{scan_id}/{fingerprint}", response_class=HTMLResponse)
    async def finding_detail(request: Request, scan_id: str, fingerprint: str) -> HTMLResponse:
        bundle = report_repository.get(scan_id)
        finding = find_finding(bundle, fingerprint) if bundle else None
        if finding is None:
            return templates.TemplateResponse(request, "not_found.html", _context(request), status_code=404)
        return templates.TemplateResponse(
            request,
            "finding_detail.html",
            _context(request, bundle=bundle, finding=finding, errors=[]),
        )

    @app.post("/findings/{scan_id}/{fingerprint}/prepare-suppression", response_class=HTMLResponse)
    async def prepare_suppression(request: Request, scan_id: str, fingerprint: str) -> Response:
        form = await request.form()
        if not _csrf_ok(request, str(form.get("csrf_token") or ""), sessions):
            return PlainTextResponse("CSRF validation failed", status_code=403)
        bundle = report_repository.get(scan_id)
        finding = find_finding(bundle, fingerprint) if bundle else None
        if finding is None:
            return templates.TemplateResponse(request, "not_found.html", _context(request), status_code=404)
        assert bundle is not None
        reason = str(form.get("reason") or "").strip()
        expires = str(form.get("expires") or "").strip()
        errors = []
        if not 8 <= len(reason) <= 200:
            errors.append("Suppression reason must be between 8 and 200 characters.")
        if expires:
            try:
                date.fromisoformat(expires)
            except ValueError:
                errors.append("Suppression expiry must use YYYY-MM-DD.")
        if errors:
            return templates.TemplateResponse(
                request,
                "finding_detail.html",
                _context(request, bundle=bundle, finding=finding, errors=errors),
                status_code=422,
            )
        suffix = f" | {expires}" if expires else ""
        values = {
            "target": bundle.scan.target,
            "api_base_url": bundle.scan.target,
            "allowed_hosts": urlparse(bundle.scan.target).hostname or "",
            "policy_suppressions": f"fingerprint={fingerprint} | {reason}{suffix}",
        }
        return templates.TemplateResponse(
            request,
            "advanced_scan.html",
            _advanced_form_context(
                request,
                values=values,
                notices=[
                    "Suppression prepared. It is not active yet; validate this plan to apply it through the canonical policy engine."
                ],
            ),
        )

    @app.get("/coverage", response_class=HTMLResponse)
    async def coverage_screen(request: Request, scan_id: str = "") -> HTMLResponse:
        bundle = _selected_report(report_repository, scan_id)
        rows, counts = build_coverage(bundle) if bundle else ([], {})
        return templates.TemplateResponse(
            request,
            "coverage.html",
            _context(request, bundle=bundle, reports=report_repository.list(50), rows=rows, counts=counts),
        )

    @app.get("/endpoints", response_class=HTMLResponse)
    async def endpoint_inventory_screen(request: Request, scan_id: str = "") -> HTMLResponse:
        bundle = _selected_report(report_repository, scan_id)
        return templates.TemplateResponse(
            request,
            "endpoints.html",
            _context(
                request,
                bundle=bundle,
                reports=report_repository.list(50),
                endpoints=build_endpoints(bundle) if bundle else [],
            ),
        )

    @app.get("/auth-profiles", response_class=HTMLResponse)
    async def auth_profiles_screen(request: Request, scan_id: str = "") -> HTMLResponse:
        bundle = _selected_report(report_repository, scan_id)
        return templates.TemplateResponse(
            request,
            "auth_profiles.html",
            _context(
                request,
                bundle=bundle,
                reports=report_repository.list(50),
                profiles=_auth_profile_rows(bundle.document if bundle else {}),
            ),
        )

    @app.get("/reports", response_class=HTMLResponse)
    async def reports_screen(request: Request) -> HTMLResponse:
        bundles = report_repository.list(50)
        rows = [
            {
                "bundle": bundle,
                "exports": report_repository.exports(bundle.scan.scan_id),
                "executive_summary": report_summary(bundle),
            }
            for bundle in bundles
        ]
        return templates.TemplateResponse(
            request,
            "reports.html",
            _context(request, rows=rows, latest_diff=report_repository.latest_diff()),
        )

    @app.get("/reports/diff.json", response_model=None)
    async def download_diff(request: Request, base: str = "", current: str = "") -> JSONResponse:
        diff = report_repository.diff(base, current) if base and current else None
        if diff is None:
            latest = report_repository.latest_diff()
            diff = latest[2] if latest else None
        if diff is None:
            return JSONResponse({"detail": "two canonical reports are required"}, status_code=404)
        return JSONResponse(diff, headers={"Content-Disposition": 'attachment; filename="webtester-diff.json"'})

    @app.get("/settings", response_class=HTMLResponse)
    async def settings_screen(request: Request) -> HTMLResponse:
        latest = report_repository.latest()
        document = latest.document if latest else {}
        return templates.TemplateResponse(
            request,
            "settings.html",
            _context(
                request,
                version=__version__,
                playwright_installed=playwright_available(),
                report_directory=str(settings.scans_dir),
                transport_limits=(document.get("meta", {}).get("transport_limits", {}) if latest else {}),
                scan_errors=(document.get("scan_errors", []) if latest else []),
                latest=latest,
            ),
        )

    @app.post("/scans/preview", response_class=HTMLResponse)
    async def preview_scan(request: Request) -> Response:
        form = await request.form()
        if not _csrf_ok(request, str(form.get("csrf_token") or ""), sessions):
            return PlainTextResponse("CSRF validation failed", status_code=403)
        mode = str(form.get("mode") or "simple")
        values = safe_form_values(form)
        try:
            imports = await _uploaded_imports(form)
            plan = build_advanced_plan(form, imports) if mode == "advanced" else build_simple_plan(form, imports)
        except PlanValidationError as exc:
            template = "advanced_scan.html" if mode == "advanced" else "simple_scan.html"
            context = (
                _advanced_form_context(request, errors=list(exc.errors), values=values)
                if mode == "advanced"
                else _simple_form_context(request, errors=list(exc.errors), values=values)
            )
            return templates.TemplateResponse(request, template, context, status_code=422)

        plan_id = uuid4().hex
        pending_plans.put(plan_id, request.state.ui_session.token, plan)
        return templates.TemplateResponse(
            request,
            "scan_review.html",
            _context(request, plan=plan, plan_id=plan_id, errors=[]),
        )

    @app.post("/scans/run/{plan_id}", response_class=HTMLResponse)
    async def run_planned_scan(request: Request, plan_id: str) -> Response:
        form = await request.form()
        if not _csrf_ok(request, str(form.get("csrf_token") or ""), sessions):
            return PlainTextResponse("CSRF validation failed", status_code=403)
        plan = pending_plans.get(plan_id, request.state.ui_session.token)
        if plan is None:
            return templates.TemplateResponse(request, "not_found.html", _context(request), status_code=404)
        errors = []
        if form.get("scope_reviewed") != "on":
            errors.append("Review the final host and authentication scope before starting the scan.")
        if plan.requires_typed_confirmation and str(form.get("typed_confirmation") or "").strip() != (
            plan.confirmation_phrase
        ):
            errors.append(f"Type {plan.confirmation_phrase} exactly to authorize state-changing requests.")
        if errors:
            return templates.TemplateResponse(
                request,
                "scan_review.html",
                _context(request, plan=plan, plan_id=plan_id, errors=errors),
                status_code=422,
            )
        plan = pending_plans.pop(plan_id, request.state.ui_session.token)
        if plan is None:
            return templates.TemplateResponse(request, "not_found.html", _context(request), status_code=404)
        scan_id = uuid4().hex
        history.create_scan(scan_id, plan.request)
        scan_worker.submit(scan_id, plan.request)
        return RedirectResponse(f"/scans/{scan_id}", status_code=303)

    @app.post("/scans", response_class=HTMLResponse)
    async def submit_scan(request: Request) -> Response:
        form = await request.form()
        if not _csrf_ok(request, str(form.get("csrf_token") or ""), sessions):
            return PlainTextResponse("CSRF validation failed", status_code=403)
        values = {key: str(value) for key, value in form.items() if key not in {"csrf_token", "scanner"}}
        try:
            scan_request = _scan_request_from_form(form).validate()
        except UiConfigurationError as exc:
            return templates.TemplateResponse(
                request,
                "new_scan.html",
                _scan_form_context(request, error=str(exc), values=values),
                status_code=422,
            )

        scan_id = uuid4().hex
        history.create_scan(scan_id, scan_request)
        scan_worker.submit(scan_id, scan_request)
        return RedirectResponse(f"/scans/{scan_id}", status_code=303)

    @app.get("/scans/{scan_id}", response_class=HTMLResponse)
    async def scan_detail(request: Request, scan_id: str) -> HTMLResponse:
        scan = history.get_scan(scan_id)
        if not scan:
            return templates.TemplateResponse(request, "not_found.html", _context(request), status_code=404)
        bundle = report_repository.get(scan_id)
        report = bundle.document if bundle else None
        runtime = build_runtime(scan, history.scanner_outcomes(scan_id))
        return templates.TemplateResponse(
            request,
            "scan_detail.html",
            _context(
                request,
                scan=scan,
                events=history.events_after(scan_id, 0, 100),
                report=report,
                runtime=runtime,
                terminal=scan.state in TERMINAL_SCAN_STATES,
            ),
        )

    @app.post("/scans/{scan_id}/cancel", response_model=None)
    async def cancel_scan(request: Request, scan_id: str) -> RedirectResponse | PlainTextResponse:
        form = await request.form()
        if not _csrf_ok(request, str(form.get("csrf_token") or ""), sessions):
            return PlainTextResponse("CSRF validation failed", status_code=403)
        if not history.get_scan(scan_id):
            return PlainTextResponse("Scan not found", status_code=404)
        scan_worker.cancel(scan_id)
        return RedirectResponse(f"/scans/{scan_id}", status_code=303)

    @app.get("/api/scans/{scan_id}/events", response_model=None)
    async def scan_events(request: Request, scan_id: str, after: int = 0) -> StreamingResponse | JSONResponse:
        if not history.get_scan(scan_id):
            return JSONResponse({"detail": "scan not found"}, status_code=404)

        async def stream():
            cursor = max(0, int(after))
            while True:
                if await request.is_disconnected():
                    return
                events = history.events_after(scan_id, cursor)
                for event in events:
                    cursor = event.event_id
                    payload = json.dumps(event.to_dict(), separators=(",", ":"))
                    yield f"id: {event.event_id}\nevent: scan_event\ndata: {payload}\n\n"
                scan = history.get_scan(scan_id)
                if scan:
                    runtime = build_runtime(scan, history.scanner_outcomes(scan_id))
                    payload = json.dumps(
                        {
                            "stage": runtime.stage,
                            "active_scanner": runtime.active_scanner,
                            "completed": runtime.completed,
                            "skipped": runtime.skipped,
                            "failed": runtime.failed,
                            "request_count": runtime.request_count,
                            "scope_blocks": runtime.scope_blocks,
                            "safe_mode_blocks": runtime.safe_mode_blocks,
                            "elapsed_seconds": runtime.elapsed_seconds,
                            "outcomes": [item.to_dict() for item in runtime.outcomes],
                        },
                        separators=(",", ":"),
                    )
                    yield f"event: scan_runtime\ndata: {payload}\n\n"
                if scan and scan.state in TERMINAL_SCAN_STATES and not events:
                    payload = json.dumps({"state": scan.state}, separators=(",", ":"))
                    yield f"event: scan_finished\ndata: {payload}\n\n"
                    return
                yield ": keep-alive\n\n"
                await asyncio.sleep(0.5)

        return StreamingResponse(
            stream(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
        )

    @app.get("/scans/{scan_id}/report.json", response_model=None)
    async def download_report(request: Request, scan_id: str) -> FileResponse | HTMLResponse:
        scan = history.get_scan(scan_id)
        if not scan or not scan.report_path:
            return templates.TemplateResponse(request, "not_found.html", _context(request), status_code=404)
        report_path = Path(scan.report_path).resolve()
        scans_root = settings.scans_dir.resolve()
        if not report_path.is_file() or not report_path.is_relative_to(scans_root):
            return templates.TemplateResponse(request, "not_found.html", _context(request), status_code=404)
        return FileResponse(
            report_path,
            media_type="application/json",
            filename=f"webtester-{scan_id}.json",
        )

    @app.get("/scans/{scan_id}/reports/{export_key}", response_model=None)
    async def download_report_export(request: Request, scan_id: str, export_key: str) -> FileResponse | HTMLResponse:
        export = report_repository.export(scan_id, export_key)
        if export is None or export.path is None:
            return templates.TemplateResponse(request, "not_found.html", _context(request), status_code=404)
        return FileResponse(export.path, media_type=export.media_type, filename=export.filename)

    return app


def _context(request: Request, **values: Any) -> dict[str, Any]:
    return {
        "csrf_token": request.state.csrf_token,
        "remote_ui": request.app.state.settings.remote_binding,
        "authenticated": request.state.ui_session.authenticated,
        **values,
    }


def _scan_form_context(request: Request, *, error: str = "", values: dict[str, str] | None = None) -> dict[str, Any]:
    scanners = [{"id": scanner_id, **metadata} for scanner_id, metadata in SCANNER_METADATA.items()]
    return _context(request, scanners=scanners, error=error, values=values or {})


def _simple_form_context(
    request: Request,
    *,
    errors: list[str] | None = None,
    values: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return _context(
        request,
        errors=errors or [],
        values=values or {"scan_type": "standard"},
        presets=list(SCAN_PRESETS.values()),
    )


def _advanced_form_context(
    request: Request,
    *,
    errors: list[str] | None = None,
    values: dict[str, Any] | None = None,
    notices: list[str] | None = None,
) -> dict[str, Any]:
    defaults: dict[str, Any] = {
        "profile": "standard",
        "global_request_limit": "500",
        "per_host_request_limit": "400",
        "per_endpoint_request_limit": "25",
        "concurrency_limit": "4",
        "delay_seconds": "0.25",
        "scan_deadline_seconds": "900",
        "auto_discover_backend": "on",
        "policy_minimum_severity": "High",
        "policy_minimum_confidence": "Medium",
        "policy_status": ["confirmed"],
        "report_format": "json",
        "auth_profile": "normal_user_1",
    }
    defaults.update(values or {})
    scanners = [{"id": scanner_id, **metadata} for scanner_id, metadata in SCANNER_METADATA.items()]
    selected = defaults.get("scanner", [])
    if isinstance(selected, str):
        selected = [selected]
    return _context(
        request,
        errors=errors or [],
        values=defaults,
        scanners=scanners,
        selected_scanners=set(selected),
        playwright_available=playwright_available(),
        notices=notices or [],
    )


def _selected_report(repository: ReportRepository, scan_id: str):
    return repository.get(scan_id) if scan_id else repository.latest()


def _finding_filter_options(findings: list[Any]) -> dict[str, list[str]]:
    fields = ("severity", "confidence", "status", "scanner", "cwe", "owasp", "host", "auth_profile")
    return {
        field: sorted(
            {str(getattr(finding, field)) for finding in findings if str(getattr(finding, field)).strip()},
            key=str.casefold,
        )
        for field in fields
    }


def _auth_profile_rows(document: dict[str, Any]) -> list[dict[str, str]]:
    raw_meta = document.get("meta")
    meta = raw_meta if isinstance(raw_meta, dict) else {}
    used = {str(value) for value in document.get("auth_profiles_used") or meta.get("auth_profiles_used") or []}
    verification = document.get("auth_verification_status") or meta.get("auth_verification_status")
    if not isinstance(verification, dict):
        verification = {}
    nested_profiles = verification.get("profiles")
    profile_statuses = nested_profiles if isinstance(nested_profiles, dict) else {}
    selected = verification.get("selected")
    selected_status = selected if isinstance(selected, dict) else verification
    profiles = (
        ("anonymous", "Anonymous"),
        ("normal_user_1", "Normal user 1"),
        ("normal_user_2", "Normal user 2"),
        ("admin_user", "Admin"),
    )
    rows = []
    for profile_id, label in profiles:
        stored_status = profile_statuses.get(profile_id)
        if isinstance(stored_status, dict):
            status = str(stored_status.get("status") or "not verified").replace("_", " ")
        elif profile_id in used and profile_id != "anonymous":
            status = str(selected_status.get("status") or "not verified").replace("_", " ")
        elif profile_id in used:
            status = "anonymous profile"
        else:
            status = "not configured for this scan"
        rows.append({"profile_id": profile_id, "label": label, "status": status})
    return rows


async def _uploaded_imports(form: Any):
    imports: list[UiImportFile] = []
    for item in form.getlist("api_files") if hasattr(form, "getlist") else []:
        filename = str(getattr(item, "filename", "") or "").strip()
        if not filename:
            continue
        if len(imports) >= MAX_IMPORT_FILES:
            raise PlanValidationError([f"Choose no more than {MAX_IMPORT_FILES} API import files."])
        content = await item.read(MAX_IMPORT_BYTES + 1)
        imports.append(UiImportFile(Path(filename).name, content))
    return tuple(imports)


def _csrf_ok(request: Request, submitted: str, sessions: SessionManager) -> bool:
    header_token = request.headers.get("x-csrf-token", "")
    return sessions.csrf_valid(request.state.ui_session, submitted or header_token)


def _scan_request_from_form(form: Any) -> UiScanRequest:
    scanners = tuple(dict.fromkeys(str(item) for item in form.getlist("scanner") if str(item)))
    api_specs = tuple(part.strip() for part in str(form.get("api_specs") or "").splitlines() if part.strip())
    return UiScanRequest(
        target=str(form.get("target") or "").strip(),
        api_base_url=str(form.get("api_base_url") or "").strip(),
        profile=str(form.get("profile") or "standard"),
        scanners=scanners,
        config_path=str(form.get("config_path") or "").strip(),
        auth_profile=str(form.get("auth_profile") or "").strip(),
        api_specs=api_specs,
        allow_private_targets=form.get("allow_private_targets") == "on",
        i_have_permission=form.get("i_have_permission") == "on",
        allow_state_changing_requests=form.get("allow_state_changing_requests") == "on",
        auto_discover_backend=form.get("auto_discover_backend") == "on",
    )
