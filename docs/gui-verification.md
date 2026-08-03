# Local-first GUI implementation verification

Verification date: 2026-07-13

## Architecture problems found

- The CLI remains a large composition root and its process-global `SCAN_ENGINE`
  is not safe for concurrent in-process GUI jobs.
- The canonical runner had no adapter-facing typed progress channel; live state
  previously depended on sanitized console lines.
- Report exporters assumed the repository-relative `reports/` directory, which
  prevented safe per-job report isolation.
- No optional local UI, authenticated remote mode, CSRF boundary, or local job
  history existed.
- SQLite history still lacks retention and corruption recovery. Schema v2 now
  stores typed runtime/scanner outcomes and report-backed export/diff views,
  but dedicated migration fixtures remain open.

## Implemented

- `webtester ui`, defaulting to `127.0.0.1:8765`.
- FastAPI/Jinja server-rendered dashboard with locally packaged CSS and vanilla
  JavaScript; no CDN or frontend build pipeline.
- Optional `web` dependency extra; the built wheel keeps FastAPI, Uvicorn,
  Jinja2, and multipart support behind `extra == "web"`.
- Typed UI settings and scan requests with explicit authorization, URL input,
  scanner ID, local file, and remote-binding validation.
- A serial background queue that starts one isolated
  `python -m security_scanner scan` process per job. That entry point delegates
  to `main.main`, preserving the canonical engine, transport, scanner registry,
  evidence gates, policy, and exporters.
- SQLite WAL history for bounded redacted progress, lifecycle state,
  cancellation, interrupted-job recovery, and canonical report paths.
- Server-Sent Events for redacted live progress and terminal state.
- Per-job report directories through the backward-compatible `--reports-dir`
  scan option.
- Remote-mode authentication, in-memory opaque sessions, CSRF, same-origin and
  Host validation, strict cookies, CSP/security headers, TLS support, HSTS under
  direct TLS, and explicit remote/TLS warnings.
- Canonical report validation and bounded finding display; no raw response body
  or raw evidence is rendered by the GUI.
- Typed Simple and Advanced planners that produce validated canonical config;
  uploaded OpenAPI/HAR/Postman inputs remain in bounded memory until execution
  and are deleted from the per-job input directory after the canonical process
  exits.
- Final scope preview for scanned, import-discovered excluded, and
  authentication hosts plus request/method/browser/state/depth boundaries.
- Typed confirmation for Full Authorized plans and concrete cleanup,
  authorization-matrix, and disposable-object requirements for configured
  Advanced state-changing endpoints.
- Optional GUI transport method/path policy that blocks DELETE and
  payment/deletion-like state-changing paths without changing default CLI
  behavior.
- Part 4 dashboard, findings/detail, coverage, endpoint inventory,
  authentication profiles, reports/diff, and diagnostics screens.
- Opt-in redacted JSON progress emitted by the canonical runner and persisted as
  typed scanner outcomes; ordinary CLI output is unchanged when not opted in.
- A redacted endpoint inventory serialized into the canonical report from
  existing imports, discoveries, and finding-specific endpoint evidence.
- Stable-fingerprint report diff, actual-export availability, and policy
  suppression preparation without a GUI-only suppression engine.
- A first-time-user README plus dedicated quick-start, GUI, authenticated,
  Full Authorized, API, browser, results, scanner-coverage, and troubleshooting
  guides with Windows PowerShell examples.
- Visible inline guidance and accessible tooltip contracts for every declared
  security-sensitive Simple, Advanced, scope-confirmation, suppression, and
  remote-login control. The Playwright option is explicitly described as XSS
  browser verification rather than a general authenticated crawler.

## Scanner compatibility

No scanner source file was changed for the GUI implementation. No scanner was
removed, disabled, weakened, or converted to checklist-only. Scanner payloads,
profile membership, request methods, applicability, and confirmation logic are
unchanged. The all-scanner deterministic source/profile/behavior suite passed
59 tests, and the full suite passed 284 tests.

Compatibility changes are additive: `--reports-dir` selects the exporter
destination while preserving the existing `reports/` default. The transport
accepts optional `allowed_state_changing_methods` and
`blocked_state_changing_path_keywords` settings. When absent, existing CLI and
scanner behavior is unchanged. GUI-generated plans use them to exclude DELETE
and sensitive payment/deletion-like state-changing paths. No scanner payload,
profile membership, declared request method, or confirmation rule changed.

## Security and GUI tests added

- optional dependency and packaged asset contract;
- default loopback and explicit authenticated remote-binding gates;
- query/userinfo target-secret rejection and written-permission requirement;
- SQLite/log secret redaction and non-persistence of config contents/paths;
- Host, Origin, CSRF, CSP, cookie, HSTS, and no-CDN behavior;
- authenticated remote login without credential persistence;
- UI queue submission into the canonical worker;
- real isolated `frontend_code` scan and canonical report creation.
- Simple/Advanced planning, friendly out-of-scope errors, import host exclusion,
  environment-reference-only authentication, typed confirmation, and
  materialized-input cleanup;
- opt-in sensitive state-path transport blocking plus a regression proving the
  existing CLI path is unchanged when that policy is absent.
- report-backed Part 4 filtering, duplicate grouping, detail evidence,
  conservative coverage labels, endpoint/auth/report/diagnostic views, typed
  runtime storage, and endpoint-inventory redaction.
- README first-screen requirements, all nine guide files, PowerShell fence and
  continuation rules, and runtime/static accessibility contracts for sensitive
  GUI options.

## Commands executed successfully

| Command | Exact result |
|---|---|
| `python -m pytest -q` | 294 passed in 11.06s |
| `ruff check .` | All checks passed |
| `ruff format --check .` | 152 files already formatted |
| `mypy core` | Success; no issues in 33 source files |
| `mypy webtester_ui` | Success; no issues in 10 source files |
| `python -m build` | Built `webtester_security-2.2.0.tar.gz` and `webtester_security-2.2.0-py3-none-any.whl` |
| `pip install -e .` | Installed editable `webtester-security==2.2.0` |
| `pip install -e ".[web]"` | Installed editable package with optional web dependencies |
| `webtester --help` | Exit 0; `ui` subcommand listed |
| `webtester --list-scanners` | Exit 0; all 56 scanners listed |
| `webtester scan --help` | Exit 0; existing scan interface plus additive `--reports-dir` |
| `webtester ui --help` | Exit 0; local, remote-auth, data, and TLS options listed |
| `python -m pytest -q tests/test_p0_transport_integration.py` | 25 passed in 3.21s |
| `python -m pytest -q tests/test_p1_engine_reports.py` | 15 passed in 0.38s |
| `python -m pytest -q tests/test_p2_acceptance.py` | 8 passed in 0.72s |
| `python -m pytest -q tests/test_scanner_contract_regression.py` | 59 passed in 1.55s |
| `python -m pytest -q tests/test_p0_config_engine_assumptions.py tests/test_p0_transport_integration.py tests/test_p1_engine_reports.py tests/test_p2_acceptance.py` | 58 passed in 4.31s |
| `python -m pytest -q tests/test_documentation.py` | 4 passed in 0.50s |
| `python -m pytest -q tests/test_ui.py tests/test_ui_planning.py` | 19 passed in 3.70s |
| `python -m pytest -q tests/test_ui_screens.py` | 6 passed in 1.15s |
| Local UI smoke test | `/health`, `/scans/new`, and `/scans/advanced` returned HTTP 200 |
| Remote bind without opt-in | Rejected with exit 3 |
| Remote bind without credentials | Rejected with exit 3 |

The built wheel metadata was also inspected: all four web runtime dependencies
are conditional on the `web` extra, and all 11 template/static assets are in
the wheel.

## Visual verification

The Part 4 dashboard and finding detail were inspected in the local in-app
browser at 1280 by 720. Findings, coverage, endpoint inventory, authentication,
reports, diagnostics, and scan detail were also navigated against a deterministic
local report fixture. All rendered without horizontal overflow, no seeded
secret appeared in visible text, and the full primary navigation was usable.
Simple/Advanced review gates and canonical worker completion remain covered by
deterministic integration tests.

Part 5 rechecked the Simple and Advanced forms in the local in-app browser at
1440 by 900 and 390 by 844. Neither form overflowed horizontally. The rendered
Simple form had 11 sensitive controls, 11 matching inline-help elements, and 11
tooltips; Advanced had 96 of each and no missing `aria-describedby` target.

## Remaining limitations and roadmap

- Extract an in-process `ScanApplicationService`; the isolated canonical CLI
  process is the current compatibility bridge.
- Add typed progress, applicability/preflight, complete per-scanner coverage
  outcomes, cooperative cancellation, and partial-report finalization.
- Add GUI entry points for existing verify/diff/retest behavior without
  duplicating those engines.
- Complete P2-03 SQLite retention, migrations, stored-report export/diff,
  concurrent-access, and corruption handling.
- P2-01 authenticated Playwright navigation, P2-02 richer SARIF lifecycle, and
  P2-04 plugin distribution remain open in `docs/p2-roadmap.md`.
