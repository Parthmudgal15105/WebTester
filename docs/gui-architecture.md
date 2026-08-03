# Local GUI architecture

Audit date: 2026-07-13

## Decision

WebTester now has a small loopback-first web UI. The UI does not import scanner
functions, construct HTTP clients, apply finding gates, or write report formats.
It validates operator input, queues an isolated process that invokes the
supported `python -m security_scanner scan` entry point, and renders the
canonical versioned JSON report.

Process isolation is the compatibility bridge until the reusable application
service described below is extracted from `main.py`. It preserves the exact CLI
composition root and prevents process-global scanner/auth state from crossing
GUI jobs without creating a second scanner implementation.

## Current architecture

The supported entry points (`webtester`, `python main.py`, and normal
`python -m security_scanner` invocations) converge on `main.main`. Scanner
functions execute through `ScanEngine`, and requests pass through the hardened
`HttpClient`.

```mermaid
flowchart TD
    GUI["webtester ui"] --> QUEUE["Validated request, SQLite queue, redacted SSE"]
    QUEUE --> PROC["Isolated python -m security_scanner scan process"]
    PROC --> CLI["CLI parser in main.py"]
    CLI --> CFG["Config, scope, auth, and profile setup"]
    CFG --> DISC["Discovery and baseline orchestration"]
    DISC --> DISP["Hand-written scanner dispatch in main.py"]
    DISP --> ENG["ScanEngine adapter boundary"]
    ENG --> HTTP["Canonical HttpClient"]
    ENG --> FIND["Finding finalization and retest"]
    FIND --> POLICY["CI policy"]
    POLICY --> EXPORT["Report exporters"]
    VERIFY["Report verifier"] --> HTTP
    DIFF["Report diff"] --> SCHEMA["Report schema and fingerprints"]
```

This is one supported scan path for CLI and GUI, but it is not yet a reusable
in-process canonical scan application service:

- `main.py` still owns config loading, authentication verification, backend
  discovery, baseline creation, scanner-specific argument construction, report
  export, policy evaluation, console output, and exit behavior.
- `ScanEngine` owns scanner isolation and finalization, but does not own the full
  scan lifecycle described above.
- `SCAN_ENGINE` is a process-global mutable instance. The GUI contains it by
  running one isolated scan process per queued job; direct concurrent in-process
  use remains unsafe.
- report verification invokes `core.verifier` directly and supports only a few
  scanner families. Other findings are reduced to a basic GET observation.
- report diff shares schema and fingerprints but has no common job/result
  service with scans or verification.
- scanner invocation is a long sequence of `if` statements and direct imports.
  The registry does not contain the binding needed to build each invocation.
- the transport and `main.py` still print directly to the terminal. The GUI
  enables opt-in, redacted lifecycle and per-scanner progress events from the
  canonical runner, while transport-neutral event sinks and cooperative
  cancellation remain future work.
- transitional modules under `security_scanner/` still define independent
  finding/report/scoring types. They are not the normal CLI path, but must not be
  reused by the GUI.

## Target architecture

```mermaid
flowchart TD
    CLI["CLI adapter"] --> APP["ScanApplicationService"]
    GUI["Loopback GUI adapter"] --> APP
    CI["CI adapter"] --> APP
    VERIFY["Verify adapter"] --> APP
    DIFF["Diff adapter"] --> APP

    APP --> VALIDATE["Validated request and scope policy"]
    APP --> JOB["Isolated ScanJob"]
    JOB --> ENGINE["ScanEngine"]
    ENGINE --> REGISTRY["Scanner registry and invocation bindings"]
    ENGINE --> TRANSPORT["Canonical HttpClient"]
    ENGINE --> CLASSIFY["Response classifier and baselines"]
    ENGINE --> EVIDENCE["Structured evidence and Finding"]
    APP --> POLICY["Policy engine"]
    APP --> REPORTS["Versioned report exporters"]
    APP --> EVENTS["Structured progress events"]
```

### Canonical application service

The service should expose typed, UI-independent operations:

- `validate_scan(request) -> ValidationResult`
- `start_scan(request, event_sink, cancellation) -> ScanResult`
- `verify_report(request, event_sink, cancellation) -> VerificationResult`
- `diff_reports(request) -> ReportDiffResult`
- `export_report(scan_result, formats) -> ExportResult`
- `list_scanners() -> list[ScannerCapability]`

`ScanRequest` should contain resolved paths and operator choices, not raw CLI
objects. Important fields include the target and allowed hosts, profile,
explicit scanner selection, authorization acknowledgement, safe-mode and
private-target flags, state-changing permission, API imports, auth profile
references, previous report, report formats, and policy.

Each operation returns data plus a deterministic outcome; it must not call
`sys.exit`, print, open a browser, or select a report directory internally.
CLI exit codes and GUI HTTP responses are adapter concerns.

### Isolated jobs

Every scan job must own its own:

- `ScanEngine`;
- `ScanContext` and immutable validated configuration snapshot;
- anonymous and per-role `HttpClient` instances;
- request budgets and deadline;
- cancellation token;
- event sink;
- temporary evidence workspace;
- final `ScanResult`.

No credentials, cookies, clients, scanner artifacts, or mutable engine state may
be shared between jobs.

### Scanner invocation bindings

Keep existing scanner functions and `FunctionScannerAdapter`. Add a separate
binding layer that declares how validated context fields become scanner
arguments. This allows the service to iterate selected scanners without moving
or rewriting every scanner at once.

Bindings must be declarative enough to report applicability before execution:

- required configuration fields;
- required auth profiles and roles;
- API/browser/static-code prerequisites;
- safe versus state-changing execution mode;
- configured endpoint requirement;
- reason when not applicable, skipped, or blocked.

Backend discovery should be an explicit lifecycle stage or selected scanner,
not an implicit scan outside the resolved scanner list. The `methods` alias
should be recorded as satisfied-by/aliased when `http_put_detection` runs rather
than silently disappearing from execution metadata.

### Coverage outcomes

Scanner execution state and vulnerability finding state are different models.
The GUI and reports need a first-class outcome for every selected scanner:

| Outcome | Meaning |
|---|---|
| `automatically_tested` | The configured automated checks ran to completion. |
| `partially_tested` | Some automated checks ran, but important configured or manual checks remain. |
| `requires_configuration` | Required endpoints, roles, code path, browser, or workflow data was absent. |
| `manual_validation_required` | The scanner only produced a bounded test plan or inconclusive observation. |
| `not_applicable` | Reliable target evidence showed the technology/feature is absent. |
| `skipped` | The operator or profile did not select the scanner. |
| `blocked_by_policy` | Scope, permission, safe-mode, method, budget, or deadline policy prevented execution. |
| `scanner_failed` | The scanner raised an operational error. |

These outcomes belong in `scanner_executions`; they must not be represented as
informational vulnerability findings. A scanner may complete and produce zero
findings. A manual test plan belongs in a separate `manual_test_plans` report
section.

### Evidence and findings

The canonical evidence object should be created at request time and redacted at
capture time. It should contain bounded fields for method, redacted URL, status,
response type, content type, selected headers, body excerpt and hash, response
length, baseline similarity, redirect chain, auth profile, scanner ID, and
observation time.

Scanners may add scanner-specific proof such as a matched file signature,
evaluated expression, reflected marker context, version source, JSON field path,
or role differential. Generic transport evidence must not replace that proof.

The current string `Finding.evidence` and optional
`metadata["http_evidence"]` can remain during migration, but exporters should
consume one validated evidence model before the GUI is allowed to display a
finding as confirmed.

### Local GUI adapter

A FastAPI/Jinja UI is available through the optional `web` extra and
`webtester ui`. Its HTML, CSS, and vanilla JavaScript are packaged locally. A
single background queue invokes the canonical CLI in isolated child processes;
SQLite stores bounded redacted lifecycle data and report paths.

Security defaults:

- bind to `127.0.0.1` only;
- reject non-loopback bind addresses unless `--allow-remote-ui` is explicit;
- require remote credentials, CSRF protection, strict cookies, same-origin
  checks, Host validation, and a prominent remote-reachability warning;
- use a random per-process CSRF secret and same-site session cookie;
- reject cross-origin requests and validate the `Host` header;
- never put credentials, tokens, cookies, or signed URLs in browser storage,
  URLs, page source, logs, or progress events;
- accept credential values only for the current process and prefer environment
  variable references;
- never render raw response bodies as HTML;
- create history only when the optional UI is started; normal CLI scans create
  no database;
- keep report and temporary paths under validated local directories;
- display the authorized-scope acknowledgement before enabling active profiles.

Implemented screens:

1. Simple plan: six focused decisions, derived exact-host scope, import host
   discovery, and no raw credential inputs.
2. Advanced plan: explicit scope/authentication domains, budgets, pacing,
   scanners, imports, environment-backed role profiles, authorization matrix,
   disposable objects, state controls, cleanup, policy, suppressions, and
   report formats.
3. Final scope review: scanned/excluded/authentication hosts, methods, request
   budget, browser/state flags, depth, and scanner/endpoint counts. Full
   Authorized plans require typed confirmation.
4. Dashboard: recent jobs, finding trends, retest counts, canonical request
   statistics, and current scanner coverage.
5. Live scan: typed stage/scanner outcomes, request and block counts, elapsed
   time, cancellation, and redacted process events over SSE.
6. Findings and detail: duplicate grouping, report-backed filters, confirmed /
   suspected / manual separation, evidence, baseline, mappings, retest state,
   and suppression preparation through the canonical policy configuration.
7. Coverage and endpoint inventory: scanner-contract execution outcomes and
   serialized import/discovery/finding endpoint records. Missing evidence is
   shown as not recorded rather than inferred.
8. Authentication: anonymous/user/admin profile presence and canonical auth
   verification state without rendering credential values.
9. Reports: actual canonical exports, stable-fingerprint diff, and executive
   summary. Formats that were not generated remain unavailable.
10. Settings and diagnostics: version, optional browser dependency, report
    directory, stored transport limits, and scanner failures separated from
    vulnerabilities.

The GUI-generated config adds optional transport restrictions for DELETE and
payment/deletion-like state-changing paths. These restrictions are absent by
default, so existing CLI configuration and scanner behavior stay compatible.
Configured Advanced state-changing endpoints feed the canonical authorization
matrix; they do not replace or broaden individual scanner method contracts.

Dedicated preflight applicability and complete per-scanner outcome semantics
remain roadmap work. The GUI derives only conservative tested, partial, manual,
skipped, failed, and not-configured labels from canonical executions, skips,
and scanner contracts; it explicitly reports that no not-applicable outcome was
emitted. Retest and diff views reuse canonical fingerprints and diff logic.

### Cancellation and progress

The adapter uses an in-process queue and redacts every captured line through the
canonical evidence redactor before SQLite or SSE. When the GUI opts in, the
canonical runner also emits redacted JSON lifecycle and scanner events. The
worker stores them as typed schema-v2 runtime/scanner outcomes; console text is
still retained only as bounded sanitized logs and is not parsed for state.

Cancellation terminates the isolated child process and records `cancelled`
without claiming unfinished scanners ran. Cooperative engine/transport
cancellation and partial report finalization remain future work.

## Migration sequence

1. Introduce typed application request/result/outcome/event models without
   changing scanner code.
2. Extract one `ScanApplicationService` from `main.py`; retain the CLI as a thin
   adapter and protect behavior with the all-scanner regression snapshot.
3. Move scanner argument construction into reviewed invocation bindings.
4. Route verify, diff, policy, and exporters through the service result model.
5. Add the loopback GUI adapter after CLI parity tests pass. **Adapter and
   planning flow complete:** isolated canonical CLI jobs, typed Simple/Advanced
   plans, final scope confirmation, SQLite history, redacted SSE, and
   server-rendered results are implemented.
6. Retire or adapt the transitional `security_scanner` models so no second
   finding/report/scoring system can be selected by the GUI.

## Non-goals

- no cloud service, user accounts, multi-tenancy, or remote daemon;
- no second scanner registry or GUI-only checks;
- no credential guessing, exploit execution, destructive workflow, stealth,
  denial of service, or automatic payment/stateful business transactions;
- no raw evidence viewer that bypasses redaction;
- no claim that checklist, inventory, route, version, status, or Metasploit
  metadata proves a vulnerability.
