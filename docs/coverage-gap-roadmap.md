# Coverage gap roadmap

Audit date: 2026-07-13

## Scope note

The repository's earlier production hardening P0/P1 is documented in
`docs/p0-verification.md` and `docs/p1-verification.md`. The local-first GUI
slice requested after the audit is now implemented; the entries below continue
to track deeper application-service and coverage work without overstating what
the GUI validates.

## Proposed GUI P0: one truthful application service

### P0-01: extract the canonical scan application service

Problem: the CLI is the composition root and `ScanEngine` covers only scanner
execution/finalization. A GUI would otherwise duplicate scan orchestration.

Acceptance criteria:

- introduce typed `ScanRequest`, `ScanResult`, and deterministic error/outcome
  models;
- move config resolution, selection, auth preflight, discovery, baselines,
  scanner execution, finalization, policy, retest, and exporter selection behind
  one callable service;
- make `webtester`, CI mode, verification, diff, and the future GUI call that
  service;
- remove process-global mutable engine state; one job owns one engine/context
  and its profile clients;
- do not change any scanner function, payload, method, profile membership, or
  raw confirmation rule;
- retain exact CLI flags, report formats, policy exit codes, and compatibility
  entry points;
- run the all-scanner source/profile/behavior snapshots before and after.

### P0-02: add first-class scanner coverage outcomes

Problem: an empty result, missing configuration, safe-mode block, manual plan,
and successful zero-finding execution are not consistently distinguishable.

Acceptance criteria:

- record one execution outcome for every registered scanner for every scan;
- support `automatically_tested`, `partially_tested`,
  `requires_configuration`, `manual_validation_required`, `not_applicable`,
  `skipped`, `blocked_by_policy`, and `scanner_failed`;
- include a reason, required/missing inputs, methods attempted, request count,
  and elapsed time without secrets;
- move skip/not-run/manual-plan records out of vulnerability counts;
- keep scanner-specific security findings unchanged;
- represent the `methods` compatibility alias as satisfied-by
  `http_put_detection` instead of silently omitting it;
- add contract tests for every outcome and every scanner.

### P0-03: close state-changing request authorization gaps

Problem: the current transport permits a declared state-changing scanner when
the global flag is enabled without independently requiring per-request endpoint
authorization and a concrete cleanup strategy.

Acceptance criteria:

- require global permission, explicit scanner selection, configured endpoint,
  per-request authorization, bounded request count, harmless data, and a
  scanner-specific cleanup/restoration strategy;
- block all state-changing redirects;
- exclude payment callbacks, real transactions, production role/plan/credit
  changes, deletes, and non-disposable uploads from GUI workflows;
- replace risky mass-assignment defaults with operator-configured disposable
  marker fields or require a restoration callback/plan;
- report every enabled state-changing method and redacted endpoint before and
  after the scan;
- preserve active detection only where the full safety contract is met; report
  policy blocks separately;
- add deterministic tests for every existing POST/PATCH/PUT/DELETE scanner.

### P0-04: make progress and cancellation transport-neutral

Problem: progress is printed to stdout and cancellation is only
KeyboardInterrupt propagation.

Acceptance criteria:

- emit typed, redacted lifecycle events through an injected event sink;
- make console output one event consumer;
- add cooperative cancellation checks to dispatch, discovery, retries, delay,
  and long scanner loops;
- cancellation stops new requests, records a cancelled outcome, finalizes a
  partial operational report, and never claims remaining scanners ran;
- no event contains raw auth headers, cookies, query values, request bodies, or
  response bodies.

### P0-05: local loopback GUI shell

Status: local-first shell, validated Simple/Advanced planning, final scope
review, all Part 4 report/history screens, opt-in typed runner progress, and
stable-fingerprint diff views implemented. Richer scanner applicability and
complete per-scanner outcome semantics remain open.

Acceptance criteria:

- add an optional `webtester ui` entry point that binds only to `127.0.0.1` by
  default;
- use server-rendered pages and minimal JavaScript; do not build a second
  frontend scanner;
- show new scan, typed progress, canonical report results, findings, coverage,
  endpoint inventory, auth state, exports/diff, and operational diagnostics;
- invoke only the canonical supported scan composition root;
- enforce CSRF, Origin, and Host validation and safe HTML escaping;
- keep secrets in process memory only and out of URLs, HTML source, browser
  storage, logs, events, and reports;
- require authorization acknowledgement before every queued scan;
- add local deterministic GUI tests with no public network access.

Implemented extensions include import-discovered host exclusion, exact
authentication-host preview, a typed Full Authorized gate, cleanup/disposable
object validation, and GUI-only transport exclusions for DELETE and sensitive
payment/deletion-like state-changing paths.

## Proposed GUI P1: evidence, workflows, and parity

### P1-01: validated structured evidence model

Problem: findings begin with free-form evidence strings and are enriched
heuristically after scanner execution.

Acceptance criteria:

- add a validated, bounded, redacted evidence model captured at request time;
- preserve scanner-specific proof separately from transport evidence;
- include method, redacted URL, response type/status/content type, selected
  headers, body hash/length/excerpt, baseline comparison, redirect chain, auth
  profile, scanner ID, and observation timestamp;
- prohibit confirmation without a scanner-specific proof predicate;
- migrate exporters and GUI rendering to the same model;
- preserve current scanner findings during compatibility migration.

### P1-02: declarative scanner applicability and bindings

Problem: scanner arguments and prerequisites are encoded in `main.py` branches.

Acceptance criteria:

- declare input bindings and applicability for all 56 scanners;
- distinguish optional auth from required roles and distinguish API, browser,
  codebase, workflow, and endpoint requirements;
- enforce each contract's per-scanner request budget;
- make backend discovery an explicit selected lifecycle stage;
- expose scanner capability metadata to CLI and GUI from one registry;
- fail contract validation before network activity;
- keep function adapters until individual scanner migrations are justified.

### P1-03: verification and diff parity

Problem: verification supports only a few categories and generic verification
does not rerun original scanner evidence logic.

Acceptance criteria:

- store a safe verification recipe/rule ID with each verifiable finding;
- use the original scanner-specific proof predicate and declared method;
- route verification through the canonical service, transport, policy, and
  evidence models;
- return not-verifiable/requires-configuration/blocked/failed explicitly;
- make CLI and GUI diff use the same schema/fingerprint implementation;
- add deterministic verification fixtures for every automatically confirmable
  scanner family.

### P1-04: authenticated/API/SPA workflow configuration

Problem: CLI supports auth profiles, role matrices, API imports, and optional XSS
browser checks, but setup is config-heavy and applicability is opaque.

Acceptance criteria:

- GUI edits an in-memory validated scan request, not source-controlled secrets;
- support anonymous, user A, user B, and admin profile references with isolated
  clients;
- preflight auth against configured verification endpoints and show failures as
  operational outcomes;
- import OpenAPI/Postman/HAR using the existing read-only importer and preview
  only redacted methods/paths/parameter names;
- show expected role access and normalized response comparisons;
- mark SPA/browser coverage as requires-configuration until the optional
  authenticated browser service exists;
- never forward auth outside allowlisted hosts.

### P1-05: report/UI truthfulness and policy parity

Acceptance criteria:

- separate confirmed, suspected, informational observations, manual plans,
  suppressed false positives, and operational outcomes in every report/UI;
- show target scope, safety mode, methods enabled, coverage outcomes, request
  statistics, blocks, and scanner failures;
- use the same policy result and deterministic exit decision for CLI/CI/GUI;
- never let assumptions, inventory, test plans, route mappings, or Metasploit
  reference correlations fail CI unless an explicit compatible rule enables
  them;
- validate report input and output with a real schema/model, preserving 1.x/2.x
  migration support.

## Coverage-strengthening issues

These changes may make scanners stronger, but each must preserve current
evidence and add safe/vulnerable regression fixtures before altering behavior.

### COV-01: request-smuggling differential evidence

- replace the status-only heuristic with a safe, bounded front-end/back-end
  timing or response differential that does not desynchronize other users;
- if the transport cannot produce reliable raw HTTP framing safely, classify
  the scanner as manual validation required rather than confirmed coverage;
- never send poison-prefix, victim, cache, or multi-request exploit sequences.

### COV-02: host-header impact evidence

- distinguish simple reflection from an externally generated redirect, absolute
  link, or configured disposable password-reset link;
- keep reflection as suspected and require scanner-specific impact evidence for
  confirmation;
- do not trigger real password resets or emails.

### COV-03: XSS context and browser proof

- retain reflection/context analysis;
- add optional isolated browser execution with harmless marker callbacks and no
  persistent profile;
- disable downloads, popups, cross-host navigation, and credential forwarding;
- mark browser-unavailable as partial, not failed reflection coverage.

### COV-04: file-upload lifecycle

- require disposable upload endpoints and a configured cleanup operation;
- validate server-side rejection/acceptance properties without malware, shells,
  executable payloads, public-object guessing, or other users' files;
- treat simple acceptance as suspected and report cleanup status operationally.

### COV-05: safe mass-assignment persistence check

- remove real business/payment-looking default fields from generic operation;
- require operator-provided disposable marker fields and read-back/restore paths;
- only confirm when unauthorized persistence is proven and restoration succeeds;
- block the scanner if cleanup cannot be described and bounded.

### COV-06: rate-limit semantics

- require explicitly configured disposable endpoints and non-credential marker
  payloads where possible;
- distinguish fixed-window, token-bucket, per-account, per-IP, and upstream WAF
  responses only when evidence supports it;
- keep “no 429 observed” as partial/suspected and bounded below denial-of-service
  levels.

### COV-07: technology applicability quality

- store the exact product/version evidence source and affected-range rule ID;
- distinguish detected, version-known, affected-range-match, and direct-exposure
  evidence;
- never raise primary severity from product keywords or Metasploit module names;
- mark technologies absent only after a reliable applicability check.

## Deferred P2 items

The existing issue-ready P2 entries remain in `docs/p2-roadmap.md`:

- optional authenticated Playwright navigation;
- richer SARIF lifecycle integration;
- remaining SQLite history lifecycle work (retention, export/diff, corruption
  recovery, and migrations beyond schema v1);
- scanner plugin distribution.

The UI history schema is an intentionally narrow local adapter store, not a
replacement finding/report model. The remaining items should follow the
canonical application service so they do not create additional scan paths.

## Required verification gate for every implementation slice

Run and record, without claiming success unless the command exits successfully:

```text
python -m pytest -q
ruff check .
ruff format --check .
mypy core
python -m build
pip install -e .
webtester --help
webtester --list-scanners
webtester scan --help
```

Also retain the deterministic P0/P1/P2 safety demonstrations and explicitly
report any change to a scanner's source, payload, profile, method, applicability,
confirmation logic, or safe/vulnerable fixture behavior.
