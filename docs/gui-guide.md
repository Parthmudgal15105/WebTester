# GUI guide

The GUI is a local adapter around the same canonical scan engine used by the CLI. It does not contain another scanner implementation.

## Start the GUI

```powershell
python -m pip install -e ".[web]"
webtester ui
```

It binds to `127.0.0.1:8765` and stores local history under `$HOME\.webtester` by default.

## Dashboard

The dashboard shows recent scans, status, canonical request totals, blocked requests, retest counts, finding trends, and current scanner coverage. Counts are loaded from finalized reports; they are not inferred from console text.

## New Scan: Simple mode

Simple mode asks for:

- target website URL;
- authorization confirmation;
- Quick, Standard, Full Safe, or Full Authorized depth;
- whether login is required;
- whether the API uses another host;
- optional OpenAPI, HAR, or Postman files.

Simple mode derives candidate hosts from the website and separate API URL. Imported third-party hosts remain excluded. Login uses `WEBTESTER_AUTH_HEADER` or `WEBTESTER_COOKIE`; no credential field is rendered.

## New Scan: Advanced mode

Advanced mode exposes the controls that materially change requests or policy:

- host and authentication boundaries;
- safe and state-changing endpoint allowlists;
- global, host, and endpoint request budgets;
- concurrency, delay, and deadline;
- profile and scanner selection;
- private-target and backend-discovery switches;
- environment-backed auth profiles and verification endpoint;
- authorization matrix and disposable object IDs;
- state-changing permission and cleanup requirements;
- CI thresholds, statuses, suppressions, and report formats.

Every security-sensitive control has inline help and a keyboard-focusable `?` tooltip. The Run action appears only after server-side validation and scope review.

## Scope review

Before a scan starts, verify:

- **Hosts to scan** contains only authorized first-party hosts.
- **Discovered but excluded** contains imports or links that will not be scanned.
- **May receive authentication** is no broader than necessary.
- Maximum requests, allowed methods, browser state, and state-changing state match the authorization.

Full Authorized plans require the exact typed phrase displayed on screen. Payment/deletion-like paths and DELETE remain excluded by GUI policy.

## Live Scan

The live page displays typed engine events:

- current stage and active scanner;
- completed, skipped, and failed scanner counts;
- request, scope-block, and safe-mode-block totals;
- elapsed time;
- sanitized logs;
- cancellation.

Cancellation stops the worker process. It does not claim that unfinished scanners ran successfully.

## Findings and detail

Use filters for severity, confidence, status, scanner, CWE, OWASP category, host, endpoint, and auth profile. Duplicate fingerprints are grouped.

Finding detail includes stored evidence, response classification, baseline comparison, scanner rationale, false-positive considerations, verification steps, remediation, mappings, first/last seen, and retest state. Missing WSTG or other mappings are shown as not mapped.

Manual test-plan scanners and operator assumptions are displayed outside the vulnerability groups.

## Coverage and endpoints

Coverage uses scanner executions, scanner contracts, and stored skip/error records. A zero-finding completed scanner can be tested; a scanner without an execution record is not configured. `Not applicable` remains zero unless the canonical engine emits that state.

Endpoint inventory shows method, path, source, parameters, response type, auth declaration, endpoint-specific scanner evidence, untested risks, first-party/external scope, and confidence. A scanner is not listed for an endpoint without stored endpoint evidence.

## Authentication, reports, and diagnostics

Authentication Profiles shows configured/used roles and verification state, never secret values. Reports offers only formats actually generated. Settings and Diagnostics keeps scanner errors separate from vulnerabilities.

## Remote binding

Remote binding requires explicit opt-in and UI credentials:

```powershell
$env:WEBTESTER_UI_USERNAME = "operator"
$securePassword = Read-Host "Remote UI password" -AsSecureString
$env:WEBTESTER_UI_PASSWORD = [Net.NetworkCredential]::new("", $securePassword).Password
Remove-Variable securePassword
webtester ui `
  --host 0.0.0.0 `
  --allow-remote-ui
```

Use `--ssl-certfile` and `--ssl-keyfile`, or a trusted local TLS reverse proxy. Remote mode enables authentication, CSRF, same-origin checks, strict cookies, Host validation, and browser security headers.
