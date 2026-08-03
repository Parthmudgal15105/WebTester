# Security coverage audit

Audit date: 2026-07-13

## Audit scope and baseline

The audit read all 157 tracked files (1,080,107 bytes), parsed all 135 Python
files and both JSON files, inspected the canonical engine, registry, contracts,
CLI, configuration, transport, classifier, baselines, evidence, reports,
fingerprints, retest/diff, policy, verifier, legacy compatibility modules, tests,
and every scanner implementation.

Pre-change commands:

| Command | Exit | Result |
|---|---:|---|
| `python -m pytest -q` | 1 | 258 passed, 1 failed in 11.59s. The failure asserted that an ignored developer-local `config.yaml` could not exist. |
| `webtester --help` | 0 | Help rendered. |
| `webtester --list-scanners` | 0 | 56 registered scanners listed. |
| `webtester scan --help` | 0 | Scan help rendered. |

The local `config.yaml` is ignored and untracked. Its values were not copied to
this audit. The failing acceptance test confused “not shipped by the package”
with “must not exist in a developer checkout.”

## Classification method

The classifications below describe what the implementation actually does, not
the registry's current passive/active label.

- **Real passive detector**: evaluates an existing response, local token, or
  code artifact without a vulnerability payload or state change.
- **Real active detector**: sends bounded non-state-changing probes and evaluates
  target-specific response evidence.
- **Authenticated detector**: needs one or more configured identity contexts or
  specifically validates authentication/authorization/session behavior.
- **State-changing detector**: can send POST, PUT, PATCH, or DELETE and therefore
  requires explicit state-changing permission and configured disposable scope.
- **Inventory-only**: discovers or classifies surface area without validating a
  vulnerability.
- **Manual test-plan generator**: produces guidance or candidate inputs rather
  than automated vulnerability evidence.
- **Technology-specific fingerprint**: detects a product/version/exposed product
  surface; affected-version applicability is not exploit confirmation.

Classifications can overlap. The table gives a primary classification and calls
out important secondary behavior. Profile abbreviations are P=passive,
S=standard, A=aggressive, and F=full. `explicit` means the scanner is registered
but absent from all default profiles.

## Scanner-by-scanner audit

| Scanner | Profiles | Primary classification | Actual automation and evidence boundary |
|---|---|---|---|
| `https` | P/S/A/F | Real passive detector | Fetches the site and inspects scheme, redirect, certificate dates, hostname, issuer, and TLS errors. It does not test protocol/cipher breadth. |
| `headers` | P/S/A/F | Real passive detector | Inspects response headers. Missing/weak policy is observed configuration evidence, not exploitability. |
| `cookies` | P/S/A/F | Real passive detector | Parses `Set-Cookie` attributes. Coverage is limited to cookies emitted by the requested page/profile. |
| `cors` | S/A/F | Real active detector | Sends controlled Origin probes and evaluates ACAO/credentials/method/header behavior. Browser exploitability and endpoint data sensitivity remain contextual. |
| `methods` | S/A/F | Real active detector | Compatibility wrapper around the OPTIONS-only method detector. It confirms advertised methods only; it is silently omitted when `http_put_detection` is also selected. |
| `http_put_detection` | P/S/A/F | Real active detector | Sends OPTIONS and reports advertised risky methods as suspected. It does not prove the method is accepted, unauthorized, or exploitable. Registry currently labels it passive. |
| `exposed_files` | P/S/A/F | Real active detector | Requests configured/common paths and requires file-specific signatures while suppressing SPA/homepage/soft-404 responses. This is one of the strongest evidence-gated scanners. |
| `auth` | explicit | Authenticated detector | Sends missing/invalid credential GET probes to configured protected endpoints; confirmation requires JSON plus private-field indicators. Role/IDOR mode needs configured users/URLs. |
| `jwt` | S/A/F | Real passive detector | Locally decodes a configured JWT and reviews algorithm/claims/expiry. It does not validate server-side acceptance unless session lifecycle checks are configured. |
| `xss` | A/F | Real active detector | Injects reflected GET markers and analyzes reflection context; optional Playwright can strengthen execution evidence. Reflection without browser execution remains partial. |
| `injection` | A/F | State-changing detector | Uses GET and POST payloads and looks for SQL/NoSQL error/differential indicators. It is not exploit execution and positive error evidence remains suspected. |
| `ssti` | A/F | Real active detector | Sends bounded template expressions and compares baseline/body evaluation. Exact evaluated output can support confirmation; generic errors cannot. |
| `error_leakage` | S/A/F | State-changing detector | Sends malformed POST JSON to configured API endpoints and confirms stack/error markers. It tests error disclosure, not the underlying vulnerability that caused an error. |
| `js_secrets` | P/S/A/F | Real passive detector | Fetches same-origin scripts and matches credential-like patterns with confidence rules. Public identifiers and examples can remain contextual. |
| `sourcemaps` | P/S/A/F | Real active detector | Discovers and requests source maps. Exposure is real when map structure is present, but sensitive-source impact is not automatically validated. |
| `rate_limit` | A/F | State-changing detector | Sends a bounded series of GET/POST requests. Absence of 429 in a small sample is suspected/informational only; the POST body resembles a login and must stay explicitly gated. |
| `api_discovery` | explicit | State-changing detector | Probes API docs, GraphQL, OPTIONS, and JSON endpoints. Docs/schema and sensitive-field evidence can be real; advertised methods are only observations. |
| `sensitive_api_response` | S/A/F | Real active detector | GETs configured endpoints and recursively detects sensitive JSON field names. It confirms field presence, not whether every value is secret or access is unauthorized. |
| `response_diff` | S/A/F | Authenticated detector | Compares JSON status, keys, and body hashes across anonymous/user/admin profiles. Private anonymous JSON is strong; equal shape/body across roles is only suspected. |
| `authorization_matrix` | S/A/F | Authenticated detector; state-changing capable | Executes configured method/profile matrices with expected access and response summaries. It can use DELETE/PUT/PATCH/POST and therefore needs disposable workflows and stronger endpoint/cleanup enforcement. |
| `session_lifecycle` | S/A/F | Authenticated detector | Reviews JWT lifetime locally and can test rejection of modified/alg-none bearer tokens against a configured endpoint. Logout, rotation, revocation, and fixation remain workflow/manual gaps. |
| `csrf` | S/A/F | Authenticated detector; state-changing capable | Reviews cookie/SameSite and auth style; configured POST probes run only with state-changing permission. It does not emulate a complete cross-site browser flow. |
| `resource_consumption` | S/A/F | State-changing detector | Sends bounded large-query/pagination/deep-JSON probes and reports server errors or oversized JSON. It intentionally does not establish denial-of-service exploitability. |
| `business_logic` | P/S/A/F | Manual test-plan generator | Always emits generic business workflow guidance. It performs no automated business-logic validation. |
| `race_condition` | P/S/A/F | Manual test-plan generator | Emits disabled/enabled controlled-concurrency plans only. It sends no concurrent requests. |
| `api_inventory` | P/S/A/F | Inventory-only | Labels deprecated/internal/docs/shadow paths using discovered/imported route strings. Route names do not prove exposure or broken authorization. |
| `csp` | P/S/A/F | Real passive detector | Inspects CSP presence and weak directives. It does not prove an XSS path exists. |
| `ssrf` | S/A/F | Manual test-plan generator | Identifies URL-like parameters/path names and emits canary guidance. It sends no SSRF canary and does not validate server-side fetching. |
| `ai_security` | P/S/A/F | Manual test-plan generator | Passively looks for broad AI markers, then emits an OWASP-aligned checklist. It does not test prompt injection, RAG authorization, tool use, or leakage. |
| `graphql` | S/A/F | State-changing detector | GET checks playground markers; POST checks introspection/deep-query only with state-changing permission. Playground/introspection may be intentional; server error is suspected. |
| `websocket` | P/S/A/F | Real passive detector; manual-plan secondary | Extracts `ws://`/`wss://` URLs and confirms insecure transport. Room authorization, message validation, and rate limits are only a template. |
| `mass_assignment` | A/F | Authenticated state-changing detector | PATCHes configured endpoints with protected-field values and looks for them in JSON. Reflection is suspected, not proof the values persisted; payloads can alter business state. |
| `file_upload` | A/F | Authenticated state-changing detector; manual fallback | Uploads harmless text/SVG/double-extension/filename markers to configured disposable endpoints. Acceptance is suspected; storage, retrieval, execution, and cleanup are not validated. |
| `backend_discovery` | P/S/A/F | Real active detector; inventory secondary | Parses frontend assets/headers/public metadata, probes API candidates, and returns discovered targets. OpenAPI/private-looking JSON evidence can create findings; most output is inventory. |
| `open_redirect` | S/A/F | Real active detector | Uses a controlled external destination with redirects disabled and confirms an external `Location`. It does not follow the redirect. |
| `host_header` | S/A/F | Real active detector | Sends Host/X-Forwarded-Host markers and reports reflection. Reflection alone does not prove password-reset poisoning, cache poisoning, or redirect impact. |
| `crlf` | A/F | Real active detector | Injects encoded CRLF markers and checks response headers/body. A marker in a new response header is meaningful; body reflection alone needs context. |
| `subdomain` | explicit | Inventory-only | Resolves a small name list and emits reconnaissance observations. DNS existence is not a vulnerability. |
| `clickjacking` | P/S/A/F | Real passive detector | Checks X-Frame-Options and CSP frame-ancestors. It does not determine whether the page performs a security-sensitive action when framed. |
| `mixed_content` | explicit | Real passive detector | Parses an HTTPS page for HTTP subresources/forms and distinguishes active/passive content. It covers only the fetched HTML. |
| `directory_traversal` | A/F | Real active detector | Sends bounded traversal payloads and requires file-content markers rather than status alone. Confirmation is limited to the tested parameter patterns. |
| `request_smuggling` | A/F | State-changing detector | Sends one conflicting CL/TE request through the high-level requests stack. A non-400/501 status alone is weak and does not validate front-end/back-end desynchronization. |
| `security_txt` | P/S/A/F | Real active detector | Requests standard policy locations and validates basic fields. Missing `security.txt` is informational policy coverage, not a vulnerability. Registry currently includes it in passive. |
| `content_type` | P/S/A/F | Real passive detector | Reviews content type/charset and nosniff behavior on fetched responses. Anonymous 200 is only the response under inspection, not an auth conclusion. |
| `wordpress` | P/S/A/F | Technology-specific fingerprint | Detects WordPress, login, XML-RPC, versions, and REST user output. Reachable login/XML-RPC is not by itself vulnerable; REST user data is contextual. It can POST XML-RPC. |
| `frontend_code` | P/S/A/F | Real passive detector | Scans a configured local code path for secrets/storage/unsafe patterns. It is static pattern analysis, not runtime validation. |
| `external_tools` | explicit | Inventory-only; optional external detectors | Default behavior is a capability inventory. Explicit execution parses allowlisted tool output, but those tools are outside scanner contracts and require separate trust/evidence review. |
| `legacy_framework_exposure` | P/S/A/F | Technology-specific fingerprint | Requests Cisco/Axis2 paths and requires product markers. It confirms exposed product surface, not affected version or exploitability. |
| `grafana_exposure` | P/S/A/F | Technology-specific fingerprint | Detects Grafana markers/version and compares configured ranges. Version applicability is suspected; no vulnerability-specific action is tested. |
| `spring_cloud_config_exposure` | P/S/A/F | Technology-specific fingerprint | Requests Config/Actuator paths and requires structured product/config markers. It can confirm exposed configuration endpoints, not every secret's sensitivity. |
| `wordpress_backup_plugins` | P/S/A/F | Technology-specific fingerprint | Detects selected WordPress backup plugins and version ranges. Exact plugin/version evidence supports applicability, not exploitation. |
| `backup_exposure` | P/S/A/F | Real active detector | Requests common backup paths and requires ZIP/SQL/directory-listing evidence while comparing baselines. Strong for tested names; not exhaustive. |
| `nginx_legacy_source_disclosure` | P/S/A/F | Technology-specific fingerprint | Reads server/version evidence and reports a legacy range as suspected. It does not perform a source-disclosure request. |
| `wordpress_content_injection` | P/S/A/F | Technology-specific fingerprint | Detects WordPress version evidence and affected ranges for the REST content-injection issue. It does not modify posts or execute the vulnerability. |
| `pretalx_file_read` | P/S/A/F | Technology-specific fingerprint | Detects pretalx paths/fingerprints/version and affected configuration/range evidence. It does not request an arbitrary local file. |
| `telerik_report_server_exposure` | P/S/A/F | Technology-specific fingerprint | Detects the management interface and version/range evidence. It does not perform authentication bypass. |

## Where apparent breadth exceeds validation

The following must not be counted as completed vulnerability tests:

- `business_logic`, `race_condition`, `ssrf`, and most `ai_security` output are
  test plans or candidate identification.
- `api_inventory`, `subdomain`, and default `external_tools` output are
  inventory.
- `methods`/`http_put_detection` prove only what OPTIONS advertises.
- `request_smuggling` relies on a single high-level request and response status;
  it does not demonstrate a desynchronization differential.
- `rate_limit` can only say that throttling was or was not observed in the
  configured bounded sample.
- `file_upload` proves acceptance of harmless files, not public retrieval,
  execution, stored XSS, cross-user access, or cleanup.
- `mass_assignment` proves reflected protected values, not durable unauthorized
  state change.
- `host_header` proves marker reflection, not a poisoned reset link/cache entry.
- XSS reflection without a browser execution context remains partial.
- GraphQL introspection, source maps, API documentation, security.txt absence,
  reachable login pages, and product interfaces can be intentional policy
  choices.
- product/version scanners provide technology and affected-range evidence. They
  do not execute CVEs, and Metasploit correlation remains reference metadata.
- equal JSON shapes/bodies across roles are useful differential evidence but do
  not by themselves establish an authorization boundary violation.

## Architecture and safety findings

### High priority

1. **The canonical engine is not the canonical application service.** The CLI
   owns most lifecycle behavior, so a GUI cannot reuse a single callable scan
   operation yet.
2. **Execution outcomes are not truthful enough.** `supports()` only checks for
   a target. Missing endpoints/auth/browser/workflow inputs are often returned
   as informational findings or empty success, so `completed` can mean “not
   tested.”
3. **State-changing authorization is weaker than its error text claims.** The
   transport accepts the global flag plus a scanner contract; it does not also
   require per-request endpoint authorization and cleanup when the contract is
   present. Several scanners use default cleanup prose rather than a verified
   cleanup strategy.
4. **Some state-changing payloads can alter meaningful business state.** The
   mass-assignment defaults include role, plan, credits, and payment status.
   These checks require disposable targets and explicit restoration logic before
   a GUI may expose them.
5. **Backend discovery can run outside scanner selection.** It is invoked when
   auto-discovery is enabled even if `backend_discovery` was not selected.

### Medium priority

6. `main.py` is over 2,200 lines, directly imports every scanner, and manually
   binds every call.
7. the global `SCAN_ENGINE` is not safe for concurrent local GUI jobs.
8. scanner contract budgets are declared but not enforced per scanner by the
   engine; the transport has scan/host/endpoint limits instead.
9. `methods` is selected alongside `http_put_detection` but silently not
   executed, with no alias/satisfied outcome.
10. five registered scanners (`auth`, `api_discovery`, `mixed_content`,
    `subdomain`, `external_tools`) are absent from every default profile and are
    not represented as skipped in a normal report.
11. registry `passive` currently includes scanners that issue path/OPTIONS
    probes, including exposed files, source maps, backups, product paths,
    security.txt, and backend discovery.
12. `browser_execution_required=True` for XSS is not enforced by adapter
    applicability; Playwright remains optional inside the scanner.
13. verification is scanner-family-specific and bypasses `ScanEngine`. Generic
    verification changes the original method to GET and only reports an
    observation.
14. report schema validation checks only root/version/findings-list shape. The
    important result/evidence/execution models are not validated on read.
15. evidence begins as free-form strings and is heuristically converted to
    structured metadata during finalization. This can lose method, redirects,
    baseline, and response details.

### Transitional debt

16. `security_scanner.models` retains independent finding, scoring, and report
    models. Normal scanning no longer uses them, but they remain callable by
    legacy metadata/API modules.
17. console printing is mixed into transport, orchestration, scanners, and
    reporting instead of using events/log records.
18. the transport's default user agent still reports version 2.1 while the
    package is 2.2.0.
19. HTML output renders findings in severity order but does not provide the
    requested first-class sections for confirmed, suspected, manual plans,
    suppressed items, and scanner failures.

## Existing strengths to preserve

- all 56 scanner implementations have contracts and deterministic safe and
  vulnerable regression fixtures;
- scanner source/profile/behavior snapshots prevent silent weakening;
- the shared transport validates scope, DNS/IP classes, redirects, credentials,
  methods, deadlines, budgets, and response-size bounds;
- exposed-file, backup, auth, API JSON, and several technology scanners require
  scanner-specific signatures rather than status alone;
- scanner exceptions are operational errors, not vulnerabilities;
- findings, reports, URLs, query values, auth data, and evidence pass through
  central redaction;
- response classification, baselines, fingerprints, report schema versioning,
  retest/diff, and configurable CI policy already exist;
- HAR/Postman/OpenAPI import is read-only and removes query values.

## Compatibility statement

This audit does not change scanner payloads, profile membership, request
methods, confirmation logic, or active/manual behavior. Any later safety or GUI
implementation must run the existing all-scanner snapshot and explicitly list
every intentional scanner-specific change.
