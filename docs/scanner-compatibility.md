# P0/P1 scanner compatibility report

## Compatibility result

All **56** pre-refactor registered scanners remain registered. Their implementation source files, payload construction, raw finding logic, callable behavior, and default profile membership were not changed during P0 or P1.

The regression suite records the pre-refactor scanner tree hash, registry-order hash, and ordered membership hashes for `passive`, `standard`, `aggressive`, and `full`. It fails if a scanner is removed, renamed, moved between profiles, converted to a checklist, or has its source changed without deliberately updating this report and the compatibility baseline.

Every scanner is loaded through `core.scanner_contracts.SCANNER_CONTRACTS` and run against both deterministic safe and vulnerable fixtures. The suite verifies that:

- each contract resolves to its original callable;
- observed request methods are a subset of the scanner's declared methods;
- every result remains a finding-shaped object with status and evidence;
- all state-changing methods declared by existing active scanners reach the canonical transport when `--allow-state-changing-requests` and that scanner are both enabled;
- the same methods are blocked without an enabled scanner contract;
- scanner-specific evidence is not removed by the transport.

## Existing checklist-only behavior

No active scanner was converted into a checklist. The following pre-existing behavior remains:

- `business_logic` and `race_condition` are test-plan scanners.
- `ai_security`, `ssrf`, and `file_upload` are hybrid scanners that may emit manual plans when required inputs or safe active evidence are unavailable.
- Other scanners retain their active or passive implementations.

## Intentional behavior changes

The scanner implementations and payloads did not change. The shared boundaries around them did:

| Area | Before P0 | After P0 | Detection impact |
|---|---|---|---|
| Scanner exceptions | Converted into an informational vulnerability finding | Stored under `scan_errors` | No supported finding is suppressed; operational failures no longer inflate vulnerability counts |
| Confirmed status-only evidence | Only some High/Critical cases were downgraded | Any confirmed claim containing only status/content type/response type is changed to suspected | Findings with scanner-specific body, header, signature, reflection, version, differential, or authorization evidence are unchanged |
| State-changing methods | Global allow flag was sufficient | Global allow flag plus enabled scanner contract and declared method are required | Existing active scanner methods and payloads still run when explicitly enabled; undeclared methods are blocked |
| Request scope | Any public host could be requested | Configured target hosts are enforced before each request and redirect | Out-of-scope discoveries remain reportable but are not probed |
| Private/local targets | Not centrally blocked | Blocked by default; `--allow-private-targets` is required | Local fixtures and authorized labs remain supported explicitly |
| Redirects | Mostly delegated to `requests`; authenticated redirects were disabled | Every hop is manually revalidated; credentials are removed after the first hop | Redirect scanners using `allow_redirects=False` are unchanged; unsafe redirect destinations are blocked |
| Credentials | Profile auth was allowlisted, but caller-provided sensitive headers could bypass consistent redirect/scope handling | Profile and caller credentials require an auth-domain match and are never forwarded on redirect | Auth, role-matrix, and invalid-token probes still work on explicitly allowlisted auth hosts |
| Response bodies | Unbounded | Truncated at the configured byte limit | Evidence within the bound is preserved; scanners cannot consume oversized bodies indefinitely |
| Request volume | Scanner-local controls only | Global, per-host, per-endpoint, concurrency, and deadline limits apply | A scan can stop later probes after exhausting an operator-configured safety budget; the block is reported separately |
| Default `python -m security_scanner` behavior | Separate app-specific pipeline and modeled routes | Same canonical CLI as `main.py` and `webtester` | Generic scanner capabilities remain; application-specific assumptions require an explicit assumptions file |

## P1 change report

No individual scanner changed its source, payloads, profile membership, request methods, active/checklist classification, raw confirmation logic, or deterministic vulnerable/safe behavior in P1.

The following shared post-processing behavior changed:

| Shared area | P1 behavior | Detection impact |
|---|---|---|
| Execution boundary | Every scanner invocation is represented by a `Scanner` adapter and recorded by `ScanEngine` | Scanner functions and arguments are unchanged; operational errors and execution metrics are consistently isolated |
| Response classification | 204/205/304 and blank responses are `empty`; 429 is `rate_limit`; 5xx is `server_error`; attachment/binary responses are `file_download`; known block pages are `waf_block` | Makes fallback and infrastructure responses more precise. Scanner-specific evidence still wins through each scanner's own finding logic |
| Finding identity | Report findings receive a stable `wtf1_` fingerprint based on scanner, category, CWE, normalized location, rule, and semantic title | Volatile IDs, query values, timestamps, and numeric record identifiers no longer turn the same issue into a new issue |
| Evidence identity | Evidence receives a separate normalized fingerprint | Diff can report evidence changes without treating the finding as fixed and reintroduced |
| CI policy | Thresholds, confidence/status filters, new-only gates, scoped suppressions, expiry, and scanner-error policy are configurable | Policy affects CI exit status and suppression reporting only; it does not delete or weaken scanner findings |

## Removed default assumptions, not scanners

The hard-coded student/result, upload, CAPTCHA, `/api/pfp/:username`, and Supabase assumptions were removed from default execution as required by P0. Their former modules remain import-compatible, but they are not observed vulnerabilities and no longer run implicitly. Generic operator hypotheses use `--assumptions-file` and are structurally separated from findings and CI policy.

## Tests

- `tests/test_scanner_contract_regression.py`: all-scanner contract, source/profile compatibility, and deterministic safe/vulnerable execution.
- `tests/test_p0_transport_integration.py`: real local transport, redirect, credential, DNS/private-network, response-size, request-budget, and state-changing method behavior.
- `tests/test_p0_config_engine_assumptions.py`: configuration, assumptions, status-only evidence, CI exclusion, and operational error isolation.
