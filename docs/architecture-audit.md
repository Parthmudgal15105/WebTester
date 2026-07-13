# Architecture audit

Audit date: 2026-07-13  
Baseline environment: Python 3.11.6 on Windows  
Baseline command: `python -m pytest -q`  
Baseline result: **148 passed in 1.76 seconds**

Final verification commands and the one unrelated host-environment package conflict are recorded in `docs/p0-verification.md`.

## Executive summary

WebTester already contains useful response classification, baseline comparison, evidence redaction, scanner selection, report exporters, and many conservative scanner checks. The main production risk is not a lack of checks; it is that safety and execution policy are split across unrelated paths. The P0 implementation therefore keeps scanner behavior where possible while making `main.py` and `python -m security_scanner` enter the same pipeline, removing committed app assumptions, enforcing one transport, and separating operational failures from security results.

## Duplicate systems

- `main.py` is a 1,700+ line scanner orchestrator using `core.finding.Finding`, `core.http_client.HttpClient`, the `scanners/` package, and the primary report exporters.
- `security_scanner/cli.py` independently orchestrates `security_scanner.models.ObservedFinding`, frontend checks, modeled routes, Supabase checks, a second report system, and Metasploit correlation.
- `core/http_client.py` and `security_scanner/active_checks.py::SafeHttpClient` independently implement request policy. The latter has no target scope, DNS/IP validation, response-size limit, redirect policy, credential policy, or request budgets.
- `core.finding.Finding` and `security_scanner.models.ObservedFinding` are independent finding models with separate scoring/report paths.

P0 decision: the supported CLI paths use the primary `core`/`scanners` pipeline. Legacy analysis modules remain import-compatible for now, but they are not a second default scanner pipeline.

## Application-specific behavior

- `security_scanner/known_findings.py` hard-codes `/api/results`, `/api/upload`, `/api/pfp/:username`, student/result data, CAPTCHA/session behavior, and Supabase-oriented assumptions.
- `security_scanner/cli.py` enables the known model by default and always emits Sentry, upload/download, auth-rate-limit, and Supabase test plans.
- `security_scanner/taxonomy.py`, `security_scanner/reports.py`, and `security_scanner/supabase_checks.py` retain product-specific vocabulary. These are legacy library modules, not default scan inputs after P0.
- The committed `config.yaml` targets `classis.ai` while allowing credentials for unrelated `w2a.co.in` hosts. This is both non-generic and unsafe.

## HTTP and credential safety gaps

The original primary client rate-limits and avoids authenticated redirects, but did not:

- constrain every request to configured hosts;
- reject URL userinfo;
- resolve and reject private, loopback, link-local, multicast, reserved, unspecified, or metadata addresses;
- revalidate each redirect target and its DNS results;
- bound redirect count or response bytes;
- enforce global, host, and endpoint budgets or a scan deadline;
- separate connect/read timeouts;
- ensure caller-supplied `Authorization` or `Cookie` headers cannot cross scope;
- prevent ambient proxy/session credentials from influencing requests.

Direct `requests` usage also existed in `security_scanner/active_checks.py`, `security_scanner/supabase_checks.py`, and `security_scanner/metasploit_risk_mapper.py`. P0 routes all three through `core.http_client.HttpClient`; repository-wide direct request usage is now confined to that canonical transport. The Supabase path is no longer reachable from the default CLI, and the compatibility metadata mapper remains GET/HEAD-only.

## Finding reliability

Strong existing controls:

- exposed-file checks require type-specific signatures and suppress homepage/SPA/soft-404 responses;
- auth checks require parseable JSON and private-data indicators for confirmation;
- central finalization downgrades some status-only and HTML-fallback claims.

Remaining risks found during audit:

- `scanners/content_type.py` uses anonymous HTTP 200 as the entry condition, although it reports content-type behavior rather than an access-control bypass;
- `scanners/wordpress.py` treats a 200 login route as reachability without comparing the homepage or missing-path baseline;
- `security_scanner/active_checks.py` inferred authorization/cache concerns from route classes and response status/headers without response bodies;
- scanner exceptions were converted into `Finding(category="Scanner Warning")`, allowing operational failure to appear in vulnerability counts;
- `http_put_detection` can report advertised risky methods. Such reports must remain observations, never proof that the method is exploitable.

P0 adds a final invariant: status-only evidence cannot remain confirmed, regardless of severity. It also records scanner failures in `scan_errors` instead of `findings`.

## Test coverage audit

Existing tests cover core classification, soft 404s, exposed-file signatures, authentication, role comparison, backend discovery, report redaction, Metasploit metadata, profiles, and several scanners. No direct scanner-specific test reference was found for: `api_inventory`, `business_logic`, `clickjacking`, `crlf_injection`, `directory_traversal`, `file_upload_security`, `host_header`, `injection_check`, `js_secrets`, `jwt_check`, `mixed_content`, `race_condition`, `rate_limit`, `resource_consumption`, `security_txt`, `session_lifecycle`, `sourcemaps`, `subdomain_enum`, `websocket`, and `xss_reflection`.

The original suite is mostly fake-response unit testing. It did not run a deterministic local HTTP application through the real transport, so redirect safety, credential leakage, response truncation, request budgets, and private-network opt-in were untested end to end.

## Dependencies and packaging

- `requirements.txt` was unpinned and mixed runtime/test dependencies.
- Flask was listed as runtime despite only being needed by optional legacy API/test fixtures.
- `cryptography`, `tabulate`, and `jinja2` had no direct imports in the repository.
- There was no `pyproject.toml`, console entry point, declared Python support, lint/type/coverage config, or package-build validation.

## CI audit

The original workflow installed unpinned requirements, skipped linting, formatting, typing, coverage, dependency auditing, and build validation, then ran the legacy `security_scanner` path against the repository. It did not establish that the primary scanner or transport was trustworthy first.

## Dead or transitional code

- The legacy `security_scanner` models, reports, probability scorer, correlator, and app-specific helpers become transitional library code after CLI consolidation.
- `core.finding.validate_findings` and `_default_cvss_like_score` have no production call sites.
- The `scanners/methods.py` module is an adapter over `http_put_detection`; both names remain for compatibility.
- `main.py` remains too large. Moving every scanner invocation in P0 would create unnecessary regression risk; the roadmap moves registration and execution in measured slices.
