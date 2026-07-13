# WebTester

WebTester is a defensive, non-destructive web security assessment CLI for applications you own or have written authorization to test. It emphasizes bounded requests, scope and credential safety, reproducible evidence, response classification, baseline comparison, and low false-positive rates.

WebTester is not an exploitation framework. It does not perform credential attacks, brute force, persistence, shell upload, destructive cleanup, payload execution, or automated Metasploit execution. Metasploit data is reference metadata only and is never proof of exploitability.

## Installation

WebTester requires Python 3.11 or later.

```bash
python -m pip install -e .
webtester --list-scanners
```

For development:

```bash
python -m pip install -e ".[dev]"
python -m pytest -q
```

The supported entry points are equivalent:

```bash
webtester --list-scanners
python main.py --list-scanners
python -m security_scanner --list-scanners
```

## Five-minute safe demo

The deterministic test application binds only to local loopback and makes no public network requests:

```bash
python -m pytest -q tests/test_p0_transport_integration.py
```

It covers JSON APIs, protected routes, login redirects, SPA and soft-404 fallbacks, reflected and secure CORS, exposed-file signatures, rate limits, role boundaries, oversized bodies, unsafe redirects, cookies, credentials, and request budgets.

## URL scan

Copy the sanitized example, replace the example hosts with an authorized target, and validate it before scanning:

```bash
copy config.example.yaml config.yaml
webtester scan --config config.yaml --check-config
webtester scan --config config.yaml --profile standard
```

For a one-off anonymous scan:

```bash
webtester scan --target https://authorized.example --profile standard
```

Private and loopback targets are blocked by default. An authorized local lab requires an explicit opt-in:

```bash
webtester scan --target http://127.0.0.1:8000 --allow-private-targets
```

## OpenAPI-assisted scan

WebTester imports OpenAPI/Swagger paths and methods but does not automatically send state-changing requests merely because the specification advertises them.

```bash
webtester scan \
  --target https://api.authorized.example \
  --openapi openapi.json \
  --profile standard
```

## Authentication profiles

Credentials belong in environment variables or `.env`, never committed YAML. The setup and auth commands write local files that are ignored by Git:

```bash
webtester setup
webtester auth add normal_user_1 --bearer "<token>"
webtester --config config.yaml --check-auth
```

Every authenticated target host must be listed under `target.allowed_auth_domains`. A mismatch is a configuration error. Credentials are never sent to other hosts or forwarded through redirects, and each profile uses its own session.

Example local profile:

```yaml
target:
  frontend_url: "https://authorized.example"
  api_base_url: "https://api.authorized.example"
  allowed_hosts: ["authorized.example", "api.authorized.example"]
  allowed_auth_domains: ["api.authorized.example"]

auth:
  enabled: true
  profile: normal_user_1
  verify_endpoint: /auth/me
  expected_status: 200
  expected_json_fields: [id, email]

auth_profiles:
  anonymous: {headers: {}, cookies: {}}
  normal_user_1:
    headers: {Authorization: "${WEBTESTER_NORMAL_USER_1_AUTH_HEADER}"}
    cookies: {}
```

The referenced environment variable must exist before WebTester starts. Unresolved placeholders are rejected before any request is sent.

## Authorization matrix

Role checks compare status, response classification, normalized JSON shape, private-data indicators, and sensitive fields—not status alone.

```yaml
authorization_matrix:
  enabled: true
  variables: {owned_user_id: "123"}
  endpoints:
    - path: /users/{owned_user_id}
      method: GET
      expected:
        anonymous: [401, 403]
        normal_user_1: [200]
        normal_user_2: [403, 404]
        admin_user: [200]
```

Configure and verify each profile before relying on role comparisons.

## Assumptions and manual test plans

Application-specific assumptions are disabled by default. Load generic operator hypotheses explicitly:

```bash
webtester scan \
  --target https://authorized.example \
  --assumptions-file examples/assumptions.example.yaml
```

Assumptions appear separately from observed findings, remain `unverified_hypothesis` records, and cannot fail CI.

## Safe and state-changing methods

Normal safe mode permits `GET`, `HEAD`, and `OPTIONS`. Existing scanners that use `POST`, `PUT`, `PATCH`, or `DELETE` retain their detection behavior, but those methods run only when all of the following are true:

- the operator passes `--allow-state-changing-requests`;
- the scanner is explicitly enabled by the chosen profile or `--scanners`;
- the method is declared in that scanner's compatibility contract;
- configured request budgets and endpoint inputs permit the request.

Use disposable test data and review cleanup requirements. The report records state-changing scanner activity separately.

Aggressive scanners additionally require written authorization acknowledgment:

```bash
webtester scan \
  --config config.yaml \
  --profile aggressive \
  --i-have-permission \
  --allow-state-changing-requests
```

## Evidence, confidence, and severity

Severity describes potential impact. Confidence describes evidence reliability. They are intentionally independent.

- `confirmed`: direct scanner-specific evidence supports the claim.
- `suspected`: evidence is meaningful but needs verification.
- `informational`: an observation, inventory item, or test plan.
- `false_positive_suppressed`: a shared classifier or baseline identified fallback behavior.

An anonymous HTTP 200 alone cannot confirm authorization bypass, IDOR, exposed files, admin access, or a sensitive API. Confirmed findings require body signatures, parsed JSON fields, reflection markers, product/version applicability, response differentials, or equivalent scanner-specific evidence.

Reports redact secrets and bound body excerpts. Scanner exceptions are reported under `scan_errors`, not as vulnerabilities.

## Reports and CI

Supported outputs include JSON, HTML, SARIF, JUnit XML, CSV, and Markdown:

```bash
webtester scan --config config.yaml --output all
```

CI mode applies policy after findings are finalized. A command-line gate remains available:

```bash
webtester scan \
  --config config.yaml \
  --ci \
  --output all \
  --fail-on "High confirmed"
```

Assumptions, scanner crashes, blocked requests, and low-confidence informational correlations do not fail CI. The GitHub Actions workflow runs the deterministic suite before static self-analysis, plus linting, formatting, typing, coverage, dependency auditing, and package builds.

For repository-controlled policy, use the `policy` block in `config.yaml`:

```yaml
policy:
  minimum_severity: High
  statuses: [confirmed]
  minimum_confidence: Medium
  new_findings_only: true
  fail_on_scan_errors: true
  suppressions:
    - fingerprint: wtf1_0123456789abcdef01234567
      reason: Accepted risk in the legacy service
      expires: 2026-09-30
```

Policies can also include scanner/category filters and named `rules`. Expired suppressions are reported and no longer suppress findings.

## Retest

Existing JSON reports can be safely rechecked through either compatible form:

```bash
webtester scan --config config.yaml --verify-report reports/report.json
webtester scan --config config.yaml --verify-report reports/report.json --verify-index 0
webtester verify --config config.yaml --report reports/report.json
```

Compare versioned JSON reports using stable finding and evidence fingerprints:

```bash
webtester diff reports/previous.json reports/current.json --output reports/diff.json
```

JSON reports use schema `2.0.0`. Schema `1.x` reports remain accepted for retest and diff compatibility. The diff records new, fixed, persistent, evidence-changed, severity-changed, confidence-changed, and scanner-error changes.

## Writing and preserving scanners

Every registered scanner has a stable contract in `core/scanner_contracts.py` covering its callable, allowed methods, request budget, auth use, browser use, state-changing behavior, and active/test-plan classification.

Before changing a scanner:

1. preserve its stable ID and profile membership unless the change is intentional;
2. require scanner-specific evidence rather than status-only confirmation;
3. declare every HTTP method it can issue;
4. add deterministic vulnerable and safe regression behavior;
5. document payload, method, profile, or confirmation changes in `docs/scanner-compatibility.md`.

The all-scanner compatibility suite is:

```bash
python -m pytest -q tests/test_scanner_contract_regression.py
```

## Safety controls

The canonical transport enforces:

- `http`/`https` only, normalized hosts, and no embedded URL credentials;
- configured host scope before every request and redirect;
- DNS validation for every resolved address and connected-peer validation when available;
- private, loopback, link-local, multicast, reserved, unspecified, and cloud-metadata blocking by default;
- no credential forwarding through redirects;
- connect/read timeouts, redirect limits, bounded response bytes, retries only for idempotent methods, delays, and deterministic jitter;
- global, per-host, and per-endpoint request limits, concurrency bounds, and scan deadlines.

Blocked requests are visible in reports without query strings or credentials.

## Troubleshooting

- `configuration file not found`: copy `config.example.yaml` to ignored `config.yaml`, or pass `--target`.
- `unresolved environment placeholder`: set the referenced variable or remove the unused profile.
- `host is outside the authorized scope`: add only the explicitly authorized host to `target.allowed_hosts`.
- `API host is not covered`: add the exact authorized API host to `target.allowed_auth_domains`.
- `non-public address is blocked`: use `--allow-private-targets` only for an authorized local lab.
- HTML/SPA/soft-404 suppression: configure the real API base and inspect the response classifier evidence.
- Scanner error: inspect the separate `scan_errors` section; do not treat the scan as complete for that module.

## Architecture and verification records

- `docs/architecture-audit.md`
- `docs/implementation-roadmap.md`
- `docs/scanner-compatibility.md`
- `docs/architecture.md`
- `docs/evidence-model.md`
- `docs/ci-integration.md`
- `docs/p1-verification.md`
- `docs/p2-roadmap.md`
- `docs/p2-verification.md`
- `examples/config.example.yaml`
- `examples/assumptions.example.yaml`

WebTester remains a report-first authorized assessment tool. If a check would require exploitation, credential attacks, destructive requests, or testing outside explicit scope, perform a manual review instead.
