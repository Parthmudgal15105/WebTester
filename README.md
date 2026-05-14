# Advanced Defensive Web Security Auditor v2.0

A modular, destructive CLI security scanner for auditing your own web applications.
Generates detailed JSON and HTML reports with findings mapped to CWE IDs and OWASP categories.

## Installation

```bash
pip install -r requirements.txt
```

## Quick Start

```bash
# 1. Edit config.yaml with your target URL
# 2. Run the full audit
python main.py --config config.yaml

# Run specific scanners only
python main.py --scanners headers,cookies,cors,https

# List all available scanners
python main.py --list-scanners

# Choose output format
python main.py --output html
python main.py --output json
python main.py --output both

# Safely re-run evidence checks from a previous report
python main.py --config config.yaml --verify-report reports/report.json
python main.py --config config.yaml --verify-report reports/report.json --verify-index 0

# Run the local frontend/backend code scanner
python main.py --config config.yaml --scanners frontend_code --code-path .
```

## Scanner Modules (28 total)

| Scanner | Category | Checks |
|---------|----------|--------|
| `https` | Transport Security | HTTPS redirect, TLS cert expiry, protocol version |
| `headers` | Security Headers | CSP, HSTS, X-Frame-Options, 10+ headers |
| `cookies` | Cookie Security | HttpOnly, Secure, SameSite flags |
| `cors` | CORS | Wildcard, reflected origin, null origin |
| `methods` | HTTP Methods | TRACE, PUT, DELETE detection |
| `exposed_files` | Exposure | .env, .git, Docker, backups, admin panels, 50+ paths |
| `auth` | Authentication | No-token access, fake token, empty auth |
| `jwt` | JWT Analysis | Algorithm, expiry, sensitive claims |
| `xss` | XSS | Reflected payload detection |
| `injection` | Injection | SQL/NoSQL error signatures |
| `ssti` | Template Injection | SSTI expression evaluation |
| `error_leakage` | Error Handling | Stack traces, verbose errors |
| `js_secrets` | Frontend Secrets | API keys, JWTs, AWS keys in JS bundles |
| `sourcemaps` | Info Disclosure | JS/CSS .map file exposure |
| `rate_limit` | Rate Limiting | Burst request throttling |
| `api_discovery` | API Security | GraphQL introspection, method tampering |
| `open_redirect` | Redirect | URL parameter redirect to external |
| `host_header` | Header Injection | Host/X-Forwarded-Host reflection |
| `crlf` | CRLF Injection | Header injection via CRLF |
| `subdomain` | Reconnaissance | Common subdomain DNS resolution |
| `clickjacking` | Clickjacking | Frame protection headers |
| `mixed_content` | Mixed Content | HTTP resources on HTTPS pages |
| `directory_traversal` | Path Traversal | `../` payload detection |
| `request_smuggling` | Smuggling | CL-TE header mismatch |
| `security_txt` | Compliance | RFC 9116 security.txt |
| `content_type` | Content Security | MIME type, charset checks |
| `wordpress` | CMS Security | WP login, XML-RPC, user enum |
| `frontend_code` | Static Code Review | Frontend secrets, API URLs, admin routes, token storage, DOM sinks, payment endpoints, CORS/CSP code patterns |

## Project Structure

```
advanced-security-auditor/
├── main.py                     # CLI entry point
├── config.yaml                 # Target & scanner configuration
├── requirements.txt            # Python dependencies
├── core/
│   ├── finding.py              # Finding data model (CWE/OWASP)
│   ├── http_client.py          # Rate-limited HTTP client
│   ├── response_classifier.py  # JSON/API/SPA/soft-404 classifier
│   ├── reporter.py             # JSON + HTML report generator
│   ├── verifier.py             # Safe finding verification mode
│   └── utils.py                # Utility functions
├── scanners/
│   ├── exposed_files.py        # 50+ sensitive path checks
│   ├── headers.py              # 10+ security header checks
│   ├── https.py                # TLS/SSL certificate analysis
│   ├── cookies.py              # Cookie flag analysis
│   ├── cors.py                 # CORS misconfiguration
│   ├── methods.py              # HTTP method checks
│   ├── auth.py                 # Auth bypass detection
│   ├── jwt_check.py            # JWT structure analysis
│   ├── xss_reflection.py       # Reflected XSS indicators
│   ├── injection_check.py      # SQL/NoSQL injection indicators
│   ├── ssti_check.py           # Template injection indicators
│   ├── error_leakage.py        # Stack trace detection
│   ├── js_secrets.py           # Secret scanning in JS bundles
│   ├── sourcemaps.py           # Source map exposure
│   ├── rate_limit.py           # Rate limit testing
│   ├── api_discovery.py        # API/GraphQL discovery
│   ├── open_redirect.py        # Open redirect checks
│   ├── host_header.py          # Host header injection
│   ├── crlf_injection.py       # CRLF injection
│   ├── subdomain_enum.py       # Subdomain enumeration
│   ├── clickjacking.py         # Clickjacking protection
│   ├── mixed_content.py        # Mixed content detection
│   ├── directory_traversal.py  # Path traversal checks
│   ├── request_smuggling.py    # HTTP smuggling indicators
│   ├── security_txt.py         # security.txt compliance
│   ├── content_type.py         # MIME type security
│   ├── wordpress.py            # WordPress-specific checks
│   └── frontend_code.py        # Static frontend/backend code review
└── reports/
    ├── report.json             # Generated JSON report
    └── report.html             # Generated HTML report
```

## Configuration

Edit `config.yaml` to set your frontend and, when different, your backend API base URL:

```yaml
target:
  frontend_url: "https://www.example.com"
  api_base_url: "https://api.example.com/api/v1"
  base_url: "https://www.example.com"  # backward-compatible fallback

scanner:
  timeout: 10
  delay_seconds: 0.5
  user_agent: "DefensiveSecurityAuditor/1.0"
  rate_limit_attempts: 20
  safe_delay_seconds: 0.2
  max_requests_per_endpoint: 25
  xss_playwright: false

codebase:
  enabled: false
  path: "."
  max_file_bytes: 2000000
  include_low_confidence: false
  skip_dirs:
    - "node_modules"
    - ".git"
    - "reports"
```

Frontend scanners use `frontend_url`. API, auth, injection, error-leakage, rate-limit, and traversal scanners use `api_base_url`. If `api_base_url` is missing, the scanner tries to discover an absolute API base from frontend JavaScript bundles, but API findings still require confirmed JSON API evidence.

The `frontend_code` scanner is opt-in. Enable `codebase.enabled: true`, pass `--code-path`, or run it directly with `--scanners frontend_code`. It is read-only and reports local file/line metadata in JSON and HTML reports.

## Frontend Code Scanner

code scanner checks for:

- Exposed high-confidence secrets and API keys, including Stripe secret keys, private keys, AWS access key IDs, JWT secrets, and generic API secrets.
- Frontend-visible backend URLs, admin routes, payment/subscription endpoints, paid feature endpoints, and source map references.
- Browser-accessible token storage in `localStorage` or `sessionStorage`.
- Dangerous DOM and code execution sinks such as `dangerouslySetInnerHTML`, `innerHTML`, `insertAdjacentHTML`, `document.write`, `eval`, `new Function`, and string-based timers.
- CORS/CSP code patterns such as wildcard origins, credentials-enabled CORS, `unsafe-inline`, and `unsafe-eval`.
- Compound risks, for example token storage plus dangerous DOM sinks in the same file.

The scanner skips common dependency/build/report directories and ignores Markdown/test/example matches to reduce noise.

## Reliability Model

Every finding includes `status`, `confidence`, `response_type`, `manual_verification_required`, and `false_positive_risk`.

Critical findings require `status=confirmed`, `confidence=High`, and evidence beyond `Status: 200`. HTML app shells, login pages, custom 404 pages, and SPA fallbacks are suppressed or downgraded for auth/API/exposure tests.

Example suppressed result:

```text
[Info] API-like path returned HTML fallback
Status: false_positive_suppressed
Response Type: spa_fallback
Evidence: Content-Type text/html, body contains <div id="root">, no JSON API data
Recommendation: Use the actual backend API base URL for API tests.
```

Example confirmed result:

```text
[Critical] Authentication bypass confirmed
Status: confirmed
Response Type: json_api
Evidence: Missing-auth request returned 200 JSON containing id, email, profile fields
Recommendation: Require authentication middleware and validate tokens on every protected route.
```

## Reports

Reports are saved to the `reports/` directory:
- **JSON** — machine-readable findings with CWE/OWASP mappings
- **HTML** — styled dark-mode report with severity badges and recommendations

Report summaries include confirmed critical/high counts, suspected findings, informational observations, false positives suppressed, soft-404 path counts, and SPA fallback path counts. Suppressed false positives are not counted as vulnerabilities.
