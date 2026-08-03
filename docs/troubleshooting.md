# Troubleshooting

Use these checks from Windows PowerShell. WebTester intentionally fails closed
when scope, authorization, authentication forwarding, private-address, method,
or response-budget rules are unclear.

## Confirm the installation

WebTester requires Python 3.10 or newer. Confirm the active interpreter and CLI:

```powershell
python --version
python -m pip --version
webtester --help
webtester scan --help
```

Install the base CLI only:

```powershell
python -m pip install -e .
```

Install the optional local GUI dependencies:

```powershell
python -m pip install -e ".[web]"
```

If `webtester` is not found, make sure the Python `Scripts` directory for the
interpreter shown by `python -m pip --version` is on `PATH`. You can still test
the entry point from the repository with:

```powershell
python .\main.py --help
```

## The GUI will not start

Start with the default loopback binding:

```powershell
webtester ui
```

Then open `http://127.0.0.1:8765`. If the port is already in use, select another:

```powershell
webtester ui --port 8877
```

The base installation intentionally omits FastAPI, Jinja2, and other GUI
dependencies. Install `.[web]` if the CLI reports that the optional UI is not
available.

Binding to a LAN address fails unless remote access is explicit and protected.
Set the password through an environment variable rather than a command-line
argument:

```powershell
$securePassword = Read-Host "Remote UI password" -AsSecureString
$env:WEBTESTER_UI_PASSWORD = [Net.NetworkCredential]::new("", $securePassword).Password
Remove-Variable securePassword
webtester ui `
  --host 0.0.0.0 `
  --allow-remote-ui `
  --ui-username assessor `
  --allowed-ui-host scanner.internal.example `
  --ssl-certfile .\certs\ui.crt `
  --ssl-keyfile .\certs\ui.key
```

Remote mode also enforces authentication, host-header checks, CSRF protection,
and secure session-cookie behavior. Use a trusted TLS endpoint; do not expose an
unencrypted remote UI to an untrusted network.

## Configuration validation failed

Run the validator without starting a scan:

```powershell
webtester scan `
  --config .\config.yaml `
  --check-config
```

Common causes are:

- the target or API host is absent from `allowed_hosts`;
- an authentication recipient is absent from `allowed_auth_domains`;
- a state-changing endpoint is not explicitly allowlisted;
- state-changing authorization lacks disposable data or cleanup requirements;
- a credential environment variable is missing;
- a private or loopback lab target was not explicitly authorized;
- a profile or scanner name is not registered.

Do not fix these messages by broadly adding third-party hosts. Review the exact
host and add it only when your written authorization covers it.

## A request was blocked

Scope and transport blocks are expected safety outcomes. Check the sanitized
scan log and report metadata for the reason. WebTester blocks:

- hosts outside `allowed_hosts`;
- redirects to out-of-scope or private destinations;
- authentication forwarding outside `allowed_auth_domains`;
- unsafe HTTP methods without explicit state-changing permission;
- private/local addresses unless the local lab exception is explicit;
- requests after configured scan, host, endpoint, or deadline limits;
- response data after the configured body-size limit.

If a production host redirects to a different first-party host, add the final
host only after verifying that it is in the assessment authorization. Never add
an entire provider or wildcard domain merely to make a scan continue.

## Authentication checks are skipped or fail

Verify the selected profile before scanning:

```powershell
webtester scan `
  --config .\config.yaml `
  --auth-profile normal_user_1 `
  --check-auth
```

Use a read-only verification endpoint whose authenticated and anonymous
responses are meaningfully different. A generic HTTP 200 page is not enough.
Confirm that:

1. the token or cookie environment variable exists in the same PowerShell
   process that launches WebTester;
2. the credential belongs to a disposable test account;
3. the recipient host is in both the scan scope and authentication allowlist;
4. the verification endpoint does not mutate data;
5. the session has not expired.

WebTester never displays stored secret values after storage. Replace or revoke
test credentials when the assessment ends.

## API endpoints look like HTML

Many SPAs return their application shell with HTTP 200 for unknown paths.
WebTester classifies those responses as HTML, SPA fallback, login page, or soft
404 and requires API- or file-specific evidence before reporting exposure.

Check the API base URL and imported routes:

```powershell
webtester endpoints --config .\config.yaml preview
webtester scan `
  --config .\config.yaml `
  --api-base-url https://api.example.test `
  --check-config
```

If the API is on another host, place that exact host in `allowed_hosts`; place it
in `allowed_auth_domains` only if it is also authorized to receive credentials.

## Playwright verification is unavailable

The current browser option is a narrow XSS execution proof, not a general SPA or
authenticated crawler. Install Playwright and its browser separately:

```powershell
python -m pip install playwright
python -m playwright install chromium
```

Restart the GUI or scan process after installation. If Playwright cannot start,
check endpoint protection policy, browser installation permissions, and the
diagnostics screen. WebTester can continue with non-browser scanners and will
mark the browser-dependent proof as skipped or partial.

## Scanner errors appear in a report

A scanner exception belongs under `scan_errors`; it is not converted to a
vulnerability. Inspect the scanner ID, error type, and sanitized message. Re-run
the same scanner with a deterministic local fixture when diagnosing code:

```powershell
python -m pytest -q tests\test_scanner_contract_regression.py
webtester scan `
  --config .\config.yaml `
  --scanners headers `
  --output json
```

Do not treat an empty finding list as success when a selected scanner failed,
was skipped, or was blocked.

## Reports are missing

CLI output defaults to `.\reports\`. GUI scan reports default to:

```powershell
Get-ChildItem "$HOME\.webtester\scans" -Recurse -File
```

Choose an explicit CLI directory when running several comparisons:

```powershell
webtester scan `
  --config .\config.yaml `
  --reports-dir .\reports\run-001 `
  --output all
```

Generated reports should remain out of source control. If a report cannot be
written, confirm that the directory exists or can be created and that the user
running WebTester has write permission.

## Development diagnostics

Run the repository checks from its root. Do not infer success from a subset:

```powershell
python -m pytest -q
ruff check .
ruff format --check .
mypy core webtester_ui
python -m build
python -m pip install -e .
webtester --help
webtester scan --help
```

If one command fails, keep its exact output and exit code. Tests that need a
local fixture should never be pointed at a real target.
