# WebTester

WebTester is a local-first web security assessment application for developers and authorized security testers. Use the web GUI for guided scans or the CLI for repeatable local and CI workflows. Both use the same scanner engine, HTTP transport, evidence gates, policy engine, fingerprints, and report exporters.

> Scan only applications you own or have written authorization to assess.

## What WebTester does

- Tests authorized websites, JSON APIs, SPAs, authenticated sessions, and configured role boundaries.
- Runs passive checks and bounded active probes through a scope-enforcing HTTP transport.
- Separates confirmed findings, suspected findings, manual test plans, skipped checks, policy blocks, and scanner failures.
- Stores redacted evidence, response classifications, baseline comparisons, and stable finding fingerprints.
- Produces JSON, HTML, SARIF, JUnit, CSV, and Markdown reports.

## What WebTester does not do

WebTester does not guess credentials, brute-force accounts, execute malware, install persistence, upload shells, open reverse shells, perform destructive cleanup, make real payments, run automated exploits, hide activity, create denial of service, or scan hosts outside explicit scope. Product names, route names, HTTP status alone, and Metasploit metadata are never treated as proof of a vulnerability.

## Install

Python 3.11 or newer is required. From Windows PowerShell, run these three commands:

```powershell
git clone https://github.com/Parthmudgal15105/WebTester.git
Set-Location .\WebTester
python -m pip install -e ".[web]"
```

The `web` extra installs the local GUI. For CLI-only use, install with `python -m pip install -e .`. Contributors can use `python -m pip install -e ".[dev]"`.

## Start the GUI

```powershell
webtester ui
```

Open `http://127.0.0.1:8765`. Choose **New scan**, confirm authorization, review the exact host and authentication scope, then select **Run Authorized Scan**.

## Run a basic scan

```powershell
webtester scan `
  --target https://app.authorized.example `
  --profile standard `
  --i-have-permission `
  --output both
```

Replace the example URL. Standard scans use safe mode, scope enforcement, and configured request limits.

## Run a full authorized scan

Copy and review the sanitized configuration first:

```powershell
Copy-Item .\config.example.yaml .\config.yaml
webtester scan --config .\config.yaml --check-config
webtester scan `
  --config .\config.yaml `
  --profile full `
  --i-have-permission `
  --allow-state-changing-requests `
  --output all
```

Use disposable test accounts and objects. State-changing requests still require scanner-contract support and configuration; enabling the flag does not authorize arbitrary methods or endpoints.

## Where reports are saved

- CLI scans: `.\reports\`
- GUI scans: `$HOME\.webtester\scans\<scan-id>\reports\`
- Custom CLI directory: add `--reports-dir .\artifacts\webtester`

Generated report directories are excluded from source control. Reports are redacted, but should still be handled as private security data.

## Choose a scan mode

| Mode | Best for | Behavior |
|---|---|---|
| Quick | First look | Passive profile, up to 150 requests in the GUI preset |
| Standard | Routine developer testing | Broad safe coverage, up to 500 requests in the GUI preset |
| Full Safe | Deep read-only assessment | Full profile with safe methods only, up to 1,000 requests |
| Full Authorized | Approved disposable test workflows | Full profile, typed confirmation, and bounded POST/PUT/PATCH support |

The CLI profiles are `passive`, `standard`, `aggressive`, and `full`. Aggressive scanners require `--i-have-permission`. State-changing methods require the separate `--allow-state-changing-requests` flag and valid scanner/configuration prerequisites.

## First-time user guides

- [Quick start](docs/quick-start.md)
- [GUI guide](docs/gui-guide.md)
- [Authenticated scanning](docs/authenticated-scanning.md)
- [Full Authorized scans](docs/full-authorized-scan.md)
- [API scanning](docs/api-scanning.md)
- [Browser verification and crawling status](docs/browser-crawling.md)
- [Understanding results](docs/understanding-results.md)
- [Scanner coverage](docs/scanner-coverage.md)
- [Troubleshooting](docs/troubleshooting.md)

## Configuration basics

The default configuration contains sanitized example hosts and does not identify a real target. Copy it to the ignored `config.yaml`, replace only the authorized values, and validate before scanning:

```powershell
Copy-Item .\config.example.yaml .\config.yaml
webtester scan --config .\config.yaml --check-config
webtester endpoints --config .\config.yaml preview
```

Important boundaries:

- `target.allowed_hosts` is the network scope.
- `target.allowed_auth_domains` is the smaller set allowed to receive authentication.
- Private, loopback, link-local, reserved, multicast, unspecified, and cloud-metadata addresses are blocked unless an authorized private lab is explicitly enabled.
- Redirects are checked before following them, and authentication is never forwarded outside its allowlisted host.
- TLS verification remains enabled unless the operator explicitly changes configuration; WebTester never lowers it silently.

## Authentication

Use disposable test accounts. Store credentials in environment variables or the ignored local `.env`, never committed YAML:

```powershell
$secureToken = Read-Host "Disposable test-account token" -AsSecureString
$token = [Net.NetworkCredential]::new("", $secureToken).Password
$env:WEBTESTER_NORMAL_USER_1_AUTH_HEADER = "Bearer $token"
Remove-Variable token, secureToken
webtester scan --config .\config.yaml --check-auth
```

The GUI accepts environment variable names, not secret values. Configure a read-only verification endpoint such as `/api/me` so expired or anonymous sessions do not produce authenticated conclusions. See [authenticated scanning](docs/authenticated-scanning.md).

## API imports

OpenAPI, Postman, and HAR imports are read-only endpoint inventory inputs. Import does not send requests or silently add hosts to scope:

```powershell
webtester scan `
  --target https://api.authorized.example `
  --api-spec .\openapi.json `
  --profile standard `
  --i-have-permission
```

WebTester retains methods, paths, parameter names, declared authentication presence, and source names while discarding reportable query values and request bodies. See [API scanning](docs/api-scanning.md).

## Results, retest, and CI

Severity describes possible impact; confidence describes evidence quality. A scanner exception is a scan error, not a vulnerability. A manual checklist is a plan, not proof.

```powershell
webtester verify --config .\config.yaml --report .\reports\report.json
webtester diff .\reports\previous.json .\reports\report.json --output .\reports\diff.json
webtester scan `
  --config .\config.yaml `
  --ci `
  --fail-on "High confirmed" `
  --output all
```

Policies run after evidence finalization. By default, assumptions and informational mappings do not fail CI. See [understanding results](docs/understanding-results.md).

## Local GUI security

The GUI binds to `127.0.0.1` by default. LAN binding requires an explicit flag and authentication:

```powershell
$env:WEBTESTER_UI_USERNAME = "operator"
$securePassword = Read-Host "Remote UI password" -AsSecureString
$env:WEBTESTER_UI_PASSWORD = [Net.NetworkCredential]::new("", $securePassword).Password
Remove-Variable securePassword
webtester ui --host 0.0.0.0 --allow-remote-ui
```

Use direct TLS options or a trusted local reverse proxy before remote use. Remote mode enables login, CSRF, same-origin checks, strict cookies, Host validation, and security headers. The GUI never displays stored target credentials.

## Development verification

```powershell
python -m pytest -q
ruff check .
ruff format --check .
mypy core
python -m build
```

Every registered scanner has a compatibility contract and deterministic regression coverage. Before changing a scanner, preserve its ID, profile membership, methods, payload behavior, and confirmation evidence unless the change is intentional and documented.

Architecture, security coverage, compatibility, and completed verification records are under [`docs/`](docs/).
