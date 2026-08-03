# Quick start

This guide gets a first authorized scan running on Windows without adding credentials or state-changing requests.

## Requirements

- Windows PowerShell
- Python 3.11 or newer
- A website you own or have written authorization to assess

## 1. Install WebTester

```powershell
git clone https://github.com/Parthmudgal15105/WebTester.git
Set-Location .\WebTester
python -m pip install -e ".[web]"
```

Confirm the commands are available:

```powershell
webtester --help
webtester --list-scanners
webtester scan --help
webtester ui --help
```

## 2. Start the local GUI

```powershell
webtester ui
```

Open `http://127.0.0.1:8765` and select **New scan**.

1. Enter the authorized root URL.
2. Confirm ownership or written authorization.
3. Choose **Standard**.
4. Leave login, separate API host, and imports disabled for the first scan.
5. Review scanned hosts, excluded hosts, methods, and the request limit.
6. Select **Run Authorized Scan**.

The live page distinguishes completed, skipped, and failed scanners. A failed scanner does not mean the target is vulnerable, and it does not mean that coverage completed.

## 3. Or run the same type of scan from PowerShell

```powershell
webtester scan `
  --target https://app.authorized.example `
  --profile standard `
  --i-have-permission `
  --output both
```

Replace the example URL. Do not place tokens, passwords, signed query strings, or cookies in the target URL.

## 4. Use a configuration file

```powershell
Copy-Item .\config.example.yaml .\config.yaml
notepad .\config.yaml
webtester scan --config .\config.yaml --check-config
webtester endpoints --config .\config.yaml preview
```

Review these settings before scanning:

- `target.frontend_url`: the authorized website.
- `target.api_base_url`: the authorized API, if separate.
- `target.allowed_hosts`: every host that may receive requests.
- `target.allowed_auth_domains`: the smaller set that may receive credentials.
- request limits, concurrency, delay, and deadline under `scanner`.

Then run:

```powershell
webtester scan `
  --config .\config.yaml `
  --profile standard `
  --output all
```

## 5. Find the reports

- CLI: `.\reports\`
- GUI: `$HOME\.webtester\scans\<scan-id>\reports\`

Start with `report.html` for reading and keep `report.json` for retest, diff, CI, and machine processing.

## Next steps

- Add a test account: [Authenticated scanning](authenticated-scanning.md)
- Import an API definition: [API scanning](api-scanning.md)
- Understand confidence and coverage: [Understanding results](understanding-results.md)
- Run deeper approved checks: [Full Authorized scan](full-authorized-scan.md)

