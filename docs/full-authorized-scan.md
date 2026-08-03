# Full Authorized scan

Full Authorized mode is for approved, bounded testing with disposable accounts and data. It enables consideration of state-changing scanner methods; it does not authorize arbitrary requests.

## Before enabling it

Confirm all of the following:

- written authorization covers every configured website and API host;
- the target owner approved active and state-changing testing;
- test accounts are disposable and can be revoked;
- every object ID belongs to disposable fixture data;
- POST, PUT, or PATCH endpoints are explicitly approved;
- cleanup and restoration steps are concrete;
- payment, billing, deletion, production role, and customer-data workflows are excluded;
- request limits, concurrency, delay, and deadline are suitable for the environment.

If any item is missing, use Full Safe instead.

## Full Safe alternative

```powershell
webtester scan `
  --config .\config.yaml `
  --profile full `
  --i-have-permission `
  --output all
```

Without `--allow-state-changing-requests`, state-changing scanner requests remain blocked.

## GUI Full Authorized workflow

The GUI provides the strongest guided setup:

1. Choose **Full Authorized** in Simple mode, or use Advanced mode.
2. Review every allowed and authentication host.
3. In Advanced mode, list only approved `METHOD /path` entries.
4. Add disposable object IDs and cleanup requirements.
5. Verify that DELETE and payment/deletion-like endpoints are excluded.
6. Review request budgets and allowed methods.
7. Type the displayed `RUN AUTHORIZED SCAN` confirmation exactly.

The GUI permits only scanner-declared POST, PUT, and PATCH methods when this mode is enabled. DELETE remains excluded. The transport still enforces host scope, private-address policy, redirects, budgets, and deadlines.

## CLI configuration

Start from the sanitized example:

```powershell
Copy-Item .\config.example.yaml .\config.yaml
notepad .\config.yaml
```

Keep safe mode enabled and make state-changing permission explicit:

```yaml
scanner:
  safe_mode: true
  allow_state_changing_requests: true
  global_request_limit: 500
  per_host_request_limit: 400
  per_endpoint_request_limit: 10
  concurrency_limit: 2
  delay_seconds: 0.5
  scan_deadline_seconds: 1200
```

Configure only scanner-specific disposable endpoints supported by the application. Do not add production billing, deletion, entitlement, administrator, or customer workflows.

Validate and preview first:

```powershell
webtester scan --config .\config.yaml --check-config
webtester endpoints --config .\config.yaml preview
```

Run the scan:

```powershell
webtester scan `
  --config .\config.yaml `
  --profile full `
  --i-have-permission `
  --allow-state-changing-requests `
  --output all
```

Both the profile/permission gate and state-changing flag are required. Individual scanners still need declared methods and required configuration.

## During and after the scan

- Monitor request count, scope blocks, safe-mode blocks, and scanner errors.
- Cancel if the target becomes unstable or scope is wrong.
- Do not interpret a cancelled, skipped, blocked, or failed scanner as passed.
- Execute the approved cleanup plan.
- Verify disposable objects were restored or removed.
- Revoke all test sessions.
- Store reports as private security artifacts.

```powershell
webtester auth remove normal_user_1
webtester auth remove normal_user_2
webtester auth remove admin_user
```

## Explicit exclusions

WebTester does not add credential guessing, exploit execution, malware, shells, stealth, persistence, denial of service, real transactions, or destructive deletion. If safe automated proof is impossible, the result should remain suspected or become a manual validation plan.

