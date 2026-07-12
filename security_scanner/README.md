# Safe Exploitability-Aware Scanner

This package adds a metadata-only exploitability assessment layer to WebTester. It correlates passive and safe-active findings with web attack taxonomy and an optional local Metasploit Framework metadata index.

## Safety Model

- `SAFE_MODE=true` by default.
- `LAB_MODE=false` by default and must be explicitly enabled.
- Metasploit is used only as a read-only metadata/taxonomy source.
- The scanner does not execute Metasploit modules, payloads, destructive checks, brute-force loops, persistence, credential theft, or bypass tooling.
- Reports redact secret-like values to first 6 and last 4 characters only.

## Build Metasploit Metadata Index

Clone Metasploit separately, then point the scanner at that local clone:

```powershell
python -m security_scanner --index-only --metasploit-repo C:\path\to\metasploit-framework --metasploit-index security_knowledge\metasploit_modules_index.json
```

The indexer parses Ruby module metadata under `modules/auxiliary`, `modules/exploits`, and `modules/post`. It records path, name, description, rank, CVEs, references, disclosure date, targets, options, service/port hints, check-method presence, and remote/local/authenticated indicators.

## Run Safe Mode

```powershell
python -m security_scanner --code-path . --reports-dir reports\security
```

Optional safe HTTP checks use only `HEAD`, `OPTIONS`, and bounded `GET` requests. Run them only against owned targets:

```powershell
python -m security_scanner --code-path . --api-base-url https://owned.example/api --run-http-checks
```

## Metasploit Risk Mapper

The mapper fingerprints an authorized website with bounded GET requests and
matches the observable surface to metadata-only Metasploit module records:

```powershell
python -m security_scanner --url https://owned.example --mode safe --reports-dir reports\metasploit-risk
npm run scan -- --url https://owned.example --mode safe
```

Supported modes are `safe`, `metadata-only`, and `deep-safe`. There is no
aggressive or exploit mode. Metadata-only mode accepts user-supplied technology
hints and performs no HTTP requests:

```powershell
python -m security_scanner --mode metadata-only --tech wordpress,apache --version apache=2.4.49
```

Outputs include `metasploit-risk.json`, `metasploit-risk.md`, and
`metasploit-risk.html`. Exploit, post, payload, brute-force, shell upload, and
destructive auxiliary modules are never executed.

An optional Flask app exposes:

- `POST /api/security/metasploit-risk`
- `GET /api/security/metasploit-modules/search?tech=wordpress`

## Supabase Read-Only Checks

By default the scanner emits an RLS/storage checklist only. To run read-only Supabase checks in an authorized environment:

```powershell
$env:SECURITY_SCANNER_ALLOW_SUPABASE_READONLY="true"
$env:SECURITY_SCANNER_SUPABASE_URL="https://project.supabase.co"
$env:SECURITY_SCANNER_SUPABASE_ANON_KEY="..."
python -m security_scanner --code-path .
```

Set `SECURITY_SCANNER_SUPABASE_SERVICE_ROLE_KEY` only in a secure owned environment if you want bucket public/private status reviewed. Full keys are never printed.

## Lab Mode

`--lab-mode` is a report marker for isolated owned lab validation planning. The scanner still does not execute exploit payloads:

```powershell
python -m security_scanner --lab-mode --code-path . --reports-dir reports\security-lab
```

## Outputs

- `security-report.json`
- `security-report.md`
- `attack-probability-matrix.csv`
- `remediation-checklist.md`

## CI

Use:

```powershell
python -m security_scanner --ci --code-path . --reports-dir reports\security
```

CI fails only for high-signal safe conditions: private/service_role frontend keys, hardcoded private credentials, `sendDefaultPii`, sensitive localStorage keys, determinable public access to sensitive routes, determinable missing auth on upload/download routes, or critical dependency CVEs with public exploit maturity.
