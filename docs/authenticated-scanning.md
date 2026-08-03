# Authenticated scanning

Authenticated scans use disposable test accounts and attach credentials only to explicitly allowlisted hosts. WebTester does not discover, guess, or brute-force credentials.

## Choose a credential workflow

For a single Simple-mode session, set one complete Authorization value or cookie before starting the GUI:

```powershell
$secureToken = Read-Host "Disposable test-account token" -AsSecureString
$token = [Net.NetworkCredential]::new("", $secureToken).Password
$env:WEBTESTER_AUTH_HEADER = "Bearer $token"
Remove-Variable token, secureToken
webtester ui
```

Or:

```powershell
$secureCookie = Read-Host "Disposable test-account cookie string" -AsSecureString
$env:WEBTESTER_COOKIE = [Net.NetworkCredential]::new("", $secureCookie).Password
Remove-Variable secureCookie
webtester ui
```

For named CLI/Advanced-mode profiles, reference environment variables from the
local configuration. This avoids placing a credential in shell history or the
process command line. Do not commit `.env`, paste credentials into URLs, or
store literal credentials in YAML.

## Configure host boundaries

```yaml
target:
  frontend_url: "https://app.authorized.example"
  api_base_url: "https://api.authorized.example"
  allowed_hosts:
    - "app.authorized.example"
    - "api.authorized.example"
  allowed_auth_domains:
    - "api.authorized.example"
```

`allowed_hosts` controls where requests may go. `allowed_auth_domains` must be a subset and controls where credentials may be attached. Authentication is stripped before any redirect to another host, even if that destination is otherwise public.

## Configure a profile and verification endpoint

```yaml
auth:
  enabled: true
  profile: "normal_user_1"
  verify_endpoint: "/api/me"
  expected_status: 200
  expected_json_fields: ["id"]

auth_profiles:
  anonymous: {headers: {}, cookies: {}}
  normal_user_1:
    headers:
      Authorization: "${WEBTESTER_NORMAL_USER_1_AUTH_HEADER}"
    cookies: {}
```

The verification endpoint should be read-only, stable, same-host, and clearly distinguish a valid test session from a public login page. An anonymous HTTP 200 login shell does not count as verified authentication.

Validate before the scan:

```powershell
webtester scan --config .\config.yaml --check-config
webtester scan --config .\config.yaml --check-auth
```

If verification fails, authenticated scanning is disabled for that session and the failure is operational—not a vulnerability.

## Role-based testing

Configure separate test identities for `normal_user_1`, `normal_user_2`, and `admin_user`. Each profile gets an isolated HTTP client.

```powershell
$secureUserOne = Read-Host "Normal user 1 token" -AsSecureString
$secureUserTwo = Read-Host "Normal user 2 token" -AsSecureString
$secureAdmin = Read-Host "Test administrator token" -AsSecureString
$env:WEBTESTER_NORMAL_USER_1_AUTH_HEADER = "Bearer $([Net.NetworkCredential]::new('', $secureUserOne).Password)"
$env:WEBTESTER_NORMAL_USER_2_AUTH_HEADER = "Bearer $([Net.NetworkCredential]::new('', $secureUserTwo).Password)"
$env:WEBTESTER_ADMIN_AUTH_HEADER = "Bearer $([Net.NetworkCredential]::new('', $secureAdmin).Password)"
Remove-Variable secureUserOne, secureUserTwo, secureAdmin
```

Then configure bounded authorization endpoints:

```yaml
authorization_matrix:
  enabled: true
  variables:
    project_id: "disposable-project-123"
  endpoints:
    - path: "/api/projects/{project_id}"
      method: GET
      expected:
        anonymous: [401, 403]
        normal_user_1: [200]
        normal_user_2: [403, 404]
        admin_user: [200]
```

Only use IDs for test objects you control. WebTester does not enumerate object IDs. Authorization conclusions use response classification, normalized structure, configured expectations, and scanner-specific evidence—not HTTP status alone.

## GUI workflow

In Advanced mode:

1. Put every request host in **Allowed hosts**.
2. Put only credential-receiving hosts in **Authentication domains**.
3. Enable authenticated scanning.
4. Enter environment variable names, never values.
5. Configure `/api/me` or another read-only verification path.
6. Add approved endpoint paths and disposable IDs before enabling the matrix.
7. Confirm the authentication hosts on scope review.

After testing, revoke test sessions and remove local credentials:

```powershell
Remove-Item Env:WEBTESTER_AUTH_HEADER -ErrorAction SilentlyContinue
Remove-Item Env:WEBTESTER_COOKIE -ErrorAction SilentlyContinue
Remove-Item Env:WEBTESTER_NORMAL_USER_1_AUTH_HEADER -ErrorAction SilentlyContinue
Remove-Item Env:WEBTESTER_NORMAL_USER_2_AUTH_HEADER -ErrorAction SilentlyContinue
Remove-Item Env:WEBTESTER_ADMIN_AUTH_HEADER -ErrorAction SilentlyContinue
```

## Common failure states

- **Unresolved environment placeholder:** the referenced variable is absent.
- **API host outside allowed hosts:** add it only if authorization covers it.
- **Authentication domain missing:** required only when authentication is enabled.
- **Verification returned a login page:** use the real API host and read-only identity endpoint.
- **Profile skipped:** credential verification did not pass; do not treat its authorization coverage as completed.
