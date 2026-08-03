# API scanning

WebTester can assess a configured API directly or use OpenAPI, Postman, HAR, and simple Burp request exports as read-only endpoint inventory.

## Direct API scan

When the API host is the target:

```powershell
webtester scan `
  --target https://api.authorized.example `
  --profile standard `
  --i-have-permission `
  --output all
```

When a website and API use separate hosts, configure both explicitly:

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

The API host is rejected if it falls outside `allowed_hosts`. Authentication is rejected if its host falls outside `allowed_auth_domains`.

## Import OpenAPI

```powershell
webtester scan `
  --target https://api.authorized.example `
  --openapi .\openapi.json `
  --profile standard `
  --i-have-permission
```

`--openapi` is an alias for `--api-spec`.

## Import Postman or HAR

```powershell
webtester scan `
  --target https://api.authorized.example `
  --api-spec .\collection.postman_collection.json `
  --api-spec .\session.har `
  --profile standard `
  --i-have-permission
```

The GUI accepts up to five `.json`, `.yaml`, `.yml`, or `.har` files of 10 MB each per plan.

## What import does

Import preserves bounded inventory fields:

- host when explicitly available;
- HTTP method and path;
- parameter names without values;
- whether authentication was declared or observed;
- OpenAPI tags or Postman item names;
- the local source filename.

Import does not:

- send a request;
- make imported hosts authorized;
- replay HAR traffic;
- send stored request bodies;
- retain query values in reportable endpoints;
- bypass scanner method contracts or safe mode.

State-changing methods in a specification remain inventory until the operator separately enables and configures an appropriate scanner workflow.

## Review imported scope

In the GUI, imported hosts outside the target/API hosts appear under **Discovered but excluded**. Do not add analytics, payment processors, identity providers, CDNs, or other third-party hosts unless the authorization separately covers them.

For CLI configuration, preview resolved paths:

```powershell
webtester scan --config .\config.yaml --check-config
webtester endpoints --config .\config.yaml preview
```

## Configure safe endpoints

```yaml
api:
  endpoints:
    - "/api/me"
    - "/api/projects"

auth:
  protected_endpoints:
    - "/api/me"
```

Use path templates and disposable IDs where authorization checks need an object. Do not enumerate IDs or use unknown customer data.

## Response classification matters

An HTTP 200 may be JSON, a public HTML page, a login page, an SPA shell, a soft 404, a WAF response, or a redirect result. API/auth findings require appropriate response classification and scanner-specific evidence. Configure the real API base URL when a frontend route returns the SPA shell.

## Endpoint Inventory screen

The GUI displays endpoint source, method, parameters, response type, auth declaration, endpoint-specific scanner evidence, untested risks, first-party/external scope, and confidence. “Tested scanner” is shown only when the report stores endpoint-specific evidence; successful zero-finding scanner executions are not guessed onto every endpoint.

## Authenticated APIs

Use environment-backed test profiles and a read-only verification path:

```powershell
$secureToken = Read-Host "Disposable API test token" -AsSecureString
$token = [Net.NetworkCredential]::new("", $secureToken).Password
$env:WEBTESTER_NORMAL_USER_1_AUTH_HEADER = "Bearer $token"
Remove-Variable token, secureToken
webtester scan --config .\config.yaml --check-auth
```

See [Authenticated scanning](authenticated-scanning.md) for role isolation and credential rules.
