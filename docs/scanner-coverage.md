# Scanner coverage

WebTester reports coverage honestly: an automated request is not the same as a
complete vulnerability test. Coverage depends on the selected profile, target
technology, supplied endpoints, authentication roles, safe-mode policy, and
whether state-changing requests were explicitly authorized.

## Inspect the current registry

List the installed scanners and their profile membership before choosing a
profile:

```powershell
webtester --list-scanners
```

Run a narrow, reviewable selection when you need a specific check:

```powershell
webtester scan `
  --config .\config.yaml `
  --scanners headers,cookies,cors `
  --output all
```

Scanner selection does not override scope, authentication-host, request-method,
private-address, redirect, response-size, deadline, or request-budget policy.

## What the coverage states mean

| State | Meaning |
|---|---|
| Automatically tested | The scanner performed its configured detector and completed. |
| Partially tested | The automated evidence covers only part of the security conclusion. |
| Requires configuration | The check needs endpoints, parameters, auth profiles, disposable data, or another explicit input. |
| Manual validation required | WebTester can guide the test but does not automate the conclusion. |
| Not applicable | The scanner contract determined the check did not apply. |
| Skipped | A required runtime capability or prerequisite was absent. |
| Blocked by policy | Scope or safety policy prevented the request. |
| Scanner failed | The scanner raised an operational error; no successful test is claimed. |

A scanner that completes without a finding means only that its configured
fixtures and request paths did not produce its evidence signature. It does not
prove the entire category is secure.

## Detector classes

The registry contains several kinds of scanner. The UI and reports must keep
their outputs distinct.

- **Real passive detectors** inspect already-fetched content or local configured
  code. Examples include headers, cookies, CSP, clickjacking headers, and mixed
  content.
- **Real active detectors** send bounded security probes. Examples include
  exposed-file signatures, backup signatures, source maps, open redirects, CRLF,
  and directory traversal.
- **Authenticated detectors** compare or inspect configured user contexts.
  Authorization response diff, authorization matrix, session lifecycle, and
  CSRF checks need verified test profiles or explicit endpoints.
- **State-changing detectors** may use POST, PUT, PATCH, DELETE, uploads, or
  repeated requests. They remain blocked unless the required authorization and
  endpoint policy is satisfied.
- **Inventory-only scanners** collect routes, DNS names, capabilities, or API
  surface. Inventory is not a vulnerability.
- **Manual test-plan generators** describe human tests for areas such as
  business logic, race conditions, and SSRF. A plan is not an automated result.
- **Technology-specific fingerprints** identify product markers and sometimes
  affected version ranges. They do not execute CVEs or prove exploitability.

The authoritative scanner-by-scanner classification, including every current
limitation, is in [Security coverage audit](security-coverage-audit.md).

## Profile expectations

- `passive` favors low-impact observation, although some registered passive
  members still perform bounded path or OPTIONS requests. Review the registry
  rather than assuming that the profile sends no additional requests.
- `standard` is the normal evidence-driven application assessment profile.
- `aggressive` enables more active scanners and requires
  `--i-have-permission`.
- `full` selects the broadest registered profile and also requires explicit
  authorization. State-changing requests still require their separate flag and
  policy prerequisites.

Example Full Safe run:

```powershell
webtester scan `
  --config .\config.yaml `
  --profile full `
  --i-have-permission `
  --output all
```

Example state-changing Full Authorized run for disposable test workflows:

```powershell
webtester scan `
  --config .\config.yaml `
  --profile full `
  --i-have-permission `
  --allow-state-changing-requests `
  --output all
```

The second command grants a capability; the configured scope, endpoint
allowlists, scanner contracts, request policy, and safety exclusions still
decide whether an individual request may run.

## Important partial and manual areas

These results require careful interpretation:

- OPTIONS output shows advertised methods, not successful unauthorized use.
- An XSS reflection is partial unless the optional browser proof confirms the
  execution marker.
- Rate-limit sampling is bounded and cannot establish availability under load.
- File-upload acceptance does not prove public retrieval, execution, cross-user
  access, or cleanup.
- Mass-assignment reflection does not prove unauthorized durable persistence.
- Product/version matches indicate possible applicability, not CVE execution.
- GraphQL introspection, source maps, API documentation, login pages, and product
  interfaces may be intentional exposure decisions.
- Equal responses across roles are differential evidence, not by themselves a
  confirmed authorization bypass.
- Business logic, race conditions, SSRF workflows, and most AI security checks
  remain manual or partial.

WebTester does not add brute force, credential guessing, destructive exploit
execution, denial-of-service behavior, stealth, persistence, web shells, or real
payment transactions to close these gaps.

## Configuration changes coverage

For meaningful authenticated and API coverage, configure only the inputs you are
authorized to use:

1. target and explicit `allowed_hosts`;
2. separate `allowed_auth_domains` for credential forwarding;
3. API imports and endpoint allowlists;
4. verified anonymous, user, second-user, and admin profiles as applicable;
5. an authorization matrix with expected outcomes;
6. disposable object IDs and state-changing endpoint allowlists where required;
7. cleanup requirements for every state-changing workflow;
8. the optional browser dependency only when browser XSS proof is needed.

Validate before scanning:

```powershell
webtester scan `
  --config .\config.yaml `
  --check-config
```

For setup examples, see [Authenticated scanning](authenticated-scanning.md),
[API scanning](api-scanning.md), [Browser verification](browser-crawling.md),
and [Full authorized scans](full-authorized-scan.md).

