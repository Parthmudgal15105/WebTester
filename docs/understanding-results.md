# Understanding WebTester results

WebTester reports what it observed during an authorized scan. A clean report is
not proof that an application is secure, and a finding is not automatically
proof that exploitation is possible. Read the finding status, confidence,
scanner evidence, and coverage outcome together.

## Start with the result type

WebTester keeps different kinds of output separate:

- **Vulnerability findings** are observations supported by scanner-specific
  evidence. They are shown as confirmed, suspected, informational, or
  false-positive-suppressed.
- **Manual test plans** describe validation that still needs a person. They are
  not vulnerabilities and should not be counted as automatically tested.
- **Inventory** records endpoints and technology clues. A route name, product
  keyword, or version is context unless a scanner also stores the evidence its
  contract requires.
- **Scan errors** mean a scanner failed. They are operational failures, not
  vulnerabilities and not successful tests.
- **Skipped or blocked scanners** did not run because configuration,
  authentication, scope, safe-mode, or policy requirements were not met.

## Severity, confidence, and status

These fields answer different questions:

| Field | Meaning |
|---|---|
| Severity | The potential security impact if the condition is real. |
| Confidence | How strongly the stored evidence supports the observation. |
| Status | Whether the result is confirmed, suspected, informational, or suppressed as a false positive. |
| Verified | `true` only when the finding status is confirmed. |
| Manual verification required | Whether a person must complete the conclusion. |

Do not prioritize on severity alone. A high-severity suspected result with low
confidence needs validation before it should block a release. A confirmed,
high-confidence result includes stronger scanner-specific proof.

WebTester deliberately downgrades unsupported conclusions. For example, an HTTP
status code by itself cannot confirm a vulnerability, an SPA shell cannot prove
that a requested `.git` path exists, and an ordinary login page cannot prove an
authentication bypass.

## Read the evidence

Open a finding and review:

1. the scanner name and affected method/URL;
2. the response classification;
3. the scanner-specific evidence and bounded request/response samples;
4. the baseline comparison, when present;
5. why the scanner believes the condition exists;
6. false-positive notes and verification instructions;
7. remediation and CWE/OWASP/WSTG/ASVS mappings.

Response classifications include JSON API, HTML page, SPA fallback, soft 404,
login page, unauthorized, forbidden, redirect, static asset, file download, WAF
block, rate limit, server error, empty response, and unknown. Classification is
context for a scanner; it does not replace the scanner's confirmation evidence.

Stored evidence and reports are centrally redacted and response samples are
bounded. Even so, treat report files as security-sensitive project artifacts and
do not publish them without review.

## Coverage outcomes

The Coverage screen describes execution, not a universal security guarantee:

- **Tested**: the configured automated check completed.
- **Partially tested**: automation covered only part of the vulnerability
  condition.
- **Manual**: WebTester produced a manual validation plan.
- **Skipped**: prerequisites were not available.
- **Not configured**: the scanner needed endpoints, roles, browser support, or
  another explicit input.
- **Failed**: the scanner raised an operational error.
- **Not applicable**: the scanner contract determined that the target did not
  meet its applicability conditions.
- **Blocked by policy**: scope or safety policy prevented the request.

See [Scanner coverage](scanner-coverage.md) for category details and
[the full coverage audit](security-coverage-audit.md) for scanner-by-scanner
limitations.

## Repeated scans and fingerprints

The same logical finding receives a stable fingerprint based on normalized
finding identity rather than volatile evidence text. Use a previous JSON report
to label current findings as new or persistent and findings that disappeared as
fixed:

```powershell
webtester scan `
  --config .\config.yaml `
  --profile standard `
  --previous-report .\reports\previous\report.json `
  --reports-dir .\reports\current `
  --output all
```

You can also compare two versioned JSON reports without scanning:

```powershell
webtester diff `
  .\reports\previous\report.json `
  .\reports\current\report.json `
  --output .\reports\report-diff.json
```

The diff separates new, fixed, and persistent findings and reports changes in
severity, confidence, evidence, and scanner errors. A fixed label means the
finding was not present in the current result; confirm the same scope, profiles,
configuration, and scanner applicability before treating it as remediated.

## Safe verification

Evidence from an existing JSON report can be retested through the report
verifier:

```powershell
webtester verify `
  --report .\reports\report.json `
  --config .\config.yaml
```

Verification remains bounded by target scope, transport policy, response limits,
and the verifier's supported scanner families. An unsupported verification is an
observation or skip, not a successful vulnerability retest.

## CI policy

CI should fail only on the results your team intentionally selected. This
example fails on confirmed High or Critical findings:

```powershell
webtester scan `
  --config .\config.yaml `
  --mode ci `
  --fail-on "High confirmed" `
  --output json
```

Structured policy can additionally filter confidence, scanners, categories, and
new findings, and can use fingerprinted suppressions with a reason and expiry.
Manual plans, assumptions, and results marked ineligible for CI are not release
failures. Scanner errors are controlled separately by `fail_on_scan_errors`.

## Report files

CLI reports are written to `.\reports\` unless `--reports-dir` is supplied. The
GUI keeps each scan under
`$HOME\.webtester\scans\<scan-id>\reports\`. Available exports are HTML, JSON,
SARIF, JUnit XML, CSV, Markdown, and the JSON diff report.

