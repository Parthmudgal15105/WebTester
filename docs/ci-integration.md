# CI integration

Use `--ci` to make policy failure determine the process exit code. Policy is evaluated only after evidence finalization and retest state assignment.

```yaml
policy:
  minimum_severity: High
  statuses: [confirmed]
  minimum_confidence: Medium
  scanners: [auth, idor]
  exclude_categories: [informational]
  new_findings_only: true
  fail_on_scan_errors: true
  suppressions:
    - fingerprint: wtf1_0123456789abcdef01234567
      reason: Approved temporary exception
      expires: 2026-09-30
```

The compatible CLI shortcut `--fail-on "High confirmed"` remains available. If no structured config policy or CLI gate is supplied, CI defaults to confirmed High/Critical findings.

Named rules may override thresholds or filters for different scanner/category groups. Suppressions can select a stable fingerprint, scanner, category, or title. A suppression requires a reason; an ISO date is optional. Once expired, it is reported under `expired_suppressions` and stops suppressing.

`new_findings_only` requires `--previous-report` for useful results. Retest metadata labels findings `new` or `still_present`; fixed identities are listed separately. `fail_on_scan_errors` turns scanner execution failures into operational policy violations without mislabeling them as vulnerabilities.

Recommended pull-request flow:

```bash
webtester scan --config config.yaml --ci --previous-report reports/base.json --output json
webtester diff reports/base.json reports/report.json --output reports/diff.json
```
