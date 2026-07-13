# P1 verification record

## Scanner preservation

- Registered scanners: 56 before and 56 after.
- Scanner implementation tree hash: unchanged from the P0 compatibility baseline.
- Passive, standard, aggressive, and full ordered profile hashes: unchanged.
- Scanner payloads, request methods, profile membership, active/checklist classification, and raw confirmation logic: no changes.
- Every scanner passes its contract plus deterministic vulnerable and safe fixtures.

## P1 behavior changes

- All invocations now cross the canonical `Scanner` adapter and `ScanEngine` execution boundary.
- The shared classifier adds explicit empty, WAF/block, download, rate-limit, and server-error types.
- Baseline response signatures are serializable and comparable.
- Finding and evidence fingerprints are stable across volatile response values.
- JSON reports emit schema `2.0.0` while accepting schema `1.x` for migration.
- Retest and diff distinguish new, fixed, persistent, evidence-changed, severity-changed, confidence-changed, and scanner-error changes.
- CI policy supports structured thresholds, filters, named rules, suppression expiry, new-only gates, and operational failures.

These are engine/report changes. No scanner-specific evidence gate was removed or weakened.

## Verification commands

| Check | Result |
|---|---|
| `python -m pytest -q` | 251 passed |
| P1 safety-critical coverage gate | 81% total, threshold 70% |
| `ruff check .` | Passed |
| P1/P0 core `mypy` target | Passed |
| All-scanner source/profile/behavior regression | Included in the 251 passing tests |
| `pip-audit -r requirements.txt` | No known vulnerabilities |
| `python -m build` | Wheel and source distribution built for version 2.2.0 |
