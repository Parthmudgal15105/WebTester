# P2 acceptance verification

## Architecture problems found

- HAR import retained raw query values in imported paths, allowing tokens or signatures to flow into later scan URLs.
- Report exporters did not apply one uniform URL/metadata redaction boundary; JSON finding metadata, HTML/SARIF/CSV URLs, and discovered-target structures could retain query values.
- A literal private or metadata IP was validated only through resolver output, so a custom or compromised resolver could misrepresent the literal address.
- Partially populated structured HTTP evidence could raise `KeyError` during finding finalization.
- HAR/Postman behavior had no dedicated deterministic tests.
- Repository-wide formatting and full-package core typing were not enforced by CI.

## Implemented

- HAR and Postman read-only import tests, including nested metadata, auth detection, and secret query-value removal.
- Literal-IP validation before DNS resolution.
- Uniform query-value, signed-URL, credential, cookie, PII-field, and structured-metadata redaction across report exporters.
- Safe merging of partial HTTP evidence with required default fields.
- Acceptance tests for default configuration, default assumptions, login-page suppression, redirects, credential isolation, scanner errors, report redaction, fingerprints, fixed findings, and new-only CI policy.
- Repository-wide formatting and `mypy core` CI gates.
- Issue-ready acceptance criteria for optional authenticated Playwright navigation, richer SARIF, SQLite history, and plugin distribution in `docs/p2-roadmap.md`.

## Compatibility

- All 56 scanners remain registered with unchanged profile membership and deterministic safe/vulnerable behavior.
- Scanner files were mechanically formatted to satisfy the required repository-wide formatter gate.
- `scanners.auth` and `scanners.exposed_files` received typing-only annotations/variable renames; payloads, methods, finding conditions, and confirmation logic did not change.
- HAR/Postman imported query values are intentionally replaced with empty/redacted values; parameter names remain available.

## Executed results

| Command | Result |
|---|---|
| `python -m pytest -q` | 259 passed |
| `python -m ruff check .` | All checks passed |
| `python -m ruff format --check .` | 135 files already formatted |
| `python -m mypy core` | Success, no issues in 30 source files |
| `python -m build` | Built `webtester_security-2.2.0` wheel and source distribution |
| `pip install -e .` | Installed editable `webtester-security==2.2.0` |
| `webtester --help` | Exit 0 |
| `webtester scan --help` | Exit 0 |
| P2 acceptance demonstration | 11 passed |

The optional Playwright, SARIF lifecycle, SQLite, and plugin-distribution entries remain open and are not represented as implemented features.
