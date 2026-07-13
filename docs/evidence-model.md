# Evidence and identity model

## Shared response classification

The classifier assigns one response type from redirects, rate limits, server errors, empty responses, WAF/block pages, file downloads, static assets, JSON, HTML, SPA fallback, soft 404, API error, auth error, or unknown. It also records bounded signatures such as status, content type, length, body hash, normalized-body hash, title, JSON keys, redirect location, and common security markers.

Classification is a shared false-positive signal. It does not replace scanner-specific confirmation. A finding supported by body signatures, parsed fields, reflection, version applicability, header evidence, authorization differential, or equivalent scanner evidence remains reportable.

## Baseline fingerprints

The homepage, a missing frontend path, and a missing API path are classified once and stored as serializable baseline fingerprints in the scan context. Normalized-body hashes and similarity comparisons allow scanners and post-processing to recognize SPA shells, soft-404 pages, and repeated infrastructure responses without retaining raw baseline bodies in reports.

## Finding fingerprints

Schema 2 reports use fingerprint version `1`, prefixed `wtf1_`. Identity is derived from scanner ID, category, CWE, normalized location, rule ID, and semantic title. URL query values, UUIDs, long hexadecimal IDs, timestamps, and numeric path-record IDs are normalized. Evidence is hashed separately.

This separation gives retest and diff four useful outcomes:

- new or fixed identity;
- persistent identity with unchanged evidence;
- persistent identity with changed evidence;
- persistent identity with severity or confidence changes.

Legacy schema 1 reports are matched through their original fingerprint algorithm during migration.

## Report schema

JSON output declares top-level `schema_version: 2.0.0`. Readers reject unsupported major versions and malformed finding collections. Schema 1.x input remains supported for retest, verification, and diff; new reports are always emitted as schema 2.
