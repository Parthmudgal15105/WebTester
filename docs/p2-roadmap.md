# P2 feature status and issue-ready roadmap

This document distinguishes completed import support from optional capabilities that are not yet implemented. The open entries are written so they can be copied into GitHub issues without implying that the capability already exists.

## Completed in the current architecture

### HAR import

Status: complete for read-only endpoint inventory.

Acceptance criteria met:

- imports HTTP method, path, query parameter names, authentication presence, and request metadata;
- never sends requests during import;
- removes query values so HAR tokens and signatures cannot enter scan paths or reports;
- deduplicates endpoints deterministically;
- has local regression tests with no public network dependency.

### Postman collection import

Status: complete for read-only endpoint inventory.

Acceptance criteria met:

- walks nested collection folders;
- imports supported methods, paths, query names, auth presence, and tags;
- never sends requests during import;
- strips collection query values and excludes request bodies from report serialization;
- has local regression tests with no public network dependency.

## Open issue P2-01: optional authenticated Playwright navigation

Problem: the XSS scanner has optional unauthenticated browser verification, but WebTester has no canonical authenticated navigation service.

Current GUI status: Advanced mode truthfully exposes the existing isolated XSS
browser-verification switch when Playwright is installed. It does not call that
capability an authenticated crawl; the navigation service below remains open.

Acceptance criteria:

- package Playwright behind a `browser` optional dependency extra;
- create browser contexts per auth profile without sharing cookies or storage state;
- attach credentials only to allowlisted hosts and clear them before every cross-host navigation;
- enforce the canonical scope, private-address, redirect, deadline, and navigation-budget policies;
- disable downloads, popups, service workers, and persistent browser profiles by default;
- redact screenshots, traces, console output, request headers, cookies, signed URLs, and page storage before reporting;
- record browser skips and failures as operational results, never vulnerabilities;
- add deterministic local login, same-host navigation, cross-host redirect, and credential-isolation tests.

## Open issue P2-02: richer SARIF integration

Problem: current output is valid SARIF 2.1.0 with rules, results, locations, and redacted scan metadata, but lacks deeper code-scanning lifecycle integration.

Acceptance criteria:

- publish stable WebTester rule IDs independent of finding titles;
- include stable finding fingerprints under SARIF `partialFingerprints`;
- add CWE/OWASP taxonomies and GitHub-compatible `security-severity` properties;
- represent suppressed findings with SARIF suppressions and preserve suppression justification;
- set invocation success from scanner execution failures instead of always reporting success;
- use source-code regions for static findings and web URIs only for remote findings;
- add automation IDs for target/profile partitions without exposing target secrets;
- validate generated output against the SARIF 2.1.0 schema in tests.

## Open issue P2-03: complete SQLite scan-history lifecycle

Status: SQLite schema v2 supports optional UI job history, bounded redacted
events, typed scanner outcomes/runtime counters, report paths, foreign keys,
WAL readers, interrupted-job recovery, stored canonical export links, and
read-only stable-fingerprint diff. A normal CLI scan still creates no database.
Retention, corruption recovery, migration fixtures, and richer persisted
finding indexes remain open.

Acceptance criteria:

- preserve the current property that normal CLI scans create no database;
- extend schema v1 with stable finding fingerprints and report schema identity;
- never store raw tokens, cookies, authorization headers, signed query values, request bodies, or full response bodies;
- use migrations, foreign keys, transactions, retention controls, and safe concurrent-reader behavior;
- preserve current listing, versioned report export, and two-scan diff behavior;
- keep the default database outside the repository and ignore any configured
  in-repository history databases;
- add migration, retention, corruption, concurrent-access, and secret-redaction tests.

## Open issue P2-04: scanner plugin distribution mechanism

Problem: scanner contracts are internal; third-party packages cannot register scanners through a supported distribution interface.

Acceptance criteria:

- use a versioned Python entry-point group such as `webtester.scanners`;
- require the existing scanner protocol and complete metadata contract;
- reject duplicate IDs, unsupported contract versions, undeclared methods, and invalid profiles before scanning;
- force plugin HTTP activity through the canonical transport and scanner request context;
- prevent plugins from enabling private targets, credentials, state-changing methods, or larger budgets on their own;
- report plugin load failures separately from security findings;
- provide a minimal example package and compatibility test kit;
- document that installed plugins execute local Python code and must be trusted by the operator.

## Deferred architecture cleanup

Moving remaining CLI composition and scanner argument binding out of `main.py` remains desirable, but it is separate from the four optional capabilities above. It should be done incrementally behind the scanner behavior snapshot.
