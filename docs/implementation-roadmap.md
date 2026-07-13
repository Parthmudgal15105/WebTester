# Implementation roadmap

## P0: trustworthy and safe foundation

- Make `main.py`, `webtester`, and `python -m security_scanner` enter one scan pipeline.
- Disable modeled/application assumptions by default; load generic hypotheses only from an explicit assumptions file.
- Remove committed real targets and ignore local configuration, secrets, reports, evidence, caches, and databases.
- Add strict configuration validation before any network request.
- Replace `SafeHttpClient` with the canonical transport.
- Enforce URL, host, DNS/IP, redirect, credential, method, response-size, timeout, deadline, concurrency, and request-budget policies.
- Prevent status-only confirmed findings.
- Record `scan_errors`, warnings, skipped scanners, and blocked requests separately from findings.
- Add deterministic local integration fixtures covering true positives and false-positive suppression.
- Preserve all registered scanner implementations and profile membership with contract and vulnerable/safe regression fixtures.
- Add package metadata, a console command, separated dependencies, linting, formatting, typing, coverage, build checks, and CI jobs.

## P1: canonical scan and report lifecycle (completed)

- Execute every selected scanner through the canonical `ScanEngine` and a typed `Scanner`/`FunctionScannerAdapter` boundary.
- Preserve all 56 scanner implementations and profile memberships behind explicit contracts.
- Use one shared response classifier, including downloads, WAF/block pages, rate limits, server errors, redirects, static assets, and empty bodies.
- Store serializable baseline response fingerprints and stable finding/evidence fingerprints.
- Version JSON reports as schema `2.0.0`, with legacy `1.x` input compatibility.
- Add safe `verify` and deterministic `diff` commands with new, fixed, persistent, evidence-change, severity-change, confidence-change, and scanner-error tracking.
- Add configurable CI policy thresholds, filters, named rules, expiring suppressions, new-findings-only behavior, and optional scanner-error failure.

## P2: development workflows

- Complete OpenAPI-assisted safe GET/HEAD/OPTIONS planning.
- Add normalized authenticated role matrices and expected-access policies.
- Move remaining scanner argument construction from `main.py` into declarative adapter bindings.
- Move CLI parser construction into `security_scanner.cli` and keep `main.py` as a thin composition root.
- Complete HTML sectioning for policy suppressions and operational deltas.
- Track optional authenticated Playwright navigation, richer SARIF lifecycle integration, SQLite scan history, and scanner plugin distribution in `docs/p2-roadmap.md`.

## P3: maintainability and documentation

- Add scanner contract tests for every registered scanner.
- Add `docs/architecture.md`, `docs/scanner-authoring.md`, `docs/evidence-model.md`, `docs/safety-model.md`, and `docs/ci-integration.md` as the corresponding features stabilize.
- Rewrite the README around authorized workflows and the five-minute deterministic demo.
- Remove deprecated adapters after a documented compatibility window.
