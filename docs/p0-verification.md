# P0 verification record

Date: 2026-07-13  
Environment: Windows, Python 3.11.6

## Before implementation

| Command/check | Result |
|---|---|
| `python -m pytest -q` | Passed: 148 tests in 1.76 seconds |
| Package build | Not available: no `pyproject.toml` |
| Ruff, mypy, coverage, dependency audit | Not configured; development tools were not declared |
| `python -m security_scanner` | Separate app-specific execution path with assumptions enabled by default |
| Dependency reproducibility | Failed design check: unbounded runtime and test dependencies were mixed in `requirements.txt` |

## After implementation

| Command/check | Result |
|---|---|
| `python -m pytest -q` | Passed: 235 tests in 5.70 seconds |
| Safety-critical coverage command | Passed: 80.19%, above the 70% CI gate |
| `ruff check .` | Passed |
| P0 core `ruff format --check` | Passed |
| P0 core `mypy` | Passed with no issues in five source files |
| `pip-audit -r requirements.txt` | Passed: no known vulnerabilities after raising Requests, PyJWT, and python-dotenv to fixed versions |
| `python -m build` | Passed: source distribution and wheel created |
| `python -m compileall -q ...` | Passed |
| `git diff --check` | Passed |
| Canonical static self-analysis | Passed with zero network requests and zero scanner errors |
| `webtester --list-scanners` and `python -m security_scanner --list-scanners` | Both enter the canonical CLI |
| Legacy `--mode metadata-only` mapper command | Passed; report states `metasploit_execution: disabled` |

The host Python installation's global `pip check` reports an unrelated pre-existing `mediapipe`/`protobuf` conflict. WebTester's pinned runtime audit and isolated package build pass; the CI workflow installs WebTester in a clean GitHub runner.

## Scanner compatibility

- Registered scanners: 56 before, 56 after.
- Scanner source-tree hash: unchanged.
- Passive, standard, aggressive, and full ordered profile hashes: unchanged.
- All 56 scanners execute against deterministic safe and vulnerable fixtures.
- All declared state-changing scanner methods reach the canonical transport when explicitly authorized and are blocked without an enabled scanner contract.
- No active scanner was converted into a checklist.

See `docs/scanner-compatibility.md` for every boundary-level behavior change.
