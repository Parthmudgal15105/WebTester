# Browser verification and crawling

WebTester currently provides an optional, narrow Playwright proof path for reflected XSS indicators. It does not yet provide general authenticated navigation or a full SPA crawler.

## Current capability

When enabled for the `xss` scanner, WebTester starts a headless Chromium page for the scanner-generated URL and checks whether its harmless marker appears or executes. It also records whether browser console output indicates Content Security Policy blocking and whether token-like storage keys are readable. It does not report storage values.

This is browser verification of scanner evidence, not broad crawling.

## Install Playwright locally

Playwright is not part of the default or `web` dependency extra. Install it only when this browser proof is required:

```powershell
python -m pip install playwright
python -m playwright install chromium
```

Confirm the dependency:

```powershell
python -c "import playwright; print('Playwright available')"
```

## Enable it in the GUI

1. Open **New scan → Advanced**.
2. Select an aggressive or full profile.
3. Enable **Playwright XSS browser verification**.
4. If overriding scanners, include `xss`.
5. Review the target scope and methods.
6. Confirm written authorization.

The option remains disabled when Playwright is unavailable. Simple mode does not enable browser automation.

## Enable it through configuration

```yaml
scanner:
  xss_playwright: true
```

Then run an authorized aggressive/full scan:

```powershell
webtester scan `
  --config .\config.yaml `
  --profile full `
  --i-have-permission `
  --scanners xss
```

Browser verification does not bypass the XSS scanner’s aggressive permission gate.

## Not implemented

The following remain roadmap work:

- authenticated browser login and navigation;
- isolated browser contexts for anonymous, user, second-user, and admin roles;
- importing browser storage state;
- a general SPA route crawler;
- canonical browser enforcement for every redirect and subresource;
- screenshot or trace evidence pipelines;
- download, popup, service-worker, and cross-host navigation policy controls;
- GUI configuration for authenticated browser workflows.

Do not treat an unavailable browser as a failed XSS test. Reflection analysis may still run, but browser-execution coverage is partial or not configured.

## Safety guidance

- Use a test environment and disposable session.
- Keep the target and API hosts explicitly scoped.
- Do not paste credentials into URLs or page fields for WebTester automation.
- Do not enable browser verification on third-party login, payment, analytics, or CDN hosts.
- Review scanner errors when Chromium cannot launch or navigation times out.

## Troubleshoot Playwright

```powershell
python -m playwright install chromium
python -c "from playwright.sync_api import sync_playwright; print('Browser module loaded')"
```

If the GUI still says unavailable, stop and restart `webtester ui` after installation. See [Troubleshooting](troubleshooting.md) for additional checks.

