"""
Scanner: Reflected XSS Indicators

High severity requires executable evidence: unescaped HTML/script/event-handler
context or optional Playwright-observed execution. Plain reflection in JSON,
URL-encoded form, or HTML-escaped text is only suspected at most.
"""

import html
import json
import re
from urllib.parse import quote_plus, urlencode

from bs4 import BeautifulSoup

from core.finding import Finding
from core.response_classifier import ResponseType, classify_response
from core.scanner_registry import scanner_metadata


SCANNER_METADATA = scanner_metadata("xss")

PAYLOADS = [
    "<script>alert('scanner_xss_marker')</script>",
    "<img src=x onerror=alert('scanner_xss_marker')>",
    "\"><svg onload=alert('scanner_xss_marker')>",
    "<body onload=alert('scanner_xss_marker')>",
]


def scan_xss_reflection(client, base_url, pages, playwright_enabled=False):
    findings = []

    for page in pages:
        page_finding_created = False
        for payload in PAYLOADS:
            query = urlencode({"q": payload, "search": payload})
            url = f"{base_url.rstrip('/')}{page}?{query}"
            res = client.request("GET", url)
            if not res:
                continue

            classification = classify_response(res)
            if classification["type"] in {ResponseType.SPA_FALLBACK, ResponseType.SOFT_404, ResponseType.STATIC_ASSET}:
                continue

            browser_result = (
                _playwright_checks(url)
                if playwright_enabled
                else {"executed": False, "marker_in_dom": False, "token_readable": False, "csp_blocked": False}
            )
            executed = browser_result["executed"]
            context = _reflection_context(res, payload)

            if executed:
                findings.append(
                    Finding(
                        title=f"Reflected XSS confirmed on {page}",
                        severity="High",
                        category="XSS",
                        description="Playwright observed payload execution in a browser context.",
                        evidence=f"Payload: {payload}\nContext: {context}\nBrowser result: {browser_result}",
                        recommendation="Contextually encode all output, sanitize HTML, and enforce a strict CSP.",
                        url=url,
                        confidence="High",
                        status="confirmed",
                        response_type=classification["type"],
                        false_positive_risk="Low",
                        cwe_id="CWE-79",
                        owasp_category="A03:2021 Injection",
                        verification_steps=[f"Open in a test browser and watch for scanner_xss_marker dialog: {url}"],
                    )
                )
                page_finding_created = True
                break

            if context in {"raw_html", "executable_html"}:
                findings.append(
                    Finding(
                        title=f"Potential reflected XSS on {page}",
                        severity="Medium",
                        category="XSS",
                        description="Payload was reflected into HTML, but browser execution was not confirmed.",
                        evidence=f"Payload: {payload}\nContext: {context}\nBrowser result: {browser_result}",
                        recommendation="Enable Playwright verification, confirm browser execution, and apply contextual output encoding.",
                        url=url,
                        confidence="Medium",
                        status="suspected",
                        response_type=classification["type"],
                        manual_verification_required=True,
                        false_positive_risk="Medium",
                        cwe_id="CWE-79",
                        owasp_category="A03:2021 Injection",
                    )
                )
                page_finding_created = True
                break

        if page_finding_created:
            continue

        base_res = client.request("GET", f"{base_url.rstrip('/')}{page}")
        if base_res and base_res.status_code == 200 and "text/html" in base_res.headers.get("Content-Type", ""):
            risky_functions = ["eval(", "innerHTML", "document.write(", "Function(", "document.open("]
            found = [f for f in risky_functions if f in base_res.text]
            if found:
                findings.append(
                    Finding(
                        title=f"Risky JS functions found on {page}",
                        severity="Low",
                        category="XSS",
                        description=f"Found potentially dangerous JavaScript functions in source: {found}",
                        evidence=f"Functions: {found}",
                        recommendation="Avoid eval, unsafe innerHTML, and document.write for untrusted data.",
                        url=f"{base_url.rstrip('/')}{page}",
                        confidence="Medium",
                        status="informational",
                        response_type="html_page",
                        false_positive_risk="Medium",
                        cwe_id="CWE-79",
                    )
                )

    return findings


def _reflection_context(response, payload):
    body = response.text or ""
    content_type = response.headers.get("Content-Type", "").lower()

    if payload not in body:
        return "not_reflected"

    if "application/json" in content_type:
        try:
            json.loads(body)
            return "json_string"
        except ValueError:
            pass

    if quote_plus(payload) in body or html.escape(payload) in body:
        return "escaped"

    if _script_safe_escaped(payload, body):
        return "escaped"

    if "text/html" not in content_type and "<html" not in body[:500].lower():
        return "raw_non_html"

    if _has_executable_payload_dom(body):
        return "executable_html"

    return "raw_html"


def _script_safe_escaped(payload, body):
    escaped_variants = {
        payload.replace("<", "\\u003c").replace(">", "\\u003e"),
        payload.replace("<", "\\x3c").replace(">", "\\x3e"),
        payload.replace("/", "\\/"),
    }
    return any(variant in body for variant in escaped_variants)


def _has_executable_payload_dom(body):
    soup = BeautifulSoup(body, "html.parser")
    for script in soup.find_all("script"):
        if "scanner_xss_marker" in script.get_text():
            return True

    for tag in soup.find_all(True):
        for attr, value in tag.attrs.items():
            if attr.lower().startswith("on") and "scanner_xss_marker" in str(value):
                return True

    executable_regexes = [
        r"<script[^>]*>\s*alert\('scanner_xss_marker'\)",
        r"<svg[^>]+onload\s*=\s*['\"]?alert\('scanner_xss_marker'\)",
        r"<img[^>]+onerror\s*=\s*['\"]?alert\('scanner_xss_marker'\)",
    ]
    return any(re.search(pattern, body, flags=re.I) for pattern in executable_regexes)


def _playwright_checks(url):
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return {"executed": False, "marker_in_dom": False, "token_readable": False, "csp_blocked": False}

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_page()
            execution = {"dialog": False, "console_security": False}

            def on_dialog(dialog):
                if "scanner_xss_marker" in dialog.message:
                    execution["dialog"] = True
                dialog.dismiss()

            def on_console(msg):
                if "content security policy" in msg.text.lower():
                    execution["console_security"] = True

            page.on("dialog", on_dialog)
            page.on("console", on_console)
            page.goto(url, wait_until="networkidle", timeout=10000)
            marker_in_dom = page.locator("script,svg,img").evaluate_all(
                "(els) => els.some((el) => (el.outerHTML || '').includes('scanner_xss_marker'))"
            )
            token_readable = page.evaluate(
                "() => Object.keys(localStorage).concat(Object.keys(sessionStorage)).some((k) => /token|jwt|session/i.test(k))"
            )
            browser.close()
            return {
                "executed": bool(execution["dialog"]),
                "marker_in_dom": bool(marker_in_dom),
                "token_readable": bool(token_readable),
                "csp_blocked": bool(execution["console_security"]),
            }
    except Exception:
        return {"executed": False, "marker_in_dom": False, "token_readable": False, "csp_blocked": False}
