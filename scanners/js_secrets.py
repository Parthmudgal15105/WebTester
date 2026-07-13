"""
Scanner: JavaScript Bundle Secrets
Scans JS bundles for hardcoded API keys, secrets, JWTs, and private keys.

Patterns are designed to match both readable source code and minified/bundled
output where values may appear without surrounding quotes.
"""

import re
from bs4 import BeautifulSoup
from urllib.parse import urljoin
from core.finding import Finding
from core.scanner_registry import scanner_metadata


SCANNER_METADATA = scanner_metadata("js_secrets")


# Each pattern is written to match minified code (no quotes) AND readable code.
SECRET_PATTERNS = {
    "API Key": (
        r"(?i)(?:api[_\-]?key|apikey|REACT_APP_API_KEY|NEXT_PUBLIC_API_KEY|VITE_API_KEY)"
        r"""[\s"'`]*[:=][\s"'`]*([A-Za-z0-9_\-]{16,})"""
    ),
    "Secret/Client Secret": (
        r"(?i)(?:(?:client_|app_)?secret|client_id)"
        r"""[\s"'`]*[:=][\s"'`]*([A-Za-z0-9_\-]{16,})"""
    ),
    "Hardcoded JWT": r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
    "Private Key": r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----",
    "AWS Access Key": r"AKIA[0-9A-Z]{16}",
    "Google API Key": r"AIza[0-9A-Za-z\-_]{35}",
    "Stripe Key": r"(?:sk_live|pk_live|sk_test|pk_test)_[0-9a-zA-Z]{24,}",
    "Firebase API Key": (
        r"(?i)(?:firebase[A-Za-z]*|\"apiKey\")"
        r"""[\s"'`]*[:=][\s"'`]*([A-Za-z0-9_:\-\.]{20,})"""
    ),
    "Database URL": r"(?i)(?:mongodb|postgres|mysql|redis)://[^\s\"'<>]{10,}",
    "Basic Auth Header": r"(?i)(?:Authorization|authorization)[\s\"'`]*[:=][\s\"'`]*Basic\s+[A-Za-z0-9+/=]{10,}",
    "Razorpay Key": r"rzp_(?:live|test)_[A-Za-z0-9]{14,}",
    "SendGrid Key": r"SG\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}",
    "GitHub Token": r"gh[pousr]_[A-Za-z0-9]{36,}",
    "Generic Bearer Token": (
        r"(?i)(?:bearer_token|access_token|auth_token)"
        r"""[\s"'`]*[:=][\s"'`]*([A-Za-z0-9_\-\.]{20,})"""
    ),
}

DANGEROUS_SINKS = [
    ("eval(", "CWE-95"),
    ("document.write(", "CWE-79"),
    ("innerHTML", "CWE-79"),
    ("outerHTML", "CWE-79"),
    ("Function(", "CWE-95"),
    ('setTimeout("', "CWE-95"),
    ('setInterval("', "CWE-95"),
]


def scan_js_secrets(client, base_url):
    findings = []

    res = client.request("GET", base_url)
    if not res:
        return findings

    soup = BeautifulSoup(res.text, "html.parser")
    script_urls = []

    for script in soup.find_all("script"):
        src = script.get("src")
        if src:
            script_urls.append(urljoin(base_url, src))

    # Check inline scripts too
    inline_scripts = [s.string for s in soup.find_all("script") if s.string]

    for script_url in script_urls:
        js_res = client.request("GET", script_url)
        if not js_res or js_res.status_code != 200:
            continue
        _check_js_text(js_res.text, script_url, findings)

    for i, inline in enumerate(inline_scripts):
        _check_js_text(inline, f"{base_url} (inline script #{i + 1})", findings)

    return findings


def _check_js_text(js_text, source, findings):
    seen_patterns = set()

    for name, pattern in SECRET_PATTERNS.items():
        try:
            matches = re.findall(pattern, js_text)
        except re.error:
            continue

        if matches and name not in seen_patterns:
            seen_patterns.add(name)
            findings.append(
                Finding(
                    title=f"{name} found in JavaScript",
                    severity="High",
                    confidence="High",
                    status="confirmed",
                    category="Frontend Secrets",
                    description=(
                        f"A hardcoded {name} was found in publicly accessible JavaScript. "
                        "Anyone who visits the site can read this value from the browser."
                    ),
                    evidence=(
                        f"Pattern '{name}' matched in: {source}\n"
                        f"Match count: {len(matches)}\n"
                        "(Secret values are not stored in this report)"
                    ),
                    recommendation=(
                        "Move secrets to server-side environment variables. "
                        "Frontend JavaScript is publicly readable — never embed live credentials."
                    ),
                    url=source if source.startswith("http") else None,
                    cwe_id="CWE-798",
                    owasp_category="A07:2021 Identification and Authentication Failures",
                    false_positive_risk="Low",
                    manual_verification_required=False,
                )
            )

    for func, cwe in DANGEROUS_SINKS:
        if func in js_text:
            findings.append(
                Finding(
                    title=f"Dangerous JS function: {func.rstrip('(')}",
                    severity="Low",
                    confidence="Medium",
                    status="suspected",
                    category="Frontend Security",
                    description=f"Use of '{func}' can enable DOM-based XSS or code injection.",
                    evidence=f"Found '{func}' in: {source}",
                    recommendation=f"Avoid '{func}'. Use safe DOM APIs and sanitize all user input.",
                    url=source if source.startswith("http") else None,
                    cwe_id=cwe,
                    false_positive_risk="Medium",
                )
            )
