"""
Scanner: JavaScript Bundle Secrets
Scans JS bundles for hardcoded API keys, secrets, JWTs, and private keys.
"""

import re
from bs4 import BeautifulSoup
from urllib.parse import urljoin
from core.finding import Finding
from core.scanner_registry import scanner_metadata


SCANNER_METADATA = scanner_metadata("js_secrets")


SECRET_PATTERNS = {
    "API Key": r"(?i)(api[_-]?key|apikey)[\"'\s:=]+[\"'][A-Za-z0-9_\-]{16,}[\"']",
    "Secret/Client Secret": r"(?i)(secret|client_secret|app_secret)[\"'\s:=]+[\"'][A-Za-z0-9_\-]{16,}[\"']",
    "Hardcoded JWT": r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}",
    "Private Key": r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----",
    "AWS Access Key": r"AKIA[0-9A-Z]{16}",
    "Google API Key": r"AIza[0-9A-Za-z\-_]{35}",
    "Stripe Key": r"(sk_live|pk_live|sk_test|pk_test)_[0-9a-zA-Z]{24,}",
    "Firebase Config": r"(?i)firebase[A-Za-z]*[\"'\s:=]+[\"'][A-Za-z0-9_\-]{20,}[\"']",
    "Database URL": r"(?i)(mongodb|postgres|mysql|redis)://[^\s\"'<>]{10,}",
    "Basic Auth": r"(?i)authorization[\"'\s:=]+[\"']Basic\s+[A-Za-z0-9+/=]{10,}[\"']",
}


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

    # Also check inline scripts
    inline_scripts = [s.string for s in soup.find_all("script") if s.string]

    for script_url in script_urls:
        js_res = client.request("GET", script_url)
        if not js_res or js_res.status_code != 200:
            continue

        _check_js_text(js_res.text, script_url, findings)

    for i, inline in enumerate(inline_scripts):
        _check_js_text(inline, f"{base_url} (inline script #{i+1})", findings)

    return findings


def _check_js_text(js_text, source, findings):
    for name, pattern in SECRET_PATTERNS.items():
        matches = re.findall(pattern, js_text)
        if matches:
            findings.append(Finding(
                title=f"{name} found in JavaScript",
                severity="High", category="Frontend Secrets",
                description=f"JavaScript source may contain sensitive values ({name}).",
                evidence=f"Pattern matched in: {source}",
                recommendation="Move secrets to backend env vars. Frontend code is public.",
                url=source if source.startswith("http") else None,
                cwe_id="CWE-798",
                owasp_category="A07:2021 Identification and Authentication Failures",
            ))

    # Check for dangerous functions
    dangerous = ["eval(", "document.write(", "innerHTML", "outerHTML",
                  "Function(", "setTimeout(\"", "setInterval(\""]
    for func in dangerous:
        if func in js_text:
            findings.append(Finding(
                title=f"Dangerous JS function: {func.rstrip('(')}",
                severity="Low", category="Frontend Security",
                description=f"Use of {func} can lead to DOM-based XSS.",
                evidence=f"Found in: {source}",
                recommendation=f"Avoid {func}. Use safe alternatives.",
                url=source if source.startswith("http") else None,
                cwe_id="CWE-79",
            ))
