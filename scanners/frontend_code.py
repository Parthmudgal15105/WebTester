"""
Scanner: Frontend Codebase Security Review

Static, read-only checks for frontend bundles/source code. This scanner is
opt-in because scanning the scanner's own source or generated reports can create
noise from example patterns.
"""

import math
import os
import re
from dataclasses import dataclass
from pathlib import Path

from core.finding import Finding
from core.scanner_registry import scanner_metadata


SCANNER_METADATA = scanner_metadata("frontend_code")


DEFAULT_EXTENSIONS = {
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".vue",
    ".svelte",
    ".astro",
    ".html",
    ".htm",
    ".css",
    ".json",
    ".env",
    ".yml",
    ".yaml",
    ".txt",
}

DEFAULT_SKIP_DIRS = {
    "node_modules",
    ".git",
    ".next",
    ".nuxt",
    "vendor",
    "__pycache__",
    ".venv",
    "venv",
    "coverage",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "reports",
}

TOKEN_NAMES = (
    "token",
    "adminToken",
    "authToken",
    "accessToken",
    "refreshToken",
    "jwt",
    "idToken",
    "sessionToken",
)


@dataclass(frozen=True)
class StaticPattern:
    title: str
    severity: str
    category: str
    regex: str
    recommendation: str
    confidence: str = "Medium"
    status: str = "suspected"
    false_positive_risk: str = "Medium"
    cwe_id: str | None = None
    owasp_category: str | None = None
    requires_entropy: bool = False
    secret_group: int = 0


STATIC_PATTERNS = [
    StaticPattern(
        "Stripe live secret key exposed",
        "Critical",
        "Secrets / API Keys",
        r"\bsk_live_[0-9A-Za-z_]{20,}\b",
        "Immediately rotate the key. Secret payment keys must never appear in frontend code.",
        confidence="High",
        status="confirmed",
        false_positive_risk="Low",
        cwe_id="CWE-798",
        owasp_category="A02:2021 Cryptographic Failures",
    ),
    StaticPattern(
        "Private key material exposed",
        "Critical",
        "Secrets / API Keys",
        r"-----BEGIN (?:RSA |EC |OPENSSH |)?PRIVATE KEY-----",
        "Remove the private key from source control and rotate it immediately.",
        confidence="High",
        status="confirmed",
        false_positive_risk="Low",
        cwe_id="CWE-798",
    ),
    StaticPattern(
        "AWS access key ID exposed",
        "High",
        "Secrets / API Keys",
        r"\bAKIA[0-9A-Z]{16}\b",
        "Rotate the AWS key and remove it from client-side code. Use server-side credentials or scoped temporary credentials.",
        confidence="High",
        status="confirmed",
        false_positive_risk="Low",
        cwe_id="CWE-798",
    ),
    StaticPattern(
        "JWT secret hardcoded",
        "High",
        "Secrets / API Keys",
        r"(?i)\b(jwt[_\- ]?secret|JWT_SECRET)\b\s*[:=]\s*[\"']([^\"']{8,})[\"']",
        "Move JWT secrets to server-side environment variables and rotate if committed.",
        cwe_id="CWE-798",
        requires_entropy=True,
        secret_group=2,
    ),
    StaticPattern(
        "Generic API secret hardcoded",
        "High",
        "Secrets / API Keys",
        r"(?i)\b(api[_\- ]?secret|client[_\- ]?secret|secret[_\- ]?key)\b\s*[:=]\s*[\"']([^\"']{12,})[\"']",
        "Move secrets to server-side environment variables and rotate if committed.",
        cwe_id="CWE-798",
        requires_entropy=True,
        secret_group=2,
    ),
    StaticPattern(
        "Google API key exposed",
        "Medium",
        "Secrets / API Keys",
        r"\bAIza[0-9A-Za-z_\-]{30,}\b",
        "Ensure the key is restricted by HTTP referrer and limited to required Google APIs. Rotate if accidentally exposed.",
        confidence="High",
        status="confirmed",
        false_positive_risk="Low",
        cwe_id="CWE-200",
    ),
    StaticPattern(
        "Stripe public key present",
        "Info",
        "Payment",
        r"\bpk_live_[0-9A-Za-z]{20,}\b",
        "Public Stripe keys are expected in frontend code; ensure order creation and payment verification happen server-side.",
        confidence="High",
        status="informational",
        false_positive_risk="Low",
    ),
    StaticPattern(
        "Razorpay public key present",
        "Low",
        "Payment",
        r"\brzp_(?:live|test)_[0-9A-Za-z]+\b",
        "Razorpay public keys may be frontend-visible; ensure order creation and verification are server-side.",
        confidence="Medium",
        status="informational",
    ),
    StaticPattern(
        "Cashfree integration reference",
        "Low",
        "Payment",
        r"\b(?:cashfree|Cashfree|CASHFREE)\b",
        "Ensure payment verification is performed server-side using the provider API.",
        status="informational",
    ),
    StaticPattern(
        "Backend platform URL present",
        "Info",
        "Information Disclosure",
        r"https?://[A-Za-z0-9.\-]+(?:azurewebsites\.net|vercel\.app|render\.com|onrender\.com|herokuapp\.com|railway\.app)[^\s\"'`)]*",
        "Public API URLs are normal, but all authorization must be enforced server-side.",
        confidence="High",
        status="informational",
        false_positive_risk="Low",
    ),
    StaticPattern(
        "Admin route or token referenced in frontend",
        "Medium",
        "Access Control",
        r"(?i)(?:/api/[^\"'`\s)]*/admin\b|/admin\b|adminApi\b|adminToken\b|isAdmin\b|role\s*[=!]==?\s*[\"']admin[\"'])",
        "Ensure every admin endpoint validates the server-side admin role and never relies on frontend-only checks.",
        cwe_id="CWE-862",
        owasp_category="A01:2021 Broken Access Control",
    ),
    StaticPattern(
        "Token stored in localStorage",
        "High",
        "Session Security",
        rf"\blocalStorage\s*(?:\.\s*(?:getItem|setItem|removeItem)\s*\(\s*[\"'](?:{'|'.join(TOKEN_NAMES)})[\"']|\[\s*[\"'](?:{'|'.join(TOKEN_NAMES)})[\"']\s*\])",
        "Prefer Secure, HttpOnly, SameSite cookies for session tokens. Browser storage tokens are exposed to XSS.",
        confidence="High",
        status="confirmed",
        false_positive_risk="Low",
        cwe_id="CWE-922",
        owasp_category="A07:2021 Identification and Authentication Failures",
    ),
    StaticPattern(
        "Token stored in sessionStorage",
        "Medium",
        "Session Security",
        rf"\bsessionStorage\s*(?:\.\s*(?:getItem|setItem|removeItem)\s*\(\s*[\"'](?:{'|'.join(TOKEN_NAMES)})[\"']|\[\s*[\"'](?:{'|'.join(TOKEN_NAMES)})[\"']\s*\])",
        "Avoid storing sensitive tokens in browser-accessible storage where possible.",
        confidence="High",
        status="confirmed",
        false_positive_risk="Low",
        cwe_id="CWE-922",
    ),
    StaticPattern(
        "dangerouslySetInnerHTML used",
        "High",
        "XSS",
        r"\bdangerouslySetInnerHTML\b",
        "Avoid raw HTML rendering. Sanitize with a strict whitelist if HTML is required.",
        cwe_id="CWE-79",
        owasp_category="A03:2021 Injection",
    ),
    StaticPattern(
        "innerHTML assignment used",
        "Medium",
        "XSS",
        r"\.(?:innerHTML|outerHTML)\s*=",
        "Use textContent or safe DOM APIs. If HTML is required, sanitize before insertion.",
        cwe_id="CWE-79",
    ),
    StaticPattern(
        "insertAdjacentHTML used",
        "Medium",
        "XSS",
        r"\.insertAdjacentHTML\s*\(",
        "Avoid inserting raw HTML from untrusted data. Sanitize or build DOM nodes safely.",
        cwe_id="CWE-79",
    ),
    StaticPattern(
        "document.write used",
        "Medium",
        "XSS",
        r"\bdocument\.write\s*\(",
        "Avoid document.write. Use safe DOM APIs.",
        cwe_id="CWE-79",
    ),
    StaticPattern(
        "eval used",
        "High",
        "Code Injection",
        r"\beval\s*\(",
        "Remove eval. Use safe parsing or explicit logic instead.",
        cwe_id="CWE-95",
        owasp_category="A03:2021 Injection",
    ),
    StaticPattern(
        "Function constructor used",
        "High",
        "Code Injection",
        r"\bnew\s+Function\s*\(",
        "Avoid dynamic code execution.",
        cwe_id="CWE-95",
    ),
    StaticPattern(
        "String-based timer execution",
        "Medium",
        "Code Injection",
        r"\b(?:setTimeout|setInterval)\s*\(\s*[\"']",
        "Pass a function to timers instead of executable strings.",
        cwe_id="CWE-95",
    ),
    StaticPattern(
        "Payment endpoint visible in frontend",
        "Medium",
        "Payment",
        r"(?i)(?:/payment/create-order|/payment/verify|/pricing/apply-discount|/subscription|/checkout|/billing)",
        "Ensure plan price, order creation, discounts, and payment verification are enforced server-side.",
        owasp_category="A04:2021 Insecure Design",
    ),
    StaticPattern(
        "Paid feature or usage limit endpoint visible",
        "Medium",
        "Business Logic",
        r"(?i)(?:/usage/limits|/addons/|journey-redo|scholarship-search|university-search|premium|entitlement)",
        "Ensure usage limits and paid feature access are enforced server-side.",
        owasp_category="A04:2021 Insecure Design",
    ),
    StaticPattern(
        "Source map reference found",
        "Low",
        "Information Disclosure",
        r"sourceMappingURL=.*\.map",
        "Avoid exposing production source maps unless intentionally public.",
        confidence="High",
        status="informational",
        cwe_id="CWE-540",
    ),
    StaticPattern(
        "Wildcard CORS origin in code",
        "Medium",
        "CORS",
        r"(?i)(?:access-control-allow-origin[\"']?\s*[:=]\s*[\"']\*|origin\s*:\s*[\"']\*[\"'])",
        "Use exact trusted origins for authenticated APIs.",
        cwe_id="CWE-942",
    ),
    StaticPattern(
        "CORS credentials enabled in code",
        "Medium",
        "CORS",
        r"(?i)(?:access-control-allow-credentials[\"']?\s*[:=]\s*[\"']?true|credentials\s*:\s*true)",
        "Only enable credentialed CORS for exact trusted origins.",
        cwe_id="CWE-942",
    ),
    StaticPattern(
        "Weak CSP allows unsafe-inline",
        "Medium",
        "Security Headers",
        r"(?i)content-security-policy[^;\n]*(?:'unsafe-inline')",
        "Avoid unsafe-inline for scripts. Use nonces or hashes where possible.",
        cwe_id="CWE-693",
    ),
    StaticPattern(
        "Weak CSP allows unsafe-eval",
        "Medium",
        "Security Headers",
        r"(?i)content-security-policy[^;\n]*(?:'unsafe-eval')",
        "Remove unsafe-eval unless absolutely required.",
        cwe_id="CWE-693",
    ),
]


def scan_frontend_code(
    code_path,
    extensions=None,
    skip_dirs=None,
    max_file_bytes=2_000_000,
    include_low_confidence=False,
):
    root = Path(code_path).resolve()
    findings = []
    extensions = {ext.lower() for ext in (extensions or DEFAULT_EXTENSIONS)}
    skip_dirs = set(skip_dirs or DEFAULT_SKIP_DIRS)

    if not root.exists():
        return [
            Finding(
                title="Codebase path not found",
                severity="Info",
                category="Codebase Scanner",
                description="The configured local code path does not exist.",
                evidence=str(root),
                recommendation="Set codebase.path to an existing project directory.",
                confidence="High",
                status="informational",
                false_positive_risk="Low",
            )
        ]

    for file_path in _iter_files(root, extensions, skip_dirs, max_file_bytes):
        text = _read_text(file_path)
        if not text:
            continue
        findings.extend(_scan_file(root, file_path, text, include_low_confidence))

    findings.extend(_scan_package_manifests(root, skip_dirs))
    return findings


def _scan_file(root, file_path, text, include_low_confidence):
    findings = []
    relative = file_path.relative_to(root)

    for pattern in STATIC_PATTERNS:
        for match in re.finditer(pattern.regex, text):
            if _match_is_probably_example(file_path, text, match):
                continue

            secret_value = match.group(pattern.secret_group) if pattern.secret_group else match.group(0)
            if pattern.requires_entropy and _shannon_entropy(secret_value) < 3.0:
                if not include_low_confidence:
                    continue

            line = _line_number_for_offset(text, match.start())
            evidence = _trim_evidence(match.group(0))
            context = _line_context(text, line)
            title = pattern.title
            severity = pattern.severity
            confidence = pattern.confidence
            status = pattern.status
            false_positive_risk = pattern.false_positive_risk

            if pattern.category == "CORS" and _file_has_both_wildcard_and_credentials(text):
                title = "Dangerous CORS configuration in code"
                severity = "High"
                confidence = "High"
                status = "confirmed"
                false_positive_risk = "Low"

            findings.append(
                Finding(
                    title=title,
                    severity=severity,
                    category=pattern.category,
                    description=f"Static code pattern detected in {relative}.",
                    evidence=f"{relative}:{line}\nMatch: {evidence}\nContext: {context}",
                    recommendation=pattern.recommendation,
                    confidence=confidence,
                    status=status,
                    response_type="local_code",
                    manual_verification_required=status != "confirmed",
                    false_positive_risk=false_positive_risk,
                    cwe_id=pattern.cwe_id,
                    owasp_category=pattern.owasp_category,
                    verification_steps=[
                        f"Review {relative}:{line} and confirm whether the matched value is production-reachable.",
                        "If this is a real secret, rotate it before removing it from code history.",
                    ],
                    metadata={
                        "file": str(file_path),
                        "relative_file": str(relative),
                        "line": line,
                        "scanner": "frontend_code",
                    },
                )
            )

    findings.extend(_scan_contextual_code_smells(root, file_path, text))
    return findings


def _scan_contextual_code_smells(root, file_path, text):
    findings = []
    relative = file_path.relative_to(root)
    lowered = text.lower()

    if "localstorage" in lowered and any(sink in lowered for sink in ("innerhtml", "dangerouslysetinnerhtml", "eval(")):
        findings.append(
            _compound_finding(
                relative,
                "XSS impact amplification: browser token storage plus dangerous DOM sink",
                "High",
                "Session Security",
                "The same file references browser-accessible token storage and dangerous DOM/code execution sinks.",
                "Move tokens out of browser-accessible storage and remove or sanitize dangerous DOM sinks.",
                "CWE-922",
            )
        )

    if any(route in lowered for route in ("/payment/verify", "/pricing/apply-discount", "/subscription")) and any(
        marker in lowered for marker in ("price", "discount", "plan", "amount")
    ):
        findings.append(
            _compound_finding(
                relative,
                "Payment or subscription logic visible in frontend",
                "Medium",
                "Payment",
                "Frontend code references payment/subscription endpoints together with price, plan, or discount terms.",
                "Verify all pricing, discount, entitlement, and payment verification decisions are enforced server-side.",
                None,
            )
        )

    if "admin" in lowered and any(
        marker in lowered for marker in ("localstorage", "sessionstorage", "role", "isadmin")
    ):
        findings.append(
            _compound_finding(
                relative,
                "Admin gating logic appears in frontend",
                "Medium",
                "Access Control",
                "Frontend code references admin state or role checks. This is not a vulnerability by itself, but server-side authorization must be verified.",
                "Confirm every admin API route validates server-side authorization independently of frontend state.",
                "CWE-862",
            )
        )

    return findings


def _scan_package_manifests(root, skip_dirs):
    findings = []
    for manifest in _iter_named_files(root, {"package.json"}, skip_dirs):
        text = _read_text(manifest)
        if not text:
            continue

        lower = text.lower()
        if '"react-scripts"' in lower and '"start"' in lower:
            findings.append(
                _manifest_finding(
                    root,
                    manifest,
                    "Create React App tooling detected",
                    "Info",
                    "Frontend Build",
                    "CRA projects often expose source maps in production if build settings are not reviewed.",
                    "Confirm production source maps are disabled or intentionally public.",
                )
            )

        if '"helmet"' not in lower and any(dep in lower for dep in ('"express"', '"fastify"', '"koa"')):
            findings.append(
                _manifest_finding(
                    root,
                    manifest,
                    "Backend package lacks obvious security header middleware",
                    "Low",
                    "Security Headers",
                    "Node backend dependencies were detected without an obvious Helmet dependency.",
                    "Use Helmet or equivalent middleware to set baseline security headers.",
                )
            )

    return findings


def _iter_files(root, extensions, skip_dirs, max_file_bytes):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs]
        for name in filenames:
            path = Path(dirpath) / name
            if path.suffix.lower() not in extensions:
                continue
            try:
                if path.stat().st_size > max_file_bytes:
                    continue
            except OSError:
                continue
            yield path


def _iter_named_files(root, names, skip_dirs):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs]
        for name in filenames:
            if name in names:
                yield Path(dirpath) / name


def _read_text(path):
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _line_number_for_offset(text, offset):
    return text.count("\n", 0, offset) + 1


def _line_context(text, line_number):
    lines = text.splitlines()
    if not (1 <= line_number <= len(lines)):
        return ""
    return _trim_evidence(lines[line_number - 1].strip(), 220)


def _trim_evidence(value, max_length=180):
    value = re.sub(r"\s+", " ", value or "").strip()
    if len(value) <= max_length:
        return value
    return value[:max_length] + "..."


def _shannon_entropy(value):
    if not value:
        return 0.0
    frequencies = {}
    for char in value:
        frequencies[char] = frequencies.get(char, 0) + 1
    entropy = 0.0
    for count in frequencies.values():
        probability = count / len(value)
        entropy -= probability * math.log2(probability)
    return entropy


def _match_is_probably_example(file_path, text, match):
    name = file_path.name.lower()
    path_text = str(file_path).lower()
    if name.endswith((".md", ".txt")):
        return True
    if "test" in path_text or "spec" in path_text or "fixture" in path_text or "example" in path_text:
        return True
    line = _line_context(text, _line_number_for_offset(text, match.start())).lower()
    return "example" in line or "placeholder" in line


def _file_has_both_wildcard_and_credentials(text):
    return bool(
        re.search(r"(?i)(origin\s*:\s*[\"']\*[\"']|access-control-allow-origin[\"']?\s*[:=]\s*[\"']\*)", text)
        and re.search(r"(?i)(credentials\s*:\s*true|access-control-allow-credentials[\"']?\s*[:=]\s*[\"']?true)", text)
    )


def _compound_finding(relative, title, severity, category, description, recommendation, cwe_id):
    return Finding(
        title=title,
        severity=severity,
        category=category,
        description=description,
        evidence=f"File: {relative}",
        recommendation=recommendation,
        confidence="Medium",
        status="suspected",
        response_type="local_code",
        manual_verification_required=True,
        false_positive_risk="Medium",
        cwe_id=cwe_id,
        metadata={"relative_file": str(relative), "scanner": "frontend_code"},
    )


def _manifest_finding(root, manifest, title, severity, category, description, recommendation):
    relative = manifest.relative_to(root)
    return Finding(
        title=title,
        severity=severity,
        category=category,
        description=description,
        evidence=f"Manifest: {relative}",
        recommendation=recommendation,
        confidence="Medium",
        status="informational",
        response_type="local_code",
        manual_verification_required=False,
        false_positive_risk="Medium",
        metadata={"file": str(manifest), "relative_file": str(relative), "scanner": "frontend_code"},
    )
