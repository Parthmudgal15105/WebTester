from __future__ import annotations

import base64
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable
from urllib.parse import urlparse

from .models import ObservedFinding
from .secret_utils import redact_secret, redact_text


# PASSIVE: local source/bundle parsing only. No network calls are made here.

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
    ".json",
    ".env",
    ".yml",
    ".yaml",
}

DEFAULT_SKIP_DIRS = {
    ".git",
    "node_modules",
    ".next",
    ".nuxt",
    "dist",
    "build",
    "coverage",
    ".pytest_cache",
    "__pycache__",
    ".venv",
    "venv",
    "reports",
}

SENSITIVE_STORAGE_WORDS = {
    "result",
    "student",
    "password",
    "token",
    "enrollment",
    "grade",
    "marks",
    "captcha",
    "session",
    "session_id",
    "private",
    "secret",
}

SUPABASE_URL_RE = re.compile(r"https://[a-z0-9-]+\.supabase\.co", re.IGNORECASE)
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*\b")
SUPABASE_KEY_RE = re.compile(r"\bsb_(?:publishable|secret)_[A-Za-z0-9_-]{12,}\b", re.IGNORECASE)
API_ROUTE_RE = re.compile(r"(?<![A-Za-z0-9])(/api/[A-Za-z0-9_./:{}?=&%-]+)")
API_URL_RE = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+")
SENTRY_DSN_RE = re.compile(r"https://[A-Za-z0-9]+@[A-Za-z0-9.-]*sentry\.io/[0-9]+", re.IGNORECASE)
VIEWER_RE = re.compile(
    r"(?:docs\.google\.com/(?:gview|viewer)|view\.officeapps\.live\.com/op/view\.aspx|"
    r"onedrive\.live\.com/embed|drive\.google\.com/file)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class SourceFile:
    root: Path
    path: Path
    text: str

    @property
    def relative(self) -> str:
        try:
            return str(self.path.relative_to(self.root))
        except ValueError:
            return str(self.path)


def scan_frontend(code_path: str | Path) -> list[ObservedFinding]:
    root = Path(code_path).expanduser().resolve()
    if not root.exists():
        return [
            ObservedFinding(
                finding_id="frontend-code-path-missing",
                title="Frontend code path not found",
                attack_class="scanner_configuration",
                observed_evidence=f"Path does not exist: {root}",
                source="frontend_static",
                severity="Info",
                confidence="High",
                evidence_strength="direct_code",
                remediation="Set --code-path to the frontend source or build output directory.",
            )
        ]

    findings: list[ObservedFinding] = []
    routes: set[str] = set()
    for source in _iter_source_files(root):
        findings.extend(_scan_supabase(source))
        findings.extend(_scan_sentry(source))
        findings.extend(_scan_browser_storage(source))
        findings.extend(_scan_document_viewers(source))
        findings.extend(_scan_hardcoded_api_urls(source))
        routes.update(extract_api_routes(source.text))

    findings.extend(classify_api_routes(routes, source="frontend_static"))
    return _dedupe_findings(findings)


def classify_supabase_key(key: str, variable_context: str = "") -> str:
    lowered = f"{variable_context} {key}".lower()
    if key.lower().startswith("sb_secret_"):
        return "service_role_or_private"
    if key.lower().startswith("sb_publishable_"):
        return "anon_publishable"
    role = _jwt_role(key)
    if role == "service_role":
        return "service_role_or_private"
    if role in {"anon", "authenticated"}:
        return "anon_publishable"
    if any(term in lowered for term in ("service_role", "service-role", "private", "secret", "supabase_service")):
        return "service_role_or_private"
    if any(term in lowered for term in ("anon", "publishable", "public", "supabase_key")):
        return "anon_publishable"
    if JWT_RE.fullmatch(key or ""):
        return "jwt_unknown"
    return "unknown"


def extract_api_routes(text: str) -> set[str]:
    routes = set()
    for match in API_ROUTE_RE.finditer(text or ""):
        route = match.group(1).rstrip(".,;\"'`)]}")
        route = route.split("\\", 1)[0]
        if len(route) <= 4:
            continue
        routes.add(route)
    return routes


def classify_api_route(route: str) -> str:
    lowered = route.lower()
    if any(term in lowered for term in ("/upload", "/create", "/insert", "/put")):
        return "write_upload"
    if any(term in lowered for term in ("/download", "/view", "/file", "/pdf", "/document")):
        return "file_download_view"
    if any(term in lowered for term in ("/login", "/auth", "/results", "/captcha", "/password")):
        return "credential_or_result_handling"
    if any(term in lowered for term in ("/pfp", "/profile", "/user", ":username", "{username}")):
        return "profile_user_enumeration"
    if any(term in lowered for term in ("/subjects", "/courses", "/public")):
        return "public_read_candidate"
    return "api_route"


def classify_api_routes(routes: Iterable[str], source: str = "frontend_static") -> list[ObservedFinding]:
    findings = []
    for route in sorted(set(routes)):
        risk = classify_api_route(route)
        attack_class = {
            "write_upload": "unsafe_file_upload",
            "file_download_view": "idor_bola",
            "credential_or_result_handling": "auth_session_weakness",
            "profile_user_enumeration": "username_profile_enumeration",
            "public_read_candidate": "api_surface_public_read",
        }.get(risk, "api_surface")
        findings.append(
            ObservedFinding(
                finding_id=f"api-route-{_slug(route)}",
                title=f"API route discovered: {route}",
                attack_class=attack_class,
                observed_evidence=f"Route `{route}` classified as `{risk}`.",
                source=source,
                severity="Medium"
                if risk in {"write_upload", "file_download_view", "credential_or_result_handling"}
                else "Info",
                confidence="Medium",
                evidence_strength="direct_code" if source == "frontend_static" else "inferred",
                proof_level="P0",
                impact=_route_impact(risk),
                missing_controls=_route_missing_controls(risk),
                remediation=_route_remediation(risk),
                owner="backend",
                priority="P2"
                if risk in {"write_upload", "file_download_view", "credential_or_result_handling"}
                else "P3",
                metadata={"route": route, "route_risk": risk},
            )
        )
    return findings


def _scan_supabase(source: SourceFile) -> list[ObservedFinding]:
    findings = []
    text = source.text
    urls = sorted(set(SUPABASE_URL_RE.findall(text)))
    if urls:
        findings.append(
            ObservedFinding(
                finding_id=f"supabase-url-{_slug(source.relative)}",
                title="Supabase URL exposed client-side",
                attack_class="exposed_frontend_secrets",
                observed_evidence=f"{source.relative}: Supabase project URL(s) present: {', '.join(urls[:3])}",
                source="frontend_static",
                severity="Info",
                confidence="High",
                evidence_strength="direct_code",
                impact=["data_exposure"],
                missing_controls=["Verify RLS and storage policies because project URL is public by design."],
                remediation="Treat Supabase URL as public metadata; enforce authorization with RLS, policies, and server-side checks.",
                owner="backend",
                priority="P3",
                metadata={"file": source.relative, "supabase_urls": urls[:10]},
            )
        )

    for key_match in _supabase_key_matches(text):
        key = key_match.group("key")
        context = _line_context(text, key_match.start())
        key_class = classify_supabase_key(key, context)
        severity = "Critical" if key_class == "service_role_or_private" else "Low"
        title = (
            "Supabase private/service_role key exposed client-side"
            if severity == "Critical"
            else "Supabase anon/publishable key exposed client-side"
        )
        findings.append(
            ObservedFinding(
                finding_id=f"supabase-key-{_slug(source.relative)}-{key_match.start()}",
                title=title,
                attack_class="exposed_frontend_secrets",
                observed_evidence=f"{source.relative}: Supabase key class={key_class}; value={redact_secret(key)}",
                source="frontend_static",
                severity=severity,
                confidence="High" if key_class != "unknown" else "Medium",
                evidence_strength="direct_code",
                proof_level="P0",
                impact=["data_exposure", "privilege_escalation"] if severity == "Critical" else ["data_exposure"],
                missing_controls=["RLS verification", "storage policy verification"],
                remediation=(
                    "Rotate the key immediately and move service_role/private keys to server-only environment variables."
                    if severity == "Critical"
                    else "Anon/publishable keys may be client-visible, but verify RLS, table policies, and storage policies before release."
                ),
                owner="backend",
                priority="P0" if severity == "Critical" else "P3",
                metadata={"file": source.relative, "key_class": key_class, "redacted_key": redact_secret(key)},
            )
        )

    if re.search(r"(?i)Authorization['\"]?\s*[:=]\s*['\"]?Bearer", text) and (
        "supabase" in text.lower() or JWT_RE.search(text)
    ):
        findings.append(
            ObservedFinding(
                finding_id=f"authorization-bearer-supabase-{_slug(source.relative)}",
                title="Frontend uses Bearer-style authorization with Supabase-related key material",
                attack_class="exposed_frontend_secrets",
                observed_evidence=f"{source.relative}: Authorization/Bearer pattern appears near Supabase or JWT key material.",
                source="frontend_static",
                severity="Medium",
                confidence="Medium",
                evidence_strength="direct_code",
                impact=["data_exposure"],
                missing_controls=["Server-side authorization verification", "RLS verification"],
                remediation="Ensure Bearer headers contain only user-scoped tokens or anon publishable keys; never send service_role keys from browsers.",
                owner="backend",
                priority="P2",
                metadata={"file": source.relative},
            )
        )
    return findings


def _scan_sentry(source: SourceFile) -> list[ObservedFinding]:
    findings = []
    text = source.text
    unsafe_flags: list[str] = []
    if SENTRY_DSN_RE.search(text):
        findings.append(
            ObservedFinding(
                finding_id=f"sentry-dsn-{_slug(source.relative)}",
                title="Sentry DSN exposed client-side",
                attack_class="sensitive_logging_leakage",
                observed_evidence=f"{source.relative}: Sentry DSN present. DSN is not a secret, but it confirms browser telemetry collection.",
                source="frontend_static",
                severity="Info",
                confidence="High",
                evidence_strength="direct_code",
                impact=["data_exposure"],
                remediation="Keep Sentry DSN scoped to the intended project and configure strict scrubbing for sensitive fields.",
                owner="frontend",
                priority="P3",
                metadata={"file": source.relative},
            )
        )
    if re.search(r"(?i)sendDefaultPii\s*:\s*true", text):
        unsafe_flags.append("sendDefaultPii=true")
    if re.search(r"(?i)(maskAllText|blockAllMedia)\s*:\s*false", text):
        unsafe_flags.append("unmasked replay text/media")
    if re.search(r"(?i)(request|event)\.headers|headers\s*:\s*[^,}]+", text) and "sentry" in text.lower():
        unsafe_flags.append("header capture")
    for name in ("tracesSampleRate", "replaysSessionSampleRate", "replaysOnErrorSampleRate"):
        for value in _numeric_option_values(text, name):
            if value >= 0.5:
                unsafe_flags.append(f"{name}={value:g}")

    if unsafe_flags:
        findings.append(
            ObservedFinding(
                finding_id=f"sentry-unsafe-config-{_slug(source.relative)}",
                title="Sentry privacy-risk configuration detected",
                attack_class="sensitive_logging_leakage",
                observed_evidence=f"{source.relative}: {', '.join(sorted(set(unsafe_flags)))}",
                source="frontend_static",
                severity="High" if "sendDefaultPii=true" in unsafe_flags else "Medium",
                confidence="High",
                evidence_strength="direct_code",
                proof_level="P0",
                impact=["data_exposure"],
                missing_controls=["PII scrubbing", "header scrubbing", "low replay sampling", "masked replay text"],
                remediation=(
                    "Disable sendDefaultPii, mask replay text/media by default, reduce replay sampling, "
                    "and scrub Authorization, apikey, cookie, password, captcha, session_id, enrollment, and result data."
                ),
                owner="frontend",
                priority="P1",
                metadata={"file": source.relative, "unsafe_flags": sorted(set(unsafe_flags))},
            )
        )
    return findings


def _scan_browser_storage(source: SourceFile) -> list[ObservedFinding]:
    findings = []
    for storage, key in detect_sensitive_storage(source.text):
        findings.append(
            ObservedFinding(
                finding_id=f"sensitive-storage-{_slug(source.relative)}-{_slug(storage)}-{_slug(key)}",
                title=f"Sensitive browser storage key detected: {key}",
                attack_class="sensitive_browser_storage",
                observed_evidence=f"{source.relative}: {storage} key/name `{key}` appears sensitive.",
                source="frontend_static",
                severity="High" if storage == "localStorage" else "Medium",
                confidence="High",
                evidence_strength="direct_code",
                proof_level="P0",
                impact=["data_exposure", "account_takeover"]
                if "token" in key.lower() or "password" in key.lower()
                else ["data_exposure"],
                missing_controls=[
                    "Server-side session storage",
                    "short-lived in-memory/session storage",
                    "XSS-resistant token handling",
                ],
                remediation=(
                    "Do not persist student/result/private data or secrets in localStorage. "
                    "Use server-side sessions, HttpOnly cookies, or short-lived memory/sessionStorage where appropriate."
                ),
                owner="frontend",
                priority="P1",
                metadata={"file": source.relative, "storage": storage, "key": key},
            )
        )
    return findings


def detect_sensitive_storage(text: str) -> list[tuple[str, str]]:
    results: set[tuple[str, str]] = set()
    for storage in ("localStorage", "sessionStorage", "indexedDB"):
        storage_re = re.compile(
            rf"\b{storage}\b(?:\s*\.\s*(?:getItem|setItem|removeItem)\s*\(\s*['\"]([^'\"]+)['\"]|\s*\[\s*['\"]([^'\"]+)['\"]\s*\])",
            re.IGNORECASE,
        )
        for match in storage_re.finditer(text or ""):
            key = match.group(1) or match.group(2) or storage
            if _is_sensitive_name(key):
                normalized = "indexedDB" if storage.lower() == "indexeddb" else storage
                results.add((normalized, key))

        # Also catch object stores or database names near indexedDB.open(...).
        if storage == "indexedDB":
            for match in re.finditer(r"\bindexedDB\s*\.\s*open\s*\(\s*['\"]([^'\"]+)['\"]", text or "", re.IGNORECASE):
                key = match.group(1)
                if _is_sensitive_name(key):
                    results.add(("indexedDB", key))
    return sorted(results)


def _scan_document_viewers(source: SourceFile) -> list[ObservedFinding]:
    findings = []
    if VIEWER_RE.search(source.text):
        findings.append(
            ObservedFinding(
                finding_id=f"third-party-document-viewer-{_slug(source.relative)}",
                title="Third-party document viewer may receive private file URLs",
                attack_class="sensitive_data_exposure",
                observed_evidence=f"{source.relative}: Office/Google/third-party document viewer reference detected.",
                source="frontend_static",
                severity="Medium",
                confidence="Medium",
                evidence_strength="direct_code",
                impact=["file_disclosure", "data_exposure"],
                missing_controls=[
                    "Private first-party viewer",
                    "short-lived signed URLs",
                    "no third-party URL sharing",
                ],
                remediation="Avoid sending private file URLs to third-party viewers. Use first-party rendering or short-lived signed URLs with no sensitive query data.",
                owner="frontend",
                priority="P2",
                metadata={"file": source.relative},
            )
        )
    return findings


def _scan_hardcoded_api_urls(source: SourceFile) -> list[ObservedFinding]:
    findings = []
    urls = []
    for url in sorted(set(API_URL_RE.findall(source.text))):
        parsed = urlparse(url.rstrip(".,;\"'`)]}"))
        if not parsed.scheme or not parsed.netloc:
            continue
        if any(host in parsed.netloc.lower() for host in ("sentry.io", "supabase.co")):
            continue
        if "/api" in parsed.path.lower() or parsed.netloc.lower().endswith(
            (".vercel.app", ".onrender.com", ".azurewebsites.net", ".herokuapp.com", ".railway.app")
        ):
            urls.append(url.rstrip(".,;\"'`)]}"))
    if urls:
        findings.append(
            ObservedFinding(
                finding_id=f"hardcoded-api-url-{_slug(source.relative)}",
                title="Hardcoded API URL detected in frontend code",
                attack_class="api_surface",
                observed_evidence=f"{source.relative}: {', '.join(urls[:5])}",
                source="frontend_static",
                severity="Info",
                confidence="High",
                evidence_strength="direct_code",
                impact=["data_exposure"],
                remediation="Public API URLs are normal, but every route must enforce server-side authentication, authorization, CORS, and cache controls.",
                owner="backend",
                priority="P3",
                metadata={"file": source.relative, "urls": urls[:20]},
            )
        )
    return findings


def _iter_source_files(root: Path) -> Iterable[SourceFile]:
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [name for name in dirnames if name not in DEFAULT_SKIP_DIRS]
        for filename in filenames:
            path = Path(dirpath) / filename
            if _is_test_or_fixture_path(path):
                continue
            if path.suffix.lower() not in DEFAULT_EXTENSIONS:
                continue
            try:
                if path.stat().st_size > 2_000_000:
                    continue
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            yield SourceFile(root=root, path=path, text=text)


def _is_test_or_fixture_path(path: Path) -> bool:
    lowered_parts = [part.lower() for part in path.parts]
    if any(
        part in {"tests", "test", "__tests__", "fixtures", "fixture", "examples", "example"} for part in lowered_parts
    ):
        return True
    name = path.name.lower()
    return name.startswith("test_") or name.endswith(
        (".test.js", ".test.jsx", ".test.ts", ".test.tsx", ".spec.js", ".spec.jsx", ".spec.ts", ".spec.tsx")
    )


def _supabase_key_matches(text: str) -> Iterable[re.Match[str]]:
    combined = re.compile(rf"(?P<key>{SUPABASE_KEY_RE.pattern}|{JWT_RE.pattern})", re.IGNORECASE)
    for match in combined.finditer(text or ""):
        context = _window(text, match.start(), match.end(), 140).lower()
        if (
            "supabase" in context
            or "apikey" in context
            or "authorization" in context
            or match.group("key").lower().startswith("sb_")
        ):
            yield match


def _jwt_role(token: str) -> str:
    try:
        parts = token.split(".")
        if len(parts) < 2:
            return ""
        payload = parts[1] + "=" * (-len(parts[1]) % 4)
        decoded = base64.urlsafe_b64decode(payload.encode("ascii"))
        data = json.loads(decoded.decode("utf-8", errors="ignore"))
        return str(data.get("role") or data.get("app_metadata", {}).get("role") or "").lower()
    except Exception:
        return ""


def _numeric_option_values(text: str, name: str) -> list[float]:
    values = []
    for match in re.finditer(rf"(?i)\b{re.escape(name)}\s*:\s*([0-9]*\.?[0-9]+)", text or ""):
        try:
            values.append(float(match.group(1)))
        except ValueError:
            pass
    return values


def _is_sensitive_name(value: str) -> bool:
    lowered = (value or "").lower()
    return any(word in lowered for word in SENSITIVE_STORAGE_WORDS)


def _line_context(text: str, offset: int) -> str:
    start = text.rfind("\n", 0, offset) + 1
    end = text.find("\n", offset)
    if end == -1:
        end = len(text)
    return redact_text(text[start:end].strip(), max_length=280)


def _window(text: str, start: int, end: int, size: int) -> str:
    return text[max(0, start - size) : min(len(text), end + size)]


def _slug(value: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9]+", "-", value).strip("-").lower()
    return slug[:80] or "item"


def _route_impact(route_risk: str) -> list[str]:
    if route_risk == "write_upload":
        return ["file_disclosure", "data_exposure"]
    if route_risk == "file_download_view":
        return ["file_disclosure", "data_exposure"]
    if route_risk == "credential_or_result_handling":
        return ["data_exposure", "account_takeover"]
    if route_risk == "profile_user_enumeration":
        return ["data_exposure"]
    return ["data_exposure"]


def _route_missing_controls(route_risk: str) -> list[str]:
    common = ["auth-required verification", "cache-control on sensitive responses"]
    if route_risk == "write_upload":
        return common + [
            "MIME validation",
            "magic-byte validation",
            "file size limits",
            "signed URL expiry",
            "object key unpredictability",
        ]
    if route_risk == "file_download_view":
        return common + ["object-level authorization", "short-lived signed URLs", "IDOR checks with owned objects only"]
    if route_risk == "credential_or_result_handling":
        return common + ["rate limiting", "CAPTCHA/session replay protection", "generic errors"]
    if route_risk == "profile_user_enumeration":
        return common + ["generic profile errors", "rate limiting"]
    return common


def _route_remediation(route_risk: str) -> str:
    if route_risk == "write_upload":
        return "Require authentication for upload URL issuance, validate MIME and magic bytes server-side, enforce size limits, and keep object keys unpredictable."
    if route_risk == "file_download_view":
        return "Enforce object-level authorization for every view/download request and use short-lived signed URLs tied to the requesting user."
    if route_risk == "credential_or_result_handling":
        return "Require auth or strong anti-automation controls, apply rate limits, bind CAPTCHA/session IDs, and return generic errors."
    if route_risk == "profile_user_enumeration":
        return "Avoid user/enrollment enumeration through status, timing, or error differences; require auth for private profile data."
    return (
        "Inventory the route and verify authentication, authorization, CORS, cache control, and content type behavior."
    )


def _dedupe_findings(findings: list[ObservedFinding]) -> list[ObservedFinding]:
    seen = set()
    result = []
    for finding in findings:
        key = (finding.finding_id, finding.title, finding.observed_evidence)
        if key in seen:
            continue
        seen.add(key)
        result.append(finding)
    return result
