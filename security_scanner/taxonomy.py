from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class AttackClass:
    key: str
    label: str
    description: str
    defensive_focus: list[str]
    metasploit_keywords: list[str]


ATTACK_TAXONOMY: dict[str, AttackClass] = {
    "exposed_frontend_secrets": AttackClass(
        "exposed_frontend_secrets",
        "Exposed frontend secrets",
        "Client-visible key material or Authorization/Bearer usage that may expand impact if server-side policy is weak.",
        ["secret classification", "key rotation", "RLS/policy validation", "server-only private keys"],
        ["credential", "api key", "token", "supabase"],
    ),
    "weak_supabase_rls_storage": AttackClass(
        "weak_supabase_rls_storage",
        "Weak Supabase RLS or storage policy exposure",
        "Supabase tables or storage buckets may be readable or writable beyond intended principals.",
        ["RLS enabled", "policy review", "private buckets", "signed URL expiry"],
        ["postgres", "storage", "bypass"],
    ),
    "excessive_cors": AttackClass(
        "excessive_cors",
        "Excessive CORS",
        "Overly broad CORS policy can expose authenticated API responses to attacker-controlled origins.",
        ["exact origins", "no wildcard with credentials", "preflight review"],
        ["cors", "cross origin"],
    ),
    "idor_bola": AttackClass(
        "idor_bola",
        "IDOR/BOLA",
        "Object access may rely on caller-supplied identifiers without object-level authorization.",
        ["object authorization", "owned-object tests", "short-lived signed URLs"],
        ["idor", "authorization", "file disclosure"],
    ),
    "unsafe_file_upload": AttackClass(
        "unsafe_file_upload",
        "Unsafe file upload",
        "Upload flows may allow unsafe content, public object exposure, or predictable object keys.",
        ["MIME validation", "magic bytes", "size limits", "private buckets", "malware scanning"],
        ["upload", "file", "rce", "web shell"],
    ),
    "ssrf": AttackClass(
        "ssrf",
        "SSRF through URL/file processing",
        "URL-fetching or file-processing features may reach internal services if not constrained.",
        ["allowlists", "egress controls", "metadata IP blocking", "canary-only validation"],
        ["ssrf", "server-side request forgery", "metadata"],
    ),
    "xss": AttackClass(
        "xss",
        "Stored/reflected XSS",
        "Untrusted content may execute script in users' browsers and expose browser-readable data.",
        ["output encoding", "sanitization", "CSP", "no sensitive localStorage"],
        ["xss", "cross site scripting"],
    ),
    "sensitive_browser_storage": AttackClass(
        "sensitive_browser_storage",
        "Sensitive data exposure via browser storage",
        "Private data in localStorage/sessionStorage/IndexedDB can be read by injected scripts and browser extensions.",
        ["server sessions", "HttpOnly cookies", "short-lived memory", "data minimization"],
        ["localstorage", "token", "xss"],
    ),
    "sensitive_logging_leakage": AttackClass(
        "sensitive_logging_leakage",
        "Sensitive data leakage into Sentry/logging",
        "Telemetry may capture credentials, headers, replay text, enrollment IDs, or result data.",
        ["beforeSend scrubbing", "denylisted headers", "masked replay", "low sampling"],
        ["information disclosure", "log", "credential"],
    ),
    "auth_session_weakness": AttackClass(
        "auth_session_weakness",
        "Auth/session weaknesses",
        "Authentication, CAPTCHA, or session flows may allow replay, enumeration, or weak denial behavior.",
        ["rate limits", "session binding", "generic errors", "secure cookies"],
        ["authentication", "session", "bruteforce"],
    ),
    "bruteforce_rate_limit": AttackClass(
        "bruteforce_rate_limit",
        "Brute-force/rate-limit weaknesses",
        "Login-like or result lookup flows may permit repeated guesses or credential stuffing.",
        ["per-account limits", "per-IP limits", "lockout policy", "CAPTCHA binding"],
        ["brute force", "login", "scanner"],
    ),
    "username_profile_enumeration": AttackClass(
        "username_profile_enumeration",
        "Username/profile enumeration",
        "Profile routes may reveal whether a username/enrollment exists.",
        ["generic errors", "uniform timing", "rate limits", "private profile data auth"],
        ["enumeration", "user"],
    ),
    "vulnerable_dependency_cve": AttackClass(
        "vulnerable_dependency_cve",
        "Vulnerable dependency/CVE match",
        "A fingerprinted product or dependency matches public vulnerability metadata.",
        ["version inventory", "patching", "virtual patching", "safe version checks"],
        ["cve", "rce", "vulnerability"],
    ),
    "misconfigured_cloud_storage": AttackClass(
        "misconfigured_cloud_storage",
        "Misconfigured cloud/storage permissions",
        "Object storage may expose private files or allow unintended writes.",
        ["private buckets", "object ACL review", "signed URL expiry", "deny public writes"],
        ["s3", "bucket", "storage", "public"],
    ),
    "api_surface": AttackClass(
        "api_surface",
        "API surface",
        "API routes need explicit auth, content type, cache, and CORS validation.",
        ["inventory", "auth required", "security headers", "cache-control"],
        ["api", "http"],
    ),
    "api_surface_public_read": AttackClass(
        "api_surface_public_read",
        "Public read API surface",
        "Read endpoints may be intentionally public but should be inventoried and cached safely.",
        ["data classification", "cache-control", "CORS", "response minimization"],
        ["api", "http"],
    ),
    "sensitive_data_exposure": AttackClass(
        "sensitive_data_exposure",
        "Sensitive data exposure",
        "Sensitive student/result or file data may be exposed through client, API, storage, or telemetry behavior.",
        ["data minimization", "object auth", "cache-control", "logging scrubbers"],
        ["information disclosure", "file disclosure"],
    ),
}


def taxonomy_for(attack_class: str) -> AttackClass:
    return ATTACK_TAXONOMY.get(
        attack_class,
        AttackClass(
            attack_class,
            attack_class.replace("_", " ").title(),
            "Assessed through generic web application risk taxonomy.",
            ["manual verification", "least privilege", "defense in depth"],
            [attack_class.replace("_", " ")],
        ),
    )

