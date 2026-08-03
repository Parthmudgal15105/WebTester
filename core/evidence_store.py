"""
Evidence redaction helpers.

Reports should contain enough evidence to support a finding without storing
full secrets, bearer tokens, private keys, cookies, or passwords.
"""

import copy
import re
from typing import Any, Dict
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse


SENSITIVE_ASSIGNMENT = re.compile(
    r"(?i)\b("
    r"['\"]?[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY|JWT[_-]?SECRET|"
    r"ACCESS[_-]?KEY|DATABASE[_-]?URL|CONNECTION[_-]?STRING|SIGNATURE|CREDENTIAL|EMAIL|E[_-]?MAIL|"
    r"PHONE|SSN)[A-Z0-9_-]*['\"]?"
    r"\s*[:=]\s*)(['\"]?)([^\s,'\"}&]+)"
)
URL_PATTERN = re.compile(r"https?://[^\s<>'\"]+", re.I)
QUERY_VALUE_PATTERN = re.compile(r"([?&][A-Za-z0-9_.~-]+)=([^&#\s]+)")

REDACTION_PATTERNS = [
    (re.compile(r"(?i)(Authorization:\s*)[^\n]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(Cookie:\s*)[^\n]+"), r"\1[REDACTED]"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "[REDACTED_AWS_ACCESS_KEY]"),
    (re.compile(r"ASIA[0-9A-Z]{16}"), "[REDACTED_AWS_SESSION_KEY]"),
    (
        re.compile(r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----"),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*\b"), "[REDACTED_JWT]"),
    (re.compile(r"\$P\$[./A-Za-z0-9]{20,}"), "[REDACTED_WORDPRESS_HASH]"),
    (re.compile(r"\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}"), "[REDACTED_BCRYPT_HASH]"),
    (re.compile(r"(?i)\b[a-f0-9]{32}:[a-f0-9]{32,}\b"), "[REDACTED_HASH]"),
]
SENSITIVE_KEYS = {
    "authorization",
    "cookie",
    "set-cookie",
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "private_key",
}


def redact_evidence(value: Any, max_length: int = 1200) -> str:
    """Redact sensitive values and return a bounded string."""
    text = "" if value is None else str(value)
    text = QUERY_VALUE_PATTERN.sub(r"\1=[REDACTED]", text)
    text = SENSITIVE_ASSIGNMENT.sub(r"\1\2[REDACTED]", text)
    for pattern, replacement in REDACTION_PATTERNS:
        text = pattern.sub(replacement, text)
    text = URL_PATTERN.sub(_redact_url_match, text)
    if len(text) > max_length:
        return text[:max_length] + "..."
    return text


def redacted_finding_dict(finding: Any) -> Dict[str, Any]:
    """Serialize a finding with sensitive evidence fields redacted."""
    data = finding.to_dict() if hasattr(finding, "to_dict") else copy.deepcopy(dict(finding))
    data = redact_structure(data)
    data["evidence"] = redact_evidence(data.get("evidence"))
    for key in ("request_sample", "response_sample"):
        if key in data and data.get(key):
            data[key] = redact_evidence(data.get(key), max_length=1200)
    if "verification_steps" in data:
        data["verification_steps"] = [
            redact_evidence(step, max_length=500) for step in data.get("verification_steps") or []
        ]
    return data


def redact_url(value: Any) -> str:
    """Remove all URL query values and fragments while retaining useful parameter names."""
    text = str(value or "")
    try:
        parsed = urlparse(text)
    except ValueError:
        return text
    if parsed.scheme not in {"http", "https"} and not (not parsed.scheme and text.startswith("/")):
        return text
    query = urlencode([(key, "[REDACTED]") for key, _value in parse_qsl(parsed.query, keep_blank_values=True)])
    fragment = "[REDACTED]" if parsed.fragment else ""
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, query, fragment))


def redact_structure(value: Any, max_string_length: int = 4000) -> Any:
    """Recursively redact report metadata while preserving JSON value types."""
    if isinstance(value, dict):
        redacted = {}
        for key, item in value.items():
            if str(key).lower().replace("-", "_") in {item.replace("-", "_") for item in SENSITIVE_KEYS}:
                redacted[key] = "[REDACTED]"
            else:
                redacted[key] = redact_structure(item, max_string_length)
        return redacted
    if isinstance(value, list):
        return [redact_structure(item, max_string_length) for item in value]
    if isinstance(value, tuple):
        return [redact_structure(item, max_string_length) for item in value]
    if isinstance(value, str):
        return redact_evidence(value, max_length=max_string_length)
    return value


def _redact_url_match(match: re.Match[str]) -> str:
    value = match.group(0)
    trailing = ""
    # A closing bracket can be part of our own ``[REDACTED]`` query marker.
    # Stripping it here corrupts the marker when a URL is redacted twice.
    while value and value[-1] in ".,);":
        trailing = value[-1] + trailing
        value = value[:-1]
    return redact_url(value) + trailing
