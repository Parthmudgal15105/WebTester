"""
Evidence redaction helpers.

Reports should contain enough evidence to support a finding without storing
full secrets, bearer tokens, private keys, cookies, or passwords.
"""

import copy
import re
from typing import Any, Dict


SENSITIVE_ASSIGNMENT = re.compile(
    r"(?i)\b("
    r"[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY|JWT[_-]?SECRET|"
    r"ACCESS[_-]?KEY|DATABASE[_-]?URL|CONNECTION[_-]?STRING)[A-Z0-9_-]*"
    r"\s*[:=]\s*)(['\"]?)([^\s,'\"}]+)"
)

REDACTION_PATTERNS = [
    (re.compile(r"(?i)(Authorization:\s*)[^\n]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(Cookie:\s*)[^\n]+"), r"\1[REDACTED]"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "[REDACTED_AWS_ACCESS_KEY]"),
    (re.compile(r"ASIA[0-9A-Z]{16}"), "[REDACTED_AWS_SESSION_KEY]"),
    (re.compile(r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*\b"), "[REDACTED_JWT]"),
    (re.compile(r"\$P\$[./A-Za-z0-9]{20,}"), "[REDACTED_WORDPRESS_HASH]"),
    (re.compile(r"\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}"), "[REDACTED_BCRYPT_HASH]"),
    (re.compile(r"(?i)\b[a-f0-9]{32}:[a-f0-9]{32,}\b"), "[REDACTED_HASH]"),
]


def redact_evidence(value: Any, max_length: int = 1200) -> str:
    """Redact sensitive values and return a bounded string."""
    text = "" if value is None else str(value)
    text = SENSITIVE_ASSIGNMENT.sub(r"\1\2[REDACTED]", text)
    for pattern, replacement in REDACTION_PATTERNS:
        text = pattern.sub(replacement, text)
    if len(text) > max_length:
        return text[:max_length] + "..."
    return text


def redacted_finding_dict(finding: Any) -> Dict[str, Any]:
    """Serialize a finding with sensitive evidence fields redacted."""
    data = finding.to_dict() if hasattr(finding, "to_dict") else copy.deepcopy(dict(finding))
    data["evidence"] = redact_evidence(data.get("evidence"))
    for key in ("request_sample", "response_sample"):
        if key in data and data.get(key):
            data[key] = redact_evidence(data.get(key), max_length=1200)
    if "verification_steps" in data:
        data["verification_steps"] = [redact_evidence(step, max_length=500) for step in data.get("verification_steps") or []]
    return data
