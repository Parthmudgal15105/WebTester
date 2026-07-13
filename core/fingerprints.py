"""Stable finding and evidence fingerprints for retest and report diffing."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Mapping
from urllib.parse import parse_qsl, urlparse, urlunparse


FINGERPRINT_VERSION = "1"
VOLATILE_QUERY_KEYS = {
    "access_token",
    "auth",
    "code",
    "expires",
    "jwt",
    "nonce",
    "password",
    "signature",
    "sig",
    "state",
    "timestamp",
    "token",
}
UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b", re.I)
HEX_RE = re.compile(r"\b[0-9a-f]{16,}\b", re.I)
NUMBER_RE = re.compile(r"(?<![a-z])\d+(?![a-z])", re.I)
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*\b")
ISO_TIME_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ][0-9:.+-]+Z?\b", re.I)


def finding_fingerprint(finding: Any) -> str:
    """Return a stable identity independent of timestamps, secrets, and volatile IDs."""
    data = _mapping(finding)
    metadata = data.get("metadata") or {}
    explicit_key = metadata.get("finding_key") or metadata.get("rule_id") or ""
    identity = {
        "version": FINGERPRINT_VERSION,
        "scanner": _token(data.get("scanner")),
        "category": _token(data.get("category")),
        "cwe": _token(data.get("cwe_id")),
        "location": normalize_finding_url(data.get("url") or metadata.get("endpoint") or ""),
        "rule": _token(explicit_key),
        "title": normalize_semantic_text(data.get("title") or ""),
    }
    digest = hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return f"wtf{FINGERPRINT_VERSION}_{digest[:24]}"


def evidence_fingerprint(finding: Any) -> str:
    """Hash stable evidence fields for change detection without storing raw secrets."""
    data = _mapping(finding)
    metadata = data.get("metadata") or {}
    stable = {
        "evidence": normalize_semantic_text(data.get("evidence") or ""),
        "response_type": data.get("response_type") or "",
        "status_code": metadata.get("status_code"),
        "body_hash": metadata.get("body_hash") or "",
        "response_length": metadata.get("response_length"),
        "baseline_similarity": metadata.get("baseline_similarity"),
    }
    return hashlib.sha256(json.dumps(stable, sort_keys=True, default=str).encode()).hexdigest()[:24]


def legacy_finding_fingerprint(finding: Any) -> str:
    """P0/legacy 16-character identity used only to match older reports."""
    data = _mapping(finding)
    raw = "|".join(
        [
            str(data.get("title") or ""),
            str(data.get("url") or ""),
            str(data.get("cwe_id") or ""),
            str(data.get("scanner") or ""),
        ]
    )
    return hashlib.sha256(raw.encode("utf-8", errors="ignore")).hexdigest()[:16]


def normalize_finding_url(value: Any) -> str:
    if not value:
        return ""
    try:
        parsed = urlparse(str(value))
        host = (parsed.hostname or "").lower().rstrip(".")
        port = parsed.port
    except ValueError:
        return normalize_semantic_text(value)
    if not parsed.scheme or not host:
        return _normalize_path(str(value))
    netloc = host
    if port and not ((parsed.scheme == "https" and port == 443) or (parsed.scheme == "http" and port == 80)):
        netloc = f"{host}:{port}"
    query_keys = sorted(
        {
            key.lower()
            for key, _ in parse_qsl(parsed.query, keep_blank_values=True)
            if key.lower() not in VOLATILE_QUERY_KEYS
        }
    )
    return urlunparse((parsed.scheme.lower(), netloc, _normalize_path(parsed.path), "", "&".join(query_keys), ""))


def normalize_semantic_text(value: Any) -> str:
    text = str(value or "").lower()
    text = re.sub(
        r"\b(token|secret|password|authorization|cookie|api[_-]?key|signature)\s*[:=]\s*[^\s,;]+",
        r"\1=secret",
        text,
        flags=re.I,
    )
    text = JWT_RE.sub(" token ", text)
    text = ISO_TIME_RE.sub(" timestamp ", text)
    text = UUID_RE.sub(" uuid ", text)
    text = HEX_RE.sub(" hex ", text)
    text = NUMBER_RE.sub(" n ", text)
    text = re.sub(r"https?://[^\s\]\[()'\"<>]+", lambda match: normalize_finding_url(match.group(0)), text)
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def fingerprint_for_report_item(item: Mapping[str, Any]) -> str:
    metadata = item.get("metadata") or {}
    existing = str(metadata.get("fingerprint") or item.get("fingerprint") or "")
    return existing if existing.startswith(f"wtf{FINGERPRINT_VERSION}_") else finding_fingerprint(item)


def _normalize_path(path: str) -> str:
    path = UUID_RE.sub("{uuid}", path or "/")
    path = HEX_RE.sub("{hex}", path)
    segments = []
    for segment in path.split("/"):
        segments.append("{id}" if segment.isdigit() else segment)
    normalized = re.sub(r"/+", "/", "/".join(segments))
    return normalized or "/"


def _mapping(value: Any) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return dict(value)
    if hasattr(value, "to_dict"):
        return value.to_dict()
    return dict(vars(value))


def _token(value: Any) -> str:
    return re.sub(r"[^a-z0-9_.:-]+", "_", str(value or "").lower()).strip("_")
