"""Build redacted endpoint inventory records from canonical scan artifacts."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlparse

from core.evidence_store import redact_url


def build_endpoint_inventory(
    imported_endpoints: Iterable[Any],
    discovered_targets: Iterable[Any],
    findings: Iterable[Any],
    allowed_hosts: Iterable[str],
) -> list[dict[str, Any]]:
    records: dict[tuple[str, str, str], dict[str, Any]] = {}
    allowed = tuple(str(host).lower().rstrip(".") for host in allowed_hosts or ())

    for endpoint in imported_endpoints or ():
        host = str(getattr(endpoint, "host", "") or "").lower().rstrip(".")
        method = str(getattr(endpoint, "method", "") or "").upper()
        path = str(getattr(endpoint, "path", "") or "/")
        item = _record(
            host=host,
            endpoint=path,
            method=method,
            source=Path(str(getattr(endpoint, "source", "import"))).name,
            parameters=list(getattr(endpoint, "parameters", []) or []),
            response_type="",
            auth_required=bool(getattr(endpoint, "auth_required", False)),
            scope=_scope(host, allowed),
            confidence="high",
        )
        records[_key(item)] = item

    for target in discovered_targets or ():
        url = str(getattr(target, "url", "") or "")
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        item = _record(
            host=host,
            endpoint=parsed.path or "/",
            method="",
            source=str(getattr(target, "source", "discovery") or "discovery")[:160],
            parameters=[],
            response_type="",
            auth_required=None,
            scope="first_party" if bool(getattr(target, "in_scope", False)) else "external",
            confidence=str(getattr(target, "confidence", "medium") or "medium").lower(),
        )
        records.setdefault(_key(item), item)

    for finding in findings or ():
        url = str(getattr(finding, "url", "") or "")
        if not url:
            continue
        parsed = urlparse(url)
        metadata = getattr(finding, "metadata", {}) or {}
        http_evidence = metadata.get("http_evidence") if isinstance(metadata, dict) else {}
        http_evidence = http_evidence if isinstance(http_evidence, dict) else {}
        method = str(metadata.get("method") or "").upper()
        if not method:
            request_line = str(http_evidence.get("request") or "")
            method = request_line.split(None, 1)[0].upper() if request_line else ""
        host = (parsed.hostname or "").lower()
        path = parsed.path or "/"
        matching = [
            key for key in records if (not method or key[0] in {method, ""}) and key[1] == host and key[2] == path
        ]
        if matching:
            item = records[matching[0]]
        else:
            item = _record(
                host=host,
                endpoint=path,
                method=method,
                source="finding evidence",
                parameters=[],
                response_type="",
                auth_required=None,
                scope=_scope(host, allowed),
                confidence=str(getattr(finding, "confidence", "Medium") or "Medium").lower(),
            )
            records[_key(item)] = item
        response_type = str(getattr(finding, "response_type", "") or http_evidence.get("response_type") or "")
        if response_type:
            item["response_type"] = response_type
        scanner = str(getattr(finding, "scanner", "") or "")
        if scanner and scanner not in item["tested_scanners"]:
            item["tested_scanners"].append(scanner)

    for item in records.values():
        if item["auth_required"] is True and not item["tested_scanners"]:
            item["untested_risks"].append(
                "Authentication requirement declared; endpoint-specific scanner evidence was not recorded."
            )
        elif not item["tested_scanners"]:
            item["untested_risks"].append("No endpoint-specific scanner evidence was recorded.")
        item["tested_scanners"].sort()

    return sorted(records.values(), key=lambda item: (item["host"], item["endpoint"], item["method"]))


def _record(
    *,
    host: str,
    endpoint: str,
    method: str,
    source: str,
    parameters: list[str],
    response_type: str,
    auth_required: bool | None,
    scope: str,
    confidence: str,
) -> dict[str, Any]:
    return {
        "host": host,
        "endpoint": redact_url(endpoint),
        "source": source,
        "method": method,
        "parameters": sorted({str(parameter) for parameter in parameters if parameter}),
        "response_type": response_type,
        "auth_required": auth_required,
        "tested_scanners": [],
        "untested_risks": [],
        "scope": scope,
        "confidence": confidence if confidence in {"high", "medium", "low"} else "medium",
    }


def _key(item: dict[str, Any]) -> tuple[str, str, str]:
    return str(item["method"]), str(item["host"]), urlparse(str(item["endpoint"])).path or str(item["endpoint"])


def _scope(host: str, allowed_hosts: tuple[str, ...]) -> str:
    if not host:
        return "unknown"
    for allowed in allowed_hosts:
        if host == allowed or (allowed.startswith("*.") and host.endswith(allowed[1:])):
            return "first_party"
    return "external"
