from __future__ import annotations

import os
from typing import Any
from urllib.parse import urlparse

from core.http_client import HttpClient

from .models import ObservedFinding
from .secret_utils import redact_secret


# AUTHENTICATED-SAFE: optional Supabase requests are read-only and run only when
# SECURITY_SCANNER_ALLOW_SUPABASE_READONLY=true is set with explicit credentials.


def supabase_rls_checklist() -> ObservedFinding:
    return ObservedFinding(
        finding_id="supabase-rls-storage-checklist",
        title="Supabase RLS and storage policy verification required",
        attack_class="weak_supabase_rls_storage",
        observed_evidence=(
            "Client-visible Supabase URL/key material requires table RLS and storage policy verification."
        ),
        source="supabase_checklist",
        severity="Medium",
        confidence="Medium",
        evidence_strength="inferred",
        proof_level="P2",
        impact=["data_exposure", "privilege_escalation"],
        missing_controls=[
            "RLS enabled on all private tables",
            "least-privilege table policies",
            "private storage buckets",
            "short-lived signed URLs",
            "anonymous access limited to expected public objects",
        ],
        remediation=(
            "Verify every table with private data has RLS enabled and explicit policies. "
            "Keep storage buckets private by default and issue short-lived signed URLs for user-owned objects."
        ),
        owner="backend",
        priority="P1",
    )


def run_supabase_readonly_checks(env: dict[str, str] | None = None) -> list[ObservedFinding]:
    env = env or os.environ
    if str(env.get("SECURITY_SCANNER_ALLOW_SUPABASE_READONLY", "")).lower() not in {"1", "true", "yes"}:
        return [supabase_rls_checklist()]

    url = (env.get("SECURITY_SCANNER_SUPABASE_URL") or "").rstrip("/")
    anon_key = env.get("SECURITY_SCANNER_SUPABASE_ANON_KEY") or ""
    service_key = env.get("SECURITY_SCANNER_SUPABASE_SERVICE_ROLE_KEY") or ""
    findings = [supabase_rls_checklist()]
    if not url or not anon_key:
        findings.append(
            ObservedFinding(
                finding_id="supabase-readonly-env-missing",
                title="Supabase read-only verification skipped",
                attack_class="weak_supabase_rls_storage",
                observed_evidence="SECURITY_SCANNER_SUPABASE_URL and SECURITY_SCANNER_SUPABASE_ANON_KEY are required for read-only checks.",
                source="supabase_readonly",
                severity="Info",
                confidence="High",
                evidence_strength="inferred",
                remediation="Set explicit Supabase read-only verification environment variables only in authorized environments.",
                owner="backend",
                priority="P3",
            )
        )
        return findings

    hostname = urlparse(url).hostname or ""
    allow_private = str(env.get("WEBTESTER_ALLOW_PRIVATE_TARGETS", "")).lower() in {"1", "true", "yes"}
    anon_client = _supabase_client(hostname, anon_key, allow_private)
    findings.extend(_fetch_postgrest_openapi(anon_client, url, anon_key))
    if service_key:
        service_client = _supabase_client(hostname, service_key, allow_private)
        findings.extend(_fetch_storage_buckets(service_client, url, service_key))
    return findings


def _supabase_client(hostname: str, key: str, allow_private: bool) -> HttpClient:
    return HttpClient(
        timeout=8,
        delay_seconds=0.2,
        max_retries=1,
        allowed_hosts=[hostname],
        allowed_auth_domains=[hostname],
        auth_headers={"apikey": key, "Authorization": f"Bearer {key}"},
        auth_profile_name="supabase_readonly",
        allow_private_targets=allow_private,
        global_request_limit=2,
        per_host_request_limit=2,
        per_endpoint_request_limit=1,
    )


def _fetch_postgrest_openapi(client: HttpClient, url: str, anon_key: str) -> list[ObservedFinding]:
    findings = []
    response = client.request("GET", f"{url}/rest/v1/")
    if response is None:
        return [
            _supabase_info("supabase-openapi-error", "Supabase OpenAPI read-only check was blocked or failed safely.")
        ]

    if response.status_code == 200:
        tables = _table_names_from_openapi(response)
        findings.append(
            ObservedFinding(
                finding_id="supabase-public-schema-visible",
                title="Supabase public schema metadata is readable with anon key",
                attack_class="weak_supabase_rls_storage",
                observed_evidence=f"Anon key {redact_secret(anon_key)} can read PostgREST schema metadata; tables discovered: {', '.join(tables[:15]) or '<none parsed>'}",
                source="supabase_readonly",
                severity="Info",
                confidence="Medium",
                evidence_strength="authenticated_safe",
                proof_level="P2",
                impact=["data_exposure"],
                remediation="Schema metadata visibility is common; verify RLS and policies on every table that contains private data.",
                owner="backend",
                priority="P3",
                metadata={"table_count": len(tables), "tables": tables[:50]},
            )
        )
    elif response.status_code in {401, 403}:
        findings.append(
            _supabase_info(
                "supabase-openapi-restricted",
                "PostgREST schema metadata is not publicly readable with anon credentials.",
            )
        )
    else:
        findings.append(
            _supabase_info(
                "supabase-openapi-unexpected", f"PostgREST schema metadata returned HTTP {response.status_code}."
            )
        )
    return findings


def _fetch_storage_buckets(client: HttpClient, url: str, service_key: str) -> list[ObservedFinding]:
    response = client.request("GET", f"{url}/storage/v1/bucket")
    if response is None:
        return [
            _supabase_info("supabase-storage-error", "Supabase storage read-only check was blocked or failed safely.")
        ]

    if response.status_code != 200:
        return [
            _supabase_info(
                "supabase-storage-unavailable", f"Storage bucket listing returned HTTP {response.status_code}."
            )
        ]
    try:
        buckets: list[dict[str, Any]] = response.json()
    except ValueError:
        buckets = []
    public_buckets = [bucket.get("name", "") for bucket in buckets if bucket.get("public")]
    severity = "Medium" if public_buckets else "Info"
    return [
        ObservedFinding(
            finding_id="supabase-storage-bucket-public-status",
            title="Supabase storage bucket public/private status reviewed",
            attack_class="misconfigured_cloud_storage",
            observed_evidence=(
                f"Service key {redact_secret(service_key)} listed {len(buckets)} bucket(s); "
                f"public buckets: {', '.join(public_buckets) or '<none>'}."
            ),
            source="supabase_readonly",
            severity=severity,
            confidence="Medium",
            evidence_strength="authenticated_safe",
            proof_level="P2",
            impact=["file_disclosure", "data_exposure"],
            missing_controls=["private storage buckets"] if public_buckets else [],
            compensating_controls=["private storage buckets"] if not public_buckets else [],
            remediation="Keep buckets containing student/result/uploaded files private and serve via short-lived signed URLs.",
            owner="backend",
            priority="P2" if public_buckets else "P3",
            metadata={"bucket_count": len(buckets), "public_buckets": public_buckets},
        )
    ]


def _table_names_from_openapi(response: Any) -> list[str]:
    try:
        data = response.json()
    except ValueError:
        return []
    paths = data.get("paths", {}) if isinstance(data, dict) else {}
    names = []
    for path in paths:
        if path.startswith("/") and path.count("/") == 1:
            names.append(path.lstrip("/"))
    return sorted(set(names))


def _supabase_info(finding_id: str, evidence: str) -> ObservedFinding:
    return ObservedFinding(
        finding_id=finding_id,
        title="Supabase read-only verification note",
        attack_class="weak_supabase_rls_storage",
        observed_evidence=evidence,
        source="supabase_readonly",
        severity="Info",
        confidence="Medium",
        evidence_strength="authenticated_safe",
        proof_level="P2",
        remediation="Use the Supabase dashboard or SQL inspection to confirm RLS, policies, and bucket status.",
        owner="backend",
        priority="P3",
    )
