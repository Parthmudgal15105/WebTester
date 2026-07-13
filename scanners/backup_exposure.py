"""
Scanner: Public Backup Exposure

Confirms public backup files/directories only with file signatures, SQL
markers, or directory-listing evidence. A 200 response alone is ignored.
"""

from core.baseline import is_same_as_homepage
from core.evidence_store import redact_evidence
from core.finding import Finding
from core.response_classifier import ResponseType, classify_response
from core.scanner_registry import scanner_metadata
from core.utils import join_url


SCANNER_METADATA = scanner_metadata("backup_exposure")

BACKUP_PATHS = [
    "/backup.zip",
    "/backup.tar.gz",
    "/site-backup.zip",
    "/wordpress-backup.zip",
    "/db.sql",
    "/database.sql",
    "/dump.sql",
    "/backup.sql",
    "/wp-content/backups/",
    "/wp-content/backup-db/",
    "/wp-content/uploads/backup/",
    "/wp-content/boldgrid_backup/",
    "/wp-content/updraft/",
    "/wp-content/ai1wm-backups/",
]

SQL_INDICATORS = ("CREATE TABLE", "INSERT INTO", "wp_users", "wp_options", "MySQL dump")
DIRECTORY_INDICATORS = ("Index of", "Parent Directory", ".zip", ".sql", "backup")


def scan_backup_exposure(client, base_url, baseline_404=None, homepage_response=None, paths=None):
    findings = []
    for path in paths or BACKUP_PATHS:
        url = join_url(base_url, path)
        res = client.request("GET", url)
        if not res or getattr(res, "status_code", None) != 200:
            continue

        classification = classify_response(res, baseline_404)
        if classification["type"] in {ResponseType.SOFT_404, ResponseType.SPA_FALLBACK}:
            continue
        if is_same_as_homepage(res, homepage_response):
            continue

        matched = backup_evidence_type(res, path)
        if not matched:
            continue

        findings.append(
            Finding(
                title="Public backup file or directory exposed",
                severity="High",
                confidence="High",
                category="Backup Exposure",
                description="A public backup file or backup directory was confirmed with content-specific evidence.",
                evidence=_evidence(path, res, classification, matched),
                recommendation="Move backups outside web root, deny public access, remove exposed files, rotate secrets, and review logs.",
                url=url,
                status="confirmed",
                response_type=classification["type"],
                false_positive_risk="Low",
                cwe_id="CWE-200",
                owasp_category="A05:2021 Security Misconfiguration",
                scanner="backup_exposure",
                safe_check=True,
            )
        )

    return findings


def backup_evidence_type(response, path=""):
    content_type = (getattr(response, "headers", {}) or {}).get("Content-Type", "").lower()
    body = getattr(response, "content", None)
    if body is None:
        body = (getattr(response, "text", "") or "").encode("utf-8", errors="ignore")
    text = getattr(response, "text", "") or body[:4096].decode("utf-8", errors="ignore")
    text_lower = text.lower()
    path_lower = (path or "").lower()

    if path_lower.endswith(".zip") or "zip" in content_type:
        if body.startswith(b"PK\x03\x04") or body.startswith(b"PK\x05\x06") or "application/zip" in content_type:
            return ["zip magic/content-type"]

    if path_lower.endswith((".sql", ".gz")) or "sql" in path_lower or "gzip" in content_type:
        matched_sql = [marker for marker in SQL_INDICATORS if marker.lower() in text_lower]
        if matched_sql:
            return [f"SQL indicators: {matched_sql}"]

    matched_directory = [marker for marker in DIRECTORY_INDICATORS if marker.lower() in text_lower]
    if (
        "index of" in text_lower
        and "parent directory" in text_lower
        and any(marker in text_lower for marker in (".zip", ".sql", "backup"))
    ):
        return [f"Directory listing indicators: {matched_directory}"]

    return []


def _evidence(path, response, classification, matched):
    snippet = redact_evidence((getattr(response, "text", "") or "")[:260])
    return (
        f"Path checked: {path}\n"
        f"Status: {getattr(response, 'status_code', '')}\n"
        f"Content-Type: {classification.get('content_type', '')}\n"
        f"Matched indicators: {matched}\n"
        f"Snippet: {snippet}"
    )
