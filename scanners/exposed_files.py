"""
Scanner: Exposed Files & Sensitive Paths

Findings require file-specific content signatures. A 200 response alone is not
evidence of exposure because many frontend stacks return app shells or custom
404 pages for every path.
"""

import json
import re
from collections import defaultdict
from typing import Any

from core.finding import Finding
from core.baseline import is_same_as_homepage
from core.response_classifier import ResponseType, classify_response, response_signature
from core.scanner_registry import scanner_metadata
from core.utils import join_url, truncate


SCANNER_METADATA = scanner_metadata("exposed_files")

ENV_MARKERS = (
    "DATABASE_URL=",
    "DB_PASSWORD=",
    "PASSWORD=",
    "JWT_SECRET=",
    "SECRET_KEY=",
    "API_KEY=",
    "AWS_ACCESS_KEY_ID=",
    "MONGO_URI=",
    "REDIS_URL=",
    "PRIVATE_KEY=",
)

PRIVATE_KEY_MARKERS = (
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----BEGIN OPENSSH PRIVATE KEY-----",
)

SQL_MARKERS = (
    "CREATE TABLE",
    "INSERT INTO",
    "DROP TABLE",
    "mysqldump",
    "PostgreSQL database dump",
)

API_DOC_PATHS = {
    "/swagger",
    "/swagger-ui",
    "/swagger-ui.html",
    "/api/docs",
    "/openapi.json",
    "/openapi.yaml",
    "/graphql",
    "/graphiql",
    "/graphql/console",
}

ADMIN_PATHS = {"/admin", "/admin/login", "/administrator", "/dashboard", "/cpanel", "/phpmyadmin"}

DEBUG_PATHS = {
    "/debug",
    "/trace",
    "/actuator",
    "/actuator/health",
    "/actuator/env",
    "/__debug__",
    "/elmah.axd",
    "/phpinfo.php",
    "/info.php",
}


def validate_file_content(path, text):
    """Return True only when the body matches the requested sensitive file type."""
    matched, _ = file_content_match(path, text)
    return matched


def file_content_match(path, text):
    if not text:
        return False, ""

    normalized_path = _normalize_path(path)
    text_lower = text.lower()

    if normalized_path in {"/.env", "/env"}:
        matched = [marker for marker in ENV_MARKERS if marker in text]
        return bool(matched), f"Matched file signature: env markers {matched}"

    if normalized_path == "/.git/config":
        required = ("[core]", "repositoryformatversion")
        supporting = ("filemode", "logallrefupdates", "bare =", "[remote ", "url =")
        git_matched = all(marker in text_lower for marker in required) and any(
            marker in text_lower for marker in supporting
        )
        return git_matched, "Matched file signature: .git/config core metadata"

    if normalized_path == "/.git/head":
        return text.strip().startswith("ref: refs/heads/"), "Matched file signature: .git/HEAD branch ref"

    if normalized_path in {"/backup.sql", "/dump.sql", "/database.sql"}:
        sql_matches = [marker for marker in SQL_MARKERS if marker.lower() in text_lower]
        return bool(sql_matches), f"Matched file signature: SQL dump markers {sql_matches}"

    if normalized_path in {"/.ssh/id_rsa", "/id_rsa"} or normalized_path.endswith(".pem"):
        private_key_matches = [marker for marker in PRIVATE_KEY_MARKERS if marker in text]
        return bool(private_key_matches), f"Matched file signature: private key markers {private_key_matches}"

    if normalized_path in {"/package.json", "/package-lock.json"}:
        try:
            data = json.loads(text)
        except ValueError:
            return False, ""
        has_package_fields = (
            isinstance(data, dict)
            and "name" in data
            and "version" in data
            and "scripts" in data
            and ("dependencies" in data or "devDependencies" in data)
        )
        return has_package_fields, "Valid package JSON with name, version, scripts, and dependencies"

    if normalized_path == "/composer.json":
        try:
            data = json.loads(text)
        except ValueError:
            return False, ""
        has_composer_fields = isinstance(data, dict) and "require" in data and ("name" in data or "autoload" in data)
        return has_composer_fields, "Matched file signature: composer manifest JSON"

    if normalized_path == "/dockerfile":
        dockerfile_matched = all(marker in text for marker in ("FROM ",)) and any(
            marker in text for marker in ("RUN ", "COPY ", "CMD ", "ENTRYPOINT ")
        )
        return dockerfile_matched, "Matched file signature: Dockerfile instructions"

    if normalized_path == "/docker-compose.yml":
        compose_matched = "services:" in text_lower and (
            "version:" in text_lower or "image:" in text_lower or "build:" in text_lower
        )
        return compose_matched, "Matched file signature: docker-compose services"

    return False, ""


def scan_exposed_files(client, base_url, paths, baseline_404=None, homepage_response=None):
    findings = []
    soft_404_observations = []
    spa_observations = []

    for path in paths:
        url = join_url(base_url, path)
        res = client.request("GET", url)
        if not res:
            continue

        classification = classify_response(res, baseline_404)
        response_type = classification["type"]
        status = res.status_code
        normalized_path = _normalize_path(path)

        if response_type == ResponseType.SOFT_404:
            soft_404_observations.append((path, url, res, classification))
            continue

        if response_type == ResponseType.SPA_FALLBACK:
            spa_observations.append((path, url, res, classification))
            continue

        if is_same_as_homepage(res, homepage_response):
            spa_observations.append(
                (
                    path,
                    url,
                    res,
                    {
                        **classification,
                        "type": ResponseType.SPA_FALLBACK,
                        "reasons": classification.get("reasons", []) + ["High similarity to homepage response"],
                    },
                )
            )
            continue

        if status != 200:
            continue

        if normalized_path in API_DOC_PATHS:
            finding = _api_docs_finding(path, url, res, classification)
            if finding:
                findings.append(finding)
            continue

        if normalized_path in ADMIN_PATHS:
            finding = _admin_finding(path, url, res, classification)
            if finding:
                findings.append(finding)
            continue

        matched, match_evidence = file_content_match(path, res.text)
        if matched:
            findings.append(_file_exposure_finding(path, url, res, classification, match_evidence))
            continue

        if normalized_path in DEBUG_PATHS:
            finding = _debug_endpoint_finding(path, url, res, classification)
            if finding:
                findings.append(finding)
            continue

        if normalized_path in {"/robots.txt", "/sitemap.xml"} and _looks_like_recon_file(normalized_path, res.text):
            findings.append(
                Finding(
                    title=f"Reconnaissance file found: {path}",
                    severity="Info",
                    category="Information Disclosure",
                    description="Robots.txt or sitemap content is publicly accessible and may reveal site structure.",
                    evidence=f"Status: {status}, Content-Type: {classification['content_type']}",
                    recommendation="Review the file for sensitive paths. Do not rely on robots.txt for access control.",
                    url=url,
                    confidence="High",
                    status="informational",
                    response_type=response_type,
                    false_positive_risk="Low",
                )
            )

    if soft_404_observations:
        findings.append(_grouped_soft_404_finding(soft_404_observations))

    if spa_observations:
        findings.append(_grouped_spa_fallback_finding(spa_observations))

    return findings


def _file_exposure_finding(path, url, response, classification, match_evidence):
    normalized_path = _normalize_path(path)
    severity = "Critical"
    title = f"Critical file exposed: {path}"
    category = "Exposure"
    cwe_id = "CWE-538"

    if normalized_path in {"/package.json", "/package-lock.json", "/composer.json"}:
        severity = "Low"
        title = f"Package manifest exposed: {path}"
        category = "Information Disclosure"
        cwe_id = "CWE-200"

    return Finding(
        title=title,
        severity=severity,
        category=category,
        description=f"The path {path} returned content matching the expected sensitive file format.",
        evidence=(
            f"{match_evidence}\n"
            f"Status: {response.status_code}\n"
            f"Content-Type: {classification['content_type']}\n"
            f"Size: {len(response.text)} bytes\n"
            f"Preview: {truncate(response.text, 180)}"
        ),
        recommendation="Remove the file from the web root and deny direct access at the web server or CDN layer.",
        url=url,
        confidence="High",
        status="confirmed",
        response_type=classification["type"],
        manual_verification_required=False,
        false_positive_risk="Low",
        cwe_id=cwe_id,
        owasp_category="A01:2021 Broken Access Control",
        verification_steps=[f"curl -i '{url}'"],
    )


def _api_docs_finding(path, url, response, classification):
    text = response.text
    text_lower = text.lower()
    normalized_path = _normalize_path(path)
    evidence = ""

    if normalized_path == "/openapi.json":
        try:
            data = json.loads(text)
        except ValueError:
            return None
        if isinstance(data, dict) and ("openapi" in data or "swagger" in data):
            evidence = "Valid OpenAPI JSON with openapi/swagger field"
        else:
            return None
    elif normalized_path in {"/swagger", "/swagger-ui", "/swagger-ui.html"}:
        if "swagger ui" in text_lower or "swagger-ui" in text_lower:
            evidence = "Swagger UI markers found in HTML"
        else:
            return None
    elif normalized_path == "/api/docs":
        doc_markers = (
            "api documentation",
            "swagger",
            "openapi",
            "redoc",
            "endpoint",
            "request body",
            "response schema",
        )
        matched = [marker for marker in doc_markers if marker in text_lower]
        if len(matched) >= 2:
            evidence = f"API documentation markers found: {matched}"
        else:
            return None
    elif normalized_path in {"/graphql", "/graphiql", "/graphql/console"}:
        graphql_markers = ("graphql", "graphiql", "__schema", "query", "mutation")
        matched = [marker for marker in graphql_markers if marker in text_lower]
        if len(matched) >= 2:
            evidence = f"GraphQL-specific markers found: {matched}"
        else:
            return None
    else:
        return None

    return Finding(
        title=f"API documentation exposed: {path}",
        severity="Medium",
        category="API Security",
        description="Public API documentation may reveal endpoints, schemas, and attack surface.",
        evidence=f"{evidence}\nStatus: {response.status_code}\nContent-Type: {classification['content_type']}",
        recommendation="Protect production API documentation behind authentication or IP allowlists.",
        url=url,
        confidence="High",
        status="confirmed",
        response_type=classification["type"],
        false_positive_risk="Low",
        cwe_id="CWE-200",
        owasp_category="A05:2021 Security Misconfiguration",
    )


def _admin_finding(path, url, response, classification):
    text = response.text
    haystack = f"{classification.get('title', '')} {text[:5000]}".lower()
    normalized_path = _normalize_path(path)
    markers_by_path = {
        "/phpmyadmin": ("phpmyadmin",),
        "/cpanel": ("cpanel",),
    }
    generic_admin_markers = ("admin login", "administrator", "admin dashboard", "dashboard", "control panel")
    expected = markers_by_path.get(normalized_path, generic_admin_markers)

    if not any(marker in haystack for marker in expected):
        return None

    severity = "Medium"
    status = "suspected"
    confidence = "Medium"
    manual = True
    if classification["type"] == ResponseType.LOGIN_PAGE:
        evidence = "Admin path returned a login page with admin-specific markers"
    else:
        evidence = "Admin-specific page markers found"
        status = "confirmed"
        confidence = "High"
        manual = False

    return Finding(
        title=f"Admin interface reachable: {path}",
        severity=severity,
        category="Exposure",
        description="An admin interface appears reachable from the public target.",
        evidence=f"{evidence}\nStatus: {response.status_code}\nContent-Type: {classification['content_type']}\nTitle: {classification.get('title', '')}",
        recommendation="Require MFA, strong authentication, and IP allowlisting for administrative interfaces.",
        url=url,
        confidence=confidence,
        status=status,
        response_type=classification["type"],
        manual_verification_required=manual,
        false_positive_risk="Medium" if manual else "Low",
        cwe_id="CWE-284",
        owasp_category="A01:2021 Broken Access Control",
    )


def _debug_endpoint_finding(path, url, response, classification):
    text_lower = response.text.lower()
    debug_markers = (
        "phpinfo()",
        "environment",
        "heap",
        "thread dump",
        "actuator",
        "trace",
        "debug",
        "system properties",
    )
    matched = [marker for marker in debug_markers if marker in text_lower]
    if not matched:
        return None

    return Finding(
        title=f"Debug/monitoring endpoint exposed: {path}",
        severity="High",
        category="Exposure",
        description="Debug or monitoring endpoint returned debug-specific content.",
        evidence=f"Matched file signature: debug markers {matched}\nStatus: {response.status_code}\nContent-Type: {classification['content_type']}",
        recommendation="Disable debug endpoints in production or restrict them to internal networks.",
        url=url,
        confidence="High",
        status="confirmed",
        response_type=classification["type"],
        false_positive_risk="Low",
        cwe_id="CWE-215",
        owasp_category="A05:2021 Security Misconfiguration",
    )


def _grouped_soft_404_finding(observations):
    signatures: dict[Any, dict[str, Any]] = defaultdict(lambda: {"count": 0, "sample_paths": [], "signature": None})
    sample_paths: list[str] = []

    for path, _, response, classification in observations:
        sig = response_signature(response, classification)
        key = (sig["status_code"], sig["content_type"], sig["title"], sig["hash"])
        signatures[key]["count"] += 1
        signatures[key]["signature"] = sig
        if len(signatures[key]["sample_paths"]) < 10:
            signatures[key]["sample_paths"].append(path)
        if len(sample_paths) < 10:
            sample_paths.append(path)

    signature_rows = []
    for group in signatures.values():
        sig = group["signature"]
        signature_rows.append(
            {
                "count": group["count"],
                "sample_paths": group["sample_paths"],
                "status_code": sig["status_code"],
                "content_type": sig["content_type"],
                "body_length": sig["body_length"],
                "title": sig["title"],
                "hash": sig["hash"],
                "matched_indicators": sig["matched_indicators"],
            }
        )

    evidence = {
        "affected_paths_count": len(observations),
        "sample_paths": sample_paths,
        "response_signatures": signature_rows,
    }

    return Finding(
        title="Soft 404 behavior detected on missing paths",
        severity="Info",
        category="Information Disclosure",
        description="The server returned 200-style missing-resource pages for paths that should not exist.",
        evidence=json.dumps(evidence, indent=2),
        recommendation="Configure server to return real 404 for missing resources.",
        confidence="High",
        status="informational",
        response_type=ResponseType.SOFT_404,
        manual_verification_required=False,
        false_positive_risk="Low",
        metadata={"affected_paths_count": len(observations), "sample_paths": sample_paths},
    )


def _grouped_spa_fallback_finding(observations):
    sample_paths = [path for path, _, _, _ in observations[:10]]
    evidence = {
        "affected_paths_count": len(observations),
        "sample_paths": sample_paths,
        "reason": "Homepage or SPA app shell returned for sensitive-file/API-like paths",
    }
    return Finding(
        title="Homepage/SPA fallback returned 200 for non-frontend paths",
        severity="Info",
        category="Exposure",
        description="Sensitive-file or API documentation paths returned the homepage/app shell, not the requested resource.",
        evidence=json.dumps(evidence, indent=2),
        recommendation="No exposure confirmed. Consider returning 404 for missing non-frontend resources to reduce scanner and search-engine noise.",
        confidence="High",
        status="false_positive_suppressed",
        response_type=ResponseType.SPA_FALLBACK,
        manual_verification_required=False,
        false_positive_risk="High",
        metadata={"affected_paths_count": len(observations), "sample_paths": sample_paths},
    )


def _looks_like_recon_file(path, text):
    text_lower = text.lower()
    if path == "/robots.txt":
        return "user-agent:" in text_lower or "disallow:" in text_lower or "sitemap:" in text_lower
    if path == "/sitemap.xml":
        return "<urlset" in text_lower or "<sitemapindex" in text_lower
    return False


def _normalize_path(path):
    return re.sub(r"/+", "/", "/" + (path or "").split("?", 1)[0].strip("/")).lower()
