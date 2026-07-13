"""
Scanner: Backend/API Discovery

Discovers likely backend/API targets from a frontend using safe GET/HEAD/OPTIONS
requests only. It does not fuzz, brute force, exploit, or use destructive
methods.
"""

import json
import re
from urllib.parse import urljoin, urlparse

from core.discovered_target import DiscoveredTarget
from core.evidence_store import redact_evidence
from core.finding import Finding
from core.response_classifier import ResponseType, classify_response
from core.scanner_registry import scanner_metadata
from core.utils import join_url
from utils.url_extractor import (
    extract_api_candidates_from_js,
    extract_script_urls,
    extract_urls_from_html,
    get_registrable_domain,
    is_probable_api_url,
    is_third_party_noise,
    normalize_discovered_url,
)


SCANNER_METADATA = scanner_metadata("backend_discovery")

OPENAPI_PATHS = [
    "/swagger",
    "/swagger-ui",
    "/api/docs",
    "/docs",
    "/openapi.json",
    "/swagger.json",
    "/api/swagger.json",
    "/api/openapi.json",
]

METADATA_PATHS = ["/robots.txt", "/sitemap.xml"]
SUBDOMAIN_PREFIXES = ["api", "backend", "server", "app", "admin", "auth"]
SENSITIVE_JSON_KEYS = {
    "email",
    "phone",
    "token",
    "password",
    "secret",
    "apikey",
    "apiKey",
    "accessToken",
    "refreshToken",
    "user_id",
    "role",
    "isAdmin",
}
PUBLIC_JSON_KEYS = {"status", "ok", "health", "version", "name", "description", "title"}


def discover_backend_targets(
    client,
    website_url,
    *,
    homepage_response=None,
    include_external_linked=False,
    discover_subdomains=False,
    max_js_files=20,
    max_discovered_targets=30,
):
    """Return discovered targets and discovery findings."""
    targets = []
    findings = []
    homepage = homepage_response or client.request("GET", website_url)
    if not homepage:
        return targets, findings

    base_url = website_url.rstrip("/")
    html = getattr(homepage, "text", "") or ""

    _add_targets_from_urls(
        targets,
        extract_urls_from_html(html, base_url),
        base_url,
        "html",
        "API-like URL found in HTML source",
        include_external_linked,
        max_discovered_targets,
    )
    _add_external_dependencies_from_text(
        targets, html, base_url, "html", "Third-party dependency URL found in HTML", max_discovered_targets
    )
    _add_targets_from_headers(targets, homepage, base_url, include_external_linked, max_discovered_targets)

    script_urls = [script for script in extract_script_urls(html, base_url) if _same_origin(script, base_url)][
        : max(0, int(max_js_files))
    ]
    for script_url in script_urls:
        res = client.request("GET", script_url)
        if not res or getattr(res, "status_code", None) != 200:
            continue
        for candidate in extract_api_candidates_from_js(getattr(res, "text", "") or "", script_url, base_url):
            _add_target(
                targets,
                candidate["url"],
                base_url,
                "javascript",
                candidate["evidence"],
                include_external_linked,
                max_discovered_targets,
            )
        _add_external_dependencies_from_text(
            targets,
            getattr(res, "text", "") or "",
            base_url,
            "javascript",
            f"Third-party dependency URL found in {script_url}",
            max_discovered_targets,
        )
        if len(targets) >= max_discovered_targets:
            break

    for path in METADATA_PATHS:
        _discover_from_metadata_path(client, targets, base_url, path, include_external_linked, max_discovered_targets)

    openapi_findings = _discover_openapi(client, targets, base_url, include_external_linked, max_discovered_targets)
    findings.extend(openapi_findings)

    if discover_subdomains:
        _discover_subdomain_candidates(client, targets, base_url, max_discovered_targets)

    return _dedupe_targets(targets)[:max_discovered_targets], findings


def scan_discovered_api_endpoint(client, target):
    """GET/HEAD-only safety check for one discovered API endpoint."""
    if target.type not in {"api_endpoint", "graphql", "wordpress_api", "auth"} or not target.in_scope:
        return []

    res = client.request("GET", target.url, headers={"Accept": "application/json"})
    if not res:
        return []

    status = getattr(res, "status_code", None)
    if status in (401, 403):
        return [
            Finding(
                title="Discovered API endpoint appears protected",
                severity="Info",
                confidence="High",
                category="API Discovery",
                description="The discovered endpoint returned an authentication or authorization denial.",
                evidence=f"URL: {target.url}\nStatus: {status}\nSource: {target.source}",
                recommendation="No action needed if this endpoint is intended to require authentication.",
                url=target.url,
                status="informational",
                verified=False,
                false_positive_risk="Low",
                scanner="backend_discovery",
                safe_check=True,
            )
        ]

    classification = classify_response(res)
    if status != 200 or classification["type"] != ResponseType.JSON_API:
        return []

    try:
        data = res.json()
    except ValueError:
        return []

    sensitive_keys = sorted(_find_sensitive_json_keys(data))
    if not sensitive_keys or _looks_like_public_json(data, sensitive_keys):
        return []

    return [
        Finding(
            title="Public API endpoint returned sensitive-looking data",
            severity="High",
            confidence="High" if len(sensitive_keys) >= 2 else "Medium",
            category="API Exposure",
            description="A discovered unauthenticated API endpoint returned JSON with sensitive-looking field names.",
            evidence=(
                f"URL: {target.url}\n"
                f"Status: {status}\n"
                f"Sensitive-looking keys: {sensitive_keys}\n"
                f"Source: {target.source}\n"
                f"Sample keys only; values redacted/not stored."
            ),
            recommendation="Require authentication/authorization for sensitive API responses and avoid exposing secrets or user data.",
            url=target.url,
            status="suspected",
            verified=False,
            response_type=classification["type"],
            manual_verification_required=True,
            false_positive_risk="Medium",
            cwe_id="CWE-200",
            owasp_category="A01:2021-Broken Access Control",
            scanner="backend_discovery",
            safe_check=True,
        )
    ]


def _add_targets_from_urls(targets, urls, base_url, source, evidence, include_external_linked, max_targets):
    for url in urls:
        _add_target(targets, url, base_url, source, evidence, include_external_linked, max_targets)


def _add_external_dependencies_from_text(targets, text, base_url, source, evidence, max_targets):
    for raw_url in re.findall(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+", text or ""):
        normalized = normalize_discovered_url(raw_url, base_url)
        if normalized and is_third_party_noise(normalized):
            _add_target(
                targets,
                normalized,
                base_url,
                source,
                evidence,
                False,
                max_targets,
                forced_type="external_dependency",
                forced_confidence="Low",
            )


def _add_targets_from_headers(targets, response, base_url, include_external_linked, max_targets):
    headers = getattr(response, "headers", {}) or {}
    for header in ("Link", "Location", "Access-Control-Allow-Origin"):
        value = headers.get(header)
        if not value:
            continue
        for raw_url in re.findall(r"https?://[^<>,;\s]+", value):
            normalized = normalize_discovered_url(raw_url, base_url)
            if normalized and is_probable_api_url(normalized):
                _add_target(
                    targets,
                    normalized,
                    base_url,
                    "header",
                    f"{header} header referenced API-like URL",
                    include_external_linked,
                    max_targets,
                )
    link_header = headers.get("Link", "")
    if 'rel="https://api.w.org/"' in link_header:
        for raw_url in re.findall(r"<([^>]+)>", link_header):
            normalized = normalize_discovered_url(raw_url, base_url)
            if normalized:
                _add_target(
                    targets,
                    normalized,
                    base_url,
                    "header",
                    "WordPress REST API Link header",
                    include_external_linked,
                    max_targets,
                    forced_type="wordpress_api",
                    forced_confidence="High",
                )


def _discover_from_metadata_path(client, targets, base_url, path, include_external_linked, max_targets):
    res = client.request("GET", join_url(base_url, path))
    if not res or getattr(res, "status_code", None) != 200:
        return
    text = getattr(res, "text", "") or ""
    for url in re.findall(r"https?://[^\s<>\"]+", text):
        normalized = normalize_discovered_url(url, base_url)
        if normalized and is_probable_api_url(normalized):
            _add_target(
                targets,
                normalized,
                base_url,
                "sitemap" if path.endswith(".xml") else "robots",
                f"API-like URL found in {path}",
                include_external_linked,
                max_targets,
            )
    for match in re.findall(r"(?im)^\s*(?:Disallow|Allow|Sitemap|loc):\s*([^\s]+)", text):
        normalized = normalize_discovered_url(match, base_url)
        if normalized and is_probable_api_url(normalized):
            _add_target(
                targets,
                normalized,
                base_url,
                "sitemap" if path.endswith(".xml") else "robots",
                f"API-like path found in {path}",
                include_external_linked,
                max_targets,
            )


def _discover_openapi(client, targets, base_url, include_external_linked, max_targets):
    findings = []
    for path in OPENAPI_PATHS:
        url = join_url(base_url, path)
        res = client.request("GET", url, headers={"Accept": "application/json,text/html"})
        if not res or getattr(res, "status_code", None) != 200:
            continue
        text = getattr(res, "text", "") or ""
        openapi = _parse_openapi_json(res)
        if openapi:
            _add_target(
                targets,
                url,
                base_url,
                "openapi",
                f"Valid OpenAPI document found at {path}",
                include_external_linked,
                max_targets,
                forced_type="docs",
                forced_confidence="High",
            )
            for server in openapi.get("servers", []) or []:
                if isinstance(server, dict):
                    server_url = normalize_discovered_url(str(server.get("url", "")), base_url)
                    if server_url:
                        _add_target(
                            targets,
                            server_url,
                            base_url,
                            "openapi",
                            f"OpenAPI server URL from {path}",
                            include_external_linked,
                            max_targets,
                            forced_type="api_base",
                            forced_confidence="High",
                        )
            for endpoint_path in list((openapi.get("paths") or {}).keys())[:20]:
                if isinstance(endpoint_path, str):
                    endpoint_url = normalize_discovered_url(endpoint_path, base_url)
                    if endpoint_url:
                        _add_target(
                            targets,
                            endpoint_url,
                            base_url,
                            "openapi",
                            f"OpenAPI path from {path}",
                            include_external_linked,
                            max_targets,
                            forced_type=_target_type(endpoint_url),
                            forced_confidence="Medium",
                        )
            findings.append(_openapi_finding(url, res, path, openapi))
        elif any(marker in text.lower() for marker in ("swagger ui", "openapi", "api documentation")):
            _add_target(
                targets,
                url,
                base_url,
                "openapi",
                f"API documentation markers found at {path}",
                include_external_linked,
                max_targets,
                forced_type="docs",
                forced_confidence="Medium",
            )
    return findings


def _parse_openapi_json(response):
    try:
        data = response.json()
    except (ValueError, AttributeError):
        try:
            data = json.loads(getattr(response, "text", "") or "")
        except ValueError:
            return None
    if isinstance(data, dict) and ("openapi" in data or "swagger" in data) and isinstance(data.get("paths"), dict):
        return data
    return None


def _discover_subdomain_candidates(client, targets, base_url, max_targets):
    parsed = urlparse(base_url)
    domain = get_registrable_domain(base_url)
    if not domain:
        return
    for prefix in SUBDOMAIN_PREFIXES:
        if len(targets) >= max_targets:
            return
        candidate = f"{parsed.scheme}://{prefix}.{domain}"
        res = client.request("HEAD", candidate)
        if res and getattr(res, "status_code", 0) < 500:
            _add_target(
                targets,
                candidate,
                base_url,
                "subdomain_guess",
                "Common backend subdomain responded to HEAD /",
                False,
                max_targets,
                forced_type="api_base",
                forced_confidence="Low",
            )


def _same_origin(url, base_url):
    parsed = urlparse(url)
    base = urlparse(base_url)
    return parsed.scheme == base.scheme and parsed.netloc == base.netloc


def _add_target(
    targets,
    url,
    base_url,
    source,
    evidence,
    include_external_linked,
    max_targets,
    forced_type=None,
    forced_confidence=None,
):
    if len(targets) >= max_targets:
        return
    normalized = normalize_discovered_url(url, base_url)
    if not normalized:
        return
    target_type = forced_type or _target_type(normalized)
    if target_type == "unknown" and not is_probable_api_url(normalized):
        return
    in_scope = _is_in_scope(normalized, base_url, source, include_external_linked)
    targets.append(
        DiscoveredTarget(
            url=normalized,
            type="external_dependency" if is_third_party_noise(normalized) else target_type,
            source=source,
            confidence=forced_confidence or _confidence(normalized, source, in_scope),
            evidence=redact_evidence(evidence, max_length=240),
            in_scope=in_scope,
        )
    )


def _is_in_scope(url, base_url, source, include_external_linked):
    if is_third_party_noise(url):
        return False
    parsed = urlparse(url)
    base = urlparse(base_url)
    if parsed.netloc == base.netloc:
        return True
    if get_registrable_domain(url) == get_registrable_domain(base_url):
        return True
    if source in {"javascript", "html", "openapi", "header"} and is_probable_api_url(url):
        base_label = (get_registrable_domain(base_url).split(".")[0] or "").lower()
        if base_label and base_label in parsed.netloc.lower():
            return True
        platform = any(
            marker in parsed.netloc.lower()
            for marker in ("azurewebsites.net", "herokuapp.com", "onrender.com", "vercel.app", "netlify.app")
        )
        return platform or include_external_linked
    return False


def _target_type(url):
    path = urlparse(url).path.lower()
    host = urlparse(url).netloc.lower()
    if "graphql" in path:
        return "graphql"
    if "wp-json" in path or "admin-ajax.php" in path:
        return "wordpress_api"
    if any(marker in path for marker in ("/swagger", "/docs", "/openapi", "/api-docs")):
        return "docs"
    if any(marker in path for marker in ("/auth", "/login")):
        return "auth"
    if any(marker in path for marker in ("/api", "/v1", "/v2", "/v3", "/trpc", "/rest")):
        return "api_endpoint"
    if host.startswith(("api.", "backend.", "server.", "auth.")) or any(
        marker in host for marker in ("-api.", "azurewebsites.net", "herokuapp.com", "onrender.com")
    ):
        return "api_base"
    return "unknown"


def _confidence(url, source, in_scope):
    if source in {"javascript", "openapi", "header"} and in_scope:
        return "High"
    if source in {"html", "robots", "sitemap"}:
        return "Medium"
    if source == "subdomain_guess":
        return "Low"
    return "Low"


def _dedupe_targets(targets):
    seen = {}
    for target in targets:
        existing = seen.get(target.url)
        if not existing:
            seen[target.url] = target
            continue
        if _confidence_rank(target.confidence) < _confidence_rank(existing.confidence):
            seen[target.url] = target
        elif target.in_scope and not existing.in_scope:
            existing.in_scope = True
    return list(seen.values())


def _confidence_rank(confidence):
    return {"High": 0, "Medium": 1, "Low": 2}.get(confidence, 9)


def _openapi_finding(url, response, path, data):
    return Finding(
        title="OpenAPI/Swagger documentation exposed",
        severity="Info",
        confidence="High",
        category="API Documentation",
        description="A valid OpenAPI/Swagger document was found at a public documentation path.",
        evidence=(
            f"Path checked: {path}\n"
            f"Status: {getattr(response, 'status_code', '')}\n"
            f"Spec keys: {sorted(key for key in data.keys() if key in {'openapi', 'swagger', 'paths', 'servers'})}\n"
            f"Path count: {len(data.get('paths') or {})}"
        ),
        recommendation="Ensure public API documentation does not expose sensitive internal endpoints or unauthenticated admin APIs.",
        url=url,
        status="informational",
        verified=False,
        false_positive_risk="Low",
        cwe_id="CWE-200",
        owasp_category="A05:2021 Security Misconfiguration",
        scanner="backend_discovery",
        safe_check=True,
    )


def _find_sensitive_json_keys(data):
    found = set()

    def walk(value):
        if isinstance(value, dict):
            for key, item in value.items():
                normalized = str(key)
                lower = normalized.lower()
                if lower in {k.lower() for k in SENSITIVE_JSON_KEYS}:
                    found.add(normalized)
                walk(item)
        elif isinstance(value, list):
            for item in value[:20]:
                walk(item)

    walk(data)
    return found


def _looks_like_public_json(data, sensitive_keys):
    if not isinstance(data, dict):
        return False
    keys = {str(key).lower() for key in data.keys()}
    if keys and keys.issubset({key.lower() for key in PUBLIC_JSON_KEYS}):
        return True
    return set(key.lower() for key in sensitive_keys).issubset({"role"}) and len(keys) <= 3
