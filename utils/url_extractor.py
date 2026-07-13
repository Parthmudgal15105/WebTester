"""
URL extraction helpers for backend/API discovery.

The extractors are intentionally conservative: they look for explicit API-like
URLs and common frontend configuration patterns without trying to parse or run
JavaScript.
"""

import re
from html import unescape
from urllib.parse import urljoin, urlparse, urlunparse

from bs4 import BeautifulSoup


API_PATH_MARKERS = (
    "/api/",
    "/api",
    "/graphql",
    "/trpc",
    "/v1/",
    "/v2/",
    "/v3/",
    "/auth/",
    "/login",
    "/users",
    "/admin",
    "/backend",
    "/server",
    "/rest",
    "/wp-json",
    "/ajax",
    "/admin-ajax.php",
    "/.netlify/functions",
)

IGNORED_EXTENSIONS = (
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".css",
    ".woff",
    ".woff2",
    ".ttf",
    ".mp4",
    ".webp",
    ".avif",
    ".pdf",
    ".zip",
)

THIRD_PARTY_DENYLIST = (
    "google-analytics.com",
    "googletagmanager.com",
    "facebook.com",
    "sentry.io",
    "stripe.com",
    "razorpay.com",
    "cloudflare.com",
    "fonts.googleapis.com",
    "gstatic.com",
    "doubleclick.net",
    "hotjar.com",
)


def extract_urls_from_html(html, base_url):
    """Extract URL-bearing attributes and inline API-like URLs from HTML."""
    soup = BeautifulSoup(html or "", "html.parser")
    urls = set()

    for tag, attr in (
        ("script", "src"),
        ("link", "href"),
        ("form", "action"),
        ("a", "href"),
        ("meta", "content"),
    ):
        for node in soup.find_all(tag):
            value = node.get(attr)
            if not value:
                continue
            normalized = normalize_discovered_url(value, base_url)
            if normalized:
                urls.add(normalized)

    for url in _extract_url_like_strings(html or "", base_url):
        urls.add(url)

    # Next.js embeds page props as JSON in <script id="__NEXT_DATA__">
    for url in _extract_next_data_urls(soup, base_url):
        urls.add(url)

    return sorted(url for url in urls if is_probable_api_url(url))


def extract_script_urls(html, base_url):
    """Extract same-page script URLs from HTML."""
    soup = BeautifulSoup(html or "", "html.parser")
    scripts = []
    for script in soup.find_all("script"):
        src = script.get("src")
        if not src:
            continue
        normalized = normalize_discovered_url(src, base_url)
        if normalized and not _has_ignored_extension(normalized):
            scripts.append(normalized)
    return _dedupe(scripts)


def extract_api_candidates_from_js(js_text, source_url, base_url):
    """Extract API URLs and paths from JavaScript source text."""
    candidates = []

    for url in _extract_url_like_strings(js_text or "", base_url):
        candidates.append((url, f"URL string found in {source_url}"))

    config_patterns = [
        r"(?i)\b(NEXT_PUBLIC_API_URL|VITE_API_URL|REACT_APP_API_URL|API_URL|BASE_URL|BACKEND_URL)\b\s*[:=]\s*['\"]([^'\"]+)['\"]",
        r"(?i)\bbaseURL\s*:\s*['\"]([^'\"]+)['\"]",
        r"(?i)\bfetch\s*\(\s*['\"]([^'\"]+)['\"]",
        r"(?i)\bopen\s*\(\s*['\"][A-Z]+['\"]\s*,\s*['\"]([^'\"]+)['\"]",
        r"(?i)\buri\s*:\s*['\"]([^'\"]*(?:graphql|api)[^'\"]*)['\"]",
    ]
    for pattern in config_patterns:
        for match in re.finditer(pattern, js_text or ""):
            raw = match.group(match.lastindex)
            normalized = normalize_discovered_url(raw, base_url)
            if normalized and is_probable_api_url(normalized):
                label = match.group(1) if match.lastindex and match.lastindex > 1 else "JavaScript API config"
                candidates.append((normalized, f"{label} found in {source_url}"))

    deduped = []
    seen = set()
    for url, evidence in candidates:
        if url in seen:
            continue
        seen.add(url)
        deduped.append({"url": url, "evidence": evidence})
    return deduped


def normalize_discovered_url(raw, base_url):
    """Normalize an extracted absolute URL or root-relative path."""
    if not raw:
        return ""
    raw = unescape(str(raw)).strip().strip("'\"` ,;)")
    if raw.startswith("//"):
        raw = urlparse(base_url).scheme + ":" + raw
    if raw.startswith("/"):
        raw = urljoin(base_url, raw)
    if not raw.startswith(("http://", "https://")):
        return ""

    parsed = urlparse(raw)
    if not parsed.netloc:
        return ""
    cleaned = urlunparse((parsed.scheme, parsed.netloc.lower(), parsed.path or "/", "", parsed.query, ""))
    if _has_ignored_extension(cleaned):
        return ""
    return cleaned.rstrip("/") if parsed.path == "/" and not parsed.query else cleaned


def is_probable_api_url(url):
    parsed = urlparse(url or "")
    if not parsed.scheme or not parsed.netloc:
        return False
    if is_third_party_noise(url):
        return False
    haystack = f"{parsed.netloc}{parsed.path}".lower()
    if any(marker in parsed.path.lower() for marker in API_PATH_MARKERS):
        return True
    host_prefixes = ("api.", "backend.", "server.", "auth.", "admin.")
    if parsed.netloc.lower().startswith(host_prefixes):
        return True
    platform_markers = ("-api.", "azurewebsites.net", "herokuapp.com", "onrender.com", "vercel.app", "netlify.app")
    return any(marker in haystack for marker in platform_markers)


def is_third_party_noise(url):
    host = urlparse(url or "").netloc.lower()
    return any(host == domain or host.endswith("." + domain) for domain in THIRD_PARTY_DENYLIST)


def get_registrable_domain(url):
    host = urlparse(url or "").hostname or ""
    parts = host.lower().split(".")
    if len(parts) <= 2:
        return host.lower()
    if parts[-2] in {"co", "com", "org", "net", "ac", "gov"} and len(parts[-1]) == 2 and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _extract_next_data_urls(soup, base_url):
    """Parse Next.js __NEXT_DATA__ inline script tag for API-like URLs."""
    urls = set()
    tag = soup.find("script", id="__NEXT_DATA__")
    if not tag or not tag.string:
        return urls
    try:
        import json as _json

        data = _json.loads(tag.string)
    except (ValueError, TypeError):
        return urls

    def walk(value):
        if isinstance(value, str):
            normalized = normalize_discovered_url(value, base_url)
            if normalized and is_probable_api_url(normalized):
                urls.add(normalized)
        elif isinstance(value, dict):
            for v in value.values():
                walk(v)
        elif isinstance(value, list):
            for v in value[:30]:
                walk(v)

    walk(data)
    return urls


def _extract_url_like_strings(text, base_url):
    urls = set()
    absolute_pattern = r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+"
    relative_pattern = r"(?<![A-Za-z0-9_])/(?:api|graphql|trpc|v[123]|auth|login|users|admin|backend|server|rest|wp-json|ajax|admin-ajax\.php|\.netlify/functions)[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]*"

    for match in re.finditer(absolute_pattern, text or ""):
        normalized = normalize_discovered_url(match.group(0), base_url)
        if normalized and is_probable_api_url(normalized):
            urls.add(normalized)

    for match in re.finditer(relative_pattern, text or ""):
        normalized = normalize_discovered_url(match.group(0), base_url)
        if normalized and is_probable_api_url(normalized):
            urls.add(normalized)

    return urls


def _has_ignored_extension(url):
    path = urlparse(url or "").path.lower()
    return path.endswith(IGNORED_EXTENSIONS)


def _dedupe(values):
    seen = set()
    result = []
    for value in values:
        if value in seen:
            continue
        seen.add(value)
        result.append(value)
    return result
