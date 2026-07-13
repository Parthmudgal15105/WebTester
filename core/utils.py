"""
Utility functions for the security auditor.
"""

import re
from urllib.parse import urlparse

from core.response_classifier import (
    ResponseType,
    build_404_baseline,
    classify_response,
)


def is_same_origin(base_url, test_url):
    """Verify that a URL belongs to the same origin as the target."""
    base = urlparse(base_url)
    test = urlparse(test_url)
    return base.netloc == test.netloc


def sanitize_url(url):
    """Basic URL sanitization."""
    return url.strip().rstrip("/")


def join_url(base_url, path):
    """Join a base URL and scanner path without dropping an API base path."""
    if not path:
        return base_url.rstrip("/")
    if path.startswith("http://") or path.startswith("https://"):
        return path

    base = base_url.rstrip("/")
    route = path.strip("/")
    parsed = urlparse(base)
    base_path = parsed.path.strip("/")

    if base_path and (route == base_path or route.startswith(base_path + "/")):
        route = route[len(base_path) :].lstrip("/")

    if not route:
        return base
    return f"{base}/{route}"


def truncate(text, max_length=300):
    """Truncate text for evidence fields."""
    if len(text) > max_length:
        return text[:max_length] + "..."
    return text


def extract_version(header_value):
    """Try to extract version numbers from header values."""
    match = re.search(r"(\d+\.\d+[\.\d]*)", header_value)
    return match.group(1) if match else None


def is_html_response(response):
    """Check if a response contains HTML content."""
    content_type = response.headers.get("Content-Type", "")
    return "text/html" in content_type


def is_json_response(response):
    """Check if a response contains JSON content."""
    content_type = response.headers.get("Content-Type", "")
    return "application/json" in content_type


def severity_color(severity):
    """Return colorama color for severity level."""
    from colorama import Fore

    colors = {
        "Critical": Fore.RED,
        "High": Fore.LIGHTRED_EX,
        "Medium": Fore.YELLOW,
        "Low": Fore.CYAN,
        "Info": Fore.WHITE,
    }
    return colors.get(severity, Fore.WHITE)


def get_baseline_404(client, base_url):
    """Request a guaranteed non-existent path to capture the server's default 404 behavior."""
    return build_404_baseline(client, base_url)


def is_soft_404(response, baseline_response=None):
    """Determine if a 200 OK response is actually a soft 404 error page."""
    return classify_response(response, baseline_response).get("type") == ResponseType.SOFT_404


def discover_api_base_url(client, frontend_url, endpoints=None):
    """
    Best-effort discovery of an API base URL from frontend HTML/JS.

    Only returns a candidate when a discovered absolute API URL gives an API-like
    response (JSON, 401, or 403) for one of the configured endpoints or itself.
    """
    endpoints = endpoints or []
    root = client.request("GET", frontend_url.rstrip("/") + "/")
    if not root or "text/html" not in root.headers.get("Content-Type", "").lower():
        return None

    candidate_urls = set(_extract_api_urls(root.text))
    script_paths = re.findall(r"""<script[^>]+src=["']([^"']+\.js[^"']*)["']""", root.text, flags=re.I)

    for script_path in script_paths[:8]:
        if script_path.startswith("//"):
            script_url = urlparse(frontend_url).scheme + ":" + script_path
        elif script_path.startswith("http://") or script_path.startswith("https://"):
            script_url = script_path
        else:
            script_url = join_url(frontend_url, script_path)

        script_res = client.request("GET", script_url)
        if script_res and script_res.status_code == 200:
            candidate_urls.update(_extract_api_urls(script_res.text))

    for candidate in sorted(candidate_urls):
        if _confirm_api_candidate(client, candidate, endpoints):
            return candidate.rstrip("/")

    return None


def _extract_api_urls(text):
    candidates = set()
    absolute = re.findall(r"""https?://[^"'`\s<>]+/api(?:/v[0-9]+(?:\.[0-9]+)?)?""", text or "", flags=re.I)
    for url in absolute:
        candidates.add(url.rstrip("/;,.)"))
    return candidates


def _confirm_api_candidate(client, candidate, endpoints):
    test_paths = [""] + list(endpoints[:3])
    for path in test_paths:
        url = join_url(candidate, path)
        res = client.request("GET", url, headers={"Accept": "application/json"})
        if not res:
            continue
        classification = classify_response(res)
        if classification["type"] in {
            ResponseType.JSON_API,
            ResponseType.UNAUTHORIZED,
            ResponseType.FORBIDDEN,
        }:
            return True
    return False
