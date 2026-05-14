"""
Central HTTP response classification helpers.

The scanner uses this module to distinguish real API responses from HTML app
shells, soft 404 pages, login pages, static assets, and denial responses.
Findings should be based on this classification plus vulnerability-specific
evidence, not on status code alone.
"""

import hashlib
import json
import re
from difflib import SequenceMatcher
from urllib.parse import urlparse


class ResponseType:
    JSON_API = "json_api"
    HTML_PAGE = "html_page"
    SPA_FALLBACK = "spa_fallback"
    SOFT_404 = "soft_404"
    LOGIN_PAGE = "login_page"
    UNAUTHORIZED = "unauthorized"
    FORBIDDEN = "forbidden"
    REDIRECT = "redirect"
    STATIC_ASSET = "static_asset"
    UNKNOWN = "unknown"


STATIC_EXTENSIONS = (
    ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".map", ".webp", ".avif",
)

STATIC_CONTENT_TYPES = (
    "text/css", "javascript", "image/", "font/", "application/font",
    "application/octet-stream", "application/wasm",
)

SPA_MARKERS = (
    '<div id="root"',
    "<div id='root'",
    '<div id="app"',
    "<div id='app'",
    "vite",
    "react",
    "no routes matched location",
    "/assets/index-",
    "/static/js/",
    "bundle.js",
    "main.js",
)

SOFT_404_MARKERS = (
    "404",
    "page not found",
    "not found",
    "doesn't exist",
    "does not exist",
    "oops",
    "return home",
    "homepage",
)

LOGIN_MARKERS = (
    "login",
    "log in",
    "sign in",
    "signin",
    "forgot password",
    "email",
    "password",
)

AUTH_DENIAL_MARKERS = (
    "unauthorized",
    "forbidden",
    "invalid token",
    "token expired",
    "authentication required",
    "authorization required",
    "not authenticated",
)


def classify_response(response, baseline_404=None):
    """Return a structured classification dictionary for a requests.Response."""
    if response is None:
        return _classification(ResponseType.UNKNOWN, "Low", ["No response"], "", None, "")

    content_type = response.headers.get("Content-Type", "") or ""
    content_type_lower = content_type.lower()
    status_code = response.status_code
    text = _response_text(response)
    body_lower = text.lower()
    title = extract_title(text)
    url = getattr(response, "url", "") or ""
    if not isinstance(url, str):
        url = ""
    is_json = False
    parsed_json = None
    json_keys = []
    reasons = []

    is_html = "text/html" in content_type_lower or _looks_like_html(text)

    if _is_static_asset(content_type_lower, url):
        reasons.append("Static asset content type or URL extension")
        return _classification(
            ResponseType.STATIC_ASSET, "High", reasons, content_type, status_code,
            text, title=title, is_json=False, is_html=is_html,
        )

    if status_code in (301, 302, 303, 307, 308):
        reasons.append(f"Redirect status {status_code}")
        return _classification(
            ResponseType.REDIRECT, "High", reasons, content_type, status_code,
            text, title=title, is_json=False, is_html=is_html,
        )

    if "application/json" in content_type_lower:
        try:
            parsed_json = response.json()
        except ValueError:
            try:
                parsed_json = json.loads(text)
            except ValueError:
                parsed_json = None
        if parsed_json is not None:
            is_json = True
            if isinstance(parsed_json, dict):
                json_keys = list(parsed_json.keys())

    denial_reason = _json_or_body_denial_reason(parsed_json, body_lower)
    if status_code == 401 or denial_reason == ResponseType.UNAUTHORIZED:
        reasons.append("HTTP 401 or authentication denial message")
        return _classification(
            ResponseType.UNAUTHORIZED, "High", reasons, content_type, status_code,
            text, title=title, is_json=is_json, is_html=is_html, json_keys=json_keys,
        )

    if status_code == 403 or denial_reason == ResponseType.FORBIDDEN:
        reasons.append("HTTP 403 or authorization denial message")
        return _classification(
            ResponseType.FORBIDDEN, "High", reasons, content_type, status_code,
            text, title=title, is_json=is_json, is_html=is_html, json_keys=json_keys,
        )

    if is_json:
        reasons.append("Content-Type is application/json and body parses as JSON")
        return _classification(
            ResponseType.JSON_API, "High", reasons, content_type, status_code,
            text, title=title, is_json=True, is_html=False, json_keys=json_keys,
        )

    if is_html:
        soft_404_reasons = _soft_404_reasons(response, text, title, baseline_404)
        if soft_404_reasons:
            return _classification(
                ResponseType.SOFT_404, "High", soft_404_reasons, content_type,
                status_code, text, title=title, is_json=False, is_html=True,
            )

        if _looks_like_login(title, body_lower):
            reasons.append("HTML contains login/sign-in form markers")
            return _classification(
                ResponseType.LOGIN_PAGE, "Medium", reasons, content_type,
                status_code, text, title=title, is_json=False, is_html=True,
            )

        if status_code == 200 and "text/html" in content_type_lower and _looks_like_spa(body_lower):
            reasons.append("HTML app shell markers found")
            return _classification(
                ResponseType.SPA_FALLBACK, "High", reasons, content_type,
                status_code, text, title=title, is_json=False, is_html=True,
            )

        reasons.append("HTML response without a more specific classification")
        return _classification(
            ResponseType.HTML_PAGE, "Medium", reasons, content_type, status_code,
            text, title=title, is_json=False, is_html=True,
        )

    reasons.append("Response did not match known API, HTML, redirect, denial, or static patterns")
    return _classification(
        ResponseType.UNKNOWN, "Low", reasons, content_type, status_code, text,
        title=title, is_json=is_json, is_html=is_html, json_keys=json_keys,
    )


def build_404_baseline(client, base_url, path="/__scanner_random_not_found_938472938__"):
    """Request a random missing path and return normalized 404 baseline data."""
    url = f"{base_url.rstrip('/')}{path}"
    response = client.request("GET", url)
    if response is None:
        return None

    text = _response_text(response)
    normalized = normalize_body(text)
    title = extract_title(text)
    markers = [marker for marker in SOFT_404_MARKERS if marker in (title + " " + normalized).lower()]

    return {
        "url": url,
        "path": path,
        "status_code": response.status_code,
        "content_type": response.headers.get("Content-Type", ""),
        "body_length": len(text),
        "title": title,
        "normalized_body": normalized,
        "normalized_hash": hashlib.sha256(normalized.encode("utf-8")).hexdigest(),
        "simhash": simhash(normalized),
        "markers": markers,
        "response": response,
    }


def normalize_body(text):
    """Normalize body text for soft-404 comparison."""
    text = text or ""
    text = re.sub(r"(?is)<script\b.*?</script>", " ", text)
    text = re.sub(r"(?is)<style\b.*?</style>", " ", text)
    text = re.sub(r"(?is)<!--.*?-->", " ", text)
    text = re.sub(r"https?://[^\s\"'<>]+", " URL ", text)
    text = re.sub(r"\b[0-9a-f]{8,}\b", " HEX ", text, flags=re.I)
    text = re.sub(r"\d+", " N ", text)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"\s+", " ", text)
    return text.strip().lower()


def simhash(text):
    """Small deterministic token simhash used only for grouping signatures."""
    tokens = re.findall(r"[a-z0-9_]{2,}", text.lower())
    if not tokens:
        return "0" * 16

    vector = [0] * 64
    for token in tokens:
        digest = int(hashlib.sha256(token.encode("utf-8")).hexdigest()[:16], 16)
        for bit in range(64):
            vector[bit] += 1 if digest & (1 << bit) else -1

    value = 0
    for bit, weight in enumerate(vector):
        if weight > 0:
            value |= 1 << bit
    return f"{value:016x}"


def extract_title(text):
    match = re.search(r"(?is)<title[^>]*>(.*?)</title>", text or "")
    if not match:
        return ""
    title = re.sub(r"\s+", " ", match.group(1))
    return title.strip()


def response_signature(response, classification=None):
    """Return a compact signature for grouping similar soft-404/app-shell responses."""
    classification = classification or classify_response(response)
    text = _response_text(response)
    normalized = normalize_body(text)
    return {
        "status_code": getattr(response, "status_code", None),
        "content_type": response.headers.get("Content-Type", "") if response else "",
        "body_length": len(text),
        "title": classification.get("title", ""),
        "hash": hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16],
        "simhash": simhash(normalized),
        "matched_indicators": classification.get("reasons", []),
    }


def is_soft_404_classification(classification):
    return classification and classification.get("type") == ResponseType.SOFT_404


def is_html_fallback_type(response_type):
    return response_type in {
        ResponseType.SPA_FALLBACK,
        ResponseType.SOFT_404,
        ResponseType.LOGIN_PAGE,
        ResponseType.HTML_PAGE,
    }


def _classification(response_type, confidence, reasons, content_type, status_code, text,
                    title="", is_json=False, is_html=False, json_keys=None):
    return {
        "type": response_type,
        "confidence": confidence,
        "reasons": reasons,
        "content_type": content_type or "",
        "status_code": status_code,
        "body_length": len(text or ""),
        "title": title or "",
        "is_json": bool(is_json),
        "is_html": bool(is_html),
        "json_keys": json_keys or [],
    }


def _response_text(response):
    try:
        return response.text or ""
    except Exception:
        return ""


def _is_static_asset(content_type_lower, url):
    parsed_path = urlparse(url).path.lower()
    return (
        any(kind in content_type_lower for kind in STATIC_CONTENT_TYPES)
        or parsed_path.endswith(STATIC_EXTENSIONS)
    )


def _looks_like_html(text):
    sample = (text or "")[:500].lower()
    return "<html" in sample or "<!doctype html" in sample or "<body" in sample


def _looks_like_spa(body_lower):
    if not any(marker in body_lower for marker in SPA_MARKERS):
        return False
    return (
        "<script" in body_lower
        or "/assets/" in body_lower
        or "/static/" in body_lower
        or "no routes matched location" in body_lower
    )


def _looks_like_login(title, body_lower):
    haystack = f"{title.lower()} {body_lower[:5000]}"
    has_login_word = any(marker in haystack for marker in LOGIN_MARKERS)
    has_form_hint = "<form" in body_lower or 'type="password"' in body_lower or "type='password'" in body_lower
    return has_login_word and has_form_hint


def _json_or_body_denial_reason(parsed_json, body_lower):
    message = ""
    if isinstance(parsed_json, dict):
        interesting = []
        for key in ("message", "error", "detail", "status", "code"):
            value = parsed_json.get(key)
            if isinstance(value, str):
                interesting.append(value)
        message = " ".join(interesting).lower()
    elif body_lower and "application/json" not in body_lower[:100]:
        message = body_lower[:1000]

    if any(marker in message for marker in ("forbidden", "permission denied", "access denied")):
        return ResponseType.FORBIDDEN
    if any(marker in message for marker in AUTH_DENIAL_MARKERS):
        return ResponseType.UNAUTHORIZED
    return None


def _soft_404_reasons(response, text, title, baseline_404):
    status_code = getattr(response, "status_code", None)
    if status_code != 200:
        return []

    normalized = normalize_body(text)
    haystack = f"{title.lower()} {normalized[:5000]}"
    reasons = []

    strong_markers = ("page not found", "doesn't exist", "does not exist", "return home")
    if "404" in title.lower() or any(marker in haystack for marker in strong_markers):
        reasons.append("HTML title/body contains not-found markers")

    if "not found" in title.lower():
        reasons.append("HTML title contains not found")

    if baseline_404:
        baseline = _coerce_baseline(baseline_404)
        if baseline and baseline.get("status_code") == 200:
            base_norm = baseline.get("normalized_body", "")
            ratio = SequenceMatcher(None, normalized[:12000], base_norm[:12000]).ratio() if base_norm else 0
            length_delta = abs(len(text or "") - int(baseline.get("body_length") or 0))
            base_len = max(int(baseline.get("body_length") or 1), 1)
            similar_length = (length_delta / base_len) <= 0.08
            same_title = title and title == baseline.get("title")
            if ratio >= 0.90 or (ratio >= 0.82 and (similar_length or same_title)):
                reasons.append(f"High similarity to random 404 baseline ({ratio:.2f})")

    return reasons


def _coerce_baseline(baseline_404):
    if isinstance(baseline_404, dict):
        return baseline_404

    text = _response_text(baseline_404)
    normalized = normalize_body(text)
    return {
        "status_code": getattr(baseline_404, "status_code", None),
        "content_type": baseline_404.headers.get("Content-Type", "") if baseline_404 else "",
        "body_length": len(text),
        "title": extract_title(text),
        "normalized_body": normalized,
        "normalized_hash": hashlib.sha256(normalized.encode("utf-8")).hexdigest(),
        "simhash": simhash(normalized),
    }
