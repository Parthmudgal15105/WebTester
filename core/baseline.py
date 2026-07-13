"""
Baseline response helpers for false-positive reduction.
"""

from difflib import SequenceMatcher
from typing import Any, Optional

from core.response_classifier import ResponseType, classify_response, normalize_body, response_fingerprint
from core.scan_context import ScanContext
from core.utils import get_baseline_404


def build_scan_baselines(client, frontend_url: str, api_base_url: str, api_base_confirmed: bool = True) -> ScanContext:
    """Fetch homepage and 404 baselines used by scanners."""
    homepage_response = client.request("GET", frontend_url)
    frontend_baseline_404 = get_baseline_404(client, frontend_url)
    api_baseline_404 = frontend_baseline_404 if api_base_url == frontend_url else get_baseline_404(client, api_base_url)

    context = ScanContext(
        target_url=frontend_url,
        api_base_url=api_base_url,
        api_base_confirmed=api_base_confirmed,
        homepage_response=homepage_response,
        frontend_baseline_404=frontend_baseline_404,
        api_baseline_404=api_baseline_404,
    )
    context.metadata["baseline_fingerprints"] = {
        "homepage": response_fingerprint(homepage_response),
        "frontend_missing_path": response_fingerprint(frontend_baseline_404),
        "api_missing_path": response_fingerprint(api_baseline_404),
    }
    return context


def is_same_as_homepage(response: Any, homepage_response: Optional[Any], min_similarity: float = 0.92) -> bool:
    """Return True when a path response appears to be the homepage/app shell."""
    if not response or not homepage_response:
        return False
    if getattr(response, "status_code", None) != 200 or getattr(homepage_response, "status_code", None) != 200:
        return False

    response_text = getattr(response, "text", "") or ""
    homepage_text = getattr(homepage_response, "text", "") or ""
    if not response_text or not homepage_text:
        return False

    response_norm = normalize_body(response_text)
    homepage_norm = normalize_body(homepage_text)
    if not response_norm or not homepage_norm:
        return False

    ratio = SequenceMatcher(None, response_norm[:12000], homepage_norm[:12000]).ratio()
    length_delta = abs(len(response_text) - len(homepage_text))
    base_len = max(len(homepage_text), 1)
    similar_length = (length_delta / base_len) <= 0.10

    return ratio >= min_similarity and similar_length


def looks_like_spa_fallback(response: Any, baseline_404: Optional[Any] = None) -> bool:
    """Return True if response classification indicates an SPA fallback."""
    return classify_response(response, baseline_404).get("type") == ResponseType.SPA_FALLBACK


def looks_like_soft_404(response: Any, baseline_404: Optional[Any] = None) -> bool:
    """Return True if response classification indicates a soft 404."""
    return classify_response(response, baseline_404).get("type") == ResponseType.SOFT_404
