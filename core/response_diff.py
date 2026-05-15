"""
JSON response comparison helpers for authorization-oriented scanners.
"""

import hashlib
import json
from typing import Any, Dict, Set

from core.response_classifier import ResponseType, classify_response


SENSITIVE_KEYS = {
    "password",
    "passwordHash",
    "hash",
    "salt",
    "token",
    "accessToken",
    "refreshToken",
    "resetToken",
    "otp",
    "secret",
    "apiKey",
    "privateKey",
    "ssn",
    "aadhaar",
    "pan",
    "cardNumber",
    "cvv",
}

PRIVATE_DATA_KEYS = {
    "id",
    "userId",
    "user_id",
    "email",
    "phone",
    "name",
    "profile",
    "role",
    "roles",
    "permissions",
    "account",
    "subscription",
    "orders",
    "payments",
    "invoice",
    "address",
}

SENSITIVE_RESPONSE_FIELDS = {
    "password": "Critical",
    "passwordhash": "Critical",
    "hash": "High",
    "salt": "High",
    "token": "High",
    "otp": "Critical",
    "resettoken": "Critical",
    "refreshtoken": "Critical",
    "accesstoken": "High",
    "secret": "High",
    "privatekey": "Critical",
    "apikey": "High",
    "ssn": "Critical",
    "pan": "Critical",
    "aadhaar": "Critical",
    "cardnumber": "Critical",
    "cvv": "Critical",
}


def safe_json(response) -> Any:
    try:
        return response.json()
    except Exception:
        try:
            return json.loads(getattr(response, "text", "") or "")
        except Exception:
            return None


def flatten_json_keys(data: Any, prefix: str = "") -> Set[str]:
    keys = set()

    if isinstance(data, dict):
        for key, value in data.items():
            full_key = f"{prefix}.{key}" if prefix else str(key)
            keys.add(full_key)
            keys.update(flatten_json_keys(value, full_key))

    elif isinstance(data, list):
        for item in data[:5]:
            keys.update(flatten_json_keys(item, prefix))

    return keys


def extract_values_by_key(data: Any, target_keys: Set[str]) -> Dict[str, list]:
    found = {}

    if isinstance(data, dict):
        for key, value in data.items():
            if key in target_keys:
                found.setdefault(key, []).append(value)
            nested = extract_values_by_key(value, target_keys)
            for nested_key, nested_values in nested.items():
                found.setdefault(nested_key, []).extend(nested_values)

    elif isinstance(data, list):
        for item in data:
            nested = extract_values_by_key(item, target_keys)
            for nested_key, nested_values in nested.items():
                found.setdefault(nested_key, []).extend(nested_values)

    return found


def body_hash(response) -> str:
    body = getattr(response, "text", "") or ""
    normalized = " ".join(body.split())
    return hashlib.sha256(normalized.encode("utf-8", errors="ignore")).hexdigest()


def summarize_response(response, classifier_result=None) -> Dict[str, Any]:
    if isinstance(classifier_result, dict) and "type" in classifier_result:
        classification = classifier_result
    else:
        classification = classify_response(response, classifier_result)

    parsed = safe_json(response) if (
        classification["type"] == ResponseType.JSON_API or classification.get("is_json")
    ) else None
    keys = flatten_json_keys(parsed) if parsed is not None else set()
    private_keys = sorted({
        path for path in keys
        if _normalize_key(path.split(".")[-1]) in _normalized_private_keys()
    })
    sensitive_keys = sensitive_json_key_paths(parsed)
    content_type = ""
    if response is not None:
        content_type = response.headers.get("Content-Type", "") or response.headers.get("content-type", "")

    return {
        "status_code": getattr(response, "status_code", None),
        "response_type": classification["type"],
        "content_type": content_type or classification.get("content_type", ""),
        "json_keys": sorted(keys)[:100],
        "private_keys": private_keys,
        "private_keys_present": sorted({path.split(".")[-1] for path in private_keys}),
        "sensitive_keys": sorted(sensitive_keys.keys()),
        "sensitive_keys_present": sorted({path.split(".")[-1] for path in sensitive_keys.keys()}),
        "body_hash": body_hash(response),
        "body_length": len(getattr(response, "text", "") or ""),
        "has_json": parsed is not None,
    }


def compare_response_matrix(responses_by_profile, baseline_404=None) -> Dict[str, Any]:
    summaries = {
        profile: summarize_response(response, baseline_404)
        for profile, response in (responses_by_profile or {}).items()
        if response is not None
    }
    return {
        "summaries": summaries,
        "anonymous_json_private_data": _profile_has_private_json(summaries, "anonymous"),
        "normal_and_admin_same_json": _same_json_shape(summaries, "normal_user_1", "admin_user")
        or _same_json_shape(summaries, "normal_user", "admin_user"),
        "normal_user_1_matches_user_2": _same_body(summaries, "normal_user_1", "normal_user_2"),
        "profiles_with_200_json": [
            profile for profile, summary in summaries.items()
            if summary["status_code"] == 200 and summary["response_type"] == ResponseType.JSON_API
        ],
    }


def compare_response_summaries(profile_results: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    status_matrix = {
        profile: result["status_code"]
        for profile, result in (profile_results or {}).items()
    }

    response_types = {
        profile: result["response_type"]
        for profile, result in (profile_results or {}).items()
    }

    private_data_profiles = [
        profile
        for profile, result in (profile_results or {}).items()
        if result.get("private_keys_present") or result.get("private_keys")
    ]

    sensitive_data_profiles = [
        profile
        for profile, result in (profile_results or {}).items()
        if result.get("sensitive_keys_present") or result.get("sensitive_keys")
    ]

    identical_body_groups = {}
    for profile, result in (profile_results or {}).items():
        identical_body_groups.setdefault(result["body_hash"], []).append(profile)

    return {
        "status_matrix": status_matrix,
        "response_types": response_types,
        "private_data_profiles": private_data_profiles,
        "sensitive_data_profiles": sensitive_data_profiles,
        "identical_body_groups": list(identical_body_groups.values()),
    }


def json_key_paths(data) -> Set[str]:
    return flatten_json_keys(data)


def private_json_key_paths(data) -> Set[str]:
    return {
        path for path in json_key_paths(data)
        if _normalize_key(path.split(".")[-1]) in _normalized_private_keys()
    }


def sensitive_json_key_paths(data) -> Dict[str, str]:
    result = {}
    for path in json_key_paths(data):
        severity = SENSITIVE_RESPONSE_FIELDS.get(_normalize_key(path.split(".")[-1]))
        if severity:
            result[path] = severity
    return result


def highest_sensitive_severity(paths_to_severity):
    order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
    severities = list((paths_to_severity or {}).values())
    if not severities:
        return None
    return sorted(severities, key=lambda severity: order.get(severity, 99))[0]


def _parse_json(response):
    if response is None:
        return None
    try:
        return response.json()
    except ValueError:
        try:
            return json.loads(getattr(response, "text", "") or "")
        except ValueError:
            return None


def _body_hash(text):
    normalized = " ".join((text or "").split())
    return hashlib.sha256(normalized.encode("utf-8", errors="ignore")).hexdigest()[:16]


def _profile_has_private_json(summaries, profile):
    summary = summaries.get(profile) or {}
    return (
        summary.get("status_code") == 200
        and summary.get("response_type") == ResponseType.JSON_API
        and bool(summary.get("private_keys"))
    )


def _same_json_shape(summaries, left, right):
    left_summary = summaries.get(left) or {}
    right_summary = summaries.get(right) or {}
    return (
        left_summary.get("status_code") == 200
        and right_summary.get("status_code") == 200
        and left_summary.get("response_type") == ResponseType.JSON_API
        and right_summary.get("response_type") == ResponseType.JSON_API
        and left_summary.get("json_keys")
        and left_summary.get("json_keys") == right_summary.get("json_keys")
    )


def _same_body(summaries, left, right):
    left_summary = summaries.get(left) or {}
    right_summary = summaries.get(right) or {}
    return (
        left_summary.get("status_code") == 200
        and right_summary.get("status_code") == 200
        and left_summary.get("response_type") == ResponseType.JSON_API
        and right_summary.get("response_type") == ResponseType.JSON_API
        and left_summary.get("body_hash") == right_summary.get("body_hash")
    )


def _normalize_key(key):
    return "".join(ch for ch in str(key).lower() if ch.isalnum())


def _normalized_private_keys():
    return {_normalize_key(key) for key in PRIVATE_DATA_KEYS}
