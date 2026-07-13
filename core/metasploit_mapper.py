"""
Metadata-only Metasploit risk mapping for WebTester findings.

This module never starts Metasploit, never calls msfconsole, and never runs
modules. It only attaches defensive module/risk metadata to report findings.
"""

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterable, List, Tuple
from urllib.parse import urlparse


INDEX_PATH = Path(__file__).resolve().parents[1] / "security_knowledge" / "metasploit_modules_index.json"

CONFIDENCE_RANK = {"Low": 1, "Medium": 2, "High": 3}

FALLBACK_MODULES: Dict[str, Dict[str, Any]] = {
    "modules/auxiliary/scanner/http/dir_scanner.rb": {
        "module_path": "modules/auxiliary/scanner/http/dir_scanner.rb",
        "name": "HTTP Directory Scanner",
        "category": "scanner",
        "module_type": "scanner",
    },
    "modules/auxiliary/scanner/http/files_dir.rb": {
        "module_path": "modules/auxiliary/scanner/http/files_dir.rb",
        "name": "HTTP Files Directory Scanner",
        "category": "scanner",
        "module_type": "scanner",
    },
    "modules/auxiliary/scanner/http/wordpress_scanner.rb": {
        "module_path": "modules/auxiliary/scanner/http/wordpress_scanner.rb",
        "name": "WordPress Scanner",
        "category": "scanner",
        "module_type": "scanner",
        "technology_keywords": ["wordpress"],
    },
    "modules/auxiliary/scanner/http/git_scanner.rb": {
        "module_path": "modules/auxiliary/scanner/http/git_scanner.rb",
        "name": "HTTP Git Scanner",
        "category": "scanner",
        "module_type": "scanner",
        "technology_keywords": ["git"],
    },
}


def apply_metasploit_mapping(finding: Any) -> Any:
    """Attach per-finding Metasploit/risk metadata."""
    matches, mapping = map_finding_to_metasploit(finding)
    finding.metasploit_matches = matches
    finding.metasploit_mapping = mapping
    return finding


def map_finding_to_metasploit(finding: Any) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    category = str(getattr(finding, "category", "") or "")
    title = str(getattr(finding, "title", "") or "")
    description = str(getattr(finding, "description", "") or "")
    evidence = str(getattr(finding, "evidence", "") or "")
    scanner = str(getattr(finding, "scanner", "") or "")
    text = " ".join([category, title, description, evidence, scanner]).lower()
    paths = _path_candidates(finding)

    matches: List[Dict[str, Any]] = []

    if _is_security_header_finding(category, title, text):
        _append_unique(matches, _security_header_match(title))

    if _is_frontend_secret_finding(category, title, text):
        _append_unique(matches, _frontend_secret_match(title))

    if _is_git_exposure(text, paths):
        _append_unique(
            matches,
            _module_match(
                "modules/auxiliary/scanner/http/git_scanner.rb",
                probability=85,
                confidence="High",
                safe_to_execute=True,
                execution_policy="safe_http_check",
                reason="Finding indicates exposed Git metadata/source disclosure over HTTP.",
            ),
        )

    if _is_wordpress_finding(text):
        confidence = "High" if _has_version_or_plugin_evidence(text) else "Medium"
        probability = 65 if confidence == "High" else 55
        _append_unique(
            matches,
            _module_match(
                "modules/auxiliary/scanner/http/wordpress_scanner.rb",
                probability=probability,
                confidence=confidence,
                safe_to_execute=True,
                execution_policy="safe_http_check",
                reason="Finding identifies WordPress technology or surface and maps to safe WordPress scanner metadata.",
            ),
        )
        for exploit in _wordpress_exploit_matches(text):
            _append_unique(matches, exploit)

    if _is_api_docs_finding(text, paths):
        _append_unique(
            matches,
            {
                "module_path": "metadata/web/api_documentation_disclosure",
                "name": "API Documentation / Schema Disclosure",
                "category": "information_disclosure",
                "probability": 60,
                "confidence": "High",
                "safe_to_execute": False,
                "execution_policy": "metadata_only",
                "reason": "Public Swagger/OpenAPI/GraphQL documentation reveals routes, schemas, and attack surface metadata.",
            },
        )

    if _is_exposed_path_finding(category, title, text, paths):
        _append_unique(
            matches,
            _module_match(
                "modules/auxiliary/scanner/http/dir_scanner.rb",
                probability=40,
                confidence="Medium",
                safe_to_execute=True,
                execution_policy="safe_http_check",
                reason="Finding relates to exposed paths/directories and can be mapped to safe HTTP directory scanning behavior.",
            ),
        )
        _append_unique(
            matches,
            _module_match(
                "modules/auxiliary/scanner/http/files_dir.rb",
                probability=40,
                confidence="Medium",
                safe_to_execute=True,
                execution_policy="safe_http_check",
                reason="Finding relates to exposed files/directories and can be mapped to safe HTTP file discovery behavior.",
            ),
        )

    return matches, _mapping_overview(finding, matches)


def build_metasploit_risk_summary(findings: Iterable[Any]) -> Dict[str, Any]:
    modules = collect_metasploit_matches(findings)
    unique_paths = sorted({match.get("module_path", "") for match in modules if match.get("module_path")})
    safe_scanners = [
        match
        for match in modules
        if match.get("safe_to_execute") is True and match.get("execution_policy") == "safe_http_check"
    ]
    risk_only = [
        match
        for match in modules
        if str(match.get("category", "")).lower() == "exploit"
        or match.get("execution_policy") in {"risk_only", "prohibited"}
    ]
    high_probability = [match for match in modules if int(match.get("probability") or 0) >= 70]
    manual = [
        match
        for match in modules
        if match.get("safe_to_execute") is not True
        or match.get("execution_policy") != "safe_http_check"
        or match.get("confidence") != "High"
    ]
    return {
        "total_matched_modules": len(modules),
        "unique_matched_modules": len(unique_paths),
        "safe_scanner_modules": len(safe_scanners),
        "risk_only_exploit_modules": len(risk_only),
        "high_probability_matches": len(high_probability),
        "modules_requiring_manual_verification": len(manual),
        "matched_module_paths": unique_paths,
    }


def collect_metasploit_matches(findings: Iterable[Any]) -> List[Dict[str, Any]]:
    collected = []
    for finding in findings or []:
        for match in getattr(finding, "metasploit_matches", []) or []:
            item = dict(match)
            item["finding_title"] = str(getattr(finding, "title", "") or "")
            collected.append(item)
    return collected


def _security_header_match(title: str) -> Dict[str, Any]:
    title_lower = title.lower()
    reason = (
        "Security header weakness increases exploitability but does not directly confirm a Metasploit exploit module."
    )
    probability = 25
    if "content-security-policy" in title_lower or "csp" in title_lower:
        reason = "Missing CSP increases XSS impact but does not directly confirm a Metasploit exploit module."
    return {
        "module_path": "metadata/web/security_headers",
        "name": "HTTP Security Header Misconfiguration",
        "category": "metadata_only",
        "probability": probability,
        "confidence": "Medium",
        "safe_to_execute": False,
        "execution_policy": "metadata_only",
        "reason": reason,
    }


def _frontend_secret_match(title: str) -> Dict[str, Any]:
    reason = "Public JavaScript contains sensitive-looking token/key patterns."
    if "api key" in title.lower():
        reason = "Public JavaScript contains API key-like patterns. This is an information disclosure risk, not an exploit to execute."
    return {
        "module_path": "metadata/web/client_side_secret_disclosure",
        "name": "Client-side Secret Disclosure",
        "category": "information_disclosure",
        "probability": 75,
        "confidence": "High",
        "safe_to_execute": False,
        "execution_policy": "metadata_only",
        "reason": reason,
    }


def _module_match(
    module_path: str,
    probability: int,
    confidence: str,
    safe_to_execute: bool,
    execution_policy: str,
    reason: str,
) -> Dict[str, Any]:
    module = _module_by_path(module_path) or FALLBACK_MODULES.get(module_path, {})
    category = module.get("category") or module.get("module_type") or "unknown"
    return {
        "module_path": module_path,
        "name": module.get("name") or _name_from_path(module_path),
        "category": category,
        "probability": int(probability),
        "confidence": confidence,
        "safe_to_execute": bool(safe_to_execute),
        "execution_policy": execution_policy,
        "reason": reason,
    }


def _wordpress_exploit_matches(text: str) -> List[Dict[str, Any]]:
    if not _has_version_or_plugin_evidence(text):
        return []
    matches = []
    for module in _all_modules():
        haystack = _module_haystack(module)
        if (module.get("category") or module.get("module_type")) != "exploit":
            continue
        if "wordpress" not in haystack and "wp-" not in haystack:
            continue
        matches.append(
            {
                "module_path": module.get("module_path", ""),
                "name": module.get("name") or _name_from_path(module.get("module_path", "")),
                "category": "exploit",
                "probability": 60,
                "confidence": "Medium",
                "safe_to_execute": False,
                "execution_policy": "risk_only",
                "reason": "WordPress technology/version/plugin evidence matched exploit metadata. This is risk-only and must not be executed.",
            }
        )
    return matches[:3]


def _mapping_overview(finding: Any, matches: List[Dict[str, Any]]) -> Dict[str, Any]:
    direct = any(str(match.get("module_path", "")).startswith("modules/") for match in matches)
    probability = max([int(match.get("probability") or 0) for match in matches] or [10])
    confidence = _highest_confidence(match.get("confidence") for match in matches) if matches else "Low"
    reason = (
        "Mapped to Metasploit module metadata/risk categories only; modules are not executed."
        if matches
        else "This finding improves attack surface but does not directly prove a known exploit module applies."
    )
    return {
        "direct_metasploit_module": direct,
        "risk_category_mapping": True,
        "risk_category": _risk_category(finding, matches),
        "exploit_probability": probability,
        "confidence": confidence,
        "matched_modules_count": len(matches),
        "reason": reason,
    }


def _risk_category(finding: Any, matches: List[Dict[str, Any]]) -> str:
    categories = {str(match.get("category", "")).lower() for match in matches}
    if "exploit" in categories:
        return "Risk-only exploit metadata"
    if "scanner" in categories:
        return "Safe HTTP scanner metadata"
    if "information_disclosure" in categories:
        return "Web information disclosure"
    if "metadata_only" in categories:
        return "Web misconfiguration / information disclosure"

    category = str(getattr(finding, "category", "") or "").lower()
    title = str(getattr(finding, "title", "") or "").lower()
    if "api" in category or "api" in title or "graphql" in title:
        return "Web/API misconfiguration / information disclosure"
    if "secret" in category or "disclosure" in category:
        return "Information disclosure"
    return "Web misconfiguration / information disclosure"


def _append_unique(matches: List[Dict[str, Any]], match: Dict[str, Any]) -> None:
    if not match:
        return
    module_path = match.get("module_path")
    if module_path and any(item.get("module_path") == module_path for item in matches):
        return
    matches.append(match)


def _is_security_header_finding(category: str, title: str, text: str) -> bool:
    return (
        category.lower() == "security headers"
        or title.lower().startswith("missing security header")
        or "content-security-policy" in text
    )


def _is_frontend_secret_finding(category: str, title: str, text: str) -> bool:
    return (
        category.lower() == "frontend secrets" or "found in javascript" in title.lower() or "client-side secret" in text
    )


def _is_wordpress_finding(text: str) -> bool:
    return "wordpress" in text or "wp-login" in text or "wp-json" in text or "xmlrpc.php" in text


def _is_git_exposure(text: str, paths: List[str]) -> bool:
    return ".git/config" in text or "/.git/config" in paths or "git metadata" in text


def _is_api_docs_finding(text: str, paths: List[str]) -> bool:
    if any(
        path in paths
        for path in (
            "/swagger",
            "/swagger-ui",
            "/swagger-ui.html",
            "/openapi.json",
            "/openapi.yaml",
            "/api/docs",
            "/graphql",
            "/graphiql",
        )
    ):
        return True
    return any(
        marker in text for marker in ("swagger", "openapi", "api documentation", "graphql introspection", "graphiql")
    )


def _is_exposed_path_finding(category: str, title: str, text: str, paths: List[str]) -> bool:
    if not paths:
        return False
    category_lower = category.lower()
    title_lower = title.lower()
    has_exposure_context = any(
        marker in " ".join([category_lower, title_lower, text])
        for marker in (
            "exposure",
            "exposed",
            "reachable",
            "admin interface",
            "api documentation",
            "debug/monitoring",
            "reconnaissance file",
        )
    )
    return has_exposure_context and any(path not in {"", "/"} for path in paths)


def _has_version_or_plugin_evidence(text: str) -> bool:
    return any(marker in text for marker in ("version", "plugin", "cve-", "wp-content/plugins", "readme"))


def _path_candidates(finding: Any) -> List[str]:
    paths = []
    url = str(getattr(finding, "url", "") or "")
    parsed_path = urlparse(url).path if url else ""
    if parsed_path:
        paths.append(parsed_path)

    metadata = getattr(finding, "metadata", {}) or {}
    for key in ("path", "endpoint", "relative_path"):
        if metadata.get(key):
            paths.append(str(metadata.get(key)))
    for key in ("sample_paths", "paths"):
        value = metadata.get(key)
        if isinstance(value, list):
            paths.extend(str(item) for item in value)

    text = " ".join(
        [
            str(getattr(finding, "title", "") or ""),
            str(getattr(finding, "evidence", "") or ""),
        ]
    )
    for candidate in re.findall(r"(?<!:)(/[A-Za-z0-9._~!$&'()*+,;=@%/-]+)", text):
        if not candidate.startswith("//"):
            paths.append(candidate)

    normalized = []
    for path in paths:
        path = "/" + str(path).strip().split("?", 1)[0].strip("/")
        if path not in normalized:
            normalized.append(path)
    return normalized


def _highest_confidence(values: Iterable[Any]) -> str:
    best = "Low"
    for value in values:
        value = str(value or "Low")
        if CONFIDENCE_RANK.get(value, 0) > CONFIDENCE_RANK.get(best, 0):
            best = value
    return best


def _module_by_path(module_path: str) -> Dict[str, Any]:
    return _module_index().get(module_path, {})


def _all_modules() -> List[Dict[str, Any]]:
    return list(_module_index().values())


@lru_cache(maxsize=1)
def _module_index() -> Dict[str, Dict[str, Any]]:
    modules = dict(FALLBACK_MODULES)
    try:
        data = json.loads(INDEX_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return modules
    raw_modules = data.get("modules", []) if isinstance(data, dict) else data
    for module in raw_modules or []:
        if not isinstance(module, dict):
            continue
        module_path = module.get("module_path")
        if not module_path:
            continue
        normalized = dict(module)
        normalized["category"] = normalized.get("category") or normalized.get("module_type") or "unknown"
        modules[module_path] = normalized
    return modules


def _module_haystack(module: Dict[str, Any]) -> str:
    values = [
        module.get("module_path", ""),
        module.get("name", ""),
        module.get("description", ""),
        " ".join(module.get("technology_keywords", []) or []),
        " ".join(module.get("version_hints", []) or []),
        " ".join(module.get("cves", []) or []),
    ]
    return " ".join(str(value) for value in values).lower()


def _name_from_path(module_path: str) -> str:
    stem = Path(module_path).stem.replace("_", " ").replace("-", " ").strip()
    return stem.title() if stem else "Metasploit Metadata"
