"""
Scanner: Directory Traversal Indicators

Generic, safe traversal-awareness checks. The scanner only runs when a
configured endpoint already contains a file-like query parameter, and it uses
benign public canaries such as robots.txt. It does not request /etc/passwd,
win.ini, wp-config.php, credentials, or system files.
"""

from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from core.finding import Finding
from core.response_classifier import ResponseType, classify_response
from core.scanner_registry import scanner_metadata
from core.utils import join_url


SCANNER_METADATA = scanner_metadata("directory_traversal")

FILE_PARAMETER_NAMES = {"file", "path", "page", "template", "download", "document", "include"}
SAFE_CANARIES = ["../robots.txt", "..%2frobots.txt"]


def scan_directory_traversal(client, base_url, endpoints, baseline_404=None):
    findings = []
    robots = client.request("GET", join_url(base_url, "/robots.txt"))
    robots_text = getattr(robots, "text", "") if robots and getattr(robots, "status_code", None) == 200 else ""
    if "user-agent:" not in robots_text.lower():
        return findings

    for endpoint in endpoints:
        params = _file_parameters(endpoint)
        if not params:
            continue

        url = join_url(base_url, endpoint)
        for param in params:
            for canary in SAFE_CANARIES:
                test_url = _replace_query_param(url, param, canary)
                res = client.request("GET", test_url)
                if not res or getattr(res, "status_code", None) != 200:
                    continue

                classification = classify_response(res, baseline_404)
                if classification["type"] in {ResponseType.SOFT_404, ResponseType.SPA_FALLBACK}:
                    continue

                if _same_robots_content(getattr(res, "text", "") or "", robots_text):
                    findings.append(
                        Finding(
                            title=f"Path traversal indicator on {endpoint}",
                            severity="Medium",
                            category="Path Traversal",
                            description="A file-like parameter returned the public robots.txt canary through a traversal-style path.",
                            evidence=f"Parameter: {param}\nCanary: robots.txt\nStatus: {res.status_code}",
                            recommendation="Normalize paths, enforce an allowlist, and verify the final resolved path stays inside the intended directory.",
                            url=test_url,
                            confidence="High",
                            status="confirmed",
                            response_type=classification["type"],
                            manual_verification_required=False,
                            false_positive_risk="Low",
                            cwe_id="CWE-22",
                            owasp_category="A01:2021 Broken Access Control",
                            scanner="directory_traversal",
                            safe_check=True,
                        )
                    )
                    return findings

    return findings


def _file_parameters(endpoint):
    parsed = urlparse(endpoint)
    query = parse_qs(parsed.query)
    return [name for name in query if name.lower() in FILE_PARAMETER_NAMES]


def _replace_query_param(url, name, value):
    parsed = urlparse(url)
    query = parse_qs(parsed.query, keep_blank_values=True)
    query[name] = [value]
    new_query = urlencode(query, doseq=True)
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, new_query, parsed.fragment))


def _same_robots_content(candidate, robots_text):
    candidate_lower = candidate.lower()
    robots_lower = robots_text.lower()
    if "user-agent:" not in candidate_lower:
        return False
    if "disallow:" in robots_lower and "disallow:" not in candidate_lower:
        return False
    return True
