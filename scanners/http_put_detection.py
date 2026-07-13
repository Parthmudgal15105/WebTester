"""
Scanner: HTTP PUT and Risky Method Detection

Uses OPTIONS only. It never sends PUT, DELETE, PATCH, CONNECT, TRACE, or file
upload requests.
"""

from core.finding import Finding
from core.scanner_registry import scanner_metadata


SCANNER_METADATA = scanner_metadata("http_put_detection")

DEFAULT_RISKY_METHODS = ["PUT", "DELETE", "PATCH", "TRACE", "CONNECT"]


def scan_http_put_detection(client, base_url, risky_methods=None):
    findings = []
    risky_methods = [method.upper() for method in (risky_methods or DEFAULT_RISKY_METHODS)]

    res = client.request("OPTIONS", base_url)
    if not res:
        return findings

    allowed = parse_allowed_methods(res.headers)
    if not allowed:
        return findings

    advertised = [method for method in risky_methods if method in allowed]

    if "PUT" in advertised:
        findings.append(
            Finding(
                title="HTTP PUT method appears enabled",
                severity="Medium",
                confidence="Medium",
                category="HTTP Method Misconfiguration",
                description="The server advertises PUT in OPTIONS response headers. This scanner did not execute PUT.",
                evidence=_evidence(res, advertised),
                recommendation="Disable PUT if not required. If PUT is required, enforce authentication, authorization, file type restrictions, and storage outside executable web paths.",
                url=base_url,
                status="suspected",
                verified=False,
                manual_verification_required=True,
                false_positive_risk="Medium",
                cwe_id="CWE-650",
                owasp_category="A05:2021-Security Misconfiguration",
                scanner="http_put_detection",
                safe_check=True,
            )
        )

    if "TRACE" in advertised:
        findings.append(
            Finding(
                title="HTTP TRACE method appears enabled",
                severity="Medium",
                confidence="Medium",
                category="HTTP Method Misconfiguration",
                description="The server advertises TRACE in OPTIONS response headers. This scanner did not execute TRACE.",
                evidence=_evidence(res, advertised),
                recommendation="Disable TRACE to reduce cross-site tracing risk.",
                url=base_url,
                status="suspected",
                verified=False,
                manual_verification_required=True,
                false_positive_risk="Medium",
                cwe_id="CWE-693",
                owasp_category="A05:2021-Security Misconfiguration",
                scanner="http_put_detection",
                safe_check=True,
            )
        )

    other_risky = [method for method in advertised if method not in {"PUT", "TRACE"}]
    if other_risky:
        findings.append(
            Finding(
                title="Risky HTTP methods appear advertised",
                severity="Low",
                confidence="Medium",
                category="HTTP Method Misconfiguration",
                description="The server advertises potentially risky HTTP methods. This scanner did not execute them.",
                evidence=_evidence(res, other_risky),
                recommendation="Allow only required HTTP methods and require authentication and authorization for state-changing methods.",
                url=base_url,
                status="suspected",
                verified=False,
                manual_verification_required=True,
                false_positive_risk="Medium",
                cwe_id="CWE-749",
                owasp_category="A05:2021-Security Misconfiguration",
                scanner="http_put_detection",
                safe_check=True,
            )
        )

    return findings


def parse_allowed_methods(headers):
    values = []
    for header in ("Allow", "Access-Control-Allow-Methods"):
        value = headers.get(header) if headers else ""
        if value:
            values.extend(part.strip().upper() for part in value.split(","))
    return sorted({value for value in values if value})


def _evidence(response, advertised):
    headers = getattr(response, "headers", {}) or {}
    return (
        "Method used: OPTIONS only\n"
        f"Status: {getattr(response, 'status_code', '')}\n"
        f"Allow: {headers.get('Allow', 'not set')}\n"
        f"Access-Control-Allow-Methods: {headers.get('Access-Control-Allow-Methods', 'not set')}\n"
        f"Advertised risky methods: {advertised}\n"
        "Manual verification is required before treating advertised methods as exploitable."
    )
