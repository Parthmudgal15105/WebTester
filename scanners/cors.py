"""
Scanner: CORS Misconfiguration
Checks wildcard origins, origin reflection, null origin, credentialed CORS,
overbroad headers, and overbroad methods.
"""

from core.finding import Finding
from core.response_classifier import ResponseType, classify_response
from core.response_diff import private_json_key_paths, sensitive_json_key_paths
from core.scanner_registry import scanner_metadata


SCANNER_METADATA = scanner_metadata("cors")


def scan_cors(client, base_url):
    findings = []
    evil_origin = "https://evil-attacker-site.com"

    res = client.request("GET", base_url, headers={"Origin": evil_origin})
    if not res:
        return findings

    acao = res.headers.get("Access-Control-Allow-Origin")
    acac = res.headers.get("Access-Control-Allow-Credentials")
    acah = res.headers.get("Access-Control-Allow-Headers", "")
    acam = res.headers.get("Access-Control-Allow-Methods", "")

    if acao == "*":
        findings.append(
            Finding(
                title="Wildcard CORS allowed",
                severity="Medium",
                confidence="High",
                status="confirmed",
                category="CORS",
                description="Access-Control-Allow-Origin is set to wildcard (*), allowing any origin to read the response.",
                evidence=f"Access-Control-Allow-Origin: {acao}\nURL: {base_url}",
                recommendation="Restrict CORS to a specific allowlist of trusted origins.",
                url=base_url,
                cwe_id="CWE-942",
                owasp_category="A05:2021 Security Misconfiguration",
                false_positive_risk="Low",
            )
        )

    if acao == evil_origin:
        findings.append(
            Finding(
                title="Arbitrary origin reflected in CORS",
                severity="High",
                confidence="High",
                status="confirmed",
                category="CORS",
                description="The application reflects arbitrary Origin values in Access-Control-Allow-Origin.",
                evidence=f"Origin sent: {evil_origin}\nAccess-Control-Allow-Origin received: {acao}\nURL: {base_url}",
                recommendation="Implement a strict allowlist. Only reflect origins that appear in a pre-approved list.",
                url=base_url,
                cwe_id="CWE-942",
                false_positive_risk="Low",
            )
        )

    if acao == evil_origin and acac and acac.lower() == "true":
        classification = classify_response(res)
        sensitive_data = _has_sensitive_json_data(res, classification)
        findings.append(
            Finding(
                title="CORS with credentials for arbitrary origin",
                severity="Critical" if sensitive_data else "High",
                confidence="High" if sensitive_data else "Medium",
                status="confirmed" if sensitive_data else "suspected",
                category="CORS",
                description="Arbitrary origins are allowed with credentials.",
                evidence=f"ACAO: {acao}, ACAC: {acac}, sensitive_json_data: {sensitive_data}",
                recommendation="Never allow arbitrary origins with credentials. Use a strict origin allowlist and avoid credentialed cross-origin API responses.",
                url=base_url,
                cwe_id="CWE-942",
                owasp_category="A01:2021 Broken Access Control",
                response_type=classification["type"],
                manual_verification_required=not sensitive_data,
                false_positive_risk="Low" if sensitive_data else "Medium",
            )
        )

    if "*" in acah or any(header in acah.lower() for header in ("authorization", "cookie", "x-api-key")):
        findings.append(
            Finding(
                title="CORS allows broad request headers",
                severity="Low",
                category="CORS",
                description="Access-Control-Allow-Headers is broad or includes credential-bearing headers.",
                evidence=f"Access-Control-Allow-Headers: {acah}",
                recommendation="Allow only required custom headers for trusted origins.",
                url=base_url,
                confidence="Medium",
                status="suspected",
                false_positive_risk="Medium",
                cwe_id="CWE-942",
            )
        )

    risky_methods = [method for method in ("PUT", "PATCH", "DELETE") if method in acam.upper()]
    if "*" in acam or risky_methods:
        findings.append(
            Finding(
                title="CORS allows broad or state-changing methods",
                severity="Low",
                category="CORS",
                description="Access-Control-Allow-Methods includes broad or state-changing methods.",
                evidence=f"Access-Control-Allow-Methods: {acam}\nRisky methods: {risky_methods}",
                recommendation="Expose only required methods via CORS and protect state-changing APIs with authorization and CSRF controls where cookie auth is used.",
                url=base_url,
                confidence="Medium",
                status="suspected",
                false_positive_risk="Medium",
                cwe_id="CWE-942",
            )
        )

    res_null = client.request("GET", base_url, headers={"Origin": "null"})
    if res_null:
        acao_null = res_null.headers.get("Access-Control-Allow-Origin")
        if acao_null == "null":
            findings.append(
                Finding(
                    title="CORS allows null origin",
                    severity="High",
                    category="CORS",
                    description="The null origin is accepted, which can be exploitable through sandboxed documents.",
                    evidence=f"ACAO: {acao_null}",
                    recommendation="Do not allow 'null' as a CORS origin.",
                    url=base_url,
                    cwe_id="CWE-942",
                    confidence="High",
                    status="confirmed",
                    false_positive_risk="Low",
                )
            )

    return findings


def _has_sensitive_json_data(response, classification):
    if classification["type"] != ResponseType.JSON_API:
        return False
    try:
        data = response.json()
    except ValueError:
        return False
    return bool(private_json_key_paths(data) or sensitive_json_key_paths(data))
