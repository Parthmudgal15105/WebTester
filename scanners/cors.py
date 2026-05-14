"""
Scanner: CORS Misconfiguration
Checks for wildcard origins, reflected origins, and credentials with arbitrary origins.
"""

from core.finding import Finding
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

    if acao == "*":
        findings.append(Finding(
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
        ))

    if acao == evil_origin:
        findings.append(Finding(
            title="Arbitrary origin reflected in CORS",
            severity="High",
            confidence="High",
            status="confirmed",
            category="CORS",
            description="The application reflects arbitrary Origin values in Access-Control-Allow-Origin. Any attacker domain can read authenticated responses.",
            evidence=f"Origin sent: {evil_origin}\nAccess-Control-Allow-Origin received: {acao}\nURL: {base_url}",
            recommendation="Implement a strict allowlist. Only reflect origins that appear in a pre-approved list.",
            url=base_url,
            cwe_id="CWE-942",
            false_positive_risk="Low",
        ))

    if acao == evil_origin and acac and acac.lower() == "true":
        findings.append(Finding(
            title="CORS with credentials for arbitrary origin",
            severity="Critical", category="CORS",
            description="Arbitrary origins allowed WITH credentials — full account takeover risk.",
            evidence=f"ACAO: {acao}, ACAC: {acac}",
            recommendation="Never allow arbitrary origins with credentials.",
            url=base_url, cwe_id="CWE-942",
            owasp_category="A01:2021 Broken Access Control",
        ))

    # Null origin check
    res_null = client.request("GET", base_url, headers={"Origin": "null"})
    if res_null:
        acao_null = res_null.headers.get("Access-Control-Allow-Origin")
        if acao_null == "null":
            findings.append(Finding(
                title="CORS allows null origin",
                severity="High", category="CORS",
                description="The null origin is accepted, exploitable via sandboxed iframes.",
                evidence=f"ACAO: {acao_null}",
                recommendation="Do not allow 'null' as a CORS origin.",
                url=base_url, cwe_id="CWE-942",
            ))

    return findings
