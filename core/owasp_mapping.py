"""
OWASP/CWE/ASVS mapping helpers.

Mappings are intentionally conservative and report-facing. Scanner-specific
findings can override these fields, but this engine fills gaps consistently.
"""

from dataclasses import dataclass
from typing import Dict, Iterable, Optional


@dataclass(frozen=True)
class SecurityMapping:
    owasp_top10: str = ""
    owasp_api: str = ""
    owasp_llm: str = ""
    asvs: str = ""
    cwe: str = ""
    risk_category: str = ""


DEFAULT_MAPPING = SecurityMapping(
    owasp_top10="A06:2025 Security Misconfiguration",
    asvs="ASVS v5.0.0 Security Configuration Verification",
    cwe="CWE-693",
    risk_category="Security Misconfiguration",
)


MAPPINGS: Dict[str, SecurityMapping] = {
    "authorization": SecurityMapping(
        owasp_top10="A01:2025 Broken Access Control",
        owasp_api="API1:2023 Broken Object Level Authorization",
        asvs="ASVS v5.0.0 Access Control Verification",
        cwe="CWE-639",
        risk_category="Broken Access Control",
    ),
    "authentication": SecurityMapping(
        owasp_top10="A07:2025 Identification and Authentication Failures",
        owasp_api="API2:2023 Broken Authentication",
        asvs="ASVS v5.0.0 Authentication Verification",
        cwe="CWE-287",
        risk_category="Broken Authentication",
    ),
    "csrf": SecurityMapping(
        owasp_top10="A01:2025 Broken Access Control",
        asvs="ASVS v5.0.0 Session Management Verification",
        cwe="CWE-352",
        risk_category="CSRF",
    ),
    "cors": SecurityMapping(
        owasp_top10="A06:2025 Security Misconfiguration",
        owasp_api="API8:2023 Security Misconfiguration",
        asvs="ASVS v5.0.0 Security Configuration Verification",
        cwe="CWE-942",
        risk_category="CORS Misconfiguration",
    ),
    "sensitive_data": SecurityMapping(
        owasp_top10="A02:2025 Cryptographic Failures",
        owasp_api="API3:2023 Broken Object Property Level Authorization",
        asvs="ASVS v5.0.0 Data Protection Verification",
        cwe="CWE-200",
        risk_category="Sensitive Data Exposure",
    ),
    "mass_assignment": SecurityMapping(
        owasp_top10="A01:2025 Broken Access Control",
        owasp_api="API3:2023 Broken Object Property Level Authorization",
        asvs="ASVS v5.0.0 Mass Assignment and Object Property Authorization Verification",
        cwe="CWE-915",
        risk_category="Object Property Authorization",
    ),
    "resource_consumption": SecurityMapping(
        owasp_top10="A04:2025 Insecure Design",
        owasp_api="API4:2023 Unrestricted Resource Consumption",
        asvs="ASVS v5.0.0 Availability and Resource Management Verification",
        cwe="CWE-400",
        risk_category="Resource Consumption",
    ),
    "api_inventory": SecurityMapping(
        owasp_top10="A06:2025 Security Misconfiguration",
        owasp_api="API9:2023 Improper Inventory Management",
        asvs="ASVS v5.0.0 API and Web Service Verification",
        cwe="CWE-1059",
        risk_category="API Inventory",
    ),
    "ssrf": SecurityMapping(
        owasp_top10="A10:2025 Server-Side Request Forgery",
        owasp_api="API7:2023 Server Side Request Forgery",
        asvs="ASVS v5.0.0 SSRF and Server-Side Request Verification",
        cwe="CWE-918",
        risk_category="SSRF",
    ),
    "xss": SecurityMapping(
        owasp_top10="A05:2025 Injection",
        asvs="ASVS v5.0.0 Encoding and Sanitization Verification",
        cwe="CWE-79",
        risk_category="Cross-Site Scripting",
    ),
    "jwt": SecurityMapping(
        owasp_top10="A07:2025 Identification and Authentication Failures",
        owasp_api="API2:2023 Broken Authentication",
        asvs="ASVS v5.0.0 Session Management Verification",
        cwe="CWE-613",
        risk_category="Session Management",
    ),
    "file_upload": SecurityMapping(
        owasp_top10="A05:2025 Injection",
        asvs="ASVS v5.0.0 File Upload Verification",
        cwe="CWE-434",
        risk_category="File Upload",
    ),
    "graphql": SecurityMapping(
        owasp_top10="A01:2025 Broken Access Control",
        owasp_api="API5:2023 Broken Function Level Authorization",
        asvs="ASVS v5.0.0 API and Web Service Verification",
        cwe="CWE-200",
        risk_category="GraphQL Security",
    ),
    "websocket": SecurityMapping(
        owasp_top10="A01:2025 Broken Access Control",
        asvs="ASVS v5.0.0 WebSocket and Event Stream Verification",
        cwe="CWE-287",
        risk_category="WebSocket Security",
    ),
    "ai_security": SecurityMapping(
        owasp_top10="A05:2025 Injection",
        owasp_llm="LLM01:2025 Prompt Injection",
        asvs="ASVS v5.0.0 Input Validation and Output Encoding Verification",
        cwe="CWE-20",
        risk_category="AI/LLM Security",
    ),
    "supply_chain": SecurityMapping(
        owasp_top10="A03:2025 Software Supply Chain Failures",
        owasp_llm="LLM05:2025 Supply Chain",
        asvs="ASVS v5.0.0 Secure Software Supply Chain Verification",
        cwe="CWE-1104",
        risk_category="Supply Chain",
    ),
    "csp": SecurityMapping(
        owasp_top10="A05:2025 Injection",
        asvs="ASVS v5.0.0 Browser Security Header Verification",
        cwe="CWE-693",
        risk_category="Content Security Policy",
    ),
}


KEYWORDS = [
    ("idor", "authorization"),
    ("object level", "authorization"),
    ("role", "authorization"),
    ("admin", "authorization"),
    ("auth", "authentication"),
    ("jwt", "jwt"),
    ("session", "jwt"),
    ("csrf", "csrf"),
    ("cors", "cors"),
    ("sensitive", "sensitive_data"),
    ("token returned", "sensitive_data"),
    ("password", "sensitive_data"),
    ("mass assignment", "mass_assignment"),
    ("protected fields", "mass_assignment"),
    ("resource consumption", "resource_consumption"),
    ("rate", "resource_consumption"),
    ("api documentation", "api_inventory"),
    ("shadow api", "api_inventory"),
    ("inventory", "api_inventory"),
    ("ssrf", "ssrf"),
    ("xss", "xss"),
    ("upload", "file_upload"),
    ("graphql", "graphql"),
    ("websocket", "websocket"),
    ("ai", "ai_security"),
    ("llm", "ai_security"),
    ("prompt injection", "ai_security"),
    ("supply", "supply_chain"),
    ("dependency", "supply_chain"),
    ("secret", "supply_chain"),
    ("csp", "csp"),
    ("content security policy", "csp"),
]


SCANNER_TO_MAPPING = {
    "auth": "authentication",
    "response_diff": "authorization",
    "authorization_matrix": "authorization",
    "sensitive_api_response": "sensitive_data",
    "mass_assignment": "mass_assignment",
    "resource_consumption": "resource_consumption",
    "api_inventory": "api_inventory",
    "api_discovery": "api_inventory",
    "csrf": "csrf",
    "cors": "cors",
    "jwt": "jwt",
    "session_lifecycle": "jwt",
    "xss": "xss",
    "file_upload": "file_upload",
    "graphql": "graphql",
    "websocket": "websocket",
    "ai_security": "ai_security",
    "external_tools": "supply_chain",
    "csp": "csp",
}


def infer_mapping(finding) -> SecurityMapping:
    scanner = getattr(finding, "scanner", "") or ""
    key = SCANNER_TO_MAPPING.get(scanner)
    if key:
        return MAPPINGS[key]

    haystack = " ".join(
        [
            str(getattr(finding, "title", "")),
            str(getattr(finding, "category", "")),
            str(getattr(finding, "description", "")),
        ]
    ).lower()
    for keyword, mapping_key in KEYWORDS:
        if keyword in haystack:
            return MAPPINGS[mapping_key]
    return DEFAULT_MAPPING


def apply_mapping(finding):
    mapping = infer_mapping(finding)
    if not getattr(finding, "owasp_top10", None):
        finding.owasp_top10 = mapping.owasp_top10
    if not getattr(finding, "owasp_api", None):
        finding.owasp_api = mapping.owasp_api
    if not getattr(finding, "owasp_llm", None):
        finding.owasp_llm = mapping.owasp_llm
    if not getattr(finding, "asvs_control", None):
        finding.asvs_control = mapping.asvs
    if not getattr(finding, "risk_category", None):
        finding.risk_category = mapping.risk_category
    if not getattr(finding, "cwe_id", None):
        finding.cwe_id = mapping.cwe
    if not getattr(finding, "owasp_category", None):
        finding.owasp_category = mapping.owasp_top10
    finding.metadata.setdefault(
        "owasp_mapping",
        {
            "owasp_top10": finding.owasp_top10,
            "owasp_api": finding.owasp_api,
            "owasp_llm": finding.owasp_llm,
            "asvs": finding.asvs_control,
            "cwe": finding.cwe_id,
            "risk_category": finding.risk_category,
        },
    )
    return finding
