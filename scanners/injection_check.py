"""
Scanner: SQL / NoSQL Injection Indicators
Sends benign probe inputs and looks for database error signatures.
Non-destructive — does NOT attempt to extract data.
"""

from core.finding import Finding
from core.response_classifier import ResponseType, classify_response
from core.scanner_registry import scanner_metadata
from core.utils import join_url


SCANNER_METADATA = scanner_metadata("injection")

SQL_ERROR_SIGNATURES = [
    "sql syntax",
    "mysql",
    "postgres",
    "sqlite",
    "oracle",
    "mssql",
    "you have an error in your sql",
    "unclosed quotation",
    "unterminated string",
    "pg_query",
    "odbc",
    "jdbc",
    "sqlstate",
    "sql error",
    "syntax error at or near",
]

NOSQL_ERROR_SIGNATURES = [
    "mongoerror",
    "mongo",
    "casterror",
    "bson",
    "objectid",
    "validationerror",
    "documentnotfounderror",
]


def scan_injection_indicators(client, base_url, endpoints, baseline_404=None):
    findings = []

    probes = [
        "'",  # Basic SQL quote
        '"',  # Double quote
        "1' OR '1'='1",  # Classic SQL tautology
        "1; SELECT 1",  # Statement terminator
        '{"$gt":""}',  # NoSQL operator
        '{"$ne":null}',  # NoSQL not-equal
    ]

    for endpoint in endpoints:
        url = join_url(base_url, endpoint)
        flagged = False

        for probe in probes:
            if flagged:
                break

            # GET parameter injection
            test_url = f"{url}?id={probe}&q={probe}"
            res = client.request("GET", test_url)
            if res:
                classification = classify_response(res, baseline_404)
                if classification["type"] in {ResponseType.SOFT_404, ResponseType.SPA_FALLBACK}:
                    continue
                body = res.text.lower()
                if any(sig in body for sig in SQL_ERROR_SIGNATURES):
                    findings.append(
                        Finding(
                            title=f"SQL injection indicator on {endpoint}",
                            severity="High",
                            category="Injection",
                            description="Database error signature found after injecting SQL probe.",
                            evidence=f"Probe: {probe}, Status: {res.status_code}",
                            recommendation="Use parameterized queries. Never concatenate user input into SQL.",
                            url=test_url,
                            confidence="Medium",
                            status="suspected",
                            response_type=classification["type"],
                            manual_verification_required=True,
                            false_positive_risk="Medium",
                            cwe_id="CWE-89",
                            owasp_category="A03:2021 Injection",
                        )
                    )
                    flagged = True

                if any(sig in body for sig in NOSQL_ERROR_SIGNATURES):
                    findings.append(
                        Finding(
                            title=f"NoSQL injection indicator on {endpoint}",
                            severity="High",
                            category="Injection",
                            description="NoSQL error signature found after injecting probe.",
                            evidence=f"Probe: {probe}, Status: {res.status_code}",
                            recommendation="Validate and sanitize inputs. Use MongoDB query validation.",
                            url=test_url,
                            confidence="Medium",
                            status="suspected",
                            response_type=classification["type"],
                            manual_verification_required=True,
                            false_positive_risk="Medium",
                            cwe_id="CWE-943",
                            owasp_category="A03:2021 Injection",
                        )
                    )
                    flagged = True

            # POST body injection
            res2 = client.request("POST", url, json={"id": probe, "q": probe})
            if res2 and not flagged:
                classification = classify_response(res2, baseline_404)
                if classification["type"] in {ResponseType.SOFT_404, ResponseType.SPA_FALLBACK}:
                    continue
                body2 = res2.text.lower()
                if any(sig in body2 for sig in SQL_ERROR_SIGNATURES + NOSQL_ERROR_SIGNATURES):
                    findings.append(
                        Finding(
                            title=f"Injection indicator via POST on {endpoint}",
                            severity="High",
                            category="Injection",
                            description="Database error after POST injection probe.",
                            evidence=f"Probe: {probe}, Status: {res2.status_code}",
                            recommendation="Use parameterized queries and input validation.",
                            url=url,
                            confidence="Medium",
                            status="suspected",
                            response_type=classification["type"],
                            manual_verification_required=True,
                            false_positive_risk="Medium",
                            cwe_id="CWE-89",
                            owasp_category="A03:2021 Injection",
                        )
                    )
                    flagged = True

    return findings
