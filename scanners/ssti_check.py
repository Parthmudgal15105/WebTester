"""
Scanner: Server-Side Template Injection (SSTI)

SSTI is confirmed only when multiple expressions evaluate, including a unique
large arithmetic expression that is absent from the baseline page.
"""

from urllib.parse import urlencode

from core.finding import Finding
from core.response_classifier import ResponseType, classify_response
from core.scanner_registry import scanner_metadata


SCANNER_METADATA = scanner_metadata("ssti")

PROBES = [
    ("{{7*7}}", "49", "weak"),
    ("{{739391*733}}", "541973603", "strong"),
]


def scan_ssti(client, base_url, pages):
    findings = []

    for page in pages:
        baseline_url = f"{base_url.rstrip('/')}{page}"
        baseline_res = client.request("GET", baseline_url)
        baseline_text = baseline_res.text if baseline_res else ""

        matches = []
        weak_matches = []

        for payload, expected, strength in PROBES:
            query = urlencode({"q": payload, "search": payload})
            url = f"{base_url.rstrip('/')}{page}?{query}"
            res = client.request("GET", url)
            if not res:
                continue

            classification = classify_response(res)
            if classification["type"] in {ResponseType.SPA_FALLBACK, ResponseType.SOFT_404, ResponseType.STATIC_ASSET}:
                continue

            if _expression_evaluated(res.text, baseline_text, payload, expected):
                match = {
                    "payload": payload,
                    "expected": expected,
                    "url": url,
                    "response_type": classification["type"],
                }
                matches.append(match)
                if strength == "weak":
                    weak_matches.append(match)

        strong_confirmed = any(match["expected"] == "541973603" for match in matches)
        weak_confirmed = any(match["expected"] == "49" for match in matches)

        if strong_confirmed and weak_confirmed:
            findings.append(
                Finding(
                    title=f"SSTI confirmed on {page}",
                    severity="Critical",
                    category="SSTI",
                    description="Multiple template expressions were evaluated, including a unique arithmetic result.",
                    evidence=f"Confirmed expressions: {matches}",
                    recommendation="Never pass user input into template engines. Use strict context escaping and sandboxing.",
                    url=matches[-1]["url"],
                    confidence="High",
                    status="confirmed",
                    response_type=matches[-1]["response_type"],
                    manual_verification_required=False,
                    false_positive_risk="Low",
                    cwe_id="CWE-1336",
                    owasp_category="A03:2021 Injection",
                    verification_steps=[
                        f"Open the probe URL and confirm the unique result is rendered: {matches[-1]['url']}"
                    ],
                )
            )
        elif weak_matches:
            findings.append(
                Finding(
                    title=f"SSTI indicator needs manual verification on {page}",
                    severity="Medium",
                    category="SSTI",
                    description="A weak template-expression indicator was observed, but the unique expression did not confirm execution.",
                    evidence=f"Weak matches: {weak_matches}",
                    recommendation="Manually verify with a non-destructive unique expression before treating this as exploitable SSTI.",
                    url=weak_matches[0]["url"],
                    confidence="Low",
                    status="suspected",
                    response_type=weak_matches[0]["response_type"],
                    manual_verification_required=True,
                    false_positive_risk="High",
                    cwe_id="CWE-1336",
                )
            )

    return findings


def _expression_evaluated(body, baseline_body, payload, expected):
    if expected not in body:
        return False
    if expected in baseline_body:
        return False
    if payload in body:
        return False

    index = body.find(expected)
    window = body[max(0, index - 120) : index + len(expected) + 120]
    if "bundle" in window.lower() or ".js" in window.lower():
        return False

    return True
