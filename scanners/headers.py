"""
Scanner: HTTP Security Headers
Checks for missing or misconfigured security headers and information disclosure.
"""

from core.finding import Finding
from core.scanner_registry import scanner_metadata


SCANNER_METADATA = scanner_metadata("headers")


def scan_headers(client, base_url):
    findings = []
    res = client.request("GET", base_url)

    if not res:
        return findings

    headers = {k.lower(): v for k, v in res.headers.items()}

    # Required security headers with severity and OWASP mapping
    required_headers = {
        "strict-transport-security": {
            "severity": "Medium",
            "recommendation": "Add HSTS header: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
            "cwe": "CWE-319",
        },
        "content-security-policy": {
            "severity": "High",
            "recommendation": "Add a strict Content-Security-Policy to mitigate XSS. Start with: default-src 'self'",
            "cwe": "CWE-693",
        },
        "x-content-type-options": {
            "severity": "Low",
            "recommendation": "Add X-Content-Type-Options: nosniff to prevent MIME type sniffing.",
            "cwe": "CWE-16",
        },
        "x-frame-options": {
            "severity": "Medium",
            "recommendation": "Add X-Frame-Options: DENY or SAMEORIGIN to prevent clickjacking.",
            "cwe": "CWE-1021",
        },
        "referrer-policy": {
            "severity": "Low",
            "recommendation": "Add Referrer-Policy: strict-origin-when-cross-origin",
            "cwe": "CWE-200",
        },
        "permissions-policy": {
            "severity": "Low",
            "recommendation": "Add Permissions-Policy to restrict browser features like camera, microphone, geolocation.",
            "cwe": "CWE-16",
        },
        "x-xss-protection": {
            "severity": "Info",
            "recommendation": "Add X-XSS-Protection: 0 (rely on CSP instead). Legacy browsers may still benefit.",
            "cwe": "CWE-79",
        },
        "cross-origin-opener-policy": {
            "severity": "Low",
            "recommendation": "Add Cross-Origin-Opener-Policy: same-origin to isolate browsing context.",
            "cwe": "CWE-16",
        },
        "cross-origin-resource-policy": {
            "severity": "Low",
            "recommendation": "Add Cross-Origin-Resource-Policy: same-origin to prevent cross-origin resource leaks.",
            "cwe": "CWE-16",
        },
        "cross-origin-embedder-policy": {
            "severity": "Low",
            "recommendation": "Add Cross-Origin-Embedder-Policy: require-corp for additional isolation.",
            "cwe": "CWE-16",
        },
    }

    for header, meta in required_headers.items():
        if header not in headers:
            findings.append(
                Finding(
                    title=f"Missing security header: {header}",
                    severity=meta["severity"],
                    confidence="High",
                    status="confirmed",
                    category="Security Headers",
                    description=f"The response is missing the {header} header.",
                    evidence=f"Checked URL: {base_url}\nHeader '{header}' was not present in the HTTP response.",
                    recommendation=meta["recommendation"],
                    url=base_url,
                    cwe_id=meta["cwe"],
                    owasp_category="A05:2021 Security Misconfiguration",
                    false_positive_risk="Low",
                )
            )

    csp = headers.get("content-security-policy", "")
    if csp:
        if "unsafe-inline" in csp:
            findings.append(
                Finding(
                    title="CSP allows unsafe-inline",
                    severity="Medium",
                    confidence="High",
                    status="confirmed",
                    category="Security Headers",
                    description="Content-Security-Policy contains 'unsafe-inline' which weakens XSS protection.",
                    evidence=f"CSP value: {csp[:300]}",
                    recommendation="Remove 'unsafe-inline' and use nonce-based or hash-based CSP.",
                    url=base_url,
                    cwe_id="CWE-79",
                    false_positive_risk="Low",
                )
            )
        if "unsafe-eval" in csp:
            findings.append(
                Finding(
                    title="CSP allows unsafe-eval",
                    severity="Medium",
                    confidence="High",
                    status="confirmed",
                    category="Security Headers",
                    description="Content-Security-Policy contains 'unsafe-eval' which allows eval() and similar.",
                    evidence=f"CSP value: {csp[:300]}",
                    recommendation="Remove 'unsafe-eval'. Refactor code to avoid eval().",
                    url=base_url,
                    cwe_id="CWE-95",
                    false_positive_risk="Low",
                )
            )
        if "*" in csp.split():
            findings.append(
                Finding(
                    title="CSP contains wildcard source",
                    severity="Medium",
                    confidence="High",
                    status="confirmed",
                    category="Security Headers",
                    description="A wildcard (*) in CSP allows loading resources from any origin.",
                    evidence=f"CSP value: {csp[:300]}",
                    recommendation="Replace wildcard with specific trusted domains.",
                    url=base_url,
                    cwe_id="CWE-693",
                    false_positive_risk="Low",
                )
            )

    # Server information disclosure
    server = headers.get("server")
    if server:
        findings.append(
            Finding(
                title="Server header discloses technology",
                severity="Low",
                confidence="High",
                status="confirmed",
                category="Information Disclosure",
                description=f"The Server header reveals technology information that can aid attackers: {server}",
                evidence=f"Server: {server}\nURL: {base_url}",
                recommendation="Configure the web server to suppress or generalize the Server header.",
                url=base_url,
                cwe_id="CWE-200",
                false_positive_risk="Low",
            )
        )

    powered_by = headers.get("x-powered-by")
    if powered_by:
        findings.append(
            Finding(
                title="X-Powered-By header discloses framework",
                severity="Low",
                confidence="High",
                status="confirmed",
                category="Information Disclosure",
                description=f"The X-Powered-By header reveals framework information: {powered_by}",
                evidence=f"X-Powered-By: {powered_by}\nURL: {base_url}",
                recommendation="Remove X-Powered-By header. In Express: app.disable('x-powered-by')",
                url=base_url,
                cwe_id="CWE-200",
                false_positive_risk="Low",
            )
        )

    # ASP.NET version disclosure
    aspnet_version = headers.get("x-aspnet-version")
    if aspnet_version:
        findings.append(
            Finding(
                title="ASP.NET version disclosed",
                severity="Low",
                confidence="High",
                status="confirmed",
                category="Information Disclosure",
                description=f"The X-AspNet-Version header reveals: {aspnet_version}",
                evidence=f"X-AspNet-Version: {aspnet_version}\nURL: {base_url}",
                recommendation="Suppress version headers in web.config.",
                url=base_url,
                cwe_id="CWE-200",
                false_positive_risk="Low",
            )
        )

    # Cache-Control on sensitive pages
    cache_control = headers.get("cache-control", "")
    if "no-store" not in cache_control and "no-cache" not in cache_control:
        findings.append(
            Finding(
                title="Response may be cached by browser or proxy",
                severity="Info",
                confidence="Medium",
                status="informational",
                category="Security Headers",
                description="The response does not set Cache-Control: no-store, which may allow browsers or proxies to cache sensitive pages.",
                evidence=f"Cache-Control: {cache_control or 'not set'}\nURL: {base_url}",
                recommendation="For pages with sensitive data, use Cache-Control: no-store, no-cache, must-revalidate",
                url=base_url,
                false_positive_risk="Medium",
            )
        )

    return findings
