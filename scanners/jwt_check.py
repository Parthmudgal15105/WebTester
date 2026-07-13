"""
Scanner: JWT Token Analysis
Local inspection of JWT structure — no network requests needed.
"""

import jwt
from core.finding import Finding
from core.scanner_registry import scanner_metadata


SCANNER_METADATA = scanner_metadata("jwt")


def scan_jwt(token):
    findings = []
    if not token:
        return findings

    try:
        header = jwt.get_unverified_header(token)
        payload = jwt.decode(token, options={"verify_signature": False})
    except Exception as e:
        findings.append(
            Finding(
                title="JWT could not be decoded",
                severity="Low",
                category="JWT",
                description="The provided JWT could not be decoded.",
                evidence=str(e)[:200],
                recommendation="Ensure the token is valid JWT format.",
            )
        )
        return findings

    alg = header.get("alg")

    if alg == "none":
        findings.append(
            Finding(
                title="JWT uses 'none' algorithm",
                severity="Critical",
                category="JWT",
                description="JWT with alg=none means no signature verification.",
                evidence=f"Header: {header}",
                recommendation="Enforce RS256 or HS256. Reject alg=none.",
                cwe_id="CWE-327",
                owasp_category="A02:2021 Cryptographic Failures",
            )
        )

    weak_algs = ["HS384", "HS512"]
    if alg and alg.upper() in ["HS256"]:
        findings.append(
            Finding(
                title="JWT uses symmetric algorithm (HS256)",
                severity="Info",
                category="JWT",
                description="HS256 uses a shared secret. RS256 is preferred for distributed systems.",
                evidence=f"Algorithm: {alg}",
                recommendation="Consider RS256/ES256 for better key management.",
            )
        )

    if "exp" not in payload:
        findings.append(
            Finding(
                title="JWT missing expiry (exp) claim",
                severity="High",
                category="JWT",
                description="JWT never expires — stolen tokens remain valid forever.",
                evidence=f"Payload keys: {list(payload.keys())}",
                recommendation="Add short-lived 'exp' claim (15-60 minutes).",
                cwe_id="CWE-613",
            )
        )

    sensitive_claims = ["password", "hash", "secret", "apiKey", "privateKey", "credit_card", "ssn", "pin"]
    exposed = [c for c in sensitive_claims if c in payload]
    if exposed:
        findings.append(
            Finding(
                title="JWT contains sensitive claims",
                severity="High",
                category="JWT",
                description=f"Sensitive fields in JWT payload: {exposed}",
                evidence=f"Found: {exposed}",
                recommendation="Never store secrets in JWT. Payload is base64-encoded, NOT encrypted.",
                cwe_id="CWE-312",
            )
        )

    if "iss" not in payload:
        findings.append(
            Finding(
                title="JWT missing issuer (iss) claim",
                severity="Low",
                category="JWT",
                description="Without 'iss', the token source cannot be verified.",
                evidence=f"Payload keys: {list(payload.keys())}",
                recommendation="Add 'iss' claim and validate it server-side.",
            )
        )

    if "aud" not in payload:
        findings.append(
            Finding(
                title="JWT missing audience (aud) claim",
                severity="Low",
                category="JWT",
                description="Without 'aud', the token can be replayed across services.",
                evidence=f"Payload keys: {list(payload.keys())}",
                recommendation="Add 'aud' claim and validate it server-side.",
            )
        )

    findings.append(
        Finding(
            title="JWT payload reviewed",
            severity="Info",
            category="JWT",
            description="JWT decoded locally for structural analysis.",
            evidence=f"Alg: {alg}, Claims: {list(payload.keys())}",
            recommendation="Ensure backend validates signature, exp, iss, and aud.",
        )
    )

    return findings
