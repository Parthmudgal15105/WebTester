"""
Scanner: WebSocket Security Hints

This scanner safely detects WebSocket usage from frontend code and flags
insecure transports. Deeper room/IDOR/message tests require app-specific
configured workflows and are reported as templates.
"""

import re

from core.finding import Finding
from core.scanner_registry import scanner_metadata


SCANNER_METADATA = scanner_metadata("websocket")


def scan_websocket(client, frontend_url, configured_rooms=None):
    findings = []
    res = client.request("GET", frontend_url)
    if not res or not res.text:
        return findings

    urls = sorted(set(re.findall(r"""wss?://[^"'`\s<>]+""", res.text)))
    insecure = [url for url in urls if url.startswith("ws://")]
    if insecure:
        findings.append(
            Finding(
                title="Insecure WebSocket URL found",
                severity="Medium",
                category="WebSocket",
                description="The frontend references ws:// WebSocket URLs instead of wss://.",
                evidence="\n".join(insecure[:20]),
                recommendation="Use wss:// for WebSockets and enforce TLS.",
                url=frontend_url,
                confidence="High",
                status="confirmed",
                response_type="frontend_code",
                false_positive_risk="Low",
                cwe_id="CWE-319",
            )
        )

    if urls or configured_rooms:
        findings.append(
            Finding(
                title="WebSocket authorization test template",
                severity="Info",
                category="WebSocket",
                description="WebSocket usage was detected or configured; deeper authorization tests require application room/message context.",
                evidence=(
                    f"Detected URLs: {urls[:20]}\n"
                    "Recommended checks: unauthenticated connect, room IDOR, joining another user's room, message XSS, rate limiting, and ws:// usage."
                ),
                recommendation="Configure room IDs and disposable accounts before running manual WebSocket authorization checks.",
                url=frontend_url,
                confidence="High",
                status="informational",
                response_type="test_plan",
                false_positive_risk="Low",
                owasp_category="API1:2023 Broken Object Level Authorization",
            )
        )

    return findings
