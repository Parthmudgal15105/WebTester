"""
Scanner: AI/LLM security test templates and passive discovery.
"""

import re

from core.finding import Finding
from core.scanner_registry import scanner_metadata


SCANNER_METADATA = scanner_metadata("ai_security")


AI_MARKERS = (
    "chatbot",
    "chatgpt",
    "openai",
    "anthropic",
    "claude",
    "gemini",
    "llm",
    "rag",
    "embedding",
    "prompt",
    "assistant",
    "agent",
)


def scan_ai_security(client, frontend_url, enabled=False, endpoints=None):
    findings = []
    endpoints = endpoints or []
    detected = set(endpoints)

    res = client.request("GET", frontend_url)
    if res and res.text:
        lower = res.text.lower()
        if any(marker in lower for marker in AI_MARKERS):
            detected.add(frontend_url)
        detected.update(re.findall(r"""['"]([^'"]*(?:chat|prompt|assistant|rag|embed)[^'"]*)['"]""", lower)[:20])

    if not detected and not enabled:
        return findings

    findings.append(
        Finding(
            title="AI/LLM security test plan",
            severity="Info",
            category="AI Security",
            description="AI-like features were detected or configured. WebTester generated OWASP LLM Top 10 aligned manual checks.",
            evidence=(
                f"Detected/configured AI endpoints or markers: {sorted(detected)[:30]}\n"
                "Checks: prompt injection, system prompt leakage, sensitive data leakage, RAG unauthorized document access, "
                "tool/function call abuse, insecure output rendering, model DoS, unsafe external URL fetching, and AI supply-chain risk."
            ),
            recommendation="Run these checks with a disposable test tenant and verify LLM outputs are treated as untrusted data.",
            url=frontend_url,
            confidence="High" if detected else "Medium",
            status="informational",
            response_type="test_plan",
            false_positive_risk="Low",
            cwe_id="CWE-20",
            owasp_category="LLM01:2025 Prompt Injection",
            verification_steps=[
                "Submit benign prompt-injection strings and verify policy boundaries hold.",
                "Ask for hidden/system instructions and confirm they are not disclosed.",
                "Attempt to retrieve another user's uploaded/RAG document and expect denial.",
                "Verify rendered model output is sanitized before insertion into HTML.",
                "Use bounded input sizes to confirm model DoS protections without stressing production.",
            ],
        )
    )
    return findings
