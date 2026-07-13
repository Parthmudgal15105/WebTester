"""
Scanner: External Security Tool Integrations

Runs allowlisted, non-destructive external tools when explicitly enabled. This
is designed for Kali-style toolchains without turning the project into an
exploit runner.
"""

import json
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from core.finding import Finding
from core.scanner_registry import scanner_metadata


SCANNER_METADATA = scanner_metadata("external_tools")


@dataclass(frozen=True)
class ToolSpec:
    name: str
    category: str
    description: str
    profile: str
    command_builder: object | None = None


def _whatweb(url, host, cfg):
    return ["whatweb", "--color=never", "--no-errors", url]


def _wafw00f(url, host, cfg):
    return ["wafw00f", "-a", url]


def _sslscan(url, host, cfg):
    return ["sslscan", "--no-colour", host]


def _testssl(url, host, cfg):
    binary = shutil.which("testssl.sh") or shutil.which("testssl")
    if not binary:
        return None
    return [binary, "--fast", "--warnings", "batch", url]


def _nmap(url, host, cfg):
    args = [
        "nmap",
        "-sV",
        "-T2",
        "--top-ports",
        str(cfg.get("nmap_top_ports", 100)),
        "--max-retries",
        "2",
        "--host-timeout",
        str(cfg.get("nmap_host_timeout", "120s")),
    ]
    if cfg.get("enable_nmap_http_scripts", False):
        args.extend(["--script", "http-title,http-security-headers,ssl-cert"])
    args.append(host)
    return args


def _nikto(url, host, cfg):
    return ["nikto", "-nointeractive", "-host", url]


def _tool_path(cfg):
    return str(Path(cfg.get("code_path") or cfg.get("path") or "."))


def _npm_audit(url, host, cfg):
    return ["npm", "audit", "--json", "--audit-level", str(cfg.get("npm_audit_level", "low"))]


def _pip_audit(url, host, cfg):
    args = ["pip-audit", "--format", "json"]
    requirements = cfg.get("requirements_file")
    if requirements:
        args.extend(["-r", str(requirements)])
    return args


def _osv_scanner(url, host, cfg):
    return ["osv-scanner", "-r", "--format", "json", _tool_path(cfg)]


def _gitleaks(url, host, cfg):
    return ["gitleaks", "detect", "--source", _tool_path(cfg), "--no-banner", "--redact", "--report-format", "json"]


def _trivy(url, host, cfg):
    return ["trivy", "fs", "--quiet", "--format", "json", _tool_path(cfg)]


def _semgrep(url, host, cfg):
    return ["semgrep", "--config", str(cfg.get("semgrep_config", "p/owasp-top-ten")), "--json", _tool_path(cfg)]


def _checkov(url, host, cfg):
    return ["checkov", "-d", _tool_path(cfg), "-o", "json", "--quiet"]


def _cyclonedx(url, host, cfg):
    return ["cyclonedx-py", "environment", "--of", "json"]


def _docker_scout(url, host, cfg):
    image = cfg.get("docker_image")
    if not image:
        return None
    return ["docker", "scout", "cves", "--format", "sarif", str(image)]


RUNNABLE_TOOLS = {
    "whatweb": ToolSpec("whatweb", "Fingerprinting", "Technology fingerprinting", "passive", _whatweb),
    "wafw00f": ToolSpec("wafw00f", "Fingerprinting", "WAF/CDN detection", "passive", _wafw00f),
    "sslscan": ToolSpec("sslscan", "TLS", "TLS/cipher enumeration", "passive", _sslscan),
    "testssl": ToolSpec("testssl", "TLS", "TLS configuration checks", "passive", _testssl),
    "nmap": ToolSpec("nmap", "Network", "Top-port service discovery", "active", _nmap),
    "nikto": ToolSpec("nikto", "Web", "Web server misconfiguration checks", "active", _nikto),
    "npm_audit": ToolSpec("npm", "Supply Chain", "Node dependency vulnerability audit", "inventory", _npm_audit),
    "pip_audit": ToolSpec(
        "pip-audit", "Supply Chain", "Python dependency vulnerability audit", "inventory", _pip_audit
    ),
    "osv_scanner": ToolSpec(
        "osv-scanner", "Supply Chain", "OSV dependency vulnerability scan", "inventory", _osv_scanner
    ),
    "gitleaks": ToolSpec("gitleaks", "Secrets", "Git secret scanning with redaction", "inventory", _gitleaks),
    "trivy": ToolSpec("trivy", "Supply Chain", "Filesystem/container/IaC vulnerability scan", "inventory", _trivy),
    "semgrep": ToolSpec("semgrep", "SAST", "Static analysis rules", "inventory", _semgrep),
    "checkov": ToolSpec("checkov", "IaC", "Infrastructure-as-code misconfiguration scan", "inventory", _checkov),
    "cyclonedx": ToolSpec("cyclonedx-py", "Supply Chain", "CycloneDX SBOM generation", "inventory", _cyclonedx),
    "docker_scout": ToolSpec(
        "docker", "Supply Chain", "Docker Scout image vulnerability scan", "inventory", _docker_scout
    ),
}

DANGEROUS_OR_UNSUPPORTED_TOOLS = {
    "msfconsole": "Metasploit execution is out of scope for this defensive scanner.",
    "sqlmap": "Automated SQL injection exploitation is not run by this project.",
    "hydra": "Password guessing/brute-force tooling is not run by this project.",
    "john": "Password cracking is not run by this project.",
    "hashcat": "Password cracking is not run by this project.",
    "responder": "Credential interception tooling is not run by this project.",
    "bettercap": "MITM/network attack tooling is not run by this project.",
    "ettercap": "MITM/network attack tooling is not run by this project.",
    "aircrack-ng": "Wireless attack tooling is not run by this project.",
    "beef-xss": "Browser exploitation tooling is not run by this project.",
    "nuclei": "Template execution can vary in intrusiveness; run manually with reviewed templates.",
    "feroxbuster": "Content brute-forcing is not run automatically by this project.",
    "gobuster": "Content brute-forcing is not run automatically by this project.",
    "dirb": "Content brute-forcing is not run automatically by this project.",
    "ffuf": "Content brute-forcing is not run automatically by this project.",
}

PROFILE_ORDER = {
    "inventory": 0,
    "passive": 1,
    "active": 2,
}


def scan_external_tools(base_url, cfg=None):
    cfg = cfg or {}
    run_tools = bool(cfg.get("run_tools", False))
    profile = str(cfg.get("profile", "passive")).lower()
    timeout = int(cfg.get("timeout_seconds", 120))
    include_tools = cfg.get("include_tools") or list(RUNNABLE_TOOLS.keys())
    output_dir = Path(cfg.get("output_dir", "reports/external_tools"))
    max_preview = int(cfg.get("max_output_preview_chars", 1800))

    parsed = urlparse(base_url)
    host = parsed.hostname
    if not host:
        return [_config_error("External tools target is not a valid URL", base_url)]

    inventory = _build_inventory(include_tools)
    findings = [_inventory_finding(inventory, run_tools, profile)]

    if not run_tools:
        return findings

    output_dir.mkdir(parents=True, exist_ok=True)

    for tool_name in include_tools:
        spec = RUNNABLE_TOOLS.get(tool_name)
        if not spec:
            continue
        if not _profile_allows(profile, spec.profile):
            findings.append(_skipped_tool_finding(spec, profile))
            continue
        if not _tool_available(spec.name):
            findings.append(_missing_tool_finding(spec))
            continue

        command = spec.command_builder(base_url, host, cfg)
        if not command:
            findings.append(_missing_tool_finding(spec))
            continue

        result = _run_tool(command, timeout)
        artifact = _write_artifact(output_dir, tool_name, command, result)
        findings.append(_tool_result_finding(spec, command, result, artifact, max_preview))
        findings.extend(_parsed_findings(spec, result, artifact))

    return findings


def _build_inventory(include_tools):
    runnable = {}
    for name in include_tools:
        spec = RUNNABLE_TOOLS.get(name)
        if spec:
            runnable[name] = {
                "available": _tool_available(spec.name)
                or (name == "testssl" and bool(shutil.which("testssl.sh") or shutil.which("testssl"))),
                "profile": spec.profile,
                "category": spec.category,
                "description": spec.description,
            }

    skipped = {
        name: {
            "available": bool(shutil.which(name)),
            "reason": reason,
        }
        for name, reason in sorted(DANGEROUS_OR_UNSUPPORTED_TOOLS.items())
    }
    return {"runnable": runnable, "skipped_or_manual": skipped}


def _run_tool(command, timeout):
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
            encoding="utf-8",
            errors="replace",
        )
        return {
            "returncode": completed.returncode,
            "stdout": completed.stdout or "",
            "stderr": completed.stderr or "",
            "timed_out": False,
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "returncode": None,
            "stdout": exc.stdout or "",
            "stderr": exc.stderr or "",
            "timed_out": True,
        }
    except OSError as exc:
        return {
            "returncode": None,
            "stdout": "",
            "stderr": str(exc),
            "timed_out": False,
        }


def _write_artifact(output_dir, tool_name, command, result):
    safe_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", tool_name)
    artifact = output_dir / f"{safe_name}.txt"
    content = [
        "Command:",
        _command_display(command),
        "",
        f"Return code: {result['returncode']}",
        f"Timed out: {result['timed_out']}",
        "",
        "STDOUT:",
        result["stdout"],
        "",
        "STDERR:",
        result["stderr"],
    ]
    artifact.write_text("\n".join(content), encoding="utf-8", errors="ignore")
    return artifact


def _parsed_findings(spec, result, artifact):
    output = f"{result.get('stdout', '')}\n{result.get('stderr', '')}"
    if not output.strip():
        return []

    if spec.name == "nmap":
        return _parse_nmap(output, artifact)
    if spec.name in {"sslscan", "testssl"}:
        return _parse_tls_output(output, artifact)
    if spec.name == "nikto":
        return _parse_nikto(output, artifact)
    if spec.name == "wafw00f":
        return _parse_wafw00f(output, artifact)
    if spec.name == "whatweb":
        return _parse_whatweb(output, artifact)
    return []


def _parse_nmap(output, artifact):
    open_services = []
    for line in output.splitlines():
        match = re.match(r"^(\d+/tcp)\s+open\s+(\S+)\s*(.*)$", line.strip())
        if match:
            open_services.append(" ".join(part for part in match.groups() if part).strip())
    if not open_services:
        return []

    return [
        Finding(
            title="Open services observed by external nmap check",
            severity="Info",
            category="External Tooling",
            description="Nmap reported open TCP services. This is inventory, not a vulnerability by itself.",
            evidence=f"Artifact: {artifact}\nOpen services:\n" + "\n".join(open_services[:20]),
            recommendation="Review whether each exposed service is intended and protected.",
            confidence="Medium",
            status="informational",
            response_type="external_tool",
            false_positive_risk="Medium",
            metadata={"artifact": str(artifact), "tool": "nmap"},
        )
    ]


def _parse_tls_output(output, artifact):
    weak_patterns = [
        "SSLv2",
        "SSLv3",
        "TLS 1.0",
        "TLSv1.0",
        "heartbleed",
        "ROBOT",
        "anonymous",
        "NULL cipher",
        "RC4",
    ]
    matched = [pattern for pattern in weak_patterns if pattern.lower() in output.lower()]
    if not matched:
        return []

    return [
        Finding(
            title="TLS weaknesses may be present in external tool output",
            severity="Medium",
            category="TLS",
            description="A TLS scanner output contained weak protocol/cipher/vulnerability markers.",
            evidence=f"Artifact: {artifact}\nMatched markers: {matched}",
            recommendation="Review the TLS artifact and disable legacy protocols/ciphers if confirmed.",
            confidence="Low",
            status="suspected",
            response_type="external_tool",
            manual_verification_required=True,
            false_positive_risk="Medium",
            cwe_id="CWE-326",
            metadata={"artifact": str(artifact), "tool": "tls"},
        )
    ]


def _parse_nikto(output, artifact):
    lines = [
        line.strip()
        for line in output.splitlines()
        if line.strip().startswith("+")
        and any(token in line.lower() for token in ("cve", "osvdb", "vulner", "x-frame", "x-content", "cookie"))
    ]
    if not lines:
        return []

    return [
        Finding(
            title="Nikto reported web server findings",
            severity="Medium",
            category="External Tooling",
            description="Nikto produced potential findings. Treat as suspected until manually reviewed.",
            evidence=f"Artifact: {artifact}\n" + "\n".join(lines[:20]),
            recommendation="Manually verify each Nikto line before treating it as a vulnerability.",
            confidence="Low",
            status="suspected",
            response_type="external_tool",
            manual_verification_required=True,
            false_positive_risk="High",
            metadata={"artifact": str(artifact), "tool": "nikto"},
        )
    ]


def _parse_wafw00f(output, artifact):
    if "is behind" not in output.lower() and "waf" not in output.lower():
        return []
    return [
        Finding(
            title="WAF/CDN fingerprint observed",
            severity="Info",
            category="External Tooling",
            description="wafw00f reported a possible WAF/CDN fingerprint.",
            evidence=f"Artifact: {artifact}\n{_preview(output, 800)}",
            recommendation="Verify WAF/CDN protections are intentionally configured and monitored.",
            confidence="Medium",
            status="informational",
            response_type="external_tool",
            false_positive_risk="Medium",
            metadata={"artifact": str(artifact), "tool": "wafw00f"},
        )
    ]


def _parse_whatweb(output, artifact):
    if not output.strip():
        return []
    return [
        Finding(
            title="Technology fingerprint captured",
            severity="Info",
            category="External Tooling",
            description="whatweb captured application technology hints.",
            evidence=f"Artifact: {artifact}\n{_preview(output, 800)}",
            recommendation="Review exposed technology/version details and remove unnecessary disclosure.",
            confidence="Medium",
            status="informational",
            response_type="external_tool",
            false_positive_risk="Medium",
            metadata={"artifact": str(artifact), "tool": "whatweb"},
        )
    ]


def _inventory_finding(inventory, run_tools, profile):
    return Finding(
        title="External security tool capability inventory",
        severity="Info",
        category="External Tooling",
        description="Inventory of supported Kali-style tools and tools intentionally not executed.",
        evidence=json.dumps(
            {
                "run_tools": run_tools,
                "profile": profile,
                **inventory,
            },
            indent=2,
        ),
        recommendation="Install desired tools and set external_tools.run_tools=true to run allowlisted checks.",
        confidence="High",
        status="informational",
        response_type="external_tool",
        false_positive_risk="Low",
    )


def _tool_result_finding(spec, command, result, artifact, max_preview):
    if result["timed_out"]:
        title = f"External tool timed out: {spec.name}"
        severity = "Info"
        status = "informational"
        recommendation = "Increase external_tools.timeout_seconds or run the tool manually."
    elif result["returncode"] not in (0, None):
        title = f"External tool completed with non-zero exit: {spec.name}"
        severity = "Info"
        status = "informational"
        recommendation = "Review stderr in the artifact. Some tools return non-zero when findings are present."
    else:
        title = f"External tool completed: {spec.name}"
        severity = "Info"
        status = "informational"
        recommendation = "Review the saved artifact for full output."

    output = f"{result.get('stdout', '')}\n{result.get('stderr', '')}".strip()
    return Finding(
        title=title,
        severity=severity,
        category="External Tooling",
        description=spec.description,
        evidence=(
            f"Command: {_command_display(command)}\n"
            f"Return code: {result['returncode']}\n"
            f"Timed out: {result['timed_out']}\n"
            f"Artifact: {artifact}\n"
            f"Preview:\n{_preview(output, max_preview)}"
        ),
        recommendation=recommendation,
        confidence="Medium",
        status=status,
        response_type="external_tool",
        false_positive_risk="Medium",
        metadata={"artifact": str(artifact), "tool": spec.name},
    )


def _skipped_tool_finding(spec, profile):
    return Finding(
        title=f"External tool skipped by profile: {spec.name}",
        severity="Info",
        category="External Tooling",
        description=f"{spec.name} requires profile '{spec.profile}', current profile is '{profile}'.",
        evidence=f"Tool: {spec.name}\nRequired profile: {spec.profile}\nCurrent profile: {profile}",
        recommendation="Set external_tools.profile=active only for authorized, non-production-safe testing windows.",
        confidence="High",
        status="informational",
        response_type="external_tool",
        false_positive_risk="Low",
    )


def _missing_tool_finding(spec):
    return Finding(
        title=f"External tool not installed: {spec.name}",
        severity="Info",
        category="External Tooling",
        description=f"{spec.name} was requested but was not found on PATH.",
        evidence=f"Missing command: {spec.name}",
        recommendation="Install the tool in Kali/WSL/Linux or remove it from external_tools.include_tools.",
        confidence="High",
        status="informational",
        response_type="external_tool",
        false_positive_risk="Low",
    )


def _config_error(title, evidence):
    return Finding(
        title=title,
        severity="Info",
        category="External Tooling",
        description="External tools require a valid URL target.",
        evidence=evidence,
        recommendation="Set target.frontend_url to a valid http(s) URL.",
        confidence="High",
        status="informational",
        response_type="external_tool",
        false_positive_risk="Low",
    )


def _tool_available(name):
    return bool(shutil.which(name))


def _profile_allows(profile, required):
    return PROFILE_ORDER.get(profile, 0) >= PROFILE_ORDER.get(required, 99)


def _command_display(command):
    return " ".join(str(part) for part in command)


def _preview(output, max_chars):
    output = output or ""
    if len(output) <= max_chars:
        return output
    return output[:max_chars] + "..."
