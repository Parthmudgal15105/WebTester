from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any


@dataclass
class MetasploitModuleMetadata:
    module_path: str
    module_type: str
    name: str = ""
    description: str = ""
    rank: str = ""
    references: list[dict[str, str]] = field(default_factory=list)
    cves: list[str] = field(default_factory=list)
    disclosure_date: str = ""
    platform: list[str] = field(default_factory=list)
    architecture: list[str] = field(default_factory=list)
    targets: list[str] = field(default_factory=list)
    default_options: dict[str, Any] = field(default_factory=dict)
    required_services_ports: list[str] = field(default_factory=list)
    check_method: bool = False
    remote: bool = False
    local: bool = False
    authenticated: bool = False
    unauthenticated: bool = True
    module_context: list[str] = field(default_factory=list)
    category: str = ""
    required_options: list[str] = field(default_factory=list)
    technology_keywords: list[str] = field(default_factory=list)
    version_hints: list[str] = field(default_factory=list)
    dangerous_capabilities: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["category"] = data.get("category") or data.get("module_type") or "unknown"
        data["required_options"] = data.get("required_options") or [
            name
            for name, option in (data.get("default_options") or {}).items()
            if isinstance(option, dict) and option.get("required") is True
        ]
        return data


@dataclass
class ObservedFinding:
    finding_id: str
    title: str
    attack_class: str
    observed_evidence: str
    source: str
    severity: str = "Medium"
    exposure: str = "public_internet"
    exploit_maturity: str = "theoretical"
    preconditions: list[str] = field(default_factory=list)
    evidence_strength: str = "inferred"
    impact: list[str] = field(default_factory=list)
    compensating_controls: list[str] = field(default_factory=list)
    missing_controls: list[str] = field(default_factory=list)
    proof_level: str = "P0"
    confidence: str = "Medium"
    remediation: str = ""
    owner: str = "application-security"
    priority: str = "P3"
    cves: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ProbabilityScore:
    probability: float
    confidence: str
    proof_level: str
    explanation: str
    factors: dict[str, Any] = field(default_factory=dict)
    increase_score_conditions: list[str] = field(default_factory=list)
    decrease_score_conditions: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CorrelatedFinding:
    finding_id: str
    attack_class: str
    observed_evidence: str
    matching_metasploit_modules: list[dict[str, Any]] = field(default_factory=list)
    cves: list[str] = field(default_factory=list)
    exploit_maturity: str = "theoretical"
    preconditions: list[str] = field(default_factory=list)
    safe_validation_steps: list[str] = field(default_factory=list)
    prohibited_validation_steps: list[str] = field(default_factory=list)
    probability: float = 0.0
    confidence: str = "Medium"
    proof_level: str = "P0"
    probability_explanation: str = ""
    remediation: str = ""
    owner: str = "application-security"
    priority: str = "P3"
    title: str = ""
    severity: str = "Medium"
    source: str = ""
    direct_metasploit_match: bool = False
    metasploit_correlation_note: str = (
        "No direct Metasploit module match; assessed through web application attack taxonomy."
    )
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SecurityReport:
    generated_at: str = field(default_factory=lambda: datetime.utcnow().isoformat() + "Z")
    safe_mode: bool = True
    lab_mode: bool = False
    findings: list[CorrelatedFinding] = field(default_factory=list)
    assumptions: list[str] = field(default_factory=list)
    metasploit_index_source: str = ""
    ci_failures: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["summary"] = {
            "total_findings": len(self.findings),
            "high_or_critical": len([f for f in self.findings if f.severity in {"High", "Critical"}]),
            "ci_failures": len(self.ci_failures),
            "safe_mode": self.safe_mode,
            "lab_mode": self.lab_mode,
        }
        return data
