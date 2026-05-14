"""
Data model for automatically discovered backend/API targets.
"""

from dataclasses import asdict, dataclass

from core.evidence_store import redact_evidence


@dataclass
class DiscoveredTarget:
    url: str
    type: str = "unknown"
    source: str = "unknown"
    confidence: str = "Low"
    evidence: str = ""
    in_scope: bool = False

    def to_dict(self):
        data = asdict(self)
        data["evidence"] = redact_evidence(data.get("evidence", ""), max_length=500)
        return data
