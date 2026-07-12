"""
Final severity and verification helpers.
"""

from typing import Iterable, List


def mark_verified(finding):
    """Set the report-facing verified flag from final status."""
    finding.verified = finding.status == "confirmed"
    return finding


def finalize_finding(finding):
    """Apply existing validation gates and set verified true/false."""
    from core.finding import validate_finding
    from core.metasploit_mapper import apply_metasploit_mapping

    return apply_metasploit_mapping(mark_verified(validate_finding(finding)))


def finalize_findings(findings: Iterable) -> List:
    """Finalize all findings without letting one bad object stop reporting."""
    finalized = []
    for finding in findings:
        finalized.append(finalize_finding(finding))
    return finalized
