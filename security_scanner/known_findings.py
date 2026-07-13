"""Compatibility access to explicit generic assumptions.

Application-specific modeled findings were removed from default behavior. Use
``core.assumptions.load_assumptions`` with an operator-supplied YAML file.
"""

from core.assumptions import load_assumptions


KNOWN_APP_ROUTES: frozenset[str] = frozenset()


def modeled_known_findings(*_args, **_kwargs):
    """Return no implicit findings; retained only for import compatibility."""
    return []


__all__ = ["KNOWN_APP_ROUTES", "load_assumptions", "modeled_known_findings"]
