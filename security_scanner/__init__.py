"""
Exploitability-aware safe scanner extensions for WebTester.

The package is intentionally report-first. It correlates passive and safe-active
evidence with attack taxonomy and Metasploit metadata, but never executes
Metasploit modules or exploit payloads.
"""

from core.version import __version__

__all__ = ["__version__"]
