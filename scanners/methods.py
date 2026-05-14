"""
Scanner: HTTP Methods
Checks for risky HTTP methods like TRACE, CONNECT, PUT, DELETE.
"""

from core.scanner_registry import scanner_metadata
from scanners.http_put_detection import scan_http_put_detection


SCANNER_METADATA = scanner_metadata("methods")


def scan_methods(client, base_url):
    """Backward-compatible wrapper around the OPTIONS-only risky method scanner."""
    return scan_http_put_detection(client, base_url)
