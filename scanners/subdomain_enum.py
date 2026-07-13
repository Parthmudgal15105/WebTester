"""
Scanner: Subdomain & Version Enumeration
Checks common subdomains and version info endpoints.
Non-destructive reconnaissance only.
"""

import socket
from urllib.parse import urlparse, urljoin
from core.finding import Finding
from core.scanner_registry import scanner_metadata


SCANNER_METADATA = scanner_metadata("subdomain")


def scan_subdomain_enum(client, base_url):
    findings = []
    parsed = urlparse(base_url)
    domain = parsed.hostname

    # Skip for localhost / IP addresses
    if not domain or domain in ["localhost", "127.0.0.1"] or domain.replace(".", "").isdigit():
        return findings

    parts = domain.split(".")
    if len(parts) < 2:
        return findings

    root_domain = ".".join(parts[-2:])

    common_subdomains = [
        "api",
        "admin",
        "staging",
        "dev",
        "test",
        "beta",
        "internal",
        "jenkins",
        "gitlab",
        "grafana",
        "kibana",
        "elastic",
        "mongo",
        "redis",
        "mail",
        "smtp",
        "ftp",
        "backup",
        "old",
        "legacy",
    ]

    for sub in common_subdomains:
        hostname = f"{sub}.{root_domain}"
        try:
            socket.getaddrinfo(hostname, None, socket.AF_INET, socket.SOCK_STREAM, 0, socket.AI_CANONNAME)
            findings.append(
                Finding(
                    title=f"Subdomain resolves: {hostname}",
                    severity="Info",
                    category="Reconnaissance",
                    description=f"The subdomain {hostname} resolves to an IP address.",
                    evidence=f"DNS resolution successful for {hostname}",
                    recommendation="Review all subdomains. Ensure dev/staging are not publicly accessible.",
                    url=f"https://{hostname}",
                )
            )
        except socket.gaierror:
            pass

    return findings
