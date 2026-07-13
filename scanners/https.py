"""
Scanner: HTTPS & TLS/SSL
Checks HTTPS redirect, TLS certificate validity, expiry, and protocol strength.
"""

import ssl
import socket
from urllib.parse import urlparse
from datetime import datetime
from core.finding import Finding
from core.scanner_registry import scanner_metadata


SCANNER_METADATA = scanner_metadata("https")


def scan_https(client, base_url):
    findings = []
    parsed = urlparse(base_url)

    # Check if base URL uses HTTPS
    if parsed.scheme != "https":
        findings.append(
            Finding(
                title="Website does not use HTTPS",
                severity="High",
                category="Transport Security",
                description="The configured base URL does not use HTTPS. All traffic is unencrypted.",
                evidence=f"URL scheme: {parsed.scheme}",
                recommendation="Serve the website over HTTPS only. Obtain a TLS certificate from Let's Encrypt.",
                url=base_url,
                cwe_id="CWE-319",
                owasp_category="A02:2021 Cryptographic Failures",
            )
        )
        return findings

    # Check HTTP -> HTTPS redirect
    http_url = base_url.replace("https://", "http://", 1)
    res = client.request("GET", http_url)

    if res and res.url.startswith("http://"):
        findings.append(
            Finding(
                title="HTTP does not redirect to HTTPS",
                severity="High",
                category="Transport Security",
                description="The HTTP version of the site does not redirect to HTTPS.",
                evidence=f"Requested: {http_url}, Final URL: {res.url}",
                recommendation="Configure server to 301 redirect all HTTP traffic to HTTPS.",
                url=http_url,
                cwe_id="CWE-319",
                owasp_category="A02:2021 Cryptographic Failures",
            )
        )

    # TLS certificate checks
    hostname = parsed.hostname
    port = parsed.port or 443

    try:
        context = ssl.create_default_context()
        with socket.create_connection((hostname, port), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                protocol = ssock.version()

                # Certificate expiry
                not_after = cert.get("notAfter")
                if not_after:
                    expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                    days_left = (expiry - datetime.utcnow()).days

                    if days_left < 0:
                        findings.append(
                            Finding(
                                title="TLS certificate has expired",
                                severity="Critical",
                                category="Transport Security",
                                description=f"The TLS certificate expired {abs(days_left)} days ago.",
                                evidence=f"Expiry: {not_after}",
                                recommendation="Renew the TLS certificate immediately.",
                                url=base_url,
                                cwe_id="CWE-295",
                                owasp_category="A02:2021 Cryptographic Failures",
                            )
                        )
                    elif days_left < 30:
                        findings.append(
                            Finding(
                                title="TLS certificate expiring soon",
                                severity="Medium",
                                category="Transport Security",
                                description=f"The TLS certificate expires in {days_left} days.",
                                evidence=f"Expiry: {not_after}",
                                recommendation="Renew the certificate before expiry. Consider auto-renewal with certbot.",
                                url=base_url,
                                cwe_id="CWE-295",
                            )
                        )
                    else:
                        findings.append(
                            Finding(
                                title="TLS certificate validity checked",
                                severity="Info",
                                category="Transport Security",
                                description=f"Certificate is valid for {days_left} more days.",
                                evidence=f"Expiry: {not_after}, Protocol: {protocol}",
                                recommendation="Monitor certificate expiry. Use automated renewal.",
                                url=base_url,
                            )
                        )

                # Protocol version check
                weak_protocols = ["TLSv1", "TLSv1.1", "SSLv3", "SSLv2"]
                if protocol in weak_protocols:
                    findings.append(
                        Finding(
                            title=f"Weak TLS protocol: {protocol}",
                            severity="High",
                            category="Transport Security",
                            description=f"The server negotiated {protocol}, which is deprecated and insecure.",
                            evidence=f"Protocol: {protocol}",
                            recommendation="Disable TLS 1.0 and 1.1. Use TLS 1.2+ only.",
                            url=base_url,
                            cwe_id="CWE-326",
                            owasp_category="A02:2021 Cryptographic Failures",
                        )
                    )

                # Subject alternative names
                san = cert.get("subjectAltName", ())
                san_domains = [entry[1] for entry in san if entry[0] == "DNS"]
                if hostname not in san_domains and f"*.{'.'.join(hostname.split('.')[1:])}" not in san_domains:
                    findings.append(
                        Finding(
                            title="Certificate hostname mismatch",
                            severity="High",
                            category="Transport Security",
                            description="The certificate does not cover the target hostname.",
                            evidence=f"Hostname: {hostname}, SANs: {san_domains[:5]}",
                            recommendation="Ensure the certificate includes all required domain names.",
                            url=base_url,
                            cwe_id="CWE-295",
                        )
                    )

    except ssl.SSLCertVerificationError as e:
        findings.append(
            Finding(
                title="TLS certificate verification failed",
                severity="Critical",
                category="Transport Security",
                description="The server's TLS certificate could not be verified.",
                evidence=str(e)[:300],
                recommendation="Fix the certificate chain. Ensure the CA is trusted.",
                url=base_url,
                cwe_id="CWE-295",
                owasp_category="A02:2021 Cryptographic Failures",
            )
        )
    except (socket.timeout, socket.error, OSError) as e:
        findings.append(
            Finding(
                title="Could not connect for TLS check",
                severity="Info",
                category="Transport Security",
                description=f"Unable to establish TLS connection for certificate analysis: {e}",
                evidence=str(e)[:300],
                recommendation="Ensure the server is accessible on port 443.",
                url=base_url,
            )
        )

    return findings
