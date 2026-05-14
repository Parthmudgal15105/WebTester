"""
Scanner: WordPress-specific Security Checks
Detects WordPress installations and checks common misconfigurations.
"""

from urllib.parse import urljoin
from core.finding import Finding


def scan_wordpress(client, base_url):
    findings = []

    res = client.request("GET", base_url)
    if not res:
        return findings

    # Detect WordPress
    is_wp = any([
        "wp-content" in res.text,
        "wp-includes" in res.text,
        "wordpress" in res.text.lower(),
    ])

    if not is_wp:
        return findings

    findings.append(Finding(
        title="WordPress installation detected",
        severity="Info", category="CMS Detection",
        description="The website appears to run WordPress.",
        evidence="wp-content/wp-includes references found in HTML",
        recommendation="Keep WordPress and plugins updated. Use security plugins.",
        url=base_url,
    ))

    # Check wp-login
    login = client.request("GET", urljoin(base_url, "/wp-login.php"))
    if login and login.status_code == 200:
        findings.append(Finding(
            title="WordPress login page accessible",
            severity="Low", category="CMS Security",
            description="Default WP login page is publicly accessible.",
            evidence="wp-login.php returned 200",
            recommendation="Hide or rename the login page. Use 2FA and limit login attempts.",
            url=urljoin(base_url, "/wp-login.php"),
        ))

    # Check xmlrpc
    xmlrpc = client.request("POST", urljoin(base_url, "/xmlrpc.php"),
                            data="<?xml version='1.0'?><methodCall><methodName>system.listMethods</methodName></methodCall>",
                            headers={"Content-Type": "text/xml"})
    if xmlrpc and xmlrpc.status_code == 200 and "methodResponse" in xmlrpc.text:
        findings.append(Finding(
            title="WordPress XML-RPC enabled",
            severity="Medium", category="CMS Security",
            description="XML-RPC is enabled, which can be used for brute-force and DDoS amplification.",
            evidence="system.listMethods returned valid response",
            recommendation="Disable XML-RPC if not needed. Use wp-disable-xmlrpc plugin.",
            url=urljoin(base_url, "/xmlrpc.php"), cwe_id="CWE-749",
        ))

    # Check wp-json
    wpjson = client.request("GET", urljoin(base_url, "/wp-json/wp/v2/users"))
    if wpjson and wpjson.status_code == 200 and "slug" in wpjson.text:
        findings.append(Finding(
            title="WordPress user enumeration via REST API",
            severity="Medium", category="CMS Security",
            description="The WP REST API exposes user information including usernames.",
            evidence="wp-json/wp/v2/users returned user data",
            recommendation="Restrict the WP REST API. Disable user enumeration.",
            url=urljoin(base_url, "/wp-json/wp/v2/users"), cwe_id="CWE-200",
        ))

    return findings
