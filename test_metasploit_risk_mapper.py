import json

from security_scanner.metasploit_risk_mapper import run_metasploit_risk_mapper, search_metasploit_modules


BASE = "https://example.com"


class FakeResponse:
    def __init__(self, status_code=200, text="", headers=None, url=BASE):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}
        self.url = url
        self.content = text.encode("utf-8")

    def json(self):
        return json.loads(self.text)


class FakeClient:
    def __init__(self, responses):
        self.responses = responses
        self.check_log = []

    def request(self, method, url, **kwargs):
        self.check_log.append({"method": method.upper(), "url": url})
        path = "/" + url.split("/", 3)[3] if url.startswith("https://") and len(url.split("/", 3)) > 3 else "/"
        path = path.split("?", 1)[0]
        response = self.responses.get(path, FakeResponse(404, "not found", {"Content-Type": "text/plain"}, url))
        response.url = url
        return response


WORDPRESS_SCANNER = {
    "module_path": "modules/auxiliary/scanner/http/wordpress_scanner.rb",
    "name": "WordPress Scanner",
    "category": "scanner",
    "module_type": "scanner",
    "technology_keywords": ["wordpress"],
    "check_method": True,
}

APACHE_EXPLOIT = {
    "module_path": "modules/exploits/multi/http/apache_normalize_path_rce.rb",
    "name": "Apache Path Traversal and Remote Code Execution",
    "category": "exploit",
    "module_type": "exploit",
    "rank": "Excellent",
    "cves": ["CVE-2021-41773"],
    "technology_keywords": ["apache"],
    "version_hints": ["2.4.49"],
    "vulnerable_versions": ["2.4.49"],
    "check_method": True,
}


def all_security_headers():
    return {
        "Content-Security-Policy": "default-src 'self'",
        "Strict-Transport-Security": "max-age=31536000",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "geolocation=()",
    }


def test_wordpress_detection_matches_safe_scanner_module():
    client = FakeClient(
        {
            "/": FakeResponse(
                200, '<meta name="generator" content="WordPress 6.4"><script src="/wp-content/app.js"></script>'
            ),
            "/wp-login.php": FakeResponse(200, "WordPress login"),
            "/wp-json/": FakeResponse(200, '{"namespaces":["wp/v2"]}', {"Content-Type": "application/json"}),
            "/xmlrpc.php": FakeResponse(405, "XML-RPC server accepts POST requests only"),
        }
    )

    report = run_metasploit_risk_mapper(
        BASE,
        mode="safe",
        modules=[WORDPRESS_SCANNER],
        allow_private_targets=True,
        http_client=client,
    )

    assert "wordpress" in report["summary"]["technologies_detected"]
    assert any(module["execution_policy"] == "safe_http_check" for module in report["matched_metasploit_modules"])
    assert any("SAFE SCANNER" in module["badges"] for module in report["matched_metasploit_modules"])
    assert any(finding["title"] == "WordPress login page is reachable" for finding in report["findings"])
    assert all(entry["method"] == "GET" for entry in client.check_log)


def test_exposed_env_detection_creates_critical_finding():
    client = FakeClient(
        {
            "/": FakeResponse(200, "ok", all_security_headers()),
            "/.env": FakeResponse(200, "DATABASE_URL=postgres://example\nJWT_SECRET=secret"),
        }
    )

    report = run_metasploit_risk_mapper(
        BASE,
        mode="safe",
        modules=[],
        allow_private_targets=True,
        http_client=client,
    )

    assert any(
        finding["title"] == ".env file exposed" and finding["severity"] == "Critical" for finding in report["findings"]
    )
    assert report["summary"]["overall_risk_score"] >= 90


def test_exposed_swagger_detection_creates_api_docs_finding():
    client = FakeClient(
        {
            "/": FakeResponse(200, "ok", all_security_headers()),
            "/openapi.json": FakeResponse(200, '{"openapi":"3.0.0","paths":{}}', {"Content-Type": "application/json"}),
        }
    )

    report = run_metasploit_risk_mapper(
        BASE,
        mode="safe",
        modules=[],
        allow_private_targets=True,
        http_client=client,
    )

    assert "openapi" in report["summary"]["technologies_detected"]
    assert "api" in report["summary"]["technologies_detected"]
    assert any(finding["title"] == "API documentation exposed" for finding in report["findings"])


def test_missing_headers_finding_uses_header_count():
    client = FakeClient(
        {
            "/": FakeResponse(200, "ok", {"Server": "nginx"}),
        }
    )

    report = run_metasploit_risk_mapper(
        BASE,
        mode="safe",
        modules=[],
        allow_private_targets=True,
        http_client=client,
    )

    finding = next(finding for finding in report["findings"] if finding["title"] == "Security headers are missing")
    assert finding["severity"] == "High"
    assert "content-security-policy" in finding["evidence"]


def test_exact_version_to_cve_match_boosts_exploit_probability_and_prohibits_execution():
    headers = {"Server": "Apache/2.4.49", **all_security_headers()}
    client = FakeClient(
        {
            "/": FakeResponse(200, "ok", headers),
        }
    )

    report = run_metasploit_risk_mapper(
        BASE,
        mode="safe",
        modules=[APACHE_EXPLOIT],
        allow_private_targets=True,
        http_client=client,
    )

    module = report["matched_metasploit_modules"][0]
    assert module["probability"] >= 75
    assert module["confidence"] == "High"
    assert module["safe_to_execute"] is False
    assert module["execution_policy"] == "prohibited"
    assert "DO NOT EXECUTE" in module["badges"]


def test_exploit_probability_capped_without_exact_version():
    headers = {"Server": "Apache", **all_security_headers()}
    client = FakeClient(
        {
            "/": FakeResponse(200, "ok", headers),
        }
    )

    report = run_metasploit_risk_mapper(
        BASE,
        mode="safe",
        modules=[APACHE_EXPLOIT],
        allow_private_targets=True,
        http_client=client,
    )

    module = report["matched_metasploit_modules"][0]
    assert module["probability"] <= 55
    assert "NEEDS VERSION CONFIRMATION" in module["badges"]


def test_metadata_search_returns_metadata_only():
    results = search_metasploit_modules("wordpress", modules=[WORDPRESS_SCANNER])

    assert results[0]["module_path"] == "modules/auxiliary/scanner/http/wordpress_scanner.rb"
    assert results[0]["execution_policy"] == "safe_http_check"
    assert "description" in results[0]
