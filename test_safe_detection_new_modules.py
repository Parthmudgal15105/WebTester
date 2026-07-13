import json

from scanners.http_put_detection import scan_http_put_detection
from scanners.pretalx_file_read import scan_pretalx_file_read
from scanners.telerik_report_server_exposure import scan_telerik_report_server_exposure
from scanners.wordpress_content_injection import scan_wordpress_content_injection


BASE = "https://example.com"
DESTRUCTIVE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


class FakeResponse:
    def __init__(self, status_code=200, text="", headers=None, url=BASE):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}
        self.url = url
        self.content = text.encode("utf-8")

    def json(self):
        return json.loads(self.text)


class RecordingClient:
    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def request(self, method, url, **kwargs):
        self.calls.append((method.upper(), url))
        path = "/" + url.split("/", 3)[3] if url.startswith("https://") and len(url.split("/", 3)) > 3 else "/"
        path = path.split("?", 1)[0]
        key = (method.upper(), path)
        fallback = ("ANY", path)
        return (
            self.responses.get(key)
            or self.responses.get(fallback)
            or FakeResponse(404, "not found", {"Content-Type": "text/plain"}, url)
        )


def assert_no_destructive_methods(client):
    assert not any(method in DESTRUCTIVE_METHODS for method, _ in client.calls)


def test_http_put_allow_header_creates_medium_finding():
    client = RecordingClient(
        {
            ("OPTIONS", "/"): FakeResponse(200, "", {"Allow": "GET, POST, PUT, OPTIONS"}),
        }
    )

    findings = scan_http_put_detection(client, BASE)

    assert any(f.title == "HTTP PUT method appears enabled" and f.severity == "Medium" for f in findings)
    assert_no_destructive_methods(client)


def test_http_put_absent_creates_no_put_finding():
    client = RecordingClient(
        {
            ("OPTIONS", "/"): FakeResponse(200, "", {"Allow": "GET, POST, OPTIONS"}),
        }
    )

    findings = scan_http_put_detection(client, BASE)

    assert not any(f.title == "HTTP PUT method appears enabled" for f in findings)
    assert_no_destructive_methods(client)


def test_trace_advertised_creates_medium_finding():
    client = RecordingClient(
        {
            ("OPTIONS", "/"): FakeResponse(200, "", {"Access-Control-Allow-Methods": "GET, TRACE, OPTIONS"}),
        }
    )

    findings = scan_http_put_detection(client, BASE)

    assert any(f.title == "HTTP TRACE method appears enabled" and f.severity == "Medium" for f in findings)
    assert_no_destructive_methods(client)


def wordpress_client_for_version(version):
    html = f'<html><meta name="generator" content="WordPress {version}"><script src="/wp-includes/js/wp.js?ver={version}"></script></html>'
    return RecordingClient(
        {
            ("GET", "/"): FakeResponse(200, html, {"Content-Type": "text/html"}),
            ("GET", "/wp-json/"): FakeResponse(
                200, '{"name":"site","namespaces":["wp/v2"]}', {"Content-Type": "application/json"}
            ),
            ("GET", "/wp-json/wp/v2/posts"): FakeResponse(200, "[]", {"Content-Type": "application/json"}),
            ("GET", "/readme.html"): FakeResponse(404, "not found", {"Content-Type": "text/html"}),
        }
    )


def test_wordpress_470_detected_as_vulnerable():
    client = wordpress_client_for_version("4.7.0")

    findings = scan_wordpress_content_injection(client, BASE)

    assert any(
        f.title == "Potentially vulnerable WordPress REST API content injection version detected" and f.verified
        for f in findings
    )
    assert_no_destructive_methods(client)


def test_wordpress_471_detected_as_vulnerable():
    client = wordpress_client_for_version("4.7.1")

    findings = scan_wordpress_content_injection(client, BASE)

    assert any(
        f.title == "Potentially vulnerable WordPress REST API content injection version detected" for f in findings
    )
    assert_no_destructive_methods(client)


def test_wordpress_472_not_flagged():
    client = wordpress_client_for_version("4.7.2")

    findings = scan_wordpress_content_injection(client, BASE)

    assert not any(
        f.title == "Potentially vulnerable WordPress REST API content injection version detected" for f in findings
    )
    assert any(f.title == "WordPress installation detected" for f in findings)
    assert_no_destructive_methods(client)


def test_wordpress_unknown_version_info_only():
    client = RecordingClient(
        {
            ("GET", "/"): FakeResponse(
                200, '<html><script src="/wp-content/theme/app.js"></script></html>', {"Content-Type": "text/html"}
            ),
            ("GET", "/wp-json/"): FakeResponse(200, '{"namespaces":["wp/v2"]}', {"Content-Type": "application/json"}),
            ("GET", "/wp-json/wp/v2/posts"): FakeResponse(200, "[]", {"Content-Type": "application/json"}),
            ("GET", "/readme.html"): FakeResponse(404, "not found", {"Content-Type": "text/html"}),
        }
    )

    findings = scan_wordpress_content_injection(client, BASE)

    assert [f.severity for f in findings] == ["Info"]
    assert_no_destructive_methods(client)


def test_wordpress_soft_404_readme_ignored():
    homepage = FakeResponse(
        200, '<html><script src="/wp-content/theme/app.js"></script></html>', {"Content-Type": "text/html"}
    )
    client = RecordingClient(
        {
            ("GET", "/"): homepage,
            ("GET", "/wp-json/"): FakeResponse(200, '{"namespaces":["wp/v2"]}', {"Content-Type": "application/json"}),
            ("GET", "/wp-json/wp/v2/posts"): FakeResponse(200, "[]", {"Content-Type": "application/json"}),
            ("GET", "/readme.html"): FakeResponse(200, homepage.text, homepage.headers),
        }
    )

    findings = scan_wordpress_content_injection(client, BASE, homepage_response=homepage)

    assert not any("4.7" in f.evidence for f in findings)
    assert_no_destructive_methods(client)


def test_pretalx_fingerprint_detected_unknown_version_info_only():
    client = RecordingClient(
        {
            ("GET", "/"): FakeResponse(
                200, '<footer>Powered by pretalx</footer><a href="/orga/">orga</a>', {"Content-Type": "text/html"}
            ),
            ("GET", "/orga/"): FakeResponse(200, "pretalx organiser login", {"Content-Type": "text/html"}),
            ("GET", "/cfp/"): FakeResponse(200, "Call for Participation", {"Content-Type": "text/html"}),
        }
    )

    findings = scan_pretalx_file_read(client, BASE, vulnerable_versions=[])

    assert any(f.title == "pretalx instance detected" and f.severity == "Info" for f in findings)
    assert not any("Potentially vulnerable pretalx" in f.title for f in findings)
    assert_no_destructive_methods(client)
    assert not any(".." in url for _, url in client.calls)


def test_pretalx_config_empty_does_not_claim_vulnerable():
    client = RecordingClient(
        {
            ("GET", "/"): FakeResponse(200, "pretalx 9.9.9 Powered by pretalx", {"Content-Type": "text/html"}),
        }
    )

    findings = scan_pretalx_file_read(client, BASE, vulnerable_versions=[])

    assert len([f for f in findings if f.severity == "High"]) == 0


def test_telerik_fingerprint_detected_exposure_only():
    client = RecordingClient(
        {
            ("GET", "/"): FakeResponse(200, "Telerik Report Server Login", {"Content-Type": "text/html"}),
            ("GET", "/Account/Login"): FakeResponse(
                200, "Progress Telerik Report Server", {"Content-Type": "text/html"}
            ),
            ("GET", "/ReportServer"): FakeResponse(401, "Report Server", {"Content-Type": "text/html"}),
            ("GET", "/ReportServer/Account/Login"): FakeResponse(200, "Telerik", {"Content-Type": "text/html"}),
            ("GET", "/api/"): FakeResponse(401, "Unauthorized", {"Content-Type": "application/json"}),
        }
    )

    findings = scan_telerik_report_server_exposure(client, BASE, vulnerable_versions=[])

    assert any(f.title == "Telerik Report Server interface exposed" and f.verified for f in findings)
    assert not any("Potentially vulnerable Telerik" in f.title for f in findings)
    assert_no_destructive_methods(client)
    assert not any("/api/admin" in url.lower() or "users" in url.lower() for _, url in client.calls)


def test_telerik_unknown_version_no_vulnerable_claim():
    client = RecordingClient(
        {
            ("GET", "/"): FakeResponse(200, "Progress Telerik Report Server", {"Content-Type": "text/html"}),
        }
    )

    findings = scan_telerik_report_server_exposure(client, BASE, vulnerable_versions=[])

    assert any(f.title == "Telerik Report Server interface exposed" for f in findings)
    assert not any(f.severity == "High" for f in findings)


def test_new_scanner_findings_include_safe_check_true():
    client = RecordingClient(
        {
            ("OPTIONS", "/"): FakeResponse(200, "", {"Allow": "GET, PUT, OPTIONS"}),
        }
    )

    findings = scan_http_put_detection(client, BASE)

    assert findings
    assert all(f.safe_check is True for f in findings)
