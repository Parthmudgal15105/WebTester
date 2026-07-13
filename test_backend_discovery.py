import json

from core.discovered_target import DiscoveredTarget
from core.reporter import save_json_report
from scanners.backend_discovery import discover_backend_targets, scan_discovered_api_endpoint
from utils.url_extractor import (
    extract_api_candidates_from_js,
    extract_script_urls,
    extract_urls_from_html,
    is_third_party_noise,
)


BASE = "https://www.example.com"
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
        if url in self.responses:
            return self.responses[url]
        path = "/" + url.split("/", 3)[3] if url.startswith("https://") and len(url.split("/", 3)) > 3 else "/"
        path = path.split("?", 1)[0]
        return (
            self.responses.get((method.upper(), path))
            or self.responses.get(path)
            or FakeResponse(404, "not found", {"Content-Type": "text/plain"}, url)
        )


def assert_no_destructive_methods(client):
    assert not any(method in DESTRUCTIVE_METHODS for method, _ in client.calls)


def test_js_extractor_finds_absolute_relative_axios_fetch_and_graphql():
    js = """
    const API_URL = "https://api.example.com/v1";
    axios.create({ baseURL: "/api/v2" });
    fetch("/api/v1/users");
    new ApolloClient({ uri: "/graphql" });
    """

    urls = {item["url"] for item in extract_api_candidates_from_js(js, BASE + "/app.js", BASE)}

    assert "https://api.example.com/v1" in urls
    assert "https://www.example.com/api/v2" in urls
    assert "https://www.example.com/api/v1/users" in urls
    assert "https://www.example.com/graphql" in urls


def test_extractors_ignore_static_and_third_party_noise():
    html = """
    <script src="/assets/app.js"></script>
    <link href="/assets/app.css">
    <img src="/api/logo.png">
    <script>fetch("https://google-analytics.com/api/collect")</script>
    """

    assert extract_urls_from_html(html, BASE) == []
    assert extract_script_urls(html, BASE) == [BASE + "/assets/app.js"]
    assert is_third_party_noise("https://google-analytics.com/api/collect")


def test_backend_discovery_finds_js_backend_and_respects_scope():
    html = '<script src="/assets/app.js"></script>'
    js = """
    window.API_URL = "https://api.example.com";
    window.BACKEND_URL = "https://example-api.azurewebsites.net/api";
    window.STRIPE_URL = "https://stripe.com/api";
    """
    client = RecordingClient(
        {
            BASE: FakeResponse(200, html, {"Content-Type": "text/html"}, BASE),
            BASE + "/assets/app.js": FakeResponse(
                200, js, {"Content-Type": "application/javascript"}, BASE + "/assets/app.js"
            ),
        }
    )

    targets, findings = discover_backend_targets(client, BASE)

    assert findings == []
    urls = {target.url: target for target in targets}
    assert urls["https://api.example.com"].in_scope is True
    assert urls["https://example-api.azurewebsites.net/api"].in_scope is True
    assert urls["https://stripe.com/api"].type == "external_dependency"
    assert urls["https://stripe.com/api"].in_scope is False
    assert_no_destructive_methods(client)


def test_include_external_linked_allows_external_api_like_url():
    html = '<script>window.API_URL = "https://api.partner-service.test/v1"</script>'
    client = RecordingClient({BASE: FakeResponse(200, html, {"Content-Type": "text/html"}, BASE)})

    default_targets, _ = discover_backend_targets(client, BASE, include_external_linked=False)
    external_targets, _ = discover_backend_targets(client, BASE, include_external_linked=True)

    assert any(
        target.url == "https://api.partner-service.test/v1" and not target.in_scope for target in default_targets
    )
    assert any(target.url == "https://api.partner-service.test/v1" and target.in_scope for target in external_targets)


def test_openapi_document_extracts_servers_paths_and_finding():
    spec = json.dumps(
        {
            "openapi": "3.0.0",
            "servers": [{"url": "https://api.example.com"}],
            "paths": {"/api/users": {}, "/graphql": {}},
        }
    )
    client = RecordingClient(
        {
            BASE: FakeResponse(200, "<html></html>", {"Content-Type": "text/html"}, BASE),
            BASE + "/openapi.json": FakeResponse(
                200, spec, {"Content-Type": "application/json"}, BASE + "/openapi.json"
            ),
        }
    )

    targets, findings = discover_backend_targets(client, BASE)
    urls = {target.url for target in targets}

    assert "https://api.example.com" in urls
    assert "https://www.example.com/api/users" in urls
    assert "https://www.example.com/graphql" in urls
    assert any(f.title == "OpenAPI/Swagger documentation exposed" for f in findings)


def test_invalid_openapi_json_is_ignored_safely():
    client = RecordingClient(
        {
            BASE: FakeResponse(200, "<html></html>", {"Content-Type": "text/html"}, BASE),
            BASE + "/openapi.json": FakeResponse(
                200, "{not-json", {"Content-Type": "application/json"}, BASE + "/openapi.json"
            ),
        }
    )

    targets, findings = discover_backend_targets(client, BASE)

    assert findings == []
    assert not any(target.source == "openapi" for target in targets)


def test_api_endpoint_401_is_protected_not_vulnerable():
    target = DiscoveredTarget(
        url=BASE + "/api/auth/me",
        type="api_endpoint",
        source="javascript",
        confidence="High",
        evidence="fetch URL",
        in_scope=True,
    )
    client = RecordingClient(
        {
            BASE + "/api/auth/me": FakeResponse(
                401, '{"error":"unauthorized"}', {"Content-Type": "application/json"}, BASE + "/api/auth/me"
            ),
        }
    )

    findings = scan_discovered_api_endpoint(client, target)

    assert findings[0].title == "Discovered API endpoint appears protected"
    assert findings[0].severity == "Info"
    assert_no_destructive_methods(client)


def test_public_sensitive_json_creates_redacted_api_exposure_finding():
    target = DiscoveredTarget(
        url=BASE + "/api/users",
        type="api_endpoint",
        source="javascript",
        confidence="High",
        evidence="fetch URL",
        in_scope=True,
    )
    body = json.dumps({"email": "person@example.com", "accessToken": "secret-token-value", "role": "admin"})
    client = RecordingClient(
        {
            BASE + "/api/users": FakeResponse(200, body, {"Content-Type": "application/json"}, BASE + "/api/users"),
        }
    )

    findings = scan_discovered_api_endpoint(client, target)

    assert findings[0].title == "Public API endpoint returned sensitive-looking data"
    assert "person@example.com" not in findings[0].evidence
    assert "secret-token-value" not in findings[0].evidence
    assert findings[0].safe_check is True


def test_discovery_limits_js_files_and_targets():
    html = '<script src="/a.js"></script><script src="/b.js"></script>'
    client = RecordingClient(
        {
            BASE: FakeResponse(200, html, {"Content-Type": "text/html"}, BASE),
            BASE + "/a.js": FakeResponse(
                200, 'fetch("/api/one"); fetch("/api/two")', {"Content-Type": "application/javascript"}, BASE + "/a.js"
            ),
            BASE + "/b.js": FakeResponse(
                200, 'fetch("/api/three")', {"Content-Type": "application/javascript"}, BASE + "/b.js"
            ),
        }
    )

    targets, _ = discover_backend_targets(client, BASE, max_js_files=1, max_discovered_targets=1)

    assert len(targets) == 1
    assert (("GET", BASE + "/b.js")) not in client.calls
    assert_no_destructive_methods(client)


def test_json_report_includes_redacted_discovered_targets(tmp_path):
    target = DiscoveredTarget(
        url="https://api.example.com",
        type="api_base",
        source="javascript",
        confidence="High",
        evidence="API_KEY=supersecret",
        in_scope=True,
    )
    report_path = tmp_path / "report.json"

    save_json_report([], str(report_path), discovered_targets=[target])
    report = json.loads(report_path.read_text(encoding="utf-8"))

    assert report["discovered_targets"][0]["url"] == "https://api.example.com"
    assert "supersecret" not in report["discovered_targets"][0]["evidence"]


def test_next_data_inline_json_api_url_extracted():
    """Next.js embeds runtimeConfig/publicRuntimeConfig in __NEXT_DATA__ JSON."""
    html = (
        '<html><script id="__NEXT_DATA__" type="application/json">'
        '{"props":{"pageProps":{},"runtimeConfig":{"publicRuntimeConfig":'
        '{"API_URL":"https://api.example.com"}}}}'
        "</script></html>"
    )
    urls = extract_urls_from_html(html, BASE)
    # normalize_discovered_url strips trailing slash only when path is exactly "/",
    # so "https://api.example.com" may appear as "https://api.example.com" or
    # "https://api.example.com/" — either form is correct.
    assert any(u.rstrip("/") == "https://api.example.com" for u in urls)


def test_wordpress_link_header_discovered_as_wordpress_api():
    """WordPress REST API Link header should produce a wordpress_api typed target."""
    link_header = '<https://www.example.com/wp-json/>; rel="https://api.w.org/"'
    client = RecordingClient(
        {
            BASE: FakeResponse(200, "<html></html>", {"Content-Type": "text/html", "Link": link_header}, BASE),
        }
    )

    targets, _ = discover_backend_targets(client, BASE)

    wp_targets = [t for t in targets if t.type == "wordpress_api"]
    assert len(wp_targets) >= 1
    assert wp_targets[0].confidence == "High"
    assert_no_destructive_methods(client)
