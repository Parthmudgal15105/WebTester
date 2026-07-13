import json

from core.evidence_store import redact_evidence
from scanners.backup_exposure import backup_evidence_type, scan_backup_exposure
from scanners.grafana_exposure import is_vulnerable_grafana_version, scan_grafana_exposure
from scanners.legacy_framework_exposure import scan_legacy_framework_exposure
from scanners.nginx_legacy_source_disclosure import is_vulnerable_nginx_version, scan_nginx_legacy_source_disclosure
from scanners.spring_cloud_config_exposure import scan_spring_cloud_config_exposure
from scanners.wordpress import extract_stable_tag_or_version
from scanners.wordpress_backup_plugins import normalize_version, version_in_range


BASE = "https://example.com"


class FakeResponse:
    def __init__(self, status_code=200, text="", headers=None, url=BASE, content=None):
        self.status_code = status_code
        self.text = text
        self.headers = headers or {}
        self.url = url
        self.content = content if content is not None else text.encode("utf-8")

    def json(self):
        return json.loads(self.text)


class FakeClient:
    def __init__(self, responses):
        self.responses = responses

    def request(self, method, url, **kwargs):
        path = "/" + url.split("/", 3)[3] if url.startswith("https://") and len(url.split("/", 3)) > 3 else "/"
        path = path.split("?", 1)[0]
        return self.responses.get(path, FakeResponse(404, "not found", {"Content-Type": "text/plain"}, url))


def test_grafana_fingerprint_detection():
    client = FakeClient(
        {
            "/": FakeResponse(
                200, '<html><body class="grafana-app">Grafana</body></html>', {"Content-Type": "text/html"}
            ),
        }
    )

    findings = scan_grafana_exposure(client, BASE)

    assert any(f.title == "Grafana instance detected" and f.confidence == "High" for f in findings)


def test_grafana_vulnerable_version_comparison():
    assert is_vulnerable_grafana_version("8.3.0") is True
    assert is_vulnerable_grafana_version("8.3.1") is False
    assert is_vulnerable_grafana_version("8.0.6") is True
    assert is_vulnerable_grafana_version("8.0.7") is False


def test_spring_cloud_config_json_detection():
    body = json.dumps(
        {
            "name": "application",
            "profiles": ["default"],
            "label": "main",
            "propertySources": [{"name": "repo/application.yml", "source": {"feature": "on"}}],
        }
    )
    client = FakeClient(
        {
            "/application/default": FakeResponse(200, body, {"Content-Type": "application/json"}),
        }
    )

    findings = scan_spring_cloud_config_exposure(client, BASE)

    assert any(f.title == "Spring Cloud Config endpoint exposed" and f.confidence == "High" for f in findings)


def test_wordpress_plugin_readme_version_extraction():
    readme = "=== Duplicator ===\nStable tag: 1.3.26\nRequires PHP: 7.4"

    assert extract_stable_tag_or_version(readme) == "1.3.26"


def test_duplicator_vulnerable_version_range():
    assert version_in_range("1.3.24", "1.3.24", "1.3.26") is True
    assert version_in_range("1.3.26", "1.3.24", "1.3.26") is True
    assert version_in_range("1.3.27", "1.3.24", "1.3.26") is False


def test_simple_backup_vulnerable_version_detection():
    assert normalize_version("2.7.10") == normalize_version("2.7.10")
    assert normalize_version("2.7.11") != normalize_version("2.7.10")


def test_total_upkeep_version_below_fixed_detection():
    assert normalize_version("1.14.9") < normalize_version("1.14.10")
    assert (normalize_version("1.14.10") < normalize_version("1.14.10")) is False


def test_backup_zip_magic_byte_detection():
    response = FakeResponse(200, "", {"Content-Type": "application/octet-stream"}, content=b"PK\x03\x04abc")

    assert backup_evidence_type(response, "/backup.zip") == ["zip magic/content-type"]


def test_sql_dump_keyword_detection():
    response = FakeResponse(200, "MySQL dump\nCREATE TABLE wp_users (id int);", {"Content-Type": "text/plain"})

    assert backup_evidence_type(response, "/database.sql")


def test_directory_listing_detection():
    response = FakeResponse(
        200, "<h1>Index of /backup</h1><a>Parent Directory</a><a>site.zip</a>", {"Content-Type": "text/html"}
    )

    assert backup_evidence_type(response, "/wp-content/backups/")


def test_nginx_vulnerable_version_detection():
    assert is_vulnerable_nginx_version("0.7.65") is True
    assert is_vulnerable_nginx_version("0.7.66") is False

    client = FakeClient(
        {
            "/": FakeResponse(200, "ok", {"Server": "nginx/0.8.39", "Content-Type": "text/html"}),
        }
    )
    findings = scan_nginx_legacy_source_disclosure(client, BASE)
    assert any(f.title == "Legacy nginx version exposed" for f in findings)


def test_axis2_fingerprint_detection():
    client = FakeClient(
        {
            "/axis2/services/listServices": FakeResponse(
                200, "Apache Axis2 Available services listServices", {"Content-Type": "text/html"}
            ),
        }
    )

    findings = scan_legacy_framework_exposure(client, BASE)

    assert any(f.title == "Apache Axis2 service endpoint exposed" and f.confidence == "High" for f in findings)


def test_cisco_asa_fingerprint_detection():
    client = FakeClient(
        {
            "/": FakeResponse(200, "Cisco SSL VPN WebVPN +CSCOE+", {"Content-Type": "text/html"}),
        }
    )

    findings = scan_legacy_framework_exposure(client, BASE)

    assert any(f.title == "Cisco ASA/FTD web portal exposed" and f.confidence == "High" for f in findings)


def test_backup_false_positive_homepage_response_not_reported():
    homepage = FakeResponse(200, "<html><title>Home</title><body>Welcome</body></html>", {"Content-Type": "text/html"})
    client = FakeClient(
        {
            "/backup.zip": FakeResponse(200, homepage.text, homepage.headers),
        }
    )

    findings = scan_backup_exposure(client, BASE, homepage_response=homepage, paths=["/backup.zip"])

    assert findings == []


def test_evidence_redaction_covers_hashes_and_headers():
    evidence = "Authorization: Basic abc123\nCookie: session=abc\nuser_pass=$P$B1234567890123456789012345678901"

    redacted = redact_evidence(evidence)

    assert "Basic abc123" not in redacted
    assert "session=abc" not in redacted
    assert "$P$B123" not in redacted
