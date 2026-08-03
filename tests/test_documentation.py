from __future__ import annotations

from pathlib import Path
import re

from bs4 import BeautifulSoup
from fastapi.testclient import TestClient

from webtester_ui.app import create_app
from webtester_ui.models import UiScanRequest, UiSettings


REQUIRED_GUIDES = {
    "quick-start.md",
    "gui-guide.md",
    "authenticated-scanning.md",
    "full-authorized-scan.md",
    "api-scanning.md",
    "browser-crawling.md",
    "understanding-results.md",
    "scanner-coverage.md",
    "troubleshooting.md",
}

SIMPLE_SENSITIVE_FIELDS = {
    "target",
    "i_have_permission",
    "scan_type",
    "login_required",
    "separate_api_host",
    "api_base_url",
    "has_api_spec",
    "api_files",
}

ADVANCED_SENSITIVE_FIELDS = {
    "target",
    "api_base_url",
    "allowed_hosts",
    "authentication_domains",
    "endpoint_allowlist",
    "api_files",
    "global_request_limit",
    "per_host_request_limit",
    "per_endpoint_request_limit",
    "concurrency_limit",
    "delay_seconds",
    "scan_deadline_seconds",
    "auto_discover_backend",
    "allow_private_targets",
    "profile",
    "scanner",
    "playwright_crawl",
    "login_required",
    "auth_profile",
    "auth_verify_endpoint",
    "normal_user_1_header_env",
    "normal_user_1_cookie_env",
    "normal_user_2_header_env",
    "normal_user_2_cookie_env",
    "admin_user_header_env",
    "admin_user_cookie_env",
    "authorization_matrix",
    "disposable_object_ids",
    "allow_state_changing_requests",
    "state_changing_endpoint_allowlist",
    "cleanup_requirements",
    "policy_minimum_severity",
    "policy_minimum_confidence",
    "policy_status",
    "policy_new_only",
    "policy_fail_on_scan_errors",
    "policy_suppressions",
    "i_have_permission",
}


class FakeWorker:
    def submit(self, _scan_id: str, _request: UiScanRequest) -> None:
        return None

    def cancel(self, _scan_id: str) -> bool:
        return True

    def close(self) -> None:
        return None


def test_readme_first_screen_is_a_first_time_user_quick_start():
    readme = Path("README.md").read_text(encoding="utf-8")
    first_screen = readme[:5000]
    for heading in (
        "What WebTester does",
        "What WebTester does not do",
        "Install",
        "Start the GUI",
        "Run a basic scan",
        "Run a full authorized scan",
        "Where reports are saved",
    ):
        assert heading in first_screen
    assert "git clone https://github.com/Parthmudgal15105/WebTester.git" in first_screen
    assert "Set-Location .\\WebTester" in first_screen
    assert 'python -m pip install -e ".[web]"' in first_screen


def test_guides_exist_use_powershell_and_avoid_linux_continuations():
    docs = Path("docs")
    assert REQUIRED_GUIDES <= {path.name for path in docs.glob("*.md")}
    guide_paths = [docs / name for name in REQUIRED_GUIDES]
    for path in [Path("README.md"), *guide_paths]:
        content = path.read_text(encoding="utf-8")
        assert content.startswith("# ")
        assert "```powershell" in content
        for block in re.findall(r"```powershell\n(.*?)```", content, flags=re.DOTALL):
            assert not any(line.rstrip().endswith("\\") for line in block.splitlines())


def test_every_declared_security_sensitive_gui_control_has_accessible_inline_help(tmp_path):
    settings = UiSettings(data_dir=tmp_path / "data", working_dir=tmp_path)
    app = create_app(settings, worker=FakeWorker())
    with TestClient(app, base_url="http://127.0.0.1") as client:
        simple = BeautifulSoup(client.get("/scans/new").text, "html.parser")
        advanced = BeautifulSoup(client.get("/scans/advanced").text, "html.parser")

    _assert_sensitive_help(simple, SIMPLE_SENSITIVE_FIELDS)
    _assert_sensitive_help(advanced, ADVANCED_SENSITIVE_FIELDS)


def test_secondary_security_workflows_keep_inline_help_contracts():
    expected = {
        "webtester_ui/templates/scan_review.html": {"scope_reviewed", "typed_confirmation"},
        "webtester_ui/templates/finding_detail.html": {"reason", "expires"},
        "webtester_ui/templates/login.html": {"username", "password"},
    }
    for template, field_names in expected.items():
        source = Path(template).read_text(encoding="utf-8")
        for name in field_names:
            match = re.search(
                rf'<input(?=[^>]*\bname="{re.escape(name)}")'
                rf"(?=[^>]*\bdata-security-sensitive\b)"
                rf'(?=[^>]*\baria-describedby="([^"]+)")[^>]*>',
                source,
            )
            assert match is not None, f"{template}: {name} is missing its security help contract"
            assert f"sensitive('{match.group(1)}'" in source


def _assert_sensitive_help(document: BeautifulSoup, expected_names: set[str]) -> None:
    controls = document.select("[data-security-sensitive]")
    found_names = {str(control.get("name")) for control in controls}
    assert expected_names <= found_names
    for control in controls:
        help_id = control.get("aria-describedby")
        assert help_id
        help_element = document.find(id=help_id)
        assert help_element is not None
        assert help_element.get("data-security-help") is not None
        assert help_element.get_text(" ", strip=True)
        label = control.find_parent("label") or control.find_parent("fieldset")
        assert label is not None
        assert label.select_one(".help-tip[data-tooltip]") is not None
