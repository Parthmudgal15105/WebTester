from __future__ import annotations

import socket

import pytest

from core.http_client import HttpClient
from core.response_classifier import ResponseType, build_404_baseline, classify_response
from core.scanner_contracts import SCANNER_CONTRACTS
from scanners.exposed_files import scan_exposed_files


def _client(app, **overrides):
    options = {
        "delay_seconds": 0,
        "max_retries": 0,
        "allowed_hosts": ["127.0.0.1"],
        "allow_private_targets": True,
        "global_request_limit": 50,
        "per_host_request_limit": 50,
        "per_endpoint_request_limit": 10,
    }
    options.update(overrides)
    return HttpClient(**options)


def test_real_transport_classifies_fixture_responses(local_security_app):
    client = _client(local_security_app)
    base = local_security_app.base_url
    baseline = build_404_baseline(client, base)

    assert classify_response(client.request("GET", base + "/public-json"))["type"] == ResponseType.JSON_API
    assert classify_response(client.request("GET", base + "/login"))["type"] == ResponseType.LOGIN_PAGE
    assert classify_response(client.request("GET", base + "/spa"))["type"] == ResponseType.SPA_FALLBACK
    assert classify_response(client.request("GET", base + "/.git/config"), baseline)["type"] == ResponseType.SOFT_404


def test_true_exposed_env_and_html_git_false_positive(local_security_app):
    client = _client(local_security_app)
    base = local_security_app.base_url
    homepage = client.request("GET", base)
    baseline = client.request("GET", base + "/missing-baseline")
    findings = scan_exposed_files(
        client,
        base,
        ["/.env", "/.git/config"],
        baseline_404=baseline,
        homepage_response=homepage,
    )

    assert any(item.status == "confirmed" and ".env" in item.title for item in findings)
    assert not any(item.status == "confirmed" and ".git" in item.title for item in findings)


def test_private_network_requires_explicit_lab_opt_in(local_security_app):
    client = HttpClient(
        delay_seconds=0,
        max_retries=0,
        allowed_hosts=["127.0.0.1"],
        allow_private_targets=False,
    )

    assert client.request("GET", local_security_app.base_url + "/public-json") is None
    assert client.get_stats()["blocked_requests"] == 1


def test_redirect_revalidates_scope_and_redacts_query(local_security_app):
    client = _client(local_security_app)

    assert client.request("GET", local_security_app.base_url + "/redirect-out") is None
    blocked = client.blocked_requests[-1]
    assert "outside.example" in blocked["reason"]
    assert "token" not in blocked["url"]


def test_credentials_are_not_forwarded_even_on_same_host_redirect(local_security_app):
    client = _client(
        local_security_app,
        auth_headers={"Authorization": "Bearer integration-secret"},
        auth_cookies={"session": "integration-secret"},
        allowed_auth_domains=["127.0.0.1"],
        auth_profile_name="normal_user_1",
    )

    response = client.request("GET", local_security_app.base_url + "/redirect-same")

    assert response.json() == {"authorization": False, "cookie": False}
    assert len(response.redirect_chain) == 1


def test_response_body_and_endpoint_budget_are_bounded(local_security_app):
    client = _client(local_security_app, max_response_bytes=1024, per_endpoint_request_limit=1)
    url = local_security_app.base_url + "/oversized"

    response = client.request("GET", url)
    blocked = client.request("GET", url)

    assert len(response.content) == 1024
    assert response.webtester_body_truncated is True
    assert blocked is None
    assert client.get_stats()["truncated_responses"] == 1


def test_dns_resolution_rejects_rebinding_to_private_address():
    def private_resolver(_host, port, **_kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", port))]

    client = HttpClient(
        delay_seconds=0,
        max_retries=0,
        allowed_hosts=["authorized.example"],
        resolver=private_resolver,
    )

    assert client.request("GET", "https://authorized.example/") is None
    assert "non-public address" in client.blocked_requests[-1]["reason"]


class _TransportResponse:
    status_code = 200
    headers = {"Content-Type": "application/json"}
    url = "https://authorized.example/probe"


def _public_resolver(_host, port, **_kwargs):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]


@pytest.mark.parametrize(
    "scanner_id",
    sorted(scanner_id for scanner_id, contract in SCANNER_CONTRACTS.items() if contract.state_changing_possible),
)
def test_explicitly_enabled_existing_active_scanner_methods_reach_transport(scanner_id):
    contract = SCANNER_CONTRACTS[scanner_id]
    seen = []
    client = HttpClient(
        delay_seconds=0,
        max_retries=0,
        allowed_hosts=["authorized.example"],
        allow_state_changing_requests=True,
        safe_mode=True,
        resolver=_public_resolver,
    )
    client.session.request = lambda **kwargs: seen.append(kwargs) or _TransportResponse()

    with client.scanner_context(contract):
        for method in sorted(contract.allowed_methods - {"GET", "HEAD", "OPTIONS"}):
            assert client.request(method, "https://authorized.example/probe") is not None

    assert {item["method"] for item in seen} == contract.allowed_methods - {"GET", "HEAD", "OPTIONS"}


def test_state_changing_method_is_blocked_without_enabled_scanner_contract():
    client = HttpClient(
        delay_seconds=0,
        allowed_hosts=["authorized.example"],
        allow_state_changing_requests=True,
        resolver=_public_resolver,
    )
    assert client.request("POST", "https://authorized.example/probe") is None


def test_configured_state_changing_method_allowlist_blocks_delete():
    contract = SCANNER_CONTRACTS["authorization_matrix"]
    seen = []
    client = HttpClient(
        delay_seconds=0,
        max_retries=0,
        allowed_hosts=["authorized.example"],
        allow_state_changing_requests=True,
        allowed_state_changing_methods=["POST", "PUT", "PATCH"],
        resolver=_public_resolver,
    )
    client.session.request = lambda **kwargs: seen.append(kwargs) or _TransportResponse()

    with client.scanner_context(contract):
        assert client.request("POST", "https://authorized.example/probe") is not None
        assert client.request("DELETE", "https://authorized.example/probe") is None

    assert [item["method"] for item in seen] == ["POST"]
    assert "not allowed by the configured state-changing method policy" in client.blocked_requests[-1]["reason"]


@pytest.mark.parametrize(
    "path",
    [
        "/api/payments/charge",
        "/api/test-projects/delete",
        "/api/remove-account",
    ],
)
def test_configured_sensitive_path_policy_blocks_state_change_before_dispatch(path):
    contract = SCANNER_CONTRACTS["authorization_matrix"]
    seen = []
    client = HttpClient(
        delay_seconds=0,
        max_retries=0,
        allowed_hosts=["authorized.example"],
        allow_state_changing_requests=True,
        blocked_state_changing_path_keywords=["payment", "delete", "remove"],
        resolver=_public_resolver,
    )
    client.session.request = lambda **kwargs: seen.append(kwargs) or _TransportResponse()

    with client.scanner_context(contract):
        assert client.request("POST", f"https://authorized.example{path}") is None

    assert seen == []
    assert "blocked by the configured sensitive-path policy" in client.blocked_requests[-1]["reason"]


def test_sensitive_path_policy_is_opt_in_for_existing_cli_scans():
    contract = SCANNER_CONTRACTS["authorization_matrix"]
    seen = []
    client = HttpClient(
        delay_seconds=0,
        max_retries=0,
        allowed_hosts=["authorized.example"],
        allow_state_changing_requests=True,
        resolver=_public_resolver,
    )
    client.session.request = lambda **kwargs: seen.append(kwargs) or _TransportResponse()

    with client.scanner_context(contract):
        assert client.request("POST", "https://authorized.example/api/payments/fixture") is not None

    assert [item["method"] for item in seen] == ["POST"]
