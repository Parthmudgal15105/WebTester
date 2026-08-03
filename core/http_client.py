"""Canonical hardened HTTP transport used by every supported scan path."""

from __future__ import annotations

import ipaddress
import random
import socket
import threading
import time
from collections import Counter
from contextlib import contextmanager
from typing import Any, Callable, Iterable
from urllib.parse import urljoin, urlparse, urlunparse

import requests
from colorama import Fore, Style
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from core.auth import mask_mapping
from core.request_policy import blocked_state_path_keyword


SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
SENSITIVE_HEADERS = {"authorization", "cookie", "proxy-authorization", "x-api-key", "apikey"}
METADATA_ADDRESSES = {
    ipaddress.ip_address("169.254.169.254"),
    ipaddress.ip_address("100.100.100.200"),
}


class RequestBlocked(RuntimeError):
    """A request was rejected by local policy before sensitive work continued."""


class HttpClient:
    def __init__(
        self,
        timeout: float = 10,
        delay_seconds: float = 0.5,
        user_agent: str = "WebTester/2.1",
        max_retries: int = 2,
        verify_ssl: bool = True,
        auth_headers: dict[str, str] | None = None,
        auth_cookies: dict[str, str] | None = None,
        allowed_auth_domains: Iterable[str] | None = None,
        auth_profile_name: str = "anonymous",
        allow_state_changing_requests: bool = False,
        safe_mode: bool = True,
        *,
        allowed_hosts: Iterable[str] | None = None,
        allowed_state_changing_methods: Iterable[str] | None = None,
        blocked_state_changing_path_keywords: Iterable[str] | None = None,
        allow_private_targets: bool = False,
        connect_timeout: float | None = None,
        read_timeout: float | None = None,
        max_redirects: int = 3,
        max_response_bytes: int = 2_000_000,
        global_request_limit: int = 500,
        per_host_request_limit: int = 400,
        per_endpoint_request_limit: int = 25,
        concurrency_limit: int = 4,
        jitter_seconds: float = 0,
        scan_deadline_seconds: float = 900,
        resolver: Callable[..., list[Any]] | None = None,
    ):
        self.timeout = float(timeout)
        self.connect_timeout = float(connect_timeout if connect_timeout is not None else min(timeout, 5))
        self.read_timeout = float(read_timeout if read_timeout is not None else timeout)
        self.delay_seconds = max(0.0, float(delay_seconds))
        self.jitter_seconds = max(0.0, float(jitter_seconds))
        self.verify_ssl = bool(verify_ssl)
        self.max_redirects = max(0, int(max_redirects))
        self.max_response_bytes = max(1024, int(max_response_bytes))
        self.global_request_limit = max(1, int(global_request_limit))
        self.per_host_request_limit = max(1, int(per_host_request_limit))
        self.per_endpoint_request_limit = max(1, int(per_endpoint_request_limit))
        self.scan_deadline_seconds = max(1.0, float(scan_deadline_seconds))
        self._started = time.monotonic()
        self._resolver = resolver or socket.getaddrinfo
        self._rng = random.Random(0)
        self._lock = threading.RLock()
        self._concurrency = threading.BoundedSemaphore(max(1, int(concurrency_limit)))

        self.request_count = 0
        self.error_count = 0
        self.blocked_state_changing_requests = 0
        self.blocked_requests: list[dict[str, str]] = []
        self.response_bytes = 0
        self.truncated_responses = 0
        self.state_changing_requests: list[dict[str, str]] = []
        self._host_counts: Counter[str] = Counter()
        self._endpoint_counts: Counter[str] = Counter()
        self._scanner_context = threading.local()

        self.auth_headers = dict(auth_headers or {})
        self.auth_cookies = dict(auth_cookies or {})
        self.allowed_hosts = [_normalize_domain(item) for item in (allowed_hosts or []) if item]
        self.allowed_auth_domains = [_normalize_domain(item) for item in (allowed_auth_domains or []) if item]
        self.auth_profile_name = auth_profile_name or "anonymous"
        self.allow_state_changing_requests = bool(allow_state_changing_requests)
        configured_state_methods = (
            STATE_CHANGING_METHODS
            if allowed_state_changing_methods is None
            else {str(method).upper() for method in allowed_state_changing_methods}
        )
        invalid_state_methods = configured_state_methods - STATE_CHANGING_METHODS
        if invalid_state_methods:
            raise ValueError(f"Unsupported state-changing methods: {sorted(invalid_state_methods)}")
        self.allowed_state_changing_methods = frozenset(configured_state_methods)
        self.blocked_state_changing_path_keywords = frozenset(
            str(keyword).strip().lower() for keyword in (blocked_state_changing_path_keywords or ()) if keyword
        )
        self.safe_mode = bool(safe_mode)
        self.allow_private_targets = bool(allow_private_targets)
        self.authenticated = bool(self.auth_headers or self.auth_cookies)

        base_headers = {
            "User-Agent": user_agent,
            "Accept": "text/html,application/xhtml+xml,application/json,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
            "Accept-Encoding": "gzip, deflate",
        }
        self.sessions: dict[str, requests.Session] = {}
        self.session = self._build_session(base_headers, max_retries)
        self.sessions[self.auth_profile_name] = self.session

    def _build_session(self, base_headers: dict[str, str], max_retries: int) -> requests.Session:
        session = requests.Session()
        session.trust_env = False
        session.headers.update(base_headers)
        retry_strategy = Retry(
            total=max(0, int(max_retries)),
            backoff_factor=0.5,
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=SAFE_METHODS,
            respect_retry_after_header=True,
        )
        adapter = HTTPAdapter(max_retries=retry_strategy, pool_connections=4, pool_maxsize=4)
        session.mount("https://", adapter)
        session.mount("http://", adapter)
        return session

    def request(self, method: str, url: str, **kwargs: Any):
        """Make one bounded request, manually validating every redirect hop."""
        method = (method or "GET").upper()
        try:
            self._validate_method(method, url, kwargs)
            current_url = self._validate_url(url)
        except RequestBlocked as exc:
            self._record_block(method, url, str(exc), state_change=method in STATE_CHANGING_METHODS)
            return None

        allow_redirects = bool(kwargs.pop("allow_redirects", True))
        use_auth = bool(kwargs.pop("use_auth", True))
        caller_headers = dict(kwargs.pop("headers", {}) or {})
        caller_cookies = dict(kwargs.pop("cookies", {}) or {})
        kwargs.pop("timeout", None)
        kwargs.pop("verify", None)
        kwargs.pop("stream", None)
        for internal in ("state_change_authorized", "endpoint_authorized", "cleanup_strategy"):
            kwargs.pop(internal, None)

        redirected = False
        redirect_chain: list[str] = []
        for hop in range(self.max_redirects + 1):
            try:
                current_url = self._validate_url(current_url)
                self._validate_resolved_addresses(current_url)
                self._consume_budget(current_url)
            except RequestBlocked as exc:
                self._record_block(method, current_url, str(exc))
                return None

            headers, cookies = self._request_credentials(
                current_url,
                caller_headers,
                caller_cookies,
                use_auth=use_auth and not redirected,
                redirected=redirected,
            )
            delay = self.delay_seconds + (self._rng.uniform(0, self.jitter_seconds) if self.jitter_seconds else 0)
            if delay:
                time.sleep(delay)

            try:
                with self._concurrency:
                    response = self.session.request(
                        method=method,
                        url=current_url,
                        timeout=(self.connect_timeout, self.read_timeout),
                        allow_redirects=False,
                        verify=self.verify_ssl,
                        headers=headers or None,
                        cookies=cookies or None,
                        stream=True,
                        **kwargs,
                    )
                self._validate_connected_peer(response, current_url)
                self._bound_response(response)
                self.session.cookies.clear()
            except RequestBlocked as exc:
                self.error_count += 1
                self._record_block(method, current_url, str(exc))
                return None
            except requests.exceptions.SSLError as exc:
                return self._request_error("SSL Error", current_url, exc)
            except requests.exceptions.ConnectionError as exc:
                return self._request_error("Connection Error", current_url, exc)
            except requests.exceptions.Timeout as exc:
                return self._request_error("Timeout", current_url, exc)
            except requests.RequestException as exc:
                return self._request_error("Request Error", current_url, exc)

            setattr(response, "redirect_chain", list(redirect_chain))
            location = response.headers.get("Location", "") if hasattr(response, "headers") else ""
            if not allow_redirects or response.status_code not in REDIRECT_STATUSES or not location:
                return response
            if hop >= self.max_redirects:
                self._record_block(method, current_url, "maximum redirect count exceeded")
                return None
            if method not in SAFE_METHODS:
                self._record_block(method, current_url, "state-changing redirects are not followed")
                return None

            redirect_chain.append(_redact_url(current_url))
            current_url = urljoin(current_url, location)
            redirected = True

        return None

    @contextmanager
    def scanner_context(self, contract):
        """Authorize only the methods declared by the currently enabled scanner."""
        previous = getattr(self._scanner_context, "contract", None)
        self._scanner_context.contract = contract
        try:
            yield
        finally:
            self._scanner_context.contract = previous

    def _validate_method(self, method: str, url: str, kwargs: dict[str, Any]) -> None:
        contract = getattr(self._scanner_context, "contract", None)
        if contract is not None and method not in contract.allowed_methods:
            raise RequestBlocked(f"scanner '{contract.scanner_id}' did not declare HTTP method {method}")
        if method in SAFE_METHODS:
            return
        if method not in STATE_CHANGING_METHODS:
            raise RequestBlocked(f"HTTP method {method} is not supported")
        if method not in self.allowed_state_changing_methods:
            raise RequestBlocked(f"{method} is not allowed by the configured state-changing method policy")
        if blocked_state_path_keyword(url, self.blocked_state_changing_path_keywords):
            raise RequestBlocked("state-changing path is blocked by the configured sensitive-path policy")
        scanner_authorized = bool(
            contract is not None and contract.state_changing_possible and method in contract.allowed_methods
        )
        per_request_authorized = (
            kwargs.get("state_change_authorized") is True
            and kwargs.get("endpoint_authorized") is True
            and bool(kwargs.get("cleanup_strategy"))
        )
        authorized = self.allow_state_changing_requests and (scanner_authorized or per_request_authorized)
        if not authorized:
            raise RequestBlocked(f"{method} requires explicit global, scanner, endpoint, and cleanup authorization")
        cleanup = (
            kwargs.get("cleanup_strategy")
            or "Use only disposable configured test data; review and clean up after the scan."
        )
        self.state_changing_requests.append(
            {
                "scanner_id": getattr(contract, "scanner_id", "direct_request"),
                "method": method,
                "cleanup_strategy": str(cleanup),
            }
        )

    def _validate_url(self, url: str) -> str:
        try:
            parsed = urlparse(str(url))
            port = parsed.port
        except (TypeError, ValueError) as exc:
            raise RequestBlocked("malformed URL") from exc
        if parsed.scheme.lower() not in {"http", "https"}:
            raise RequestBlocked("only http and https URLs are allowed")
        if parsed.username is not None or parsed.password is not None:
            raise RequestBlocked("embedded URL credentials are forbidden")
        host = _normalize_hostname(parsed.hostname or "")
        if not host:
            raise RequestBlocked("URL must include a valid hostname")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            self._validate_ip(host)
        if self.allowed_hosts and not any(_domain_matches(host, allowed) for allowed in self.allowed_hosts):
            raise RequestBlocked(f"host '{host}' is outside the authorized scope")
        netloc = f"[{host}]" if ":" in host else host
        if port is not None:
            netloc = f"{netloc}:{port}"
        return urlunparse((parsed.scheme.lower(), netloc, parsed.path or "/", parsed.params, parsed.query, ""))

    def _validate_resolved_addresses(self, url: str) -> None:
        parsed = urlparse(url)
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        try:
            records = self._resolver(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise RequestBlocked(f"DNS resolution failed for '{host}'") from exc
        addresses = {str(record[4][0]).split("%", 1)[0] for record in records if len(record) >= 5 and record[4]}
        if not addresses:
            raise RequestBlocked(f"DNS resolution returned no addresses for '{host}'")
        for text in addresses:
            self._validate_ip(text)

    def _validate_ip(self, text: str) -> None:
        try:
            address = ipaddress.ip_address(text)
        except ValueError as exc:
            raise RequestBlocked("DNS returned an invalid IP address") from exc
        if address in METADATA_ADDRESSES:
            raise RequestBlocked("cloud metadata addresses are forbidden")
        if self.allow_private_targets:
            return
        if not address.is_global:
            raise RequestBlocked(f"non-public address {address} is blocked")

    def _validate_connected_peer(self, response: Any, url: str) -> None:
        """Validate the selected peer when urllib3 exposes the connection socket."""
        raw = getattr(response, "raw", None)
        connection = getattr(raw, "_connection", None) or getattr(raw, "connection", None)
        sock = getattr(connection, "sock", None)
        if sock is None:
            return
        try:
            peer = sock.getpeername()[0]
        except (AttributeError, OSError, TypeError):
            return
        try:
            self._validate_ip(str(peer).split("%", 1)[0])
        except RequestBlocked:
            try:
                response.close()
            finally:
                raise RequestBlocked(f"connected peer for {_redact_url(url)} failed address policy")

    def _request_credentials(
        self,
        url: str,
        caller_headers: dict[str, str],
        caller_cookies: dict[str, str],
        *,
        use_auth: bool,
        redirected: bool,
    ) -> tuple[dict[str, str], dict[str, str]]:
        headers = {key: value for key, value in caller_headers.items() if str(key).lower() not in SENSITIVE_HEADERS}
        cookies: dict[str, str] = {}
        auth_allowed = not redirected and self._auth_allowed_for_url(url)
        if auth_allowed:
            if use_auth:
                headers.update(self.auth_headers)
                cookies.update(self.auth_cookies)
            for key, value in caller_headers.items():
                if str(key).lower() in SENSITIVE_HEADERS:
                    headers[key] = value
            cookies.update(caller_cookies)
        return headers, cookies

    def _consume_budget(self, url: str) -> None:
        if time.monotonic() - self._started > self.scan_deadline_seconds:
            raise RequestBlocked("scan deadline exceeded")
        parsed = urlparse(url)
        host = parsed.hostname or ""
        endpoint = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
        with self._lock:
            if self.request_count >= self.global_request_limit:
                raise RequestBlocked("global request limit exceeded")
            if self._host_counts[host] >= self.per_host_request_limit:
                raise RequestBlocked(f"per-host request limit exceeded for '{host}'")
            if self._endpoint_counts[endpoint] >= self.per_endpoint_request_limit:
                raise RequestBlocked("per-endpoint request limit exceeded")
            self.request_count += 1
            self._host_counts[host] += 1
            self._endpoint_counts[endpoint] += 1

    def _bound_response(self, response: Any) -> None:
        if not hasattr(response, "iter_content"):
            return
        chunks: list[bytes] = []
        total = 0
        truncated = False
        for chunk in response.iter_content(chunk_size=65536):
            if not chunk:
                continue
            remaining = self.max_response_bytes - total
            if remaining <= 0:
                truncated = True
                break
            chunks.append(chunk[:remaining])
            total += min(len(chunk), remaining)
            if len(chunk) > remaining:
                truncated = True
                break
        response._content = b"".join(chunks)
        response._content_consumed = True
        response.webtester_body_truncated = truncated
        response.webtester_response_bytes = total
        response.close()
        self.response_bytes += total
        if truncated:
            self.truncated_responses += 1

    def _auth_allowed_for_url(self, url: str) -> bool:
        hostname = _normalize_hostname(urlparse(url).hostname or "")
        return bool(hostname and any(_domain_matches(hostname, allowed) for allowed in self.allowed_auth_domains))

    def _record_block(self, method: str, url: str, reason: str, *, state_change: bool = False) -> None:
        if state_change:
            self.blocked_state_changing_requests += 1
        self.blocked_requests.append({"method": method, "url": _redact_url(url), "reason": reason})
        print(f"  {Fore.YELLOW}[!] Blocked {method} {_redact_url(url)}: {reason}{Style.RESET_ALL}")

    def _request_error(self, label: str, url: str, exc: Exception):
        self.error_count += 1
        print(f"  {Fore.YELLOW}[!] {label} for {_redact_url(url)}: {type(exc).__name__}{Style.RESET_ALL}")
        return None

    def get_stats(self) -> dict[str, Any]:
        return {
            "total_requests": self.request_count,
            "errors": self.error_count,
            "blocked_state_changing_requests": self.blocked_state_changing_requests,
            "blocked_requests": len(self.blocked_requests),
            "response_bytes": self.response_bytes,
            "truncated_responses": self.truncated_responses,
            "state_changing_requests": len(self.state_changing_requests),
        }

    def auth_metadata(self) -> dict[str, Any]:
        return {
            "auth_profile": self.auth_profile_name,
            "authenticated": self.authenticated,
            "allowed_auth_domains": list(self.allowed_auth_domains),
            "auth_headers": mask_mapping(self.auth_headers),
            "auth_cookies": mask_mapping(self.auth_cookies),
        }


def _normalize_hostname(hostname: str) -> str:
    hostname = str(hostname or "").strip().rstrip(".").lower()
    try:
        return hostname.encode("idna").decode("ascii")
    except UnicodeError:
        return ""


def _normalize_domain(domain: str) -> str:
    text = str(domain or "").strip().rstrip(".").lower()
    if text.startswith("*."):
        return "*." + _normalize_hostname(text[2:])
    return _normalize_hostname(text)


def _domain_matches(hostname: str, allowed_domain: str) -> bool:
    allowed = _normalize_domain(allowed_domain)
    if not allowed:
        return False
    if allowed.startswith("*."):
        suffix = allowed[1:]
        return hostname.endswith(suffix) and hostname != allowed[2:]
    return hostname == allowed


def _redact_url(url: str) -> str:
    try:
        parsed = urlparse(str(url))
        host = parsed.hostname or "[invalid-host]"
        netloc = host
        if parsed.port:
            netloc = f"{host}:{parsed.port}"
        return urlunparse((parsed.scheme, netloc, parsed.path or "/", "", "", ""))
    except (TypeError, ValueError):
        return "[invalid-url]"
