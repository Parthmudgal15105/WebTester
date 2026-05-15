"""
HTTP client with built-in rate limiting, retry logic, and request logging.
All outgoing requests are throttled to prevent abuse.
"""

import time
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from urllib.parse import urlparse
from colorama import Fore, Style

from core.auth import mask_mapping


class HttpClient:
    def __init__(self, timeout=10, delay_seconds=0.5, user_agent="WebTester/2.0",
                 max_retries=2, verify_ssl=True, auth_headers=None, auth_cookies=None,
                 allowed_auth_domains=None, auth_profile_name="anonymous",
                 allow_state_changing_requests=False, safe_mode=True):
        self.timeout = timeout
        self.delay_seconds = delay_seconds
        self.verify_ssl = verify_ssl
        self.request_count = 0
        self.error_count = 0
        self.auth_headers = dict(auth_headers or {})
        self.auth_cookies = dict(auth_cookies or {})
        self.allowed_auth_domains = [domain.lower() for domain in (allowed_auth_domains or []) if domain]
        self.auth_profile_name = auth_profile_name or "anonymous"
        self.allow_state_changing_requests = bool(allow_state_changing_requests)
        self.safe_mode = bool(safe_mode)
        self.authenticated = bool(self.auth_headers or self.auth_cookies)
        self.blocked_state_changing_requests = 0

        base_headers = {
            "User-Agent": user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
            "Accept-Encoding": "gzip, deflate",
        }
        self.sessions = {}
        self.session = self._build_session(base_headers, max_retries)
        self.sessions[self.auth_profile_name] = self.session

    def _build_session(self, base_headers, max_retries):
        session = requests.Session()
        session.headers.update(base_headers)
        retry_strategy = Retry(
            total=max_retries,
            backoff_factor=1,
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=["GET", "HEAD", "OPTIONS"],
        )
        adapter = HTTPAdapter(max_retries=retry_strategy)
        session.mount("https://", adapter)
        session.mount("http://", adapter)
        return session

    def request(self, method, url, **kwargs):
        """Make a rate-limited HTTP request."""
        method = (method or "GET").upper()
        if self._is_blocked_by_safe_mode(method):
            self.blocked_state_changing_requests += 1
            print(f"  {Fore.YELLOW}[!] Safe mode blocked {method} request to {url}{Style.RESET_ALL}")
            return None

        time.sleep(self.delay_seconds)
        self.request_count += 1
        allow_redirects = kwargs.pop("allow_redirects", True)
        use_auth = kwargs.pop("use_auth", True)
        request_headers = dict(kwargs.pop("headers", {}) or {})
        request_cookies = dict(kwargs.pop("cookies", {}) or {})
        credentials_attached = False

        if use_auth and self._auth_allowed_for_url(url):
            auth_headers = dict(self.auth_headers)
            auth_headers.update(request_headers)
            request_headers = auth_headers
            if "Cookie" not in {key.title(): value for key, value in request_headers.items()}:
                auth_cookies = dict(self.auth_cookies)
                auth_cookies.update(request_cookies)
                request_cookies = auth_cookies
            credentials_attached = bool(self.auth_headers or self.auth_cookies)

        # Do not allow requests to carry domainless auth credentials through
        # third-party redirects. The caller can inspect Location safely.
        if credentials_attached and allow_redirects:
            allow_redirects = False

        try:
            response = self.session.request(
                method=method,
                url=url,
                timeout=self.timeout,
                allow_redirects=allow_redirects,
                verify=self.verify_ssl,
                headers=request_headers or None,
                cookies=request_cookies or None,
                **kwargs
            )
            return response
        except requests.exceptions.SSLError as e:
            self.error_count += 1
            print(f"  {Fore.YELLOW}[!] SSL Error for {url}: {e}{Style.RESET_ALL}")
            return None
        except requests.exceptions.ConnectionError as e:
            self.error_count += 1
            print(f"  {Fore.YELLOW}[!] Connection Error for {url}: {e}{Style.RESET_ALL}")
            return None
        except requests.exceptions.Timeout as e:
            self.error_count += 1
            print(f"  {Fore.YELLOW}[!] Timeout for {url}: {e}{Style.RESET_ALL}")
            return None
        except requests.RequestException as e:
            self.error_count += 1
            print(f"  {Fore.YELLOW}[!] Request Error for {url}: {e}{Style.RESET_ALL}")
            return None

    def get_stats(self):
        return {
            "total_requests": self.request_count,
            "errors": self.error_count,
            "blocked_state_changing_requests": self.blocked_state_changing_requests,
        }

    def auth_metadata(self):
        return {
            "auth_profile": self.auth_profile_name,
            "authenticated": self.authenticated,
            "allowed_auth_domains": list(self.allowed_auth_domains),
            "auth_headers": mask_mapping(self.auth_headers),
            "auth_cookies": mask_mapping(self.auth_cookies),
        }

    def _auth_allowed_for_url(self, url):
        if not self.authenticated:
            return False
        hostname = (urlparse(url).hostname or "").lower()
        if not hostname:
            return False
        return any(_domain_matches(hostname, allowed) for allowed in self.allowed_auth_domains)

    def _is_blocked_by_safe_mode(self, method):
        if not self.safe_mode:
            return False
        if method == "DELETE":
            return not self.allow_state_changing_requests
        if method in {"POST", "PUT", "PATCH"}:
            return not self.allow_state_changing_requests
        return False


def _domain_matches(hostname, allowed_domain):
    allowed = (allowed_domain or "").lower().strip()
    if not allowed:
        return False
    if allowed.startswith("*."):
        suffix = allowed[1:]
        return hostname.endswith(suffix) and hostname != allowed[2:]
    if allowed.startswith("."):
        return hostname.endswith(allowed)
    return hostname == allowed
