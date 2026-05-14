"""
HTTP client with built-in rate limiting, retry logic, and request logging.
All outgoing requests are throttled to prevent abuse.
"""

import time
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from colorama import Fore, Style


class HttpClient:
    def __init__(self, timeout=10, delay_seconds=0.5, user_agent="DefensiveSecurityAuditor/1.0",
                 max_retries=2, verify_ssl=True):
        self.timeout = timeout
        self.delay_seconds = delay_seconds
        self.verify_ssl = verify_ssl
        self.request_count = 0
        self.error_count = 0

        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
            "Accept-Encoding": "gzip, deflate",
        })

        retry_strategy = Retry(
            total=max_retries,
            backoff_factor=1,
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=["GET", "HEAD", "OPTIONS"],
        )
        adapter = HTTPAdapter(max_retries=retry_strategy)
        self.session.mount("https://", adapter)
        self.session.mount("http://", adapter)

    def request(self, method, url, **kwargs):
        """Make a rate-limited HTTP request."""
        time.sleep(self.delay_seconds)
        self.request_count += 1
        allow_redirects = kwargs.pop("allow_redirects", True)

        try:
            response = self.session.request(
                method=method,
                url=url,
                timeout=self.timeout,
                allow_redirects=allow_redirects,
                verify=self.verify_ssl,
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
        }
