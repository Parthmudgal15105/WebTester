"""Session, CSRF, host, and browser security helpers for the local UI."""

from __future__ import annotations

from dataclasses import dataclass
import hmac
import secrets
from threading import Lock
import time
from urllib.parse import urlparse

from webtester_ui.models import UiSettings


SESSION_COOKIE = "webtester_ui_session"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


@dataclass
class UiSession:
    token: str
    csrf_token: str
    authenticated: bool
    expires_at: float


class SessionManager:
    def __init__(self, settings: UiSettings):
        self.settings = settings
        self._sessions: dict[str, UiSession] = {}
        self._lock = Lock()

    def get_or_create(self, token: str | None) -> tuple[UiSession, bool]:
        now = time.time()
        with self._lock:
            self._prune(now)
            session = self._sessions.get(token or "")
            if session and session.expires_at > now:
                session.expires_at = now + self.settings.session_ttl_seconds
                return session, False
            session = UiSession(
                token=secrets.token_urlsafe(32),
                csrf_token=secrets.token_urlsafe(32),
                authenticated=not self.settings.remote_binding,
                expires_at=now + self.settings.session_ttl_seconds,
            )
            self._sessions[session.token] = session
            return session, True

    def authenticate(self, session: UiSession, username: str, password: str) -> bool:
        valid = hmac.compare_digest(username, self.settings.remote_username) and hmac.compare_digest(
            password, self.settings.remote_password
        )
        if valid:
            with self._lock:
                session.authenticated = True
                session.csrf_token = secrets.token_urlsafe(32)
                session.expires_at = time.time() + self.settings.session_ttl_seconds
        return valid

    def revoke(self, token: str) -> None:
        with self._lock:
            self._sessions.pop(token, None)

    @staticmethod
    def csrf_valid(session: UiSession, submitted: str) -> bool:
        return bool(submitted) and hmac.compare_digest(session.csrf_token, submitted)

    def _prune(self, now: float) -> None:
        expired = [token for token, session in self._sessions.items() if session.expires_at <= now]
        for token in expired:
            self._sessions.pop(token, None)


def same_origin(request_host: str, origin_or_referer: str) -> bool:
    if not origin_or_referer:
        return True
    try:
        source = urlparse(origin_or_referer)
        expected = urlparse(f"//{request_host}")
    except ValueError:
        return False
    return bool(source.hostname and source.hostname == expected.hostname and source.port == expected.port)


def security_headers() -> dict[str, str]:
    return {
        "Content-Security-Policy": (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        ),
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
        "X-Frame-Options": "DENY",
        "Cache-Control": "no-store",
    }
