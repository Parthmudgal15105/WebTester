from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest


class LocalSecurityFixture:
    def __init__(self):
        self.rate_limit_hits = 0
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"

    def start(self):
        self.thread.start()
        return self

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def _handler(self):
        fixture = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                return

            def do_HEAD(self):
                self._route(include_body=False)

            def do_OPTIONS(self):
                self._route(include_body=True)

            def do_GET(self):
                self._route(include_body=True)

            def _route(self, *, include_body: bool):
                path = self.path.split("?", 1)[0]
                origin = self.headers.get("Origin", "")
                if path == "/":
                    return self._send(
                        200, "text/html", "<html><title>Fixture home</title><body>home</body></html>", include_body
                    )
                if path == "/public-json":
                    return self._json(200, {"message": "public"}, include_body)
                if path == "/secure-json":
                    return self._json(200, {"status": "ok"}, include_body, {"Cache-Control": "no-store"})
                if path == "/protected-json":
                    if not self.headers.get("Authorization"):
                        return self._json(401, {"error": "authentication required"}, include_body)
                    return self._json(200, {"id": 7, "email": "owned@example.test"}, include_body)
                if path == "/login-redirect":
                    return self._redirect("/login", include_body)
                if path == "/login":
                    return self._send(
                        200, "text/html", '<html><form><input type="password"></form>Sign in</html>', include_body
                    )
                if path == "/spa":
                    return self._send(
                        200,
                        "text/html",
                        '<html><div id="root"></div><script src="/assets/index-a.js"></script></html>',
                        include_body,
                    )
                if path == "/soft-404":
                    return self._send(
                        200,
                        "text/html",
                        "<html><title>404 Not Found</title>Page not found return home</html>",
                        include_body,
                    )
                if path == "/cors-reflected":
                    return self._json(
                        200,
                        {"message": "public"},
                        include_body,
                        {
                            "Access-Control-Allow-Origin": origin,
                            "Access-Control-Allow-Credentials": "true",
                        },
                    )
                if path == "/cors-secure":
                    return self._json(
                        200,
                        {"message": "public"},
                        include_body,
                        {
                            "Access-Control-Allow-Origin": "https://authorized.example",
                        },
                    )
                if path == "/.env":
                    return self._send(200, "text/plain", "APP_ENV=production\nDB_PASSWORD=fixture-secret", include_body)
                if path == "/.git/config":
                    return self._send(
                        200,
                        "text/html",
                        "<html><title>Not Found</title>Page not found return home</html>",
                        include_body,
                    )
                if path == "/openapi.json":
                    return self._json(200, {"openapi": "3.0.0", "paths": {"/public-json": {"get": {}}}}, include_body)
                if path == "/rate-limited":
                    fixture.rate_limit_hits += 1
                    if fixture.rate_limit_hits > 2:
                        return self._json(429, {"error": "rate limited"}, include_body, {"Retry-After": "1"})
                    return self._json(200, {"ok": True}, include_body)
                if path == "/admin":
                    return self._json(403, {"error": "forbidden"}, include_body)
                if path == "/users/1":
                    return self._json(200, {"id": 1, "email": "owned@example.test"}, include_body)
                if path == "/users/2":
                    return self._json(403, {"error": "forbidden"}, include_body)
                if path == "/oversized":
                    return self._send(200, "application/octet-stream", "x" * 8192, include_body)
                if path == "/redirect-out":
                    return self._redirect("https://outside.example/resource?token=secret", include_body)
                if path == "/redirect-private":
                    return self._redirect("http://169.254.169.254/latest/meta-data", include_body)
                if path == "/redirect-same":
                    return self._redirect("/echo-auth", include_body)
                if path == "/echo-auth":
                    return self._json(
                        200,
                        {
                            "authorization": bool(self.headers.get("Authorization")),
                            "cookie": bool(self.headers.get("Cookie")),
                        },
                        include_body,
                    )
                if path == "/cookies":
                    return self._send(
                        200,
                        "text/plain",
                        "cookie variants",
                        include_body,
                        {
                            "Set-Cookie": "session=fixture; HttpOnly; Secure; SameSite=Lax",
                        },
                    )
                return self._send(
                    200,
                    "text/html",
                    "<html><title>Not Found</title>Page not found return home</html>",
                    include_body,
                )

            def _redirect(self, location: str, include_body: bool):
                self._send(302, "text/plain", "redirect", include_body, {"Location": location})

            def _json(self, status: int, payload, include_body: bool, headers=None):
                self._send(status, "application/json", json.dumps(payload), include_body, headers)

            def _send(self, status: int, content_type: str, body: str, include_body: bool, headers=None):
                encoded = body.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(encoded)))
                for key, value in (headers or {}).items():
                    self.send_header(key, value)
                self.end_headers()
                if include_body:
                    self.wfile.write(encoded)

        return Handler


@pytest.fixture
def local_security_app():
    fixture = LocalSecurityFixture().start()
    try:
        yield fixture
    finally:
        fixture.close()
