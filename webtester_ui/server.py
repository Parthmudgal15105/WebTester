"""CLI-facing launcher for the optional WebTester UI."""

from __future__ import annotations

import os
from pathlib import Path
import sys
from typing import Any

from webtester_ui.models import UiConfigurationError, UiSettings


def run_ui(args: Any) -> int:
    try:
        settings = settings_from_args(args)
    except UiConfigurationError as exc:
        print(f"UI configuration error: {exc}", file=sys.stderr)
        return 3

    try:
        import uvicorn

        from webtester_ui.app import create_app
    except ImportError as exc:
        print(
            'The optional web dependencies are not installed. Run: pip install -e ".[web]"',
            file=sys.stderr,
        )
        print(f"Missing dependency: {exc.name or type(exc).__name__}", file=sys.stderr)
        return 3

    if settings.remote_binding:
        print("WARNING: WebTester UI is remotely reachable.", file=sys.stderr)
        print("Authentication and CSRF protection are enabled; scan credentials are never displayed.", file=sys.stderr)
        if not settings.secure_cookies:
            print(
                "WARNING: TLS is not configured; remote UI traffic and its session cookie are not encrypted. "
                "Use --ssl-certfile and --ssl-keyfile.",
                file=sys.stderr,
            )

    scheme = "https" if settings.secure_cookies else "http"
    print(f"WebTester UI data: {settings.data_dir}")
    print(f"WebTester UI listening on {scheme}://{settings.host}:{settings.port}")
    app = create_app(settings)
    uvicorn.run(
        app,
        host=settings.host,
        port=settings.port,
        access_log=False,
        server_header=False,
        ssl_certfile=settings.ssl_certfile or None,
        ssl_keyfile=settings.ssl_keyfile or None,
    )
    return 0


def settings_from_args(args: Any) -> UiSettings:
    username = str(getattr(args, "ui_username", "") or os.environ.get("WEBTESTER_UI_USERNAME", ""))
    password_env = str(getattr(args, "ui_password_env", "WEBTESTER_UI_PASSWORD"))
    password = os.environ.get(password_env, "")
    return UiSettings(
        host=str(getattr(args, "host", "127.0.0.1")),
        port=int(getattr(args, "port", 8765)),
        allow_remote_ui=bool(getattr(args, "allow_remote_ui", False)),
        data_dir=Path(str(getattr(args, "data_dir", "") or (Path.home() / ".webtester"))),
        working_dir=Path.cwd(),
        remote_username=username,
        remote_password=password,
        allowed_ui_hosts=tuple(getattr(args, "allowed_ui_host", None) or ()),
        ssl_certfile=str(getattr(args, "ssl_certfile", "") or ""),
        ssl_keyfile=str(getattr(args, "ssl_keyfile", "") or ""),
    )
