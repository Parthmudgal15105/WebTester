from __future__ import annotations

from typing import Any

from .metasploit_risk_mapper import (
    DEFAULT_INDEX_PATH,
    run_metasploit_risk_mapper,
    search_metasploit_modules,
)


def metasploit_risk_endpoint(payload: dict[str, Any]) -> dict[str, Any]:
    url = payload.get("url")
    mode = payload.get("mode", "safe")
    return run_metasploit_risk_mapper(
        url=url,
        mode=mode,
        index_path=payload.get("metasploit_index", DEFAULT_INDEX_PATH),
        technologies=payload.get("technologies"),
        versions=payload.get("versions"),
        allow_private_targets=bool(payload.get("allow_private_targets", False)),
    )


def metasploit_modules_search_endpoint(tech: str, limit: int = 50) -> dict[str, Any]:
    return {
        "technology": tech,
        "modules": search_metasploit_modules(tech, limit=limit),
    }


def create_app():
    try:
        from flask import Flask, jsonify, request
    except ImportError as exc:
        raise RuntimeError("Flask is required to serve security_scanner.api:create_app") from exc

    app = Flask(__name__)

    @app.post("/api/security/metasploit-risk")
    def metasploit_risk():
        payload = request.get_json(silent=True) or {}
        try:
            return jsonify(metasploit_risk_endpoint(payload))
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

    @app.get("/api/security/metasploit-modules/search")
    def metasploit_modules_search():
        tech = request.args.get("tech", "")
        if not tech:
            return jsonify({"error": "tech query parameter is required"}), 400
        limit = int(request.args.get("limit", "50"))
        return jsonify(metasploit_modules_search_endpoint(tech, limit=limit))

    return app

