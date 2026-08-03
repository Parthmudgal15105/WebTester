"""
Import API endpoint definitions from common tester/developer artifacts.

Supported inputs are intentionally read-only: OpenAPI/Swagger JSON, Postman
collections, browser HAR files, and simple Burp-style raw HTTP request exports.
"""

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List
from urllib.parse import parse_qsl, urlencode, urlparse


HTTP_METHODS = {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}


@dataclass(frozen=True)
class EndpointSpec:
    method: str
    path: str
    source: str
    auth_required: bool = False
    parameters: List[str] = field(default_factory=list)
    request_body: Dict[str, Any] = field(default_factory=dict)
    tags: List[str] = field(default_factory=list)
    host: str = ""


def import_api_specs(paths: Iterable[str]) -> List[EndpointSpec]:
    endpoints = []
    for path in paths or []:
        if not path:
            continue
        file_path = Path(path)
        if not file_path.exists() or not file_path.is_file():
            continue
        endpoints.extend(_import_one(file_path))
    return _dedupe(endpoints)


def endpoint_paths(endpoints: Iterable[EndpointSpec], methods=None) -> List[str]:
    allowed = {method.upper() for method in methods} if methods else None
    paths = []
    for endpoint in endpoints or []:
        if allowed and endpoint.method.upper() not in allowed:
            continue
        paths.append(endpoint.path)
    return sorted(set(paths))


def endpoint_dicts(endpoints: Iterable[EndpointSpec]) -> List[Dict[str, Any]]:
    return [
        {
            "method": endpoint.method,
            "path": endpoint.path,
            "source": endpoint.source,
            "auth_required": endpoint.auth_required,
            "parameters": endpoint.parameters,
            "tags": endpoint.tags,
            "host": endpoint.host,
        }
        for endpoint in endpoints or []
    ]


def _import_one(path: Path) -> List[EndpointSpec]:
    text = path.read_text(encoding="utf-8", errors="replace")
    try:
        data = json.loads(text)
    except ValueError:
        return _parse_burp_export(text, str(path))

    if isinstance(data, dict) and ("openapi" in data or "swagger" in data):
        return _parse_openapi(data, str(path))
    if isinstance(data, dict) and "item" in data and "info" in data:
        return _parse_postman(data, str(path))
    if isinstance(data, dict) and "log" in data and "entries" in data.get("log", {}):
        return _parse_har(data, str(path))
    return []


def _parse_openapi(data, source):
    endpoints = []
    global_security = bool(data.get("security"))
    host = _openapi_host(data)
    for path, path_item in (data.get("paths") or {}).items():
        if not isinstance(path_item, dict):
            continue
        for method, operation in path_item.items():
            method = method.upper()
            if method not in HTTP_METHODS or not isinstance(operation, dict):
                continue
            params = []
            for param in (path_item.get("parameters") or []) + (operation.get("parameters") or []):
                if isinstance(param, dict) and param.get("name"):
                    params.append(str(param.get("name")))
            endpoints.append(
                EndpointSpec(
                    method=method,
                    path=path,
                    source=source,
                    auth_required=global_security or bool(operation.get("security")),
                    parameters=sorted(set(params)),
                    request_body=operation.get("requestBody") or {},
                    tags=[str(tag) for tag in operation.get("tags") or []],
                    host=host,
                )
            )
    return endpoints


def _parse_postman(data, source):
    endpoints = []

    def walk(items):
        for item in items or []:
            if "item" in item:
                walk(item.get("item") or [])
                continue
            request = item.get("request") or {}
            method = str(request.get("method") or "GET").upper()
            if method not in HTTP_METHODS:
                continue
            path = _postman_url_to_path(request.get("url"))
            if not path:
                continue
            auth = request.get("auth") or item.get("auth")
            endpoints.append(
                EndpointSpec(
                    method=method,
                    path=path,
                    source=source,
                    auth_required=bool(auth),
                    parameters=_postman_query_names(request.get("url")),
                    request_body=request.get("body") or {},
                    tags=[str(item.get("name") or "")],
                    host=_url_host(request.get("url")),
                )
            )

    walk(data.get("item") or [])
    return endpoints


def _parse_har(data, source):
    endpoints = []
    for entry in (data.get("log") or {}).get("entries") or []:
        request = entry.get("request") or {}
        method = str(request.get("method") or "GET").upper()
        url = request.get("url") or ""
        query_names = [item.get("name") for item in request.get("queryString") or [] if item.get("name")]
        path = _safe_url_path(url, query_names)
        if method in HTTP_METHODS:
            endpoints.append(
                EndpointSpec(
                    method=method,
                    path=path,
                    source=source,
                    auth_required=_headers_have_auth(request.get("headers") or []),
                    parameters=sorted(set(query_names)),
                    request_body=request.get("postData") or {},
                    host=(urlparse(str(url)).hostname or "").lower(),
                )
            )
    return endpoints


def _parse_burp_export(text, source):
    endpoints = []
    for match in re.finditer(r"(?m)^(GET|HEAD|OPTIONS|POST|PUT|PATCH|DELETE)\s+(\S+)\s+HTTP/\d(?:\.\d)?", text):
        method, target = match.groups()
        parsed = urlparse(target)
        path = parsed.path if parsed.scheme else target
        endpoints.append(
            EndpointSpec(
                method=method,
                path=path or "/",
                source=source,
                host=(parsed.hostname or "").lower(),
            )
        )
    return endpoints


def _postman_url_to_path(url_data):
    if isinstance(url_data, str):
        return _safe_url_path(url_data)
    if isinstance(url_data, dict):
        path_parts = url_data.get("path") or []
        if isinstance(path_parts, list) and path_parts:
            path = "/" + "/".join(str(part).strip("/") for part in path_parts if str(part))
            return _path_with_query_names(path, _postman_query_names(url_data))
        raw = url_data.get("raw")
        if raw:
            return _safe_url_path(str(raw), _postman_query_names(url_data))
    return ""


def _postman_query_names(url_data):
    names: list[str] = []
    if isinstance(url_data, str):
        names.extend(key for key, _value in parse_qsl(urlparse(url_data).query, keep_blank_values=True))
    if isinstance(url_data, dict):
        names.extend(item.get("key") for item in url_data.get("query") or [] if item.get("key"))
        raw = url_data.get("raw")
        if raw:
            names.extend(key for key, _value in parse_qsl(urlparse(str(raw)).query, keep_blank_values=True))
    return sorted({str(name) for name in names if name})


def _url_host(url_data):
    raw = url_data if isinstance(url_data, str) else (url_data or {}).get("raw")
    if not raw or "{{" in str(raw):
        return ""
    return (urlparse(str(raw)).hostname or "").lower()


def _openapi_host(data):
    for server in data.get("servers") or []:
        if isinstance(server, dict) and server.get("url") and "{" not in str(server["url"]):
            host = urlparse(str(server["url"])).hostname
            if host:
                return host.lower()
    return str(data.get("host") or "").lower().rstrip(".")


def _safe_url_path(url: str, additional_query_names=None) -> str:
    parsed = urlparse(str(url or ""))
    path = parsed.path or "/"
    path = re.sub(r"^/?:?\{\{[^}]+\}\}", "", path) or "/"
    names = [key for key, _value in parse_qsl(parsed.query, keep_blank_values=True)]
    names.extend(additional_query_names or [])
    return _path_with_query_names(path, names)


def _path_with_query_names(path: str, names) -> str:
    safe_names = sorted({str(name) for name in names or [] if name})
    if not safe_names:
        return path or "/"
    return f"{path or '/'}?{urlencode([(name, '') for name in safe_names])}"


def _headers_have_auth(headers):
    for header in headers or []:
        name = str(header.get("name") or "").lower()
        if name in {"authorization", "cookie", "x-api-key"}:
            return True
    return False


def _dedupe(endpoints):
    seen = set()
    result = []
    for endpoint in endpoints:
        key = (endpoint.method.upper(), endpoint.path)
        if key in seen:
            continue
        seen.add(key)
        result.append(endpoint)
    return result
