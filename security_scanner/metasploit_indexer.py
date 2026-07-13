from __future__ import annotations

import argparse
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

from .models import MetasploitModuleMetadata


MODULE_DIRS = {
    "auxiliary": "auxiliary",
    "exploits": "exploit",
    "post": "post",
}

DEFAULT_WEB_MODULE_ROOTS = (
    ("modules/auxiliary/scanner/http", "scanner"),
    ("modules/auxiliary/gather/http", "gather"),
    ("modules/exploits/unix/webapp", "exploit"),
    ("modules/exploits/multi/http", "exploit"),
    ("modules/exploits/windows/http", "exploit"),
)

TECHNOLOGY_KEYWORDS = (
    "wordpress",
    "apache",
    "nginx",
    "tomcat",
    "jenkins",
    "drupal",
    "joomla",
    "phpmyadmin",
    "git",
    "gitlab",
    "swagger",
    "openapi",
    "api",
    "struts",
    "activemq",
    "nifi",
    "ofbiz",
    "grafana",
    "spring",
    "express",
    "nest",
    "fastapi",
    "next.js",
    "nextjs",
    "react",
    "vite",
    "iis",
    "php",
    "java",
)

DANGEROUS_CAPABILITY_MARKERS = {
    "brute_force": ("bruteforce", "brute force", "authbrute", "each_user_pass"),
    "credential_handling": ("credential", "password", "private:", "store_valid_credential"),
    "payload_execution": ("payload", "meterpreter", "cmdstager", "execute_command", "generate_payload"),
    "shell_upload": ("web shell", "upload", "jsp", "php shell"),
    "post_exploitation": ("post exploitation", "dump", "loot", "hashdump"),
    "destructive": ("delete", "drop table", "write file", "overwrite"),
}

RANK_RE = re.compile(r"^\s*Rank\s*=\s*([A-Za-z0-9_:]+)", re.MULTILINE)
CHECK_RE = re.compile(r"^\s*def\s+check\b", re.MULTILINE)
CLASS_RE = re.compile(r"class\s+MetasploitModule\s*<\s*([A-Za-z0-9_:]+)")
INCLUDE_RE = re.compile(r"^\s*include\s+([A-Za-z0-9_:]+)", re.MULTILINE)
OPT_RE = re.compile(
    r"(?:Opt(?P<type>[A-Za-z0-9_]+)\.new|Opt::(?P<shortcut>[A-Za-z0-9_]+))"
    r"\(\s*['\"]?(?P<name>[A-Z0-9_]+)?['\"]?\s*,?\s*(?P<body>[^\n\)]*)\)",
    re.MULTILINE,
)


def build_metasploit_index(
    repo_path: str | Path,
    output_path: str | Path | None = None,
    module_roots: list[tuple[str, str]] | None = None,
) -> dict[str, Any]:
    repo = Path(repo_path).expanduser().resolve()
    modules_root = repo / "modules"
    if not modules_root.exists():
        raise FileNotFoundError(f"Metasploit modules directory not found: {modules_root}")

    modules = []
    selected_roots = module_roots or list(DEFAULT_WEB_MODULE_ROOTS)
    for relative_root, category in selected_roots:
        root = repo / relative_root
        if not root.exists():
            continue
        for path in sorted(root.rglob("*.rb")):
            modules.append(parse_module_file(path, repo, category))

    index = {
        "generated_at": datetime.utcnow().isoformat() + "Z",
        "source_repository": str(repo),
        "module_count": len(modules),
        "module_roots": [root for root, _ in selected_roots],
        "modules": [module.to_dict() for module in modules],
        "safety_note": ("Metadata-only index. WebTester does not execute Metasploit modules or payloads."),
    }
    if output_path:
        output = Path(output_path)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(index, indent=2), encoding="utf-8")
    return index


def parse_module_file(
    path: str | Path, repo_root: str | Path | None = None, module_type: str | None = None
) -> MetasploitModuleMetadata:
    file_path = Path(path)
    text = file_path.read_text(encoding="utf-8", errors="ignore")
    root = Path(repo_root).resolve() if repo_root else file_path.parents[2]
    module_path = _relative_path(file_path, root)
    inferred_type = module_type or _infer_module_type(module_path)
    if "modules/auxiliary/scanner/" in module_path.replace("\\", "/"):
        inferred_type = "scanner"
    category = _infer_category(module_path, text, inferred_type)

    references = _extract_references(text)
    cves = sorted(
        set(
            [ref["id"] for ref in references if ref.get("type", "").upper() == "CVE"]
            + [f"CVE-{year}-{num}" for year, num in re.findall(r"CVE[-_ ]?(\d{4})[-_ ]?(\d{4,8})", text, re.IGNORECASE)]
        )
    )
    options = _extract_default_options(text)
    services = _infer_services_ports(text, module_path, options)
    module_class = _regex_first(CLASS_RE, text)
    includes = INCLUDE_RE.findall(text)
    remote = _is_remote(module_path, text, module_class, includes)
    local = _is_local(module_path, text, module_class)
    authenticated = _is_authenticated_required(text)

    metadata = MetasploitModuleMetadata(
        module_path=module_path,
        module_type=inferred_type,
        name=_extract_string_metadata(text, "Name"),
        description=_clean_description(_extract_string_metadata(text, "Description")),
        rank=_extract_rank(text),
        references=references,
        cves=cves,
        disclosure_date=_extract_string_metadata(text, "DisclosureDate"),
        platform=_extract_platforms(text),
        architecture=_extract_architectures(text),
        targets=_extract_targets(text),
        default_options=options,
        required_services_ports=services,
        check_method=bool(CHECK_RE.search(text)),
        remote=remote,
        local=local,
        authenticated=authenticated,
        unauthenticated=not authenticated,
        module_context=_module_context(module_path, text, module_class, includes),
        category=category,
        required_options=_required_options(options),
        technology_keywords=_extract_technology_keywords(module_path, text),
        version_hints=_extract_version_hints(text),
        dangerous_capabilities=_detect_dangerous_capabilities(text),
    )
    return metadata


def parse_module_text(text: str, module_path: str = "modules/exploits/example.rb") -> MetasploitModuleMetadata:
    temp_root = Path("__metasploit_text__")
    inferred_type = _infer_module_type(module_path)
    category = _infer_category(module_path, text, inferred_type)
    references = _extract_references(text)
    cves = sorted(
        set(
            [ref["id"] for ref in references if ref.get("type", "").upper() == "CVE"]
            + [f"CVE-{year}-{num}" for year, num in re.findall(r"CVE[-_ ]?(\d{4})[-_ ]?(\d{4,8})", text, re.IGNORECASE)]
        )
    )
    options = _extract_default_options(text)
    module_class = _regex_first(CLASS_RE, text)
    includes = INCLUDE_RE.findall(text)
    authenticated = _is_authenticated_required(text)
    return MetasploitModuleMetadata(
        module_path=str(module_path),
        module_type=inferred_type,
        name=_extract_string_metadata(text, "Name"),
        description=_clean_description(_extract_string_metadata(text, "Description")),
        rank=_extract_rank(text),
        references=references,
        cves=cves,
        disclosure_date=_extract_string_metadata(text, "DisclosureDate"),
        platform=_extract_platforms(text),
        architecture=_extract_architectures(text),
        targets=_extract_targets(text),
        default_options=options,
        required_services_ports=_infer_services_ports(text, module_path, options),
        check_method=bool(CHECK_RE.search(text)),
        remote=_is_remote(module_path, text, module_class, includes),
        local=_is_local(module_path, text, module_class),
        authenticated=authenticated,
        unauthenticated=not authenticated,
        module_context=_module_context(module_path, text, module_class, includes),
        category=category,
        required_options=_required_options(options),
        technology_keywords=_extract_technology_keywords(module_path, text),
        version_hints=_extract_version_hints(text),
        dangerous_capabilities=_detect_dangerous_capabilities(text),
    )


def load_index(path: str | Path | None) -> list[dict[str, Any]]:
    if not path:
        return []
    index_path = Path(path)
    if not index_path.exists():
        return []
    data = json.loads(index_path.read_text(encoding="utf-8"))
    if isinstance(data, list):
        return data
    return data.get("modules", [])


def _relative_path(path: Path, root: Path) -> str:
    try:
        return str(path.resolve().relative_to(root)).replace("\\", "/")
    except ValueError:
        return str(path).replace("\\", "/")


def _infer_module_type(module_path: str) -> str:
    normalized = module_path.replace("\\", "/")
    if "/auxiliary/scanner/" in normalized or normalized.startswith("modules/auxiliary/scanner/"):
        return "scanner"
    for directory, module_type in MODULE_DIRS.items():
        marker = f"/{directory}/"
        if marker in normalized or normalized.startswith(f"modules/{directory}/"):
            return module_type
    return "unknown"


def _infer_category(module_path: str, text: str, module_type: str) -> str:
    normalized = module_path.replace("\\", "/").lower()
    if "/auxiliary/scanner/" in normalized or normalized.startswith("modules/auxiliary/scanner/"):
        return "scanner"
    if "/auxiliary/gather/" in normalized or normalized.startswith("modules/auxiliary/gather/"):
        return "gather"
    if "/exploits/" in normalized or normalized.startswith("modules/exploits/"):
        return "exploit"
    if "/post/" in normalized or normalized.startswith("modules/post/"):
        return "post"
    if "/payloads/" in normalized or normalized.startswith("modules/payloads/"):
        return "payload"
    if "msf::auxiliary::scanner" in text.lower():
        return "scanner"
    return module_type or "unknown"


def _extract_rank(text: str) -> str:
    match = RANK_RE.search(text)
    if not match:
        return _extract_string_metadata(text, "Rank")
    return match.group(1).replace("Ranking", "")


def _extract_string_metadata(text: str, key: str) -> str:
    patterns = [
        rf"['\"]{re.escape(key)}['\"]\s*=>\s*%q\{{(?P<value>.*?)\}}",
        rf"['\"]{re.escape(key)}['\"]\s*=>\s*%Q\{{(?P<value>.*?)\}}",
        rf"['\"]{re.escape(key)}['\"]\s*=>\s*['\"](?P<value>.*?)['\"]",
    ]
    for pattern in patterns:
        match = re.search(pattern, text, re.DOTALL)
        if match:
            return match.group("value").strip()
    return ""


def _clean_description(value: str) -> str:
    return re.sub(r"\s+", " ", value or "").strip()


def _extract_references(text: str) -> list[dict[str, str]]:
    references = []
    block = _extract_metadata_block(text, "References")
    for ref_type, ref_id in re.findall(r"\[\s*['\"]([^'\"]+)['\"]\s*,\s*['\"]([^'\"]+)['\"]\s*\]", block):
        normalized_type = ref_type.upper()
        normalized_id = ref_id
        if normalized_type == "CVE" and not normalized_id.upper().startswith("CVE-"):
            normalized_id = f"CVE-{normalized_id}"
        references.append({"type": normalized_type, "id": normalized_id})
    return references


def _extract_metadata_block(text: str, key: str) -> str:
    marker = re.search(rf"['\"]{re.escape(key)}['\"]\s*=>\s*(?P<open>[\[\{{])", text)
    if not marker:
        return ""
    opener = marker.group("open")
    closer = "]" if opener == "[" else "}"
    start = marker.start("open")
    depth = 0
    for index in range(start, len(text)):
        char = text[index]
        if char == opener:
            depth += 1
        elif char == closer:
            depth -= 1
            if depth == 0:
                return text[start : index + 1]
    return text[start : start + 4000]


def _extract_platforms(text: str) -> list[str]:
    values = set()
    for block in re.findall(r"['\"]Platform['\"]\s*=>\s*(\[[^\]]+\]|%w\{[^}]+\}|[A-Z_]+)", text):
        values.update(_tokens_from_ruby_value(block))
    for direct in re.findall(r"Platform\s*=>\s*(%w\{[^}]+\}|\[[^\]]+\])", text):
        values.update(_tokens_from_ruby_value(direct))
    return sorted(values)


def _extract_architectures(text: str) -> list[str]:
    values = set()
    for block in re.findall(r"['\"]Arch['\"]\s*=>\s*(\[[^\]]+\]|%w\{[^}]+\}|[A-Z_]+)", text):
        values.update(_tokens_from_ruby_value(block))
    values.update(re.findall(r"\bARCH_[A-Z0-9_]+\b", text))
    return sorted(values)


def _tokens_from_ruby_value(value: str) -> list[str]:
    if not value:
        return []
    percent = re.search(r"%w\{([^}]+)\}", value)
    if percent:
        return [part.strip() for part in percent.group(1).split() if part.strip()]
    quoted = re.findall(r"['\"]([^'\"]+)['\"]", value)
    constants = re.findall(r"\b(?:ARCH|Msf::Module::Platform)::?[A-Z0-9_]+\b|\bARCH_[A-Z0-9_]+\b", value)
    bare = []
    if not quoted and not constants:
        bare = [value.strip()]
    return [*quoted, *constants, *bare]


def _extract_targets(text: str) -> list[str]:
    block = _extract_metadata_block(text, "Targets")
    targets = []
    for match in re.finditer(r"\[\s*['\"]([^'\"]+)['\"]\s*,", block):
        targets.append(match.group(1))
    return sorted(set(targets))


def _extract_default_options(text: str) -> dict[str, Any]:
    options: dict[str, Any] = {}
    for match in OPT_RE.finditer(text):
        shortcut = match.group("shortcut")
        opt_name = match.group("name") or shortcut
        if not opt_name:
            continue
        body = match.group("body") or ""
        if shortcut == "RPORT":
            port_match = re.search(r"\b(\d{1,5})\b", body or (match.group("name") or ""))
            options["RPORT"] = {
                "required": True,
                "default": int(port_match.group(1)) if port_match else None,
                "type": "Port",
            }
            continue
        array_match = re.search(
            r"\[\s*(true|false)\s*,\s*['\"]([^'\"]*)['\"]\s*(?:,\s*([^,\]]+))?", body, re.IGNORECASE
        )
        default = None
        required = None
        if array_match:
            required = array_match.group(1).lower() == "true"
            default = _clean_default(array_match.group(3))
        options[opt_name] = {
            "required": required,
            "default": default,
            "type": match.group("type") or shortcut or "Option",
        }
    return options


def _required_options(options: dict[str, Any]) -> list[str]:
    required = []
    for name, option in (options or {}).items():
        if isinstance(option, dict) and option.get("required") is True:
            required.append(name)
    return sorted(required)


def _extract_technology_keywords(module_path: str, text: str) -> list[str]:
    haystack = " ".join(
        [
            module_path.replace("_", " ").replace("-", " "),
            _extract_string_metadata(text, "Name"),
            _extract_string_metadata(text, "Description"),
            " ".join(INCLUDE_RE.findall(text)),
        ]
    ).lower()

    found = set()
    for keyword in TECHNOLOGY_KEYWORDS:
        normalized = keyword.lower()
        if normalized in haystack:
            found.add(keyword)

    if "wp-" in haystack or "wordpress" in haystack:
        found.add("wordpress")
    if "openapi" in haystack or "swagger" in haystack:
        found.update({"api", "openapi", "swagger"})
    if "apache struts" in haystack:
        found.update({"apache", "struts", "java"})
    if "php my admin" in haystack:
        found.add("phpmyadmin")
    return sorted(found)


def _extract_version_hints(text: str) -> list[str]:
    versions = set(re.findall(r"\b\d+\.\d+(?:\.\d+){0,2}\b", text or ""))
    for year, number in re.findall(r"CVE[-_ ]?(\d{4})[-_ ]?(\d{4,8})", text or "", re.IGNORECASE):
        versions.add(f"CVE-{year}-{number}")
    return sorted(versions)


def _detect_dangerous_capabilities(text: str) -> list[str]:
    lowered = (text or "").lower()
    return sorted(
        [
            capability
            for capability, markers in DANGEROUS_CAPABILITY_MARKERS.items()
            if any(marker in lowered for marker in markers)
        ]
    )


def _clean_default(value: str | None) -> Any:
    if value is None:
        return None
    value = value.strip()
    if value in {"nil", "None"}:
        return None
    if value.lower() in {"true", "false"}:
        return value.lower() == "true"
    quoted = re.match(r"['\"](.*?)['\"]", value)
    if quoted:
        return quoted.group(1)
    number = re.match(r"\d+$", value)
    if number:
        return int(value)
    return value.rstrip(" ]")


def _infer_services_ports(text: str, module_path: str, options: dict[str, Any]) -> list[str]:
    services = set()
    normalized = f"{module_path}\n{text}".lower()
    service_markers = {
        "http": ["httpclient", "/http/", "targeturi"],
        "smb": ["smbclient", "/smb/", "smbuser"],
        "ssh": ["/ssh/", "sshclient"],
        "ftp": ["/ftp/", "ftpclient"],
        "mssql": ["/mssql/", "mssql"],
        "mysql": ["/mysql/", "mysql"],
        "postgres": ["/postgres/", "postgres"],
        "rdp": ["/rdp/", "rdp"],
        "snmp": ["/snmp/", "snmp"],
    }
    for service, markers in service_markers.items():
        if any(marker in normalized for marker in markers):
            services.add(service)
    rport = options.get("RPORT", {}).get("default") if isinstance(options.get("RPORT"), dict) else None
    if rport:
        for service in list(services) or ["tcp"]:
            services.add(f"{service}:{rport}")
    return sorted(services)


def _is_remote(module_path: str, text: str, module_class: str, includes: list[str]) -> bool:
    haystack = " ".join([module_path, text[:2000], module_class or "", " ".join(includes)]).lower()
    return "remote" in haystack or "/scanner/" in module_path.replace("\\", "/")


def _is_local(module_path: str, text: str, module_class: str) -> bool:
    haystack = " ".join([module_path, text[:2000], module_class or ""]).lower()
    return "local" in haystack or "/post/" in module_path.replace("\\", "/")


def _is_authenticated_required(text: str) -> bool:
    lowered = text.lower()
    auth_markers = [
        "httpusername",
        "httppassword",
        "smbuser",
        "smbpass",
        "username",
        "password",
        "credential",
        "authenticated",
        "requires authentication",
        "valid credentials",
    ]
    unauth_markers = ["unauthenticated", "without authentication", "auth bypass"]
    if any(marker in lowered for marker in unauth_markers):
        return False
    return any(marker in lowered for marker in auth_markers)


def _module_context(module_path: str, text: str, module_class: str, includes: list[str]) -> list[str]:
    context = set()
    if module_class:
        context.add(module_class)
    context.update(includes)
    normalized = module_path.replace("\\", "/")
    parts = normalized.split("/")
    if "modules" in parts:
        context.update(parts[parts.index("modules") + 1 : -1])
    return sorted(context)


def _regex_first(pattern: re.Pattern[str], text: str) -> str:
    match = pattern.search(text)
    return match.group(1) if match else ""


def main() -> None:
    parser = argparse.ArgumentParser(description="Build a metadata-only Metasploit module index.")
    parser.add_argument("repo_path", help="Local metasploit-framework clone path")
    parser.add_argument(
        "--output",
        default="security_knowledge/metasploit_modules_index.json",
        help="Output JSON path",
    )
    args = parser.parse_args()
    index = build_metasploit_index(args.repo_path, args.output)
    print(f"Indexed {index['module_count']} Metasploit modules into {args.output}")


if __name__ == "__main__":
    main()
