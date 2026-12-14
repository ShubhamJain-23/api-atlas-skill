#!/usr/bin/env python3
"""Multi-source REST API discovery engine for API Atlas.

Trust order:
1. Route definitions in source code (Express/Fastify/NestJS/Next.js, FastAPI/Flask/Django, Spring, Go)
2. OpenAPI 3.x / Swagger 2.0 files (.json, .yaml, .yml)
3. Postman collections (*.postman_collection.json)
4. HAR files (*.har) and HTTP access logs (*.log)
"""

from __future__ import annotations

import argparse
import datetime
import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from _common import (  # noqa: E402
    VALID_METHODS,
    compute_hierarchy,
    endpoint_sort_key,
    is_secret_file,
    is_static_asset_path,
    make_api_id,
    normalize_concrete_traffic_path,
    normalize_path,
    parse_yaml_lite,
    redact_obj,
    redact_secrets,
    should_skip_dir,
    stable_hash,
    structural_path_key,
)

SOURCE_RANK = {"code": 1, "openapi": 2, "postman": 3, "har": 4, "log": 5}

AUTH_KEYWORDS_ROLE = (
    "requirerole",
    "require_role",
    "hasrole",
    "has_role",
    "preauthorize",
    "roles(",
    "roles_required",
    "isadmin",
    "is_admin",
    "isadminuser",
    "admin_required",
    "requireadmin",
    "rbac",
    "checkpermission",
    "secured(",
    "rolesallowed",
)

AUTH_KEYWORDS_TOKEN = (
    "requireauth",
    "require_auth",
    "authenticate",
    "authmiddleware",
    "auth_middleware",
    "verifytoken",
    "verify_token",
    "verifyjwt",
    "jwt",
    "bearer",
    "httpbearer",
    "oauth2",
    "get_current_user",
    "current_user",
    "login_required",
    "isauthenticated",
    "useguards",
    "authguard",
    "protect",
    "apikey",
    "api_key",
    "security(",
)


def _iter_project_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for dirpath, dirnames, filenames in __import__("os").walk(root):
        dirnames[:] = sorted([d for d in dirnames if not should_skip_dir(d)])
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            if is_secret_file(p):
                continue
            files.append(p)
    return files


def _read_text_safe(path: Path, max_bytes: int = 2_000_000) -> str | None:
    try:
        if path.stat().st_size > max_bytes:
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _rel_pos(root: Path, path: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def _detect_auth_from_snippet(snippet: str, default_auth: str = "unknown") -> str:
    low = snippet.lower()
    if any(k in low for k in AUTH_KEYWORDS_ROLE):
        return "role"
    if any(k in low for k in AUTH_KEYWORDS_TOKEN):
        return "token"
    if "allowany" in low or "public" in low or "noauth" in low:
        return "none"
    return default_auth


def _extract_roles_from_snippet(snippet: str) -> list[str]:
    roles: list[str] = []
    patterns = [
        r"(?:requireRole|require_role|roles_required|rolesAllowed|RolesAllowed|Secured)\s*\(([^)]+)\)",
        r"@Roles\s*\(([^)]+)\)",
        r"(?:hasRole|hasAnyRole|hasAuthority|hasAnyAuthority)\s*\(([^)]+)\)",
    ]
    for pat in patterns:
        for m in re.finditer(pat, snippet, re.IGNORECASE):
            for qm in re.finditer(r"['\"]([^'\"]+)['\"]", m.group(1)):
                val = qm.group(1).strip()
                if val and val not in roles:
                    roles.append(val)
    low = snippet.lower()
    if not roles and any(k in low for k in ("isadmin", "is_admin", "isadminuser", "admin_required", "requireadmin")):
        roles.append("admin")
    return roles


def _format_access_level(auth: str, roles: list[str] | None = None) -> str:
    if auth == "none":
        return "Public"
    if auth == "token":
        return "Authenticated"
    if auth == "role":
        clean_roles = [r for r in (roles or []) if r]
        return f"Role-Restricted ({', '.join(clean_roles)})" if clean_roles else "Role-Restricted"
    return "Unknown"


def _strip_js_comments(text: str) -> str:
    # Preserve line count for accurate line numbers
    def repl_block(m: re.Match[str]) -> str:
        return "\n" * m.group(0).count("\n")

    out = re.sub(r"/\*[\s\S]*?\*/", repl_block, text)
    out = re.sub(r"(^|[^\S\r\n])//[^\n]*", r"\1", out)
    return out


def _line_of_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _extract_balanced_call(text: str, open_paren_idx: int) -> tuple[str, int]:
    """Return content inside (...) starting at open_paren_idx and end index."""
    depth = 0
    in_s = False
    in_d = False
    in_t = False
    i = open_paren_idx
    while i < len(text):
        ch = text[i]
        prev = text[i - 1] if i > 0 else ""
        if ch == "'" and not in_d and not in_t and prev != "\\":
            in_s = not in_s
        elif ch == '"' and not in_s and not in_t and prev != "\\":
            in_d = not in_d
        elif ch == "`" and not in_s and not in_d and prev != "\\":
            in_t = not in_t
        elif not in_s and not in_d and not in_t:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return text[open_paren_idx + 1 : i], i + 1
        i += 1
    return text[open_paren_idx + 1 :], len(text)


def _extract_handler_slice(text: str, start_idx: int, max_chars: int = 800) -> str:
    chunk = text[start_idx : start_idx + max_chars]
    return re.sub(r"\s+", " ", chunk).strip()


def _infer_js_success_code(method: str, snippet: str) -> int:
    m = re.search(r"status\s*\(\s*(\d{3})\s*\)", snippet)
    if m:
        return int(m.group(1))
    if method == "POST":
        return 201
    return 200


def _infer_js_params_and_body(path: str, snippet: str, method: str) -> tuple[list[dict[str, Any]], dict[str, Any] | None, bool]:
    params: list[dict[str, Any]] = []
    for pname in re.findall(r"\{([A-Za-z0-9_]+)\}", path):
        params.append({"name": pname, "in": "path", "required": True, "type": "string"})
    for qname in re.findall(r"req\.query\.([A-Za-z0-9_]+)", snippet):
        if not any(p["name"] == qname and p["in"] == "query" for p in params):
            params.append({"name": qname, "in": "query", "required": False, "type": "string"})

    body_fields: dict[str, Any] = {}
    # const { email, name } = req.body
    for destruct in re.findall(r"(?:const|let|var)\s*\{([^}]+)\}\s*=\s*req\.body", snippet):
        for field in destruct.split(","):
            fname = field.split(":")[0].split("=")[0].strip()
            if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", fname):
                body_fields[fname] = _guess_example_value(fname)
    for bname in re.findall(r"req\.body\.([A-Za-z0-9_]+)", snippet):
        if bname not in body_fields:
            body_fields[bname] = _guess_example_value(bname)

    has_input = method in ("POST", "PUT", "PATCH") or bool(body_fields) or any(p["in"] == "query" for p in params)
    req_example = body_fields if body_fields else ({"sample": "value"} if method in ("POST", "PUT", "PATCH") else None)
    return params, req_example, has_input


def _guess_example_value(field_name: str, field_type: str = "string") -> Any:
    low = field_name.lower()
    if "email" in low:
        return "user@example.com"
    if "password" in low or "passwd" in low:
        return "<FROM_ENV_PASSWORD>"
    if "token" in low or "secret" in low or "key" in low:
        return "<FROM_ENV_TOKEN>"
    if low in ("id", "user_id", "userid", "order_id", "item_id") or low.endswith("_id"):
        return "1"
    if any(k in low for k in ("count", "qty", "quantity", "age", "limit", "page", "amount", "price")):
        return 1
    if any(k in low for k in ("active", "enabled", "verified", "admin")):
        return True
    if field_type in ("integer", "int"):
        return 1
    if field_type in ("number", "float"):
        return 1.0
    if field_type in ("boolean", "bool"):
        return True
    if field_type == "array":
        return []
    if field_type == "object":
        return {}
    return f"example_{field_name}"


# ---------------------------------------------------------------------------
# Tier 1: Source Code Discovery (JS/TS, Python, Java/Kotlin, Go)
# ---------------------------------------------------------------------------

def _resolve_js_import(importer: Path, import_spec: str, js_files_set: set[Path]) -> Path | None:
    if not import_spec.startswith("."):
        return None
    base = (importer.parent / import_spec).resolve()
    candidates = [
        base,
        Path(str(base) + ".js"),
        Path(str(base) + ".ts"),
        Path(str(base) + ".mjs"),
        Path(str(base) + ".cjs"),
        base / "index.js",
        base / "index.ts",
    ]
    for cand in candidates:
        if cand in js_files_set:
            return cand
    return None


def _discover_js_ts(root: Path, files: list[Path]) -> list[dict[str, Any]]:
    js_exts = {".js", ".mjs", ".cjs", ".ts", ".tsx"}
    js_files = [f.resolve() for f in files if f.suffix.lower() in js_exts]
    if not js_files:
        return []
    js_set = set(js_files)

    # Pass 1: parse imports, router mounts, Next.js API routes, NestJS controllers, Express/Fastify routes
    file_texts: dict[Path, str] = {}
    imports_map: dict[Path, dict[str, Path]] = {}
    file_mounts: dict[Path, list[tuple[str, Path, str]]] = {}  # parent_file -> [(prefix, child_file, auth_clue)]
    local_var_mounts: dict[Path, list[tuple[str, str, str]]] = {}  # file -> [(var_name, prefix, auth)]
    raw_routes: list[dict[str, Any]] = []

    for fpath in js_files:
        raw = _read_text_safe(fpath)
        if raw is None:
            continue
        cleaned = _strip_js_comments(raw)
        file_texts[fpath] = cleaned
        rel = _rel_pos(root, fpath)

        # Next.js App Router: .../app/api/.../route.{ts,js}
        if re.search(r"(^|/)app/.*/route\.(ts|tsx|js|mjs)$", rel) or re.search(r"(^|/)app/api/route\.(ts|tsx|js|mjs)$", rel):
            route_sub = re.sub(r"^.*?/app/", "/", "/" + rel)
            route_sub = re.sub(r"/route\.(ts|tsx|js|mjs)$", "", route_sub) or "/"
            for m in re.finditer(r"export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b", cleaned):
                method = m.group(1)
                ln = _line_of_offset(cleaned, m.start())
                snippet = _extract_handler_slice(cleaned, m.start())
                npath = normalize_path(route_sub)
                params, req_ex, has_inp = _infer_js_params_and_body(npath, snippet, method)
                raw_routes.append({
                    "file": fpath,
                    "rel": rel,
                    "line": ln,
                    "var": "__direct__",
                    "method": method,
                    "path": npath,
                    "auth": _detect_auth_from_snippet(snippet),
                    "params": params,
                    "request_example": req_ex,
                    "has_input": has_inp,
                    "expected_code": _infer_js_success_code(method, snippet),
                    "expected_invalid_code": 400,
                    "snippet": snippet,
                    "framework": "nextjs",
                })
            continue

        # Imports / requires
        f_imports: dict[str, Path] = {}
        for m in re.finditer(r"(?:const|let|var)\s+(?:\{\s*([A-Za-z0-9_]+)\s*\}|([A-Za-z0-9_]+))\s*=\s*require\s*\(\s*['\"]([^'\"]+)['\"]\s*\)", cleaned):
            vname = m.group(1) or m.group(2)
            target = _resolve_js_import(fpath, m.group(3), js_set)
            if target:
                f_imports[vname] = target
        for m in re.finditer(r"import\s+(?:(?:\*\s+as\s+)?([A-Za-z0-9_]+)|\{\s*([A-Za-z0-9_]+)(?:\s+as\s+([A-Za-z0-9_]+))?\s*\})\s+from\s+['\"]([^'\"]+)['\"]", cleaned):
            vname = m.group(3) or m.group(1) or m.group(2)
            target = _resolve_js_import(fpath, m.group(4), js_set)
            if target:
                f_imports[vname] = target
        imports_map[fpath] = f_imports

        # Global auth middleware on router: router.use(authMiddleware)
        global_file_auth = "unknown"
        for m in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\.use\s*\(", cleaned):
            call_args, _ = _extract_balanced_call(cleaned, m.end() - 1)
            if not re.match(r"^\s*['\"]", call_args):
                detected = _detect_auth_from_snippet(call_args, "unknown")
                if detected != "unknown":
                    global_file_auth = detected

        # Mounts: app.use('/prefix', [mw,] childRouter) or fastify.register(child, { prefix: '/prefix' })
        mounts: list[tuple[str, Path, str]] = []
        v_mounts: list[tuple[str, str, str]] = []
        for m in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\.use\s*\(", cleaned):
            call_args, _ = _extract_balanced_call(cleaned, m.end() - 1)
            pm = re.match(r"^\s*['\"]([^'\"]+)['\"]\s*,(.*)$", call_args, re.DOTALL)
            if pm:
                prefix = pm.group(1)
                rest = pm.group(2)
                mount_auth = _detect_auth_from_snippet(rest, global_file_auth)
                for ident in re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\b", rest):
                    if ident in f_imports:
                        mounts.append((prefix, f_imports[ident], mount_auth))
                    elif ident not in ("req", "res", "next") and not ident.lower().endswith("middleware"):
                        v_mounts.append((ident, prefix, mount_auth))
        for m in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\.register\s*\(", cleaned):
            call_args, _ = _extract_balanced_call(cleaned, m.end() - 1)
            rm = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*,\s*\{([^}]*)\}", call_args, re.DOTALL)
            if rm and rm.group(1) in f_imports:
                pr = re.search(r"prefix\s*:\s*['\"]([^'\"]+)['\"]", rm.group(2))
                prefix = pr.group(1) if pr else "/"
                mounts.append((prefix, f_imports[rm.group(1)], global_file_auth))
        file_mounts[fpath] = mounts
        local_var_mounts[fpath] = v_mounts

        # NestJS Controllers
        ctrl_match = re.search(r"@Controller\s*\(\s*(?:['\"]([^'\"]*)['\"]|\{\s*path\s*:\s*['\"]([^'\"]*)['\"])?\s*\)", cleaned)
        if ctrl_match:
            ctrl_prefix = "/" + (ctrl_match.group(1) or ctrl_match.group(2) or "").strip("/")
            ctrl_auth = _detect_auth_from_snippet(cleaned[: ctrl_match.end() + 200], global_file_auth)
            for mm in re.finditer(r"@(Get|Post|Put|Patch|Delete|Head|Options)\s*\(\s*(?:['\"]([^'\"]*)['\"])?\s*\)", cleaned):
                method = mm.group(1).upper()
                subp = mm.group(2) or ""
                ln = _line_of_offset(cleaned, mm.start())
                tail_slice = cleaned[mm.start() : mm.start() + 700]
                next_ep = re.search(r"\n\s*@(?:Get|Post|Put|Patch|Delete|Head|Options)\b", tail_slice[1:])
                if next_ep:
                    tail_slice = tail_slice[: next_ep.start() + 1]
                snippet = re.sub(r"\s+", " ", tail_slice).strip()
                npath = normalize_path(subp, ctrl_prefix)
                params, req_ex, has_inp = _infer_js_params_and_body(npath, snippet, method)
                raw_routes.append({
                    "file": fpath,
                    "rel": rel,
                    "line": ln,
                    "var": "__direct__",
                    "method": method,
                    "path": npath,
                    "auth": _detect_auth_from_snippet(snippet, ctrl_auth),
                    "params": params,
                    "request_example": req_ex,
                    "has_input": has_inp,
                    "expected_code": 201 if method == "POST" else 200,
                    "expected_invalid_code": 400,
                    "snippet": snippet,
                    "framework": "nestjs",
                })

        # Express / Fastify / Hono standard routes: target.get('/path', ...)
        route_pat = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\.(get|post|put|patch|delete|head|options)\s*\(")
        for m in route_pat.finditer(cleaned):
            var_name = m.group(1)
            method = m.group(2).upper()
            # Ignore map.get(), headers.get(), axios.get(), etc.
            if var_name.lower() in {"axios", "http", "https", "fetch", "map", "set", "cache", "store", "redis", "db", "req", "request", "headers", "searchparams", "urlsearchparams", "config", "env", "process", "supertest"}:
                continue
            call_args, end_idx = _extract_balanced_call(cleaned, m.end() - 1)
            pm = re.match(r"^\s*(['\"`])([^'\"`]*)\1\s*(?:,|$)", call_args)
            if not pm:
                continue
            raw_p = pm.group(2)
            # Filter out chained calls on client objects like client.get('/url') if response-like? Only keep server paths starting with '/'
            if not raw_p.startswith("/"):
                continue
            ln = _line_of_offset(cleaned, m.start())
            snippet = re.sub(r"\s+", " ", call_args).strip()[:900]
            npath = normalize_path(raw_p)
            params, req_ex, has_inp = _infer_js_params_and_body(npath, call_args, method)
            raw_routes.append({
                "file": fpath,
                "rel": rel,
                "line": ln,
                "var": var_name,
                "method": method,
                "path": npath,
                "auth": _detect_auth_from_snippet(call_args, global_file_auth),
                "params": params,
                "request_example": req_ex,
                "has_input": has_inp,
                "expected_code": _infer_js_success_code(method, call_args),
                "expected_invalid_code": 400,
                "snippet": snippet,
                "framework": "express",
            })

        # Chained router.route('/path').get(...).post(...)
        for m in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\.route\s*\(\s*['\"]([^'\"]+)['\"]\s*\)", cleaned):
            var_name = m.group(1)
            base_p = m.group(2)
            tail_chunk = cleaned[m.end() : m.end() + 1200]
            stmt = tail_chunk.split(";", 1)[0]
            for cm in re.finditer(r"\.(get|post|put|patch|delete|head|options)\s*\(", stmt):
                method = cm.group(1).upper()
                c_args, _ = _extract_balanced_call(stmt, cm.end() - 1)
                ln = _line_of_offset(cleaned, m.end() + cm.start())
                snippet = re.sub(r"\s+", " ", c_args).strip()[:700]
                npath = normalize_path(base_p)
                params, req_ex, has_inp = _infer_js_params_and_body(npath, c_args, method)
                raw_routes.append({
                    "file": fpath,
                    "rel": rel,
                    "line": ln,
                    "var": var_name,
                    "method": method,
                    "path": npath,
                    "auth": _detect_auth_from_snippet(c_args, global_file_auth),
                    "params": params,
                    "request_example": req_ex,
                    "has_input": has_inp,
                    "expected_code": _infer_js_success_code(method, c_args),
                    "expected_invalid_code": 400,
                    "snippet": snippet,
                    "framework": "express",
                })

        # Fastify fastify.route({ method: 'GET', url: '/...', handler })
        for m in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\.route\s*\(\s*\{", cleaned):
            var_name = m.group(1)
            call_args, _ = _extract_balanced_call(cleaned, m.end() - 2)
            mm = re.search(r"method\s*:\s*['\"]([A-Za-z]+)['\"]", call_args)
            um = re.search(r"url\s*:\s*['\"]([^'\"]+)['\"]", call_args)
            if mm and um and mm.group(1).upper() in VALID_METHODS:
                method = mm.group(1).upper()
                ln = _line_of_offset(cleaned, m.start())
                npath = normalize_path(um.group(1))
                params, req_ex, has_inp = _infer_js_params_and_body(npath, call_args, method)
                raw_routes.append({
                    "file": fpath,
                    "rel": rel,
                    "line": ln,
                    "var": var_name,
                    "method": method,
                    "path": npath,
                    "auth": _detect_auth_from_snippet(call_args, global_file_auth),
                    "params": params,
                    "request_example": req_ex,
                    "has_input": has_inp,
                    "expected_code": _infer_js_success_code(method, call_args),
                    "expected_invalid_code": 400,
                    "snippet": _extract_handler_slice(call_args, 0),
                    "framework": "fastify",
                })

    # Compute full prefix chains for mounted files (handles multi-level nesting!)
    file_prefixes: dict[Path, list[tuple[str, str]]] = {}

    def walk_mounts(curr: Path, prefix: str, inherited_auth: str, seen: set[Path]) -> None:
        if curr in seen:
            return
        seen = seen | {curr}
        for sub_pref, child, mount_auth in file_mounts.get(curr, []):
            combined = normalize_path(sub_pref, prefix)
            eff_auth = mount_auth if mount_auth != "unknown" else inherited_auth
            file_prefixes.setdefault(child, []).append((combined, eff_auth))
            walk_mounts(child, combined, eff_auth, seen)

    mounted_children = {child for mounts in file_mounts.values() for _, child, _ in mounts}
    for fpath in js_files:
        if fpath not in mounted_children:
            walk_mounts(fpath, "", "unknown", set())
    # Fallback for cycles or standalone mount roots
    for fpath in js_files:
        if fpath in mounted_children and fpath not in file_prefixes:
            walk_mounts(fpath, "", "unknown", set())

    out: list[dict[str, Any]] = []
    for r in raw_routes:
        fpath = r["file"]
        # Check same-file router mount prefix like app.use('/users', usersRouter)
        local_prefixes = [("", "unknown")]
        if r["var"] != "__direct__":
            matches = [(p, a) for v, p, a in local_var_mounts.get(fpath, []) if v == r["var"]]
            if matches:
                local_prefixes = matches

        outer_prefixes = file_prefixes.get(fpath, [("", "unknown")]) if r["var"] != "__direct__" else [("", "unknown")]
        for outer_p, outer_auth in outer_prefixes:
            for local_p, local_auth in local_prefixes:
                combined_pref = normalize_path(local_p, outer_p) if (outer_p or local_p) else ""
                full_path = normalize_path(r["path"], combined_pref)
                eff_auth = r["auth"]
                if eff_auth == "unknown":
                    eff_auth = local_auth if local_auth != "unknown" else outer_auth
                params = list(r["params"])
                for pname in re.findall(r"\{([A-Za-z0-9_]+)\}", full_path):
                    if not any(p["name"] == pname and p["in"] == "path" for p in params):
                        params.insert(0, {"name": pname, "in": "path", "required": True, "type": "string"})
                out.append({
                    "method": r["method"],
                    "path": full_path,
                    "auth": eff_auth,
                    "access_roles": _extract_roles_from_snippet(r["snippet"]),
                    "source": f"{r['rel']}:{r['line']}",
                    "source_type": "code",
                    "framework": r["framework"],
                    "params": params,
                    "request_example": r["request_example"],
                    "has_input": r["has_input"] or any(p["in"] == "path" for p in params),
                    "expected_code": r["expected_code"],
                    "expected_invalid_code": r["expected_invalid_code"],
                    "handler_hash": stable_hash(r["snippet"]),
                    "summary": "",
                    "owner": "",
                })
    return out


def _strip_py_comments(text: str) -> str:
    # Keep line structure intact while stripping # outside strings
    lines: list[str] = []
    for line in text.splitlines():
        in_s = False
        in_d = False
        cut = len(line)
        for i, ch in enumerate(line):
            prev = line[i - 1] if i > 0 else ""
            if ch == "'" and not in_d and prev != "\\":
                in_s = not in_s
            elif ch == '"' and not in_s and prev != "\\":
                in_d = not in_d
            elif ch == "#" and not in_s and not in_d:
                cut = i
                break
        lines.append(line[:cut])
    return "\n".join(lines)


def _discover_python(root: Path, files: list[Path]) -> list[dict[str, Any]]:
    py_files = [f.resolve() for f in files if f.suffix.lower() == ".py"]
    if not py_files:
        return []

    py_texts: dict[Path, str] = {}
    module_to_file: dict[str, Path] = {}
    for pf in py_files:
        rel = _rel_pos(root, pf)
        mod = rel[:-3].replace("/", ".")
        if mod.endswith(".__init__"):
            mod = mod[:-9]
        module_to_file[mod] = pf
        # Also allow suffix match without src/ or app/
        parts = mod.split(".")
        for i in range(1, len(parts)):
            module_to_file.setdefault(".".join(parts[i:]), pf)

    # Track FastAPI routers / Flask blueprints and include_router / register_blueprint mounts
    router_defs: dict[tuple[Path, str], tuple[str, str]] = {}  # (file, var) -> (prefix, auth)
    imports: dict[Path, dict[str, tuple[Path, str]]] = {}  # file -> {alias: (target_file, orig_sym)}
    mounts: dict[Path, list[tuple[str, Path, str, str]]] = {}  # parent -> [(prefix, target_file, target_var, auth)]
    raw_routes: list[dict[str, Any]] = []

    for pf in py_files:
        raw = _read_text_safe(pf)
        if raw is None:
            continue
        cleaned = _strip_py_comments(raw)
        py_texts[pf] = cleaned
        rel = _rel_pos(root, pf)

        # Parse `from pkg.mod import sym as alias`
        f_imp: dict[str, tuple[Path, str]] = {}
        for m in re.finditer(r"^\s*from\s+(\.+)?([A-Za-z0-9_.]*)\s+import\s+([^\n]+)", cleaned, re.MULTILINE):
            dots = m.group(1) or ""
            mod_name = m.group(2) or ""
            target_file: Path | None = None
            if dots:
                base_dir = pf.parent
                for _ in range(len(dots) - 1):
                    base_dir = base_dir.parent
                sub = base_dir / mod_name.replace(".", "/") if mod_name else base_dir
                for cand in (Path(str(sub) + ".py"), sub / "__init__.py"):
                    if cand.resolve() in py_texts or cand.resolve() in py_files:
                        target_file = cand.resolve()
                        break
            else:
                target_file = module_to_file.get(mod_name)
            if target_file:
                for item in m.group(3).split(","):
                    item = item.strip()
                    am = re.match(r"([A-Za-z0-9_]+)(?:\s+as\s+([A-Za-z0-9_]+))?", item)
                    if am:
                        orig, alias = am.group(1), am.group(2) or am.group(1)
                        f_imp[alias] = (target_file, orig)
        imports[pf] = f_imp

        # APIRouter / Blueprint definitions
        for m in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(APIRouter|Blueprint)\s*\(", cleaned):
            var_name = m.group(1)
            args, _ = _extract_balanced_call(cleaned, m.end() - 1)
            pm = re.search(r"(?:prefix|url_prefix)\s*=\s*['\"]([^'\"]+)['\"]", args)
            pref = pm.group(1) if pm else ""
            rauth = _detect_auth_from_snippet(args, "unknown")
            router_defs[(pf, var_name)] = (pref, rauth)

        # include_router / register_blueprint
        f_mounts: list[tuple[str, Path, str, str]] = []
        for m in re.finditer(r"\b[A-Za-z_][A-Za-z0-9_]*\.(include_router|register_blueprint)\s*\(", cleaned):
            args, _ = _extract_balanced_call(cleaned, m.end() - 1)
            first_arg = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_.]*)", args)
            if not first_arg:
                continue
            sym = first_arg.group(1).split(".")[0]
            pm = re.search(r"(?:prefix|url_prefix)\s*=\s*['\"]([^'\"]+)['\"]", args)
            pref = pm.group(1) if pm else ""
            mauth = _detect_auth_from_snippet(args, "unknown")
            if sym in f_imp:
                t_file, t_sym = f_imp[sym]
                f_mounts.append((pref, t_file, t_sym, mauth))
            elif (pf, sym) in router_defs:
                f_mounts.append((pref, pf, sym, mauth))
        mounts[pf] = f_mounts

        # FastAPI / Flask decorators: @app.get("/..."), @router.post("/..."), @bp.route("/...", methods=[...])
        dec_pat = re.compile(r"@([A-Za-z_][A-Za-z0-9_]*)\.(get|post|put|patch|delete|head|options|route|api_route)\s*\(")
        for m in dec_pat.finditer(cleaned):
            var_name = m.group(1)
            dec_kind = m.group(2).lower()
            args, end_idx = _extract_balanced_call(cleaned, m.end() - 1)
            pm = re.match(r"^\s*['\"]([^'\"]*)['\"]", args)
            if not pm:
                pm = re.search(r"path\s*=\s*['\"]([^'\"]*)['\"]", args)
            if not pm:
                continue
            raw_p = pm.group(1)
            ln = _line_of_offset(cleaned, m.start())

            # Collect full decorator + def header + body slice
            after = cleaned[end_idx : end_idx + 1200]
            next_dec = re.search(r"\n\s*@[A-Za-z_][A-Za-z0-9_]*\.", after)
            if next_dec:
                after = after[: next_dec.start()]
            def_m = re.search(r"(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", after)
            sig_and_body = after[:800]
            func_name = ""
            if def_m:
                func_name = def_m.group(1)
                sig_args, sig_end = _extract_balanced_call(after, def_m.end() - 1)
                sig_and_body = sig_args + "\n" + after[sig_end : sig_end + 600]

            # Check adjacent decorators above for @login_required / @roles_required
            ctx_above = cleaned[max(0, m.start() - 250) : m.start()]
            combined_ctx = ctx_above + "\n" + args + "\n" + sig_and_body

            methods = [dec_kind.upper()]
            if dec_kind in ("route", "api_route"):
                mm = re.search(r"methods\s*=\s*\[([^\]]+)\]", args)
                if mm:
                    methods = [x.strip().strip("'\"").upper() for x in mm.group(1).split(",") if x.strip()]
                else:
                    methods = ["GET"]

            sc_m = re.search(r"status_code\s*=\s*(\d{3})", args)
            is_fastapi = "APIRouter" in cleaned or "FastAPI" in cleaned or "fastapi" in cleaned
            auth = _detect_auth_from_snippet(combined_ctx, "unknown")

            for method in methods:
                if method not in VALID_METHODS:
                    continue
                npath = normalize_path(raw_p)
                params: list[dict[str, Any]] = []
                for pname in re.findall(r"\{([A-Za-z0-9_]+)\}", npath):
                    params.append({"name": pname, "in": "path", "required": True, "type": "string"})
                body_fields: dict[str, Any] = {}
                if def_m:
                    # Extract typed signature parameters (e.g. skip: int = 0, payload: UserCreate)
                    for p_item in sig_args.split(","):
                        pm_item = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([A-Za-z0-9_\[\]| ]+)", p_item)
                        if not pm_item:
                            continue
                        pname, ptype = pm_item.group(1), pm_item.group(2).strip()
                        if pname in ("self", "cls", "request", "response", "db", "session", "current_user") or "Depends" in p_item:
                            continue
                        if any(p["name"] == pname for p in params):
                            continue
                        if method in ("POST", "PUT", "PATCH") and ptype[0:1].isupper():
                            body_fields[pname] = {}
                        elif method == "GET" and ptype.lower() in ("str", "int", "float", "bool", "optional[str]", "optional[int]"):
                            params.append({"name": pname, "in": "query", "required": "=" not in p_item, "type": ptype.lower()})

                has_input = method in ("POST", "PUT", "PATCH") or bool(body_fields) or any(p["in"] in ("query", "path") for p in params)
                exp_code = int(sc_m.group(1)) if sc_m else (201 if method == "POST" else 200)
                raw_routes.append({
                    "file": pf,
                    "rel": rel,
                    "line": ln,
                    "var": var_name,
                    "method": method,
                    "path": npath,
                    "auth": auth,
                    "params": params,
                    "request_example": (body_fields or {"sample": "value"}) if method in ("POST", "PUT", "PATCH") else None,
                    "has_input": has_input,
                    "expected_code": exp_code,
                    "expected_invalid_code": 422 if is_fastapi else 400,
                    "snippet": re.sub(r"\s+", " ", args + " " + sig_and_body)[:700],
                    "framework": "fastapi" if is_fastapi else "flask",
                    "summary": func_name.replace("_", " ").strip() if func_name else "",
                })

        # Django urls.py & DRF routers
        if pf.name == "urls.py" or "urlpatterns" in cleaned or "DefaultRouter" in cleaned or "SimpleRouter" in cleaned:
            # Handle path("...", include("app.urls"))
            for m in re.finditer(r"(?:path|re_path|url)\s*\(\s*r?['\"]([^'\"]*)['\"]\s*,\s*([^,\)]+)", cleaned):
                sub_p = m.group(1).lstrip("^").rstrip("$")
                target_expr = m.group(2).strip()
                ln = _line_of_offset(cleaned, m.start())
                inc = re.search(r"include\s*\(\s*['\"]([^'\"]+)['\"]", target_expr)
                if inc:
                    t_mod = inc.group(1)
                    if t_mod in module_to_file:
                        mounts.setdefault(pf, []).append(("/" + sub_p.strip("/"), module_to_file[t_mod], "__django__", "unknown"))
                    continue
                # Direct Django path -> determine methods if view function/class exists, else GET
                npath = normalize_path(sub_p)
                raw_routes.append({
                    "file": pf,
                    "rel": rel,
                    "line": ln,
                    "var": "__django__",
                    "method": "GET",
                    "path": npath,
                    "auth": "unknown",
                    "params": [{"name": pn, "in": "path", "required": True, "type": "string"} for pn in re.findall(r"\{([A-Za-z0-9_]+)\}", npath)],
                    "request_example": None,
                    "has_input": "{" in npath,
                    "expected_code": 200,
                    "expected_invalid_code": 400,
                    "snippet": _extract_handler_slice(cleaned, m.start(), 250),
                    "framework": "django",
                    "summary": "",
                })

            for m in re.finditer(r"\b[A-Za-z_][A-Za-z0-9_]*\.register\s*\(\s*r?['\"]([^'\"]+)['\"]\s*,\s*([A-Za-z_][A-Za-z0-9_]*)", cleaned):
                res_p = m.group(1).strip("/")
                ln = _line_of_offset(cleaned, m.start())
                for meth, tail, sc in [("GET", "", 200), ("POST", "", 201), ("GET", "/{id}", 200), ("PUT", "/{id}", 200), ("PATCH", "/{id}", 200), ("DELETE", "/{id}", 204)]:
                    npath = normalize_path(f"/{res_p}{tail}")
                    raw_routes.append({
                        "file": pf,
                        "rel": rel,
                        "line": ln,
                        "var": "__django__",
                        "method": meth,
                        "path": npath,
                        "auth": "unknown",
                        "params": [{"name": "id", "in": "path", "required": True, "type": "string"}] if tail else [],
                        "request_example": {"sample": "value"} if meth in ("POST", "PUT", "PATCH") else None,
                        "has_input": meth in ("POST", "PUT", "PATCH") or bool(tail),
                        "expected_code": sc,
                        "expected_invalid_code": 400,
                        "snippet": f"DRF register {res_p} {meth}",
                        "framework": "django-rest",
                        "summary": "",
                    })

    # Resolve mount prefixes for (file, var)
    target_prefixes: dict[tuple[Path, str], list[tuple[str, str]]] = {}

    def walk_py(curr_file: Path, prefix: str, inherited_auth: str, seen: set[tuple[Path, str]]) -> None:
        for sub_pref, t_file, t_var, m_auth in mounts.get(curr_file, []):
            key = (t_file, t_var)
            if key in seen:
                continue
            def_pref, def_auth = router_defs.get(key, ("", "unknown"))
            combined = normalize_path(def_pref, normalize_path(sub_pref, prefix)) if (prefix or sub_pref or def_pref) else ""
            eff_auth = m_auth if m_auth != "unknown" else (def_auth if def_auth != "unknown" else inherited_auth)
            target_prefixes.setdefault(key, []).append((combined, eff_auth))
            walk_py(t_file, combined, eff_auth, seen | {key})

    mounted_targets = {(t_file, t_var) for mlist in mounts.values() for _, t_file, t_var, _ in mlist}
    for pf in py_files:
        if (pf, "__django__") not in mounted_targets:
            walk_py(pf, "", "unknown", set())

    out: list[dict[str, Any]] = []
    for r in raw_routes:
        key = (r["file"], r["var"])
        def_pref, def_auth = router_defs.get(key, ("", "unknown"))
        prefixes = target_prefixes.get(key, [(def_pref, def_auth)])
        for pref, p_auth in prefixes:
            full_path = normalize_path(r["path"], pref)
            eff_auth = r["auth"] if r["auth"] != "unknown" else p_auth
            params = list(r["params"])
            for pname in re.findall(r"\{([A-Za-z0-9_]+)\}", full_path):
                if not any(p["name"] == pname and p["in"] == "path" for p in params):
                    params.insert(0, {"name": pname, "in": "path", "required": True, "type": "string"})
            out.append({
                "method": r["method"],
                "path": full_path,
                "auth": eff_auth,
                "access_roles": _extract_roles_from_snippet(r["snippet"]),
                "source": f"{r['rel']}:{r['line']}",
                "source_type": "code",
                "framework": r["framework"],
                "params": params,
                "request_example": r["request_example"],
                "has_input": r["has_input"] or any(p["in"] == "path" for p in params),
                "expected_code": r["expected_code"],
                "expected_invalid_code": r["expected_invalid_code"],
                "handler_hash": stable_hash(r["snippet"]),
                "summary": r.get("summary", ""),
                "owner": "",
            })
    return out


def _discover_spring_and_go(root: Path, files: list[Path]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for fpath in files:
        ext = fpath.suffix.lower()
        if ext not in {".java", ".kt", ".go"}:
            continue
        raw = _read_text_safe(fpath)
        if raw is None:
            continue
        cleaned = _strip_js_comments(raw)
        rel = _rel_pos(root, fpath)

        if ext in {".java", ".kt"} and ("Controller" in cleaned or "Mapping" in cleaned):
            class_pref = ""
            cm = re.search(r"@RequestMapping\s*\(\s*(?:value\s*=\s*)?(?:\{?\s*)?['\"]([^'\"]+)['\"]", cleaned)
            class_idx = cleaned.find("class ")
            if cm and (class_idx == -1 or cm.start() < class_idx):
                class_pref = cm.group(1)
            class_auth = _detect_auth_from_snippet(cleaned[: max(0, class_idx)], "unknown")

            mapping_pat = re.compile(r"@(Get|Post|Put|Patch|Delete|Request)Mapping\s*(?:\(([^)]*)\))?")
            for m in mapping_pat.finditer(cleaned):
                if cm and m.start() == cm.start():
                    continue
                kind = m.group(1).upper()
                args = m.group(2) or ""
                if kind == "REQUEST":
                    mm = re.search(r"RequestMethod\.(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)", args)
                    method = mm.group(1) if mm else "GET"
                else:
                    method = kind
                pm = re.search(r"(?:value|path)?\s*=?\s*\{?\s*['\"]([^'\"]+)['\"]", args)
                subp = pm.group(1) if pm else ""
                ln = _line_of_offset(cleaned, m.start())
                tail_s = cleaned[max(0, m.start() - 120) : m.start() + 480]
                next_map = re.search(r"@(?:Get|Post|Put|Patch|Delete|Request)Mapping\b", tail_s[150:])
                if next_map:
                    tail_s = tail_s[: 150 + next_map.start()]
                snippet = re.sub(r"\s+", " ", tail_s).strip()
                full_path = normalize_path(subp, class_pref)
                params = [{"name": pn, "in": "path", "required": True, "type": "string"} for pn in re.findall(r"\{([A-Za-z0-9_]+)\}", full_path)]
                has_body = "@RequestBody" in snippet or method in ("POST", "PUT", "PATCH")
                out.append({
                    "method": method,
                    "path": full_path,
                    "auth": _detect_auth_from_snippet(snippet, class_auth),
                    "access_roles": _extract_roles_from_snippet(snippet),
                    "source": f"{rel}:{ln}",
                    "source_type": "code",
                    "framework": "spring",
                    "params": params,
                    "request_example": {"sample": "value"} if has_body else None,
                    "has_input": has_body or bool(params),
                    "expected_code": 201 if method == "POST" else 200,
                    "expected_invalid_code": 400,
                    "handler_hash": stable_hash(snippet),
                    "summary": "",
                    "owner": "",
                })

        elif ext == ".go":
            groups: dict[str, str] = {}
            for gm in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*:?=\s*[A-Za-z_][A-Za-z0-9_]*\.Group\s*\(\s*['\"]([^'\"]+)['\"]", cleaned):
                groups[gm.group(1)] = gm.group(2)
            for m in re.finditer(r"\b([A-Za-z_][A-Za-z0-9_]*)\.(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|Get|Post|Put|Patch|Delete)\s*\(\s*['\"]([^'\"]+)['\"]", cleaned):
                var_name, method, subp = m.group(1), m.group(2).upper(), m.group(3)
                pref = groups.get(var_name, "")
                ln = _line_of_offset(cleaned, m.start())
                full_path = normalize_path(subp, pref)
                snippet = _extract_handler_slice(cleaned, m.start(), 500)
                params = [{"name": pn, "in": "path", "required": True, "type": "string"} for pn in re.findall(r"\{([A-Za-z0-9_]+)\}", full_path)]
                out.append({
                    "method": method,
                    "path": full_path,
                    "auth": _detect_auth_from_snippet(snippet, "unknown"),
                    "source": f"{rel}:{ln}",
                    "source_type": "code",
                    "framework": "go",
                    "params": params,
                    "request_example": {"sample": "value"} if method in ("POST", "PUT", "PATCH") else None,
                    "has_input": method in ("POST", "PUT", "PATCH") or bool(params),
                    "expected_code": 201 if method == "POST" else 200,
                    "expected_invalid_code": 400,
                    "handler_hash": stable_hash(snippet),
                    "summary": "",
                    "owner": "",
                })
    return out


# ---------------------------------------------------------------------------
# Tier 2: OpenAPI / Swagger Discovery
# ---------------------------------------------------------------------------

def _schema_to_example(schema: Any, components: dict[str, Any], depth: int = 0) -> Any:
    if depth > 4 or not isinstance(schema, dict):
        return None
    if "$ref" in schema and isinstance(schema["$ref"], str):
        ref_name = schema["$ref"].split("/")[-1]
        target = (components.get("schemas") or {}).get(ref_name) or (components.get("definitions") or {}).get(ref_name)
        if target:
            return _schema_to_example(target, components, depth + 1)
        return {}
    if "example" in schema:
        return redact_obj(schema["example"])
    stype = schema.get("type", "object" if "properties" in schema else "string")
    if stype == "object" or "properties" in schema:
        props = schema.get("properties") or {}
        if isinstance(props, dict):
            return {k: _schema_to_example(v, components, depth + 1) for k, v in props.items()}
        return {}
    if stype == "array":
        item_ex = _schema_to_example(schema.get("items") or {}, components, depth + 1)
        return [item_ex] if item_ex is not None else []
    if stype in ("integer", "number", "boolean"):
        return _guess_example_value("value", stype)
    return "string"


def _openapi_auth(op_sec: Any, global_sec: Any, schemes: dict[str, Any]) -> str:
    sec = op_sec if op_sec is not None else global_sec
    if sec == []:
        return "none"
    if not sec or not isinstance(sec, list):
        return "none" if op_sec == [] else "unknown"
    for item in sec:
        if not isinstance(item, dict) or not item:
            return "none"
        for sname, scopes in item.items():
            if isinstance(scopes, list) and scopes:
                return "role"
            sdef = schemes.get(sname) or {}
            stype = str(sdef.get("type", "")).lower()
            if stype in ("http", "apikey", "oauth2", "openidconnect", "basic"):
                return "token"
        return "token"
    return "unknown"


def _discover_openapi(root: Path, files: list[Path]) -> tuple[list[dict[str, Any]], bool]:
    endpoints: list[dict[str, Any]] = []
    found_spec = False
    for fpath in files:
        ext = fpath.suffix.lower()
        if ext not in {".json", ".yaml", ".yml"}:
            continue
        raw = _read_text_safe(fpath)
        if raw is None:
            continue
        low_name = fpath.name.lower()
        if not ("openapi" in low_name or "swagger" in low_name or '"openapi"' in raw[:500] or '"swagger"' in raw[:500] or re.search(r"^(?:openapi|swagger)\s*:", raw[:500], re.MULTILINE)):
            continue

        line_map: dict[str, int] = {}
        doc: Any = None
        if ext == ".json":
            try:
                doc = json.loads(raw)
            except json.JSONDecodeError:
                continue
        else:
            doc, line_map = parse_yaml_lite(raw)

        if not isinstance(doc, dict) or not ("openapi" in doc or "swagger" in doc) or not isinstance(doc.get("paths"), dict):
            continue

        found_spec = True
        rel = _rel_pos(root, fpath)
        components = doc.get("components") if isinstance(doc.get("components"), dict) else {}
        if "definitions" in doc and isinstance(doc["definitions"], dict):
            components = {**components, "definitions": doc["definitions"]}
        schemes = (components.get("securitySchemes") or doc.get("securityDefinitions") or {})
        if not isinstance(schemes, dict):
            schemes = {}
        global_sec = doc.get("security")

        base_prefix = ""
        if isinstance(doc.get("basePath"), str):
            base_prefix = doc["basePath"]
        elif isinstance(doc.get("servers"), list) and doc["servers"]:
            srv = doc["servers"][0]
            if isinstance(srv, dict) and isinstance(srv.get("url"), str):
                u = srv["url"].strip()
                if u.startswith("/"):
                    base_prefix = u
                elif re.match(r"^https?://", u):
                    base_prefix = urlparse(u).path or ""

        for raw_p, path_item in doc["paths"].items():
            if not isinstance(path_item, dict):
                continue
            path_params = path_item.get("parameters") if isinstance(path_item.get("parameters"), list) else []
            for meth_key, op in path_item.items():
                method = str(meth_key).upper()
                if method not in VALID_METHODS or not isinstance(op, dict):
                    continue
                # Avoid doubling prefix if path already begins with base_prefix
                np = normalize_path(raw_p)
                if base_prefix and base_prefix != "/" and not np.startswith(normalize_path(base_prefix)):
                    np = normalize_path(np, base_prefix)

                ln = line_map.get(f"paths.{raw_p}.{meth_key}") or line_map.get(f"paths.{raw_p}") or 1
                if ext == ".json":
                    m_ln = re.search(rf'"{re.escape(str(raw_p))}"', raw)
                    if m_ln:
                        ln = _line_of_offset(raw, m_ln.start())

                all_params: list[dict[str, Any]] = []
                body_example: Any = None
                for prm in path_params + (op.get("parameters") if isinstance(op.get("parameters"), list) else []):
                    if not isinstance(prm, dict):
                        continue
                    pin = prm.get("in", "query")
                    if pin == "body":
                        body_example = _schema_to_example(prm.get("schema") or {}, components)
                    else:
                        pschema = prm.get("schema") if isinstance(prm.get("schema"), dict) else {}
                        all_params.append({
                            "name": prm.get("name", "param"),
                            "in": pin,
                            "required": bool(prm.get("required", pin == "path")),
                            "type": pschema.get("type", prm.get("type", "string")),
                        })

                req_body = op.get("requestBody")
                if isinstance(req_body, dict):
                    content = req_body.get("content") or {}
                    if isinstance(content, dict):
                        json_ct = content.get("application/json") or next(iter(content.values()), None)
                        if isinstance(json_ct, dict):
                            if "example" in json_ct:
                                body_example = redact_obj(json_ct["example"])
                            elif "schema" in json_ct:
                                body_example = _schema_to_example(json_ct["schema"], components)

                responses = op.get("responses") if isinstance(op.get("responses"), dict) else {}
                success_codes = sorted([int(c) for c in responses if str(c).isdigit() and 200 <= int(c) < 300])
                expected_code = success_codes[0] if success_codes else (201 if method == "POST" else 200)
                invalid_codes = [int(c) for c in responses if str(c) in ("400", "422")]
                expected_invalid_code = invalid_codes[0] if invalid_codes else 400

                resp_example: Any = None
                if str(expected_code) in responses and isinstance(responses[str(expected_code)], dict):
                    r_obj = responses[str(expected_code)]
                    if isinstance(r_obj.get("content"), dict):
                        jct = r_obj["content"].get("application/json") or next(iter(r_obj["content"].values()), None)
                        if isinstance(jct, dict):
                            resp_example = redact_obj(jct.get("example")) if "example" in jct else _schema_to_example(jct.get("schema") or {}, components)
                    elif isinstance(r_obj.get("schema"), dict):
                        resp_example = _schema_to_example(r_obj["schema"], components)

                auth = _openapi_auth(op.get("security"), global_sec, schemes)
                has_input = body_example is not None or method in ("POST", "PUT", "PATCH") or any(p["in"] in ("query", "path") for p in all_params)
                sig_blob = {"auth": auth, "params": all_params, "req": body_example, "codes": sorted(str(k) for k in responses)}

                endpoints.append({
                    "method": method,
                    "path": np,
                    "auth": auth,
                    "source": f"{rel}:{ln}",
                    "source_type": "openapi",
                    "framework": f"openapi-{doc.get('openapi', doc.get('swagger', 'spec'))}",
                    "params": all_params,
                    "request_example": body_example,
                    "response_example": resp_example,
                    "error_codes": [str(k) for k in responses if str(k).startswith(("4", "5"))],
                    "has_input": has_input,
                    "expected_code": expected_code,
                    "expected_invalid_code": expected_invalid_code,
                    "handler_hash": stable_hash(sig_blob),
                    "summary": str(op.get("summary") or op.get("description") or op.get("operationId") or "").strip(),
                    "owner": ", ".join(op.get("tags", [])) if isinstance(op.get("tags"), list) else "",
                })
    return endpoints, found_spec


# ---------------------------------------------------------------------------
# Tier 3: Postman Collections
# ---------------------------------------------------------------------------

def _discover_postman(root: Path, files: list[Path]) -> tuple[list[dict[str, Any]], bool]:
    endpoints: list[dict[str, Any]] = []
    found_pm = False

    def walk_items(items: list[Any], folder_name: str, rel: str) -> None:
        for it in items:
            if not isinstance(it, dict):
                continue
            if "item" in it and isinstance(it["item"], list):
                walk_items(it["item"], it.get("name", folder_name), rel)
                continue
            req = it.get("request")
            if not isinstance(req, dict):
                continue
            method = str(req.get("method", "GET")).upper()
            if method not in VALID_METHODS:
                continue

            url_obj = req.get("url")
            raw_url = ""
            params: list[dict[str, Any]] = []
            if isinstance(url_obj, str):
                raw_url = url_obj
            elif isinstance(url_obj, dict):
                if isinstance(url_obj.get("path"), list):
                    raw_url = "/" + "/".join(str(x) for x in url_obj["path"])
                elif isinstance(url_obj.get("raw"), str):
                    raw_url = url_obj["raw"]
                for q in url_obj.get("query") or []:
                    if isinstance(q, dict) and q.get("key"):
                        params.append({"name": str(q["key"]), "in": "query", "required": False, "type": "string"})

            npath = normalize_path(raw_url)
            for pname in re.findall(r"\{([A-Za-z0-9_]+)\}", npath):
                params.insert(0, {"name": pname, "in": "path", "required": True, "type": "string"})

            auth = "unknown"
            auth_obj = req.get("auth")
            if isinstance(auth_obj, dict):
                atype = str(auth_obj.get("type", "")).lower()
                if atype in ("bearer", "apikey", "oauth2", "basic"):
                    auth = "token"
                elif atype == "noauth":
                    auth = "none"
            else:
                for hdr in req.get("header") or []:
                    if isinstance(hdr, dict) and str(hdr.get("key", "")).lower() in ("authorization", "x-api-key"):
                        auth = "token"

            req_ex: Any = None
            body = req.get("body")
            if isinstance(body, dict) and body.get("mode") == "raw" and isinstance(body.get("raw"), str):
                try:
                    req_ex = redact_obj(json.loads(body["raw"]))
                except json.JSONDecodeError:
                    req_ex = redact_secrets(body["raw"][:200])

            resp_ex: Any = None
            exp_code = 201 if method == "POST" else 200
            if isinstance(it.get("response"), list) and it["response"]:
                r0 = it["response"][0]
                if isinstance(r0, dict):
                    if isinstance(r0.get("code"), int) and 200 <= r0["code"] < 300:
                        exp_code = r0["code"]
                    if isinstance(r0.get("body"), str):
                        try:
                            resp_ex = redact_obj(json.loads(r0["body"]))
                        except json.JSONDecodeError:
                            pass

            has_input = req_ex is not None or method in ("POST", "PUT", "PATCH") or bool(params)
            endpoints.append({
                "method": method,
                "path": npath,
                "auth": auth,
                "source": rel,
                "source_type": "postman",
                "framework": "postman",
                "params": params,
                "request_example": req_ex,
                "response_example": resp_ex,
                "has_input": has_input,
                "expected_code": exp_code,
                "expected_invalid_code": 400,
                "handler_hash": stable_hash({"method": method, "path": npath, "auth": auth, "params": params}),
                "summary": str(it.get("name") or "").strip(),
                "owner": folder_name,
            })

    for fpath in files:
        if fpath.suffix.lower() != ".json":
            continue
        raw = _read_text_safe(fpath)
        if raw is None:
            continue
        if "postman" not in fpath.name.lower() and "getpostman.com" not in raw[:800] and "_postman_id" not in raw[:800]:
            continue
        try:
            doc = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(doc, dict) or not isinstance(doc.get("item"), list):
            continue
        found_pm = True
        walk_items(doc["item"], "", _rel_pos(root, fpath))

    return endpoints, found_pm


# ---------------------------------------------------------------------------
# Tier 4: HAR Files & HTTP Access Logs
# ---------------------------------------------------------------------------

def _discover_har_and_logs(root: Path, files: list[Path]) -> list[dict[str, Any]]:
    endpoints: list[dict[str, Any]] = []
    seen_local: set[tuple[str, str]] = set()

    for fpath in files:
        ext = fpath.suffix.lower()
        rel = _rel_pos(root, fpath)

        if ext == ".har":
            raw = _read_text_safe(fpath, max_bytes=10_000_000)
            if raw is None:
                continue
            try:
                doc = json.loads(raw)
            except json.JSONDecodeError:
                continue
            entries = (doc.get("log") or {}).get("entries") if isinstance(doc, dict) else None
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                req = entry.get("request") or {}
                resp = entry.get("response") or {}
                method = str(req.get("method", "")).upper()
                url_str = str(req.get("url", ""))
                if method not in VALID_METHODS or not url_str:
                    continue
                parsed = urlparse(url_str)
                if is_static_asset_path(parsed.path or "/"):
                    continue
                npath = normalize_concrete_traffic_path(parsed.path or "/")
                if (method, npath) in seen_local:
                    continue
                seen_local.add((method, npath))

                headers = {str(h.get("name", "")).lower(): str(h.get("value", "")) for h in (req.get("headers") or []) if isinstance(h, dict)}
                auth = "token" if ("authorization" in headers or "x-api-key" in headers) else "unknown"
                req_ex: Any = None
                post_data = req.get("postData") or {}
                if isinstance(post_data, dict) and isinstance(post_data.get("text"), str) and post_data["text"].strip():
                    try:
                        req_ex = redact_obj(json.loads(post_data["text"]))
                    except json.JSONDecodeError:
                        req_ex = redact_secrets(post_data["text"][:150])
                status = resp.get("status")
                exp_code = int(status) if isinstance(status, int) and 200 <= status < 300 else (201 if method == "POST" else 200)
                endpoints.append({
                    "method": method,
                    "path": npath,
                    "auth": auth,
                    "source": rel,
                    "source_type": "har",
                    "framework": "har",
                    "params": [{"name": pn, "in": "path", "required": True, "type": "string"} for pn in re.findall(r"\{([A-Za-z0-9_]+)\}", npath)],
                    "request_example": req_ex,
                    "has_input": req_ex is not None or method in ("POST", "PUT", "PATCH") or "{" in npath,
                    "expected_code": exp_code,
                    "expected_invalid_code": 400,
                    "handler_hash": stable_hash({"method": method, "path": npath}),
                    "summary": "",
                    "owner": "",
                })

        elif ext == ".log" or "access" in fpath.name.lower() and ext in {".txt", ".log", ""}:
            raw = _read_text_safe(fpath, max_bytes=5_000_000)
            if raw is None:
                continue
            log_pat = re.compile(r'"?(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/[^\s"?#]*)(?:\?[^\s"]*)?(?:\s+HTTP/[0-9.]+)?"?\s+(\d{3})?')
            for ln, line in enumerate(raw.splitlines(), start=1):
                m = log_pat.search(line)
                if not m:
                    continue
                method = m.group(1).upper()
                raw_p = m.group(2)
                if is_static_asset_path(raw_p):
                    continue
                npath = normalize_concrete_traffic_path(raw_p)
                if (method, npath) in seen_local:
                    continue
                seen_local.add((method, npath))
                code = int(m.group(3)) if m.group(3) else 200
                exp_code = code if 200 <= code < 300 else (201 if method == "POST" else 200)
                endpoints.append({
                    "method": method,
                    "path": npath,
                    "auth": "unknown",
                    "source": f"{rel}:{ln}",
                    "source_type": "log",
                    "framework": "access-log",
                    "params": [{"name": pn, "in": "path", "required": True, "type": "string"} for pn in re.findall(r"\{([A-Za-z0-9_]+)\}", npath)],
                    "request_example": None,
                    "has_input": method in ("POST", "PUT", "PATCH") or "{" in npath,
                    "expected_code": exp_code,
                    "expected_invalid_code": 400,
                    "handler_hash": stable_hash({"method": method, "path": npath}),
                    "summary": "",
                    "owner": "",
                })

    return endpoints


# ---------------------------------------------------------------------------
# Cross-Source Reconciliation & Dependency Inference
# ---------------------------------------------------------------------------

def _infer_dependencies(endpoints: list[dict[str, Any]]) -> None:
    """Infer likely auth and parent-creation dependencies, explicitly marked as inferred."""
    by_id = {e["api_id"]: e for e in endpoints}

    # Find primary login / token issuance endpoint if any
    auth_login_id: str | None = None
    for e in endpoints:
        p = e["path"].lower()
        if e["method"] == "POST" and any(tok in p for tok in ("/auth/login", "/login", "/auth/token", "/oauth/token", "/signin")):
            auth_login_id = e["api_id"]
            break

    # Map structural path of POST creation endpoints: /users -> POST /users
    post_by_struct: dict[str, str] = {}
    for e in endpoints:
        if e["method"] == "POST":
            post_by_struct[structural_path_key(e["path"])] = e["api_id"]

    for e in endpoints:
        inferred: list[str] = []
        aid = e["api_id"]

        if e["auth"] in ("token", "role") and auth_login_id and aid != auth_login_id:
            inferred.append(auth_login_id)

        # If path ends with /{id} or contains /{id}/..., look for parent POST creation endpoints
        segs = e["path"].strip("/").split("/") if e["path"] != "/" else []
        for idx, seg in enumerate(segs):
            if seg.startswith("{") and seg.endswith("}") and idx > 0:
                collection_path = "/" + "/".join(segs[:idx])
                parent_post = post_by_struct.get(structural_path_key(collection_path))
                if parent_post and parent_post != aid and parent_post not in inferred:
                    inferred.append(parent_post)

        e["inferred_depends_on"] = [d for d in inferred if d in by_id]
        e["depends_on"] = list(e["inferred_depends_on"])


def discover_project(project_dir: Path) -> dict[str, Any]:
    root = project_dir.resolve()
    files = _iter_project_files(root)

    code_items = _discover_js_ts(root, files) + _discover_python(root, files) + _discover_spring_and_go(root, files)
    openapi_items, has_openapi = _discover_openapi(root, files)
    postman_items, has_postman = _discover_postman(root, files)
    traffic_items = _discover_har_and_logs(root, files)

    has_code = len(code_items) > 0
    all_raw = code_items + openapi_items + postman_items + traffic_items

    # Group by (METHOD, structural_path_key)
    grouped: dict[tuple[str, str], dict[str, list[dict[str, Any]]]] = {}
    for item in all_raw:
        key = (item["method"], structural_path_key(item["path"]))
        grouped.setdefault(key, {}).setdefault(item["source_type"], []).append(item)

    merged_endpoints: list[dict[str, Any]] = []
    mismatches: list[dict[str, str]] = []

    for (_, _), by_source_type in grouped.items():
        # Pick highest-trust source
        ordered_types = sorted(by_source_type.keys(), key=lambda t: SOURCE_RANK.get(t, 99))
        primary_type = ordered_types[0]
        primary = by_source_type[primary_type][0]

        sources_present = ordered_types
        all_sources = [it["source"] for st in ordered_types for it in by_source_type[st]]

        # Enrich summary, owner, params, examples, auth, access_roles from secondary sources if primary is missing them
        auth = primary["auth"]
        access_roles = list(primary.get("access_roles") or [])
        summary = primary.get("summary", "")
        owner = primary.get("owner", "")
        req_ex = primary.get("request_example")
        resp_ex = primary.get("response_example")
        params = list(primary.get("params") or [])
        exp_code = primary.get("expected_code", 200)
        exp_invalid = primary.get("expected_invalid_code", 400)
        has_input = bool(primary.get("has_input", False))
        error_codes = list(primary.get("error_codes") or [])

        for st in ordered_types[1:]:
            sec = by_source_type[st][0]
            if auth == "unknown" and sec["auth"] != "unknown":
                auth = sec["auth"]
            if not access_roles and sec.get("access_roles"):
                access_roles = list(sec["access_roles"])
            if not summary and sec.get("summary"):
                summary = sec["summary"]
            if not owner and sec.get("owner"):
                owner = sec["owner"]
            if req_ex is None and sec.get("request_example") is not None:
                req_ex = sec["request_example"]
            if resp_ex is None and sec.get("response_example") is not None:
                resp_ex = sec["response_example"]
            if not params and sec.get("params"):
                params = list(sec["params"])
            if not error_codes and sec.get("error_codes"):
                error_codes = list(sec["error_codes"])
            if sec.get("has_input"):
                has_input = True

        npath = normalize_path(primary["path"])
        method = primary["method"]
        api_id = make_api_id(method, npath)
        resource, parent_path, depth = compute_hierarchy(npath)

        # Flag disagreements between sources
        ep_mismatches: list[str] = []
        if has_openapi and has_code:
            if "code" in by_source_type and "openapi" not in by_source_type:
                ep_mismatches.append("in code but not in spec")
            elif "openapi" in by_source_type and "code" not in by_source_type:
                ep_mismatches.append("in spec but not in code")
            elif "code" in by_source_type and "openapi" in by_source_type:
                c_auth = by_source_type["code"][0]["auth"]
                s_auth = by_source_type["openapi"][0]["auth"]
                if c_auth != "unknown" and s_auth != "unknown" and c_auth != s_auth:
                    ep_mismatches.append(f"auth mismatch (code: {c_auth} vs spec: {s_auth})")

        if has_postman and has_code:
            if "postman" in by_source_type and "code" not in by_source_type:
                ep_mismatches.append("in postman but not in code")
            elif "code" in by_source_type and "postman" not in by_source_type:
                ep_mismatches.append("in code but not in postman")

        if (has_code or has_openapi) and "code" not in by_source_type and "openapi" not in by_source_type and ("har" in by_source_type or "log" in by_source_type):
            ep_mismatches.append("observed in traffic but undocumented")

        for msg in ep_mismatches:
            mismatches.append({"api_id": api_id, "source": primary["source"], "issue": msg})

        # Fingerprint excludes line numbers so adding a new route elsewhere does not invalidate unchanged routes
        fingerprint = stable_hash({
            "api_id": api_id,
            "auth": auth,
            "params": sorted([(p.get("name", ""), p.get("in", ""), p.get("type", "")) for p in params]),
            "has_input": has_input,
            "expected_code": exp_code,
            "handler_hashes": [it.get("handler_hash", "") for st in ("code", "openapi") for it in by_source_type.get(st, [])],
        })

        merged_endpoints.append({
            "api_id": api_id,
            "resource": resource,
            "parent_path": parent_path,
            "depth": depth,
            "method": method,
            "path": npath,
            "auth": auth,
            "access_level": _format_access_level(auth, access_roles),
            "access_roles": access_roles,
            "source": primary["source"],
            "all_sources": all_sources,
            "sources_present": sources_present,
            "framework": primary.get("framework", ""),
            "summary": redact_secrets(summary),
            "owner": redact_secrets(owner),
            "params": redact_obj(params),
            "request_example": redact_obj(req_ex),
            "response_example": redact_obj(resp_ex),
            "error_codes": error_codes,
            "has_input": has_input,
            "expected_code": exp_code,
            "expected_invalid_code": exp_invalid,
            "mismatches": ep_mismatches,
            "fingerprint": fingerprint,
            "depends_on": [],
            "inferred_depends_on": [],
        })

    merged_endpoints.sort(key=endpoint_sort_key)
    _infer_dependencies(merged_endpoints)

    return {
        "project_dir": str(root),
        "generated_at": datetime.date.today().isoformat(),
        "sources_detected": {
            "code": has_code,
            "openapi": has_openapi,
            "postman": has_postman,
            "traffic": len(traffic_items) > 0,
        },
        "endpoint_count": len(merged_endpoints),
        "mismatch_count": len(mismatches),
        "mismatches": mismatches,
        "endpoints": merged_endpoints,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Discover REST API endpoints from code, OpenAPI, Postman, HAR, and logs.")
    parser.add_argument("project_dir", nargs="?", default=".", help="Project root directory to scan")
    parser.add_argument("--out", default="", help="Output JSON file path (default: <project_dir>/api-atlas/inventory.json)")
    args = parser.parse_args(argv)

    project = Path(args.project_dir).resolve()
    if not project.is_dir():
        print(f"Error: project directory not found: {project}", file=sys.stderr)
        return 1

    inventory = discover_project(project)
    out_path = Path(args.out).resolve() if args.out else (project / "api-atlas" / "inventory.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(inventory, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Discovered {inventory['endpoint_count']} endpoints ({inventory['mismatch_count']} mismatches) -> {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
