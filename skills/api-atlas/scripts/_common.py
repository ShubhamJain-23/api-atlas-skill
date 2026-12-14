#!/usr/bin/env python3
"""Shared utilities for API Atlas (zero external dependencies)."""

from __future__ import annotations

import csv
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

ENDPOINT_COLUMNS = [
    "api_id",
    "resource",
    "parent_path",
    "depth",
    "method",
    "path",
    "auth",
    "depends_on",
    "source",
    "test_status",
    "last_tested",
    "notes",
]

TEST_CASE_COLUMNS = [
    "case_id",
    "api_id",
    "case_type",
    "expected_code",
    "actual_code",
    "test_status",
    "last_tested",
    "notes",
]

VALID_CASE_STATUSES = (
    "Not tested",
    "Passed",
    "Failed",
    "Blocked",
    "Needs retest",
    "Removed",
)

VALID_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
METHOD_ORDER = {m: i for i, m in enumerate(["POST", "GET", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])}

IGNORE_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "env",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    "dist",
    "build",
    ".next",
    ".nuxt",
    "out",
    "target",
    "vendor",
    "coverage",
    ".idea",
    ".vscode",
    "api-atlas",
}

SECRET_FILE_NAMES = {
    ".env",
    ".env.local",
    ".env.development",
    ".env.production",
    ".env.staging",
    ".env.test",
    "credentials.json",
    "service-account.json",
    "secrets.json",
    "secrets.yaml",
    "secrets.yml",
}

SECRET_EXTENSIONS = {".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"}

API_PREFIX_SKIP = {"api", "rest", "v1", "v2", "v3", "v4"}

SECRET_PATTERNS = [
    (re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"(Basic\s+)[A-Za-z0-9+/=]+", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{12,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED_SLACK_TOKEN]"),
    (
        re.compile(
            r'(["\']?(?:password|passwd|secret|token|api[_-]?key|access[_-]?token|refresh[_-]?token|private[_-]?key|authorization)["\']?\s*[:=]\s*["\'])([^"\'\n]{3,})(["\'])',
            re.IGNORECASE,
        ),
        r"\1[REDACTED]\3",
    ),
]

STATIC_ASSET_EXTS = {
    ".js",
    ".mjs",
    ".css",
    ".scss",
    ".map",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".webp",
    ".html",
}

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
HEX_ID_RE = re.compile(r"^[0-9a-fA-F]{24}$")
NUMERIC_ID_RE = re.compile(r"^\d+$")


def is_secret_file(path: Path) -> bool:
    name = path.name.lower()
    if name in SECRET_FILE_NAMES or (name.startswith(".env.") and name != ".env.example"):
        return True
    if path.suffix.lower() in SECRET_EXTENSIONS:
        return True
    return False


def redact_secrets(text: str) -> str:
    if not text:
        return text
    out = text
    for pattern, repl in SECRET_PATTERNS:
        out = pattern.sub(repl, out)
    return out


def redact_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return redact_secrets(obj)
    if isinstance(obj, list):
        return [redact_obj(x) for x in obj]
    if isinstance(obj, dict):
        cleaned: dict[Any, Any] = {}
        sensitive_keys = {
            "password",
            "passwd",
            "secret",
            "token",
            "api_key",
            "apikey",
            "access_token",
            "refresh_token",
            "authorization",
            "x-api-key",
            "private_key",
        }
        for k, v in obj.items():
            if isinstance(k, str) and k.lower() in sensitive_keys and isinstance(v, str) and v:
                cleaned[k] = "[REDACTED]"
            else:
                cleaned[k] = redact_obj(v)
        return cleaned
    return obj


def should_skip_dir(name: str) -> bool:
    return name in IGNORE_DIRS or (name.startswith(".") and name not in {".well-known"})


def normalize_path(raw_path: str, prefix: str = "") -> str:
    """Normalize route paths so /users/:id, /users/<int:id>, /users/{id} count once."""
    p = (raw_path or "").strip()
    if not p:
        p = "/"

    if re.match(r"^https?://", p, re.IGNORECASE):
        parsed = urlparse(p)
        p = parsed.path or "/"
    elif p.startswith("{{") and "}}" in p:
        idx = p.find("}}")
        after = p[idx + 2 :]
        if after.startswith("/") or not after:
            p = after or "/"

    p = p.split("?", 1)[0].split("#", 1)[0].strip()

    if prefix:
        pref = normalize_path(prefix)
        if pref != "/":
            if not p.startswith("/"):
                p = "/" + p
            if p == "/":
                p = pref
            else:
                p = pref.rstrip("/") + p

    if not p.startswith("/"):
        p = "/" + p

    p = re.sub(r"/+", "/", p)
    if len(p) > 1 and p.endswith("/"):
        p = p.rstrip("/")

    segments = []
    for seg in p.split("/"):
        if not seg:
            continue
        segments.append(_normalize_segment(seg))

    return "/" + "/".join(segments)


def _normalize_segment(seg: str) -> str:
    if seg.startswith("{{") and seg.endswith("}}"):
        return "{" + seg[2:-2].strip() + "}"

    if seg.startswith("{") and seg.endswith("}"):
        inner = seg[1:-1].split(":", 1)[0].strip()
        return "{" + (inner or "id") + "}"

    if seg.startswith("<") and seg.endswith(">"):
        inner = seg[1:-1]
        if ":" in inner:
            inner = inner.split(":", 1)[1]
        return "{" + (inner.strip() or "id") + "}"

    if seg.startswith("[[...") and seg.endswith("]]"):
        return "{" + seg[5:-2].strip() + "}"
    if seg.startswith("[...") and seg.endswith("]"):
        return "{" + seg[4:-1].strip() + "}"
    if seg.startswith("[") and seg.endswith("]"):
        return "{" + seg[1:-1].strip() + "}"

    if seg.startswith(":"):
        name = seg[1:]
        name = re.sub(r"\(.*\)$", "", name).rstrip("?*+")
        return "{" + (name or "id") + "}"

    m = re.match(r"^\(\?P<([^>]+)>.*\)$", seg)
    if m:
        return "{" + m.group(1) + "}"

    return seg


def normalize_concrete_traffic_path(raw_path: str) -> str:
    """Normalize concrete IDs observed in HAR files or access logs."""
    p = normalize_path(raw_path)
    if p == "/":
        return "/"
    out = []
    for seg in p.strip("/").split("/"):
        if UUID_RE.match(seg) or HEX_ID_RE.match(seg) or NUMERIC_ID_RE.match(seg):
            out.append("{id}")
        else:
            out.append(seg)
    return "/" + "/".join(out)


def is_static_asset_path(raw_path: str) -> bool:
    p = raw_path.split("?", 1)[0].lower()
    if p.startswith(("/static/", "/assets/", "/_next/", "/favicon")):
        return True
    _, ext = os.path.splitext(p)
    return ext in STATIC_ASSET_EXTS


def structural_path_key(path: str) -> str:
    """Structural key replacing any {param} with {*} so :userId and {id} match."""
    norm = normalize_path(path)
    if norm == "/":
        return "/"
    segs = ["{*}" if (s.startswith("{") and s.endswith("}")) else s for s in norm.strip("/").split("/")]
    return "/" + "/".join(segs)


def compute_hierarchy(path: str) -> tuple[str, str, int]:
    """Return (resource, parent_path, depth) from normalized path."""
    norm = normalize_path(path)
    if norm == "/":
        return ("root", "/", 1)
    segs = norm.strip("/").split("/")
    depth = len(segs)
    parent_path = "/" if depth == 1 else "/" + "/".join(segs[:-1])

    resource = "root"
    for seg in segs:
        clean = seg.strip("{}").lower()
        if seg.startswith("{") and seg.endswith("}"):
            continue
        if clean in API_PREFIX_SKIP or re.match(r"^v\d+$", clean):
            continue
        resource = clean
        break
    if resource == "root":
        resource = segs[0].strip("{}").lower() or "root"

    return (resource, parent_path, depth)


def make_api_id(method: str, path: str) -> str:
    return f"{method.upper().strip()} {normalize_path(path)}"


def parse_depends_on(raw: str) -> list[str]:
    if not raw or not raw.strip():
        return []
    parts = [p.strip() for p in re.split(r"[;|]", raw) if p.strip()]
    if len(parts) == 1 and "," in parts[0]:
        comma_parts = [p.strip() for p in parts[0].split(",") if p.strip()]
        if all(re.match(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+/", cp) for cp in comma_parts):
            return comma_parts
    return parts


def format_depends_on(deps: list[str]) -> str:
    seen: list[str] = []
    for d in deps:
        d = d.strip()
        if d and d not in seen:
            seen.append(d)
    return "; ".join(seen)


def compute_endpoint_status(case_statuses: list[str], exists: bool = True) -> str:
    """Apply PRD exact 5-step overall status precedence rule."""
    if not exists:
        return "Removed"
    active = [s for s in case_statuses if s != "Removed"]
    if not active:
        return "Not tested"
    for status in ("Failed", "Needs retest", "Blocked"):
        if status in active:
            return status
    if all(s == "Passed" for s in active):
        return "Passed"
    if any(s == "Passed" for s in active):
        return "Partial"
    return "Not tested"


def read_csv_rows(path: Path) -> list[dict[str, str]]:
    if not path.is_file():
        return []
    with path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        return [{k: (v if v is not None else "") for k, v in row.items()} for row in reader]


def write_csv_rows(path: Path, columns: list[str], rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({col: row.get(col, "") for col in columns})


def endpoint_sort_key(row: dict[str, Any]) -> tuple[str, int, str, int, str]:
    path = str(row.get("path", "/"))
    resource = str(row.get("resource", "root"))
    method = str(row.get("method", "GET")).upper()
    return (resource, len(path.split("/")), path, METHOD_ORDER.get(method, 99), method)


def topo_sort_endpoints(endpoints: list[dict[str, Any]]) -> tuple[list[str], list[list[str]]]:
    """Topological order of api_ids respecting depends_on; returns (ordered_ids, cycles)."""
    by_id = {e["api_id"]: e for e in endpoints}
    ordered_input = [e["api_id"] for e in sorted(endpoints, key=endpoint_sort_key)]
    deps_map: dict[str, list[str]] = {}
    for aid in ordered_input:
        raw_deps = by_id[aid].get("depends_on", "")
        deps = raw_deps if isinstance(raw_deps, list) else parse_depends_on(str(raw_deps))
        deps_map[aid] = [d for d in deps if d in by_id and d != aid]

    visited: dict[str, int] = {}
    order: list[str] = []
    cycles: list[list[str]] = []

    def dfs(node: str, stack: list[str]) -> None:
        state = visited.get(node, 0)
        if state == 2:
            return
        if state == 1:
            if node in stack:
                cycles.append(stack[stack.index(node) :] + [node])
            return
        visited[node] = 1
        stack.append(node)
        for dep in deps_map.get(node, []):
            dfs(dep, stack)
        stack.pop()
        visited[node] = 2
        order.append(node)

    for aid in ordered_input:
        if visited.get(aid, 0) == 0:
            dfs(aid, [])

    return order, cycles


def classify_environment(base_url: str, env_override: str | None = None) -> str:
    if env_override:
        ev = env_override.strip().lower()
        if ev in ("local", "localhost", "dev"):
            return "local"
        if ev in ("staging", "stage", "qa", "sandbox", "test", "shared"):
            return "staging"
        if ev in ("prod", "production", "live"):
            return "production"

    parsed = urlparse(base_url)
    host = (parsed.hostname or "").lower()
    if host in ("localhost", "127.0.0.1", "0.0.0.0", "::1", "host.docker.internal") or host.endswith(".local"):
        return "local"
    if any(tok in host for tok in ("staging", "stage", "sandbox", "dev.", "-dev", "qa.", "-qa", "test.", "-test")):
        return "staging"
    return "production"


def stable_hash(data: Any) -> str:
    blob = json.dumps(data, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:16]


def _strip_yaml_comment(line: str) -> str:
    in_squote = False
    in_dquote = False
    i = 0
    while i < len(line):
        ch = line[i]
        if ch == "'" and not in_dquote:
            in_squote = not in_squote
        elif ch == '"' and not in_squote and (i == 0 or line[i - 1] != "\\"):
            in_dquote = not in_dquote
        elif ch == "#" and not in_squote and not in_dquote:
            if i == 0 or line[i - 1].isspace():
                return line[:i].rstrip()
        i += 1
    return line.rstrip()


def _split_top_level(text: str, sep: str = ",") -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    in_s = False
    in_d = False
    for i, ch in enumerate(text):
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s and (i == 0 or text[i - 1] != "\\"):
            in_d = not in_d
        elif not in_s and not in_d:
            if ch in "[{":
                depth += 1
            elif ch in "]}":
                depth = max(0, depth - 1)
            elif ch == sep and depth == 0:
                parts.append("".join(cur).strip())
                cur = []
                continue
        cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def _split_yaml_key_val(line: str) -> tuple[str, str] | None:
    in_s = False
    in_d = False
    for i, ch in enumerate(line):
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s and (i == 0 or line[i - 1] != "\\"):
            in_d = not in_d
        elif ch == ":" and not in_s and not in_d:
            if i + 1 == len(line) or line[i + 1].isspace():
                return line[:i].strip(), line[i + 1 :].strip()
    return None


def _parse_yaml_scalar(val: str) -> Any:
    s = val.strip()
    if not s or s in ("null", "Null", "NULL", "~"):
        return None
    if s in ("true", "True", "TRUE"):
        return True
    if s in ("false", "False", "FALSE"):
        return False
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        inner = s[1:-1]
        if s.startswith('"'):
            inner = inner.replace('\\"', '"').replace("\\n", "\n").replace("\\\\", "\\")
        else:
            inner = inner.replace("''", "'")
        return inner
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(x) for x in _split_top_level(inner)]
    if s.startswith("{") and s.endswith("}"):
        inner = s[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for item in _split_top_level(inner):
            kv = _split_yaml_key_val(item)
            if kv is not None:
                k, v = kv
                out[str(_parse_yaml_scalar(k))] = _parse_yaml_scalar(v)
        return out
    if re.match(r"^-?\d+$", s):
        try:
            return int(s)
        except ValueError:
            pass
    if re.match(r"^-?\d+\.\d+$", s):
        try:
            return float(s)
        except ValueError:
            pass
    return s


def parse_yaml_lite(text: str) -> tuple[Any, dict[str, int]]:
    """Parse OpenAPI-grade YAML without external dependencies; returns (obj, path_line_map)."""
    raw_lines = text.splitlines()
    tokens: list[tuple[int, int, str]] = []
    for lineno, raw in enumerate(raw_lines, start=1):
        stripped = _strip_yaml_comment(raw)
        if not stripped.strip() or stripped.strip() in ("---", "..."):
            continue
        indent = len(stripped) - len(stripped.lstrip(" "))
        tokens.append((lineno, indent, stripped.lstrip(" ")))

    path_lines: dict[str, int] = {}

    def parse_block(idx: int, min_indent: int, key_prefix: str = "") -> tuple[Any, int]:
        if idx >= len(tokens):
            return {}, idx
        _, first_indent, first_txt = tokens[idx]
        if first_txt.startswith("- ") or first_txt == "-":
            return parse_seq(idx, first_indent, key_prefix)
        return parse_map(idx, first_indent, key_prefix)

    def parse_seq(idx: int, seq_indent: int, key_prefix: str) -> tuple[list[Any], int]:
        arr: list[Any] = []
        while idx < len(tokens):
            _, indent, txt = tokens[idx]
            if indent != seq_indent or not (txt.startswith("- ") or txt == "-"):
                break
            rest = "" if txt == "-" else txt[2:].strip()
            idx += 1
            if not rest:
                if idx < len(tokens) and tokens[idx][1] > seq_indent:
                    child, idx = parse_block(idx, seq_indent + 1, key_prefix)
                    arr.append(child)
                else:
                    arr.append(None)
            elif rest in ("|", ">", "|-", ">-"):
                block_lines: list[str] = []
                if idx < len(tokens) and tokens[idx][1] > seq_indent:
                    b_indent = tokens[idx][1]
                    while idx < len(tokens) and tokens[idx][1] >= b_indent:
                        block_lines.append(tokens[idx][2])
                        idx += 1
                arr.append("\n".join(block_lines))
            else:
                kv = _split_yaml_key_val(rest)
                if kv is not None:
                    k_raw, v_raw = kv
                    k = str(_parse_yaml_scalar(k_raw))
                    item_map: dict[str, Any] = {}
                    if v_raw in ("|", ">", "|-", ">-"):
                        block_lines = []
                        if idx < len(tokens) and tokens[idx][1] > seq_indent + 1:
                            b_indent = tokens[idx][1]
                            while idx < len(tokens) and tokens[idx][1] >= b_indent:
                                block_lines.append(tokens[idx][2])
                                idx += 1
                        item_map[k] = "\n".join(block_lines)
                    elif v_raw:
                        item_map[k] = _parse_yaml_scalar(v_raw)
                    elif idx < len(tokens) and tokens[idx][1] > seq_indent + 1:
                        child, idx = parse_block(idx, seq_indent + 2, key_prefix)
                        item_map[k] = child
                    else:
                        item_map[k] = None
                    if idx < len(tokens) and tokens[idx][1] > seq_indent and not tokens[idx][2].startswith("-"):
                        more, idx = parse_map(idx, tokens[idx][1], key_prefix)
                        if isinstance(more, dict):
                            item_map.update(more)
                    arr.append(item_map)
                else:
                    arr.append(_parse_yaml_scalar(rest))
        return arr, idx

    def parse_map(idx: int, map_indent: int, key_prefix: str) -> tuple[dict[str, Any], int]:
        obj: dict[str, Any] = {}
        while idx < len(tokens):
            lineno, indent, txt = tokens[idx]
            if indent != map_indent or txt.startswith("- ") or txt == "-":
                break
            kv = _split_yaml_key_val(txt)
            if kv is None:
                idx += 1
                continue
            k_raw, v_raw = kv
            k = str(_parse_yaml_scalar(k_raw))
            full_key = f"{key_prefix}.{k}" if key_prefix else k
            path_lines[full_key] = lineno
            idx += 1
            if v_raw in ("|", ">", "|-", ">-"):
                block_lines: list[str] = []
                if idx < len(tokens) and tokens[idx][1] > map_indent:
                    b_indent = tokens[idx][1]
                    while idx < len(tokens) and tokens[idx][1] >= b_indent:
                        block_lines.append(tokens[idx][2])
                        idx += 1
                obj[k] = "\n".join(block_lines)
            elif v_raw:
                obj[k] = _parse_yaml_scalar(v_raw)
            else:
                if idx < len(tokens) and (
                    tokens[idx][1] > map_indent
                    or (tokens[idx][1] == map_indent and (tokens[idx][2].startswith("- ") or tokens[idx][2] == "-"))
                ):
                    child, idx = parse_block(idx, tokens[idx][1], full_key)
                    obj[k] = child
                else:
                    obj[k] = None
        return obj, idx

    if not tokens:
        return {}, path_lines
    parsed, _ = parse_block(0, 0)
    return parsed, path_lines


def sanitize_mermaid_id(raw: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", raw)
    if not cleaned or not cleaned[0].isalpha():
        cleaned = "n_" + cleaned
    return re.sub(r"_+", "_", cleaned)


def sanitize_mermaid_label(label: str) -> str:
    return label.replace('"', "'").replace("\n", " ").replace("\r", "").strip()


def validate_mermaid_blocks(markdown_text: str) -> list[str]:
    """Validate Mermaid code fences for common syntax issues."""
    errors: list[str] = []
    lines = markdown_text.splitlines()
    in_block = False
    block_start = 0
    block_lines: list[str] = []

    def check_block(start_line: int, content: list[str]) -> None:
        non_empty = [ln.strip() for ln in content if ln.strip() and not ln.strip().startswith("%%")]
        if not non_empty:
            errors.append(f"Empty mermaid block at line {start_line}")
            return
        header = non_empty[0]
        valid_headers = ("flowchart ", "graph ", "erDiagram", "sequenceDiagram", "classDiagram", "stateDiagram")
        if not header.startswith(valid_headers):
            errors.append(f"Invalid mermaid header '{header}' at line {start_line}")
            return
        is_er = header.startswith("erDiagram")
        for offset, ln in enumerate(non_empty[1:], start=1):
            if ln in ("end", "direction LR", "direction TD") or ln.startswith(
                ("subgraph ", "classDef ", "class ", "style ", "linkStyle ")
            ):
                continue
            if ln.count('"') % 2 != 0:
                errors.append(f"Unbalanced quotes in mermaid line '{ln}' (block line {start_line + offset})")
            if is_er:
                if "--" in ln or ".." in ln:
                    continue
                if "{" in ln and "}" in ln:
                    continue
                if "{" in ln:
                    ent = ln.split("{", 1)[0].strip()
                    if not re.match(r"^[A-Za-z0-9_]+$", ent):
                        errors.append(f"Invalid erDiagram entity '{ent}' at block line {start_line + offset}")
            else:
                stripped_quotes = re.sub(r'"[^"]*"', '""', ln)
                if "{" in stripped_quotes or "}" in stripped_quotes:
                    errors.append(
                        f"Unquoted braces '{{}}' outside string in mermaid line '{ln}' (block line {start_line + offset})"
                    )

    for i, line in enumerate(lines, start=1):
        s = line.strip()
        if not in_block and s == "```mermaid":
            in_block = True
            block_start = i
            block_lines = []
        elif in_block and s == "```":
            in_block = False
            check_block(block_start, block_lines)
        elif in_block:
            block_lines.append(line)

    if in_block:
        errors.append(f"Unclosed mermaid fence starting at line {block_start}")
    return errors
