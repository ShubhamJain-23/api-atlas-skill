#!/usr/bin/env python3
"""Export runnable API test scripts (bash, pytest, node) in topological dependency order."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from _common import read_csv_rows, redact_obj, topo_sort_endpoints  # noqa: E402


def _load_data(out_dir: Path) -> tuple[list[dict[str, str]], dict[str, list[dict[str, str]]], dict[str, dict[str, Any]]]:
    ep_rows = [e for e in read_csv_rows(out_dir / "endpoints.csv") if e.get("test_status") != "Removed"]
    case_rows = read_csv_rows(out_dir / "test-cases.csv")
    cases_by_api: dict[str, list[dict[str, str]]] = {}
    for c in case_rows:
        if c.get("test_status") != "Removed":
            cases_by_api.setdefault(c["api_id"], []).append(c)

    inv_by_id: dict[str, dict[str, Any]] = {}
    inv_file = out_dir / "inventory.json"
    if inv_file.is_file():
        inv_doc = json.loads(inv_file.read_text(encoding="utf-8"))
        inv_by_id = {e["api_id"]: e for e in (inv_doc.get("endpoints") or [])}

    return ep_rows, cases_by_api, inv_by_id


def _filter_eps(ep_rows: list[dict[str, str]], resource: str = "", prefix: str = "") -> list[dict[str, str]]:
    if resource:
        return [e for e in ep_rows if e["resource"].lower() == resource.lower()]
    if prefix:
        pref = "/" + prefix.strip().strip("/")
        return [e for e in ep_rows if e["path"] == pref or e["path"].startswith(pref + "/")]
    return ep_rows


def _export_bash(ep_rows: list[dict[str, str]], cases_by_api: dict[str, list[dict[str, str]]], inv_by_id: dict[str, dict[str, Any]]) -> str:
    order, _ = topo_sort_endpoints(ep_rows)
    ep_by_id = {e["api_id"]: e for e in ep_rows}
    lines = [
        "#!/usr/bin/env bash",
        "set -euo pipefail",
        "",
        'BASE_URL="${API_BASE_URL:-http://localhost:3000}"',
        'TOKEN="${API_ATLAS_TOKEN:-}"',
        'PASS=0',
        'FAIL=0',
        "",
        "run_case() {",
        '  local case_id="$1" method="$2" path="$3" expected="$4" auth_mode="$5" body="$6"',
        '  local url="${BASE_URL%/}${path}"',
        '  local -a args=(-sS -o /tmp/api_atlas_resp.json -w "%{http_code}" -X "$method")',
        '  if [[ "$auth_mode" == "with_auth" && -n "$TOKEN" ]]; then',
        '    args+=(-H "Authorization: Bearer ${TOKEN}")',
        "  fi",
        '  if [[ -n "$body" ]]; then',
        '    args+=(-H "Content-Type: application/json" -d "$body")',
        "  fi",
        '  local code',
        '  code=$(curl "${args[@]}" "$url")',
        '  if [[ "$code" == "$expected" ]]; then',
        '    echo "[PASS] $case_id $method $path -> $code"',
        "    PASS=$((PASS + 1))",
        "  else",
        '    echo "[FAIL] $case_id $method $path -> expected $expected, got $code"',
        "    FAIL=$((FAIL + 1))",
        "  fi",
        "}",
        "",
    ]
    for aid in order:
        ep = ep_by_id[aid]
        inv = inv_by_id.get(aid, {})
        for c in cases_by_api.get(aid, []):
            ctype = c["case_type"].strip().lower()
            path_expr = re.sub(r"\{([A-Za-z0-9_]+)\}", "${RESOURCE_ID:-1}", ep["path"])
            if ctype == "invalid input" and ep["method"] == "GET" and "{" in ep["path"]:
                path_expr = re.sub(r"\{([A-Za-z0-9_]+)\}", "__invalid__", ep["path"])
            auth_mode = "no_auth" if (ctype == "unauthorized" or ep["auth"] not in ("token", "role")) else "with_auth"
            body = ""
            if ep["method"] in ("POST", "PUT", "PATCH"):
                payload = {"__invalid__": None} if ctype == "invalid input" else (redact_obj(inv.get("request_example")) or {})
                body = json.dumps(payload, separators=(",", ":"))
            lines.append(
                f"run_case {json.dumps(c['case_id'])} {json.dumps(ep['method'])} {json.dumps(path_expr)} "
                f"{json.dumps(c['expected_code'])} {json.dumps(auth_mode)} {json.dumps(body)}"
            )
    lines.extend(["", 'echo "Summary: $PASS passed, $FAIL failed"', '[[ "$FAIL" -eq 0 ]]'])
    return "\n".join(lines) + "\n"


def _export_pytest(ep_rows: list[dict[str, str]], cases_by_api: dict[str, list[dict[str, str]]], inv_by_id: dict[str, dict[str, Any]]) -> str:
    order, _ = topo_sort_endpoints(ep_rows)
    ep_by_id = {e["api_id"]: e for e in ep_rows}
    cases_payload: list[dict[str, Any]] = []
    for aid in order:
        ep = ep_by_id[aid]
        inv = inv_by_id.get(aid, {})
        for c in cases_by_api.get(aid, []):
            cases_payload.append({
                "case_id": c["case_id"],
                "api_id": aid,
                "method": ep["method"],
                "path": ep["path"],
                "auth": ep["auth"],
                "case_type": c["case_type"],
                "expected_code": int(c["expected_code"]) if str(c["expected_code"]).isdigit() else 200,
                "request_example": redact_obj(inv.get("request_example")),
            })
    lines = [
        '"""Runnable API Atlas pytest suite (credentials read strictly from environment)."""',
        "",
        "import json",
        "import os",
        "import re",
        "import urllib.error",
        "import urllib.request",
        "import pytest",
        "",
        'BASE_URL = os.environ.get("API_BASE_URL", "http://localhost:3000").rstrip("/")',
        'TOKEN = os.environ.get("API_ATLAS_TOKEN", "")',
        "RUNTIME_VARS = {}",
        "",
        f"CASES = {json.dumps(cases_payload, indent=2)}",
        "",
        "",
        '@pytest.mark.parametrize("case", CASES, ids=lambda c: f"{c[\'case_id\']} {c[\'api_id\']} [{c[\'case_type\']}]")',
        "def test_api_atlas_case(case):",
        '    ctype = case["case_type"].lower()',
        '    method = case["method"]',
        '    path = re.sub(r"\\{([^}]+)\\}", lambda m: "__invalid__" if (ctype == "invalid input" and method == "GET") else str(RUNTIME_VARS.get(m.group(1), RUNTIME_VARS.get("id", "1"))), case["path"])',
        '    headers = {"Accept": "application/json"}',
        '    if ctype != "unauthorized" and case["auth"] in ("token", "role") and TOKEN:',
        '        headers["Authorization"] = f"Bearer {TOKEN}"',
        "    data = None",
        '    if method in ("POST", "PUT", "PATCH"):',
        '        payload = {"__invalid__": None} if ctype == "invalid input" else (case["request_example"] or {})',
        '        data = json.dumps(payload).encode("utf-8")',
        '        headers["Content-Type"] = "application/json"',
        '    req = urllib.request.Request(f"{BASE_URL}{path}", data=data, headers=headers, method=method)',
        "    try:",
        "        with urllib.request.urlopen(req, timeout=10) as resp:",
        "            status = resp.status",
        '            raw = resp.read().decode("utf-8", errors="replace")',
        "    except urllib.error.HTTPError as err:",
        "        status = err.code",
        "        raw = \"\"",
        '    assert status == case["expected_code"], f"Expected {case[\'expected_code\']}, got {status}"',
        '    if ctype == "success" and raw.strip().startswith("{"):',
        "        body = json.loads(raw)",
        '        if isinstance(body, dict) and body.get("id") is not None:',
        '            RUNTIME_VARS["id"] = str(body["id"])',
        "",
    ]
    return "\n".join(lines)


def _export_node(ep_rows: list[dict[str, str]], cases_by_api: dict[str, list[dict[str, str]]], inv_by_id: dict[str, dict[str, Any]]) -> str:
    order, _ = topo_sort_endpoints(ep_rows)
    ep_by_id = {e["api_id"]: e for e in ep_rows}
    cases_payload: list[dict[str, Any]] = []
    for aid in order:
        ep = ep_by_id[aid]
        inv = inv_by_id.get(aid, {})
        for c in cases_by_api.get(aid, []):
            cases_payload.append({
                "case_id": c["case_id"],
                "api_id": aid,
                "method": ep["method"],
                "path": ep["path"],
                "auth": ep["auth"],
                "case_type": c["case_type"],
                "expected_code": int(c["expected_code"]) if str(c["expected_code"]).isdigit() else 200,
                "request_example": redact_obj(inv.get("request_example")),
            })
    lines = [
        "// Runnable API Atlas Node.js test suite (node --test)",
        'import test from "node:test";',
        'import assert from "node:assert/strict";',
        "",
        'const BASE_URL = (process.env.API_BASE_URL || "http://localhost:3000").replace(/\\/+$/, "");',
        'const TOKEN = process.env.API_ATLAS_TOKEN || "";',
        "const runtimeVars = {};",
        "",
        f"const CASES = {json.dumps(cases_payload, indent=2)};",
        "",
        "for (const c of CASES) {",
        '  test(`${c.case_id} ${c.api_id} [${c.case_type}]`, async () => {',
        "    const ctype = c.case_type.toLowerCase();",
        '    const path = c.path.replace(/\\{([^}]+)\\}/g, (_, k) => (ctype === "invalid input" && c.method === "GET" ? "__invalid__" : String(runtimeVars[k] || runtimeVars.id || "1")));',
        '    const headers = { Accept: "application/json" };',
        '    if (ctype !== "unauthorized" && (c.auth === "token" || c.auth === "role") && TOKEN) {',
        '      headers.Authorization = `Bearer ${TOKEN}`;',
        "    }",
        '    const init = { method: c.method, headers };',
        '    if (["POST", "PUT", "PATCH"].includes(c.method)) {',
        '      headers["Content-Type"] = "application/json";',
        '      init.body = JSON.stringify(ctype === "invalid input" ? { __invalid__: null } : (c.request_example || {}));',
        "    }",
        "    const res = await fetch(`${BASE_URL}${path}`, init);",
        "    assert.equal(res.status, c.expected_code);",
        '    if (ctype === "success") {',
        "      const txt = await res.text();",
        '      if (txt.trim().startsWith("{")) {',
        "        const parsed = JSON.parse(txt);",
        '        if (parsed && parsed.id !== undefined) runtimeVars.id = String(parsed.id);',
        "      }",
        "    }",
        "  });",
        "}",
        "",
    ]
    return "\n".join(lines)


def export_scripts(out_dir: Path, fmt: str = "bash", out_file: str = "", resource: str = "", prefix: str = "") -> Path:
    ep_rows, cases_by_api, inv_by_id = _load_data(out_dir)
    filtered = _filter_eps(ep_rows, resource=resource, prefix=prefix)
    if fmt == "bash":
        content = _export_bash(filtered, cases_by_api, inv_by_id)
        default_name = "run-tests.sh"
    elif fmt == "pytest":
        content = _export_pytest(filtered, cases_by_api, inv_by_id)
        default_name = "test_api_atlas.py"
    elif fmt == "node":
        content = _export_node(filtered, cases_by_api, inv_by_id)
        default_name = "api-atlas.test.mjs"
    else:
        raise ValueError(f"Unsupported format '{fmt}'. Choose bash, pytest, or node.")

    dest = Path(out_file).resolve() if out_file else (out_dir / default_name)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(content, encoding="utf-8")
    return dest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Export runnable API test scripts from api-atlas.")
    parser.add_argument("project_dir", nargs="?", default=".", help="Project root directory")
    parser.add_argument("--out-dir", default="", help="api-atlas directory")
    parser.add_argument("--format", default="bash", choices=["bash", "pytest", "node"], help="Script format")
    parser.add_argument("--out", default="", help="Destination script file path")
    parser.add_argument("--resource", default="", help="Filter by resource")
    parser.add_argument("--prefix", default="", help="Filter by path prefix")
    args = parser.parse_args(argv)

    project = Path(args.project_dir).resolve()
    out_dir = Path(args.out_dir).resolve() if args.out_dir else (project / "api-atlas")
    dest = export_scripts(out_dir, fmt=args.format, out_file=args.out, resource=args.resource, prefix=args.prefix)
    print(f"Exported runnable {args.format} test script -> {dest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
