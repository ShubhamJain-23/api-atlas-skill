import fs from "node:fs";
import path from "node:path";
import { readCsvRows, redactObj, topoSortEndpoints } from "./common.js";

function loadData(outDir) {
  const epRows = readCsvRows(path.join(outDir, "endpoints.csv")).filter((e) => e.test_status !== "Removed");
  const caseRows = readCsvRows(path.join(outDir, "test-cases.csv"));
  const casesByApi = {};
  for (const c of caseRows) {
    if (c.test_status !== "Removed") {
      if (!casesByApi[c.api_id]) casesByApi[c.api_id] = [];
      casesByApi[c.api_id].push(c);
    }
  }
  let invById = {};
  const invFile = path.join(outDir, "inventory.json");
  if (fs.existsSync(invFile)) {
    const doc = JSON.parse(fs.readFileSync(invFile, "utf8"));
    invById = Object.fromEntries((doc.endpoints || []).map((e) => [e.api_id, e]));
  }
  return { epRows, casesByApi, invById };
}

function filterEps(epRows, resource = "", prefix = "") {
  if (resource) return epRows.filter((e) => e.resource.toLowerCase() === resource.toLowerCase());
  if (prefix) {
    const pref = "/" + prefix.trim().replace(/^\/+|\/+$/g, "");
    return epRows.filter((e) => e.path === pref || e.path.startsWith(pref + "/"));
  }
  return epRows;
}

function buildCasesPayload(epRows, casesByApi, invById) {
  const { order } = topoSortEndpoints(epRows);
  const epById = Object.fromEntries(epRows.map((e) => [e.api_id, e]));
  const payload = [];
  for (const aid of order) {
    const ep = epById[aid];
    const inv = invById[aid] || {};
    for (const c of casesByApi[aid] || []) {
      payload.push({
        case_id: c.case_id,
        api_id: aid,
        method: ep.method,
        path: ep.path,
        auth: ep.auth,
        case_type: c.case_type,
        expected_code: /^\d+$/.test(String(c.expected_code)) ? Number.parseInt(c.expected_code, 10) : 200,
        request_example: redactObj(inv.request_example ?? null),
      });
    }
  }
  return payload;
}

function exportBash(epRows, casesByApi, invById) {
  const { order } = topoSortEndpoints(epRows);
  const epById = Object.fromEntries(epRows.map((e) => [e.api_id, e]));
  const lines = [
    "#!/usr/bin/env bash",
    "set -euo pipefail",
    "",
    'BASE_URL="${API_BASE_URL:-http://localhost:3000}"',
    'TOKEN="${API_ATLAS_TOKEN:-}"',
    "PASS=0",
    "FAIL=0",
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
    "  local code",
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
  ];
  for (const aid of order) {
    const ep = epById[aid];
    const inv = invById[aid] || {};
    for (const c of casesByApi[aid] || []) {
      const ctype = c.case_type.trim().toLowerCase();
      let pathExpr = ep.path.replace(/\{([A-Za-z0-9_]+)\}/g, "${RESOURCE_ID:-1}");
      if (ctype === "invalid input" && ep.method === "GET" && ep.path.includes("{")) {
        pathExpr = ep.path.replace(/\{([A-Za-z0-9_]+)\}/g, "__invalid__");
      }
      const authMode = ctype === "unauthorized" || !["token", "role"].includes(ep.auth) ? "no_auth" : "with_auth";
      let body = "";
      if (["POST", "PUT", "PATCH"].includes(ep.method)) {
        const payload = ctype === "invalid input" ? { __invalid__: null } : redactObj(inv.request_example) || {};
        body = JSON.stringify(payload);
      }
      lines.push(
        `run_case ${JSON.stringify(c.case_id)} ${JSON.stringify(ep.method)} ${JSON.stringify(pathExpr)} ` +
          `${JSON.stringify(c.expected_code)} ${JSON.stringify(authMode)} ${JSON.stringify(body)}`
      );
    }
  }
  lines.push("", 'echo "Summary: $PASS passed, $FAIL failed"', '[[ "$FAIL" -eq 0 ]]', "");
  return lines.join("\n");
}

function exportPytest(epRows, casesByApi, invById) {
  const payload = buildCasesPayload(epRows, casesByApi, invById);
  return [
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
    `CASES = ${JSON.stringify(payload, null, 2)}`,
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
    '        raw = ""',
    '    assert status == case["expected_code"], f"Expected {case[\'expected_code\']}, got {status}"',
    '    if ctype == "success" and raw.strip().startswith("{"):',
    "        body = json.loads(raw)",
    '        if isinstance(body, dict) and body.get("id") is not None:',
    '            RUNTIME_VARS["id"] = str(body["id"])',
    "",
  ].join("\n");
}

function exportNode(epRows, casesByApi, invById) {
  const payload = buildCasesPayload(epRows, casesByApi, invById);
  return [
    "// Runnable API Atlas Node.js test suite (node --test)",
    'import test from "node:test";',
    'import assert from "node:assert/strict";',
    "",
    'const BASE_URL = (process.env.API_BASE_URL || "http://localhost:3000").replace(/\\/+$/, "");',
    'const TOKEN = process.env.API_ATLAS_TOKEN || "";',
    "const runtimeVars = {};",
    "",
    `const CASES = ${JSON.stringify(payload, null, 2)};`,
    "",
    "for (const c of CASES) {",
    "  test(`${c.case_id} ${c.api_id} [${c.case_type}]`, async () => {",
    "    const ctype = c.case_type.toLowerCase();",
    '    const path = c.path.replace(/\\{([^}]+)\\}/g, (_, k) => (ctype === "invalid input" && c.method === "GET" ? "__invalid__" : String(runtimeVars[k] || runtimeVars.id || "1")));',
    '    const headers = { Accept: "application/json" };',
    '    if (ctype !== "unauthorized" && (c.auth === "token" || c.auth === "role") && TOKEN) {',
    "      headers.Authorization = `Bearer ${TOKEN}`;",
    "    }",
    "    const init = { method: c.method, headers };",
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
  ].join("\n");
}

export function exportScripts(outDir, fmt = "bash", outFile = "", resource = "", prefix = "") {
  const { epRows, casesByApi, invById } = loadData(outDir);
  const filtered = filterEps(epRows, resource, prefix);
  let content;
  let defaultName;
  if (fmt === "bash") {
    content = exportBash(filtered, casesByApi, invById);
    defaultName = "run-tests.sh";
  } else if (fmt === "pytest") {
    content = exportPytest(filtered, casesByApi, invById);
    defaultName = "test_api_atlas.py";
  } else if (fmt === "node") {
    content = exportNode(filtered, casesByApi, invById);
    defaultName = "api-atlas.test.mjs";
  } else {
    throw new Error(`Unsupported format '${fmt}'. Choose bash, pytest, or node.`);
  }
  const dest = outFile ? path.resolve(outFile) : path.join(outDir, defaultName);
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.writeFileSync(dest, content, "utf8");
  return dest;
}
