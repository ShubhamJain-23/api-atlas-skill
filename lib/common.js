import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const ENDPOINT_COLUMNS = [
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
];

export const TEST_CASE_COLUMNS = [
  "case_id",
  "api_id",
  "case_type",
  "expected_code",
  "actual_code",
  "test_status",
  "last_tested",
  "notes",
];

export const VALID_CASE_STATUSES = [
  "Not tested",
  "Passed",
  "Failed",
  "Blocked",
  "Needs retest",
  "Removed",
];

export const VALID_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
export const MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
export const METHOD_ORDER = Object.fromEntries(
  ["POST", "GET", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].map((m, i) => [m, i])
);

export const IGNORE_DIRS = new Set([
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
]);

const SECRET_FILE_NAMES = new Set([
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
]);

const SECRET_EXTENSIONS = new Set([".pem", ".key", ".p12", ".pfx", ".jks", ".keystore"]);
const API_PREFIX_SKIP = new Set(["api", "rest", "v1", "v2", "v3", "v4"]);

const SECRET_PATTERNS = [
  [/(Bearer\s+)[A-Za-z0-9\-._~+/]+=*/gi, "$1[REDACTED]"],
  [/(Basic\s+)[A-Za-z0-9+/=]+/gi, "$1[REDACTED]"],
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, "[REDACTED_JWT]"],
  [/\bAKIA[0-9A-Z]{16}\b/g, "[REDACTED_AWS_KEY]"],
  [/\b(?:sk|pk)_(?:live|test)_[A-Za-z0-9]{12,}\b/g, "[REDACTED_API_KEY]"],
  [/\bsk-[A-Za-z0-9_-]{16,}\b/g, "[REDACTED_API_KEY]"],
  [/\bgh[pousr]_[A-Za-z0-9]{20,}\b/g, "[REDACTED_GH_TOKEN]"],
  [/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, "[REDACTED_SLACK_TOKEN]"],
  [
    /(["']?(?:password|passwd|secret|token|api[_-]?key|access[_-]?token|refresh[_-]?token|private[_-]?key|authorization)["']?\s*[:=]\s*["'])([^"'\n]{3,})(["'])/gi,
    "$1[REDACTED]$3",
  ],
];

const STATIC_ASSET_EXTS = new Set([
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
]);

const UUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const HEX_ID_RE = /^[0-9a-fA-F]{24}$/;
const NUMERIC_ID_RE = /^\d+$/;

export function isSecretFile(filePath) {
  const base = path.basename(filePath).toLowerCase();
  if (SECRET_FILE_NAMES.has(base) || (base.startsWith(".env.") && base !== ".env.example")) {
    return true;
  }
  return SECRET_EXTENSIONS.has(path.extname(base));
}

export function shouldSkipDir(name) {
  return IGNORE_DIRS.has(name) || (name.startsWith(".") && name !== ".well-known");
}

export function redactSecrets(text) {
  if (!text || typeof text !== "string") return text;
  let out = text;
  for (const [re, repl] of SECRET_PATTERNS) {
    out = out.replace(re, repl);
  }
  return out;
}

export function redactObj(obj) {
  if (typeof obj === "string") return redactSecrets(obj);
  if (Array.isArray(obj)) return obj.map((x) => redactObj(x));
  if (obj && typeof obj === "object") {
    const sensitive = new Set([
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
    ]);
    const cleaned = {};
    for (const [k, v] of Object.entries(obj)) {
      if (sensitive.has(k.toLowerCase()) && typeof v === "string" && v) {
        cleaned[k] = "[REDACTED]";
      } else {
        cleaned[k] = redactObj(v);
      }
    }
    return cleaned;
  }
  return obj;
}

function normalizeSegment(seg) {
  if (seg.startsWith("{{") && seg.endsWith("}}")) {
    return `{${seg.slice(2, -2).trim()}}`;
  }
  if (seg.startsWith("{") && seg.endsWith("}")) {
    const inner = seg.slice(1, -1).split(":", 1)[0].trim();
    return `{${inner || "id"}}`;
  }
  if (seg.startsWith("<") && seg.endsWith(">")) {
    let inner = seg.slice(1, -1);
    if (inner.includes(":")) inner = inner.split(":", 2)[1];
    return `{${inner.trim() || "id"}}`;
  }
  if (seg.startsWith("[[...") && seg.endsWith("]]")) {
    return `{${seg.slice(5, -2).trim()}}`;
  }
  if (seg.startsWith("[...") && seg.endsWith("]")) {
    return `{${seg.slice(4, -1).trim()}}`;
  }
  if (seg.startsWith("[") && seg.endsWith("]")) {
    return `{${seg.slice(1, -1).trim()}}`;
  }
  if (seg.startsWith(":")) {
    let name = seg.slice(1);
    name = name.replace(/\(.*\)$/, "").replace(/[?*+]+$/, "");
    return `{${name || "id"}}`;
  }
  const m = seg.match(/^\(\?P<([^>]+)>.*\)$/);
  if (m) return `{${m[1]}}`;
  return seg;
}

export function normalizePath(rawPath, prefix = "") {
  let p = (rawPath || "").trim();
  if (!p) p = "/";

  if (/^https?:\/\//i.test(p)) {
    try {
      p = new URL(p).pathname || "/";
    } catch {
      p = "/";
    }
  } else if (p.startsWith("{{") && p.includes("}}")) {
    const idx = p.indexOf("}}");
    const after = p.slice(idx + 2);
    if (after.startsWith("/") || !after) p = after || "/";
  }

  p = p.split("?", 1)[0].split("#", 1)[0].trim();

  if (prefix) {
    const pref = normalizePath(prefix);
    if (pref !== "/") {
      if (!p.startsWith("/")) p = "/" + p;
      p = p === "/" ? pref : pref.replace(/\/+$/, "") + p;
    }
  }

  if (!p.startsWith("/")) p = "/" + p;
  p = p.replace(/\/+/g, "/");
  if (p.length > 1 && p.endsWith("/")) p = p.replace(/\/+$/, "");

  const segs = [];
  for (const s of p.split("/")) {
    if (!s) continue;
    segs.push(normalizeSegment(s));
  }
  return "/" + segs.join("/");
}

export function normalizeConcreteTrafficPath(rawPath) {
  const p = normalizePath(rawPath);
  if (p === "/") return "/";
  const out = p
    .replace(/^\/+/, "")
    .split("/")
    .map((seg) => (UUID_RE.test(seg) || HEX_ID_RE.test(seg) || NUMERIC_ID_RE.test(seg) ? "{id}" : seg));
  return "/" + out.join("/");
}

export function isStaticAssetPath(rawPath) {
  const p = rawPath.split("?", 1)[0].toLowerCase();
  if (p.startsWith("/static/") || p.startsWith("/assets/") || p.startsWith("/_next/") || p.startsWith("/favicon")) {
    return true;
  }
  return STATIC_ASSET_EXTS.has(path.extname(p));
}

export function structuralPathKey(rawPath) {
  const norm = normalizePath(rawPath);
  if (norm === "/") return "/";
  const segs = norm
    .replace(/^\/+/, "")
    .split("/")
    .map((s) => (s.startsWith("{") && s.endsWith("}") ? "{*}" : s));
  return "/" + segs.join("/");
}

export function computeHierarchy(rawPath) {
  const norm = normalizePath(rawPath);
  if (norm === "/") return { resource: "root", parent_path: "/", depth: 1 };
  const segs = norm.replace(/^\/+/, "").split("/");
  const depth = segs.length;
  const parent_path = depth === 1 ? "/" : "/" + segs.slice(0, -1).join("/");
  let resource = "root";
  for (const seg of segs) {
    const clean = seg.replace(/[{}]/g, "").toLowerCase();
    if (seg.startsWith("{") && seg.endsWith("}")) continue;
    if (API_PREFIX_SKIP.has(clean) || /^v\d+$/.test(clean)) continue;
    resource = clean;
    break;
  }
  if (resource === "root") {
    resource = segs[0].replace(/[{}]/g, "").toLowerCase() || "root";
  }
  return { resource, parent_path, depth };
}

export function makeApiId(method, rawPath) {
  return `${method.toUpperCase().trim()} ${normalizePath(rawPath)}`;
}

export function parseDependsOn(raw) {
  if (!raw || !raw.trim()) return [];
  const parts = raw
    .split(/[;|]/)
    .map((s) => s.trim())
    .filter(Boolean);
  if (parts.length === 1 && parts[0].includes(",")) {
    const cparts = parts[0]
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    if (cparts.every((cp) => /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\//.test(cp))) {
      return cparts;
    }
  }
  return parts;
}

export function formatDependsOn(deps) {
  const seen = [];
  for (const d of deps || []) {
    const t = String(d).trim();
    if (t && !seen.includes(t)) seen.push(t);
  }
  return seen.join("; ");
}

export function computeEndpointStatus(caseStatuses, exists = true) {
  if (!exists) return "Removed";
  const active = caseStatuses.filter((s) => s !== "Removed");
  if (!active.length) return "Not tested";
  for (const st of ["Failed", "Needs retest", "Blocked"]) {
    if (active.includes(st)) return st;
  }
  if (active.every((s) => s === "Passed")) return "Passed";
  if (active.some((s) => s === "Passed")) return "Partial";
  return "Not tested";
}

export function readCsvRows(filePath) {
  if (!fs.existsSync(filePath)) return [];
  const raw = fs.readFileSync(filePath, "utf8");
  const records = [];
  let row = [];
  let field = "";
  let inQuotes = false;

  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (inQuotes) {
      if (ch === '"') {
        if (raw[i + 1] === '"') {
          field += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ",") {
      row.push(field);
      field = "";
    } else if (ch === "\r" && raw[i + 1] === "\n") {
      row.push(field);
      records.push(row);
      row = [];
      field = "";
      i += 1;
    } else if (ch === "\n" || ch === "\r") {
      row.push(field);
      records.push(row);
      row = [];
      field = "";
    } else {
      field += ch;
    }
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    records.push(row);
  }
  if (!records.length) return [];
  const headers = records[0];
  return records.slice(1).filter((r) => r.some((x) => x !== "")).map((r) => {
    const obj = {};
    headers.forEach((h, idx) => {
      obj[h] = r[idx] ?? "";
    });
    return obj;
  });
}

function escapeCsvCell(val) {
  const s = val === null || val === undefined ? "" : String(val);
  if (/[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

export function writeCsvRows(filePath, columns, rows) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const lines = [columns.join(",")];
  for (const row of rows) {
    lines.push(columns.map((c) => escapeCsvCell(row[c] ?? "")).join(","));
  }
  fs.writeFileSync(filePath, lines.join("\n") + "\n", "utf8");
}

export function compareEndpoints(a, b) {
  const ra = String(a.resource || "root");
  const rb = String(b.resource || "root");
  if (ra !== rb) return ra < rb ? -1 : 1;
  const pa = String(a.path || "/");
  const pb = String(b.path || "/");
  const la = pa.split("/").length;
  const lb = pb.split("/").length;
  if (la !== lb) return la - lb;
  if (pa !== pb) return pa < pb ? -1 : 1;
  const ma = String(a.method || "GET").toUpperCase();
  const mb = String(b.method || "GET").toUpperCase();
  const oa = METHOD_ORDER[ma] ?? 99;
  const ob = METHOD_ORDER[mb] ?? 99;
  if (oa !== ob) return oa - ob;
  return ma < mb ? -1 : ma > mb ? 1 : 0;
}

export function topoSortEndpoints(endpoints) {
  const byId = Object.fromEntries(endpoints.map((e) => [e.api_id, e]));
  const orderedInput = [...endpoints].sort(compareEndpoints).map((e) => e.api_id);
  const depsMap = {};
  for (const aid of orderedInput) {
    const rawDeps = byId[aid].depends_on ?? "";
    const deps = Array.isArray(rawDeps) ? rawDeps : parseDependsOn(String(rawDeps));
    depsMap[aid] = deps.filter((d) => byId[d] && d !== aid);
  }
  const visited = {};
  const order = [];
  const cycles = [];

  function dfs(node, stack) {
    const state = visited[node] || 0;
    if (state === 2) return;
    if (state === 1) {
      const idx = stack.indexOf(node);
      if (idx !== -1) cycles.push([...stack.slice(idx), node]);
      return;
    }
    visited[node] = 1;
    stack.push(node);
    for (const dep of depsMap[node] || []) dfs(dep, stack);
    stack.pop();
    visited[node] = 2;
    order.push(node);
  }

  for (const aid of orderedInput) {
    if (!visited[aid]) dfs(aid, []);
  }
  return { order, cycles };
}

export function classifyEnvironment(baseUrl, envOverride = null) {
  if (envOverride) {
    const ev = envOverride.trim().toLowerCase();
    if (["local", "localhost", "dev"].includes(ev)) return "local";
    if (["staging", "stage", "qa", "sandbox", "test", "shared"].includes(ev)) return "staging";
    if (["prod", "production", "live"].includes(ev)) return "production";
  }
  let host = "";
  try {
    host = new URL(baseUrl).hostname.toLowerCase();
  } catch {
    host = "";
  }
  if (["localhost", "127.0.0.1", "0.0.0.0", "::1", "host.docker.internal"].includes(host) || host.endsWith(".local")) {
    return "local";
  }
  if (["staging", "stage", "sandbox", "dev.", "-dev", "qa.", "-qa", "test.", "-test"].some((t) => host.includes(t))) {
    return "staging";
  }
  return "production";
}

function canonicalJson(val) {
  if (Array.isArray(val)) return `[${val.map(canonicalJson).join(",")}]`;
  if (val && typeof val === "object") {
    return `{${Object.keys(val)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonicalJson(val[k])}`)
      .join(",")}}`;
  }
  return JSON.stringify(val);
}

export function stableHash(data) {
  return crypto.createHash("sha256").update(canonicalJson(data), "utf8").digest("hex").slice(0, 16);
}

// ---------------------------------------------------------------------------
// Zero-dep YAML subset parser for OpenAPI / Swagger
// ---------------------------------------------------------------------------

function stripYamlComment(line) {
  let inS = false;
  let inD = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === "'" && !inD) inS = !inS;
    else if (ch === '"' && !inS && (i === 0 || line[i - 1] !== "\\")) inD = !inD;
    else if (ch === "#" && !inS && !inD && (i === 0 || /\s/.test(line[i - 1]))) {
      return line.slice(0, i).trimEnd();
    }
  }
  return line.trimEnd();
}

function splitTopLevel(text, sep = ",") {
  const parts = [];
  let cur = "";
  let depth = 0;
  let inS = false;
  let inD = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === "'" && !inD) inS = !inS;
    else if (ch === '"' && !inS && (i === 0 || text[i - 1] !== "\\")) inD = !inD;
    else if (!inS && !inD) {
      if (ch === "[" || ch === "{") depth += 1;
      else if (ch === "]" || ch === "}") depth = Math.max(0, depth - 1);
      else if (ch === sep && depth === 0) {
        parts.push(cur.trim());
        cur = "";
        continue;
      }
    }
    cur += ch;
  }
  if (cur.trim()) parts.push(cur.trim());
  return parts;
}

function splitYamlKeyVal(line) {
  let inS = false;
  let inD = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === "'" && !inD) inS = !inS;
    else if (ch === '"' && !inS && (i === 0 || line[i - 1] !== "\\")) inD = !inD;
    else if (ch === ":" && !inS && !inD) {
      if (i + 1 === line.length || /\s/.test(line[i + 1])) {
        return [line.slice(0, i).trim(), line.slice(i + 1).trim()];
      }
    }
  }
  return null;
}

function parseYamlScalar(val) {
  const s = val.trim();
  if (!s || ["null", "Null", "NULL", "~"].includes(s)) return null;
  if (["true", "True", "TRUE"].includes(s)) return true;
  if (["false", "False", "FALSE"].includes(s)) return false;
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    let inner = s.slice(1, -1);
    inner = s.startsWith('"')
      ? inner.replace(/\\"/g, '"').replace(/\\n/g, "\n").replace(/\\\\/g, "\\")
      : inner.replace(/''/g, "'");
    return inner;
  }
  if (s.startsWith("[") && s.endsWith("]")) {
    const inner = s.slice(1, -1).trim();
    return inner ? splitTopLevel(inner).map(parseYamlScalar) : [];
  }
  if (s.startsWith("{") && s.endsWith("}")) {
    const inner = s.slice(1, -1).trim();
    if (!inner) return {};
    const out = {};
    for (const item of splitTopLevel(inner)) {
      const kv = splitYamlKeyVal(item);
      if (kv) out[String(parseYamlScalar(kv[0]))] = parseYamlScalar(kv[1]);
    }
    return out;
  }
  if (/^-?\d+$/.test(s)) return Number.parseInt(s, 10);
  if (/^-?\d+\.\d+$/.test(s)) return Number.parseFloat(s);
  return s;
}

export function parseYamlLite(text) {
  const rawLines = text.split(/\r?\n/);
  const tokens = [];
  rawLines.forEach((raw, idx) => {
    const stripped = stripYamlComment(raw);
    const t = stripped.trim();
    if (!t || t === "---" || t === "...") return;
    const indent = stripped.length - stripped.trimStart().length;
    tokens.push({ lineno: idx + 1, indent, txt: stripped.trimStart() });
  });

  const pathLines = {};

  function parseBlock(idx, minIndent, keyPrefix = "") {
    if (idx >= tokens.length) return [{}, idx];
    const first = tokens[idx];
    if (first.txt.startsWith("- ") || first.txt === "-") return parseSeq(idx, first.indent, keyPrefix);
    return parseMap(idx, first.indent, keyPrefix);
  }

  function parseSeq(idx, seqIndent, keyPrefix) {
    const arr = [];
    while (idx < tokens.length) {
      const tok = tokens[idx];
      if (tok.indent !== seqIndent || !(tok.txt.startsWith("- ") || tok.txt === "-")) break;
      const rest = tok.txt === "-" ? "" : tok.txt.slice(2).trim();
      idx += 1;
      if (!rest) {
        if (idx < tokens.length && tokens[idx].indent > seqIndent) {
          const [child, nextIdx] = parseBlock(idx, seqIndent + 1, keyPrefix);
          arr.push(child);
          idx = nextIdx;
        } else {
          arr.push(null);
        }
      } else if (["|", ">", "|-", ">-"].includes(rest)) {
        const bl = [];
        if (idx < tokens.length && tokens[idx].indent > seqIndent) {
          const bi = tokens[idx].indent;
          while (idx < tokens.length && tokens[idx].indent >= bi) {
            bl.push(tokens[idx].txt);
            idx += 1;
          }
        }
        arr.push(bl.join("\n"));
      } else {
        const kv = splitYamlKeyVal(rest);
        if (kv) {
          const k = String(parseYamlScalar(kv[0]));
          const vRaw = kv[1];
          const itemMap = {};
          if (["|", ">", "|-", ">-"].includes(vRaw)) {
            const bl = [];
            if (idx < tokens.length && tokens[idx].indent > seqIndent + 1) {
              const bi = tokens[idx].indent;
              while (idx < tokens.length && tokens[idx].indent >= bi) {
                bl.push(tokens[idx].txt);
                idx += 1;
              }
            }
            itemMap[k] = bl.join("\n");
          } else if (vRaw) {
            itemMap[k] = parseYamlScalar(vRaw);
          } else if (idx < tokens.length && tokens[idx].indent > seqIndent + 1) {
            const [child, nextIdx] = parseBlock(idx, seqIndent + 2, keyPrefix);
            itemMap[k] = child;
            idx = nextIdx;
          } else {
            itemMap[k] = null;
          }
          if (idx < tokens.length && tokens[idx].indent > seqIndent && !tokens[idx].txt.startsWith("-")) {
            const [more, nextIdx] = parseMap(idx, tokens[idx].indent, keyPrefix);
            Object.assign(itemMap, more);
            idx = nextIdx;
          }
          arr.push(itemMap);
        } else {
          arr.push(parseYamlScalar(rest));
        }
      }
    }
    return [arr, idx];
  }

  function parseMap(idx, mapIndent, keyPrefix) {
    const obj = {};
    while (idx < tokens.length) {
      const tok = tokens[idx];
      if (tok.indent !== mapIndent || tok.txt.startsWith("- ") || tok.txt === "-") break;
      const kv = splitYamlKeyVal(tok.txt);
      if (!kv) {
        idx += 1;
        continue;
      }
      const k = String(parseYamlScalar(kv[0]));
      const vRaw = kv[1];
      const fullKey = keyPrefix ? `${keyPrefix}.${k}` : k;
      pathLines[fullKey] = tok.lineno;
      idx += 1;
      if (["|", ">", "|-", ">-"].includes(vRaw)) {
        const bl = [];
        if (idx < tokens.length && tokens[idx].indent > mapIndent) {
          const bi = tokens[idx].indent;
          while (idx < tokens.length && tokens[idx].indent >= bi) {
            bl.push(tokens[idx].txt);
            idx += 1;
          }
        }
        obj[k] = bl.join("\n");
      } else if (vRaw) {
        obj[k] = parseYamlScalar(vRaw);
      } else if (
        idx < tokens.length &&
        (tokens[idx].indent > mapIndent ||
          (tokens[idx].indent === mapIndent && (tokens[idx].txt.startsWith("- ") || tokens[idx].txt === "-")))
      ) {
        const [child, nextIdx] = parseBlock(idx, tokens[idx].indent, fullKey);
        obj[k] = child;
        idx = nextIdx;
      } else {
        obj[k] = null;
      }
    }
    return [obj, idx];
  }

  if (!tokens.length) return { doc: {}, pathLines };
  const [doc] = parseBlock(0, 0);
  return { doc, pathLines };
}

export function sanitizeMermaidId(raw) {
  let cleaned = String(raw).replace(/[^A-Za-z0-9_]/g, "_");
  if (!cleaned || !/^[A-Za-z]/.test(cleaned)) cleaned = "n_" + cleaned;
  return cleaned.replace(/_+/g, "_");
}

export function sanitizeMermaidLabel(label) {
  return String(label).replace(/"/g, "'").replace(/[\r\n]+/g, " ").trim();
}

export function validateMermaidBlocks(markdownText) {
  const errors = [];
  const lines = markdownText.split(/\r?\n/);
  let inBlock = false;
  let blockStart = 0;
  let blockLines = [];

  function checkBlock(startLine, content) {
    const nonEmpty = content.map((l) => l.trim()).filter((l) => l && !l.startsWith("%%"));
    if (!nonEmpty.length) {
      errors.push(`Empty mermaid block at line ${startLine}`);
      return;
    }
    const header = nonEmpty[0];
    if (!["flowchart ", "graph ", "erDiagram", "sequenceDiagram", "classDiagram", "stateDiagram"].some((h) => header.startsWith(h))) {
      errors.push(`Invalid mermaid header '${header}' at line ${startLine}`);
      return;
    }
    const isEr = header.startsWith("erDiagram");
    nonEmpty.slice(1).forEach((ln, idx) => {
      if (
        ["end", "direction LR", "direction TD"].includes(ln) ||
        ["subgraph ", "classDef ", "class ", "style ", "linkStyle "].some((p) => ln.startsWith(p))
      ) {
        return;
      }
      if ((ln.match(/"/g) || []).length % 2 !== 0) {
        errors.push(`Unbalanced quotes in mermaid line '${ln}' (block line ${startLine + idx + 1})`);
      }
      if (isEr) {
        if (ln.includes("--") || ln.includes("..")) return;
        if (ln.includes("{") && ln.includes("}")) return;
        if (ln.includes("{")) {
          const ent = ln.split("{", 1)[0].trim();
          if (!/^[A-Za-z0-9_]+$/.test(ent)) {
            errors.push(`Invalid erDiagram entity '${ent}' at block line ${startLine + idx + 1}`);
          }
        }
      } else {
        const stripped = ln.replace(/"[^"]*"/g, '""');
        if (stripped.includes("{") || stripped.includes("}")) {
          errors.push(`Unquoted braces '{}' outside string in mermaid line '${ln}' (block line ${startLine + idx + 1})`);
        }
      }
    });
  }

  lines.forEach((line, i) => {
    const s = line.trim();
    if (!inBlock && s === "```mermaid") {
      inBlock = true;
      blockStart = i + 1;
      blockLines = [];
    } else if (inBlock && s === "```") {
      inBlock = false;
      checkBlock(blockStart, blockLines);
    } else if (inBlock) {
      blockLines.push(line);
    }
  });
  if (inBlock) errors.push(`Unclosed mermaid fence starting at line ${blockStart}`);
  return errors;
}
