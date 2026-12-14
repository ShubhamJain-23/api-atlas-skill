import fs from "node:fs";
import path from "node:path";
import {
  VALID_METHODS,
  compareEndpoints,
  computeHierarchy,
  isSecretFile,
  isStaticAssetPath,
  makeApiId,
  normalizeConcreteTrafficPath,
  normalizePath,
  parseYamlLite,
  redactObj,
  redactSecrets,
  shouldSkipDir,
  stableHash,
  structuralPathKey,
} from "./common.js";

const SOURCE_RANK = { code: 1, openapi: 2, postman: 3, har: 4, log: 5 };

const AUTH_KEYWORDS_ROLE = [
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
];

const AUTH_KEYWORDS_TOKEN = [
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
];

function iterProjectFiles(root) {
  const files = [];
  function walk(dir) {
    const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const ent of entries) {
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) {
        if (!shouldSkipDir(ent.name)) walk(full);
      } else if (ent.isFile() && !isSecretFile(full)) {
        files.push(full);
      }
    }
  }
  walk(root);
  return files;
}

function readTextSafe(filePath, maxBytes = 2_000_000) {
  try {
    const st = fs.statSync(filePath);
    if (st.size > maxBytes) return null;
    return fs.readFileSync(filePath, "utf8");
  } catch {
    return null;
  }
}

function relPos(root, filePath) {
  return path.relative(root, filePath).replace(/\\/g, "/");
}

function detectAuthFromSnippet(snippet, defaultAuth = "unknown") {
  const low = snippet.toLowerCase();
  if (AUTH_KEYWORDS_ROLE.some((k) => low.includes(k))) return "role";
  if (AUTH_KEYWORDS_TOKEN.some((k) => low.includes(k))) return "token";
  if (low.includes("allowany") || low.includes("public") || low.includes("noauth")) return "none";
  return defaultAuth;
}

function extractRolesFromSnippet(snippet) {
  const roles = [];
  const patterns = [
    /(?:requireRole|require_role|roles_required|rolesAllowed|RolesAllowed|Secured)\s*\(([^)]+)\)/gi,
    /@Roles\s*\(([^)]+)\)/gi,
    /(?:hasRole|hasAnyRole|hasAuthority|hasAnyAuthority)\s*\(([^)]+)\)/gi,
  ];
  for (const pat of patterns) {
    for (const m of snippet.matchAll(pat)) {
      for (const qm of m[1].matchAll(/['"]([^'"]+)['"]/g)) {
        const val = qm[1].trim();
        if (val && !roles.includes(val)) roles.push(val);
      }
    }
  }
  const low = snippet.toLowerCase();
  if (!roles.length && ["isadmin", "is_admin", "isadminuser", "admin_required", "requireadmin"].some((k) => low.includes(k))) {
    roles.push("admin");
  }
  return roles;
}

function formatAccessLevel(auth, roles = []) {
  if (auth === "none") return "Public";
  if (auth === "token") return "Authenticated";
  if (auth === "role") {
    const clean = (roles || []).filter(Boolean);
    return clean.length ? `Role-Restricted (${clean.join(", ")})` : "Role-Restricted";
  }
  return "Unknown";
}

function stripJsComments(text) {
  let out = text.replace(/\/\*[\s\S]*?\*\//g, (m) => "\n".repeat((m.match(/\n/g) || []).length));
  out = out.replace(/(^|[^\S\r\n])\/\/[^\n]*/g, "$1");
  return out;
}

function lineOfOffset(text, offset) {
  return (text.slice(0, offset).match(/\n/g) || []).length + 1;
}

function extractBalancedCall(text, openIdx) {
  let depth = 0;
  let inS = false;
  let inD = false;
  let inT = false;
  for (let i = openIdx; i < text.length; i += 1) {
    const ch = text[i];
    const prev = i > 0 ? text[i - 1] : "";
    if (ch === "'" && !inD && !inT && prev !== "\\") inS = !inS;
    else if (ch === '"' && !inS && !inT && prev !== "\\") inD = !inD;
    else if (ch === "`" && !inS && !inD && prev !== "\\") inT = !inT;
    else if (!inS && !inD && !inT) {
      if (ch === "(") depth += 1;
      else if (ch === ")") {
        depth -= 1;
        if (depth === 0) return [text.slice(openIdx + 1, i), i + 1];
      }
    }
  }
  return [text.slice(openIdx + 1), text.length];
}

function extractHandlerSlice(text, startIdx, maxChars = 800) {
  return text.slice(startIdx, startIdx + maxChars).replace(/\s+/g, " ").trim();
}

function guessExampleValue(fieldName, fieldType = "string") {
  const low = fieldName.toLowerCase();
  if (low.includes("email")) return "user@example.com";
  if (low.includes("password") || low.includes("passwd")) return "<FROM_ENV_PASSWORD>";
  if (low.includes("token") || low.includes("secret") || low.includes("key")) return "<FROM_ENV_TOKEN>";
  if (["id", "user_id", "userid", "order_id", "item_id"].includes(low) || low.endsWith("_id")) return "1";
  if (["count", "qty", "quantity", "age", "limit", "page", "amount", "price"].some((k) => low.includes(k))) return 1;
  if (["active", "enabled", "verified", "admin"].some((k) => low.includes(k))) return true;
  if (fieldType === "integer" || fieldType === "int") return 1;
  if (fieldType === "number" || fieldType === "float") return 1.0;
  if (fieldType === "boolean" || fieldType === "bool") return true;
  if (fieldType === "array") return [];
  if (fieldType === "object") return {};
  return `example_${fieldName}`;
}

function inferJsParamsAndBody(npath, snippet, method) {
  const params = [];
  for (const m of npath.matchAll(/\{([A-Za-z0-9_]+)\}/g)) {
    params.push({ name: m[1], in: "path", required: true, type: "string" });
  }
  for (const m of snippet.matchAll(/req\.query\.([A-Za-z0-9_]+)/g)) {
    if (!params.some((p) => p.name === m[1] && p.in === "query")) {
      params.push({ name: m[1], in: "query", required: false, type: "string" });
    }
  }
  const bodyFields = {};
  for (const m of snippet.matchAll(/(?:const|let|var)\s*\{([^}]+)\}\s*=\s*req\.body/g)) {
    for (const field of m[1].split(",")) {
      const fname = field.split(":")[0].split("=")[0].trim();
      if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(fname)) bodyFields[fname] = guessExampleValue(fname);
    }
  }
  for (const m of snippet.matchAll(/req\.body\.([A-Za-z0-9_]+)/g)) {
    if (!(m[1] in bodyFields)) bodyFields[m[1]] = guessExampleValue(m[1]);
  }
  const hasInput = ["POST", "PUT", "PATCH"].includes(method) || Object.keys(bodyFields).length > 0 || params.some((p) => p.in === "query");
  const reqExample = Object.keys(bodyFields).length
    ? bodyFields
    : ["POST", "PUT", "PATCH"].includes(method)
      ? { sample: "value" }
      : null;
  return { params, reqExample, hasInput };
}

function inferJsSuccessCode(method, snippet) {
  const m = snippet.match(/status\s*\(\s*(\d{3})\s*\)/);
  if (m) return Number.parseInt(m[1], 10);
  return method === "POST" ? 201 : 200;
}

function resolveJsImport(importer, importSpec, jsSet) {
  if (!importSpec.startsWith(".")) return null;
  const base = path.resolve(path.dirname(importer), importSpec);
  const cands = [
    base,
    base + ".js",
    base + ".ts",
    base + ".mjs",
    base + ".cjs",
    path.join(base, "index.js"),
    path.join(base, "index.ts"),
  ];
  return cands.find((c) => jsSet.has(c)) || null;
}

function discoverJsTs(root, files) {
  const jsExts = new Set([".js", ".mjs", ".cjs", ".ts", ".tsx"]);
  const jsFiles = files.filter((f) => jsExts.has(path.extname(f).toLowerCase())).map((f) => path.resolve(f));
  if (!jsFiles.length) return [];
  const jsSet = new Set(jsFiles);

  const fileMounts = new Map();
  const localVarMounts = new Map();
  const rawRoutes = [];

  for (const fpath of jsFiles) {
    const raw = readTextSafe(fpath);
    if (raw === null) continue;
    const cleaned = stripJsComments(raw);
    const rel = relPos(root, fpath);

    if (/(^|\/)app\/.*\/route\.(ts|tsx|js|mjs)$/.test(rel) || /(^|\/)app\/api\/route\.(ts|tsx|js|mjs)$/.test(rel)) {
      let routeSub = ("/" + rel).replace(/^.*?\/app\//, "/").replace(/\/route\.(ts|tsx|js|mjs)$/, "") || "/";
      for (const m of cleaned.matchAll(/export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b/g)) {
        const method = m[1];
        const ln = lineOfOffset(cleaned, m.index);
        const snippet = extractHandlerSlice(cleaned, m.index);
        const npath = normalizePath(routeSub);
        const { params, reqExample, hasInput } = inferJsParamsAndBody(npath, snippet, method);
        rawRoutes.push({
          file: fpath,
          rel,
          line: ln,
          varName: "__direct__",
          method,
          path: npath,
          auth: detectAuthFromSnippet(snippet),
          params,
          request_example: reqExample,
          has_input: hasInput,
          expected_code: inferJsSuccessCode(method, snippet),
          expected_invalid_code: 400,
          snippet,
          framework: "nextjs",
        });
      }
      continue;
    }

    const fImports = {};
    for (const m of cleaned.matchAll(/(?:const|let|var)\s+(?:\{\s*([A-Za-z0-9_]+)\s*\}|([A-Za-z0-9_]+))\s*=\s*require\s*\(\s*['"]([^'"]+)['"]\s*\)/g)) {
      const vname = m[1] || m[2];
      const target = resolveJsImport(fpath, m[3], jsSet);
      if (target) fImports[vname] = target;
    }
    for (const m of cleaned.matchAll(/import\s+(?:(?:\*\s+as\s+)?([A-Za-z0-9_]+)|\{\s*([A-Za-z0-9_]+)(?:\s+as\s+([A-Za-z0-9_]+))?\s*\})\s+from\s+['"]([^'"]+)['"]/g)) {
      const vname = m[3] || m[1] || m[2];
      const target = resolveJsImport(fpath, m[4], jsSet);
      if (target) fImports[vname] = target;
    }

    let globalAuth = "unknown";
    for (const m of cleaned.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\.use\s*\(/g)) {
      const [args] = extractBalancedCall(cleaned, m.index + m[0].length - 1);
      if (!/^\s*['"]/.test(args)) {
        const det = detectAuthFromSnippet(args, "unknown");
        if (det !== "unknown") globalAuth = det;
      }
    }

    const mounts = [];
    const vMounts = [];
    for (const m of cleaned.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\.use\s*\(/g)) {
      const [args] = extractBalancedCall(cleaned, m.index + m[0].length - 1);
      const pm = args.match(/^\s*['"]([^'"]+)['"]\s*,([\s\S]*)$/);
      if (pm) {
        const prefix = pm[1];
        const rest = pm[2];
        const mountAuth = detectAuthFromSnippet(rest, globalAuth);
        for (const idm of rest.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\b/g)) {
          const ident = idm[1];
          if (fImports[ident]) mounts.push([prefix, fImports[ident], mountAuth]);
          else if (!["req", "res", "next"].includes(ident) && !ident.toLowerCase().endsWith("middleware")) {
            vMounts.push([ident, prefix, mountAuth]);
          }
        }
      }
    }
    for (const m of cleaned.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\.register\s*\(/g)) {
      const [args] = extractBalancedCall(cleaned, m.index + m[0].length - 1);
      const rm = args.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*,\s*\{([\s\S]*?)\}/);
      if (rm && fImports[rm[1]]) {
        const pr = rm[2].match(/prefix\s*:\s*['"]([^'"]+)['"]/);
        mounts.push([pr ? pr[1] : "/", fImports[rm[1]], globalAuth]);
      }
    }
    fileMounts.set(fpath, mounts);
    localVarMounts.set(fpath, vMounts);

    const ctrlMatch = cleaned.match(/@Controller\s*\(\s*(?:['"]([^'"]*)['"]|\{\s*path\s*:\s*['"]([^'"]*)['"])?\s*\)/);
    if (ctrlMatch) {
      const ctrlPrefix = "/" + (ctrlMatch[1] || ctrlMatch[2] || "").replace(/^\/+|\/+$/g, "");
      const ctrlAuth = detectAuthFromSnippet(cleaned.slice(0, ctrlMatch.index + ctrlMatch[0].length + 200), globalAuth);
      for (const mm of cleaned.matchAll(/@(Get|Post|Put|Patch|Delete|Head|Options)\s*\(\s*(?:['"]([^'"]*)['"])?\s*\)/g)) {
        const method = mm[1].toUpperCase();
        const subp = mm[2] || "";
        const ln = lineOfOffset(cleaned, mm.index);
        let tailSlice = cleaned.slice(mm.index, mm.index + 700);
        const nextEp = tailSlice.slice(1).search(/\n\s*@(?:Get|Post|Put|Patch|Delete|Head|Options)\b/);
        if (nextEp !== -1) tailSlice = tailSlice.slice(0, nextEp + 1);
        const snippet = tailSlice.replace(/\s+/g, " ").trim();
        const npath = normalizePath(subp, ctrlPrefix);
        const { params, reqExample, hasInput } = inferJsParamsAndBody(npath, snippet, method);
        rawRoutes.push({
          file: fpath,
          rel,
          line: ln,
          varName: "__direct__",
          method,
          path: npath,
          auth: detectAuthFromSnippet(snippet, ctrlAuth),
          params,
          request_example: reqExample,
          has_input: hasInput,
          expected_code: method === "POST" ? 201 : 200,
          expected_invalid_code: 400,
          snippet,
          framework: "nestjs",
        });
      }
    }

    const clientIgnore = new Set([
      "axios", "http", "https", "fetch", "map", "set", "cache", "store", "redis", "db", "req",
      "request", "headers", "searchparams", "urlsearchparams", "config", "env", "process", "supertest",
    ]);
    for (const m of cleaned.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\.(get|post|put|patch|delete|head|options)\s*\(/g)) {
      const varName = m[1];
      const method = m[2].toUpperCase();
      if (clientIgnore.has(varName.toLowerCase())) continue;
      const [args] = extractBalancedCall(cleaned, m.index + m[0].length - 1);
      const pm = args.match(/^\s*(['"`])([^'"`]*)\1\s*(?:,|$)/);
      if (!pm || !pm[2].startsWith("/")) continue;
      const ln = lineOfOffset(cleaned, m.index);
      const snippet = args.replace(/\s+/g, " ").trim().slice(0, 900);
      const npath = normalizePath(pm[2]);
      const { params, reqExample, hasInput } = inferJsParamsAndBody(npath, args, method);
      rawRoutes.push({
        file: fpath,
        rel,
        line: ln,
        varName,
        method,
        path: npath,
        auth: detectAuthFromSnippet(args, globalAuth),
        params,
        request_example: reqExample,
        has_input: hasInput,
        expected_code: inferJsSuccessCode(method, args),
        expected_invalid_code: 400,
        snippet,
        framework: "express",
      });
    }

    for (const m of cleaned.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\.route\s*\(\s*['"]([^'"]+)['"]\s*\)/g)) {
      const varName = m[1];
      const baseP = m[2];
      const stmt = cleaned.slice(m.index + m[0].length, m.index + m[0].length + 1200).split(";", 1)[0];
      for (const cm of stmt.matchAll(/\.(get|post|put|patch|delete|head|options)\s*\(/g)) {
        const method = cm[1].toUpperCase();
        const [cArgs] = extractBalancedCall(stmt, cm.index + cm[0].length - 1);
        const ln = lineOfOffset(cleaned, m.index + m[0].length + cm.index);
        const snippet = cArgs.replace(/\s+/g, " ").trim().slice(0, 700);
        const npath = normalizePath(baseP);
        const { params, reqExample, hasInput } = inferJsParamsAndBody(npath, cArgs, method);
        rawRoutes.push({
          file: fpath,
          rel,
          line: ln,
          varName,
          method,
          path: npath,
          auth: detectAuthFromSnippet(cArgs, globalAuth),
          params,
          request_example: reqExample,
          has_input: hasInput,
          expected_code: inferJsSuccessCode(method, cArgs),
          expected_invalid_code: 400,
          snippet,
          framework: "express",
        });
      }
    }

    for (const m of cleaned.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\.route\s*\(\s*\{/g)) {
      const varName = m[1];
      const [args] = extractBalancedCall(cleaned, m.index + m[0].length - 2);
      const mm = args.match(/method\s*:\s*['"]([A-Za-z]+)['"]/);
      const um = args.match(/url\s*:\s*['"]([^'"]+)['"]/);
      if (mm && um && VALID_METHODS.includes(mm[1].toUpperCase())) {
        const method = mm[1].toUpperCase();
        const ln = lineOfOffset(cleaned, m.index);
        const npath = normalizePath(um[1]);
        const { params, reqExample, hasInput } = inferJsParamsAndBody(npath, args, method);
        rawRoutes.push({
          file: fpath,
          rel,
          line: ln,
          varName,
          method,
          path: npath,
          auth: detectAuthFromSnippet(args, globalAuth),
          params,
          request_example: reqExample,
          has_input: hasInput,
          expected_code: inferJsSuccessCode(method, args),
          expected_invalid_code: 400,
          snippet: extractHandlerSlice(args, 0),
          framework: "fastify",
        });
      }
    }
  }

  const filePrefixes = new Map();
  function walkMounts(curr, prefix, inheritedAuth, seen) {
    if (seen.has(curr)) return;
    const nextSeen = new Set(seen);
    nextSeen.add(curr);
    for (const [subPref, child, mAuth] of fileMounts.get(curr) || []) {
      const combined = normalizePath(subPref, prefix);
      const effAuth = mAuth !== "unknown" ? mAuth : inheritedAuth;
      if (!filePrefixes.has(child)) filePrefixes.set(child, []);
      filePrefixes.get(child).push([combined, effAuth]);
      walkMounts(child, combined, effAuth, nextSeen);
    }
  }

  const mountedChildren = new Set();
  for (const mounts of fileMounts.values()) {
    for (const [, child] of mounts) mountedChildren.add(child);
  }
  for (const f of jsFiles) {
    if (!mountedChildren.has(f)) walkMounts(f, "", "unknown", new Set());
  }
  for (const f of jsFiles) {
    if (mountedChildren.has(f) && !filePrefixes.has(f)) walkMounts(f, "", "unknown", new Set());
  }

  const out = [];
  for (const r of rawRoutes) {
    let localPrefs = [["", "unknown"]];
    if (r.varName !== "__direct__") {
      const matches = (localVarMounts.get(r.file) || []).filter(([v]) => v === r.varName).map(([, p, a]) => [p, a]);
      if (matches.length) localPrefs = matches;
    }
    const outerPrefs = r.varName !== "__direct__" && filePrefixes.has(r.file) ? filePrefixes.get(r.file) : [["", "unknown"]];
    for (const [outerP, outerAuth] of outerPrefs) {
      for (const [localP, localAuth] of localPrefs) {
        const combinedPref = outerP || localP ? normalizePath(localP, outerP) : "";
        const fullPath = normalizePath(r.path, combinedPref);
        let effAuth = r.auth;
        if (effAuth === "unknown") effAuth = localAuth !== "unknown" ? localAuth : outerAuth;
        const params = [...r.params];
        for (const pm of fullPath.matchAll(/\{([A-Za-z0-9_]+)\}/g)) {
          if (!params.some((p) => p.name === pm[1] && p.in === "path")) {
            params.unshift({ name: pm[1], in: "path", required: true, type: "string" });
          }
        }
        out.push({
          method: r.method,
          path: fullPath,
          auth: effAuth,
          access_roles: extractRolesFromSnippet(r.snippet),
          source: `${r.rel}:${r.line}`,
          source_type: "code",
          framework: r.framework,
          params,
          request_example: r.request_example,
          has_input: r.has_input || params.some((p) => p.in === "path"),
          expected_code: r.expected_code,
          expected_invalid_code: r.expected_invalid_code,
          handler_hash: stableHash(r.snippet),
          summary: "",
          owner: "",
        });
      }
    }
  }
  return out;
}

function stripPyComments(text) {
  return text
    .split(/\r?\n/)
    .map((line) => {
      let inS = false;
      let inD = false;
      for (let i = 0; i < line.length; i += 1) {
        const ch = line[i];
        const prev = i > 0 ? line[i - 1] : "";
        if (ch === "'" && !inD && prev !== "\\") inS = !inS;
        else if (ch === '"' && !inS && prev !== "\\") inD = !inD;
        else if (ch === "#" && !inS && !inD) return line.slice(0, i);
      }
      return line;
    })
    .join("\n");
}

function discoverPython(root, files) {
  const pyFiles = files.filter((f) => path.extname(f).toLowerCase() === ".py").map((f) => path.resolve(f));
  if (!pyFiles.length) return [];
  const pySet = new Set(pyFiles);

  const moduleToFile = {};
  for (const pf of pyFiles) {
    const rel = relPos(root, pf);
    let mod = rel.slice(0, -3).replace(/\//g, ".");
    if (mod.endsWith(".__init__")) mod = mod.slice(0, -9);
    moduleToFile[mod] = pf;
    const parts = mod.split(".");
    for (let i = 1; i < parts.length; i += 1) {
      const sub = parts.slice(i).join(".");
      if (!(sub in moduleToFile)) moduleToFile[sub] = pf;
    }
  }

  const routerDefs = new Map();
  const mounts = new Map();
  const rawRoutes = [];

  for (const pf of pyFiles) {
    const raw = readTextSafe(pf);
    if (raw === null) continue;
    const cleaned = stripPyComments(raw);
    const rel = relPos(root, pf);

    const fImp = {};
    for (const m of cleaned.matchAll(/^\s*from\s+(\.+)?([A-Za-z0-9_.]*)\s+import\s+([^\n]+)/gm)) {
      const dots = m[1] || "";
      const modName = m[2] || "";
      let targetFile = null;
      if (dots) {
        let baseDir = path.dirname(pf);
        for (let i = 0; i < dots.length - 1; i += 1) baseDir = path.dirname(baseDir);
        const sub = modName ? path.join(baseDir, modName.replace(/\./g, "/")) : baseDir;
        for (const cand of [sub + ".py", path.join(sub, "__init__.py")]) {
          const res = path.resolve(cand);
          if (pySet.has(res)) {
            targetFile = res;
            break;
          }
        }
      } else {
        targetFile = moduleToFile[modName] || null;
      }
      if (targetFile) {
        for (const item of m[3].split(",")) {
          const am = item.trim().match(/^([A-Za-z0-9_]+)(?:\s+as\s+([A-Za-z0-9_]+))?/);
          if (am) fImp[am[2] || am[1]] = [targetFile, am[1]];
        }
      }
    }

    for (const m of cleaned.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(APIRouter|Blueprint)\s*\(/g)) {
      const [args] = extractBalancedCall(cleaned, m.index + m[0].length - 1);
      const pm = args.match(/(?:prefix|url_prefix)\s*=\s*['"]([^'"]+)['"]/);
      routerDefs.set(`${pf}::${m[1]}`, [pm ? pm[1] : "", detectAuthFromSnippet(args, "unknown")]);
    }

    const fMounts = [];
    for (const m of cleaned.matchAll(/\b[A-Za-z_][A-Za-z0-9_]*\.(include_router|register_blueprint)\s*\(/g)) {
      const [args] = extractBalancedCall(cleaned, m.index + m[0].length - 1);
      const firstArg = args.match(/^\s*([A-Za-z_][A-Za-z0-9_.]*)/);
      if (!firstArg) continue;
      const sym = firstArg[1].split(".")[0];
      const pm = args.match(/(?:prefix|url_prefix)\s*=\s*['"]([^'"]+)['"]/);
      const pref = pm ? pm[1] : "";
      const mAuth = detectAuthFromSnippet(args, "unknown");
      if (fImp[sym]) fMounts.push([pref, fImp[sym][0], fImp[sym][1], mAuth]);
      else if (routerDefs.has(`${pf}::${sym}`)) fMounts.push([pref, pf, sym, mAuth]);
    }
    mounts.set(pf, fMounts);

    for (const m of cleaned.matchAll(/@([A-Za-z_][A-Za-z0-9_]*)\.(get|post|put|patch|delete|head|options|route|api_route)\s*\(/g)) {
      const varName = m[1];
      const decKind = m[2].toLowerCase();
      const [args, endIdx] = extractBalancedCall(cleaned, m.index + m[0].length - 1);
      let pm = args.match(/^\s*['"]([^'"]*)['"]/);
      if (!pm) pm = args.match(/path\s*=\s*['"]([^'"]*)['"]/);
      if (!pm) continue;
      const rawP = pm[1];
      const ln = lineOfOffset(cleaned, m.index);

      let after = cleaned.slice(endIdx, endIdx + 1200);
      const nextDec = after.search(/\n\s*@[A-Za-z_][A-Za-z0-9_]*\./);
      if (nextDec !== -1) after = after.slice(0, nextDec);
      const defM = after.match(/(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/);
      let sigArgs = "";
      let sigAndBody = after.slice(0, 800);
      let funcName = "";
      if (defM) {
        funcName = defM[1];
        let sigEnd = 0;
        [sigArgs, sigEnd] = extractBalancedCall(after, defM.index + defM[0].length - 1);
        sigAndBody = sigArgs + "\n" + after.slice(sigEnd, sigEnd + 600);
      }

      const ctxAbove = cleaned.slice(Math.max(0, m.index - 250), m.index);
      const combinedCtx = ctxAbove + "\n" + args + "\n" + sigAndBody;

      let methods = [decKind.toUpperCase()];
      if (decKind === "route" || decKind === "api_route") {
        const mm = args.match(/methods\s*=\s*\[([^\]]+)\]/);
        methods = mm ? mm[1].split(",").map((x) => x.trim().replace(/^['"]|['"]$/g, "").toUpperCase()).filter(Boolean) : ["GET"];
      }

      const scM = args.match(/status_code\s*=\s*(\d{3})/);
      const isFastApi = cleaned.includes("APIRouter") || cleaned.includes("FastAPI") || cleaned.includes("fastapi");
      const auth = detectAuthFromSnippet(combinedCtx, "unknown");

      for (const method of methods) {
        if (!VALID_METHODS.includes(method)) continue;
        const npath = normalizePath(rawP);
        const params = [];
        for (const pnm of npath.matchAll(/\{([A-Za-z0-9_]+)\}/g)) {
          params.push({ name: pnm[1], in: "path", required: true, type: "string" });
        }
        const bodyFields = {};
        if (defM) {
          for (const pItem of sigArgs.split(",")) {
            const pmItem = pItem.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([A-Za-z0-9_\[\]| ]+)/);
            if (!pmItem) continue;
            const pname = pmItem[1];
            const ptype = pmItem[2].trim();
            if (["self", "cls", "request", "response", "db", "session", "current_user"].includes(pname) || pItem.includes("Depends")) continue;
            if (params.some((p) => p.name === pname)) continue;
            if (["POST", "PUT", "PATCH"].includes(method) && /^[A-Z]/.test(ptype)) bodyFields[pname] = {};
            else if (method === "GET" && ["str", "int", "float", "bool", "optional[str]", "optional[int]"].includes(ptype.toLowerCase())) {
              params.push({ name: pname, in: "query", required: !pItem.includes("="), type: ptype.toLowerCase() });
            }
          }
        }
        const hasInput = ["POST", "PUT", "PATCH"].includes(method) || Object.keys(bodyFields).length > 0 || params.some((p) => p.in === "query" || p.in === "path");
        const expCode = scM ? Number.parseInt(scM[1], 10) : method === "POST" ? 201 : 200;
        rawRoutes.push({
          file: pf,
          rel,
          line: ln,
          varName,
          method,
          path: npath,
          auth,
          params,
          request_example: ["POST", "PUT", "PATCH"].includes(method) ? (Object.keys(bodyFields).length ? bodyFields : { sample: "value" }) : null,
          has_input: hasInput,
          expected_code: expCode,
          expected_invalid_code: isFastApi ? 422 : 400,
          snippet: (args + " " + sigAndBody).replace(/\s+/g, " ").slice(0, 700),
          framework: isFastApi ? "fastapi" : "flask",
          summary: funcName ? funcName.replace(/_/g, " ").trim() : "",
        });
      }
    }

    if (path.basename(pf) === "urls.py" || cleaned.includes("urlpatterns") || cleaned.includes("DefaultRouter") || cleaned.includes("SimpleRouter")) {
      for (const m of cleaned.matchAll(/(?:path|re_path|url)\s*\(\s*r?['"]([^'"]*)['"]\s*,\s*([^,\)]+)/g)) {
        const subP = m[1].replace(/^\^|\$$/g, "");
        const targetExpr = m[2].trim();
        const ln = lineOfOffset(cleaned, m.index);
        const inc = targetExpr.match(/include\s*\(\s*['"]([^'"]+)['"]/);
        if (inc && moduleToFile[inc[1]]) {
          if (!mounts.has(pf)) mounts.set(pf, []);
          mounts.get(pf).push(["/" + subP.replace(/^\/+|\/+$/g, ""), moduleToFile[inc[1]], "__django__", "unknown"]);
          continue;
        }
        const npath = normalizePath(subP);
        rawRoutes.push({
          file: pf,
          rel,
          line: ln,
          varName: "__django__",
          method: "GET",
          path: npath,
          auth: "unknown",
          params: [...npath.matchAll(/\{([A-Za-z0-9_]+)\}/g)].map((pm) => ({ name: pm[1], in: "path", required: true, type: "string" })),
          request_example: null,
          has_input: npath.includes("{"),
          expected_code: 200,
          expected_invalid_code: 400,
          snippet: extractHandlerSlice(cleaned, m.index, 250),
          framework: "django",
          summary: "",
        });
      }

      for (const m of cleaned.matchAll(/\b[A-Za-z_][A-Za-z0-9_]*\.register\s*\(\s*r?['"]([^'"]+)['"]\s*,\s*([A-Za-z_][A-Za-z0-9_]*)/g)) {
        const resP = m[1].replace(/^\/+|\/+$/g, "");
        const ln = lineOfOffset(cleaned, m.index);
        for (const [meth, tail, sc] of [
          ["GET", "", 200],
          ["POST", "", 201],
          ["GET", "/{id}", 200],
          ["PUT", "/{id}", 200],
          ["PATCH", "/{id}", 200],
          ["DELETE", "/{id}", 204],
        ]) {
          const npath = normalizePath(`/${resP}${tail}`);
          rawRoutes.push({
            file: pf,
            rel,
            line: ln,
            varName: "__django__",
            method: meth,
            path: npath,
            auth: "unknown",
            params: tail ? [{ name: "id", in: "path", required: true, type: "string" }] : [],
            request_example: ["POST", "PUT", "PATCH"].includes(meth) ? { sample: "value" } : null,
            has_input: ["POST", "PUT", "PATCH"].includes(meth) || Boolean(tail),
            expected_code: sc,
            expected_invalid_code: 400,
            snippet: `DRF register ${resP} ${meth}`,
            framework: "django-rest",
            summary: "",
          });
        }
      }
    }
  }

  const targetPrefixes = new Map();
  function walkPy(currFile, prefix, inheritedAuth, seen) {
    for (const [subPref, tFile, tVar, mAuth] of mounts.get(currFile) || []) {
      const key = `${tFile}::${tVar}`;
      if (seen.has(key)) continue;
      const [defPref, defAuth] = routerDefs.get(key) || ["", "unknown"];
      const combined = prefix || subPref || defPref ? normalizePath(defPref, normalizePath(subPref, prefix)) : "";
      const effAuth = mAuth !== "unknown" ? mAuth : defAuth !== "unknown" ? defAuth : inheritedAuth;
      if (!targetPrefixes.has(key)) targetPrefixes.set(key, []);
      targetPrefixes.get(key).push([combined, effAuth]);
      const nextSeen = new Set(seen);
      nextSeen.add(key);
      walkPy(tFile, combined, effAuth, nextSeen);
    }
  }

  const mountedTargets = new Set();
  for (const mlist of mounts.values()) {
    for (const [, tFile, tVar] of mlist) mountedTargets.add(`${tFile}::${tVar}`);
  }
  for (const pf of pyFiles) {
    if (!mountedTargets.has(`${pf}::__django__`)) walkPy(pf, "", "unknown", new Set());
  }

  const out = [];
  for (const r of rawRoutes) {
    const key = `${r.file}::${r.varName}`;
    const [defPref, defAuth] = routerDefs.get(key) || ["", "unknown"];
    const prefixes = targetPrefixes.get(key) || [[defPref, defAuth]];
    for (const [pref, pAuth] of prefixes) {
      const fullPath = normalizePath(r.path, pref);
      const effAuth = r.auth !== "unknown" ? r.auth : pAuth;
      const params = [...r.params];
      for (const pm of fullPath.matchAll(/\{([A-Za-z0-9_]+)\}/g)) {
        if (!params.some((p) => p.name === pm[1] && p.in === "path")) {
          params.unshift({ name: pm[1], in: "path", required: true, type: "string" });
        }
      }
      out.push({
        method: r.method,
        path: fullPath,
        auth: effAuth,
        access_roles: extractRolesFromSnippet(r.snippet),
        source: `${r.rel}:${r.line}`,
        source_type: "code",
        framework: r.framework,
        params,
        request_example: r.request_example,
        has_input: r.has_input || params.some((p) => p.in === "path"),
        expected_code: r.expected_code,
        expected_invalid_code: r.expected_invalid_code,
        handler_hash: stableHash(r.snippet),
        summary: r.summary || "",
        owner: "",
      });
    }
  }
  return out;
}

function discoverSpringAndGo(root, files) {
  const out = [];
  for (const fpath of files) {
    const ext = path.extname(fpath).toLowerCase();
    if (![".java", ".kt", ".go"].includes(ext)) continue;
    const raw = readTextSafe(fpath);
    if (raw === null) continue;
    const cleaned = stripJsComments(raw);
    const rel = relPos(root, fpath);

    if ([".java", ".kt"].includes(ext) && (cleaned.includes("Controller") || cleaned.includes("Mapping"))) {
      let classPref = "";
      const cm = cleaned.match(/@RequestMapping\s*\(\s*(?:value\s*=\s*)?(?:\{?\s*)?['"]([^'"]+)['"]/);
      const classIdx = cleaned.indexOf("class ");
      if (cm && (classIdx === -1 || cm.index < classIdx)) classPref = cm[1];
      const classAuth = detectAuthFromSnippet(cleaned.slice(0, Math.max(0, classIdx)), "unknown");

      for (const m of cleaned.matchAll(/@(Get|Post|Put|Patch|Delete|Request)Mapping\s*(?:\(([^)]*)\))?/g)) {
        if (cm && m.index === cm.index) continue;
        const kind = m[1].toUpperCase();
        const args = m[2] || "";
        let method = kind;
        if (kind === "REQUEST") {
          const mm = args.match(/RequestMethod\.(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)/);
          method = mm ? mm[1] : "GET";
        }
        const pm = args.match(/(?:value|path)?\s*=?\s*\{?\s*['"]([^'"]+)['"]/);
        const subp = pm ? pm[1] : "";
        const ln = lineOfOffset(cleaned, m.index);
        let tailS = cleaned.slice(Math.max(0, m.index - 120), m.index + 480);
        const nextMap = tailS.slice(150).search(/@(?:Get|Post|Put|Patch|Delete|Request)Mapping\b/);
        if (nextMap !== -1) tailS = tailS.slice(0, 150 + nextMap);
        const snippet = tailS.replace(/\s+/g, " ").trim();
        const fullPath = normalizePath(subp, classPref);
        const params = [...fullPath.matchAll(/\{([A-Za-z0-9_]+)\}/g)].map((x) => ({ name: x[1], in: "path", required: true, type: "string" }));
        const hasBody = snippet.includes("@RequestBody") || ["POST", "PUT", "PATCH"].includes(method);
        out.push({
          method,
          path: fullPath,
          auth: detectAuthFromSnippet(snippet, classAuth),
          access_roles: extractRolesFromSnippet(snippet),
          source: `${rel}:${ln}`,
          source_type: "code",
          framework: "spring",
          params,
          request_example: hasBody ? { sample: "value" } : null,
          has_input: hasBody || params.length > 0,
          expected_code: method === "POST" ? 201 : 200,
          expected_invalid_code: 400,
          handler_hash: stableHash(snippet),
          summary: "",
          owner: "",
        });
      }
    } else if (ext === ".go") {
      const groups = {};
      for (const gm of cleaned.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\s*:?=\s*[A-Za-z_][A-Za-z0-9_]*\.Group\s*\(\s*['"]([^'"]+)['"]/g)) {
        groups[gm[1]] = gm[2];
      }
      for (const m of cleaned.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\.(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|Get|Post|Put|Patch|Delete)\s*\(\s*['"]([^'"]+)['"]/g)) {
        const method = m[2].toUpperCase();
        const pref = groups[m[1]] || "";
        const ln = lineOfOffset(cleaned, m.index);
        const fullPath = normalizePath(m[3], pref);
        const snippet = extractHandlerSlice(cleaned, m.index, 500);
        const params = [...fullPath.matchAll(/\{([A-Za-z0-9_]+)\}/g)].map((x) => ({ name: x[1], in: "path", required: true, type: "string" }));
        out.push({
          method,
          path: fullPath,
          auth: detectAuthFromSnippet(snippet, "unknown"),
          source: `${rel}:${ln}`,
          source_type: "code",
          framework: "go",
          params,
          request_example: ["POST", "PUT", "PATCH"].includes(method) ? { sample: "value" } : null,
          has_input: ["POST", "PUT", "PATCH"].includes(method) || params.length > 0,
          expected_code: method === "POST" ? 201 : 200,
          expected_invalid_code: 400,
          handler_hash: stableHash(snippet),
          summary: "",
          owner: "",
        });
      }
    }
  }
  return out;
}

function schemaToExample(schema, components, depth = 0) {
  if (depth > 4 || !schema || typeof schema !== "object") return null;
  if (typeof schema.$ref === "string") {
    const refName = schema.$ref.split("/").pop();
    const target = (components.schemas || {})[refName] || (components.definitions || {})[refName];
    return target ? schemaToExample(target, components, depth + 1) : {};
  }
  if ("example" in schema) return redactObj(schema.example);
  const stype = schema.type || ("properties" in schema ? "object" : "string");
  if (stype === "object" || "properties" in schema) {
    const props = schema.properties || {};
    if (props && typeof props === "object") {
      const obj = {};
      for (const [k, v] of Object.entries(props)) obj[k] = schemaToExample(v, components, depth + 1);
      return obj;
    }
    return {};
  }
  if (stype === "array") {
    const it = schemaToExample(schema.items || {}, components, depth + 1);
    return it !== null ? [it] : [];
  }
  if (["integer", "number", "boolean"].includes(stype)) return guessExampleValue("value", stype);
  return "string";
}

function openapiAuth(opSec, globalSec, schemes) {
  const sec = opSec !== undefined ? opSec : globalSec;
  if (Array.isArray(sec) && sec.length === 0) return "none";
  if (!sec || !Array.isArray(sec)) return Array.isArray(opSec) && opSec.length === 0 ? "none" : "unknown";
  for (const item of sec) {
    if (!item || typeof item !== "object" || !Object.keys(item).length) return "none";
    for (const [sname, scopes] of Object.entries(item)) {
      if (Array.isArray(scopes) && scopes.length) return "role";
      const sdef = schemes[sname] || {};
      const stype = String(sdef.type || "").toLowerCase();
      if (["http", "apikey", "oauth2", "openidconnect", "basic"].includes(stype)) return "token";
    }
    return "token";
  }
  return "unknown";
}

function discoverOpenapi(root, files) {
  const endpoints = [];
  let foundSpec = false;

  for (const fpath of files) {
    const ext = path.extname(fpath).toLowerCase();
    if (![".json", ".yaml", ".yml"].includes(ext)) continue;
    const raw = readTextSafe(fpath);
    if (raw === null) continue;
    const lowName = path.basename(fpath).toLowerCase();
    if (
      !lowName.includes("openapi") &&
      !lowName.includes("swagger") &&
      !raw.slice(0, 500).includes('"openapi"') &&
      !raw.slice(0, 500).includes('"swagger"') &&
      !/^(?:openapi|swagger)\s*:/m.test(raw.slice(0, 500))
    ) {
      continue;
    }

    let doc = null;
    let lineMap = {};
    if (ext === ".json") {
      try {
        doc = JSON.parse(raw);
      } catch {
        continue;
      }
    } else {
      ({ doc, pathLines: lineMap } = parseYamlLite(raw));
    }
    if (!doc || typeof doc !== "object" || (!("openapi" in doc) && !("swagger" in doc)) || !doc.paths || typeof doc.paths !== "object") {
      continue;
    }

    foundSpec = true;
    const rel = relPos(root, fpath);
    const components = { ...(doc.components && typeof doc.components === "object" ? doc.components : {}) };
    if (doc.definitions && typeof doc.definitions === "object") components.definitions = doc.definitions;
    const schemes = components.securitySchemes || doc.securityDefinitions || {};
    const globalSec = doc.security;

    let basePrefix = "";
    if (typeof doc.basePath === "string") basePrefix = doc.basePath;
    else if (Array.isArray(doc.servers) && doc.servers.length && typeof doc.servers[0]?.url === "string") {
      const u = doc.servers[0].url.trim();
      if (u.startsWith("/")) basePrefix = u;
      else if (/^https?:\/\//.test(u)) {
        try {
          basePrefix = new URL(u).pathname || "";
        } catch {
          basePrefix = "";
        }
      }
    }

    for (const [rawP, pathItem] of Object.entries(doc.paths)) {
      if (!pathItem || typeof pathItem !== "object") continue;
      const pathParams = Array.isArray(pathItem.parameters) ? pathItem.parameters : [];
      for (const [methKey, op] of Object.entries(pathItem)) {
        const method = String(methKey).toUpperCase();
        if (!VALID_METHODS.includes(method) || !op || typeof op !== "object") continue;
        let np = normalizePath(rawP);
        if (basePrefix && basePrefix !== "/" && !np.startsWith(normalizePath(basePrefix))) {
          np = normalizePath(np, basePrefix);
        }

        let ln = lineMap[`paths.${rawP}.${methKey}`] || lineMap[`paths.${rawP}`] || 1;
        if (ext === ".json") {
          const escaped = String(rawP).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
          const mLn = raw.match(new RegExp(`"${escaped}"`));
          if (mLn) ln = lineOfOffset(raw, mLn.index);
        }

        const allParams = [];
        let bodyExample = null;
        for (const prm of [...pathParams, ...(Array.isArray(op.parameters) ? op.parameters : [])]) {
          if (!prm || typeof prm !== "object") continue;
          const pin = prm.in || "query";
          if (pin === "body") bodyExample = schemaToExample(prm.schema || {}, components);
          else {
            const pschema = prm.schema && typeof prm.schema === "object" ? prm.schema : {};
            allParams.push({
              name: prm.name || "param",
              in: pin,
              required: Boolean(prm.required ?? pin === "path"),
              type: pschema.type || prm.type || "string",
            });
          }
        }

        if (op.requestBody && typeof op.requestBody === "object" && op.requestBody.content) {
          const ct = op.requestBody.content;
          const jsonCt = ct["application/json"] || Object.values(ct)[0];
          if (jsonCt && typeof jsonCt === "object") {
            bodyExample = "example" in jsonCt ? redactObj(jsonCt.example) : schemaToExample(jsonCt.schema || {}, components);
          }
        }

        const responses = op.responses && typeof op.responses === "object" ? op.responses : {};
        const successCodes = Object.keys(responses)
          .filter((c) => /^\d+$/.test(c) && Number(c) >= 200 && Number(c) < 300)
          .map(Number)
          .sort((a, b) => a - b);
        const expectedCode = successCodes[0] ?? (method === "POST" ? 201 : 200);
        const invalidCodes = Object.keys(responses).filter((c) => c === "400" || c === "422").map(Number);
        const expectedInvalidCode = invalidCodes[0] ?? 400;

        let respExample = null;
        const rObj = responses[String(expectedCode)];
        if (rObj && typeof rObj === "object") {
          if (rObj.content && typeof rObj.content === "object") {
            const jct = rObj.content["application/json"] || Object.values(rObj.content)[0];
            if (jct && typeof jct === "object") {
              respExample = "example" in jct ? redactObj(jct.example) : schemaToExample(jct.schema || {}, components);
            }
          } else if (rObj.schema && typeof rObj.schema === "object") {
            respExample = schemaToExample(rObj.schema, components);
          }
        }

        const auth = openapiAuth(op.security, globalSec, schemes);
        const hasInput =
          bodyExample !== null || ["POST", "PUT", "PATCH"].includes(method) || allParams.some((p) => p.in === "query" || p.in === "path");
        const sigBlob = { auth, params: allParams, req: bodyExample, codes: Object.keys(responses).sort() };

        endpoints.push({
          method,
          path: np,
          auth,
          source: `${rel}:${ln}`,
          source_type: "openapi",
          framework: `openapi-${doc.openapi || doc.swagger || "spec"}`,
          params: allParams,
          request_example: bodyExample,
          response_example: respExample,
          error_codes: Object.keys(responses).filter((k) => k.startsWith("4") || k.startsWith("5")),
          has_input: hasInput,
          expected_code: expectedCode,
          expected_invalid_code: expectedInvalidCode,
          handler_hash: stableHash(sigBlob),
          summary: String(op.summary || op.description || op.operationId || "").trim(),
          owner: Array.isArray(op.tags) ? op.tags.join(", ") : "",
        });
      }
    }
  }
  return { endpoints, foundSpec };
}

function discoverPostman(root, files) {
  const endpoints = [];
  let foundPm = false;

  function walkItems(items, folderName, rel) {
    for (const it of items) {
      if (!it || typeof it !== "object") continue;
      if (Array.isArray(it.item)) {
        walkItems(it.item, it.name || folderName, rel);
        continue;
      }
      const req = it.request;
      if (!req || typeof req !== "object") continue;
      const method = String(req.method || "GET").toUpperCase();
      if (!VALID_METHODS.includes(method)) continue;

      let rawUrl = "";
      const params = [];
      if (typeof req.url === "string") rawUrl = req.url;
      else if (req.url && typeof req.url === "object") {
        if (Array.isArray(req.url.path)) rawUrl = "/" + req.url.path.map(String).join("/");
        else if (typeof req.url.raw === "string") rawUrl = req.url.raw;
        for (const q of req.url.query || []) {
          if (q && q.key) params.push({ name: String(q.key), in: "query", required: false, type: "string" });
        }
      }

      const npath = normalizePath(rawUrl);
      for (const pm of npath.matchAll(/\{([A-Za-z0-9_]+)\}/g)) {
        params.unshift({ name: pm[1], in: "path", required: true, type: "string" });
      }

      let auth = "unknown";
      if (req.auth && typeof req.auth === "object") {
        const atype = String(req.auth.type || "").toLowerCase();
        if (["bearer", "apikey", "oauth2", "basic"].includes(atype)) auth = "token";
        else if (atype === "noauth") auth = "none";
      } else {
        for (const hdr of req.header || []) {
          if (hdr && ["authorization", "x-api-key"].includes(String(hdr.key || "").toLowerCase())) auth = "token";
        }
      }

      let reqEx = null;
      if (req.body && req.body.mode === "raw" && typeof req.body.raw === "string") {
        try {
          reqEx = redactObj(JSON.parse(req.body.raw));
        } catch {
          reqEx = redactSecrets(req.body.raw.slice(0, 200));
        }
      }

      let respEx = null;
      let expCode = method === "POST" ? 201 : 200;
      if (Array.isArray(it.response) && it.response.length && typeof it.response[0] === "object") {
        const r0 = it.response[0];
        if (typeof r0.code === "number" && r0.code >= 200 && r0.code < 300) expCode = r0.code;
        if (typeof r0.body === "string") {
          try {
            respEx = redactObj(JSON.parse(r0.body));
          } catch {
            respEx = null;
          }
        }
      }

      endpoints.push({
        method,
        path: npath,
        auth,
        source: rel,
        source_type: "postman",
        framework: "postman",
        params,
        request_example: reqEx,
        response_example: respEx,
        has_input: reqEx !== null || ["POST", "PUT", "PATCH"].includes(method) || params.length > 0,
        expected_code: expCode,
        expected_invalid_code: 400,
        handler_hash: stableHash({ method, path: npath, auth, params }),
        summary: String(it.name || "").trim(),
        owner: folderName,
      });
    }
  }

  for (const fpath of files) {
    if (path.extname(fpath).toLowerCase() !== ".json") continue;
    const raw = readTextSafe(fpath);
    if (raw === null) continue;
    if (!path.basename(fpath).toLowerCase().includes("postman") && !raw.slice(0, 800).includes("getpostman.com") && !raw.slice(0, 800).includes("_postman_id")) {
      continue;
    }
    let doc = null;
    try {
      doc = JSON.parse(raw);
    } catch {
      continue;
    }
    if (!doc || !Array.isArray(doc.item)) continue;
    foundPm = true;
    walkItems(doc.item, "", relPos(root, fpath));
  }
  return { endpoints, foundPm };
}

function discoverHarAndLogs(root, files) {
  const endpoints = [];
  const seen = new Set();

  for (const fpath of files) {
    const ext = path.extname(fpath).toLowerCase();
    const rel = relPos(root, fpath);

    if (ext === ".har") {
      const raw = readTextSafe(fpath, 10_000_000);
      if (raw === null) continue;
      let doc = null;
      try {
        doc = JSON.parse(raw);
      } catch {
        continue;
      }
      const entries = doc?.log?.entries;
      if (!Array.isArray(entries)) continue;
      for (const entry of entries) {
        const req = entry?.request || {};
        const resp = entry?.response || {};
        const method = String(req.method || "").toUpperCase();
        const urlStr = String(req.url || "");
        if (!VALID_METHODS.includes(method) || !urlStr) continue;
        let pathname = "/";
        try {
          pathname = new URL(urlStr).pathname || "/";
        } catch {
          pathname = urlStr;
        }
        if (isStaticAssetPath(pathname)) continue;
        const npath = normalizeConcreteTrafficPath(pathname);
        const key = `${method} ${npath}`;
        if (seen.has(key)) continue;
        seen.add(key);

        const hdrs = Object.fromEntries((req.headers || []).filter((h) => h && h.name).map((h) => [String(h.name).toLowerCase(), String(h.value || "")]));
        const auth = hdrs.authorization || hdrs["x-api-key"] ? "token" : "unknown";
        let reqEx = null;
        if (typeof req.postData?.text === "string" && req.postData.text.trim()) {
          try {
            reqEx = redactObj(JSON.parse(req.postData.text));
          } catch {
            reqEx = redactSecrets(req.postData.text.slice(0, 150));
          }
        }
        const st = resp.status;
        const expCode = typeof st === "number" && st >= 200 && st < 300 ? st : method === "POST" ? 201 : 200;
        endpoints.push({
          method,
          path: npath,
          auth,
          source: rel,
          source_type: "har",
          framework: "har",
          params: [...npath.matchAll(/\{([A-Za-z0-9_]+)\}/g)].map((pm) => ({ name: pm[1], in: "path", required: true, type: "string" })),
          request_example: reqEx,
          has_input: reqEx !== null || ["POST", "PUT", "PATCH"].includes(method) || npath.includes("{"),
          expected_code: expCode,
          expected_invalid_code: 400,
          handler_hash: stableHash({ method, path: npath }),
          summary: "",
          owner: "",
        });
      }
    } else if (ext === ".log" || (path.basename(fpath).toLowerCase().includes("access") && [".txt", ".log", ""].includes(ext))) {
      const raw = readTextSafe(fpath, 5_000_000);
      if (raw === null) continue;
      const logPat = /"?(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\/[^\s"?#]*)(?:\?[^\s"]*)?(?:\s+HTTP\/[0-9.]+)?"?\s+(\d{3})?/;
      raw.split(/\r?\n/).forEach((line, idx) => {
        const m = line.match(logPat);
        if (!m) return;
        const method = m[1].toUpperCase();
        const rawP = m[2];
        if (isStaticAssetPath(rawP)) return;
        const npath = normalizeConcreteTrafficPath(rawP);
        const key = `${method} ${npath}`;
        if (seen.has(key)) return;
        seen.add(key);
        const code = m[3] ? Number.parseInt(m[3], 10) : 200;
        const expCode = code >= 200 && code < 300 ? code : method === "POST" ? 201 : 200;
        endpoints.push({
          method,
          path: npath,
          auth: "unknown",
          source: `${rel}:${idx + 1}`,
          source_type: "log",
          framework: "access-log",
          params: [...npath.matchAll(/\{([A-Za-z0-9_]+)\}/g)].map((pm) => ({ name: pm[1], in: "path", required: true, type: "string" })),
          request_example: null,
          has_input: ["POST", "PUT", "PATCH"].includes(method) || npath.includes("{"),
          expected_code: expCode,
          expected_invalid_code: 400,
          handler_hash: stableHash({ method, path: npath }),
          summary: "",
          owner: "",
        });
      });
    }
  }
  return endpoints;
}

function inferDependencies(endpoints) {
  const byId = new Set(endpoints.map((e) => e.api_id));
  let authLoginId = null;
  for (const e of endpoints) {
    const p = e.path.toLowerCase();
    if (e.method === "POST" && ["/auth/login", "/login", "/auth/token", "/oauth/token", "/signin"].some((t) => p.includes(t))) {
      authLoginId = e.api_id;
      break;
    }
  }

  const postByStruct = {};
  for (const e of endpoints) {
    if (e.method === "POST") postByStruct[structuralPathKey(e.path)] = e.api_id;
  }

  for (const e of endpoints) {
    const inferred = [];
    if (["token", "role"].includes(e.auth) && authLoginId && e.api_id !== authLoginId) inferred.push(authLoginId);
    const segs = e.path === "/" ? [] : e.path.replace(/^\/+/, "").split("/");
    segs.forEach((seg, idx) => {
      if (seg.startsWith("{") && seg.endsWith("}") && idx > 0) {
        const coll = "/" + segs.slice(0, idx).join("/");
        const parentPost = postByStruct[structuralPathKey(coll)];
        if (parentPost && parentPost !== e.api_id && !inferred.includes(parentPost)) inferred.push(parentPost);
      }
    });
    e.inferred_depends_on = inferred.filter((d) => byId.has(d));
    e.depends_on = [...e.inferred_depends_on];
  }
}

export function discoverProject(projectDir) {
  const root = path.resolve(projectDir);
  const files = iterProjectFiles(root);

  const codeItems = [...discoverJsTs(root, files), ...discoverPython(root, files), ...discoverSpringAndGo(root, files)];
  const { endpoints: openapiItems, foundSpec: hasOpenapi } = discoverOpenapi(root, files);
  const { endpoints: postmanItems, foundPm: hasPostman } = discoverPostman(root, files);
  const trafficItems = discoverHarAndLogs(root, files);

  const hasCode = codeItems.length > 0;
  const allRaw = [...codeItems, ...openapiItems, ...postmanItems, ...trafficItems];

  const grouped = new Map();
  for (const item of allRaw) {
    const k = `${item.method}::${structuralPathKey(item.path)}`;
    if (!grouped.has(k)) grouped.set(k, {});
    const bySt = grouped.get(k);
    if (!bySt[item.source_type]) bySt[item.source_type] = [];
    bySt[item.source_type].push(item);
  }

  const mergedEndpoints = [];
  const mismatches = [];

  for (const bySourceType of grouped.values()) {
    const orderedTypes = Object.keys(bySourceType).sort((a, b) => (SOURCE_RANK[a] || 99) - (SOURCE_RANK[b] || 99));
    const primary = bySourceType[orderedTypes[0]][0];
    const allSources = orderedTypes.flatMap((st) => bySourceType[st].map((it) => it.source));

    let auth = primary.auth;
    let accessRoles = [...(primary.access_roles || [])];
    let summary = primary.summary || "";
    let owner = primary.owner || "";
    let reqEx = primary.request_example ?? null;
    let respEx = primary.response_example ?? null;
    let params = [...(primary.params || [])];
    const expCode = primary.expected_code ?? 200;
    const expInvalid = primary.expected_invalid_code ?? 400;
    let hasInput = Boolean(primary.has_input);
    let errorCodes = [...(primary.error_codes || [])];

    for (const st of orderedTypes.slice(1)) {
      const sec = bySourceType[st][0];
      if (auth === "unknown" && sec.auth !== "unknown") auth = sec.auth;
      if (!accessRoles.length && sec.access_roles?.length) accessRoles = [...sec.access_roles];
      if (!summary && sec.summary) summary = sec.summary;
      if (!owner && sec.owner) owner = sec.owner;
      if (reqEx === null && sec.request_example != null) reqEx = sec.request_example;
      if (respEx === null && sec.response_example != null) respEx = sec.response_example;
      if (!params.length && sec.params?.length) params = [...sec.params];
      if (!errorCodes.length && sec.error_codes?.length) errorCodes = [...sec.error_codes];
      if (sec.has_input) hasInput = true;
    }

    const npath = normalizePath(primary.path);
    const method = primary.method;
    const apiId = makeApiId(method, npath);
    const { resource, parent_path, depth } = computeHierarchy(npath);

    const epMismatches = [];
    if (hasOpenapi && hasCode) {
      if (bySourceType.code && !bySourceType.openapi) epMismatches.push("in code but not in spec");
      else if (bySourceType.openapi && !bySourceType.code) epMismatches.push("in spec but not in code");
      else if (bySourceType.code && bySourceType.openapi) {
        const cAuth = bySourceType.code[0].auth;
        const sAuth = bySourceType.openapi[0].auth;
        if (cAuth !== "unknown" && sAuth !== "unknown" && cAuth !== sAuth) {
          epMismatches.push(`auth mismatch (code: ${cAuth} vs spec: ${sAuth})`);
        }
      }
    }
    if (hasPostman && hasCode) {
      if (bySourceType.postman && !bySourceType.code) epMismatches.push("in postman but not in code");
      else if (bySourceType.code && !bySourceType.postman) epMismatches.push("in code but not in postman");
    }
    if ((hasCode || hasOpenapi) && !bySourceType.code && !bySourceType.openapi && (bySourceType.har || bySourceType.log)) {
      epMismatches.push("observed in traffic but undocumented");
    }

    for (const msg of epMismatches) mismatches.push({ api_id: apiId, source: primary.source, issue: msg });

    const fingerprint = stableHash({
      api_id: apiId,
      auth,
      params: params.map((p) => [p.name || "", p.in || "", p.type || ""]).sort((a, b) => a.join(":").localeCompare(b.join(":"))),
      has_input: hasInput,
      expected_code: expCode,
      handler_hashes: ["code", "openapi"].flatMap((st) => (bySourceType[st] || []).map((it) => it.handler_hash || "")),
    });

    mergedEndpoints.push({
      api_id: apiId,
      resource,
      parent_path,
      depth,
      method,
      path: npath,
      auth,
      access_level: formatAccessLevel(auth, accessRoles),
      access_roles: accessRoles,
      source: primary.source,
      all_sources: allSources,
      sources_present: orderedTypes,
      framework: primary.framework || "",
      summary: redactSecrets(summary),
      owner: redactSecrets(owner),
      params: redactObj(params),
      request_example: redactObj(reqEx),
      response_example: redactObj(respEx),
      error_codes: errorCodes,
      has_input: hasInput,
      expected_code: expCode,
      expected_invalid_code: expInvalid,
      mismatches: epMismatches,
      fingerprint,
      depends_on: [],
      inferred_depends_on: [],
    });
  }

  mergedEndpoints.sort(compareEndpoints);
  inferDependencies(mergedEndpoints);

  return {
    project_dir: root,
    generated_at: new Date().toISOString().slice(0, 10),
    sources_detected: {
      code: hasCode,
      openapi: hasOpenapi,
      postman: hasPostman,
      traffic: trafficItems.length > 0,
    },
    endpoint_count: mergedEndpoints.length,
    mismatch_count: mismatches.length,
    mismatches,
    endpoints: mergedEndpoints,
  };
}
