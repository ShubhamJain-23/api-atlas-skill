import fs from "node:fs";
import path from "node:path";
import {
  ENDPOINT_COLUMNS,
  MUTATING_METHODS,
  TEST_CASE_COLUMNS,
  VALID_CASE_STATUSES,
  classifyEnvironment,
  computeEndpointStatus,
  parseDependsOn,
  readCsvRows,
  redactSecrets,
  topoSortEndpoints,
  writeCsvRows,
} from "./common.js";
import { renderAll } from "./render.js";

function recalculateEndpoints(epRows, caseRows) {
  const casesByApi = {};
  for (const c of caseRows) {
    if (!casesByApi[c.api_id]) casesByApi[c.api_id] = [];
    casesByApi[c.api_id].push(c);
  }
  for (const ep of epRows) {
    const exists = ep.test_status !== "Removed";
    const epCases = casesByApi[ep.api_id] || [];
    ep.test_status = computeEndpointStatus(
      epCases.map((c) => c.test_status),
      exists
    );
    const dated = epCases.map((c) => c.last_tested).filter(Boolean).sort();
    if (dated.length) ep.last_tested = dated[dated.length - 1];
  }
}

export function updateCaseStatus({
  outDir,
  status,
  caseId = "",
  apiId = "",
  caseType = "",
  actualCode = "",
  dateStr = "",
  notes = "",
  doRender = true,
}) {
  if (!VALID_CASE_STATUSES.includes(status)) {
    throw new Error(`Invalid status '${status}'. Must be one of: ${VALID_CASE_STATUSES.join(", ")}`);
  }
  const epCsv = path.join(outDir, "endpoints.csv");
  const tcCsv = path.join(outDir, "test-cases.csv");
  const epRows = readCsvRows(epCsv);
  const caseRows = readCsvRows(tcCsv);
  if (!caseRows.length) throw new Error(`No test-cases.csv found in ${outDir}`);

  const today = dateStr || (status !== "Not tested" ? new Date().toISOString().slice(0, 10) : "");
  const updated = [];
  for (const c of caseRows) {
    let matched = false;
    if (caseId && c.case_id.trim().toUpperCase() === caseId.trim().toUpperCase()) matched = true;
    else if (apiId && c.api_id.trim() === apiId.trim()) {
      if (!caseType || c.case_type.trim().toLowerCase() === caseType.trim().toLowerCase()) matched = true;
    }
    if (matched) {
      c.test_status = status;
      if (actualCode) c.actual_code = String(actualCode);
      if (today) c.last_tested = today;
      if (notes) c.notes = redactSecrets(notes);
      updated.push(c.case_id);
    }
  }
  if (!updated.length) throw new Error("No matching test case found for update.");

  recalculateEndpoints(epRows, caseRows);
  writeCsvRows(epCsv, ENDPOINT_COLUMNS, epRows);
  writeCsvRows(tcCsv, TEST_CASE_COLUMNS, caseRows);
  if (doRender) renderAll(outDir);
  return { updated_cases: updated, status };
}

async function httpRequest(method, url, headers, bodyObj, timeoutMs = 10000) {
  const reqHeaders = { Connection: "close", ...headers };
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(new Error("Request timeout")), timeoutMs);
  const init = { method, headers: reqHeaders, signal: ac.signal };
  if (bodyObj !== null && bodyObj !== undefined && !["GET", "HEAD"].includes(method)) {
    if (typeof bodyObj === "object") {
      init.body = JSON.stringify(bodyObj);
      if (!reqHeaders["Content-Type"]) reqHeaders["Content-Type"] = "application/json";
    } else if (typeof bodyObj === "string") {
      init.body = bodyObj;
    }
  }
  try {
    const resp = await fetch(url, init);
    const bodyText = await resp.text();
    const respHeaders = {};
    resp.headers.forEach((v, k) => {
      respHeaders[k.toLowerCase()] = v;
    });
    return { statusCode: resp.status, bodyText, respHeaders, errMsg: "" };
  } catch (err) {
    return { statusCode: null, bodyText: "", respHeaders: {}, errMsg: redactSecrets(String(err?.message || err)) };
  } finally {
    clearTimeout(timer);
  }
}

function substitutePath(pathTmpl, varsMap, invalid = false) {
  return pathTmpl.replace(/\{([A-Za-z0-9_]+)\}/g, (_, pname) => (invalid ? "__invalid_param__" : String(varsMap[pname] ?? varsMap.id ?? "1")));
}

function prepareBody(epInv, caseType, varsMap, userVal, passVal) {
  const method = String(epInv.method || "GET").toUpperCase();
  if (["GET", "HEAD", "DELETE"].includes(method)) return null;
  if (caseType.toLowerCase() === "invalid input") return { __invalid_atlas_payload__: null };
  const ex = epInv.request_example;
  if (ex && typeof ex === "object" && !Array.isArray(ex)) {
    const out = {};
    for (const [k, v] of Object.entries(ex)) {
      if (v === "<FROM_ENV_PASSWORD>" && passVal) out[k] = passVal;
      else if ((k.toLowerCase().includes("email") || k.toLowerCase().includes("user")) && userVal && String(v).includes("example")) {
        out[k] = userVal;
      } else if (k in varsMap) out[k] = varsMap[k];
      else out[k] = v;
    }
    return out;
  }
  return ex ?? {};
}

function extractRuntimeVars(bodyText, varsMap) {
  let data = null;
  try {
    data = JSON.parse(bodyText);
  } catch {
    return null;
  }
  let tok = null;
  if (data && typeof data === "object" && !Array.isArray(data)) {
    for (const tk of ["access_token", "token", "jwt", "id_token"]) {
      if (typeof data[tk] === "string" && data[tk]) {
        tok = data[tk];
        break;
      }
    }
    for (const idk of ["id", "_id", "uuid", "user_id", "order_id", "item_id"]) {
      if (data[idk] !== undefined && data[idk] !== null) {
        varsMap[idk] = String(data[idk]);
        if (!("id" in varsMap)) varsMap.id = String(data[idk]);
      }
    }
    if (data.data && typeof data.data === "object") {
      for (const idk of ["id", "_id", "uuid"]) {
        if (data.data[idk] !== undefined && data.data[idk] !== null) varsMap.id = String(data.data[idk]);
      }
    }
  }
  return tok;
}

function checkResponseShape(epInv, bodyText, respHeaders) {
  const ctype = (respHeaders["content-type"] || "").toLowerCase();
  if (ctype.includes("application/json") || /^[\s]*[{[]/.test(bodyText)) {
    let parsed;
    try {
      parsed = JSON.parse(bodyText);
    } catch {
      return [false, "Invalid JSON response body"];
    }
    if (Array.isArray(epInv.response_example) && !Array.isArray(parsed)) return [false, "Expected JSON array response"];
  }
  return [true, ""];
}

export async function runSuite({
  outDir,
  baseUrl,
  endpointFilter = "",
  resourceFilter = "",
  prefixFilter = "",
  untestedOnly = false,
  runAll = false,
  caseIdFilter = "",
  envOverride = null,
  allowProduction = false,
  confirmMutating = false,
  readOnly = false,
  tokenEnv = "",
  apiKeyEnv = "",
  apiKeyHeader = "X-API-Key",
  userEnv = "",
  passEnv = "",
  extraVars = {},
  timeout = 10,
  doRender = true,
}) {
  if (!baseUrl) throw new Error("--base-url is required for live test execution.");
  const epCsv = path.join(outDir, "endpoints.csv");
  const tcCsv = path.join(outDir, "test-cases.csv");
  const invFile = path.join(outDir, "inventory.json");

  const epRows = readCsvRows(epCsv);
  const caseRows = readCsvRows(tcCsv);
  let invById = {};
  if (fs.existsSync(invFile)) {
    const invDoc = JSON.parse(fs.readFileSync(invFile, "utf8"));
    invById = Object.fromEntries((invDoc.endpoints || []).map((e) => [e.api_id, e]));
  }

  const activeEps = epRows.filter((e) => e.test_status !== "Removed");
  const epById = Object.fromEntries(activeEps.map((e) => [e.api_id, e]));

  const selectedIds = new Set();
  if (caseIdFilter) {
    for (const c of caseRows) {
      if (c.case_id.trim().toUpperCase() === caseIdFilter.trim().toUpperCase()) selectedIds.add(c.api_id);
    }
  } else if (endpointFilter) {
    if (epById[endpointFilter]) selectedIds.add(endpointFilter);
  } else if (resourceFilter) {
    activeEps.filter((e) => e.resource.toLowerCase() === resourceFilter.trim().toLowerCase()).forEach((e) => selectedIds.add(e.api_id));
  } else if (prefixFilter) {
    const pref = "/" + prefixFilter.trim().replace(/^\/+|\/+$/g, "");
    activeEps.filter((e) => e.path === pref || e.path.startsWith(pref + "/")).forEach((e) => selectedIds.add(e.api_id));
  } else if (untestedOnly) {
    activeEps.filter((e) => ["Not tested", "Needs retest", "Partial"].includes(e.test_status)).forEach((e) => selectedIds.add(e.api_id));
  } else if (runAll) {
    activeEps.forEach((e) => selectedIds.add(e.api_id));
  } else {
    throw new Error("Specify one of --endpoint, --resource, --prefix, --untested, --all, or --case-id.");
  }

  const expandedIds = new Set(selectedIds);
  const queue = [...selectedIds];
  while (queue.length) {
    const cur = queue.shift();
    const ep = epById[cur];
    if (!ep) continue;
    for (const dep of parseDependsOn(ep.depends_on || "")) {
      if (epById[dep] && !expandedIds.has(dep)) {
        expandedIds.add(dep);
        queue.push(dep);
      }
    }
  }

  const filteredIds = readOnly ? new Set([...expandedIds].filter((aid) => !MUTATING_METHODS.has(epById[aid].method))) : expandedIds;
  if (!filteredIds.size) return { executed: 0, passed: 0, failed: 0, blocked: 0 };

  const envKind = classifyEnvironment(baseUrl, envOverride);
  if (envKind === "production" && !allowProduction) {
    const err = new Error(
      `Safety gate: target '${baseUrl}' looks like production. Ask the user for explicit confirmation before calling production and pass --allow-production to proceed.`
    );
    err.isGate = true;
    throw err;
  }
  const hasMutating = [...filteredIds].some((aid) => MUTATING_METHODS.has(epById[aid].method));
  if (envKind === "staging" && hasMutating && !confirmMutating) {
    const err = new Error(
      `Safety gate: target '${baseUrl}' is a shared/staging environment and selected tests include data-changing methods (POST/PUT/PATCH/DELETE). Ask the user for confirmation and pass --confirm-mutating, or pass --read-only.`
    );
    err.isGate = true;
    throw err;
  }

  const { order: execOrder } = topoSortEndpoints([...filteredIds].map((aid) => epById[aid]));
  let runtimeToken = tokenEnv ? process.env[tokenEnv] || "" : process.env.API_ATLAS_TOKEN || "";
  const runtimeApiKey = apiKeyEnv ? process.env[apiKeyEnv] || "" : process.env.API_ATLAS_API_KEY || "";
  const runtimeUser = userEnv ? process.env[userEnv] || "" : process.env.API_ATLAS_USER || "";
  const runtimePass = passEnv ? process.env[passEnv] || "" : process.env.API_ATLAS_PASSWORD || "";
  const varsMap = { ...extraVars };

  const today = new Date().toISOString().slice(0, 10);
  const casesByApi = {};
  for (const c of caseRows) {
    if (!casesByApi[c.api_id]) casesByApi[c.api_id] = [];
    casesByApi[c.api_id].push(c);
  }

  const depFailed = new Set();
  const counts = { executed: 0, passed: 0, failed: 0, blocked: 0 };
  const cleanBase = baseUrl.replace(/\/+$/, "");

  for (const aid of execOrder) {
    const ep = epById[aid];
    const epInv = invById[aid] || { method: ep.method, path: ep.path, auth: ep.auth, expected_code: 200 };
    const deps = parseDependsOn(ep.depends_on || "").filter((d) => epById[d]);
    const blockedBy = deps.filter((d) => depFailed.has(d));
    const isDirect = selectedIds.has(aid);

    const casesToRun = (casesByApi[aid] || []).filter((c) => {
      if (caseIdFilter) return c.case_id.trim().toUpperCase() === caseIdFilter.trim().toUpperCase() || (!isDirect && c.case_type.toLowerCase() === "success");
      if (!isDirect) return c.case_type.toLowerCase() === "success";
      if (untestedOnly) return ["Not tested", "Needs retest"].includes(c.test_status);
      return true;
    });

    let successOk = true;
    for (const c of casesToRun) {
      counts.executed += 1;
      if (blockedBy.length) {
        c.test_status = "Blocked";
        c.last_tested = today;
        c.notes = `Blocked by dependency: ${blockedBy.join(", ")}`;
        counts.blocked += 1;
        successOk = false;
        continue;
      }

      const ctype = c.case_type.trim().toLowerCase();
      const method = ep.method.toUpperCase();
      const reqPath = substitutePath(ep.path, varsMap, ctype === "invalid input" && method === "GET" && ep.path.includes("{"));
      const fullUrl = `${cleanBase}${reqPath}`;

      const headers = { Accept: "application/json" };
      if (ctype !== "unauthorized" && ["token", "role"].includes(ep.auth)) {
        if (runtimeToken) headers.Authorization = `Bearer ${runtimeToken}`;
        else if (runtimeApiKey) headers[apiKeyHeader] = runtimeApiKey;
        else if (runtimeUser && runtimePass) {
          headers.Authorization = `Basic ${Buffer.from(`${runtimeUser}:${runtimePass}`).toString("base64")}`;
        }
      }

      const bodyObj = prepareBody(epInv, ctype, varsMap, runtimeUser, runtimePass);
      const { statusCode, bodyText, respHeaders, errMsg } = await httpRequest(method, fullUrl, headers, bodyObj, timeout * 1000);

      c.last_tested = today;
      if (statusCode === null) {
        c.actual_code = "";
        c.test_status = "Blocked";
        c.notes = redactSecrets(`Request error: ${errMsg}`);
        counts.blocked += 1;
        if (ctype === "success") successOk = false;
        continue;
      }

      c.actual_code = String(statusCode);
      const expStr = String(c.expected_code || "").trim();
      const codeMatch = expStr ? String(statusCode) === expStr : statusCode >= 200 && statusCode < 300;
      let shapeOk = true;
      let shapeErr = "";
      if (codeMatch && ctype === "success") [shapeOk, shapeErr] = checkResponseShape(epInv, bodyText, respHeaders);

      if (codeMatch && shapeOk) {
        c.test_status = "Passed";
        counts.passed += 1;
        if (ctype === "success") {
          const newTok = extractRuntimeVars(bodyText, varsMap);
          if (newTok) runtimeToken = newTok;
        }
      } else {
        c.test_status = "Failed";
        c.notes = redactSecrets(shapeOk ? `Expected ${expStr}, got ${statusCode}` : shapeErr);
        counts.failed += 1;
        if (ctype === "success") successOk = false;
      }
    }
    if (!successOk) depFailed.add(aid);
  }

  recalculateEndpoints(epRows, caseRows);
  writeCsvRows(epCsv, ENDPOINT_COLUMNS, epRows);
  writeCsvRows(tcCsv, TEST_CASE_COLUMNS, caseRows);
  if (doRender) renderAll(outDir);
  return counts;
}
