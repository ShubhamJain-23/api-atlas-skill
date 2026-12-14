import fs from "node:fs";
import path from "node:path";
import {
  ENDPOINT_COLUMNS,
  TEST_CASE_COLUMNS,
  compareEndpoints,
  computeEndpointStatus,
  formatDependsOn,
  readCsvRows,
  writeCsvRows,
} from "./common.js";

function nextTcNumber(existingCases, stateMax) {
  let mx = stateMax || 0;
  for (const c of existingCases) {
    const m = String(c.case_id || "").trim().match(/^TC-(\d+)$/);
    if (m) mx = Math.max(mx, Number.parseInt(m[1], 10));
  }
  return mx + 1;
}

function requiredCaseSpecs(ep) {
  const specs = [["success", String(ep.expected_code ?? 200)]];
  if (ep.has_input) specs.push(["invalid input", String(ep.expected_invalid_code ?? 400)]);
  if (["token", "role"].includes(ep.auth)) specs.push(["unauthorized", "401"]);
  return specs;
}

export function mergeInventory(inventory, outDir) {
  fs.mkdirSync(outDir, { recursive: true });
  const endpointsCsv = path.join(outDir, "endpoints.csv");
  const casesCsv = path.join(outDir, "test-cases.csv");
  const stateFile = path.join(outDir, ".state.json");

  const prevEndpoints = readCsvRows(endpointsCsv);
  const prevCases = readCsvRows(casesCsv);
  let prevState = {};
  if (fs.existsSync(stateFile)) {
    try {
      prevState = JSON.parse(fs.readFileSync(stateFile, "utf8"));
    } catch {
      prevState = {};
    }
  }

  const prevEpById = Object.fromEntries(prevEndpoints.filter((r) => r.api_id).map((r) => [r.api_id, r]));
  const prevFingerprints = prevState.fingerprints || {};
  let nextTc = nextTcNumber(prevCases, Number(prevState.max_tc || 0));

  const casesByApi = {};
  const orderedCases = [];
  for (const c of prevCases) {
    const row = Object.fromEntries(TEST_CASE_COLUMNS.map((col) => [col, c[col] ?? ""]));
    if (!casesByApi[row.api_id]) casesByApi[row.api_id] = [];
    casesByApi[row.api_id].push(row);
    orderedCases.push(row);
  }

  const discoveredEps = inventory.endpoints || [];
  const discoveredById = Object.fromEntries(discoveredEps.map((e) => [e.api_id, e]));

  const newEndpoints = [];
  const newFingerprints = {};
  let addedCount = 0;
  let changedCount = 0;
  let removedCount = 0;

  for (const ep of discoveredEps) {
    const aid = ep.api_id;
    const prevRow = prevEpById[aid];
    if (!casesByApi[aid]) casesByApi[aid] = [];
    const epCases = casesByApi[aid];
    const existingTypes = new Set(epCases.map((c) => c.case_type.trim().toLowerCase()));
    let changed = false;
    let depsStr = "";
    let notesVal = "";
    let prevLastTested = "";

    if (!prevRow) {
      addedCount += 1;
      depsStr = formatDependsOn(ep.depends_on || []);
    } else {
      notesVal = prevRow.notes || "";
      prevLastTested = prevRow.last_tested || "";
      if ((prevRow.depends_on || "").trim()) depsStr = prevRow.depends_on;
      else if (aid in prevFingerprints) depsStr = prevRow.depends_on || "";
      else depsStr = formatDependsOn(ep.depends_on || []);

      const wasRemoved = prevRow.test_status === "Removed";
      const prevFp = prevFingerprints[aid];
      changed =
        (prevFp !== undefined && prevFp !== ep.fingerprint) ||
        (prevFp === undefined && Boolean(prevRow.auth) && prevRow.auth !== ep.auth);

      if (changed) {
        changedCount += 1;
        for (const c of epCases) {
          if (["Passed", "Failed", "Blocked", "Removed"].includes(c.test_status)) c.test_status = "Needs retest";
        }
      } else if (wasRemoved) {
        for (const c of epCases) {
          if (c.test_status === "Removed") c.test_status = c.last_tested ? "Needs retest" : "Not tested";
        }
      }
    }

    for (const [caseType, expCode] of requiredCaseSpecs(ep)) {
      if (!existingTypes.has(caseType.toLowerCase())) {
        const tcRow = {
          case_id: `TC-${String(nextTc).padStart(3, "0")}`,
          api_id: aid,
          case_type: caseType,
          expected_code: expCode,
          actual_code: "",
          test_status: "Not tested",
          last_tested: "",
          notes: "",
        };
        nextTc += 1;
        epCases.push(tcRow);
        orderedCases.push(tcRow);
        existingTypes.add(caseType.toLowerCase());
      } else if (changed) {
        for (const c of epCases) {
          if (c.case_type.trim().toLowerCase() === caseType.toLowerCase()) c.expected_code = expCode;
        }
      }
    }

    const overallStatus = computeEndpointStatus(
      epCases.map((c) => c.test_status),
      true
    );
    const dated = epCases.map((c) => c.last_tested).filter(Boolean).sort();
    const latestDate = dated.length ? dated[dated.length - 1] : prevLastTested;

    newEndpoints.push({
      api_id: aid,
      resource: ep.resource,
      parent_path: ep.parent_path,
      depth: ep.depth,
      method: ep.method,
      path: ep.path,
      auth: ep.auth,
      depends_on: depsStr,
      source: ep.source,
      test_status: overallStatus,
      last_tested: latestDate,
      notes: notesVal,
    });
    newFingerprints[aid] = ep.fingerprint;
  }

  for (const [aid, prevRow] of Object.entries(prevEpById)) {
    if (aid in discoveredById) continue;
    removedCount += 1;
    for (const c of casesByApi[aid] || []) c.test_status = "Removed";
    newEndpoints.push({ ...prevRow, test_status: "Removed" });
    if (aid in prevFingerprints) newFingerprints[aid] = prevFingerprints[aid];
  }

  newEndpoints.sort(compareEndpoints);

  writeCsvRows(endpointsCsv, ENDPOINT_COLUMNS, newEndpoints);
  writeCsvRows(casesCsv, TEST_CASE_COLUMNS, orderedCases);
  fs.writeFileSync(stateFile, JSON.stringify({ fingerprints: newFingerprints, max_tc: nextTc - 1 }, null, 2) + "\n", "utf8");

  return {
    endpoints_csv: endpointsCsv,
    test_cases_csv: casesCsv,
    total_endpoints: newEndpoints.length,
    total_cases: orderedCases.length,
    added: addedCount,
    changed: changedCount,
    removed: removedCount,
  };
}
