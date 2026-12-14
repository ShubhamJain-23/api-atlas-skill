import fs from "node:fs";
import path from "node:path";
import {
  compareEndpoints,
  parseDependsOn,
  readCsvRows,
  redactObj,
  redactSecrets,
  sanitizeMermaidId,
  sanitizeMermaidLabel,
  topoSortEndpoints,
  validateMermaidBlocks,
} from "./common.js";

const STATUS_CLASS_MAP = {
  Passed: "st_passed",
  Partial: "st_partial",
  Failed: "st_failed",
  "Needs retest": "st_retest",
  Blocked: "st_blocked",
  "Not tested": "st_untested",
  Removed: "st_removed",
};

const STATUS_CLASS_DEFS = [
  "    classDef st_passed fill:#d1fae5,stroke:#059669,color:#065f46,stroke-width:2px;",
  "    classDef st_partial fill:#fef3c7,stroke:#d97706,color:#92400e,stroke-width:2px;",
  "    classDef st_failed fill:#fee2e2,stroke:#dc2626,color:#991b1b,stroke-width:2px;",
  "    classDef st_retest fill:#ffedd5,stroke:#ea580c,color:#9a3412,stroke-width:2px;",
  "    classDef st_blocked fill:#f3e8ff,stroke:#9333ea,color:#6b21a8,stroke-width:2px;",
  "    classDef st_untested fill:#f1f5f9,stroke:#64748b,color:#334155,stroke-width:1px;",
  "    classDef st_removed fill:#f8fafc,stroke:#94a3b8,color:#64748b,stroke-dasharray: 5 5;",
];

function defaultPurpose(ep) {
  if (ep.summary) return String(ep.summary);
  const method = String(ep.method || "GET").toUpperCase();
  const p = String(ep.path || "/");
  const res = String(ep.resource || "resource");
  const hasParam = p.replace(/\/+$/, "").endsWith("}");
  const verbs = {
    GET: hasParam ? `Get ${res} item` : `List ${res}`,
    POST: `Create ${res}`,
    PUT: `Replace ${res}`,
    PATCH: `Update ${res}`,
    DELETE: `Delete ${res}`,
    HEAD: `Check ${res} headers`,
    OPTIONS: `Inspect ${res} options`,
  };
  return verbs[method] || `${method} ${p}`;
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

function mergeContext(epRows, caseRows, inventory) {
  const invById = Object.fromEntries((inventory.endpoints || []).map((e) => [e.api_id, e]));
  const casesById = {};
  for (const c of caseRows) {
    if (!casesById[c.api_id]) casesById[c.api_id] = [];
    casesById[c.api_id].push(c);
  }
  const enriched = [...epRows].sort(compareEndpoints).map((row) => {
    const aid = row.api_id;
    const inv = invById[aid] || {};
    const authVal = row.auth || "unknown";
    const roles = inv.access_roles || [];
    const accessLevel = inv.access_level || formatAccessLevel(authVal, roles);
    return {
      ...row,
      depth: Number(row.depth || 1),
      depends_list: parseDependsOn(row.depends_on || ""),
      inferred_set: new Set(inv.inferred_depends_on || []),
      access_level: accessLevel,
      access_roles: roles,
      summary: inv.summary || defaultPurpose(row),
      owner: inv.owner || row.resource || "core",
      params: inv.params || [],
      request_example: inv.request_example ?? null,
      response_example: inv.response_example ?? null,
      error_codes: inv.error_codes || [],
      mismatches: inv.mismatches || [],
      expected_code: inv.expected_code || (row.method === "POST" ? 201 : 200),
      framework: inv.framework || "",
      cases: casesById[aid] || [],
    };
  });
  return { enriched, casesById };
}

function renderReadme(endpoints, cases, inventory) {
  const today = new Date().toISOString().slice(0, 10);
  const active = endpoints.filter((e) => e.test_status !== "Removed");
  const counts = { Passed: 0, Partial: 0, Failed: 0, "Needs retest": 0, Blocked: 0, "Not tested": 0, Removed: 0 };
  for (const e of endpoints) counts[e.test_status] = (counts[e.test_status] || 0) + 1;

  const activeCases = cases.filter((c) => c.test_status !== "Removed");
  const passedCases = activeCases.filter((c) => c.test_status === "Passed").length;
  const casePct = activeCases.length ? `${((passedCases / activeCases.length) * 100).toFixed(1)}%` : "0.0%";
  const epPct = active.length ? `${((counts.Passed / active.length) * 100).toFixed(1)}%` : "0.0%";

  const sources = inventory.sources_detected || {};
  const activeSources = Object.entries(sources).filter(([, v]) => v).map(([k]) => k);
  const lines = [
    "# API Atlas Summary",
    "",
    `- **Updated:** ${today}`,
    `- **Sources Detected:** ${activeSources.length ? activeSources.join(", ") : "csv"}`,
    `- **Active Endpoints:** ${active.length} (${counts.Removed} removed)`,
    `- **Endpoint Pass Coverage:** ${counts.Passed}/${active.length} (${epPct})`,
    `- **Test Case Pass Rate:** ${passedCases}/${activeCases.length} (${casePct})`,
    "",
    "## Coverage Breakdown",
    "",
    "| Status | Endpoints |",
    "| --- | ---: |",
  ];
  for (const st of ["Passed", "Partial", "Failed", "Needs retest", "Blocked", "Not tested", "Removed"]) {
    lines.push(`| ${st} | ${counts[st] || 0} |`);
  }
  const accessCounts = { none: 0, token: 0, role: 0, unknown: 0 };
  for (const e of active) {
    const ak = e.auth || "unknown";
    accessCounts[ak in accessCounts ? ak : "unknown"] += 1;
  }
  lines.push(
    "",
    "## Access Level Breakdown",
    "",
    "| Access Level | Auth | Active Endpoints |",
    "| --- | --- | ---: |",
    `| Public | \`none\` | ${accessCounts.none} |`,
    `| Authenticated | \`token\` | ${accessCounts.token} |`,
    `| Role-Restricted | \`role\` | ${accessCounts.role} |`,
    `| Unknown | \`unknown\` | ${accessCounts.unknown} |`
  );
  lines.push(
    "",
    "## Output Views",
    "",
    "| File | Concept | Purpose |",
    "| --- | --- | --- |",
    "| [hierarchy.md](./hierarchy.md) | API Hierarchy | Mermaid tree of parent and child paths |",
    "| [endpoint-map.md](./endpoint-map.md) | API Endpoint Map | Mermaid map of methods and paths colored by test status |",
    "| [dependencies.md](./dependencies.md) | API Dependency Graph | Mermaid dependency graph and execution order |",
    "| [catalog.md](./catalog.md) | API Catalog | Complete endpoint table with purpose, auth, and owner |",
    "| [resources.md](./resources.md) | API Resource Model | Endpoints grouped by resource with ER model |",
    "| [reference.md](./reference.md) | API Documentation | Parameters, request/response examples, errors, and auth |",
    "| [endpoints.csv](./endpoints.csv) | Endpoint Tracker | Nested endpoint inventory and overall status |",
    "| [test-cases.csv](./test-cases.csv) | Test Case Tracker | Per-case execution history and results |",
    ""
  );

  const failingCases = cases.filter((c) => c.test_status === "Failed" || c.test_status === "Blocked");
  lines.push("## Failures & Blocked Cases", "");
  if (failingCases.length) {
    lines.push("| Case ID | Endpoint | Type | Expected | Actual | Status | Notes |", "| --- | --- | --- | --- | --- | --- | --- |");
    for (const c of failingCases) {
      const note = redactSecrets(c.notes || "").replace(/\|/g, "\\|");
      lines.push(`| ${c.case_id} | \`${c.api_id}\` | ${c.case_type} | ${c.expected_code} | ${c.actual_code || "-"} | ${c.test_status} | ${note} |`);
    }
  } else {
    lines.push("No failed or blocked test cases recorded.");
  }

  const retestEps = endpoints.filter((e) => e.test_status === "Needs retest");
  lines.push("", "## Endpoints Needing Retest", "");
  if (retestEps.length) retestEps.forEach((e) => lines.push(`- \`${e.api_id}\` (${e.source})`));
  else lines.push("No endpoints currently marked `Needs retest`.");

  const mismatches = inventory.mismatches || [];
  lines.push("", "## Source Mismatches", "");
  if (mismatches.length) {
    lines.push("| Endpoint | Source | Mismatch |", "| --- | --- | --- |");
    mismatches.forEach((m) => lines.push(`| \`${m.api_id}\` | \`${m.source}\` | ${m.issue} |`));
  } else {
    lines.push("No mismatches detected across discovered sources.");
  }
  lines.push("");
  return lines.join("\n");
}

function renderHierarchyBlock(eps) {
  const lines = ["```mermaid", "flowchart TD"];
  const nodes = new Map([["/", new Set()]]);
  const edges = new Set();

  for (const e of eps) {
    const p = e.path;
    const segs = p === "/" ? [] : p.replace(/^\/+|\/+$/g, "").split("/");
    let cur = "/";
    if (!segs.length) {
      nodes.get("/").add(e.method);
      continue;
    }
    segs.forEach((_, i) => {
      const nxt = "/" + segs.slice(0, i + 1).join("/");
      if (!nodes.has(nxt)) nodes.set(nxt, new Set());
      edges.add(`${cur}:::${nxt}`);
      cur = nxt;
    });
    nodes.get(cur).add(e.method);
  }

  for (const p of [...nodes.keys()].sort((a, b) => a.split("/").length - b.split("/").length || a.localeCompare(b))) {
    const nid = sanitizeMermaidId("p_" + (p === "/" ? "root" : p));
    const methods = [...nodes.get(p)].sort();
    const badge = methods.length ? ` [${methods.join(", ")}]` : "";
    lines.push(`    ${nid}["${sanitizeMermaidLabel(p + badge)}"]`);
  }
  for (const edge of [...edges].sort()) {
    const [src, dst] = edge.split(":::");
    const sid = sanitizeMermaidId("p_" + (src === "/" ? "root" : src));
    const did = sanitizeMermaidId("p_" + (dst === "/" ? "root" : dst));
    lines.push(`    ${sid} --> ${did}`);
  }
  lines.push("```");
  return lines;
}

function renderHierarchy(endpoints, splitThreshold) {
  const active = endpoints.filter((e) => e.test_status !== "Removed");
  const lines = ["# API Hierarchy", "", "Nested tree of parent and child endpoint paths.", ""];
  if (!active.length) {
    lines.push("```mermaid", "flowchart TD", '    root["/ (no active endpoints)"]', "```", "");
    return lines.join("\n");
  }
  const resources = [...new Set(active.map((e) => e.resource))].sort();
  const distinctPaths = new Set(active.map((e) => e.path));
  if (distinctPaths.size > splitThreshold && resources.length > 1) {
    lines.push(
      `> Large API detected (${distinctPaths.size} paths across ${resources.length} resources). Diagrams are split by top-level resource.`,
      "",
      "## Resource Overview",
      "",
      "```mermaid",
      "flowchart LR",
      '    p_root["/"]'
    );
    for (const res of resources) {
      const rid = sanitizeMermaidId("res_" + res);
      const cnt = active.filter((e) => e.resource === res).length;
      lines.push(`    ${rid}["${sanitizeMermaidLabel(res)} (${cnt})"]`, `    p_root --> ${rid}`);
    }
    lines.push("```", "");
    for (const res of resources) {
      lines.push(`## Resource: \`${res}\``, "", ...renderHierarchyBlock(active.filter((e) => e.resource === res)), "");
    }
  } else {
    lines.push(...renderHierarchyBlock(active), "");
  }
  return lines.join("\n");
}

function renderMapBlock(eps) {
  const lines = ["```mermaid", "flowchart LR", ...STATUS_CLASS_DEFS];
  const resources = [...new Set(eps.map((e) => e.resource))].sort();
  for (const res of resources) {
    const sgId = sanitizeMermaidId("sg_" + res);
    lines.push(`    subgraph ${sgId}["${sanitizeMermaidLabel(res)}"]`);
    for (const e of eps.filter((x) => x.resource === res)) {
      const nid = sanitizeMermaidId("ep_" + e.api_id);
      const label = sanitizeMermaidLabel(`${e.method} ${e.path} (${e.test_status})`);
      const cls = STATUS_CLASS_MAP[e.test_status] || "st_untested";
      lines.push(`        ${nid}["${label}"]:::${cls}`);
    }
    lines.push("    end");
  }
  lines.push("```");
  return lines;
}

function renderEndpointMap(endpoints, splitThreshold) {
  const lines = [
    "# API Endpoint Map",
    "",
    "Visual map of every endpoint colored by current test status.",
    "",
    "## Status Legend",
    "",
    "- **Green (`Passed`)** — All active test cases passed",
    "- **Amber (`Partial`)** — Some cases passed, remaining untested",
    "- **Red (`Failed`)** — One or more cases failed",
    "- **Orange (`Needs retest`)** — Endpoint changed since last test run",
    "- **Purple (`Blocked`)** — Dependency or environment blocked execution",
    "- **Gray (`Not tested`)** — Not yet executed",
    "- **Dashed (`Removed`)** — Endpoint disappeared from sources",
    "",
  ];
  if (!endpoints.length) {
    lines.push("```mermaid", "flowchart LR", '    empty["No endpoints discovered"]', "```", "");
    return lines.join("\n");
  }
  const resources = [...new Set(endpoints.map((e) => e.resource))].sort();
  if (endpoints.length > splitThreshold && resources.length > 1) {
    lines.push(`> Split across ${resources.length} top-level resources for readability (${endpoints.length} total endpoints).`, "");
    for (const res of resources) {
      lines.push(`## Resource: \`${res}\``, "", ...renderMapBlock(endpoints.filter((e) => e.resource === res)), "");
    }
  } else {
    lines.push(...renderMapBlock(endpoints), "");
  }
  return lines.join("\n");
}

function renderDependencies(endpoints, splitThreshold) {
  const active = endpoints.filter((e) => e.test_status !== "Removed");
  const byId = Object.fromEntries(active.map((e) => [e.api_id, e]));
  const { order, cycles } = topoSortEndpoints(active);

  const edges = [];
  for (const e of active) {
    for (const dep of e.depends_list) {
      if (byId[dep] && dep !== e.api_id) edges.push([dep, e.api_id, e.inferred_set.has(dep)]);
    }
  }

  const lines = [
    "# API Dependency Graph",
    "",
    "Execution order showing which endpoints depend on data or auth from earlier calls.",
    "Solid arrows (`-->`) denote explicit dependencies; dashed arrows (`-.->`) denote inferred dependencies.",
    "",
  ];
  if (!active.length) {
    lines.push("```mermaid", "flowchart LR", '    empty["No active endpoints"]', "```", "");
    return lines.join("\n");
  }

  function emitGraph(subEps, subEdges) {
    const block = ["```mermaid", "flowchart LR"];
    const involved = new Set(subEps.map((e) => e.api_id));
    for (const [s, d] of subEdges) {
      involved.add(s);
      involved.add(d);
    }
    for (const aid of [...involved].sort()) {
      if (byId[aid]) block.push(`    ${sanitizeMermaidId("dep_" + aid)}["${sanitizeMermaidLabel(aid)}"]`);
    }
    for (const [s, d, isInf] of subEdges) {
      const sid = sanitizeMermaidId("dep_" + s);
      const did = sanitizeMermaidId("dep_" + d);
      block.push(isInf ? `    ${sid} -. "inferred" .-> ${did}` : `    ${sid} -->|"requires"| ${did}`);
    }
    block.push("```");
    return block;
  }

  const resources = [...new Set(active.map((e) => e.resource))].sort();
  if (active.length > splitThreshold && resources.length > 1 && edges.length) {
    for (const res of resources) {
      const subEps = active.filter((e) => e.resource === res);
      const subIds = new Set(subEps.map((e) => e.api_id));
      const subEdges = edges.filter(([s, d]) => subIds.has(s) || subIds.has(d));
      lines.push(`## Resource: \`${res}\``, "", ...emitGraph(subEps, subEdges), "");
    }
  } else {
    lines.push(...emitGraph(active, edges), "");
  }

  if (!edges.length) lines.push("No inter-endpoint dependencies detected; endpoints can run independently.", "");
  if (cycles.length) {
    lines.push("## Detected Dependency Cycles", "");
    cycles.forEach((cyc) => lines.push(`- Cycle: ${cyc.map((x) => `\`${x}\``).join(" -> ")}`));
    lines.push("");
  }

  lines.push("## Topological Execution Order", "", "| Order | Endpoint | Depends On | Provenance |", "| ---: | --- | --- | --- |");
  order.forEach((aid, idx) => {
    const ep = byId[aid];
    const deps = ep.depends_list;
    const prov = deps.length ? deps.map((d) => (ep.inferred_set.has(d) ? "inferred" : "explicit")).join(", ") : "-";
    const depTxt = deps.length ? deps.map((d) => `\`${d}\``).join("; ") : "-";
    lines.push(`| ${idx + 1} | \`${aid}\` | ${depTxt} | ${prov} |`);
  });
  lines.push("");
  return lines.join("\n");
}

function renderCatalog(endpoints) {
  const lines = [
    "# API Catalog",
    "",
    "| API ID | Method | Path | Resource | Purpose | Access Level | Auth | Owner | Depends On | Source | Test Status | Mismatches |",
    "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
  ];
  for (const e of endpoints) {
    const depsTxt = e.depends_list.map((d) => (e.inferred_set.has(d) ? `${d} (inferred)` : d)).join("; ") || "-";
    const mm = e.mismatches.length ? e.mismatches.join("; ") : "-";
    const purpose = String(e.summary).replace(/\|/g, "\\|");
    const owner = String(e.owner).replace(/\|/g, "\\|") || "-";
    lines.push(
      `| \`${e.api_id}\` | ${e.method} | \`${e.path}\` | ${e.resource} | ${purpose} | ${e.access_level} | ${e.auth} | ${owner} | ${depsTxt} | \`${e.source}\` | ${e.test_status} | ${mm} |`
    );
  }
  lines.push("");
  return lines.join("\n");
}

function renderResources(endpoints, splitThreshold) {
  const active = endpoints.filter((e) => e.test_status !== "Removed");
  const lines = ["# API Resource Model", "", "Endpoints grouped by top-level resource and entity relationships.", ""];
  const byRes = {};
  for (const e of endpoints) {
    if (!byRes[e.resource]) byRes[e.resource] = [];
    byRes[e.resource].push(e);
  }
  const erEntity = (name) => {
    const ent = name.replace(/[^A-Za-z0-9_]/g, "_").toUpperCase();
    return ent && /^[A-Za-z]/.test(ent) ? ent : "RES_" + ent;
  };
  const resNames = Object.keys(byRes).sort();

  function emitEr(subsetNames) {
    const block = ["```mermaid", "erDiagram"];
    const declared = new Set();
    for (const rname of subsetNames) {
      const ent = erEntity(rname);
      declared.add(ent);
      const fields = ["string id"];
      const seenFields = new Set(["id"]);
      for (const ep of byRes[rname]) {
        if (ep.request_example && typeof ep.request_example === "object" && !Array.isArray(ep.request_example)) {
          for (const k of Object.keys(ep.request_example).slice(0, 6)) {
            const fk = k.replace(/[^A-Za-z0-9_]/g, "_");
            if (fk && !seenFields.has(fk)) {
              seenFields.add(fk);
              fields.push(`string ${fk}`);
            }
          }
        }
      }
      block.push(`    ${ent} {`);
      fields.slice(0, 8).forEach((f) => block.push(`        ${f}`));
      block.push("    }");
    }

    const relEdges = new Set();
    for (const ep of active) {
      const rname = ep.resource;
      if (!subsetNames.includes(rname)) continue;
      for (const dep of ep.depends_list) {
        const depEp = active.find((x) => x.api_id === dep);
        if (depEp && depEp.resource !== rname && subsetNames.includes(depEp.resource)) {
          relEdges.add(`${erEntity(depEp.resource)}:::${erEntity(rname)}:::enables`);
        }
      }
      const segs = ep.path
        .replace(/^\/+|\/+$/g, "")
        .split("/")
        .filter((s) => s && !s.startsWith("{") && !["api", "v1", "v2", "v3"].includes(s.toLowerCase()));
      if (segs.length >= 2 && segs[0].toLowerCase() === rname) {
        const subEnt = erEntity(segs[1]);
        if (subEnt !== erEntity(rname)) {
          if (!declared.has(subEnt)) {
            declared.add(subEnt);
            block.push(`    ${subEnt} {\n        string id\n    }`);
          }
          relEdges.add(`${erEntity(rname)}:::${subEnt}:::has`);
        }
      }
    }
    for (const item of [...relEdges].sort()) {
      const [srcE, dstE, label] = item.split(":::");
      block.push(`    ${srcE} ||--o{ ${dstE} : "${label}"`);
    }
    block.push("```");
    return block;
  }

  if (resNames.length) {
    if (resNames.length > Math.max(10, Math.floor(splitThreshold / 2))) {
      for (let i = 0; i < resNames.length; i += 8) {
        lines.push(`## Resource Model Group ${Math.floor(i / 8) + 1}`, "", ...emitEr(resNames.slice(i, i + 8)), "");
      }
    } else {
      lines.push("## Resource Relationship Diagram", "", ...emitEr(resNames), "");
    }
  } else {
    lines.push("```mermaid", "erDiagram", "    EMPTY {\n        string note\n    }", "```", "");
  }

  for (const rname of resNames) {
    lines.push(`## Resource: \`${rname}\``, "", "| API ID | Depth | Parent Path | Access Level | Auth | Test Status | Source |", "| --- | ---: | --- | --- | --- | --- | --- |");
    for (const e of byRes[rname]) {
      lines.push(`| \`${e.api_id}\` | ${e.depth} | \`${e.parent_path}\` | ${e.access_level} | ${e.auth} | ${e.test_status} | \`${e.source}\` |`);
    }
    lines.push("");
  }
  return lines.join("\n");
}

function renderReference(endpoints) {
  const lines = ["# API Documentation Reference", "", "Detailed endpoint documentation, parameters, payloads, responses, and test tracking.", ""];
  const byRes = {};
  for (const e of endpoints) {
    if (!byRes[e.resource]) byRes[e.resource] = [];
    byRes[e.resource].push(e);
  }
  for (const rname of Object.keys(byRes).sort()) {
    lines.push(`## ${rname}`, "");
    for (const e of byRes[rname]) {
      lines.push(
        `### \`${e.api_id}\``,
        "",
        `- **Purpose:** ${e.summary}`,
        `- **Access Level:** ${e.access_level}`,
        `- **Auth:** \`${e.auth}\``,
        `- **Status:** \`${e.test_status}\``,
        `- **Source:** \`${e.source}\``
      );
      if (e.depends_list.length) {
        lines.push(`- **Depends On:** ${e.depends_list.map((d) => (e.inferred_set.has(d) ? `\`${d}\` (inferred)` : `\`${d}\``)).join(", ")}`);
      }
      if (e.mismatches.length) lines.push(`- **Source Mismatch:** ${e.mismatches.join("; ")}`);
      lines.push("");

      if (e.params.length) {
        lines.push("**Parameters**", "", "| Name | Location | Required | Type |", "| --- | --- | --- | --- |");
        for (const p of e.params) lines.push(`| \`${p.name || ""}\` | ${p.in || ""} | ${Boolean(p.required)} | ${p.type || "string"} |`);
        lines.push("");
      }
      if (e.request_example !== null && e.request_example !== undefined) {
        lines.push("**Request Example**", "", "```json", JSON.stringify(redactObj(e.request_example), null, 2), "```", "");
      }
      const respPayload = e.response_example !== null && e.response_example !== undefined ? e.response_example : Number(e.expected_code) < 300 ? { status: "ok" } : {};
      lines.push(`**Response Example (\`${e.expected_code}\`)**`, "", "```json", JSON.stringify(redactObj(respPayload), null, 2), "```", "");

      const errCodes = [...(e.error_codes || [])];
      if (e.has_input && !errCodes.includes("400") && !errCodes.includes("422")) errCodes.push("400 Bad Request");
      if (["token", "role"].includes(e.auth) && !errCodes.includes("401")) errCodes.push("401 Unauthorized");
      if (errCodes.length) lines.push(`**Error Codes:** ${errCodes.join(", ")}`, "");

      if (e.cases.length) {
        lines.push("**Tracked Test Cases**", "", "| Case ID | Type | Expected | Actual | Status | Last Tested |", "| --- | --- | --- | --- | --- | --- |");
        for (const c of e.cases) {
          lines.push(`| ${c.case_id} | ${c.case_type} | ${c.expected_code} | ${c.actual_code || "-"} | ${c.test_status} | ${c.last_tested || "-"} |`);
        }
        lines.push("");
      }
    }
  }
  return lines.join("\n");
}

export function renderAll(outDir, splitThreshold = 18) {
  const epRows = readCsvRows(path.join(outDir, "endpoints.csv"));
  const caseRows = readCsvRows(path.join(outDir, "test-cases.csv"));
  let inventory = {};
  const invPath = path.join(outDir, "inventory.json");
  if (fs.existsSync(invPath)) {
    try {
      inventory = JSON.parse(fs.readFileSync(invPath, "utf8"));
    } catch {
      inventory = {};
    }
  }
  const { enriched } = mergeContext(epRows, caseRows, inventory);
  const outputs = {
    "README.md": renderReadme(enriched, caseRows, inventory),
    "hierarchy.md": renderHierarchy(enriched, splitThreshold),
    "endpoint-map.md": renderEndpointMap(enriched, splitThreshold),
    "dependencies.md": renderDependencies(enriched, splitThreshold),
    "catalog.md": renderCatalog(enriched),
    "resources.md": renderResources(enriched, splitThreshold),
    "reference.md": renderReference(enriched),
  };

  fs.mkdirSync(outDir, { recursive: true });
  const mermaidErrors = {};
  for (const [fname, content] of Object.entries(outputs)) {
    fs.writeFileSync(path.join(outDir, fname), content, "utf8");
    const errs = validateMermaidBlocks(content);
    if (errs.length) mermaidErrors[fname] = errs;
  }
  if (Object.keys(mermaidErrors).length) {
    throw new Error(`Mermaid validation failed: ${JSON.stringify(mermaidErrors)}`);
  }
  return { files_written: Object.keys(outputs), endpoint_count: enriched.length };
}
