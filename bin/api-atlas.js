#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { readCsvRows } from "../lib/common.js";
import { discoverProject } from "../lib/discover.js";
import { exportScripts } from "../lib/export_tests.js";
import { getBundledSkillDir, installSkill, uninstallSkill } from "../lib/installer.js";
import { mergeInventory } from "../lib/merge_csv.js";
import { renderAll } from "../lib/render.js";
import { runSuite, updateCaseStatus } from "../lib/run_tests.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function readVersion() {
  try {
    const pkg = JSON.parse(fs.readFileSync(path.resolve(__dirname, "..", "package.json"), "utf8"));
    return pkg.version || "1.0.0";
  } catch {
    return "1.0.0";
  }
}

function parseFlags(args, multiFlags = new Set(["--agent", "--var"]), boolFlags = new Set()) {
  const pos = [];
  const opts = {};
  for (let i = 0; i < args.length; i += 1) {
    const a = args[i];
    if (a.startsWith("--")) {
      const eq = a.indexOf("=");
      if (eq !== -1) {
        const k = a.slice(0, eq);
        const v = a.slice(eq + 1);
        if (multiFlags.has(k)) {
          if (!opts[k]) opts[k] = [];
          opts[k].push(v);
        } else opts[k] = v;
      } else if (boolFlags.has(a)) {
        opts[a] = true;
      } else if (i + 1 < args.length && !args[i + 1].startsWith("--")) {
        const v = args[i + 1];
        i += 1;
        if (multiFlags.has(a)) {
          if (!opts[a]) opts[a] = [];
          opts[a].push(v);
        } else opts[a] = v;
      } else {
        opts[a] = true;
      }
    } else {
      pos.push(a);
    }
  }
  return { pos, opts };
}

function cmdStatus(outDir) {
  const epCsv = path.join(outDir, "endpoints.csv");
  const tcCsv = path.join(outDir, "test-cases.csv");
  if (!fs.existsSync(epCsv)) {
    console.error(`No api-atlas inventory found in ${outDir}. Run \`api-atlas sync\` first.`);
    return 1;
  }
  const eps = readCsvRows(epCsv);
  const cases = readCsvRows(tcCsv);
  const counts = {};
  for (const e of eps) {
    const st = e.test_status || "Not tested";
    counts[st] = (counts[st] || 0) + 1;
  }
  console.log(`API Atlas status (${outDir}): ${eps.length} endpoints, ${cases.length} test cases`);
  for (const st of ["Passed", "Partial", "Failed", "Needs retest", "Blocked", "Not tested", "Removed"]) {
    if (counts[st]) console.log(`  ${st}: ${counts[st]}`);
  }
  const attn = eps.filter((e) => ["Not tested", "Needs retest", "Failed", "Blocked"].includes(e.test_status)).map((e) => e.api_id);
  if (attn.length) {
    console.log("Attention endpoints:");
    attn.slice(0, 25).forEach((aid) => console.log(`  - ${aid}`));
  }
  return 0;
}

async function main() {
  const argv = process.argv.slice(2);
  if (!argv.length || argv[0] === "-h" || argv[0] === "--help") {
    console.log(
      `api-atlas v${readVersion()}\n\n` +
        "Commands:\n" +
        "  install       Install the api-atlas skill into coding agents (Claude, Antigravity, Cursor, Windsurf, Codex)\n" +
        "  uninstall     Remove the installed api-atlas skill\n" +
        "  path          Print path to the bundled api-atlas skill directory\n" +
        "  sync          Run discover + merge + render in one pass\n" +
        "  discover      Scan code, OpenAPI, Postman, HAR, and access logs into inventory.json\n" +
        "  merge         Merge discovered endpoints into endpoints.csv and test-cases.csv\n" +
        "  render        Generate Markdown and Mermaid documentation views\n" +
        "  test          Execute live HTTP tests in dependency order with safety gates\n" +
        "  update-case   Manually update a test case status (e.g. from external runs)\n" +
        "  export        Export runnable test scripts (bash, pytest, node)\n" +
        "  status        Print coverage summary and untested/failing endpoints\n"
    );
    return 0;
  }

  if (argv[0] === "-v" || argv[0] === "--version") {
    console.log(`api-atlas ${readVersion()}`);
    return 0;
  }

  const [cmd, ...rest] = argv;

  if (cmd === "path") {
    console.log(getBundledSkillDir());
    return 0;
  }

  if (cmd === "install") {
    const { opts } = parseFlags(rest, new Set(["--agent"]), new Set(["--local", "--global", "--dry-run"]));
    const targets = installSkill({
      agents: opts["--agent"] || null,
      local: Boolean(opts["--local"]),
      dest: opts["--dest"] || "",
      dryRun: Boolean(opts["--dry-run"]),
    });
    const verb = opts["--dry-run"] ? "Would install" : "Installed";
    targets.forEach(([name, target]) => console.log(`${verb} api-atlas skill (${name}) -> ${target}`));
    return 0;
  }

  if (cmd === "uninstall") {
    const { opts } = parseFlags(rest, new Set(["--agent"]), new Set(["--local"]));
    const res = uninstallSkill({
      agents: opts["--agent"] || null,
      local: Boolean(opts["--local"]),
      dest: opts["--dest"] || "",
    });
    res.forEach(([name, target, removed]) => console.log(`${removed ? "Removed" : "Not found"} (${name}): ${target}`));
    return 0;
  }

  if (cmd === "discover") {
    const { pos, opts } = parseFlags(rest);
    const proj = path.resolve(pos[0] || ".");
    if (!fs.existsSync(proj)) {
      console.error(`Error: project directory not found: ${proj}`);
      return 1;
    }
    const inv = discoverProject(proj);
    const outPath = opts["--out"] ? path.resolve(opts["--out"]) : path.join(proj, "api-atlas", "inventory.json");
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, JSON.stringify(inv, null, 2) + "\n", "utf8");
    console.log(`Discovered ${inv.endpoint_count} endpoints (${inv.mismatch_count} mismatches) -> ${outPath}`);
    return 0;
  }

  if (cmd === "merge") {
    const { pos, opts } = parseFlags(rest);
    const proj = path.resolve(pos[0] || ".");
    const outDir = opts["--out-dir"] ? path.resolve(opts["--out-dir"]) : path.join(proj, "api-atlas");
    fs.mkdirSync(outDir, { recursive: true });
    let inv;
    if (opts["--inventory"]) inv = JSON.parse(fs.readFileSync(path.resolve(opts["--inventory"]), "utf8"));
    else if (fs.existsSync(path.join(outDir, "inventory.json"))) inv = JSON.parse(fs.readFileSync(path.join(outDir, "inventory.json"), "utf8"));
    else {
      inv = discoverProject(proj);
      fs.writeFileSync(path.join(outDir, "inventory.json"), JSON.stringify(inv, null, 2) + "\n", "utf8");
    }
    const sum = mergeInventory(inv, outDir);
    console.log(`Merged ${sum.total_endpoints} endpoints and ${sum.total_cases} test cases (+${sum.added} added, ~${sum.changed} changed, -${sum.removed} removed)`);
    return 0;
  }

  if (cmd === "render") {
    const { pos, opts } = parseFlags(rest);
    const proj = path.resolve(pos[0] || ".");
    const outDir = opts["--out-dir"] ? path.resolve(opts["--out-dir"]) : path.join(proj, "api-atlas");
    const split = opts["--split-threshold"] ? Number.parseInt(opts["--split-threshold"], 10) : 18;
    const res = renderAll(outDir, split);
    console.log(`Rendered ${res.files_written.length} views for ${res.endpoint_count} endpoints -> ${outDir}`);
    return 0;
  }

  if (cmd === "sync") {
    const { pos, opts } = parseFlags(rest);
    const proj = path.resolve(pos[0] || ".");
    const outDir = opts["--out-dir"] ? path.resolve(opts["--out-dir"]) : path.join(proj, "api-atlas");
    const split = opts["--split-threshold"] ? Number.parseInt(opts["--split-threshold"], 10) : 18;
    fs.mkdirSync(outDir, { recursive: true });
    const inv = discoverProject(proj);
    fs.writeFileSync(path.join(outDir, "inventory.json"), JSON.stringify(inv, null, 2) + "\n", "utf8");
    const msum = mergeInventory(inv, outDir);
    const rsum = renderAll(outDir, split);
    console.log(
      `Synced ${msum.total_endpoints} endpoints (+${msum.added} added, ~${msum.changed} changed, -${msum.removed} removed) and rendered ${rsum.files_written.length} views -> ${outDir}`
    );
    return 0;
  }

  if (cmd === "test" || cmd === "update-case") {
    const bools = new Set(["--untested", "--all", "--allow-production", "--confirm-mutating", "--read-only", "--no-render"]);
    const { pos, opts } = parseFlags(rest, new Set(["--var"]), bools);
    const proj = path.resolve(pos[0] || ".");
    const outDir = opts["--out-dir"] ? path.resolve(opts["--out-dir"]) : path.join(proj, "api-atlas");
    const setStatus = opts["--set-status"] || opts["--status"];

    try {
      if (setStatus) {
        const res = updateCaseStatus({
          outDir,
          status: setStatus,
          caseId: opts["--case-id"] || "",
          apiId: opts["--endpoint"] || "",
          caseType: opts["--case-type"] || "",
          actualCode: opts["--actual-code"] || "",
          dateStr: opts["--date"] || "",
          notes: opts["--notes"] || "",
          doRender: !opts["--no-render"],
        });
        console.log(`Updated ${res.updated_cases.join(", ")} -> ${res.status}`);
        return 0;
      }

      const extraVars = {};
      for (const item of opts["--var"] || []) {
        const idx = item.indexOf("=");
        if (idx !== -1) extraVars[item.slice(0, idx).trim()] = item.slice(idx + 1).trim();
      }
      const res = await runSuite({
        outDir,
        baseUrl: opts["--base-url"] || "",
        endpointFilter: opts["--endpoint"] || "",
        resourceFilter: opts["--resource"] || "",
        prefixFilter: opts["--prefix"] || "",
        untestedOnly: Boolean(opts["--untested"]),
        runAll: Boolean(opts["--all"]),
        caseIdFilter: opts["--case-id"] || "",
        envOverride: opts["--env"] || null,
        allowProduction: Boolean(opts["--allow-production"]),
        confirmMutating: Boolean(opts["--confirm-mutating"]),
        readOnly: Boolean(opts["--read-only"]),
        tokenEnv: opts["--token-env"] || "",
        apiKeyEnv: opts["--api-key-env"] || "",
        apiKeyHeader: opts["--api-key-header"] || "X-API-Key",
        userEnv: opts["--user-env"] || "",
        passEnv: opts["--pass-env"] || "",
        extraVars,
        timeout: opts["--timeout"] ? Number.parseFloat(opts["--timeout"]) : 10,
        doRender: !opts["--no-render"],
      });
      console.log(`Executed ${res.executed} cases: ${res.passed} Passed, ${res.failed} Failed, ${res.blocked} Blocked`);
      return res.failed > 0 ? 1 : 0;
    } catch (err) {
      console.error(`Error: ${err.message || err}`);
      return 2;
    }
  }

  if (cmd === "export") {
    const { pos, opts } = parseFlags(rest);
    const proj = path.resolve(pos[0] || ".");
    const outDir = opts["--out-dir"] ? path.resolve(opts["--out-dir"]) : path.join(proj, "api-atlas");
    const fmt = opts["--format"] || "bash";
    const dest = exportScripts(outDir, fmt, opts["--out"] || "", opts["--resource"] || "", opts["--prefix"] || "");
    console.log(`Exported runnable ${fmt} test script -> ${dest}`);
    return 0;
  }

  if (cmd === "status") {
    const { pos, opts } = parseFlags(rest);
    const proj = path.resolve(pos[0] || ".");
    const outDir = opts["--out-dir"] ? path.resolve(opts["--out-dir"]) : path.join(proj, "api-atlas");
    return cmdStatus(outDir);
  }

  console.error(`Unknown command: ${cmd}. Run \`api-atlas --help\`.`);
  return 2;
}

main().then(
  (code) => {
    process.exitCode = code;
  },
  (err) => {
    console.error(err);
    process.exitCode = 1;
  }
);
