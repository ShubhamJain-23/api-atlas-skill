import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export const AGENT_TARGETS = {
  claude: [".claude/skills/api-atlas", ".claude/skills/api-atlas"],
  antigravity: [".gemini/antigravity/skills/api-atlas", ".gemini/skills/api-atlas"],
  agents: [".agents/skills/api-atlas", ".agents/skills/api-atlas"],
  cursor: [".cursor/skills/api-atlas", ".cursor/skills/api-atlas"],
  windsurf: [".codeium/windsurf/skills/api-atlas", ".windsurf/skills/api-atlas"],
  codex: [".codex/skills/api-atlas", ".codex/skills/api-atlas"],
};

const AGENT_ROOT_MARKERS = {
  claude: ".claude",
  antigravity: ".gemini/antigravity",
  agents: ".agents",
  cursor: ".cursor",
  windsurf: ".codeium/windsurf",
  codex: ".codex",
};

export function getBundledSkillDir() {
  const skillDir = path.resolve(__dirname, "..", "skills", "api-atlas");
  if (!fs.existsSync(path.join(skillDir, "SKILL.md"))) {
    throw new Error(`Could not locate bundled api-atlas skill directory at ${skillDir}`);
  }
  return skillDir;
}

export function resolveTargets({ agents = null, local = false, dest = "", homeDir = null, cwdDir = null } = {}) {
  const base = local ? cwdDir || process.cwd() : homeDir || os.homedir();
  if (dest) {
    const resolved = dest.startsWith("~") ? path.join(os.homedir(), dest.slice(1)) : path.resolve(dest);
    return [["custom", resolved]];
  }

  let selected = [];
  if (!agents || !agents.length) {
    for (const [key, marker] of Object.entries(AGENT_ROOT_MARKERS)) {
      let checkMarker = local && key === "windsurf" ? ".windsurf" : marker;
      if (local && key === "antigravity") checkMarker = ".gemini";
      if (fs.existsSync(path.join(base, checkMarker))) {
        selected.push(key);
      }
    }
    if (!selected.length) selected = local ? ["agents"] : ["claude", "agents"];
  } else if (agents.some((a) => a.toLowerCase() === "all")) {
    selected = Object.keys(AGENT_TARGETS);
  } else {
    for (const raw of agents) {
      for (const part of raw.split(",")) {
        const name = part.trim().toLowerCase();
        if (!name) continue;
        if (!AGENT_TARGETS[name]) {
          throw new Error(`Unknown agent '${name}'. Supported: ${Object.keys(AGENT_TARGETS).join(", ")}, all`);
        }
        if (!selected.includes(name)) selected.push(name);
      }
    }
  }

  return selected.map((name) => {
    const [gRel, lRel] = AGENT_TARGETS[name];
    return [name, path.resolve(base, local ? lRel : gRel)];
  });
}

function copyFiltered(src, dst) {
  fs.mkdirSync(dst, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    if (entry.name === "__pycache__" || entry.name.endsWith(".pyc")) continue;
    const sPath = path.join(src, entry.name);
    const dPath = path.join(dst, entry.name);
    if (entry.isDirectory()) copyFiltered(sPath, dPath);
    else fs.copyFileSync(sPath, dPath);
  }
}

export function installSkill(opts = {}) {
  const src = getBundledSkillDir();
  const targets = resolveTargets(opts);
  if (!opts.dryRun) {
    for (const [, target] of targets) {
      fs.mkdirSync(path.dirname(target), { recursive: true });
      if (fs.existsSync(target)) fs.rmSync(target, { recursive: true, force: true });
      copyFiltered(src, target);
    }
  }
  return targets;
}

export function uninstallSkill(opts = {}) {
  const targets = resolveTargets(opts);
  return targets.map(([name, target]) => {
    if (fs.existsSync(target)) {
      fs.rmSync(target, { recursive: true, force: true });
      return [name, target, true];
    }
    return [name, target, false];
  });
}
