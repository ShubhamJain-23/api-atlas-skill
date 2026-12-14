# Agent Instructions: Install `api-atlas` Skill

> Provide this file to an AI coding agent (Claude Code, Antigravity, Cursor, Windsurf, Codex CLI) to install and verify `api-atlas` via `npm`, `pip`, or direct skill copy.

## Option 1 — Install via `npm`

```bash
npm install -g api-atlas-skill
api-atlas install --agent all
```

## Option 2 — Install via `pip`

```bash
pip install api-atlas-skill
api-atlas install --agent all
```

## Option 3 — Install Directly from Source Directory

| Agent | Global Skill Path | Project-Local Path |
| --- | --- | --- |
| **Claude Code** | `~/.claude/skills/api-atlas` | `.claude/skills/api-atlas` |
| **Antigravity** | `~/.gemini/antigravity/skills/api-atlas` | `.gemini/antigravity/skills/api-atlas` |
| **Agents Standard** | `~/.agents/skills/api-atlas` | `.agents/skills/api-atlas` |
| **Cursor** | `~/.cursor/skills/api-atlas` | `.cursor/skills/api-atlas` |
| **Windsurf** | `~/.codeium/windsurf/skills/api-atlas` | `.windsurf/windsurf/skills/api-atlas` |
| **Codex CLI** | `~/.codex/skills/api-atlas` | `.codex/skills/api-atlas` |

Copy `skills/api-atlas/` to the target agent directory above, or run from this repo:

```bash
node bin/api-atlas.js install
# or
python -m api_atlas.cli install
```

## Verify Installation

```bash
api-atlas --version
api-atlas path
python evals/run_evals.py
```

Starter prompt inside any codebase:
> *"Use `api-atlas` to list all APIs in this project, generate the Markdown/Mermaid views, and check which endpoints are still untested."*
