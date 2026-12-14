# API Atlas (`api-atlas` v1.0.0)

Discover every REST API endpoint in a codebase, render Markdown & Mermaid architecture views, and track or execute API tests in CSV without losing test history.

Installable as **both** an AI coding agent skill (`Claude Code`, `Antigravity`, `Cursor`, `Windsurf`, `Codex CLI`) and a standalone CLI via **`npm`** or **`pip`**.

---

## Installation

### Option 1 — Install via `npm` (Node.js 18+, zero external dependencies)

```bash
# Global install from npm or local folder
npm install -g api-atlas-skill
# or from a local checkout:
npm install -g ./api-atlas-skill

# Install the skill into your coding agent (auto-detects installed agents, or choose explicitly)
api-atlas install --agent claude
api-atlas install --agent antigravity
api-atlas install --agent all
api-atlas install --local --agent agents   # project-local .agents/skills/api-atlas

# Or run one-off without installing globally
npx api-atlas-skill install --agent claude
```

### Option 2 — Install via `pip` (Python 3.9+, zero external dependencies)

```bash
# Install from PyPI or local folder
pip install api-atlas-skill
# or from a local checkout:
pip install ./api-atlas-skill
# or with pipx:
pipx install ./api-atlas-skill

# Install the skill into your coding agent
api-atlas install --agent claude
api-atlas install --agent antigravity
api-atlas install --agent all
```

### Option 3 — Manual / `.skill` Archive

- Copy `skills/api-atlas/` directly into `~/.claude/skills/api-atlas`, `~/.gemini/antigravity/skills/api-atlas`, `.agents/skills/api-atlas`, `~/.cursor/skills/api-atlas`, or `~/.codex/skills/api-atlas`.
- Or upload [`api-atlas.skill`](./api-atlas.skill) in `claude.ai` → **Settings → Capabilities / Skills**.
- See [`INSTALL_FOR_AGENTS.md`](./INSTALL_FOR_AGENTS.md) for agent-automated setup instructions.

---

## CLI Quick Reference

Both the `npm` and `pip` installations provide the identical `api-atlas` CLI:

```bash
# 1. Discover + merge CSV history + render all Markdown/Mermaid views
api-atlas sync .

# 2. Check coverage summary and untested/failing endpoints
api-atlas status .

# 3. Run live tests against a local API in dependency order
api-atlas test . --base-url http://localhost:3000 --prefix /users

# 4. Run only untested/changed endpoints with auth token from env var
api-atlas test . --base-url http://localhost:3000 --untested --token-env API_TOKEN

# 5. Record a manual test result from Postman/curl
api-atlas update-case . --case-id TC-004 --status Passed --actual-code 401 --notes "Verified manually"

# 6. Export runnable scripts when live network access is unavailable
api-atlas export . --format bash
api-atlas export . --format pytest
api-atlas export . --format node
```

---

## Generated Files (`api-atlas/`)

| File | Concept | Contents |
| --- | --- | --- |
| `README.md` | Summary | Coverage totals, failures, retests, source mismatches, and links |
| `hierarchy.md` | API Hierarchy | Mermaid tree of parent and child paths (split by resource when large) |
| `endpoint-map.md` | API Endpoint Map | Mermaid map of methods and paths colored by `test_status` |
| `dependencies.md` | API Dependency Graph | Mermaid dependency graph distinguishing `requires` vs `inferred` edges |
| `catalog.md` | API Catalog | Table of every endpoint with purpose, auth, owner, source, and status |
| `resources.md` | API Resource Model | Endpoints grouped by resource with Mermaid `erDiagram` |
| `reference.md` | API Documentation | Parameters, request/response examples, errors, auth, and test cases |
| `endpoints.csv` | Endpoint Tracker | Nested endpoint inventory with overall status |
| `test-cases.csv` | Test Case Tracker | Per-case test execution results |

---

## Safety & Secret Hygiene

- Credentials come only from environment variables (`--token-env`, `--api-key-env`, `--user-env`, `--pass-env`) and are never written to output files.
- Live runs require `--base-url` and block production calls unless `--allow-production` is explicitly confirmed, and block mutating calls (`POST`, `PUT`, `PATCH`, `DELETE`) on staging/shared URLs unless `--confirm-mutating` is confirmed.
- `.env` and key files (`.pem`, `.key`, `credentials.json`) are never read, and token patterns are automatically redacted.

---

## Verification & Automated Tests

```bash
python evals/run_evals.py
```
