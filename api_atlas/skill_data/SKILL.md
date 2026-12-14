---
name: api-atlas
version: 1.0.0
description: Discover every REST API endpoint in a project (code routes, OpenAPI/Swagger, Postman, HAR, access logs), generate Markdown and Mermaid docs, and track or run tests in CSV while preserving history. Use when asked to list all APIs, find untested endpoints, update API docs without losing test status, test endpoints by resource or prefix, or export API test scripts.
---

# API Atlas

Inventory every REST-over-HTTP endpoint in a codebase, produce consistent Markdown and Mermaid views in `api-atlas/`, and track or run tests in CSV without losing history.

## Core Invariants

1. **Source trust order:** Code routes > OpenAPI/Swagger > Postman collections > HAR files / access logs. Flag disagreements (such as `in code but not in spec`) instead of dropping endpoints.
2. **Preserve test history:** Never overwrite `test_status`, `last_tested`, `notes`, manual `depends_on`, or custom cases in `api-atlas/endpoints.csv` or `api-atlas/test-cases.csv` when routes are added or line numbers shift.
3. **Label inferred work:** Any dependency or description inferred from heuristics or code context (not explicitly declared) must stay labeled `inferred` in `dependencies.md` and `reference.md`.
4. **Protect secrets:** Read tokens and passwords strictly from environment variables. Never write secret values to `api-atlas/` files or logs.
5. **Confirm risky targets:** Ask the user before calling any production URL, and before any `POST`/`PUT`/`PATCH`/`DELETE` call on a shared or staging environment.
6. **Honest test results:** Mark a test case `Passed` only after a real HTTP request returns its expected status and valid shape (or after the user reports an external run via `update-case`).

## Command Runner

Resolve `<skill_dir>` to the folder containing this `SKILL.md`. Prefer the installed `api-atlas` CLI if on `PATH`; otherwise run the bundled Python scripts (`python3 "<skill_dir>/scripts/<script>.py"`):

| Action | Installed CLI | Bundled Script |
| --- | --- | --- |
| Full sync (discover + merge + render) | `api-atlas sync "<project>"` | Run `discover.py` -> `merge_csv.py` -> `render.py` |
| Discover endpoints | `api-atlas discover "<project>"` | `scripts/discover.py "<project>"` |
| Merge CSV trackers | `api-atlas merge "<project>"` | `scripts/merge_csv.py "<project>"` |
| Render Markdown + Mermaid | `api-atlas render "<project>"` | `scripts/render.py "<project>"` |
| Run live tests | `api-atlas test "<project>" --base-url <url> ...` | `scripts/run_tests.py "<project>" --base-url <url> ...` |
| Update manual test case | `api-atlas update-case "<project>" --case-id TC-001 --status Passed` | `scripts/run_tests.py "<project>" --case-id TC-001 --set-status Passed` |
| Export runnable script | `api-atlas export "<project>" --format bash\|pytest\|node` | `scripts/export_tests.py "<project>" --format bash\|pytest\|node` |

## Reference Map (Load On Demand)

- `references/framework-patterns.md` — Supported route patterns, normalization rules, and manual inspection cues when dynamic/metaprogrammed routers exist.
- `references/output-templates.md` — Exact CSV columns, 5-step status precedence rule, and required contents of all 9 files in `api-atlas/`.
- `references/testing-and-safety.md` — Environment classification, safety gates, dependency-ordered execution, manual status updates, and script export.
- `references/mermaid-rules.md` — Syntax rules and resource-splitting rules so every Mermaid diagram renders cleanly.

## Workflow

1. **Discover (`discover.py`):** Scan `<project>` across code, OpenAPI/Swagger, Postman, HAR, and access logs into `api-atlas/inventory.json`. If dynamic route tables or custom wrappers exist, inspect those source files directly to confirm no routes were missed.
2. **Normalize & Merge (`merge_csv.py`):** Normalize paths (`/users/:id` and `/users/{id}` merge to one row), preserve earlier test history, mark changed endpoints `Needs retest`, mark disappeared endpoints `Removed`, and generate missing default cases (`success`, `invalid input`, `unauthorized`).
3. **Enrich & Infer:** Review `api-atlas/inventory.json` and `api-atlas/endpoints.csv` against actual handlers to refine endpoint `summary`, `owner`, `request_example`, and missing `depends_on` edges (clearly marking inferred dependencies as `inferred`). Re-run `merge` only if CSV columns changed, keeping existing statuses intact.
4. **Render (`render.py`):** Generate all 7 Markdown/Mermaid views (`README.md`, `hierarchy.md`, `endpoint-map.md`, `dependencies.md`, `catalog.md`, `resources.md`, `reference.md`) inside `api-atlas/` and verify zero Mermaid validation errors.
5. **Test or Export (`run_tests.py` / `export_tests.py`):**
   - If the user asked for live testing (by endpoint, resource, prefix, or `--untested`), confirm `--base-url`, check environment safety gates, supply auth strictly via `--token-env` / `--api-key-env` / `--user-env` / `--pass-env`, and run tests in topological dependency order.
   - If the target API is unreachable from this environment, export runnable tests (`bash`, `pytest`, or `node`) for the user instead of fabricating results.
   - For tests run externally, record results with `update-case`.
6. **Report:** Summarize total endpoints, coverage breakdown, failures/blocked items, endpoints marked `Needs retest` or `Removed`, source mismatches, and links to the updated `api-atlas/` files.

## Completion Criteria

Before finishing, verify:
- Every discovered REST endpoint appears exactly once in `api-atlas/endpoints.csv`, `api-atlas/catalog.md`, and `api-atlas/reference.md`.
- All 9 files (`README.md`, `hierarchy.md`, `endpoint-map.md`, `dependencies.md`, `catalog.md`, `resources.md`, `reference.md`, `endpoints.csv`, `test-cases.csv`) exist in `api-atlas/`.
- All Mermaid fences validate without syntax errors and large diagrams are split by top-level resource.
- Prior test results, dates, and manual notes survived regeneration.
- Zero secret values appear in any output file.
