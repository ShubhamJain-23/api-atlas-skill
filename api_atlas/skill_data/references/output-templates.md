# Output Templates & CSV Specification

All generated outputs live in `<project>/api-atlas/`:

| File | Concept | Purpose |
| --- | --- | --- |
| `README.md` | Summary | Coverage totals, access level breakdown, pass rates, failures, retests, source mismatches, links |
| `hierarchy.md` | API Hierarchy | Mermaid `flowchart TD` parent-child path tree |
| `endpoint-map.md` | API Endpoint Map | Mermaid `flowchart LR` colored by `test_status` |
| `dependencies.md` | API Dependency Graph | Mermaid dependency graph (`requires` vs `inferred`) + topological order |
| `catalog.md` | API Catalog | Table of every endpoint with purpose, access level, auth, owner, source, status |
| `resources.md` | API Resource Model | Mermaid `erDiagram` + grouped resource tables with access level |
| `reference.md` | API Documentation | Parameters, request/response examples, errors, access level, auth, tracked cases |
| `endpoints.csv` | Endpoint Tracker | One row per method + normalized path |
| `test-cases.csv` | Test Case Tracker | One row per test case linked by `api_id` |

## `endpoints.csv` Columns

`api_id,resource,parent_path,depth,method,path,auth,depends_on,source,test_status,last_tested,notes`

- `api_id`: `<METHOD> <normalized_path>` (e.g. `GET /users/{id}`).
- `resource`: Top-level domain resource (skipping boilerplate `/api` or `/v1` prefixes when followed by a resource).
- `parent_path`: Path one segment above (`/` for depth 1, `/users` for `/users/{id}`).
- `depth`: Segment depth starting at `1`.
- `auth`: `none`, `token`, `role`, or `unknown`.
- `depends_on`: Semicolon-separated `api_id` prerequisites (`POST /auth/login; POST /users`).

## `test-cases.csv` Columns

`case_id,api_id,case_type,expected_code,actual_code,test_status,last_tested,notes`

- Default generated cases per endpoint:
  - `success` (always)
  - `invalid input` (when endpoint accepts body, query, or path parameters)
  - `unauthorized` (when `auth` is `token` or `role`)
- Valid `test_status` values: `Not tested`, `Passed`, `Failed`, `Blocked`, `Needs retest`, `Removed`.

## Overall Endpoint `test_status` Precedence

Apply the first matching rule:
1. `Removed` — endpoint no longer exists in discovery.
2. `Failed`, `Needs retest`, or `Blocked` — any active case has that status (checked in this order).
3. `Passed` — all active cases are `Passed`.
4. `Partial` — at least one case is `Passed` and all remaining cases are `Not tested`.
5. `Not tested` — no active case has run.
