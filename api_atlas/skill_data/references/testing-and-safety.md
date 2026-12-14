# Testing & Safety Rules

## Environment Safety Gates

Target environments are classified from `--base-url` (or explicit `--env`):
- **Local (`localhost`, `127.0.0.1`, `0.0.0.0`, `::1`, `*.local`):** Safe for full test runs.
- **Staging / Shared (`staging`, `stage`, `sandbox`, `dev`, `qa`, `test`):** Safe for read-only calls (`GET`, `HEAD`, `OPTIONS`). Before executing `POST`, `PUT`, `PATCH`, or `DELETE`, ask the user for confirmation and pass `--confirm-mutating` (or use `--read-only`).
- **Production (any other public host or `--env production`):** Ask the user for explicit confirmation before **any** request and pass `--allow-production`.

## Credentials & Secret Hygiene

- Supply credentials exclusively through environment variable names:
  - `--token-env MY_TOKEN` (defaults to `API_ATLAS_TOKEN`)
  - `--api-key-env MY_KEY --api-key-header X-API-Key`
  - `--user-env MY_USER --pass-env MY_PASS`
- Login responses returning `access_token`, `token`, or `jwt` and `POST` creation responses returning `id`, `_id`, or `uuid` are held in memory only to satisfy downstream `depends_on` calls.
- Secret values are redacted before writing CSV notes, Markdown reference blocks, or logs.

## Execution & Offline Mode

- `run_tests` expands `depends_on` prerequisites automatically and executes in topological order.
- A test case becomes `Passed` only after a real request returns the expected status code and valid response shape. Unreachable hosts or failed prerequisites mark cases `Blocked` (never `Passed`).
- When the environment cannot reach the target API, export runnable scripts with `export_tests.py --format bash|pytest|node` (all exported scripts read `API_BASE_URL` and `API_ATLAS_TOKEN` from the shell environment).
- To record tests executed externally (Postman, Insomnia, curl), run `api-atlas update-case --case-id TC-004 --status Passed --actual-code 401`.
