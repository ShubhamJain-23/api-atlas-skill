#!/usr/bin/env python3
"""Run API Atlas tests in dependency order with safety gates, or apply manual case updates."""

from __future__ import annotations

import argparse
import base64
import datetime
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from _common import (  # noqa: E402
    ENDPOINT_COLUMNS,
    MUTATING_METHODS,
    TEST_CASE_COLUMNS,
    VALID_CASE_STATUSES,
    classify_environment,
    compute_endpoint_status,
    parse_depends_on,
    read_csv_rows,
    redact_secrets,
    topo_sort_endpoints,
    write_csv_rows,
)
from render import render_all  # noqa: E402


def _recalculate_endpoints(
    ep_rows: list[dict[str, str]], case_rows: list[dict[str, str]]
) -> list[dict[str, str]]:
    cases_by_api: dict[str, list[dict[str, str]]] = {}
    for c in case_rows:
        cases_by_api.setdefault(c["api_id"], []).append(c)

    for ep in ep_rows:
        aid = ep["api_id"]
        exists = ep.get("test_status") != "Removed"
        ep_cases = cases_by_api.get(aid, [])
        ep["test_status"] = compute_endpoint_status([c["test_status"] for c in ep_cases], exists=exists)
        dated = [c["last_tested"] for c in ep_cases if c.get("last_tested")]
        if dated:
            ep["last_tested"] = max(dated)
    return ep_rows


def update_case_status(
    out_dir: Path,
    status: str,
    case_id: str = "",
    api_id: str = "",
    case_type: str = "",
    actual_code: str = "",
    date_str: str = "",
    notes: str = "",
    do_render: bool = True,
) -> dict[str, Any]:
    if status not in VALID_CASE_STATUSES:
        raise ValueError(f"Invalid status '{status}'. Must be one of: {', '.join(VALID_CASE_STATUSES)}")

    ep_csv = out_dir / "endpoints.csv"
    tc_csv = out_dir / "test-cases.csv"
    ep_rows = read_csv_rows(ep_csv)
    case_rows = read_csv_rows(tc_csv)
    if not case_rows:
        raise FileNotFoundError(f"No test-cases.csv found in {out_dir}")

    today = date_str or (datetime.date.today().isoformat() if status != "Not tested" else "")
    updated: list[str] = []

    for c in case_rows:
        matched = False
        if case_id and c["case_id"].strip().upper() == case_id.strip().upper():
            matched = True
        elif api_id and c["api_id"].strip() == api_id.strip():
            if not case_type or c["case_type"].strip().lower() == case_type.strip().lower():
                matched = True
        if matched:
            c["test_status"] = status
            if actual_code:
                c["actual_code"] = str(actual_code)
            if today:
                c["last_tested"] = today
            if notes:
                c["notes"] = redact_secrets(notes)
            updated.append(c["case_id"])

    if not updated:
        raise LookupError("No matching test case found for update.")

    _recalculate_endpoints(ep_rows, case_rows)
    write_csv_rows(ep_csv, ENDPOINT_COLUMNS, ep_rows)
    write_csv_rows(tc_csv, TEST_CASE_COLUMNS, case_rows)

    if do_render:
        render_all(out_dir)

    return {"updated_cases": updated, "status": status}


def _http_request(
    method: str,
    url: str,
    headers: dict[str, str],
    body_obj: Any = None,
    timeout: float = 10.0,
) -> tuple[int | None, str, dict[str, str], str]:
    """Perform a real HTTP request; returns (status_code, body_text, resp_headers, error_msg)."""
    data: bytes | None = None
    req_headers = dict(headers)
    if body_obj is not None and method not in ("GET", "HEAD"):
        if isinstance(body_obj, (dict, list)):
            data = json.dumps(body_obj).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")
        elif isinstance(body_obj, str):
            data = body_obj.encode("utf-8")
    req = urllib.request.Request(url=url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), raw, hdrs, ""
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace") if err.fp else ""
        hdrs = {k.lower(): v for k, v in err.headers.items()} if err.headers else {}
        return int(err.code), raw, hdrs, ""
    except (urllib.error.URLError, TimeoutError, OSError) as err:
        return None, "", {}, redact_secrets(str(err))


def _substitute_path(path_tmpl: str, vars_map: dict[str, str], invalid: bool = False) -> str:
    def repl(m: re.Match[str]) -> str:
        pname = m.group(1)
        if invalid:
            return "__invalid_param__"
        return str(vars_map.get(pname) or vars_map.get("id") or "1")

    return re.sub(r"\{([A-Za-z0-9_]+)\}", repl, path_tmpl)


def _prepare_body(
    ep_inv: dict[str, Any],
    case_type: str,
    vars_map: dict[str, str],
    user_val: str,
    pass_val: str,
) -> Any:
    method = str(ep_inv.get("method", "GET")).upper()
    if method in ("GET", "HEAD", "DELETE"):
        return None
    if case_type.lower() == "invalid input":
        return {"__invalid_atlas_payload__": None}

    ex = ep_inv.get("request_example")
    if isinstance(ex, dict):
        out: dict[str, Any] = {}
        for k, v in ex.items():
            if v == "<FROM_ENV_PASSWORD>" and pass_val:
                out[k] = pass_val
            elif ("email" in k.lower() or "user" in k.lower()) and user_val and "example" in str(v):
                out[k] = user_val
            elif k in vars_map:
                out[k] = vars_map[k]
            else:
                out[k] = v
        return out
    return ex if ex is not None else {}


def _extract_runtime_vars(body_text: str, vars_map: dict[str, str]) -> str | None:
    """Capture auth tokens and created IDs in memory only."""
    try:
        data = json.loads(body_text)
    except json.JSONDecodeError:
        return None

    captured_token: str | None = None
    if isinstance(data, dict):
        for tk in ("access_token", "token", "jwt", "id_token"):
            if isinstance(data.get(tk), str) and data[tk]:
                captured_token = data[tk]
                break
        for idk in ("id", "_id", "uuid", "user_id", "order_id", "item_id"):
            if data.get(idk) is not None:
                vars_map[idk] = str(data[idk])
                if "id" not in vars_map:
                    vars_map["id"] = str(data[idk])
        nested = data.get("data")
        if isinstance(nested, dict):
            for idk in ("id", "_id", "uuid"):
                if nested.get(idk) is not None:
                    vars_map["id"] = str(nested[idk])
    return captured_token


def _check_response_shape(ep_inv: dict[str, Any], body_text: str, resp_headers: dict[str, str]) -> tuple[bool, str]:
    ctype = resp_headers.get("content-type", "").lower()
    if "application/json" in ctype or (body_text.strip().startswith(("{", "["))):
        try:
            parsed = json.loads(body_text)
        except json.JSONDecodeError:
            return False, "Invalid JSON response body"
        expected_ex = ep_inv.get("response_example")
        if isinstance(expected_ex, dict) and isinstance(parsed, dict) and expected_ex:
            # Verify response shape matches object type
            return True, ""
        if isinstance(expected_ex, list) and not isinstance(parsed, list):
            return False, "Expected JSON array response"
    return True, ""


def run_suite(
    out_dir: Path,
    base_url: str,
    endpoint_filter: str = "",
    resource_filter: str = "",
    prefix_filter: str = "",
    untested_only: bool = False,
    run_all: bool = False,
    case_id_filter: str = "",
    env_override: str | None = None,
    allow_production: bool = False,
    confirm_mutating: bool = False,
    read_only: bool = False,
    token_env: str = "",
    api_key_env: str = "",
    api_key_header: str = "X-API-Key",
    user_env: str = "",
    pass_env: str = "",
    extra_vars: dict[str, str] | None = None,
    timeout: float = 10.0,
    do_render: bool = True,
) -> dict[str, Any]:
    if not base_url:
        raise ValueError("--base-url is required for live test execution.")

    ep_csv = out_dir / "endpoints.csv"
    tc_csv = out_dir / "test-cases.csv"
    inv_file = out_dir / "inventory.json"

    ep_rows = read_csv_rows(ep_csv)
    case_rows = read_csv_rows(tc_csv)
    inv_by_id: dict[str, dict[str, Any]] = {}
    if inv_file.is_file():
        inv_doc = json.loads(inv_file.read_text(encoding="utf-8"))
        inv_by_id = {e["api_id"]: e for e in (inv_doc.get("endpoints") or [])}

    active_eps = [e for e in ep_rows if e.get("test_status") != "Removed"]
    ep_by_id = {e["api_id"]: e for e in active_eps}

    # Determine initial selected api_ids
    selected_ids: set[str] = set()
    if case_id_filter:
        for c in case_rows:
            if c["case_id"].strip().upper() == case_id_filter.strip().upper():
                selected_ids.add(c["api_id"])
    elif endpoint_filter:
        if endpoint_filter in ep_by_id:
            selected_ids.add(endpoint_filter)
    elif resource_filter:
        for e in active_eps:
            if e["resource"].lower() == resource_filter.strip().lower():
                selected_ids.add(e["api_id"])
    elif prefix_filter:
        pref = "/" + prefix_filter.strip().strip("/")
        for e in active_eps:
            if e["path"] == pref or e["path"].startswith(pref + "/"):
                selected_ids.add(e["api_id"])
    elif untested_only:
        for e in active_eps:
            if e["test_status"] in ("Not tested", "Needs retest", "Partial"):
                selected_ids.add(e["api_id"])
    elif run_all:
        selected_ids = set(ep_by_id.keys())
    else:
        raise ValueError("Specify one of --endpoint, --resource, --prefix, --untested, --all, or --case-id.")

    # Expand transitive dependencies
    expanded_ids = set(selected_ids)
    queue = list(selected_ids)
    while queue:
        cur = queue.pop(0)
        ep = ep_by_id.get(cur)
        if not ep:
            continue
        for dep in parse_depends_on(ep.get("depends_on", "")):
            if dep in ep_by_id and dep not in expanded_ids:
                expanded_ids.add(dep)
                queue.append(dep)

    if read_only:
        expanded_ids = {aid for aid in expanded_ids if ep_by_id[aid]["method"] not in MUTATING_METHODS}

    if not expanded_ids:
        return {"executed": 0, "passed": 0, "failed": 0, "blocked": 0, "message": "No matching endpoints to execute."}

    # Safety gates BEFORE sending any HTTP call
    env_kind = classify_environment(base_url, env_override)
    if env_kind == "production" and not allow_production:
        raise PermissionError(
            f"Safety gate: target '{base_url}' looks like production. Ask the user for explicit confirmation "
            "before calling production and pass --allow-production to proceed."
        )

    has_mutating = any(ep_by_id[aid]["method"] in MUTATING_METHODS for aid in expanded_ids)
    if env_kind == "staging" and has_mutating and not confirm_mutating:
        raise PermissionError(
            f"Safety gate: target '{base_url}' is a shared/staging environment and selected tests include "
            "data-changing methods (POST/PUT/PATCH/DELETE). Ask the user for confirmation and pass "
            "--confirm-mutating, or pass --read-only to skip mutating endpoints."
        )

    # Topological execution order across expanded subset
    sub_eps = [ep_by_id[aid] for aid in expanded_ids]
    exec_order, _ = topo_sort_endpoints(sub_eps)

    # Read credentials from environment variables ONLY
    runtime_token = os.environ.get(token_env, "") if token_env else os.environ.get("API_ATLAS_TOKEN", "")
    runtime_apikey = os.environ.get(api_key_env, "") if api_key_env else os.environ.get("API_ATLAS_API_KEY", "")
    runtime_user = os.environ.get(user_env, "") if user_env else os.environ.get("API_ATLAS_USER", "")
    runtime_pass = os.environ.get(pass_env, "") if pass_env else os.environ.get("API_ATLAS_PASSWORD", "")
    vars_map: dict[str, str] = dict(extra_vars or {})

    today = datetime.date.today().isoformat()
    cases_by_api: dict[str, list[dict[str, str]]] = {}
    for c in case_rows:
        cases_by_api.setdefault(c["api_id"], []).append(c)

    dep_failed: set[str] = set()
    counts = {"executed": 0, "passed": 0, "failed": 0, "blocked": 0}
    clean_base = base_url.rstrip("/")

    for aid in exec_order:
        ep = ep_by_id[aid]
        ep_inv = inv_by_id.get(aid, {"method": ep["method"], "path": ep["path"], "auth": ep["auth"], "expected_code": 200})
        deps = [d for d in parse_depends_on(ep.get("depends_on", "")) if d in ep_by_id]
        blocked_by = [d for d in deps if d in dep_failed]

        ep_cases = cases_by_api.get(aid, [])
        is_direct = aid in selected_ids

        # Decide which cases of this endpoint to execute
        cases_to_run: list[dict[str, str]] = []
        for c in ep_cases:
            if case_id_filter:
                if c["case_id"].strip().upper() == case_id_filter.strip().upper() or (not is_direct and c["case_type"].lower() == "success"):
                    cases_to_run.append(c)
            elif not is_direct:
                # Prerequisite dependency: run its success case to hydrate token/IDs
                if c["case_type"].lower() == "success":
                    cases_to_run.append(c)
            elif untested_only:
                if c["test_status"] in ("Not tested", "Needs retest"):
                    cases_to_run.append(c)
            else:
                cases_to_run.append(c)

        success_ok = True
        for c in cases_to_run:
            counts["executed"] += 1
            if blocked_by:
                c["test_status"] = "Blocked"
                c["last_tested"] = today
                c["notes"] = f"Blocked by dependency: {', '.join(blocked_by)}"
                counts["blocked"] += 1
                success_ok = False
                continue

            ctype = c["case_type"].strip().lower()
            method = ep["method"].upper()
            is_invalid = ctype == "invalid input"
            is_unauth = ctype == "unauthorized"

            req_path = _substitute_path(ep["path"], vars_map, invalid=(is_invalid and method == "GET" and "{" in ep["path"]))
            full_url = f"{clean_base}{req_path}"

            headers: dict[str, str] = {"Accept": "application/json"}
            if not is_unauth and ep["auth"] in ("token", "role"):
                if runtime_token:
                    headers["Authorization"] = f"Bearer {runtime_token}"
                elif runtime_apikey:
                    headers[api_key_header] = runtime_apikey
                elif runtime_user and runtime_pass:
                    cred = base64.b64encode(f"{runtime_user}:{runtime_pass}".encode("utf-8")).decode("ascii")
                    headers["Authorization"] = f"Basic {cred}"

            body_obj = _prepare_body(ep_inv, ctype, vars_map, runtime_user, runtime_pass)
            actual_code, body_text, resp_headers, err_msg = _http_request(method, full_url, headers, body_obj, timeout=timeout)

            c["last_tested"] = today
            if actual_code is None:
                c["actual_code"] = ""
                c["test_status"] = "Blocked"
                c["notes"] = redact_secrets(f"Request error: {err_msg}")
                counts["blocked"] += 1
                if ctype == "success":
                    success_ok = False
                continue

            c["actual_code"] = str(actual_code)
            exp_str = str(c.get("expected_code") or "").strip()
            code_match = (str(actual_code) == exp_str) if exp_str else (200 <= actual_code < 300)

            shape_ok, shape_err = (True, "")
            if code_match and ctype == "success":
                shape_ok, shape_err = _check_response_shape(ep_inv, body_text, resp_headers)

            if code_match and shape_ok:
                c["test_status"] = "Passed"
                counts["passed"] += 1
                if ctype == "success":
                    new_tok = _extract_runtime_vars(body_text, vars_map)
                    if new_tok:
                        runtime_token = new_tok
            else:
                c["test_status"] = "Failed"
                reason = shape_err if not shape_ok else f"Expected {exp_str}, got {actual_code}"
                c["notes"] = redact_secrets(reason)
                counts["failed"] += 1
                if ctype == "success":
                    success_ok = False

        if not success_ok:
            dep_failed.add(aid)

    _recalculate_endpoints(ep_rows, case_rows)
    write_csv_rows(ep_csv, ENDPOINT_COLUMNS, ep_rows)
    write_csv_rows(tc_csv, TEST_CASE_COLUMNS, case_rows)

    if do_render:
        render_all(out_dir)

    return counts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Execute API Atlas tests or update case statuses manually.")
    parser.add_argument("project_dir", nargs="?", default=".", help="Project root directory")
    parser.add_argument("--out-dir", default="", help="api-atlas directory (default: <project_dir>/api-atlas)")

    # Manual update flags
    parser.add_argument("--set-status", default="", help="Manually set status (Passed, Failed, Blocked, Needs retest, Not tested, Removed)")
    parser.add_argument("--actual-code", default="", help="Actual status code for manual update")
    parser.add_argument("--date", default="", help="Test date YYYY-MM-DD for manual update")
    parser.add_argument("--notes", default="", help="Manual test note (secrets redacted)")
    parser.add_argument("--case-type", default="", help="Case type filter when updating by --endpoint")

    # Execution selection flags
    parser.add_argument("--base-url", default="", help="Target base URL (e.g. http://localhost:3000)")
    parser.add_argument("--endpoint", default="", help="Single api_id to run (e.g. 'GET /users/{id}')")
    parser.add_argument("--resource", default="", help="Run all endpoints for a top-level resource")
    parser.add_argument("--prefix", default="", help="Run all endpoints under a path prefix (e.g. /users)")
    parser.add_argument("--untested", action="store_true", help="Run all Not tested / Needs retest / Partial endpoints")
    parser.add_argument("--all", action="store_true", help="Run all active endpoints")
    parser.add_argument("--case-id", default="", help="Target specific test case ID (e.g. TC-004)")

    # Safety & auth env flags
    parser.add_argument("--env", default="", help="Override environment classification: local | staging | production")
    parser.add_argument("--allow-production", action="store_true", help="Confirm calling a production URL")
    parser.add_argument("--confirm-mutating", action="store_true", help="Confirm POST/PUT/PATCH/DELETE on shared/staging URL")
    parser.add_argument("--read-only", action="store_true", help="Skip mutating methods (GET/HEAD/OPTIONS only)")
    parser.add_argument("--token-env", default="", help="Environment variable name holding Bearer token")
    parser.add_argument("--api-key-env", default="", help="Environment variable name holding API key")
    parser.add_argument("--api-key-header", default="X-API-Key", help="Header name for API key")
    parser.add_argument("--user-env", default="", help="Environment variable name holding username/email")
    parser.add_argument("--pass-env", default="", help="Environment variable name holding password")
    parser.add_argument("--var", action="append", default=[], help="Runtime variable substitution key=val (e.g. --var id=42)")
    parser.add_argument("--timeout", type=float, default=10.0, help="Per-request timeout in seconds")
    parser.add_argument("--no-render", action="store_true", help="Skip refreshing Markdown views after run")
    args = parser.parse_args(argv)

    project = Path(args.project_dir).resolve()
    out_dir = Path(args.out_dir).resolve() if args.out_dir else (project / "api-atlas")

    try:
        if args.set_status:
            res = update_case_status(
                out_dir=out_dir,
                status=args.set_status,
                case_id=args.case_id,
                api_id=args.endpoint,
                case_type=args.case_type,
                actual_code=args.actual_code,
                date_str=args.date,
                notes=args.notes,
                do_render=not args.no_render,
            )
            print(f"Updated {', '.join(res['updated_cases'])} -> {res['status']}")
            return 0

        extra_vars: dict[str, str] = {}
        for item in args.var:
            if "=" in item:
                k, v = item.split("=", 1)
                extra_vars[k.strip()] = v.strip()

        res = run_suite(
            out_dir=out_dir,
            base_url=args.base_url,
            endpoint_filter=args.endpoint,
            resource_filter=args.resource,
            prefix_filter=args.prefix,
            untested_only=args.untested,
            run_all=args.all,
            case_id_filter=args.case_id,
            env_override=args.env or None,
            allow_production=args.allow_production,
            confirm_mutating=args.confirm_mutating,
            read_only=args.read_only,
            token_env=args.token_env,
            api_key_env=args.api_key_env,
            api_key_header=args.api_key_header,
            user_env=args.user_env,
            pass_env=args.pass_env,
            extra_vars=extra_vars,
            timeout=args.timeout,
            do_render=not args.no_render,
        )
        print(
            f"Executed {res['executed']} cases: {res['passed']} Passed, {res['failed']} Failed, {res['blocked']} Blocked"
        )
        return 1 if res.get("failed", 0) > 0 else 0
    except (ValueError, PermissionError, FileNotFoundError, LookupError) as err:
        print(f"Error: {err}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
