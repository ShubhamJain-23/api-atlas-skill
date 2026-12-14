#!/usr/bin/env python3
"""Merge discovered API inventory with existing endpoints.csv and test-cases.csv without losing history."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from _common import (  # noqa: E402
    ENDPOINT_COLUMNS,
    TEST_CASE_COLUMNS,
    compute_endpoint_status,
    endpoint_sort_key,
    format_depends_on,
    read_csv_rows,
    write_csv_rows,
)
from discover import discover_project  # noqa: E402


def _next_tc_number(existing_cases: list[dict[str, str]], state_max: int) -> int:
    mx = state_max
    for c in existing_cases:
        m = re.match(r"^TC-(\d+)$", str(c.get("case_id", "")).strip())
        if m:
            mx = max(mx, int(m.group(1)))
    return mx + 1


def _required_case_specs(ep: dict[str, Any]) -> list[tuple[str, str]]:
    specs: list[tuple[str, str]] = [("success", str(ep.get("expected_code", 200)))]
    if ep.get("has_input"):
        specs.append(("invalid input", str(ep.get("expected_invalid_code", 400))))
    if ep.get("auth") in ("token", "role"):
        specs.append(("unauthorized", "401"))
    return specs


def merge_inventory(inventory: dict[str, Any], out_dir: Path) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    endpoints_csv = out_dir / "endpoints.csv"
    cases_csv = out_dir / "test-cases.csv"
    state_file = out_dir / ".state.json"

    prev_endpoints = read_csv_rows(endpoints_csv)
    prev_cases = read_csv_rows(cases_csv)
    prev_state: dict[str, Any] = {}
    if state_file.is_file():
        try:
            prev_state = json.loads(state_file.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            prev_state = {}

    prev_ep_by_id = {r["api_id"]: r for r in prev_endpoints if r.get("api_id")}
    prev_fingerprints: dict[str, str] = prev_state.get("fingerprints") or {}
    next_tc = _next_tc_number(prev_cases, int(prev_state.get("max_tc", 0)))

    cases_by_api: dict[str, list[dict[str, str]]] = {}
    ordered_cases: list[dict[str, str]] = []
    for c in prev_cases:
        row = {col: c.get(col, "") for col in TEST_CASE_COLUMNS}
        aid = row["api_id"]
        cases_by_api.setdefault(aid, []).append(row)
        ordered_cases.append(row)

    discovered_eps = inventory.get("endpoints") or []
    discovered_by_id = {ep["api_id"]: ep for ep in discovered_eps}

    new_endpoints: list[dict[str, Any]] = []
    new_fingerprints: dict[str, str] = {}
    added_count = 0
    changed_count = 0
    removed_count = 0

    for ep in discovered_eps:
        aid = ep["api_id"]
        prev_row = prev_ep_by_id.get(aid)
        ep_cases = cases_by_api.setdefault(aid, [])
        existing_types = {c.get("case_type", "").strip().lower() for c in ep_cases}
        changed = False

        if prev_row is None:
            added_count += 1
            deps_str = format_depends_on(ep.get("depends_on") or [])
            notes_val = ""
            prev_last_tested = ""
        else:
            # Preserve manual remarks and manual/existing dependencies
            notes_val = prev_row.get("notes", "")
            prev_last_tested = prev_row.get("last_tested", "")
            if prev_row.get("depends_on", "").strip():
                deps_str = prev_row["depends_on"]
            elif aid in prev_fingerprints:
                # User intentionally left depends_on empty on a known endpoint
                deps_str = prev_row.get("depends_on", "")
            else:
                deps_str = format_depends_on(ep.get("depends_on") or [])

            was_removed = prev_row.get("test_status") == "Removed"
            prev_fp = prev_fingerprints.get(aid)
            changed = (
                (prev_fp is not None and prev_fp != ep.get("fingerprint"))
                or (prev_fp is None and prev_row.get("auth") and prev_row.get("auth") != ep.get("auth"))
            )

            if changed:
                changed_count += 1
                for c in ep_cases:
                    if c["test_status"] in ("Passed", "Failed", "Blocked", "Removed"):
                        c["test_status"] = "Needs retest"
            elif was_removed:
                for c in ep_cases:
                    if c["test_status"] == "Removed":
                        c["test_status"] = "Needs retest" if c.get("last_tested") else "Not tested"

        # Ensure required test cases exist (without touching existing ones)
        for case_type, exp_code in _required_case_specs(ep):
            if case_type.lower() not in existing_types:
                tc_row = {
                    "case_id": f"TC-{next_tc:03d}",
                    "api_id": aid,
                    "case_type": case_type,
                    "expected_code": exp_code,
                    "actual_code": "",
                    "test_status": "Not tested",
                    "last_tested": "",
                    "notes": "",
                }
                next_tc += 1
                ep_cases.append(tc_row)
                ordered_cases.append(tc_row)
                existing_types.add(case_type.lower())
            elif changed if prev_row is not None else False:
                # Update expected_code for un-customized auto case types if changed
                for c in ep_cases:
                    if c["case_type"].strip().lower() == case_type.lower():
                        c["expected_code"] = exp_code

        case_statuses = [c["test_status"] for c in ep_cases]
        overall_status = compute_endpoint_status(case_statuses, exists=True)
        dated = [c["last_tested"] for c in ep_cases if c.get("last_tested")]
        latest_date = max(dated) if dated else prev_last_tested

        new_endpoints.append({
            "api_id": aid,
            "resource": ep["resource"],
            "parent_path": ep["parent_path"],
            "depth": ep["depth"],
            "method": ep["method"],
            "path": ep["path"],
            "auth": ep["auth"],
            "depends_on": deps_str,
            "source": ep["source"],
            "test_status": overall_status,
            "last_tested": latest_date,
            "notes": notes_val,
        })
        new_fingerprints[aid] = ep["fingerprint"]

    # Handle endpoints that disappeared -> mark Removed, keep both CSV histories intact
    for aid, prev_row in prev_ep_by_id.items():
        if aid in discovered_by_id:
            continue
        removed_count += 1
        ep_cases = cases_by_api.get(aid, [])
        for c in ep_cases:
            c["test_status"] = "Removed"
        removed_row = dict(prev_row)
        removed_row["test_status"] = "Removed"
        new_endpoints.append(removed_row)
        if aid in prev_fingerprints:
            new_fingerprints[aid] = prev_fingerprints[aid]

    new_endpoints.sort(key=endpoint_sort_key)

    write_csv_rows(endpoints_csv, ENDPOINT_COLUMNS, new_endpoints)
    write_csv_rows(cases_csv, TEST_CASE_COLUMNS, ordered_cases)
    state_file.write_text(
        json.dumps({"fingerprints": new_fingerprints, "max_tc": next_tc - 1}, indent=2) + "\n",
        encoding="utf-8",
    )

    return {
        "endpoints_csv": str(endpoints_csv),
        "test_cases_csv": str(cases_csv),
        "total_endpoints": len(new_endpoints),
        "total_cases": len(ordered_cases),
        "added": added_count,
        "changed": changed_count,
        "removed": removed_count,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Merge discovered endpoints into api-atlas CSV trackers.")
    parser.add_argument("project_dir", nargs="?", default=".", help="Project root directory")
    parser.add_argument("--inventory", default="", help="Path to inventory.json (runs discovery if omitted)")
    parser.add_argument("--out-dir", default="", help="Output api-atlas directory (default: <project_dir>/api-atlas)")
    args = parser.parse_args(argv)

    project = Path(args.project_dir).resolve()
    out_dir = Path(args.out_dir).resolve() if args.out_dir else (project / "api-atlas")
    out_dir.mkdir(parents=True, exist_ok=True)

    if args.inventory:
        inventory = json.loads(Path(args.inventory).read_text(encoding="utf-8"))
    else:
        inv_path = out_dir / "inventory.json"
        if inv_path.is_file():
            inventory = json.loads(inv_path.read_text(encoding="utf-8"))
        else:
            inventory = discover_project(project)
            inv_path.write_text(json.dumps(inventory, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    summary = merge_inventory(inventory, out_dir)
    print(
        f"Merged {summary['total_endpoints']} endpoints and {summary['total_cases']} test cases "
        f"(+{summary['added']} added, ~{summary['changed']} changed, -{summary['removed']} removed)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
