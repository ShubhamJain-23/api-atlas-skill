#!/usr/bin/env python3
"""Render Markdown and Mermaid documentation views from api-atlas CSVs and inventory."""

from __future__ import annotations

import argparse
import datetime
import json
import re
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from _common import (  # noqa: E402
    endpoint_sort_key,
    parse_depends_on,
    read_csv_rows,
    redact_obj,
    redact_secrets,
    sanitize_mermaid_id,
    sanitize_mermaid_label,
    topo_sort_endpoints,
    validate_mermaid_blocks,
)

STATUS_CLASS_MAP = {
    "Passed": "st_passed",
    "Partial": "st_partial",
    "Failed": "st_failed",
    "Needs retest": "st_retest",
    "Blocked": "st_blocked",
    "Not tested": "st_untested",
    "Removed": "st_removed",
}

STATUS_CLASS_DEFS = [
    "    classDef st_passed fill:#d1fae5,stroke:#059669,color:#065f46,stroke-width:2px;",
    "    classDef st_partial fill:#fef3c7,stroke:#d97706,color:#92400e,stroke-width:2px;",
    "    classDef st_failed fill:#fee2e2,stroke:#dc2626,color:#991b1b,stroke-width:2px;",
    "    classDef st_retest fill:#ffedd5,stroke:#ea580c,color:#9a3412,stroke-width:2px;",
    "    classDef st_blocked fill:#f3e8ff,stroke:#9333ea,color:#6b21a8,stroke-width:2px;",
    "    classDef st_untested fill:#f1f5f9,stroke:#64748b,color:#334155,stroke-width:1px;",
    "    classDef st_removed fill:#f8fafc,stroke:#94a3b8,color:#64748b,stroke-dasharray: 5 5;",
]


def _default_purpose(ep: dict[str, Any]) -> str:
    if ep.get("summary"):
        return str(ep["summary"])
    method = str(ep.get("method", "GET")).upper()
    path = str(ep.get("path", "/"))
    res = str(ep.get("resource", "resource"))
    has_param = path.rstrip("/").endswith("}")
    verbs = {
        "GET": f"Get {res} item" if has_param else f"List {res}",
        "POST": f"Create {res}",
        "PUT": f"Replace {res}",
        "PATCH": f"Update {res}",
        "DELETE": f"Delete {res}",
        "HEAD": f"Check {res} headers",
        "OPTIONS": f"Inspect {res} options",
    }
    return verbs.get(method, f"{method} {path}")


def _format_access_level(auth: str, roles: list[str] | None = None) -> str:
    if auth == "none":
        return "Public"
    if auth == "token":
        return "Authenticated"
    if auth == "role":
        clean_roles = [str(r) for r in (roles or []) if r]
        return f"Role-Restricted ({', '.join(clean_roles)})" if clean_roles else "Role-Restricted"
    return "Unknown"


def _merge_context(
    endpoints_csv_rows: list[dict[str, str]],
    cases_csv_rows: list[dict[str, str]],
    inventory: dict[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, list[dict[str, str]]]]:
    inv_by_id = {e["api_id"]: e for e in (inventory.get("endpoints") or [])}
    cases_by_id: dict[str, list[dict[str, str]]] = {}
    for c in cases_csv_rows:
        cases_by_id.setdefault(c["api_id"], []).append(c)

    enriched: list[dict[str, Any]] = []
    for row in sorted(endpoints_csv_rows, key=endpoint_sort_key):
        aid = row["api_id"]
        inv = inv_by_id.get(aid, {})
        deps = parse_depends_on(row.get("depends_on", ""))
        inferred_set = set(inv.get("inferred_depends_on") or [])
        auth_val = row.get("auth") or "unknown"
        roles = inv.get("access_roles") or []
        access_level = inv.get("access_level") or _format_access_level(auth_val, roles)
        ep_obj = {
            **row,
            "depth": int(row.get("depth") or 1),
            "depends_list": deps,
            "inferred_set": inferred_set,
            "access_level": access_level,
            "access_roles": roles,
            "summary": inv.get("summary") or _default_purpose(row),
            "owner": inv.get("owner") or row.get("resource") or "core",
            "params": inv.get("params") or [],
            "request_example": inv.get("request_example"),
            "response_example": inv.get("response_example"),
            "error_codes": inv.get("error_codes") or [],
            "mismatches": inv.get("mismatches") or [],
            "expected_code": inv.get("expected_code") or (201 if row.get("method") == "POST" else 200),
            "framework": inv.get("framework") or "",
            "cases": cases_by_id.get(aid, []),
        }
        enriched.append(ep_obj)
    return enriched, cases_by_id


def _render_readme(
    endpoints: list[dict[str, Any]],
    cases: list[dict[str, str]],
    inventory: dict[str, Any],
) -> str:
    today = datetime.date.today().isoformat()
    active = [e for e in endpoints if e["test_status"] != "Removed"]
    status_counts = {s: 0 for s in ("Passed", "Partial", "Failed", "Needs retest", "Blocked", "Not tested", "Removed")}
    for e in endpoints:
        st = e["test_status"]
        status_counts[st] = status_counts.get(st, 0) + 1

    active_cases = [c for c in cases if c.get("test_status") != "Removed"]
    passed_cases = sum(1 for c in active_cases if c.get("test_status") == "Passed")
    case_pct = f"{(passed_cases / len(active_cases) * 100):.1f}%" if active_cases else "0.0%"
    ep_pct = f"{(status_counts['Passed'] / len(active) * 100):.1f}%" if active else "0.0%"

    sources = inventory.get("sources_detected") or {}
    active_sources = [k for k, v in sources.items() if v] or ["csv"]

    lines = [
        "# API Atlas Summary",
        "",
        f"- **Updated:** {today}",
        f"- **Sources Detected:** {', '.join(active_sources)}",
        f"- **Active Endpoints:** {len(active)} ({status_counts['Removed']} removed)",
        f"- **Endpoint Pass Coverage:** {status_counts['Passed']}/{len(active)} ({ep_pct})",
        f"- **Test Case Pass Rate:** {passed_cases}/{len(active_cases)} ({case_pct})",
        "",
        "## Coverage Breakdown",
        "",
        "| Status | Endpoints |",
        "| --- | ---: |",
    ]
    for st in ("Passed", "Partial", "Failed", "Needs retest", "Blocked", "Not tested", "Removed"):
        lines.append(f"| {st} | {status_counts.get(st, 0)} |")

    access_counts = {k: 0 for k in ("none", "token", "role", "unknown")}
    for e in active:
        ak = e.get("auth") or "unknown"
        access_counts[ak if ak in access_counts else "unknown"] += 1
    lines.extend([
        "",
        "## Access Level Breakdown",
        "",
        "| Access Level | Auth | Active Endpoints |",
        "| --- | --- | ---: |",
        f"| Public | `none` | {access_counts['none']} |",
        f"| Authenticated | `token` | {access_counts['token']} |",
        f"| Role-Restricted | `role` | {access_counts['role']} |",
        f"| Unknown | `unknown` | {access_counts['unknown']} |",
    ])

    lines.extend([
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
        "",
    ])

    failing_cases = [c for c in cases if c.get("test_status") in ("Failed", "Blocked")]
    lines.append("## Failures & Blocked Cases")
    lines.append("")
    if failing_cases:
        lines.extend([
            "| Case ID | Endpoint | Type | Expected | Actual | Status | Notes |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ])
        for c in failing_cases:
            note = redact_secrets(c.get("notes", "")).replace("|", "\\|")
            lines.append(
                f"| {c['case_id']} | `{c['api_id']}` | {c['case_type']} | {c['expected_code']} | "
                f"{c.get('actual_code') or '-'} | {c['test_status']} | {note} |"
            )
    else:
        lines.append("No failed or blocked test cases recorded.")
    lines.append("")

    retest_eps = [e for e in endpoints if e["test_status"] == "Needs retest"]
    lines.append("## Endpoints Needing Retest")
    lines.append("")
    if retest_eps:
        for e in retest_eps:
            lines.append(f"- `{e['api_id']}` ({e['source']})")
    else:
        lines.append("No endpoints currently marked `Needs retest`.")
    lines.append("")

    mismatches = inventory.get("mismatches") or []
    lines.append("## Source Mismatches")
    lines.append("")
    if mismatches:
        lines.extend(["| Endpoint | Source | Mismatch |", "| --- | --- | --- |"])
        for m in mismatches:
            lines.append(f"| `{m['api_id']}` | `{m['source']}` | {m['issue']} |")
    else:
        lines.append("No mismatches detected across discovered sources.")
    lines.append("")
    return "\n".join(lines)


def _render_hierarchy_block(eps: list[dict[str, Any]], include_root: bool = True) -> list[str]:
    lines = ["```mermaid", "flowchart TD"]
    nodes: dict[str, set[str]] = {}
    edges: set[tuple[str, str]] = set()

    for e in eps:
        p = e["path"]
        segs = [] if p == "/" else p.strip("/").split("/")
        cur_path = "/"
        nodes.setdefault("/", set())
        if not segs:
            nodes["/"].add(e["method"])
            continue
        for i, seg in enumerate(segs):
            nxt = "/" + "/".join(segs[: i + 1])
            nodes.setdefault(nxt, set())
            if i == 0 and not include_root:
                pass
            else:
                edges.add((cur_path, nxt))
            cur_path = nxt
        nodes[cur_path].add(e["method"])

    for p in sorted(nodes.keys(), key=lambda x: (len(x.split("/")), x)):
        nid = sanitize_mermaid_id("p_" + ("root" if p == "/" else p))
        methods = sorted(nodes[p])
        badge = f" [{', '.join(methods)}]" if methods else ""
        label = sanitize_mermaid_label(f"{p}{badge}")
        lines.append(f'    {nid}["{label}"]')

    for src, dst in sorted(edges):
        sid = sanitize_mermaid_id("p_" + ("root" if src == "/" else src))
        did = sanitize_mermaid_id("p_" + ("root" if dst == "/" else dst))
        lines.append(f"    {sid} --> {did}")

    lines.append("```")
    return lines


def _render_hierarchy(endpoints: list[dict[str, Any]], split_threshold: int) -> str:
    active = [e for e in endpoints if e["test_status"] != "Removed"]
    lines = [
        "# API Hierarchy",
        "",
        "Nested tree of parent and child endpoint paths.",
        "",
    ]
    if not active:
        lines.extend(["```mermaid", "flowchart TD", '    root["/ (no active endpoints)"]', "```", ""])
        return "\n".join(lines)

    resources = sorted({e["resource"] for e in active})
    distinct_paths = {e["path"] for e in active}
    if len(distinct_paths) > split_threshold and len(resources) > 1:
        lines.extend([
            f"> Large API detected ({len(distinct_paths)} paths across {len(resources)} resources). Diagrams are split by top-level resource.",
            "",
            "## Resource Overview",
            "",
            "```mermaid",
            "flowchart LR",
            '    p_root["/"]',
        ])
        for res in resources:
            rid = sanitize_mermaid_id("res_" + res)
            cnt = sum(1 for e in active if e["resource"] == res)
            lines.append(f'    {rid}["{sanitize_mermaid_label(res)} ({cnt})"]')
            lines.append(f"    p_root --> {rid}")
        lines.extend(["```", ""])

        for res in resources:
            sub = [e for e in active if e["resource"] == res]
            lines.extend([f"## Resource: `{res}`", ""])
            lines.extend(_render_hierarchy_block(sub))
            lines.append("")
    else:
        lines.extend(_render_hierarchy_block(active))
        lines.append("")
    return "\n".join(lines)


def _render_map_block(eps: list[dict[str, Any]]) -> list[str]:
    lines = ["```mermaid", "flowchart LR"]
    lines.extend(STATUS_CLASS_DEFS)
    resources = sorted({e["resource"] for e in eps})
    for res in resources:
        sub = [e for e in eps if e["resource"] == res]
        sg_id = sanitize_mermaid_id("sg_" + res)
        lines.append(f'    subgraph {sg_id}["{sanitize_mermaid_label(res)}"]')
        for e in sub:
            nid = sanitize_mermaid_id("ep_" + e["api_id"])
            label = sanitize_mermaid_label(f"{e['method']} {e['path']} ({e['test_status']})")
            cls = STATUS_CLASS_MAP.get(e["test_status"], "st_untested")
            lines.append(f'        {nid}["{label}"]:::{cls}')
        lines.append("    end")
    lines.append("```")
    return lines


def _render_endpoint_map(endpoints: list[dict[str, Any]], split_threshold: int) -> str:
    lines = [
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
    ]
    if not endpoints:
        lines.extend(["```mermaid", "flowchart LR", '    empty["No endpoints discovered"]', "```", ""])
        return "\n".join(lines)

    resources = sorted({e["resource"] for e in endpoints})
    if len(endpoints) > split_threshold and len(resources) > 1:
        lines.append(f"> Split across {len(resources)} top-level resources for readability ({len(endpoints)} total endpoints).")
        lines.append("")
        for res in resources:
            sub = [e for e in endpoints if e["resource"] == res]
            lines.extend([f"## Resource: `{res}`", ""])
            lines.extend(_render_map_block(sub))
            lines.append("")
    else:
        lines.extend(_render_map_block(endpoints))
        lines.append("")
    return "\n".join(lines)


def _render_dependencies(endpoints: list[dict[str, Any]], split_threshold: int) -> str:
    active = [e for e in endpoints if e["test_status"] != "Removed"]
    by_id = {e["api_id"]: e for e in active}
    order, cycles = topo_sort_endpoints(active)

    edges: list[tuple[str, str, bool]] = []
    for e in active:
        aid = e["api_id"]
        for dep in e["depends_list"]:
            if dep in by_id and dep != aid:
                is_inf = dep in e["inferred_set"]
                edges.append((dep, aid, is_inf))

    lines = [
        "# API Dependency Graph",
        "",
        "Execution order showing which endpoints depend on data or auth from earlier calls.",
        "Solid arrows (`-->`) denote explicit dependencies; dashed arrows (`-.->`) denote inferred dependencies.",
        "",
    ]

    if not active:
        lines.extend(["```mermaid", "flowchart LR", '    empty["No active endpoints"]', "```", ""])
        return "\n".join(lines)

    def emit_graph(sub_eps: list[dict[str, Any]], sub_edges: list[tuple[str, str, bool]]) -> list[str]:
        block = ["```mermaid", "flowchart LR"]
        involved_ids = {e["api_id"] for e in sub_eps}
        for s, d, _ in sub_edges:
            involved_ids.add(s)
            involved_ids.add(d)
        for aid in sorted(involved_ids):
            if aid in by_id:
                nid = sanitize_mermaid_id("dep_" + aid)
                block.append(f'    {nid}["{sanitize_mermaid_label(aid)}"]')
        if sub_edges:
            for s, d, is_inf in sub_edges:
                sid = sanitize_mermaid_id("dep_" + s)
                did = sanitize_mermaid_id("dep_" + d)
                if is_inf:
                    block.append(f'    {sid} -. "inferred" .-> {did}')
                else:
                    block.append(f'    {sid} -->|"requires"| {did}')
        block.append("```")
        return block

    resources = sorted({e["resource"] for e in active})
    if len(active) > split_threshold and len(resources) > 1 and edges:
        for res in resources:
            sub_eps = [e for e in active if e["resource"] == res]
            sub_ids = {e["api_id"] for e in sub_eps}
            sub_edges = [ed for ed in edges if ed[0] in sub_ids or ed[1] in sub_ids]
            lines.extend([f"## Resource: `{res}`", ""])
            lines.extend(emit_graph(sub_eps, sub_edges))
            lines.append("")
    else:
        lines.extend(emit_graph(active, edges))
        lines.append("")

    if not edges:
        lines.append("No inter-endpoint dependencies detected; endpoints can run independently.")
        lines.append("")

    if cycles:
        lines.extend(["## Detected Dependency Cycles", ""])
        for cyc in cycles:
            lines.append(f"- Cycle: {' -> '.join(f'`{x}`' for x in cyc)}")
        lines.append("")

    lines.extend(["## Topological Execution Order", "", "| Order | Endpoint | Depends On | Provenance |", "| ---: | --- | --- | --- |"])
    for idx, aid in enumerate(order, start=1):
        ep = by_id[aid]
        deps = ep["depends_list"]
        if deps:
            prov = ", ".join("inferred" if d in ep["inferred_set"] else "explicit" for d in deps)
            dep_txt = "; ".join(f"`{d}`" for d in deps)
        else:
            prov = "-"
            dep_txt = "-"
        lines.append(f"| {idx} | `{aid}` | {dep_txt} | {prov} |")
    lines.append("")
    return "\n".join(lines)


def _render_catalog(endpoints: list[dict[str, Any]]) -> str:
    lines = [
        "# API Catalog",
        "",
        "| API ID | Method | Path | Resource | Purpose | Access Level | Auth | Owner | Depends On | Source | Test Status | Mismatches |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for e in endpoints:
        deps_txt = "; ".join(
            f"{d} (inferred)" if d in e["inferred_set"] else d for d in e["depends_list"]
        ) or "-"
        mm = "; ".join(e["mismatches"]) if e["mismatches"] else "-"
        purpose = str(e["summary"]).replace("|", "\\|")
        owner = str(e["owner"]).replace("|", "\\|") or "-"
        lines.append(
            f"| `{e['api_id']}` | {e['method']} | `{e['path']}` | {e['resource']} | {purpose} | "
            f"{e['access_level']} | {e['auth']} | {owner} | {deps_txt} | `{e['source']}` | {e['test_status']} | {mm} |"
        )
    lines.append("")
    return "\n".join(lines)


def _render_resources(endpoints: list[dict[str, Any]], split_threshold: int) -> str:
    active = [e for e in endpoints if e["test_status"] != "Removed"]
    lines = [
        "# API Resource Model",
        "",
        "Endpoints grouped by top-level resource and entity relationships.",
        "",
    ]

    by_res: dict[str, list[dict[str, Any]]] = {}
    for e in endpoints:
        by_res.setdefault(e["resource"], []).append(e)

    def er_entity(name: str) -> str:
        ent = re.sub(r"[^A-Za-z0-9_]", "_", name).upper()
        return ent if ent and ent[0].isalpha() else "RES_" + ent

    res_names = sorted(by_res.keys())

    def emit_er(subset_names: list[str]) -> list[str]:
        block = ["```mermaid", "erDiagram"]
        declared: set[str] = set()
        for rname in subset_names:
            ent = er_entity(rname)
            declared.add(ent)
            eps = by_res[rname]
            fields: list[str] = ["string id"]
            seen_fields = {"id"}
            for ep in eps:
                ex = ep.get("request_example")
                if isinstance(ex, dict):
                    for k in list(ex.keys())[:6]:
                        fk = re.sub(r"[^A-Za-z0-9_]", "_", str(k))
                        if fk and fk not in seen_fields:
                            seen_fields.add(fk)
                            fields.append(f"string {fk}")
            block.append(f"    {ent} {{")
            for f in fields[:8]:
                block.append(f"        {f}")
            block.append("    }")

        rel_edges: set[tuple[str, str, str]] = set()
        for ep in active:
            rname = ep["resource"]
            if rname not in subset_names:
                continue
            for dep in ep["depends_list"]:
                dep_ep = next((x for x in active if x["api_id"] == dep), None)
                if dep_ep and dep_ep["resource"] != rname and dep_ep["resource"] in subset_names:
                    rel_edges.add((er_entity(dep_ep["resource"]), er_entity(rname), "enables"))
            segs = [s for s in ep["path"].strip("/").split("/") if s and not s.startswith("{") and s.lower() not in ("api", "v1", "v2", "v3")]
            if len(segs) >= 2 and segs[0].lower() == rname:
                sub_ent = er_entity(segs[1])
                if sub_ent != er_entity(rname):
                    if sub_ent not in declared:
                        declared.add(sub_ent)
                        block.append(f"    {sub_ent} {{\n        string id\n    }}")
                    rel_edges.add((er_entity(rname), sub_ent, "has"))

        for src_e, dst_e, label in sorted(rel_edges):
            block.append(f'    {src_e} ||--o{{ {dst_e} : "{label}"')
        block.append("```")
        return block

    if res_names:
        if len(res_names) > max(10, split_threshold // 2):
            chunk_size = 8
            for i in range(0, len(res_names), chunk_size):
                chunk = res_names[i : i + chunk_size]
                lines.extend([f"## Resource Model Group {i // chunk_size + 1}", ""])
                lines.extend(emit_er(chunk))
                lines.append("")
        else:
            lines.extend(["## Resource Relationship Diagram", ""])
            lines.extend(emit_er(res_names))
            lines.append("")
    else:
        lines.extend(["```mermaid", "erDiagram", "    EMPTY {\n        string note\n    }", "```", ""])

    for rname in res_names:
        lines.extend([
            f"## Resource: `{rname}`",
            "",
            "| API ID | Depth | Parent Path | Access Level | Auth | Test Status | Source |",
            "| --- | ---: | --- | --- | --- | --- | --- |",
        ])
        for e in by_res[rname]:
            lines.append(
                f"| `{e['api_id']}` | {e['depth']} | `{e['parent_path']}` | {e['access_level']} | {e['auth']} | {e['test_status']} | `{e['source']}` |"
            )
        lines.append("")

    return "\n".join(lines)


def _render_reference(endpoints: list[dict[str, Any]]) -> str:
    lines = [
        "# API Documentation Reference",
        "",
        "Detailed endpoint documentation, parameters, payloads, responses, and test tracking.",
        "",
    ]

    by_res: dict[str, list[dict[str, Any]]] = {}
    for e in endpoints:
        by_res.setdefault(e["resource"], []).append(e)

    for rname in sorted(by_res.keys()):
        lines.extend([f"## {rname}", ""])
        for e in by_res[rname]:
            lines.extend([
                f"### `{e['api_id']}`",
                "",
                f"- **Purpose:** {e['summary']}",
                f"- **Access Level:** {e['access_level']}",
                f"- **Auth:** `{e['auth']}`",
                f"- **Status:** `{e['test_status']}`",
                f"- **Source:** `{e['source']}`",
            ])
            if e["depends_list"]:
                dep_fmt = ", ".join(
                    f"`{d}` (inferred)" if d in e["inferred_set"] else f"`{d}`" for d in e["depends_list"]
                )
                lines.append(f"- **Depends On:** {dep_fmt}")
            if e["mismatches"]:
                lines.append(f"- **Source Mismatch:** {'; '.join(e['mismatches'])}")
            lines.append("")

            params = e.get("params") or []
            if params:
                lines.extend(["**Parameters**", "", "| Name | Location | Required | Type |", "| --- | --- | --- | --- |"])
                for p in params:
                    lines.append(f"| `{p.get('name', '')}` | {p.get('in', '')} | {p.get('required', False)} | {p.get('type', 'string')} |")
                lines.append("")

            if e.get("request_example") is not None:
                req_txt = json.dumps(redact_obj(e["request_example"]), indent=2, ensure_ascii=False)
                lines.extend(["**Request Example**", "", "```json", req_txt, "```", ""])

            resp_payload = e.get("response_example")
            if resp_payload is None:
                resp_payload = {"status": "ok"} if int(e["expected_code"]) < 300 else {}
            resp_txt = json.dumps(redact_obj(resp_payload), indent=2, ensure_ascii=False)
            lines.extend([
                f"**Response Example (`{e['expected_code']}`)**",
                "",
                "```json",
                resp_txt,
                "```",
                "",
            ])

            err_codes = list(e.get("error_codes") or [])
            if e.get("has_input") and "400" not in err_codes and "422" not in err_codes:
                err_codes.append("400 Bad Request")
            if e.get("auth") in ("token", "role") and "401" not in err_codes:
                err_codes.append("401 Unauthorized")
            if err_codes:
                lines.append(f"**Error Codes:** {', '.join(str(x) for x in err_codes)}")
                lines.append("")

            cases = e.get("cases") or []
            if cases:
                lines.extend(["**Tracked Test Cases**", "", "| Case ID | Type | Expected | Actual | Status | Last Tested |", "| --- | --- | --- | --- | --- | --- |"])
                for c in cases:
                    lines.append(
                        f"| {c['case_id']} | {c['case_type']} | {c['expected_code']} | {c.get('actual_code') or '-'} | {c['test_status']} | {c.get('last_tested') or '-'} |"
                    )
                lines.append("")

    return "\n".join(lines)


def render_all(out_dir: Path, split_threshold: int = 18) -> dict[str, Any]:
    endpoints_csv = out_dir / "endpoints.csv"
    cases_csv = out_dir / "test-cases.csv"
    inv_file = out_dir / "inventory.json"

    ep_rows = read_csv_rows(endpoints_csv)
    case_rows = read_csv_rows(cases_csv)
    inventory: dict[str, Any] = {}
    if inv_file.is_file():
        try:
            inventory = json.loads(inv_file.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            inventory = {}

    enriched, _ = _merge_context(ep_rows, case_rows, inventory)

    outputs = {
        "README.md": _render_readme(enriched, case_rows, inventory),
        "hierarchy.md": _render_hierarchy(enriched, split_threshold),
        "endpoint-map.md": _render_endpoint_map(enriched, split_threshold),
        "dependencies.md": _render_dependencies(enriched, split_threshold),
        "catalog.md": _render_catalog(enriched),
        "resources.md": _render_resources(enriched, split_threshold),
        "reference.md": _render_reference(enriched),
    }

    mermaid_errors: dict[str, list[str]] = {}
    out_dir.mkdir(parents=True, exist_ok=True)
    for fname, content in outputs.items():
        (out_dir / fname).write_text(content, encoding="utf-8")
        errs = validate_mermaid_blocks(content)
        if errs:
            mermaid_errors[fname] = errs

    if mermaid_errors:
        raise RuntimeError(f"Mermaid validation failed: {mermaid_errors}")

    return {"files_written": list(outputs.keys()), "endpoint_count": len(enriched)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Render API Atlas Markdown and Mermaid documentation.")
    parser.add_argument("project_dir", nargs="?", default=".", help="Project root directory")
    parser.add_argument("--out-dir", default="", help="api-atlas directory (default: <project_dir>/api-atlas)")
    parser.add_argument("--split-threshold", type=int, default=18, help="Split large Mermaid diagrams above this node count")
    args = parser.parse_args(argv)

    project = Path(args.project_dir).resolve()
    out_dir = Path(args.out_dir).resolve() if args.out_dir else (project / "api-atlas")
    res = render_all(out_dir, split_threshold=args.split_threshold)
    print(f"Rendered {len(res['files_written'])} views for {res['endpoint_count']} endpoints -> {out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
