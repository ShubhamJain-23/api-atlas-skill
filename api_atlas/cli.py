"""Unified CLI entrypoint for pip-installed api-atlas."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from api_atlas import __version__
from api_atlas.installer import get_bundled_skill_dir, install_skill, uninstall_skill


def _load_scripts() -> Path:
    scripts_dir = get_bundled_skill_dir() / "scripts"
    if str(scripts_dir) not in sys.path:
        sys.path.insert(0, str(scripts_dir))
    return scripts_dir


def _cmd_status(out_dir: Path) -> int:
    _load_scripts()
    from _common import read_csv_rows  # noqa: E402

    ep_csv = out_dir / "endpoints.csv"
    tc_csv = out_dir / "test-cases.csv"
    if not ep_csv.is_file():
        print(f"No api-atlas inventory found in {out_dir}. Run `api-atlas sync` first.", file=sys.stderr)
        return 1

    eps = read_csv_rows(ep_csv)
    cases = read_csv_rows(tc_csv)
    counts: dict[str, int] = {}
    for e in eps:
        st = e.get("test_status", "Not tested")
        counts[st] = counts.get(st, 0) + 1

    print(f"API Atlas status ({out_dir}): {len(eps)} endpoints, {len(cases)} test cases")
    for st in ("Passed", "Partial", "Failed", "Needs retest", "Blocked", "Not tested", "Removed"):
        if counts.get(st, 0):
            print(f"  {st}: {counts[st]}")
    untested = [e["api_id"] for e in eps if e.get("test_status") in ("Not tested", "Needs retest", "Failed", "Blocked")]
    if untested:
        print("Attention endpoints:")
        for aid in untested[:25]:
            print(f"  - {aid}")
    return 0


def main(argv: list[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    if not args_list or args_list[0] in ("-h", "--help"):
        print(
            f"api-atlas v{__version__}\n\n"
            "Commands:\n"
            "  install       Install the api-atlas skill into coding agents (Claude, Antigravity, Cursor, Windsurf, Codex)\n"
            "  uninstall     Remove the installed api-atlas skill\n"
            "  path          Print path to the bundled api-atlas skill directory\n"
            "  sync          Run discover + merge + render in one pass\n"
            "  discover      Scan code, OpenAPI, Postman, HAR, and access logs into inventory.json\n"
            "  merge         Merge discovered endpoints into endpoints.csv and test-cases.csv\n"
            "  render        Generate Markdown and Mermaid documentation views\n"
            "  test          Execute live HTTP tests in dependency order with safety gates\n"
            "  update-case   Manually update a test case status (e.g. from external runs)\n"
            "  export        Export runnable test scripts (bash, pytest, node)\n"
            "  status        Print coverage summary and untested/failing endpoints\n"
        )
        return 0

    if args_list[0] in ("-v", "--version"):
        print(f"api-atlas {__version__}")
        return 0

    cmd, rest = args_list[0], args_list[1:]

    if cmd == "path":
        print(get_bundled_skill_dir())
        return 0

    if cmd == "install":
        p = argparse.ArgumentParser(prog="api-atlas install")
        p.add_argument("--agent", action="append", default=[], help="claude, antigravity, agents, cursor, windsurf, codex, or all")
        p.add_argument("--local", action="store_true", help="Install in current project workspace instead of home directory")
        p.add_argument("--global", dest="is_global", action="store_true", help="Install in user global directory (default)")
        p.add_argument("--dest", default="", help="Custom target directory")
        p.add_argument("--dry-run", action="store_true", help="Show resolved target paths without writing files")
        ns = p.parse_args(rest)
        targets = install_skill(agents=ns.agent or None, local=ns.local, dest=ns.dest, dry_run=ns.dry_run)
        verb = "Would install" if ns.dry_run else "Installed"
        for name, target in targets:
            print(f"{verb} api-atlas skill ({name}) -> {target}")
        return 0

    if cmd == "uninstall":
        p = argparse.ArgumentParser(prog="api-atlas uninstall")
        p.add_argument("--agent", action="append", default=[], help="Target agent(s) or all")
        p.add_argument("--local", action="store_true", help="Uninstall from project workspace")
        p.add_argument("--dest", default="", help="Custom target directory")
        ns = p.parse_args(rest)
        results = uninstall_skill(agents=ns.agent or None, local=ns.local, dest=ns.dest)
        for name, target, removed in results:
            state = "Removed" if removed else "Not found"
            print(f"{state} ({name}): {target}")
        return 0

    _load_scripts()
    if cmd == "discover":
        from discover import main as d_main  # noqa: E402
        return d_main(rest)
    if cmd == "merge":
        from merge_csv import main as m_main  # noqa: E402
        return m_main(rest)
    if cmd == "render":
        from render import main as r_main  # noqa: E402
        return r_main(rest)
    if cmd == "test":
        from run_tests import main as t_main  # noqa: E402
        return t_main(rest)
    if cmd == "update-case":
        from run_tests import main as t_main  # noqa: E402
        # Convenience wrapper ensuring --set-status is accepted either via --status or --set-status
        patched: list[str] = []
        i = 0
        while i < len(rest):
            if rest[i] == "--status":
                patched.append("--set-status")
            else:
                patched.append(rest[i])
            i += 1
        return t_main(patched)
    if cmd == "export":
        from export_tests import main as e_main  # noqa: E402
        return e_main(rest)
    if cmd == "status":
        p = argparse.ArgumentParser(prog="api-atlas status")
        p.add_argument("project_dir", nargs="?", default=".")
        p.add_argument("--out-dir", default="")
        ns = p.parse_args(rest)
        out_dir = Path(ns.out_dir).resolve() if ns.out_dir else (Path(ns.project_dir).resolve() / "api-atlas")
        return _cmd_status(out_dir)
    if cmd == "sync":
        p = argparse.ArgumentParser(prog="api-atlas sync")
        p.add_argument("project_dir", nargs="?", default=".")
        p.add_argument("--out-dir", default="")
        p.add_argument("--split-threshold", type=int, default=18)
        ns = p.parse_args(rest)
        proj = Path(ns.project_dir).resolve()
        out_dir = Path(ns.out_dir).resolve() if ns.out_dir else (proj / "api-atlas")
        out_dir.mkdir(parents=True, exist_ok=True)
        from discover import discover_project  # noqa: E402
        from merge_csv import merge_inventory  # noqa: E402
        from render import render_all  # noqa: E402

        inv = discover_project(proj)
        (out_dir / "inventory.json").write_text(json.dumps(inv, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        msum = merge_inventory(inv, out_dir)
        rsum = render_all(out_dir, split_threshold=ns.split_threshold)
        print(
            f"Synced {msum['total_endpoints']} endpoints (+{msum['added']} added, ~{msum['changed']} changed, -{msum['removed']} removed) "
            f"and rendered {len(rsum['files_written'])} views -> {out_dir}"
        )
        return 0

    print(f"Unknown command: {cmd}. Run `api-atlas --help`.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
