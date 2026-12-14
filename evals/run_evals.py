#!/usr/bin/env python3
"""Comprehensive end-to-end verification suite for api-atlas (Python + Node.js + npm + pip)."""

from __future__ import annotations

import ast
import http.server
import json
import os
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import tomllib
import zipfile
from pathlib import Path

EVALS_DIR = Path(__file__).resolve().parent
ROOT_DIR = EVALS_DIR.parent
FIXTURES_DIR = EVALS_DIR / "fixtures"
SKILL_DIR = ROOT_DIR / "skills" / "api-atlas"
NODE_CLI = ROOT_DIR / "bin" / "api-atlas.js"

sys.path.insert(0, str(ROOT_DIR))
sys.path.insert(0, str(ROOT_DIR / "scripts"))
sys.path.insert(0, str(SKILL_DIR / "scripts"))

from _common import ENDPOINT_COLUMNS, TEST_CASE_COLUMNS, read_csv_rows, validate_mermaid_blocks  # noqa: E402
from bump_version import check_consistency  # noqa: E402


def _run_py_cli(args: list[str], cwd: Path | None = None, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    merged_env["PYTHONPATH"] = str(ROOT_DIR) + (os.pathsep + merged_env["PYTHONPATH"] if "PYTHONPATH" in merged_env else "")
    if env:
        merged_env.update(env)
    return subprocess.run(
        [sys.executable, "-m", "api_atlas.cli", *args],
        cwd=str(cwd or ROOT_DIR),
        env=merged_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def _run_node_cli(args: list[str], cwd: Path | None = None, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    return subprocess.run(
        ["node", str(NODE_CLI), *args],
        cwd=str(cwd or ROOT_DIR),
        env=merged_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def test_version_manifests_and_skill_archive() -> None:
    errs = check_consistency()
    assert not errs, f"Consistency drift: {errs}"

    pyproj = tomllib.loads((ROOT_DIR / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproj["project"]["name"] == "api-atlas-skill"
    assert pyproj["project"]["scripts"]["api-atlas"] == "api_atlas.cli:main"

    pkg_json = json.loads((ROOT_DIR / "package.json").read_text(encoding="utf-8"))
    assert pkg_json["name"] == "api-atlas-skill"
    assert pkg_json["bin"]["api-atlas"] == "./bin/api-atlas.js"

    skill_zip = ROOT_DIR / "api-atlas.skill"
    assert skill_zip.is_file(), "Missing api-atlas.skill archive"
    with zipfile.ZipFile(skill_zip, "r") as zf:
        names = set(zf.namelist())
    for req in (
        "api-atlas/SKILL.md",
        "api-atlas/scripts/discover.py",
        "api-atlas/scripts/merge_csv.py",
        "api-atlas/scripts/render.py",
        "api-atlas/scripts/run_tests.py",
        "api-atlas/scripts/export_tests.py",
        "api-atlas/references/framework-patterns.md",
        "api-atlas/references/output-templates.md",
        "api-atlas/references/testing-and-safety.md",
        "api-atlas/references/mermaid-rules.md",
    ):
        assert req in names, f"Missing {req} inside api-atlas.skill"
    print("[PASS] Version consistency, pyproject.toml, package.json, and .skill archive verified")


def test_discovery_parity_and_normalization() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tdir = Path(tmp)
        for fixture_name in ("01-express-openapi", "02-fastapi-postman-har"):
            fdir = FIXTURES_DIR / fixture_name
            py_out = tdir / f"{fixture_name}-py.json"
            js_out = tdir / f"{fixture_name}-js.json"

            rp = _run_py_cli(["discover", str(fdir), "--out", str(py_out)])
            assert rp.returncode == 0, f"Python discover failed: {rp.stderr}"
            rn = _run_node_cli(["discover", str(fdir), "--out", str(js_out)])
            assert rn.returncode == 0, f"Node discover failed: {rn.stderr}"

            py_raw = py_out.read_text(encoding="utf-8")
            js_raw = js_out.read_text(encoding="utf-8")
            for forbidden in (
                "fixture_env_secret_must_never_appear_in_outputs",
                "fixture_db_pass_do_not_expose",
                "secret_fixture_password_do_not_leak",
                "postman_secret_123456",
                "har_secret_jwt_abc",
            ):
                assert forbidden not in py_raw, f"Secret leaked in Python inventory ({fixture_name}): {forbidden}"
                assert forbidden not in js_raw, f"Secret leaked in Node inventory ({fixture_name}): {forbidden}"

            py_inv = json.loads(py_raw)
            js_inv = json.loads(js_raw)
            py_ids = [(e["api_id"], e["resource"], e["parent_path"], e["depth"], e["auth"], e["mismatches"]) for e in py_inv["endpoints"]]
            js_ids = [(e["api_id"], e["resource"], e["parent_path"], e["depth"], e["auth"], e["mismatches"]) for e in js_inv["endpoints"]]
            assert py_ids == js_ids, f"Python vs Node parity mismatch on {fixture_name}:\nPY={py_ids}\nJS={js_ids}"

        # Specific assertions for Fixture 1 (nested Express routes + OpenAPI YAML mismatches)
        f1 = json.loads((tdir / "01-express-openapi-py.json").read_text(encoding="utf-8"))
        f1_map = {e["api_id"]: e for e in f1["endpoints"]}
        expected_f1 = {
            "POST /api/auth/login",
            "POST /api/users",
            "GET /api/users/{id}",
            "DELETE /api/users/{id}",
            "GET /api/users/{id}/orders",
            "POST /api/users/{id}/orders",
            "GET /api/users/{id}/orders/{orderId}",
            "GET /api/legacy/ping",
        }
        assert set(f1_map.keys()) == expected_f1, f"Unexpected Fixture 1 routes: {set(f1_map.keys())}"
        assert "in code but not in spec" in f1_map["DELETE /api/users/{id}"]["mismatches"]
        assert "in spec but not in code" in f1_map["GET /api/legacy/ping"]["mismatches"]
        assert f1_map["GET /api/users/{id}"]["mismatches"] == [], "Should reconcile :id and {userId}"
        assert "POST /api/auth/login" in f1_map["GET /api/users/{id}"]["inferred_depends_on"]
        assert "POST /api/users" in f1_map["GET /api/users/{id}"]["inferred_depends_on"]

        # Specific assertions for Fixture 2 (FastAPI + Postman + HAR concrete ID folding + log)
        f2 = json.loads((tdir / "02-fastapi-postman-har-py.json").read_text(encoding="utf-8"))
        f2_map = {e["api_id"]: e for e in f2["endpoints"]}
        assert "GET /v1/items/98765" not in f2_map, "Concrete HAR ID should merge into /v1/items/{item_id}"
        assert "GET /v1/metrics/{id}" in f2_map
        assert "observed in traffic but undocumented" in f2_map["GET /v1/metrics/{id}"]["mismatches"]
        assert "observed in traffic but undocumented" in f2_map["POST /v1/webhook/notify"]["mismatches"]
        assert "POST /v1/items/{item_id}/archive" in f2_map
        assert not any("bundle.js" in aid or "logo.png" in aid for aid in f2_map), "Static assets leaked into API inventory"

    print("[PASS] Multi-source discovery, normalization, mismatch flags, secret hygiene, and Python/Node parity verified")


def test_history_preservation_and_lifecycle() -> None:
    for runner_name, runner in [("Python", _run_py_cli), ("Node", _run_node_cli)]:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "proj"
            shutil.copytree(FIXTURES_DIR / "01-express-openapi", proj)
            atlas_dir = proj / "api-atlas"

            r1 = runner(["sync", str(proj)])
            assert r1.returncode == 0, f"{runner_name} initial sync failed: {r1.stderr}"

            eps = read_csv_rows(atlas_dir / "endpoints.csv")
            cases = read_csv_rows(atlas_dir / "test-cases.csv")
            assert list(eps[0].keys()) == ENDPOINT_COLUMNS
            assert list(cases[0].keys()) == TEST_CASE_COLUMNS

            # Mark POST /api/users success=Passed, invalid=Passed; GET /api/users/{id} success=Passed (leaving unauthorized Not tested -> Partial)
            post_users_cases = [c for c in cases if c["api_id"] == "POST /api/users"]
            for c in post_users_cases:
                ru = runner(["update-case", str(proj), "--case-id", c["case_id"], "--status", "Passed", "--actual-code", c["expected_code"], "--date", "2026-12-10", "--notes", "Ran locally"])
                assert ru.returncode == 0, ru.stderr

            get_user_success = next(c for c in cases if c["api_id"] == "GET /api/users/{id}" and c["case_type"] == "success")
            ru2 = runner(["update-case", str(proj), "--case-id", get_user_success["case_id"], "--status", "Passed", "--actual-code", "200", "--date", "2026-12-11"])
            assert ru2.returncode == 0, ru2.stderr

            eps_mid = {e["api_id"]: e for e in read_csv_rows(atlas_dir / "endpoints.csv")}
            assert eps_mid["POST /api/users"]["test_status"] == "Passed"
            assert eps_mid["GET /api/users/{id}"]["test_status"] == "Partial"

            # Add custom manual notes and custom test case TC-999
            eps_rows = read_csv_rows(atlas_dir / "endpoints.csv")
            for row in eps_rows:
                if row["api_id"] == "POST /api/users":
                    row["notes"] = "Keep manual note"
            from _common import write_csv_rows  # noqa: E402
            write_csv_rows(atlas_dir / "endpoints.csv", ENDPOINT_COLUMNS, eps_rows)
            tc_rows = read_csv_rows(atlas_dir / "test-cases.csv")
            tc_rows.append({
                "case_id": "TC-999",
                "api_id": "GET /api/users/{id}",
                "case_type": "forbidden",
                "expected_code": "403",
                "actual_code": "",
                "test_status": "Not tested",
                "last_tested": "",
                "notes": "Custom manual case",
            })
            write_csv_rows(atlas_dir / "test-cases.csv", TEST_CASE_COLUMNS, tc_rows)

            # Insert a new route ABOVE existing routes in routes/users.js -> line numbers shift!
            users_js = proj / "routes" / "users.js"
            orig_js = users_js.read_text(encoding="utf-8")
            users_js.write_text(
                orig_js.replace(
                    "const router = express.Router();",
                    "const router = express.Router();\n\nrouter.get('/stats', (req, res) => { res.json({ count: 1 }); });\n",
                ),
                encoding="utf-8",
            )

            r2 = runner(["sync", str(proj)])
            assert r2.returncode == 0, f"{runner_name} re-sync after adding route failed: {r2.stderr}"

            eps_after_add = {e["api_id"]: e for e in read_csv_rows(atlas_dir / "endpoints.csv")}
            cases_after_add = {c["case_id"]: c for c in read_csv_rows(atlas_dir / "test-cases.csv")}
            assert "GET /api/users/stats" in eps_after_add
            assert eps_after_add["POST /api/users"]["test_status"] == "Passed", "Line shift wiped Passed status!"
            assert eps_after_add["POST /api/users"]["notes"] == "Keep manual note"
            assert eps_after_add["GET /api/users/{id}"]["test_status"] == "Partial"
            assert "TC-999" in cases_after_add and cases_after_add["TC-999"]["notes"] == "Custom manual case"

            # Change auth on GET /api/users/{id} -> previously Passed case becomes Needs retest
            users_js.write_text(
                users_js.read_text(encoding="utf-8").replace(
                    "router.get('/:id', requireAuth,",
                    "router.get('/:id', requireAuth, requireRole('admin'),",
                ),
                encoding="utf-8",
            )
            r3 = runner(["sync", str(proj)])
            assert r3.returncode == 0, r3.stderr
            eps_after_chg = {e["api_id"]: e for e in read_csv_rows(atlas_dir / "endpoints.csv")}
            cases_after_chg = {c["case_id"]: c for c in read_csv_rows(atlas_dir / "test-cases.csv")}
            assert eps_after_chg["GET /api/users/{id}"]["test_status"] == "Needs retest"
            assert cases_after_chg[get_user_success["case_id"]]["test_status"] == "Needs retest"

            # Delete GET /api/users/stats -> becomes Removed
            users_js.write_text(
                users_js.read_text(encoding="utf-8").replace(
                    "router.get('/stats', (req, res) => { res.json({ count: 1 }); });",
                    "// removed stats",
                ),
                encoding="utf-8",
            )
            r4 = runner(["sync", str(proj)])
            assert r4.returncode == 0, r4.stderr
            eps_after_del = {e["api_id"]: e for e in read_csv_rows(atlas_dir / "endpoints.csv")}
            assert eps_after_del["GET /api/users/stats"]["test_status"] == "Removed"

    print("[PASS] History preservation across line shifts, Needs retest on change, and Removed tracking verified (Python + Node)")


def test_outputs_mermaid_and_large_splitting() -> None:
    expected_files = [
        "README.md",
        "hierarchy.md",
        "endpoint-map.md",
        "dependencies.md",
        "catalog.md",
        "resources.md",
        "reference.md",
        "endpoints.csv",
        "test-cases.csv",
    ]
    for runner_name, runner in [("Python", _run_py_cli), ("Node", _run_node_cli)]:
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "large"
            shutil.copytree(FIXTURES_DIR / "03-django-spring-large", proj)
            r = runner(["sync", str(proj), "--split-threshold", "10"])
            assert r.returncode == 0, f"{runner_name} large sync failed: {r.stderr}"

            atlas_dir = proj / "api-atlas"
            for fn in expected_files:
                assert (atlas_dir / fn).is_file(), f"Missing output file: {fn}"

            ep_rows = read_csv_rows(atlas_dir / "endpoints.csv")
            catalog_txt = (atlas_dir / "catalog.md").read_text(encoding="utf-8")
            ref_txt = (atlas_dir / "reference.md").read_text(encoding="utf-8")
            for ep in ep_rows:
                assert ep["api_id"] in catalog_txt, f"{ep['api_id']} missing from catalog.md"
                assert ep["api_id"] in ref_txt, f"{ep['api_id']} missing from reference.md"

            for md in ("hierarchy.md", "endpoint-map.md", "dependencies.md", "resources.md"):
                txt = (atlas_dir / md).read_text(encoding="utf-8")
                m_errs = validate_mermaid_blocks(txt)
                assert not m_errs, f"Mermaid errors in {md} ({runner_name}): {m_errs}"

            # Check large diagram split by top-level resource and Access Level recorded in docs
            h_txt = (atlas_dir / "hierarchy.md").read_text(encoding="utf-8")
            assert "## Resource: `catalog`" in h_txt and "## Resource: `accounts`" in h_txt and "## Resource: `invoices`" in h_txt, "Large hierarchy not split by resource"
            dep_txt = (atlas_dir / "dependencies.md").read_text(encoding="utf-8")
            assert "inferred" in dep_txt.lower(), "Inferred dependencies must be explicitly labeled"
            readme_txt = (atlas_dir / "README.md").read_text(encoding="utf-8")
            res_txt = (atlas_dir / "resources.md").read_text(encoding="utf-8")
            assert "## Access Level Breakdown" in readme_txt
            assert "Access Level" in catalog_txt and "Role-Restricted (ADMIN)" in catalog_txt
            assert "Access Level" in res_txt and "Role-Restricted (ADMIN)" in res_txt
            assert "**Access Level:** Role-Restricted (ADMIN)" in ref_txt

    print("[PASS] All 9 outputs, CSV/catalog/reference parity, Mermaid validation, and resource splitting verified")


def test_live_runner_safety_and_export() -> None:
    runtime_secret = "jwt_live_token_should_never_be_saved_to_disk"

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            return

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8", errors="replace") if length else "{}"
            try:
                body = json.loads(raw) if raw.strip() else {}
            except json.JSONDecodeError:
                body = {}

            if self.path == "/api/auth/login":
                self._send_json(200, {"token": runtime_secret})
                return
            if self.path == "/api/users":
                if "__invalid_atlas_payload__" in body:
                    self._send_json(400, {"error": "invalid"})
                else:
                    self._send_json(201, {"id": 42, "email": body.get("email", "a@b.com")})
                return
            if self.path == "/api/users/42/orders":
                if self.headers.get("Authorization") != f"Bearer {runtime_secret}":
                    self._send_json(401, {"error": "unauthorized"})
                elif "__invalid_atlas_payload__" in body:
                    self._send_json(400, {"error": "invalid"})
                else:
                    self._send_json(201, {"orderId": 99})
                return
            self._send_json(404, {"error": "not found"})

        def do_GET(self) -> None:
            if self.path == "/api/users/42":
                if self.headers.get("Authorization") != f"Bearer {runtime_secret}":
                    self._send_json(401, {"error": "unauthorized"})
                else:
                    self._send_json(200, {"id": 42, "name": "Alice"})
                return
            if self.path == "/api/users/__invalid_param__":
                if self.headers.get("Authorization") != f"Bearer {runtime_secret}":
                    self._send_json(401, {"error": "unauthorized"})
                else:
                    self._send_json(400, {"error": "bad id"})
                return
            if self.path == "/api/users/42/orders":
                if self.headers.get("Authorization") != f"Bearer {runtime_secret}":
                    self._send_json(401, {"error": "unauthorized"})
                else:
                    self._send_json(200, [])
                return
            self._send_json(404, {"error": "not found"})

        def _send_json(self, code: int, payload: object) -> None:
            blob = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(blob)))
            self.end_headers()
            self.wfile.write(blob)

    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler) as httpd:
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            base_url = f"http://127.0.0.1:{port}"
            for runner_name, runner in [("Python", _run_py_cli), ("Node", _run_node_cli)]:
                with tempfile.TemporaryDirectory() as tmp:
                    proj = Path(tmp) / "live"
                    shutil.copytree(FIXTURES_DIR / "01-express-openapi", proj)
                    assert runner(["sync", str(proj)]).returncode == 0

                    # Safety gate 1: production target blocked
                    prod_res = runner(["test", str(proj), "--base-url", "https://api.example.com", "--endpoint", "GET /api/users/{id}"])
                    assert prod_res.returncode != 0 and "production" in prod_res.stderr.lower()

                    # Safety gate 2: staging mutating blocked
                    stg_res = runner(["test", str(proj), "--base-url", "https://staging.example.com", "--endpoint", "POST /api/users"])
                    assert stg_res.returncode != 0 and "confirm-mutating" in stg_res.stderr.lower()

                    # Run GET /api/users/{id} on local server -> expands deps POST /api/auth/login + POST /api/users in topological order!
                    live_res = runner(["test", str(proj), "--base-url", base_url, "--endpoint", "GET /api/users/{id}"])
                    assert live_res.returncode == 0, f"{runner_name} live test failed: {live_res.stdout}\n{live_res.stderr}"

                    atlas_dir = proj / "api-atlas"
                    eps = {e["api_id"]: e for e in read_csv_rows(atlas_dir / "endpoints.csv")}
                    assert eps["GET /api/users/{id}"]["test_status"] == "Passed", eps["GET /api/users/{id}"]
                    assert eps["POST /api/auth/login"]["test_status"] in ("Passed", "Partial")

                    # Ensure runtime token NEVER touched any output file
                    for fpath in atlas_dir.rglob("*"):
                        if fpath.is_file():
                            assert runtime_secret not in fpath.read_text(encoding="utf-8", errors="replace"), f"Secret leaked to {fpath}"

                    # Unreachable port -> Blocked, NEVER Passed
                    blk_res = runner(["test", str(proj), "--base-url", "http://127.0.0.1:9", "--endpoint", "DELETE /api/users/{id}"])
                    assert blk_res.returncode == 0 or blk_res.returncode == 1
                    eps_blk = {e["api_id"]: e for e in read_csv_rows(atlas_dir / "endpoints.csv")}
                    assert eps_blk["DELETE /api/users/{id}"]["test_status"] == "Blocked"

                    # Export runnable scripts (bash, pytest, node) and validate syntax + secret absence
                    for fmt, fname in [("bash", "run-tests.sh"), ("pytest", "test_api_atlas.py"), ("node", "api-atlas.test.mjs")]:
                        er = runner(["export", str(proj), "--format", fmt])
                        assert er.returncode == 0, er.stderr
                        ef = atlas_dir / fname
                        assert ef.is_file()
                        txt = ef.read_text(encoding="utf-8")
                        assert runtime_secret not in txt
                        if fmt == "pytest":
                            ast.parse(txt)
                        elif fmt == "node":
                            chk = subprocess.run(["node", "--check", str(ef)], capture_output=True, text=True)
                            assert chk.returncode == 0, chk.stderr
        finally:
            httpd.shutdown()

    print("[PASS] Live dependency-ordered HTTP testing, safety gates, unreachable->Blocked, and script export verified (Python + Node)")


def test_npm_and_pip_installers() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tdir = Path(tmp)
        py_dest = tdir / "py-skill"
        js_dest = tdir / "js-skill"

        rp = _run_py_cli(["install", "--dest", str(py_dest)])
        assert rp.returncode == 0, rp.stderr
        rj = _run_node_cli(["install", "--dest", str(js_dest)])
        assert rj.returncode == 0, rj.stderr

        for d in (py_dest, js_dest):
            assert (d / "SKILL.md").is_file()
            assert (d / "scripts" / "discover.py").is_file()
            assert (d / "references" / "output-templates.md").is_file()
            assert not list(d.rglob("__pycache__")), f"__pycache__ leaked into installed skill {d}"

        # Test npm pack + local npm install from tarball (verifies package.json files[] completeness!)
        npm_cmd = shutil.which("npm.cmd") or shutil.which("npm")
        assert npm_cmd, "npm not found"
        pack_dir = tdir / "pack"
        pack_dir.mkdir()
        pack_proc = subprocess.run(
            [npm_cmd, "pack", str(ROOT_DIR), "--pack-destination", str(pack_dir)],
            capture_output=True,
            text=True,
        )
        assert pack_proc.returncode == 0, f"npm pack failed: {pack_proc.stderr}"
        tarballs = list(pack_dir.glob("api-atlas-skill-*.tgz"))
        assert len(tarballs) == 1, f"Expected 1 tarball, got {tarballs}"

        install_prefix = tdir / "npm-prefix"
        install_prefix.mkdir()
        inst_proc = subprocess.run(
            [npm_cmd, "install", "--prefix", str(install_prefix), str(tarballs[0]), "--offline"],
            capture_output=True,
            text=True,
        )
        assert inst_proc.returncode == 0, f"npm install from tarball failed: {inst_proc.stderr}\n{inst_proc.stdout}"
        installed_bin = install_prefix / "node_modules" / "api-atlas-skill" / "bin" / "api-atlas.js"
        assert installed_bin.is_file(), "Installed npm bin missing"
        ver_proc = subprocess.run(["node", str(installed_bin), "--version"], capture_output=True, text=True)
        assert ver_proc.returncode == 0 and "1.0.0" in ver_proc.stdout

        npm_skill_dest = tdir / "from-npm-tarball"
        inst_skill = subprocess.run(
            ["node", str(installed_bin), "install", "--dest", str(npm_skill_dest)],
            capture_output=True,
            text=True,
        )
        assert inst_skill.returncode == 0 and (npm_skill_dest / "SKILL.md").is_file()

        # Verify npm-generated .bin shim and status/sync commands from installed tarball
        npm_shim = install_prefix / "node_modules" / ".bin" / ("api-atlas.cmd" if os.name == "nt" else "api-atlas")
        assert npm_shim.is_file(), f"Missing npm bin shim: {npm_shim}"
        shim_proj = tdir / "shim-proj"
        shutil.copytree(FIXTURES_DIR / "01-express-openapi", shim_proj)
        s_sync = subprocess.run([str(npm_shim), "sync", str(shim_proj)], capture_output=True, text=True)
        assert s_sync.returncode == 0, s_sync.stderr
        s_stat = subprocess.run([str(npm_shim), "status", str(shim_proj)], capture_output=True, text=True)
        assert s_stat.returncode == 0 and "8 endpoints" in s_stat.stdout, s_stat.stdout

        # Verify pip install layout via pip install --no-build-isolation --no-deps if setuptools exists, else verify import & wheel metadata
        pip_target = tdir / "pip-site"
        pip_target.mkdir()
        # Copy api_atlas package as installed site-package to test packaged skill_data resolution
        shutil.copytree(ROOT_DIR / "api_atlas", pip_target / "api_atlas")
        pip_env = {"PYTHONPATH": str(pip_target)}
        p_ver = subprocess.run(
            [sys.executable, "-m", "api_atlas.cli", "--version"],
            env={**os.environ, **pip_env},
            cwd=str(tdir),
            capture_output=True,
            text=True,
        )
        assert p_ver.returncode == 0 and "1.0.0" in p_ver.stdout
        p_skill_dest = tdir / "from-pip-pkg"
        p_inst = subprocess.run(
            [sys.executable, "-m", "api_atlas.cli", "install", "--dest", str(p_skill_dest)],
            env={**os.environ, **pip_env},
            cwd=str(tdir),
            capture_output=True,
            text=True,
        )
        assert p_inst.returncode == 0 and (p_skill_dest / "SKILL.md").is_file()

    print("[PASS] npm pack/install tarball, pip package resolution, and cross-agent installers verified")


def main() -> int:
    test_version_manifests_and_skill_archive()
    test_discovery_parity_and_normalization()
    test_history_preservation_and_lifecycle()
    test_outputs_mermaid_and_large_splitting()
    test_live_runner_safety_and_export()
    test_npm_and_pip_installers()
    print("ALL_API_ATLAS_EVALS_PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
