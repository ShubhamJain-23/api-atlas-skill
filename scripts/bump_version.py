#!/usr/bin/env python3
"""Single-source-of-truth SemVer manager, skill bundle syncer, and .skill packager."""

from __future__ import annotations

import argparse
import datetime
import json
import re
import shutil
import sys
import zipfile
from pathlib import Path

REPO_DIR = Path(__file__).resolve().parent.parent
SKILL_DIR = REPO_DIR / "skills" / "api-atlas"
PKG_SKILL_DIR = REPO_DIR / "api_atlas" / "skill_data"
VERSION_FILE = REPO_DIR / "VERSION"
SKILL_MD = SKILL_DIR / "SKILL.md"
CHANGELOG_MD = REPO_DIR / "CHANGELOG.md"
README_MD = REPO_DIR / "README.md"
PACKAGE_JSON = REPO_DIR / "package.json"
PYPROJECT_TOML = REPO_DIR / "pyproject.toml"
INIT_PY = REPO_DIR / "api_atlas" / "__init__.py"

SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")


def read_version() -> str:
    return VERSION_FILE.read_text(encoding="utf-8").strip()


def sync_skill_bundle() -> int:
    """Mirror skills/api-atlas -> api_atlas/skill_data cleanly (no __pycache__)."""
    if PKG_SKILL_DIR.exists():
        shutil.rmtree(PKG_SKILL_DIR)

    def _ignore(_d: str, names: list[str]) -> set[str]:
        return {n for n in names if n == "__pycache__" or n.endswith(".pyc")}

    shutil.copytree(SKILL_DIR, PKG_SKILL_DIR, ignore=_ignore)
    return sum(1 for p in PKG_SKILL_DIR.rglob("*") if p.is_file())


def check_bundle_parity() -> list[str]:
    """Verify skills/api-atlas and api_atlas/skill_data are byte-for-byte identical."""
    errs: list[str] = []
    src_files = {
        p.relative_to(SKILL_DIR).as_posix(): p
        for p in SKILL_DIR.rglob("*")
        if p.is_file() and "__pycache__" not in p.parts and not p.name.endswith(".pyc")
    }
    dst_files = {
        p.relative_to(PKG_SKILL_DIR).as_posix(): p
        for p in PKG_SKILL_DIR.rglob("*")
        if p.is_file() and "__pycache__" not in p.parts and not p.name.endswith(".pyc")
    }
    for rel in sorted(set(src_files) - set(dst_files)):
        errs.append(f"Missing in api_atlas/skill_data: {rel}")
    for rel in sorted(set(dst_files) - set(src_files)):
        errs.append(f"Extra in api_atlas/skill_data: {rel}")
    for rel in sorted(set(src_files) & set(dst_files)):
        if src_files[rel].read_bytes() != dst_files[rel].read_bytes():
            errs.append(f"Bundle drift in {rel}")
    return errs


def check_consistency() -> list[str]:
    v = read_version()
    errors: list[str] = []
    if not SEMVER_RE.match(v):
        errors.append(f"VERSION '{v}' is not valid SemVer X.Y.Z")

    if not re.search(rf"^version:\s*{re.escape(v)}\s*$", SKILL_MD.read_text(encoding="utf-8"), flags=re.MULTILINE):
        errors.append(f"skills/api-atlas/SKILL.md missing 'version: {v}'")

    pkg = json.loads(PACKAGE_JSON.read_text(encoding="utf-8"))
    if pkg.get("version") != v:
        errors.append(f"package.json version '{pkg.get('version')}' != '{v}'")

    pyproj = PYPROJECT_TOML.read_text(encoding="utf-8")
    if not re.search(rf'^version\s*=\s*"{re.escape(v)}"', pyproj, flags=re.MULTILINE):
        errors.append(f"pyproject.toml missing version = \"{v}\"")

    init_txt = INIT_PY.read_text(encoding="utf-8")
    if f'__version__ = "{v}"' not in init_txt:
        errors.append(f"api_atlas/__init__.py missing __version__ = \"{v}\"")

    if f"## [{v}]" not in CHANGELOG_MD.read_text(encoding="utf-8"):
        errors.append(f"CHANGELOG.md missing heading '## [{v}]'")

    if README_MD.exists() and f"v{v}" not in README_MD.read_text(encoding="utf-8"):
        errors.append(f"README.md missing 'v{v}'")

    errors.extend(check_bundle_parity())
    return errors


def package_skill() -> Path:
    out_zip = REPO_DIR / "api-atlas.skill"
    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fpath in sorted(SKILL_DIR.rglob("*")):
            if fpath.is_file() and "__pycache__" not in fpath.parts and not fpath.name.endswith(".pyc"):
                rel = "api-atlas/" + fpath.relative_to(SKILL_DIR).as_posix()
                zf.write(fpath, rel)
    return out_zip


def _bump_semver(current: str, target: str) -> str:
    if SEMVER_RE.match(target):
        return target
    major, minor, patch = (int(x) for x in current.split("."))
    if target == "major":
        return f"{major + 1}.0.0"
    if target == "minor":
        return f"{major}.{minor + 1}.0"
    if target == "patch":
        return f"{major}.{minor}.{patch + 1}"
    raise ValueError(f"Unsupported bump target: {target}")


def apply_bump(target: str, note: str, do_package: bool) -> None:
    old = read_version()
    new = _bump_semver(old, target)
    today = datetime.date.today().isoformat()

    VERSION_FILE.write_text(new + "\n", encoding="utf-8")
    for path, pat, repl in [
        (SKILL_MD, r"^version:\s*\S+", f"version: {new}"),
        (PYPROJECT_TOML, r'^version\s*=\s*"[^"]+"', f'version = "{new}"'),
        (INIT_PY, r'^__version__\s*=\s*"[^"]+"', f'__version__ = "{new}"'),
    ]:
        txt = path.read_text(encoding="utf-8")
        path.write_text(re.sub(pat, repl, txt, count=1, flags=re.MULTILINE), encoding="utf-8")

    pkg = json.loads(PACKAGE_JSON.read_text(encoding="utf-8"))
    pkg["version"] = new
    PACKAGE_JSON.write_text(json.dumps(pkg, indent=2) + "\n", encoding="utf-8")

    chg = CHANGELOG_MD.read_text(encoding="utf-8")
    if f"## [{new}]" not in chg:
        entry = f"## [{new}] - {today}\n### Changed\n- {note or 'Version bump.'}\n\n"
        anchor = re.search(r"^## \[", chg, flags=re.MULTILINE)
        idx = anchor.start() if anchor else len(chg)
        chg = (chg[:idx] + entry + chg[idx:]) if anchor else (chg.rstrip() + "\n\n" + entry)
        CHANGELOG_MD.write_text(chg, encoding="utf-8")

    if README_MD.exists():
        README_MD.write_text(README_MD.read_text(encoding="utf-8").replace(f"v{old}", f"v{new}"), encoding="utf-8")

    sync_skill_bundle()
    print(f"Bumped api-atlas: {old} -> {new}")
    if do_package:
        print(f"Packaged {package_skill()}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Manage SemVer versioning and bundle syncing for api-atlas.")
    parser.add_argument("target", nargs="?", help="major | minor | patch | X.Y.Z")
    parser.add_argument("--check", action="store_true", help="Check version consistency and skill bundle parity")
    parser.add_argument("--sync", action="store_true", help="Sync skills/api-atlas -> api_atlas/skill_data")
    parser.add_argument("--package", action="store_true", help="Build api-atlas.skill archive")
    parser.add_argument("--note", default="", help="Changelog bullet when bumping version")
    args = parser.parse_args(argv)

    if args.sync:
        cnt = sync_skill_bundle()
        print(f"Synced {cnt} skill files into api_atlas/skill_data")
    if args.package and not args.target:
        pkg = package_skill()
        print(f"Packaged {pkg} (v{read_version()})")
    if args.check:
        errs = check_consistency()
        if errs:
            print("CONSISTENCY ERRORS:", file=sys.stderr)
            for e in errs:
                print(" -", e, file=sys.stderr)
            return 1
        print(f"OK: All manifests and skill bundle match v{read_version()}")
        return 0
    if args.target:
        apply_bump(args.target, args.note, args.package)
        return 0
    if not (args.sync or args.package):
        print(f"Current version: {read_version()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
