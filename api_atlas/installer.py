"""Cross-agent skill installer for API Atlas."""

from __future__ import annotations

import shutil
from pathlib import Path

AGENT_TARGETS = {
    "claude": (".claude/skills/api-atlas", ".claude/skills/api-atlas"),
    "antigravity": (".gemini/antigravity/skills/api-atlas", ".gemini/skills/api-atlas"),
    "agents": (".agents/skills/api-atlas", ".agents/skills/api-atlas"),
    "cursor": (".cursor/skills/api-atlas", ".cursor/skills/api-atlas"),
    "windsurf": (".codeium/windsurf/skills/api-atlas", ".windsurf/skills/api-atlas"),
    "codex": (".codex/skills/api-atlas", ".codex/skills/api-atlas"),
}

AGENT_ROOT_MARKERS = {
    "claude": ".claude",
    "antigravity": ".gemini/antigravity",
    "agents": ".agents",
    "cursor": ".cursor",
    "windsurf": ".codeium/windsurf",
    "codex": ".codex",
}


def get_bundled_skill_dir() -> Path:
    """Locate the bundled api-atlas skill directory."""
    pkg_skill = Path(__file__).resolve().parent / "skill_data"
    if (pkg_skill / "SKILL.md").is_file():
        return pkg_skill
    repo_skill = Path(__file__).resolve().parent.parent / "skills" / "api-atlas"
    if (repo_skill / "SKILL.md").is_file():
        return repo_skill
    raise FileNotFoundError("Could not locate bundled api-atlas skill directory (SKILL.md missing).")


def resolve_targets(
    agents: list[str] | None = None,
    local: bool = False,
    dest: str = "",
    home_dir: Path | None = None,
    cwd_dir: Path | None = None,
) -> list[tuple[str, Path]]:
    base = (cwd_dir or Path.cwd()) if local else (home_dir or Path.home())
    if dest:
        return [("custom", Path(dest).expanduser().resolve())]

    if not agents:
        detected: list[str] = []
        for key, marker in AGENT_ROOT_MARKERS.items():
            check_marker = f".{key}" if local and key in ("windsurf", "antigravity") else marker
            if local and key == "antigravity":
                check_marker = ".gemini"
            if (base / check_marker).exists():
                detected.append(key)
        selected = detected or (["agents"] if local else ["claude", "agents"])
    elif "all" in [a.lower() for a in agents]:
        selected = list(AGENT_TARGETS.keys())
    else:
        selected = []
        for raw in agents:
            for part in raw.split(","):
                name = part.strip().lower()
                if not name:
                    continue
                if name not in AGENT_TARGETS:
                    raise ValueError(
                        f"Unknown agent '{name}'. Supported: {', '.join(AGENT_TARGETS.keys())}, all"
                    )
                if name not in selected:
                    selected.append(name)

    out: list[tuple[str, Path]] = []
    for name in selected:
        g_rel, l_rel = AGENT_TARGETS[name]
        rel = l_rel if local else g_rel
        out.append((name, (base / rel).resolve()))
    return out


def _ignore_pycache(_dir: str, names: list[str]) -> set[str]:
    return {n for n in names if n == "__pycache__" or n.endswith(".pyc")}


def install_skill(
    agents: list[str] | None = None,
    local: bool = False,
    dest: str = "",
    dry_run: bool = False,
    home_dir: Path | None = None,
    cwd_dir: Path | None = None,
) -> list[tuple[str, Path]]:
    src = get_bundled_skill_dir()
    targets = resolve_targets(agents=agents, local=local, dest=dest, home_dir=home_dir, cwd_dir=cwd_dir)

    if not dry_run:
        for _, target in targets:
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.exists():
                shutil.rmtree(target)
            shutil.copytree(src, target, ignore=_ignore_pycache)
    return targets


def uninstall_skill(
    agents: list[str] | None = None,
    local: bool = False,
    dest: str = "",
    home_dir: Path | None = None,
    cwd_dir: Path | None = None,
) -> list[tuple[str, Path, bool]]:
    targets = resolve_targets(agents=agents, local=local, dest=dest, home_dir=home_dir, cwd_dir=cwd_dir)
    results: list[tuple[str, Path, bool]] = []
    for name, target in targets:
        if target.exists():
            shutil.rmtree(target)
            results.append((name, target, True))
        else:
            results.append((name, target, False))
    return results
