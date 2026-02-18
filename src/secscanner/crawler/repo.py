"""Repository crawler: walk repo, detect packages, collect entry points."""

from __future__ import annotations

from pathlib import Path
from typing import Sequence

try:
    from pathspec import PathSpec
    from pathspec.patterns import GitWildMatchPattern
except ImportError:
    PathSpec = None  # type: ignore
    GitWildMatchPattern = None  # type: ignore


def _load_gitignore(root: Path) -> PathSpec | None:
    if PathSpec is None or GitWildMatchPattern is None:
        return None
    gitignore = root / ".gitignore"
    if not gitignore.exists():
        return None
    lines = gitignore.read_text(encoding="utf-8", errors="replace").strip().splitlines()
    patterns = [p for p in lines if p.strip() and not p.strip().startswith("#")]
    if not patterns:
        return None
    return PathSpec.from_lines(GitWildMatchPattern, patterns)


def _should_skip(path: Path, relative_path: str, exclude_patterns: Sequence[str], gitignore: PathSpec | None) -> bool:
    parts = path.parts
    rel_normalized = relative_path.replace("\\", "/")
    for exc in exclude_patterns:
        if exc in parts or rel_normalized.startswith(exc + "/") or rel_normalized == exc:
            return True
    if gitignore and gitignore.match_file(relative_path):
        return True
    return False


def crawl_repository(
    root: Path,
    exclude_paths: Sequence[str] | None = None,
    respect_gitignore: bool = True,
) -> list[Path]:
    """
    Walk repository and return list of Python file paths to analyze.
    Detects packages (directories with __init__.py or pyproject.toml) and respects excludes.
    """
    if exclude_paths is None:
        exclude_paths = [".git", "__pycache__", ".venv", "venv", "node_modules", ".tox", "dist", "build"]
    root = root.resolve()
    gitignore = _load_gitignore(root) if respect_gitignore else None
    collected: list[Path] = []

    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if path.suffix != ".py":
            continue
        try:
            rel = path.relative_to(root)
            rel_str = str(rel).replace("\\", "/")
        except ValueError:
            continue
        if _should_skip(path, rel_str, exclude_paths, gitignore):
            continue
        collected.append(path)

    return sorted(collected)


def get_entry_points(root: Path) -> list[tuple[str, Path]]:
    """
    Collect entry points: __main__.py modules and console_scripts from pyproject.toml.
    Returns list of (name, path) for __main__ and (script_name, path) for scripts if discoverable.
    """
    entries: list[tuple[str, Path]] = []
    for main in root.rglob("__main__.py"):
        try:
            rel = main.relative_to(root)
            pkg = rel.parent
            if pkg.name == "__main__.py":
                name = "main"
            else:
                name = str(pkg).replace("\\", ".").replace("/", ".")
            entries.append((name, main))
        except ValueError:
            pass
    # Optional: parse pyproject.toml for [project.scripts] (tomllib in 3.11+)
    pyproject = root / "pyproject.toml"
    if pyproject.exists():
        try:
            import tomllib
            with open(pyproject, "rb") as f:
                data = tomllib.load(f)
        except ImportError:
            data = {}
        scripts = data.get("project", {}).get("scripts", {})
        for script_name in scripts:
            entries.append((f"script:{script_name}", pyproject))
    return entries
