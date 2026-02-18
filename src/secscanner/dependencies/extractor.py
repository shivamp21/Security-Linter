"""Extract dependencies from requirements.txt, poetry.lock, Pipfile.lock."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator


@dataclass
class DependencyInfo:
    name: str
    version: str
    source_file: str
    line: int = 0


def _parse_requirements_txt(path: Path) -> Iterator[DependencyInfo]:
    if not path.exists():
        return
    for i, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        # name==version or name>=version etc.
        m = re.match(r"([a-zA-Z0-9_-]+)\s*([=<>!~]+)\s*([^\s#]+)", line)
        if m:
            yield DependencyInfo(name=m.group(1), version=m.group(3), source_file=str(path), line=i)
        else:
            m = re.match(r"([a-zA-Z0-9_-]+)", line)
            if m:
                yield DependencyInfo(name=m.group(1), version="", source_file=str(path), line=i)


def _parse_poetry_lock(path: Path) -> Iterator[DependencyInfo]:
    if not path.exists():
        return
    try:
        import yaml
        data = yaml.safe_load(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return
    packages = data.get("packages", []) if isinstance(data, dict) else []
    for p in packages:
        if isinstance(p, dict):
            name = p.get("name", "")
            version = p.get("version", "")
            if name:
                yield DependencyInfo(name=name, version=version, source_file=str(path))
        elif isinstance(p, str) and " " in p:
            parts = p.split()
            yield DependencyInfo(name=parts[0], version=parts[1] if len(parts) > 1 else "", source_file=str(path))


def _parse_pipfile_lock(path: Path) -> Iterator[DependencyInfo]:
    if not path.exists():
        return
    try:
        import json
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return
    default = data.get("default", {}) if isinstance(data, dict) else {}
    for name, spec in (default.items() if isinstance(default, dict) else []):
        version = ""
        if isinstance(spec, dict):
            version = spec.get("version", "") or ""
        elif isinstance(spec, str):
            version = spec
        yield DependencyInfo(name=name, version=version, source_file=str(path))


def extract_dependencies(root: Path) -> list[DependencyInfo]:
    """Collect all dependencies from known lock/requirement files under root."""
    deps: list[DependencyInfo] = []
    req = root / "requirements.txt"
    deps.extend(_parse_requirements_txt(req))
    poetry = root / "poetry.lock"
    deps.extend(_parse_poetry_lock(poetry))
    pipfile = root / "Pipfile.lock"
    deps.extend(_parse_pipfile_lock(pipfile))
    return deps
