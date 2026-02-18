"""SBOM-like summary of dependencies."""

from __future__ import annotations

from pathlib import Path

from secscanner.dependencies.extractor import DependencyInfo, extract_dependencies


def build_sbom(root: Path) -> dict:
    """Build a minimal SBOM-style dict: list of { name, version, source }."""
    deps = extract_dependencies(root)
    return {
        "dependencies": [
            {"name": d.name, "version": d.version, "source": d.source_file}
            for d in deps
        ],
        "count": len(deps),
    }
