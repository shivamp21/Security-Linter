"""Dependency extraction and advisory checking."""

from secscanner.dependencies.extractor import extract_dependencies, DependencyInfo
from secscanner.dependencies.sbom import build_sbom
from secscanner.dependencies.advisory import check_advisories

__all__ = [
    "extract_dependencies",
    "DependencyInfo",
    "build_sbom",
    "check_advisories",
]
