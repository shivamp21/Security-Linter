"""Check dependencies against known vulnerabilities (optional pip-audit or stub)."""

from __future__ import annotations

from pathlib import Path

from secscanner.dependencies.extractor import DependencyInfo
from secscanner.reporting.finding import Finding


def check_advisories(root: Path, deps: list[DependencyInfo]) -> list[Finding]:
    """
    Optionally run pip-audit or call OSV API; for now return stub findings
    if we detect obviously old/insecure patterns.
    """
    findings: list[Finding] = []
    for d in deps:
        if d.version and _looks_old(d.name, d.version):
            findings.append(
                Finding(
                    rule_id="DEP-VULN",
                    message=f"Dependency {d.name}=={d.version} may have known vulnerabilities; run pip-audit",
                    path=Path(d.source_file),
                    line=d.line,
                    severity="medium",
                    category="dependencies",
                    why="Outdated packages often have known CVEs.",
                    fix="Run pip-audit and upgrade to patched versions.",
                )
            )
    return findings


def _looks_old(name: str, version: str) -> bool:
    """Heuristic: very old major version might be risky (stub)."""
    try:
        parts = version.replace("!", "").split(".")
        major = int(parts[0]) if parts else 0
        if major > 0 and major <= 1 and name in ("requests", "urllib3", "django", "flask"):
            return True
    except (ValueError, IndexError):
        pass
    return False
