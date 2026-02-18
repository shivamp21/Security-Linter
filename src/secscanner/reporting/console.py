"""Console output: summary and list of findings."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING

from secscanner.reporting.finding import Finding

if TYPE_CHECKING:
    from secscanner.ast_.model import ProjectModel


def print_console(findings: list[Finding], model: "ProjectModel | None" = None) -> None:
    """Print summary and findings to stdout."""
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        sev = f.severity.lower()
        if sev in counts:
            counts[sev] += 1

    print("\n=== SecScanner Report ===\n")
    if model:
        print(f"Scanned {len(model.modules)} files\n")
    print(f"Findings: {len(findings)} total")
    print(f"  Critical: {counts['critical']}, High: {counts['high']}, Medium: {counts['medium']}, Low: {counts['low']}\n")

    for f in findings:
        path_str = str(f.path)
        if model and model.root:
            try:
                path_str = str(Path(f.path).relative_to(model.root))
            except ValueError:
                pass
        print(f"  [{f.severity.upper()}] {f.rule_id}: {f.message}")
        print(f"    {path_str}:{f.line}")
        if f.snippet:
            print(f"    > {f.snippet[:80]}{'...' if len(f.snippet) > 80 else ''}")
        if f.fix:
            print(f"    Fix: {f.fix[:100]}{'...' if len(f.fix) > 100 else ''}")
        print()
