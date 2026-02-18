"""Suppression: baseline file and inline # secscanner: ignore."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Sequence

from secscanner.reporting.finding import Finding


def is_suppressed_by_inline(source_line: str, rule_id: str) -> bool:
    """True if line contains # secscanner: ignore [rule_id] or # nosec."""
    if "# nosec" in source_line or "# nosec-bear" in source_line:
        return True
    if "secscanner: ignore" in source_line or "secscanner:ignore" in source_line:
        if rule_id in source_line:
            return True
        if re.search(r"ignore\s*#?\s*$", source_line):
            return True
    return False


def load_baseline(path: Path) -> set[str]:
    """Load baseline file: each line is rule_id or rule_id:path:line fingerprint."""
    if not path.exists():
        return set()
    fingerprints: set[str] = set()
    for line in path.read_text(encoding="utf-8", errors="replace").strip().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        fingerprints.add(line)
    return fingerprints


def apply_baseline(findings: Sequence[Finding], baseline_path: Path) -> list[Finding]:
    """Filter out findings that are in the baseline (by rule_id or rule_id:path:line)."""
    baseline = load_baseline(baseline_path)
    result: list[Finding] = []
    for f in findings:
        fp = f"{f.rule_id}:{f.path}:{f.line}"
        if f.rule_id in baseline or fp in baseline:
            continue
        result.append(f)
    return result


def apply_inline_suppressions(findings: list[Finding]) -> list[Finding]:
    """Remove findings where the source line has # secscanner: ignore <rule_id> or # nosec."""
    result: list[Finding] = []
    for f in findings:
        try:
            lines = Path(f.path).read_text(encoding="utf-8", errors="replace").splitlines()
            if 1 <= f.line <= len(lines):
                if is_suppressed_by_inline(lines[f.line - 1], f.rule_id):
                    continue
        except OSError:
            pass
        result.append(f)
    return result
