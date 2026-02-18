"""Load YAML-defined pattern rules (id, pattern, message, severity)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import yaml

from secscanner.reporting.finding import Finding


def load_yaml_rules(path: Path) -> list[dict[str, Any]]:
    """Load rule definitions from a YAML file. Returns list of { id, pattern, message, severity }."""
    if not path.exists():
        return []
    data = yaml.safe_load(path.read_text(encoding="utf-8", errors="replace"))
    if not data:
        return []
    rules = data.get("rules", data) if isinstance(data, dict) else []
    if isinstance(rules, list):
        return [r for r in rules if isinstance(r, dict) and r.get("id") and r.get("pattern")]
    return []


def run_yaml_rule(
    rule: dict[str, Any],
    path: Path,
    source: str,
) -> list[Finding]:
    """Run a single YAML rule (regex pattern) on file content; return findings."""
    pattern = rule.get("pattern")
    if not pattern:
        return []
    try:
        rx = re.compile(pattern)
    except re.error:
        return []
    message = rule.get("message", "Pattern match")
    severity = rule.get("severity", "medium")
    rule_id = rule.get("id", "YAML")
    findings: list[Finding] = []
    for i, line in enumerate(source.splitlines(), 1):
        for m in rx.finditer(line):
            findings.append(
                Finding(
                    rule_id=rule_id,
                    message=message,
                    path=path,
                    line=i,
                    snippet=line.strip()[:200],
                    severity=severity,
                    category=rule.get("category", "custom"),
                    why=rule.get("why", ""),
                    fix=rule.get("fix", ""),
                )
            )
    return findings


def discover_rules_dirs(root: Path) -> list[Path]:
    """Discover rules/ directory and optional user rules paths."""
    candidates = [root / "rules", root / ".secscanner" / "rules", Path("rules")]
    return [p for p in candidates if p.exists() and p.is_dir()]
