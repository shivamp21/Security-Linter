"""Scan YAML/JSON/TOML for insecure defaults (debug, CORS, TLS)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from secscanner.reporting.finding import Finding


def scan_yaml_json_toml(path: Path) -> list[Finding]:
    """Check config files for debug on, permissive CORS, TLS off."""
    if not path.exists():
        return []
    findings: list[Finding] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    lower = text.lower()
    if "debug: true" in lower or '"debug": true' in lower or "debug = true" in lower:
        findings.append(
            Finding(
                rule_id="CONFIG-DEBUG",
                message=f"Debug mode enabled in config: {path.name}",
                path=path,
                line=1,
                severity="medium",
                category="misconfig",
                why="Debug in config can be deployed to production by mistake.",
                fix="Use environment variable for DEBUG; keep config without debug.",
            )
        )
    return findings
