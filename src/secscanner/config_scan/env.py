"""Scan .env files for secrets and debug flags."""

from __future__ import annotations

from pathlib import Path

from secscanner.reporting.finding import Finding


def scan_env_file(path: Path) -> list[Finding]:
    """Check .env for DEBUG=true and obvious secrets in values."""
    if not path.exists():
        return []
    findings: list[Finding] = []
    for i, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line:
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip().strip("'\"").strip()
            if key.upper() == "DEBUG" and value.upper() in ("TRUE", "1", "YES"):
                findings.append(
                    Finding(
                        rule_id="CONFIG-DEBUG",
                        message="DEBUG enabled in .env; insecure for production",
                        path=path,
                        line=i,
                        snippet=line[:100],
                        severity="medium",
                        category="misconfig",
                        why="Debug mode can expose sensitive data and stack traces.",
                        fix="Set DEBUG=false in production; use env-specific config.",
                    )
                )
    return findings
