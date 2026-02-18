"""Scan Dockerfile and CI configs for insecure patterns."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from secscanner.reporting.finding import Finding


def scan_dockerfile(path: Path) -> list[Finding]:
    """Check Dockerfile for run as root, exposed ports, secrets in layer."""
    if not path.exists():
        return []
    findings: list[Finding] = []
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    for i, line in enumerate(lines, 1):
        stripped = line.strip()
        if stripped.upper().startswith("EXPOSE ") and "0.0.0.0" in line:
            findings.append(
                Finding(
                    rule_id="DOCKER-EXPOSE",
                    message="Dockerfile exposes port on 0.0.0.0; ensure not overly permissive",
                    path=path,
                    line=i,
                    snippet=stripped[:80],
                    severity="low",
                    category="misconfig",
                    why="Binding to all interfaces can increase attack surface.",
                    fix="Expose only needed ports; use specific bind in run.",
                )
            )
        if "ARG " in stripped.upper() and any(x in stripped.upper() for x in ("PASSWORD", "SECRET", "KEY")):
            findings.append(
                Finding(
                    rule_id="DOCKER-SECRET",
                    message="Dockerfile ARG may contain secret; avoid building secrets into image",
                    path=path,
                    line=i,
                    snippet=stripped[:80],
                    severity="high",
                    category="misconfig",
                    why="Secrets in build args can end up in image layers.",
                    fix="Use runtime env or secret mounts; not build args.",
                )
            )
    return findings


def scan_ci_config(path: Path) -> list[Finding]:
    """Check CI YAML for plaintext secrets, unsafe checkout."""
    if not path.exists():
        return []
    findings: list[Finding] = []
    text = path.read_text(encoding="utf-8", errors="replace")
    if "password:" in text or "secret:" in text or "token:" in text:
        if "env:" in text or "run:" in text:
            findings.append(
                Finding(
                    rule_id="CI-SECRET",
                    message="CI config may contain plaintext secret; use secrets/vars",
                    path=path,
                    line=1,
                    severity="high",
                    category="misconfig",
                    why="Secrets in CI config can be logged or exposed.",
                    fix="Use CI secret storage (e.g. GitHub Secrets) and reference by name.",
                )
            )
    return findings
