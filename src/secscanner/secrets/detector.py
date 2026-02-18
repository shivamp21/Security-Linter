"""Secret detector: regex + entropy, allowlist to reduce false positives."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from secscanner.secrets.patterns import PATTERNS, SAFE_PATTERNS
from secscanner.reporting.finding import Finding


def _is_safe(line: str, value: str) -> bool:
    """True if line/value looks like test/placeholder."""
    combined = (line + " " + value).lower()
    return any(s in combined for s in SAFE_PATTERNS)


def _entropy(s: str) -> float:
    """Simple entropy (0-1) for high-entropy strings."""
    if len(s) < 8:
        return 0.0
    from collections import Counter
    n = len(s)
    counts = Counter(s)
    e = 0.0
    for c in counts.values():
        p = c / n
        e -= p * (p and __import__("math").log2(p))
    return e / (4.0 * 2.0) if n else 0.0  # rough scale


class SecretDetector:
    def __init__(self, path: Path, source: str):
        self.path = path
        self.source = source
        self.lines = source.splitlines()
        self._findings: list[Finding] = []

    def run(self) -> list[Finding]:
        self._findings = []
        for i, line in enumerate(self.lines, 1):
            if " in text" in line or " in line" in line or ' in "' in line:
                continue  # skip lines that check for secret keywords (e.g. if "secret:" in text)
            for pattern, desc in PATTERNS:
                for m in pattern.finditer(line):
                    value = m.group(2) if m.lastindex and m.lastindex >= 2 else m.group(0)
                    if _is_safe(line, value):
                        continue
                    if len(value) < 12:
                        continue
                    self._findings.append(
                        Finding(
                            rule_id="SECRET",
                            message=f"Possible {desc} in source",
                            path=self.path,
                            line=i,
                            snippet=line.strip()[:200],
                            severity="critical",
                            category="secrets",
                            why="Secrets in source can be leaked via version control.",
                            fix="Use environment variables or a secrets manager.",
                        )
                    )
        return self._findings


def scan_file_for_secrets(path: Path) -> list[Finding]:
    """Scan a file for secret patterns; return findings."""
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    d = SecretDetector(path, source)
    return d.run()
