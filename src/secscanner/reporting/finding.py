"""Finding dataclass: severity, location, snippet, guidance."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class Finding:
    """A single security finding."""

    rule_id: str
    message: str
    path: Path
    line: int
    column: int = 0
    snippet: str = ""
    severity: str = "medium"  # low, medium, high, critical
    confidence: float = 0.8
    category: str = "general"
    why: str = ""
    fix: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "message": self.message,
            "path": str(self.path),
            "line": self.line,
            "column": self.column,
            "snippet": self.snippet,
            "severity": self.severity,
            "confidence": self.confidence,
            "category": self.category,
            "why": self.why,
            "fix": self.fix,
            **self.extra,
        }
