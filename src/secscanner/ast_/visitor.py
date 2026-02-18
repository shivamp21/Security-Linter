"""Base AST visitor for rule implementations."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any, Iterator

from secscanner.reporting.finding import Finding


class BaseRuleVisitor(ast.NodeVisitor):
    """
    Base class for rule-specific visitors.
    Subclass and override visit_* to emit Finding objects via self.report().
    """

    rule_id: str = "BASE"
    rule_name: str = "Base rule"
    severity: str = "medium"
    category: str = "general"

    def __init__(self, path: Path, source_lines: list[str] | None = None):
        self.path = Path(path)
        self.source_lines = source_lines or []
        self._findings: list[Finding] = []

    def report(
        self,
        node: ast.AST,
        message: str,
        severity: str | None = None,
        confidence: float = 0.8,
        why: str = "",
        fix: str = "",
        **kwargs: Any,
    ) -> None:
        """Record a finding at the given node."""
        line = getattr(node, "lineno", 0)
        col = getattr(node, "col_offset", 0)
        snippet = ""
        if 1 <= line <= len(self.source_lines):
            snippet = self.source_lines[line - 1].strip()
        self._findings.append(
            Finding(
                rule_id=self.rule_id,
                message=message,
                path=self.path,
                line=line,
                column=col,
                snippet=snippet,
                severity=severity or self.severity,
                confidence=confidence,
                category=self.category,
                why=why,
                fix=fix,
                **kwargs,
            )
        )

    def findings(self) -> list[Finding]:
        return self._findings

    def run(self, tree: ast.AST) -> list[Finding]:
        """Visit tree and return list of findings."""
        self._findings = []
        self.visit(tree)
        return self._findings
