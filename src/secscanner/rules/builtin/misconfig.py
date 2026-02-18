"""Misconfiguration: debug in production, CORS, TLS (code-level hints)."""

from __future__ import annotations

import ast
from pathlib import Path

from secscanner.rules.base import BaseRule


def _call_name(node: ast.Call) -> str | None:
    if isinstance(node.func, ast.Attribute):
        if isinstance(node.func.value, ast.Name):
            return f"{node.func.value.id}.{node.func.attr}"
        return node.func.attr
    if isinstance(node.func, ast.Name):
        return node.func.id
    return None


class DebugEnabledRule(BaseRule):
    rule_id = "S011"
    rule_name = "Debug may be enabled in code"
    severity = "medium"
    category = "misconfig"

    def visit_Call(self, node: ast.Call) -> None:
        name = _call_name(node)
        if name and "run" in name and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            if node.func.value.id == "app" and node.func.attr == "run":
                for kw in node.keywords:
                    if kw.arg == "debug" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                        self.report(
                            node,
                            "app.run(debug=True) is insecure in production",
                            severity="medium",
                            why="Debug mode exposes stack traces and can allow arbitrary code execution.",
                            fix="Use debug=False in production; set via environment variable.",
                        )
        self.generic_visit(node)
