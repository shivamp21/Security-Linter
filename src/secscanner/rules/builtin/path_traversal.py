"""Path traversal: user-controlled path in open(), file ops."""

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


def _is_likely_user_input(node: ast.AST) -> bool:
    """Heuristic: name suggests request/user input."""
    if isinstance(node, ast.Name):
        return any(
            x in node.id.lower()
            for x in ("request", "input", "user", "param", "arg", "form", "query", "filename", "path")
        )
    if isinstance(node, ast.Attribute):
        if isinstance(node.value, ast.Name):
            return node.value.id.lower() == "request"
    return False


class PathTraversalRule(BaseRule):
    rule_id = "S006"
    rule_name = "Possible path traversal"
    severity = "high"
    category = "path_traversal"

    def visit_Call(self, node: ast.Call) -> None:
        name = _call_name(node)
        if not name:
            self.generic_visit(node)
            return
        if name == "open" or (isinstance(node.func, ast.Attribute) and node.func.attr == "open"):
            if node.args and _is_likely_user_input(node.args[0]):
                self.report(
                    node,
                    "open() with possibly user-controlled path; path traversal risk",
                    severity="high",
                    why="User-controlled paths can escape the intended directory (e.g. ../../../etc/passwd).",
                    fix="Validate and sanitize paths; use os.path.realpath and ensure path is under allowed root.",
                )
        self.generic_visit(node)
