"""Unsafe deserialization: pickle, yaml.load, marshal."""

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


class UnsafeDeserializationRule(BaseRule):
    rule_id = "S005"
    rule_name = "Unsafe deserialization"
    severity = "high"
    category = "deserialization"

    def visit_Call(self, node: ast.Call) -> None:
        name = _call_name(node)
        if not name:
            self.generic_visit(node)
            return
        if "pickle.loads" in name or name == "pickle.loads":
            self.report(
                node,
                "pickle.loads on untrusted data can lead to arbitrary code execution",
                severity="high",
                why="Pickle deserialization executes code; never use on untrusted input.",
                fix="Use JSON or other safe formats; if you must use pickle, ensure input is trusted.",
            )
        if "yaml.load(" in name or (name == "yaml.load" and node.args):
            # yaml.load without Loader= is unsafe
            has_loader = any(kw.arg == "Loader" for kw in node.keywords)
            if not has_loader:
                self.report(
                    node,
                    "yaml.load() without Loader= is unsafe; can instantiate arbitrary classes",
                    severity="high",
                    why="Default yaml.load allows arbitrary Python object construction.",
                    fix="Use yaml.safe_load() or yaml.load(..., Loader=yaml.SafeLoader).",
                )
        if "marshal.loads" in name:
            self.report(
                node,
                "marshal.loads is unsafe on untrusted data",
                severity="high",
                why="Marshal can lead to code execution; do not use on untrusted input.",
                fix="Use JSON or other safe deserialization.",
            )
        self.generic_visit(node)
