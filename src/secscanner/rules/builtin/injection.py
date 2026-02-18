"""Injection rules: SQL, shell, template."""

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


def _has_string_format(node: ast.Call) -> bool:
    """Check if any argument uses % or .format() or f-string (dangerous for SQL/shell)."""
    for arg in node.args:
        if isinstance(arg, ast.BinOp) and isinstance(arg.op, ast.Mod):
            return True
        if isinstance(arg, ast.JoinedStr):  # f-string
            return True
        if isinstance(arg, ast.Call) and isinstance(arg.func, ast.Attribute):
            if arg.func.attr == "format":
                return True
    return False


class SQLInjectionRule(BaseRule):
    rule_id = "S001"
    rule_name = "Possible SQL injection"
    severity = "high"
    category = "injection"

    def visit_Call(self, node: ast.Call) -> None:
        name = _call_name(node)
        if not name:
            self.generic_visit(node)
            return
        if "execute" in name or "executemany" in name or "run_sql" in name or (name == "raw" and node.args):
            if _has_string_format(node):
                self.report(
                    node,
                    "SQL query built with string formatting; possible SQL injection",
                    severity="high",
                    why="User input concatenated into SQL can lead to injection.",
                    fix="Use parameterized queries (e.g. cursor.execute(sql, (params,)) or ORM).",
                )
        self.generic_visit(node)


class ShellInjectionRule(BaseRule):
    rule_id = "S002"
    rule_name = "Possible shell command injection"
    severity = "high"
    category = "injection"

    def visit_Call(self, node: ast.Call) -> None:
        name = _call_name(node)
        if not name:
            self.generic_visit(node)
            return
        if name in ("os.system", "os.popen", "subprocess.call", "subprocess.run", "subprocess.Popen", "subprocess.check_output", "subprocess.check_call"):
            # Check for shell=True
            shell_true = False
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    shell_true = True
                    break
            if shell_true or name in ("os.system", "os.popen"):
                if _has_string_format(node):
                    self.report(
                        node,
                        "Shell command built with user input; possible command injection",
                        severity="high",
                        why="Unsanitized input in shell commands can execute arbitrary code.",
                        fix="Avoid shell=True; use list args (e.g. subprocess.run([\"cmd\", arg])) and validate inputs.",
                    )
        self.generic_visit(node)
