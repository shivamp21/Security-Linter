"""Auth/session: missing auth on routes, insecure cookies (framework-aware in design_smells)."""

from __future__ import annotations

import ast
from pathlib import Path

from secscanner.rules.base import BaseRule


def _has_route_decorator(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for d in node.decorator_list:
        if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute):
            if d.func.attr in ("route", "get", "post", "put", "delete", "patch", "api_route"):
                return True
    return False


def _has_auth_decorator(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    auth_names = ("login_required", "auth_required", "jwt_required", "admin_required", "permission_required")
    for d in node.decorator_list:
        name = None
        if isinstance(d, ast.Attribute):
            name = d.attr
        elif isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute):
            name = d.func.attr
        elif isinstance(d, ast.Name):
            name = d.id
        if name and name in auth_names:
            return True
    return False


class MissingAuthRule(BaseRule):
    rule_id = "S007"
    rule_name = "Route handler may lack auth"
    severity = "medium"
    category = "auth"

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        if _has_route_decorator(node) and not _has_auth_decorator(node):
            self.report(
                node,
                "Route handler has no obvious auth decorator",
                severity="medium",
                confidence=0.5,
                why="Public route without auth may expose sensitive actions.",
                fix="Add auth decorator (e.g. @login_required) or ensure middleware enforces auth.",
            )
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        if _has_route_decorator(node) and not _has_auth_decorator(node):
            self.report(
                node,
                "Route handler has no obvious auth decorator",
                severity="medium",
                confidence=0.5,
                why="Public route without auth may expose sensitive actions.",
                fix="Add auth decorator or ensure middleware enforces auth.",
            )
        self.generic_visit(node)
