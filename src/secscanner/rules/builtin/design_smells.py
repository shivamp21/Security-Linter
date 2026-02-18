"""Design smells: missing auth on admin, trust of client-supplied data."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import TYPE_CHECKING

from secscanner.rules.base import BaseRule
from secscanner.reporting.finding import Finding

if TYPE_CHECKING:
    from secscanner.ast_.model import ProjectModel


ADMIN_PATTERNS = ("admin", "manage", "dashboard", "internal", "delete_user", "elevate")
CLIENT_TRUST_KEYS = ("role", "roles", "price", "amount", "account_id", "user_id", "redirect", "redirect_url", "is_admin")


class MissingAuthOnAdminRule(BaseRule):
    rule_id = "S008"
    rule_name = "Admin/sensitive route without auth"
    severity = "high"
    category = "design_smell"

    def run_on_model(self, model: "ProjectModel") -> list[Finding]:
        findings: list[Finding] = []
        for info in model.route_auth:
            if not info.get("has_auth_decorator"):
                path = info.get("route_path", "")
                if any(p in path.lower() for p in ADMIN_PATTERNS):
                    # Create finding with file/line from info
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            message=f"Admin or sensitive route '{path}' has no auth decorator",
                            path=model.root / info.get("file", ""),
                            line=info.get("line", 0),
                            severity="high",
                            category=self.category,
                            why="Sensitive routes must require authentication/authorization.",
                            fix="Add @login_required or role check; do not trust client for admin actions.",
                        )
                    )
        return findings


class ClientSuppliedTrustRule(BaseRule):
    """Flag use of request.get('role'/'price'/etc.) that may be trusted without server-side check."""

    rule_id = "S009"
    rule_name = "Possible trust of client-supplied sensitive field"
    severity = "medium"
    category = "design_smell"

    def visit_Call(self, node: ast.Call) -> None:
        if isinstance(node.func, ast.Attribute):
            if node.func.attr == "get" and isinstance(node.func.value, ast.Attribute):
                if isinstance(node.func.value.value, ast.Name) and node.func.value.value.id == "request":
                    if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                        key = node.args[0].value.lower()
                        if any(k in key for k in ("role", "price", "amount", "account_id", "redirect", "admin")):
                            self.report(
                                node,
                                f"Client-supplied field '{node.args[0].value}' used; verify server-side authorization",
                                severity="medium",
                                confidence=0.5,
                                why="Client can send arbitrary values; never trust role/price/redirect from request without validation.",
                                fix="Look up role/price/account from server-side session or database; validate redirect URLs.",
                            )
        self.generic_visit(node)
