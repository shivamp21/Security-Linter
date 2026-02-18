"""SSRF: dangerous URL building, unvalidated outbound requests."""

from __future__ import annotations

import ast

from secscanner.rules.base import BaseRule


def _call_name(node: ast.Call) -> str | None:
    if isinstance(node.func, ast.Attribute):
        if isinstance(node.func.value, ast.Name):
            return f"{node.func.value.id}.{node.func.attr}"
        return node.func.attr
    if isinstance(node.func, ast.Name):
        return node.func.id
    return None


def _likely_user_controlled(node: ast.AST) -> bool:
    if isinstance(node, ast.Name):
        return any(x in node.id.lower() for x in ("url", "uri", "host", "request", "param", "input", "user"))
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return node.value.id.lower() == "request"
    return False


class SSRFRule(BaseRule):
    rule_id = "S010"
    rule_name = "Possible SSRF: unvalidated request URL"
    severity = "high"
    category = "ssrf"

    def visit_Call(self, node: ast.Call) -> None:
        name = _call_name(node)
        if not name:
            self.generic_visit(node)
            return
        if "requests.get" in name or "requests.post" in name or "urllib.request.urlopen" in name or "httpx.get" in name:
            if node.args and _likely_user_controlled(node.args[0]):
                self.report(
                    node,
                    "Outbound request URL may be user-controlled; SSRF risk",
                    severity="high",
                    why="User-controlled URLs can target internal services or cloud metadata.",
                    fix="Validate and allowlist URLs/hosts; block private IP ranges and metadata endpoints.",
                )
        self.generic_visit(node)
