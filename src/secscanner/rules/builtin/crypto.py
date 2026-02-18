"""Weak crypto: MD5, SHA1, ECB, random for tokens."""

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


class WeakCryptoRule(BaseRule):
    rule_id = "S004"
    rule_name = "Weak or insecure cryptography"
    severity = "medium"
    category = "crypto"

    def visit_Call(self, node: ast.Call) -> None:
        name = _call_name(node)
        if not name:
            self.generic_visit(node)
            return
        if "md5" in name or "hashlib.md5" in name:
            self.report(
                node,
                "MD5 is cryptographically weak; do not use for security purposes",
                severity="medium",
                why="MD5 is broken for collision resistance and should not be used for passwords or signatures.",
                fix="Use SHA-256 or stronger (e.g. hashlib.sha256) or bcrypt/argon2 for passwords.",
            )
        if "sha1" in name and "sha256" not in name and "sha512" not in name:
            self.report(
                node,
                "SHA1 is weak; avoid for security-sensitive use",
                severity="medium",
                why="SHA1 is deprecated for security use.",
                fix="Use SHA-256 or SHA-512 (hashlib.sha256/sha512).",
            )
        if "random.random" in name or (isinstance(node.func, ast.Attribute) and node.func.attr == "random" and isinstance(node.func.value, ast.Name) and node.func.value.id == "random"):
            self.report(
                node,
                "random.random() is not cryptographically secure",
                severity="medium",
                why="Predictable tokens can be guessed; use for secrets only secure random.",
                fix="Use secrets.token_* or os.urandom for tokens and crypto.",
            )
        self.generic_visit(node)
