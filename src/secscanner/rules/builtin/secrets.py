"""Secret detection: hard-coded API keys, credentials."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from secscanner.rules.base import BaseRule


# Patterns that look like secrets (simplified; full logic in secrets/detector.py)
SECRET_PATTERNS = [
    (re.compile(r"(?i)api[_-]?key\s*=\s*['\"][^'\"]{20,}['\"]"), "Hard-coded API key"),
    (re.compile(r"(?i)secret\s*=\s*['\"][^'\"]{10,}['\"]"), "Hard-coded secret"),
    (re.compile(r"(?i)password\s*=\s*['\"][^'\"]{8,}['\"]"), "Hard-coded password"),
    (re.compile(r"sk_live_[a-zA-Z0-9]{24,}"), "Stripe secret key"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AWS access key ID"),
]


class HardcodedSecretRule(BaseRule):
    rule_id = "S003"
    rule_name = "Hard-coded secret"
    severity = "critical"
    category = "secrets"

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name):
                name = target.id.lower()
                if any(x in name for x in ("api_key", "secret", "password", "token", "credential")):
                    if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                        val = node.value.value
                        if len(val) >= 10 and not val.startswith("${") and "test" not in name and "example" not in name:
                            self.report(
                                node,
                                "Possible hard-coded secret in variable " + target.id,
                                severity="critical",
                                why="Secrets in source code can be leaked via version control or disclosure.",
                                fix="Use environment variables or a secrets manager; never commit secrets.",
                            )
        self.generic_visit(node)
