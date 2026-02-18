"""Untrusted sources: request params, env, CLI, file input."""

from __future__ import annotations

import ast
from typing import Callable

# (module.attr or attr) -> kind
SOURCE_PATTERNS: list[tuple[str, str]] = [
    ("request.args", "request"),
    ("request.json", "request"),
    ("request.form", "request"),
    ("request.data", "request"),
    ("request.get_json", "request"),
    ("request.values", "request"),
    ("request.cookies", "request"),
    ("os.environ", "env"),
    ("os.getenv", "env"),
    ("os.getenvb", "env"),
    ("input", "cli"),
    ("sys.argv", "cli"),
    ("__import__", "dynamic"),
]


def _call_name(node: ast.Call) -> str | None:
    if isinstance(node.func, ast.Attribute):
        if isinstance(node.func.value, ast.Name):
            return f"{node.func.value.id}.{node.func.attr}"
        return node.func.attr
    if isinstance(node.func, ast.Name):
        return node.func.id
    return None


def is_source_call(node: ast.Call) -> str | None:
    """Return source kind if this call is an untrusted source, else None."""
    name = _call_name(node)
    if not name:
        return None
    for pattern, kind in SOURCE_PATTERNS:
        if name == pattern or (pattern in name and name.endswith(pattern.split(".")[-1])):
            return kind
    if name == "input":
        return "cli"
    return None
