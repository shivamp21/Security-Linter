"""Dangerous sinks: SQL execute, subprocess, open, eval, template."""

from __future__ import annotations

import ast
from typing import Sequence

# Sink (pattern, kind)
SINK_PATTERNS: list[tuple[str, str]] = [
    ("execute", "sql"),
    ("executemany", "sql"),
    ("run_sql", "sql"),
    ("raw", "sql"),
    ("os.system", "subprocess"),
    ("os.popen", "subprocess"),
    ("subprocess.call", "subprocess"),
    ("subprocess.run", "subprocess"),
    ("subprocess.Popen", "subprocess"),
    ("subprocess.check_output", "subprocess"),
    ("subprocess.check_call", "subprocess"),
    ("open", "file"),
    ("eval", "eval"),
    ("exec", "eval"),
    ("compile", "eval"),
    ("render_template_string", "template"),
    ("render_template", "template"),
]


def _call_name(node: ast.Call) -> str | None:
    if isinstance(node.func, ast.Attribute):
        if isinstance(node.func.value, ast.Name):
            return f"{node.func.value.id}.{node.func.attr}"
        return node.func.attr
    if isinstance(node.func, ast.Name):
        return node.func.id
    return None


def is_sink_call(node: ast.Call) -> str | None:
    """Return sink kind if this call is a dangerous sink, else None."""
    name = _call_name(node)
    if not name:
        return None
    for pattern, kind in SINK_PATTERNS:
        if pattern in name or name == pattern:
            return kind
    return None
