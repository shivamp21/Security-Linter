"""Parse Python source files into AST; handle syntax errors gracefully."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any


def parse_source(source: str, filename: str = "<string>") -> ast.AST | None:
    """Parse source string into AST. Returns None on syntax error."""
    try:
        return ast.parse(source, filename=filename)
    except SyntaxError:
        return None


def parse_file(path: Path | str) -> ast.AST | None:
    """Read and parse a Python file. Returns None on error or syntax error."""
    path = Path(path)
    if not path.exists() or not path.is_file():
        return None
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
        return ast.parse(text, filename=str(path))
    except (OSError, SyntaxError):
        return None


def get_source_line(path: Path, line_no: int) -> str:
    """Return the source line at line_no (1-based)."""
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        if 1 <= line_no <= len(lines):
            return lines[line_no - 1].strip()
    except OSError:
        pass
    return ""
