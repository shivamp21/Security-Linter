"""Tests for AST parser."""

import pytest
from pathlib import Path

from secscanner.ast_.parser import parse_source, parse_file, get_source_line


def test_parse_source_valid():
    tree = parse_source("x = 1\ny = 2")
    assert tree is not None
    assert len(tree.body) == 2


def test_parse_source_syntax_error():
    tree = parse_source("x = (")
    assert tree is None


def test_get_source_line():
    lines = ["first", "second", "third"]
    path = Path(__file__).parent / "fixture.txt"
    path.write_text("\n".join(lines))
    try:
        assert get_source_line(path, 1) == "first"
        assert get_source_line(path, 2) == "second"
    finally:
        if path.exists():
            path.unlink()
