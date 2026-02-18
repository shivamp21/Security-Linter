"""Basic intra-procedural taint propagation: source -> sink flows."""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from secscanner.taint.sources import is_source_call
from secscanner.taint.sinks import is_sink_call
from secscanner.reporting.finding import Finding


@dataclass
class TaintFlow:
    """A source-to-sink taint flow."""

    source_line: int
    sink_line: int
    source_kind: str
    sink_kind: str
    path: Path


def _call_name(node: ast.Call) -> str | None:
    if isinstance(node.func, ast.Attribute):
        if isinstance(node.func.value, ast.Name):
            return f"{node.func.value.id}.{node.func.attr}"
        return node.func.attr
    if isinstance(node.func, ast.Name):
        return node.func.id
    return None


class TaintTracker:
    """
    Simple intra-procedural taint: track names that get assigned from sources
    and flag if they flow into sinks in the same function.
    """

    def __init__(self, path: Path, source_lines: list[str]):
        self.path = path
        self.source_lines = source_lines
        self._flows: list[TaintFlow] = []

    def run(self, tree: ast.AST) -> list[TaintFlow]:
        self._flows = []
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                self._analyze_function(node)
        return self._flows

    def _analyze_function(self, func: ast.FunctionDef) -> None:
        tainted: set[str] = set()
        sources: list[tuple[int, str]] = []
        for stmt in ast.walk(func):
            if isinstance(stmt, ast.Assign):
                for target in stmt.targets:
                    if isinstance(target, ast.Name):
                        if isinstance(stmt.value, ast.Call):
                            kind = is_source_call(stmt.value)
                            if kind:
                                tainted.add(target.id)
                                sources.append((stmt.lineno, kind))
                        elif isinstance(stmt.value, ast.Name) and stmt.value.id in tainted:
                            tainted.add(target.id)
            if isinstance(stmt, ast.Call):
                kind = is_sink_call(stmt)
                if kind:
                    for arg in stmt.args:
                        if isinstance(arg, ast.Name) and arg.id in tainted:
                            self._flows.append(TaintFlow(
                                source_line=sources[0][0] if sources else 0,
                                sink_line=stmt.lineno,
                                source_kind=sources[0][1] if sources else "unknown",
                                sink_kind=kind,
                                path=self.path,
                            ))
                        break  # one flow per sink for simplicity
        return


def track_taint(path: Path, tree: ast.AST, source_lines: list[str]) -> list[TaintFlow]:
    """Convenience: run tracker and return flows."""
    t = TaintTracker(path, source_lines)
    return t.run(tree)


def flows_to_findings(flows: list[TaintFlow], path: Path, source_lines: list[str]) -> list[Finding]:
    """Convert taint flows to Finding objects."""
    findings: list[Finding] = []
    for flow in flows:
        snippet = ""
        if 1 <= flow.sink_line <= len(source_lines):
            snippet = source_lines[flow.sink_line - 1].strip()
        findings.append(
            Finding(
                rule_id="TAINT",
                message=f"Untrusted data ({flow.source_kind}) may reach dangerous sink ({flow.sink_kind}) at line {flow.sink_line}",
                path=path,
                line=flow.sink_line,
                snippet=snippet,
                severity="high",
                category="taint",
                why="User-controlled or untrusted input flowing to SQL/shell/file can cause injection or misuse.",
                fix="Validate and sanitize input; use parameterized queries and avoid passing user input to sinks.",
            )
        )
    return findings
