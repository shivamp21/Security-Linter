"""Lightweight project model: modules, call graph hints, sinks/sources annotations."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from secscanner.ast_.parser import parse_file


@dataclass
class SinkSite:
    """A dangerous sink (e.g. execute, open, subprocess) with location."""

    kind: str  # e.g. "sql", "subprocess", "open", "eval"
    node: ast.AST
    file: Path
    line: int
    call_name: str


@dataclass
class SourceSite:
    """An untrusted source (e.g. request.args, input())."""

    kind: str
    node: ast.AST
    file: Path
    line: int
    name: str


@dataclass
class RouteInfo:
    """Detected route with optional auth."""

    path: str
    method: str
    line: int
    has_auth_decorator: bool
    function_name: str


@dataclass
class ModuleInfo:
    """Per-file module summary."""

    path: Path
    tree: ast.AST | None
    sinks: list[SinkSite] = field(default_factory=list)
    sources: list[SourceSite] = field(default_factory=list)
    routes: list[RouteInfo] = field(default_factory=list)
    raw_sql_calls: list[tuple[int, str]] = field(default_factory=list)  # line, call_name
    subprocess_calls: list[tuple[int, str]] = field(default_factory=list)
    open_calls: list[tuple[int, str]] = field(default_factory=list)
    eval_exec_calls: list[tuple[int, str]] = field(default_factory=list)


# Sink call patterns (module.attr or attr)
SQL_SINKS = ("cursor.execute", "connection.execute", "execute", "raw", "run_sql")
SUBPROCESS_SINKS = ("os.system", "subprocess.call", "subprocess.run", "subprocess.Popen", "subprocess.check_output")
OPEN_SINKS = ("open", "pathlib.Path.open")
EVAL_SINKS = ("eval", "exec", "compile")


def _call_name(node: ast.Call) -> str | None:
    if isinstance(node.func, ast.Attribute):
        if isinstance(node.func.value, ast.Name):
            return f"{node.func.value.id}.{node.func.attr}"
        if isinstance(node.func.value, ast.Attribute):
            v = node.func.value
            if isinstance(v.value, ast.Name):
                return f"{v.value.id}.{v.attr}.{node.func.attr}"
        return node.func.attr
    if isinstance(node.func, ast.Name):
        return node.func.id
    return None


def _collect_sinks_sources(tree: ast.AST, path: Path) -> tuple[list[SinkSite], list[SourceSite], list[RouteInfo]]:
    sinks: list[SinkSite] = []
    sources: list[SourceSite] = []
    routes: list[RouteInfo] = []

    class Visitor(ast.NodeVisitor):
        def visit_Call(self, node: ast.Call) -> None:
            name = _call_name(node)
            if name:
                if any(s in name for s in SQL_SINKS) or name in ("cursor.execute", "connection.execute"):
                    sinks.append(SinkSite("sql", node, path, node.lineno, name))
                if any(s in name for s in SUBPROCESS_SINKS) or name in ("os.system", "subprocess.run", "subprocess.call"):
                    sinks.append(SinkSite("subprocess", node, path, node.lineno, name))
                if name in OPEN_SINKS or name == "open":
                    sinks.append(SinkSite("open", node, path, node.lineno, name))
                if name in EVAL_SINKS:
                    sinks.append(SinkSite("eval", node, path, node.lineno, name))
                # Request-like sources
                if "request." in name or name in ("request.args", "request.json", "request.form", "request.data"):
                    sources.append(SourceSite("request", node, path, node.lineno, name))
            self.generic_visit(node)

        def visit_Attribute(self, node: ast.Attribute) -> None:
            if isinstance(node.value, ast.Name):
                full = f"{node.value.id}.{node.attr}"
                if full in ("os.environ", "os.getenv") or full.startswith("request."):
                    # Only track when in Call context; here we just note attribute access
                    pass
            self.generic_visit(node)

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for d in node.decorator_list:
                path_str = ""
                method = "GET"
                if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute):
                    if d.func.attr in ("route", "get", "post", "put", "delete", "patch"):
                        method = d.func.attr.upper() if d.func.attr != "route" else "GET"
                        for arg in d.args:
                            if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                                path_str = arg.value
                                break
                        for kw in d.keywords:
                            if kw.arg == "path" and isinstance(kw.value, ast.Constant):
                                path_str = kw.value.value
                                break
                if path_str:
                    has_auth = False
                    for dec in node.decorator_list:
                        dn = _decorator_name(dec)
                        if dn in ("login_required", "auth_required", "jwt_required", "admin_required"):
                            has_auth = True
                            break
                    routes.append(RouteInfo(path_str, method, node.lineno, has_auth, node.name))

    Visitor().visit(tree)
    return sinks, sources, routes


def _decorator_name(dec: ast.expr) -> str | None:
    if isinstance(dec, ast.Call):
        if isinstance(dec.func, ast.Attribute):
            return dec.func.attr
        if isinstance(dec.func, ast.Name):
            return dec.func.id
    if isinstance(dec, ast.Attribute):
        return dec.attr
    if isinstance(dec, ast.Name):
        return dec.id
    return None


@dataclass
class ProjectModel:
    """Aggregate model of the project for rules and taint."""

    root: Path
    modules: dict[Path, ModuleInfo] = field(default_factory=dict)
    entry_points: list[tuple[str, Path]] = field(default_factory=list)
    inventory: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    route_auth: list[dict[str, Any]] = field(default_factory=list)
    frameworks: set[str] = field(default_factory=set)


def build_project_model(
    root: Path,
    py_files: list[Path],
    entry_points: list[tuple[str, Path]] | None = None,
    inventory: dict[str, list[dict[str, Any]]] | None = None,
    route_auth: list[dict[str, Any]] | None = None,
    frameworks: set[str] | None = None,
) -> ProjectModel:
    """Build project model from list of Python files and optional crawler data."""
    from secscanner.crawler import crawl_repository, get_entry_points, inventory_sensitive_components, get_route_auth_info, detect_frameworks

    if entry_points is None:
        entry_points = get_entry_points(root)
    if inventory is None:
        inventory = inventory_sensitive_components(root, py_files)
    if route_auth is None:
        route_auth = get_route_auth_info(root, py_files)
    if frameworks is None:
        frameworks = detect_frameworks(py_files)

    modules: dict[Path, ModuleInfo] = {}
    for path in py_files:
        tree = parse_file(path)
        if tree is None:
            modules[path] = ModuleInfo(path=path, tree=None)
            continue
        sinks, sources, routes = _collect_sinks_sources(tree, path)
        raw_sql = [(s.line, s.call_name) for s in sinks if s.kind == "sql"]
        subprocess = [(s.line, s.call_name) for s in sinks if s.kind == "subprocess"]
        open_calls = [(s.line, s.call_name) for s in sinks if s.kind == "open"]
        eval_calls = [(s.line, s.call_name) for s in sinks if s.kind == "eval"]
        modules[path] = ModuleInfo(
            path=path,
            tree=tree,
            sinks=sinks,
            sources=sources,
            routes=routes,
            raw_sql_calls=raw_sql,
            subprocess_calls=subprocess,
            open_calls=open_calls,
            eval_exec_calls=eval_calls,
        )

    return ProjectModel(
        root=root,
        modules=modules,
        entry_points=entry_points,
        inventory=inventory or {},
        route_auth=route_auth or [],
        frameworks=frameworks or set(),
    )
