"""Framework-aware detection: Flask, FastAPI, Django routes and auth decorators."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

from secscanner.ast_.parser import parse_file


# Decorator and middleware names that imply auth/protection
AUTH_DECORATORS = (
    "login_required",
    "auth_required",
    "jwt_required",
    "token_required",
    "permission_required",
    "admin_required",
    "require_auth",
    "authenticate",
    "oauth_required",
)
# Route decorators we recognize
ROUTE_DECORATORS = ("route", "get", "post", "put", "delete", "patch", "api_route", "get", "post")  # FastAPI uses get/post as decorators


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


def detect_frameworks(py_files: list[Path]) -> set[str]:
    """Detect which web frameworks are used (flask, fastapi, django)."""
    frameworks: set[str] = set()
    for path in py_files:
        tree = parse_file(path)
        if tree is None:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    name = alias.name.split(".")[0]
                    if name in ("flask", "fastapi", "django"):
                        frameworks.add(name)
            if isinstance(node, ast.ImportFrom):
                if node.module:
                    top = node.module.split(".")[0]
                    if top in ("flask", "fastapi", "django"):
                        frameworks.add(top)
    return frameworks


def get_route_auth_info(
    root: Path,
    py_files: list[Path],
) -> list[dict[str, Any]]:
    """
    For each route handler (function with route decorator), record whether it has an auth decorator.
    Returns list of { file, line, route_path, has_auth_decorator }.
    """
    route_info: list[dict[str, Any]] = []

    for path in py_files:
        try:
            rel = path.relative_to(root)
        except ValueError:
            rel = path
        tree = parse_file(path)
        if tree is None:
            continue

        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                decorator_names = []
                route_paths: list[str] = []
                for d in node.decorator_list:
                    name = _decorator_name(d)
                    if name:
                        decorator_names.append(name)
                    if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute):
                        if d.func.attr in ROUTE_DECORATORS:
                            for arg in d.args:
                                if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                                    route_paths.append(arg.value)
                            for kw in d.keywords:
                                if kw.arg == "path" and isinstance(kw.value, ast.Constant):
                                    if isinstance(kw.value.value, str):
                                        route_paths.append(kw.value.value)

                if route_paths:
                    has_auth = any(d in AUTH_DECORATORS for d in decorator_names)
                    for rp in route_paths:
                        route_info.append({
                            "file": str(rel),
                            "line": node.lineno,
                            "route_path": rp,
                            "has_auth_decorator": has_auth,
                        })

    return route_info
