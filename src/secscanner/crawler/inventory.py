"""Inventory sensitive components: auth, payments, file upload, admin routes, outbound HTTP."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

from secscanner.ast_.parser import parse_file


# Keywords and route-like patterns that suggest sensitive components
AUTH_PATTERNS = ("auth", "login", "logout", "session", "token", "jwt", "oauth", "password")
PAYMENT_PATTERNS = ("payment", "pay", "billing", "subscription", "checkout", "stripe")
UPLOAD_PATTERNS = ("upload", "file_upload", "save_upload", "multipart")
ADMIN_PATTERNS = ("admin", "manage", "dashboard", "internal")
OUTBOUND_HTTP = ("requests.get", "requests.post", "httpx.get", "urllib.request.urlopen", "aiohttp")


def _normalize_route_path(path: str) -> str:
    return path.lower().strip().strip("/")


def _matches_patterns(path_or_name: str, patterns: tuple[str, ...]) -> bool:
    normalized = _normalize_route_path(path_or_name)
    return any(p in normalized for p in patterns)


def _get_route_strings(node: ast.AST) -> list[str]:
    """Extract string literals that might be route paths from decorators or calls."""
    routes: list[str] = []

    class Visitor(ast.NodeVisitor):
        def visit_Call(self, node: ast.Call) -> None:
            if isinstance(node.func, ast.Attribute):
                name = node.func.attr
                if name in ("route", "get", "post", "put", "delete", "patch", "api_route"):
                    for arg in node.args:
                        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                            routes.append(arg.value)
                    for kw in node.keywords:
                        if kw.arg == "path" and isinstance(kw.value, ast.Constant):
                            if isinstance(kw.value.value, str):
                                routes.append(kw.value.value)
            self.generic_visit(node)

    Visitor().visit(node)
    return routes


def inventory_sensitive_components(
    root: Path,
    py_files: list[Path],
) -> dict[str, list[dict[str, Any]]]:
    """
    Scan Python files for route-like definitions and classify as auth, payment, upload, admin, or outbound HTTP.
    Returns dict with keys: auth_routes, payment_routes, upload_routes, admin_routes, outbound_http.
    """
    result: dict[str, list[dict[str, Any]]] = {
        "auth_routes": [],
        "payment_routes": [],
        "upload_routes": [],
        "admin_routes": [],
        "outbound_http": [],
    }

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
                routes = _get_route_strings(node)
                for r in routes:
                    entry = {"file": str(rel), "path": path, "route": r, "line": node.lineno}
                    if _matches_patterns(r, AUTH_PATTERNS):
                        result["auth_routes"].append(entry)
                    if _matches_patterns(r, PAYMENT_PATTERNS):
                        result["payment_routes"].append(entry)
                    if _matches_patterns(r, UPLOAD_PATTERNS):
                        result["upload_routes"].append(entry)
                    if _matches_patterns(r, ADMIN_PATTERNS):
                        result["admin_routes"].append(entry)

            if isinstance(node, ast.Call):
                call_name = _call_name(node)
                if call_name and any(call_name.startswith(x) for x in OUTBOUND_HTTP):
                    result["outbound_http"].append({
                        "file": str(rel),
                        "path": path,
                        "call": call_name,
                        "line": node.lineno,
                    })

    return result


def _call_name(node: ast.Call) -> str | None:
    if isinstance(node.func, ast.Attribute):
        if isinstance(node.func.value, ast.Name):
            return f"{node.func.value.id}.{node.func.attr}"
        if isinstance(node.func.value, ast.Attribute):
            v = node.func.value
            if isinstance(v.value, ast.Name):
                return f"{v.value.id}.{v.attr}.{node.func.attr}"
    if isinstance(node.func, ast.Name):
        return node.func.id
    return None
