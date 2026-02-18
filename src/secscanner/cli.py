"""CLI: secscanner scan <path> with --output, --baseline, --severity-threshold."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from secscanner.config import ScannerConfig
from secscanner.crawler.repo import crawl_repository, get_entry_points
from secscanner.crawler import inventory_sensitive_components, get_route_auth_info, detect_frameworks
from secscanner.ast_.model import build_project_model


def _parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Python Static Vulnerability Scanner")
    sub = p.add_subparsers(dest="command", required=True, help="Command")
    scan_p = sub.add_parser("scan", help="Scan a path for vulnerabilities")
    scan_p.add_argument("path", nargs="?", default=".", type=Path, help="Path to scan (default: current dir)")
    scan_p.add_argument("--config", "-c", type=Path, help="Path to secscanner.yaml")
    scan_p.add_argument("--output", "-o", choices=["console", "json", "sarif", "html"], action="append", default=[], help="Output format (repeat for multiple)")
    scan_p.add_argument("--output-path", type=Path, help="Write report to this file (for json/sarif/html)")
    scan_p.add_argument("--baseline", type=Path, help="Baseline file to suppress known findings")
    scan_p.add_argument("--severity-threshold", choices=["low", "medium", "high", "critical"], default="high", help="Exit with error if any finding >= this")
    scan_p.add_argument("--no-exit-on-severity", action="store_true", help="Always exit 0")
    scan_p.add_argument("--exclude", action="append", default=[], help="Exclude path pattern (e.g. tests/)")
    scan_p.add_argument("--no-deps", action="store_true", help="Skip dependency scan")
    scan_p.add_argument("--no-config", action="store_true", help="Skip config file scan")
    scan_p.add_argument("--no-secrets", action="store_true", help="Skip secret detection")
    scan_p.add_argument("--diff-only", action="store_true", help="Scan only changed files (git diff)")
    args = p.parse_args()
    if args.command == "scan" and not args.output:
        args.output = ["console"]
    return args


def main() -> int:
    args = _parse_args()
    if args.command != "scan":
        return 0
    if args.config and args.config.exists():
        config = ScannerConfig.from_yaml(args.config)
        config.target_path = args.path.resolve() if args.path != Path(".") else config.target_path
    else:
        config = ScannerConfig(
            target_path=args.path.resolve(),
            exclude_paths=tuple(args.exclude) if args.exclude else None,
            severity_threshold=args.severity_threshold,
            exit_on_severity=not args.no_exit_on_severity,
            baseline_path=args.baseline,
            output_formats=args.output,
            output_path=args.output_path,
            scan_dependencies=not args.no_deps,
            scan_config_files=not args.no_config,
            scan_secrets=not args.no_secrets,
            git_diff_only=args.diff_only,
        )

    root = config.target_path
    if not root.exists():
        print(f"Error: path does not exist: {root}", file=sys.stderr)
        return 2
    if not root.is_dir():
        print(f"Error: path is not a directory: {root}", file=sys.stderr)
        return 2

    exclude = list(config.exclude_paths) if config.exclude_paths else []
    if config.exclude_paths is None:
        exclude = [".git", "__pycache__", ".venv", "venv"]
    py_files = crawl_repository(root, exclude_paths=exclude)
    entry_points = get_entry_points(root)
    inventory = inventory_sensitive_components(root, py_files)
    route_auth = get_route_auth_info(root, py_files)
    frameworks = detect_frameworks(py_files)

    model = build_project_model(root, py_files, entry_points=entry_points, inventory=inventory, route_auth=route_auth, frameworks=frameworks)

    # Phase 1: just report crawl summary; Phase 2 will run rules and output findings
    from secscanner.rules.engine import run_engine
    from secscanner.reporting.console import print_console
    from secscanner.baseline.suppress import apply_baseline

    from secscanner.baseline.suppress import apply_inline_suppressions
    findings = run_engine(model, config)
    findings = apply_inline_suppressions(findings)
    if config.baseline_path and config.baseline_path.exists():
        findings = apply_baseline(findings, config.baseline_path)

    for fmt in config.output_formats:
        if fmt == "console":
            print_console(findings, model)
        elif fmt == "json":
            from secscanner.reporting.json_out import write_json
            out_path = config.output_path or root / "secscanner-report.json"
            write_json(findings, model, out_path)
            print(f"Wrote JSON report to {out_path}")
        elif fmt == "sarif":
            from secscanner.reporting.sarif_out import write_sarif
            out_path = config.output_path or root / "secscanner-results.sarif"
            write_sarif(findings, out_path)
            print(f"Wrote SARIF to {out_path}")
        elif fmt == "html":
            from secscanner.reporting.html_out import write_html
            out_path = config.output_path or root / "secscanner-report.html"
            write_html(findings, model, out_path)
            print(f"Wrote HTML report to {out_path}")

    # Exit code
    for f in findings:
        if config.should_fail_ci(f.severity):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
