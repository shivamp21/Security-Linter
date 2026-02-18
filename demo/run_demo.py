#!/usr/bin/env python3
"""
Run SecScanner on the demo folder and generate all report formats.
Run from the Security Linter project root:
  python demo/run_demo.py
"""
from __future__ import annotations

import sys
from pathlib import Path

# Project root = parent of demo/
DEMO_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = DEMO_DIR.parent
OUTPUT_DIR = DEMO_DIR / "output"


def main() -> int:
    sys.path.insert(0, str(PROJECT_ROOT / "src"))

    from secscanner.config import ScannerConfig
    from secscanner.crawler.repo import crawl_repository, get_entry_points
    from secscanner.crawler import inventory_sensitive_components, get_route_auth_info, detect_frameworks
    from secscanner.ast_.model import build_project_model
    from secscanner.rules.engine import run_engine
    from secscanner.reporting.console import print_console
    from secscanner.baseline.suppress import apply_inline_suppressions
    from secscanner.reporting.json_out import write_json
    from secscanner.reporting.sarif_out import write_sarif
    from secscanner.reporting.html_out import write_html

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    config = ScannerConfig(
        target_path=DEMO_DIR,
        severity_threshold="high",
        exit_on_severity=False,
        output_formats=["console"],
        scan_dependencies=True,
        scan_config_files=True,
        scan_secrets=True,
    )

    exclude = [".git", "__pycache__", ".venv", "venv"]
    py_files = crawl_repository(config.target_path, exclude_paths=exclude)
    entry_points = get_entry_points(config.target_path)
    inventory = inventory_sensitive_components(config.target_path, py_files)
    route_auth = get_route_auth_info(config.target_path, py_files)
    frameworks = detect_frameworks(py_files)
    model = build_project_model(
        config.target_path, py_files,
        entry_points=entry_points, inventory=inventory,
        route_auth=route_auth, frameworks=frameworks,
    )

    findings = run_engine(model, config)
    findings = apply_inline_suppressions(findings)

    print_console(findings, model)

    write_json(findings, model, OUTPUT_DIR / "report.json")
    write_sarif(findings, OUTPUT_DIR / "results.sarif")
    write_html(findings, model, OUTPUT_DIR / "report.html")

    print()
    print("Reports written to:", OUTPUT_DIR)
    print("  - report.json    (findings + scorecard)")
    print("  - results.sarif  (GitHub Code Scanning)")
    print("  - report.html    (open in browser)")

    return 0


if __name__ == "__main__":
    sys.exit(main())
