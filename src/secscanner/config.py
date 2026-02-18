"""Scanner configuration: paths, severity threshold, excludes, baseline."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Sequence

import yaml


@dataclass
class ScannerConfig:
    """Configuration for a single scan run."""

    target_path: Path
    exclude_paths: Sequence[str] = field(default_factory=lambda: [".git", "__pycache__", ".venv", "venv"])
    severity_threshold: str = "high"  # fail CI if any finding >= this (low, medium, high, critical)
    exit_on_severity: bool = True
    rule_ids_enabled: set[str] | None = None  # None = all enabled
    rule_ids_disabled: set[str] = field(default_factory=set)
    baseline_path: Path | None = None
    config_path: Path | None = None  # secscanner.yaml
    output_formats: list[str] = field(default_factory=lambda: ["console"])
    output_path: Path | None = None  # for json/sarif/html file output
    scan_dependencies: bool = True
    scan_config_files: bool = True
    scan_secrets: bool = True
    git_diff_only: bool = False

    SEVERITY_ORDER = ("low", "medium", "high", "critical")

    @classmethod
    def from_yaml(cls, path: Path) -> "ScannerConfig":
        """Load config from secscanner.yaml (or similar)."""
        with open(path, encoding="utf-8") as f:  # secscanner: ignore S006 - config path, not user input
            data = yaml.safe_load(f) or {}
        target = data.get("target", ".")
        return cls(
            target_path=Path(target),
            exclude_paths=tuple(data.get("exclude", []) or []),
            severity_threshold=data.get("severity_threshold", "high"),
            baseline_path=Path(b) if (b := data.get("baseline")) else None,
            config_path=path,
            rule_ids_disabled=set(data.get("disable", []) or []),
            scan_dependencies=data.get("scan_dependencies", True),
            scan_config_files=data.get("scan_config_files", True),
            scan_secrets=data.get("scan_secrets", True),
            git_diff_only=data.get("git_diff_only", False),
        )

    def severity_level(self, severity: str) -> int:
        """Return numeric level for comparison (higher = more severe)."""
        try:
            return self.SEVERITY_ORDER.index(severity.lower())
        except ValueError:
            return -1

    def should_fail_ci(self, severity: str) -> bool:
        """True if this severity should cause non-zero exit."""
        if not self.exit_on_severity:
            return False
        return self.severity_level(severity) >= self.severity_level(self.severity_threshold)

    def is_rule_enabled(self, rule_id: str) -> bool:
        if self.rule_ids_enabled is not None and rule_id not in self.rule_ids_enabled:
            return False
        return rule_id not in self.rule_ids_disabled
