"""Security posture summary: risk categories, top files, repeated patterns."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from secscanner.ast_.model import ProjectModel
    from secscanner.reporting.finding import Finding


def build_scorecard(findings: list["Finding"], model: "ProjectModel | None" = None) -> dict[str, Any]:
    """
    Build a high-level scorecard: counts by severity/category, top vulnerable files,
    most common rule IDs.
    """
    by_severity = Counter(f.severity for f in findings)
    by_category = Counter(f.category for f in findings)
    by_rule = Counter(f.rule_id for f in findings)
    by_file: Counter[str] = Counter()
    for f in findings:
        try:
            path_str = str(Path(f.path).name)
        except (TypeError, ValueError):
            path_str = str(f.path)
        by_file[path_str] += 1

    top_files = by_file.most_common(10)
    top_rules = by_rule.most_common(10)
    top_categories = by_category.most_common(5)

    return {
        "summary": {
            "total": len(findings),
            "critical": by_severity.get("critical", 0),
            "high": by_severity.get("high", 0),
            "medium": by_severity.get("medium", 0),
            "low": by_severity.get("low", 0),
        },
        "by_category": dict(top_categories),
        "by_rule": dict(top_rules),
        "top_vulnerable_files": [{"file": f, "count": c} for f, c in top_files],
        "files_scanned": len(model.modules) if model else 0,
        "frameworks": list(model.frameworks) if model else [],
    }
