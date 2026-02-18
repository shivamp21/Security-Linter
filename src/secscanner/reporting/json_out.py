"""JSON report output."""

from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING

from secscanner.reporting.finding import Finding

if TYPE_CHECKING:
    from secscanner.ast_.model import ProjectModel


def write_json(findings: list[Finding], model: "ProjectModel | None", path: Path) -> None:
    """Write findings and optional scorecard to JSON file."""
    from secscanner.scorecard import build_scorecard
    root = str(model.root) if model else ""
    data = {
        "summary": {
            "total": len(findings),
            "critical": sum(1 for f in findings if f.severity == "critical"),
            "high": sum(1 for f in findings if f.severity == "high"),
            "medium": sum(1 for f in findings if f.severity == "medium"),
            "low": sum(1 for f in findings if f.severity == "low"),
        },
        "findings": [f.to_dict() for f in findings],
        "root": root,
        "scorecard": build_scorecard(findings, model),
    }
    if model:
        data["files_scanned"] = len(model.modules)
        data["frameworks"] = list(model.frameworks)
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
