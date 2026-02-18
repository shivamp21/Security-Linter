"""SARIF 2.1.0 output for GitHub Code Scanning."""

from __future__ import annotations

import json
from pathlib import Path

from secscanner.reporting.finding import Finding


def write_sarif(findings: list[Finding], path: Path) -> None:
    """Write SARIF 2.1.0 document."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    runs = [
        {
            "tool": {
                "driver": {
                    "name": "secscanner",
                    "version": "0.1.0",
                    "informationUri": "https://github.com/secscanner/secscanner",
                    "rules": _rules_from_findings(findings),
                }
            },
            "results": [_finding_to_result(f, idx) for idx, f in enumerate(findings)],
        }
    ]

    doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": runs,
    }
    path.write_text(json.dumps(doc, indent=2), encoding="utf-8")


def _rules_from_findings(findings: list[Finding]) -> list[dict]:
    seen: set[str] = set()
    rules = []
    for f in findings:
        if f.rule_id in seen:
            continue
        seen.add(f.rule_id)
        rules.append({
            "id": f.rule_id,
            "name": f.rule_id,
            "shortDescription": {"text": f.message[:200]},
            "defaultConfiguration": {"level": _severity_to_level(f.severity)},
        })
    return rules


def _severity_to_level(severity: str) -> str:
    return {"critical": "error", "high": "error", "medium": "warning", "low": "note"}.get(severity.lower(), "warning")


def _finding_to_result(f: Finding, index: int) -> dict:
    return {
        "ruleId": f.rule_id,
        "message": {"text": f.message},
        "level": _severity_to_level(f.severity),
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": str(f.path)},
                    "region": {"startLine": f.line, "startColumn": f.column or 1},
                }
            }
        ],
    }
