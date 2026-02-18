"""HTML report output."""

from __future__ import annotations

import html
from pathlib import Path
from typing import TYPE_CHECKING

from secscanner.reporting.finding import Finding

if TYPE_CHECKING:
    from secscanner.ast_.model import ProjectModel


def write_html(findings: list[Finding], model: "ProjectModel | None", path: Path) -> None:
    """Write human-readable HTML report."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    summary = {
        "total": len(findings),
        "critical": sum(1 for f in findings if f.severity == "critical"),
        "high": sum(1 for f in findings if f.severity == "high"),
        "medium": sum(1 for f in findings if f.severity == "medium"),
        "low": sum(1 for f in findings if f.severity == "low"),
    }

    rows = []
    for f in findings:
        rows.append(
            f"<tr><td>{html.escape(f.severity)}</td><td>{html.escape(f.rule_id)}</td>"
            f"<td>{html.escape(f.message)}</td><td>{html.escape(str(f.path))}</td>"
            f"<td>{f.line}</td><td><code>{html.escape(f.snippet[:200])}</code></td>"
            f"<td>{html.escape(f.fix[:150])}</td></tr>"
        )

    body = f"""
<!DOCTYPE html>
<html>
<head><meta charset="utf-8"><title>SecScanner Report</title>
<style>
  body {{ font-family: system-ui,sans-serif; margin: 1rem 2rem; }}
  table {{ border-collapse: collapse; width: 100%; }}
  th, td {{ border: 1px solid #ccc; padding: 6px 10px; text-align: left; }}
  th {{ background: #f0f0f0; }}
  .critical {{ color: #b00; }} .high {{ color: #c60; }} .medium {{ color: #960; }} .low {{ color: #666; }}
  h1 {{ margin-bottom: 0.5rem; }}
  .summary {{ margin-bottom: 1rem; }}
</style>
</head>
<body>
<h1>SecScanner Report</h1>
<div class="summary">
  <p>Total findings: <strong>{summary['total']}</strong> &mdash;
  Critical: {summary['critical']}, High: {summary['high']}, Medium: {summary['medium']}, Low: {summary['low']}</p>
</div>
<table>
<thead><tr><th>Severity</th><th>Rule</th><th>Message</th><th>File</th><th>Line</th><th>Snippet</th><th>Fix</th></tr></thead>
<tbody>
{"".join(rows)}
</tbody>
</table>
</body>
</html>
"""
    path.write_text(body, encoding="utf-8")
