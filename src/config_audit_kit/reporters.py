from __future__ import annotations

import json
from typing import Any


def render_json(report: dict[str, Any]) -> str:
    return json.dumps(report, indent=2, sort_keys=True) + "\n"


def render_markdown(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        "# Config Audit Report",
        "",
        f"- Root: `{report['root']}`",
        f"- Files scanned: {summary['files_scanned']}",
        f"- Findings: {summary['findings']}",
        f"- Parse errors: {summary['errors']}",
        "",
        "## Severity",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
    ]
    for severity, count in summary["by_severity"].items():
        lines.append(f"| {severity} | {count} |")
    lines.extend(["", "## Findings", ""])
    if not report["findings"]:
        lines.append("No findings.")
    else:
        lines.append("| Severity | Rule | File | Line | Message | Recommendation |")
        lines.append("| --- | --- | --- | ---: | --- | --- |")
        for finding in report["findings"]:
            line = "" if finding["line"] is None else str(finding["line"])
            lines.append(
                "| {severity} | {rule} | `{file}` | {line} | {message} | {recommendation} |".format(
                    severity=_escape(finding["severity"]),
                    rule=_escape(finding["rule_id"]),
                    file=_escape(finding["file"]),
                    line=line,
                    message=_escape(finding["message"]),
                    recommendation=_escape(finding.get("recommendation") or ""),
                )
            )
    if report["errors"]:
        lines.extend(["", "## Parse Errors", ""])
        for error in report["errors"]:
            lines.append(f"- `{_escape(error['file'])}`: {_escape(error['error'])}")
    return "\n".join(lines) + "\n"


def _escape(value: str) -> str:
    return str(value).replace("|", "\\|").replace("\n", " ")
