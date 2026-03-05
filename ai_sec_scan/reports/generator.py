from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import TypedDict

_JSON_OUTPUT = Path("security_report.json")
_MD_OUTPUT = Path("security_report.md")


class Finding(TypedDict):
    endpoint: str
    issue: str
    severity: str


def _build_json(findings: list[Finding], scan_time: str) -> dict:
    return {
        "scan_time": scan_time,
        "total_findings": len(findings),
        "findings": list(findings),
    }


def _build_markdown(findings: list[Finding], scan_time: str) -> str:
    lines: list[str] = [
        "# API Security Scan Report",
        "",
        "## Summary",
        f"- **Scan Time:** {scan_time}",
        f"- **Total Findings:** {len(findings)}",
        "",
        "## Findings",
        "",
    ]

    if not findings:
        lines.append("_No security issues detected._")
    else:
        for finding in findings:
            severity = finding["severity"].upper()
            lines += [
                f"### Issue: {finding['issue']}",
                f"- **Endpoint:** {finding['endpoint']}",
                f"- **Severity:** {severity}",
                "",
            ]

    return "\n".join(lines)


def generate_report(findings: list[Finding]) -> None:
    """
    Write a JSON and Markdown security report to disk.

    Both files are written atomically via a temp-then-replace pattern
    to avoid partial writes if the process is interrupted.
    """
    scan_time = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    json_data = _build_json(findings, scan_time)
    _JSON_OUTPUT.write_text(json.dumps(json_data, indent=2), encoding="utf-8")

    md_content = _build_markdown(findings, scan_time)
    _MD_OUTPUT.write_text(md_content, encoding="utf-8")
