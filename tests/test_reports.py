from __future__ import annotations

import json
from unittest.mock import patch

from ai_sec_scan.reports.generator import (
    Finding,
    _build_json,
    _build_markdown,
    generate_report,
)


_SAMPLE_FINDINGS: list[Finding] = [
    Finding(endpoint="http://example.com/admin", issue="Open admin", severity="medium"),
    Finding(endpoint="http://example.com/api", issue="SQL injection", severity="high"),
]


class TestBuildJson:
    def test_structure(self):
        data = _build_json(_SAMPLE_FINDINGS, "2025-01-01T00:00:00Z")
        assert data["scan_time"] == "2025-01-01T00:00:00Z"
        assert data["total_findings"] == 2
        assert len(data["findings"]) == 2

    def test_empty_findings(self):
        data = _build_json([], "2025-01-01T00:00:00Z")
        assert data["total_findings"] == 0
        assert data["findings"] == []


class TestBuildMarkdown:
    def test_contains_header(self):
        md = _build_markdown(_SAMPLE_FINDINGS, "2025-01-01T00:00:00Z")
        assert "# API Security Scan Report" in md
        assert "Total Findings:** 2" in md

    def test_contains_findings(self):
        md = _build_markdown(_SAMPLE_FINDINGS, "2025-01-01T00:00:00Z")
        assert "Open admin" in md
        assert "SQL injection" in md
        assert "HIGH" in md

    def test_empty_findings(self):
        md = _build_markdown([], "2025-01-01T00:00:00Z")
        assert "No security issues detected" in md


class TestGenerateReport:
    def test_writes_files(self, tmp_path):
        json_path = tmp_path / "report.json"
        md_path = tmp_path / "report.md"

        with (
            patch("ai_sec_scan.reports.generator._JSON_OUTPUT", json_path),
            patch("ai_sec_scan.reports.generator._MD_OUTPUT", md_path),
        ):
            generate_report(_SAMPLE_FINDINGS)

        assert json_path.exists()
        assert md_path.exists()

        data = json.loads(json_path.read_text())
        assert data["total_findings"] == 2

        md = md_path.read_text()
        assert "Open admin" in md
