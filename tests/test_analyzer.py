from __future__ import annotations

from unittest.mock import patch

from ai_sec_scan.llm.analyzer import AnalysisResult, analyze_with_llm


class TestAnalyzeWithLlm:
    async def test_no_api_key_returns_fallback(self):
        with patch("ai_sec_scan.llm.analyzer._API_KEY", ""):
            result = await analyze_with_llm("http://example.com", "<html>test</html>")

        assert result["endpoint"] == "http://example.com"
        assert result["ai_risk"] == "low"
        assert "not set" in result["explanation"].lower()

    async def test_result_matches_typed_dict(self):
        with patch("ai_sec_scan.llm.analyzer._API_KEY", ""):
            result = await analyze_with_llm("http://example.com", "body")

        assert "endpoint" in result
        assert "ai_risk" in result
        assert "explanation" in result

    def test_analysis_result_type(self):
        result = AnalysisResult(
            endpoint="http://example.com",
            ai_risk="high",
            explanation="Test explanation",
        )
        assert result["ai_risk"] == "high"
