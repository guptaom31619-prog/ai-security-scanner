from __future__ import annotations

from ai_sec_scan.config import Config


def test_default_values():
    cfg = Config()
    assert cfg.timeout == 30
    assert cfg.user_agent == "ai-sec-scan/0.1.0"
    assert cfg.headers == {}


def test_http_headers_default():
    cfg = Config()
    headers = cfg.http_headers()
    assert headers == {"User-Agent": "ai-sec-scan/0.1.0"}


def test_http_headers_with_custom():
    cfg = Config(headers={"Authorization": "Bearer tok"})
    headers = cfg.http_headers()
    assert headers["User-Agent"] == "ai-sec-scan/0.1.0"
    assert headers["Authorization"] == "Bearer tok"
