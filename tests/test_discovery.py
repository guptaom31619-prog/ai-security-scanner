from __future__ import annotations

import httpx

from ai_sec_scan.scanner.discovery import (
    _is_nextjs_soft_404,
    normalize_url,
    resolve_host,
)


class TestNormalizeUrl:
    def test_adds_https_when_no_scheme(self):
        assert normalize_url("example.com") == "https://example.com"

    def test_preserves_http(self):
        assert normalize_url("http://example.com") == "http://example.com"

    def test_strips_trailing_slash(self):
        assert normalize_url("https://example.com/") == "https://example.com"

    def test_strips_trailing_slash_on_path(self):
        assert normalize_url("https://example.com/api/") == "https://example.com/api"

    def test_preserves_port(self):
        result = normalize_url("http://localhost:8080/api/")
        assert result == "http://localhost:8080/api"


class TestResolveHost:
    def test_resolves_localhost(self):
        addresses = resolve_host("localhost")
        assert len(addresses) > 0
        assert any(addr in ("127.0.0.1", "::1") for addr in addresses)

    def test_invalid_host_returns_empty(self):
        addresses = resolve_host("this-host-definitely-does-not-exist.invalid")
        assert addresses == []


class TestIsNextjsSoft404:
    def test_non_200_returns_false(self):
        resp = httpx.Response(404, text="not found", headers={"content-type": "text/html"})
        assert _is_nextjs_soft_404(resp) is False

    def test_non_html_returns_false(self):
        resp = httpx.Response(
            200, text='{"error": "not found"}', headers={"content-type": "application/json"}
        )
        assert _is_nextjs_soft_404(resp) is False

    def test_nextjs_signals_detected(self):
        body = "<html><body>/_next/static/chunks/main.js</body></html>"
        resp = httpx.Response(200, text=body, headers={"content-type": "text/html"})
        assert _is_nextjs_soft_404(resp) is True

    def test_normal_html_returns_false(self):
        body = "<html><body>Hello</body></html>"
        resp = httpx.Response(200, text=body, headers={"content-type": "text/html"})
        assert _is_nextjs_soft_404(resp) is False
