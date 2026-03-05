from __future__ import annotations

import httpx

from ai_sec_scan.checks.advanced_checks import (
    _check_missing_security_headers,
    _check_sensitive_data_exposure,
)
from ai_sec_scan.checks.basic_checks import (
    _check_open_admin,
    _path_contains,
)


class TestPathContains:
    def test_match(self):
        assert _path_contains("http://example.com/admin/dashboard", frozenset({"admin"}))

    def test_no_match(self):
        assert not _path_contains("http://example.com/home", frozenset({"admin"}))

    def test_case_insensitive(self):
        assert _path_contains("http://example.com/Admin", frozenset({"admin"}))


class TestCheckOpenAdmin:
    def test_admin_path_detected(self):
        finding = _check_open_admin("http://example.com/admin")
        assert finding is not None
        assert finding["severity"] == "medium"
        assert "admin" in finding["issue"].lower()

    def test_debug_path_detected(self):
        finding = _check_open_admin("http://example.com/debug")
        assert finding is not None

    def test_normal_path_clean(self):
        finding = _check_open_admin("http://example.com/products")
        assert finding is None


class TestMissingSecurityHeaders:
    def test_all_missing(self):
        resp = httpx.Response(200, headers={})
        finding = _check_missing_security_headers("http://example.com", resp)
        assert finding is not None
        assert finding["severity"] == "medium"

    def test_all_present(self):
        resp = httpx.Response(
            200,
            headers={
                "x-frame-options": "DENY",
                "content-security-policy": "default-src 'self'",
                "strict-transport-security": "max-age=31536000",
            },
        )
        finding = _check_missing_security_headers("http://example.com", resp)
        assert finding is None

    def test_partial_missing(self):
        resp = httpx.Response(200, headers={"x-frame-options": "DENY"})
        finding = _check_missing_security_headers("http://example.com", resp)
        assert finding is not None
        assert (
            "content-security-policy" in finding["issue"]
            or "strict-transport-security" in finding["issue"]
        )


class TestSensitiveDataExposure:
    def test_password_in_body(self):
        resp = httpx.Response(200, text='{"password": "secret123"}')
        finding = _check_sensitive_data_exposure("http://example.com/api", resp)
        assert finding is not None
        assert finding["severity"] == "high"

    def test_clean_body(self):
        resp = httpx.Response(200, text='{"name": "Alice", "role": "user"}')
        finding = _check_sensitive_data_exposure("http://example.com/api", resp)
        assert finding is None

    def test_api_key_in_body(self):
        resp = httpx.Response(200, text="Your api_key is exposed here")
        finding = _check_sensitive_data_exposure("http://example.com", resp)
        assert finding is not None
