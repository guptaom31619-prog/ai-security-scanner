from __future__ import annotations

from typing import TypedDict
from urllib.parse import urlparse

import httpx

from ai_sec_scan.config import config

_TIMEOUT = 5

_SENSITIVE_PATH_WORDS: frozenset[str] = frozenset({"admin", "internal", "users", "config"})
_ADMIN_PATH_WORDS: frozenset[str] = frozenset({"admin", "admin-panel", "debug", "internal"})
_SQLI_SIGNALS: frozenset[str] = frozenset(
    {"sql", "mysql", "postgres", "syntax error", "database error"}
)
_SQLI_PAYLOAD = "?test=' OR '1'='1"


class Finding(TypedDict):
    endpoint: str
    issue: str
    severity: str


def _path_contains(endpoint: str, words: frozenset[str]) -> bool:
    path = urlparse(endpoint).path.lower()
    return any(word in path for word in words)


async def _check_missing_auth(client: httpx.AsyncClient, endpoint: str) -> Finding | None:
    if not _path_contains(endpoint, _SENSITIVE_PATH_WORDS):
        return None
    try:
        response = await client.get(endpoint)
        if response.status_code == 200:
            return Finding(
                endpoint=endpoint,
                issue="Potential missing authentication",
                severity="high",
            )
    except httpx.HTTPError:
        pass
    return None


async def _check_sqli(client: httpx.AsyncClient, endpoint: str) -> Finding | None:
    url = endpoint.rstrip("/") + _SQLI_PAYLOAD
    try:
        response = await client.get(url)
        body = response.text.lower()
        if any(signal in body for signal in _SQLI_SIGNALS):
            return Finding(
                endpoint=endpoint,
                issue="Possible SQL injection signal",
                severity="high",
            )
    except httpx.HTTPError:
        pass
    return None


def _check_open_admin(endpoint: str) -> Finding | None:
    if _path_contains(endpoint, _ADMIN_PATH_WORDS):
        return Finding(
            endpoint=endpoint,
            issue="Exposed admin/debug endpoint",
            severity="medium",
        )
    return None


async def run_basic_checks(endpoint: str) -> list[Finding]:
    """
    Run three passive/active security checks against a single endpoint.

    Returns a list of findings; empty list means no issues detected.
    """
    findings: list[Finding] = []

    open_admin = _check_open_admin(endpoint)
    if open_admin:
        findings.append(open_admin)

    try:
        async with httpx.AsyncClient(
            headers=config.http_headers(),
            timeout=_TIMEOUT,
            follow_redirects=True,
        ) as client:
            for check in (_check_missing_auth, _check_sqli):
                finding = await check(client, endpoint)
                if finding:
                    findings.append(finding)
    except httpx.ConnectError:
        pass
    except httpx.TimeoutException:
        pass

    return findings
