from __future__ import annotations

import time
from typing import TypedDict

from rich.console import Console
from zapv2 import ZAPv2

console = Console()

_ZAP_URL = "http://127.0.0.1:8090"
_ZAP_PROXIES = {"http": _ZAP_URL, "https": _ZAP_URL}

_SPIDER_TIMEOUT  = 45   # max seconds for spider
_POLL_INTERVAL   = 2
_ACTIVE_SCAN     = False  # set True only when running overnight / CI — too slow for interactive

# ZAP risk levels → our severity vocabulary
_RISK_MAP: dict[str, str] = {
    "High": "high",
    "Medium": "medium",
    "Low": "low",
    "Informational": "low",
}


class ZapFinding(TypedDict):
    endpoint: str
    issue: str
    severity: str


def _wait(poll_fn: callable, label: str, timeout: int) -> None:
    """Poll until 100% or timeout — always returns, never blocks forever."""
    elapsed = 0
    while elapsed < timeout:
        try:
            pct = int(poll_fn())
        except (ValueError, TypeError):
            pct = 0
        console.print(f"  {label}: {pct}%", end="\r")
        if pct >= 100:
            break
        time.sleep(_POLL_INTERVAL)
        elapsed += _POLL_INTERVAL
    console.print(f"  {label}: done ({elapsed}s)    ")


def run_zap_scan(target: str) -> list[ZapFinding]:
    """
    Fast OWASP ZAP scan:
    - Spider: max 30s, 5 threads
    - Active scan: LOW strength + LOW threshold, max 60s
    - Returns whatever alerts exist at timeout — never hangs
    """
    try:
        zap = ZAPv2(proxies=_ZAP_PROXIES)

        # Clear previous session alerts for this target
        zap.core.delete_all_alerts()

        # ── Spider ────────────────────────────────────────────────────────────
        console.print("[bold]Starting ZAP spider...[/bold]")
        spider_id = zap.spider.scan(target, maxchildren=10, recurse=True)
        _wait(lambda: zap.spider.status(spider_id), "Spider", _SPIDER_TIMEOUT)

        # ── Active scan (optional — disabled by default for speed) ───────────
        if _ACTIVE_SCAN:
            console.print("[bold]Starting active scan...[/bold]")
            try:
                zap.ascan.set_option_max_scan_duration_in_mins(2)
                zap.ascan.set_option_thread_per_host(3)
            except Exception:
                pass
            ascan_id = zap.ascan.scan(target, recurse=False)
            _wait(lambda: zap.ascan.status(ascan_id), "Active scan", 120)
        else:
            console.print("  [dim]Active scan skipped (passive-only mode)[/dim]")

        # ── Collect alerts ────────────────────────────────────────────────────
        console.print("[bold]Fetching alerts...[/bold]")
        alerts = zap.core.alerts(baseurl=target)

        findings: list[ZapFinding] = [
            ZapFinding(
                endpoint=a.get("url", target),
                issue=a.get("name", "Unknown issue"),
                severity=_RISK_MAP.get(a.get("risk", ""), "low"),
            )
            for a in alerts
        ]

        console.print(
            f"  [green]✓[/green] ZAP done — "
            f"[bold]{len(findings)}[/bold] alert(s)"
        )
        return findings

    except Exception as exc:
        console.print(f"  [red]✗[/red] ZAP unavailable: {exc}")
        return []
