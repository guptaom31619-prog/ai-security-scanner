from __future__ import annotations

import asyncio
import threading

import httpx
import typer
from dotenv import load_dotenv
from rich.console import Console

load_dotenv()

from ai_sec_scan.checks.advanced_checks import run_advanced_checks
from ai_sec_scan.checks.basic_checks import Finding, run_basic_checks
from ai_sec_scan.llm.analyzer import analyze_with_llm
from ai_sec_scan.reports.generator import generate_report
from ai_sec_scan.scanner.discovery import discover_endpoints
from ai_sec_scan.scanner.queue import enqueue_endpoint
from ai_sec_scan.scanner.zap_scanner import run_zap_scan

app = typer.Typer(
    name="ai-sec-scan",
    help="AI-powered security scanner.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()

_scan_app = typer.Typer(help="Scan commands.", no_args_is_help=True)
app.add_typer(_scan_app, name="scan")

# Paths that warrant AI analysis even without prior findings
_HIGH_SIGNAL_PATHS = frozenset(
    {
        "login",
        "admin",
        "auth",
        "users",
        "config",
        "debug",
        "internal",
        "api",
        "graphql",
    }
)


def _is_high_signal(endpoint: str) -> bool:
    return any(kw in endpoint.lower() for kw in _HIGH_SIGNAL_PATHS)


def _print_findings(findings: list[Finding], title: str) -> None:
    console.print(f"\n[bold]{title}[/bold]")
    if not findings:
        console.print("  [green]None.[/green]")
        return
    seen: set[tuple[str, str]] = set()
    for f in findings:
        key = (f["issue"], f["severity"])
        if key in seen:
            continue
        seen.add(key)
        sev = f["severity"].upper()
        color = "red" if sev == "HIGH" else "yellow" if sev == "MEDIUM" else "blue"
        console.print(f"\n  [[{color}]{sev}[/{color}]] {f['issue']}")
        console.print(f"  Endpoint: {f['endpoint']}")


async def _run_custom_checks(
    endpoints: list[str],
) -> tuple[list[Finding], list[Finding]]:
    """Fetch all endpoints once, run basic + advanced checks concurrently."""

    async def fetch(ep: str) -> tuple[str, httpx.Response | None]:
        try:
            async with httpx.AsyncClient(timeout=4, follow_redirects=True) as c:
                return ep, await c.get(ep)
        except httpx.HTTPError:
            return ep, None

    fetched = await asyncio.gather(*[fetch(ep) for ep in endpoints])

    basic, advanced = await asyncio.gather(
        asyncio.gather(*[run_basic_checks(ep) for ep in endpoints]),
        asyncio.gather(
            *[run_advanced_checks(ep, resp) for ep, resp in fetched if resp is not None]
        ),
    )

    basic_flat = [f for findings in basic for f in findings]
    advanced_flat = [f for findings in advanced for f in findings]
    return basic_flat, advanced_flat


async def _run_ai(
    endpoints: list[str],
    findings_so_far: list[Finding],
) -> list[Finding]:
    """Only run AI on endpoints that already have findings or are high-signal."""
    flagged = {f["endpoint"] for f in findings_so_far}
    targets = [ep for ep in endpoints if ep in flagged or _is_high_signal(ep)]
    targets = targets[:10]  # cap at 10 LLM calls to keep it fast

    if not targets:
        return []

    async def fetch_and_analyze(ep: str) -> Finding | None:
        try:
            async with httpx.AsyncClient(timeout=4, follow_redirects=True) as c:
                resp = await c.get(ep)
                text = resp.text
        except httpx.HTTPError:
            text = ""
        result = await analyze_with_llm(ep, text)
        if result["ai_risk"] != "low":
            return Finding(
                endpoint=result["endpoint"],
                issue=f"[AI] {result['explanation']}",
                severity=result["ai_risk"],
            )
        return None

    results = await asyncio.gather(*[fetch_and_analyze(ep) for ep in targets])
    return [r for r in results if r is not None]


@_scan_app.callback(invoke_without_command=True)
def scan_callback(
    ctx: typer.Context,
    target: str = typer.Argument(None, help="Target URL or domain to scan."),
) -> None:
    """Fast scan: ZAP + discovery run in parallel, AI only on high-signal endpoints."""
    if ctx.invoked_subcommand is not None:
        return
    if target is None:
        raise typer.BadParameter("Missing argument 'TARGET'.")

    console.print(f"[bold]Scanning:[/bold] {target}\n")

    # ── Phase 1: ZAP + Discovery in parallel (ZAP in a thread, discovery async) ──
    zap_findings: list[Finding] = []
    zap_done = threading.Event()

    def _zap_thread() -> None:
        nonlocal zap_findings
        console.print("[bold]Running OWASP ZAP scan...[/bold]")
        zap_findings = run_zap_scan(target)
        zap_done.set()

    t = threading.Thread(target=_zap_thread, daemon=True)
    t.start()

    console.print("[bold]Discovering endpoints...[/bold]")
    endpoints = asyncio.run(discover_endpoints(target))

    # Wait for ZAP (it's bounded by _ASCAN_TIMEOUT so won't block long)
    zap_done.wait()

    # ── Phase 2: Custom checks on discovered endpoints ─────────────────────────
    all_findings: list[Finding] = list(zap_findings)

    if endpoints:
        console.print(f"\n[bold]Running custom checks on {len(endpoints)} endpoint(s)...[/bold]")
        basic, advanced = asyncio.run(_run_custom_checks(endpoints))
        all_findings.extend(basic)
        all_findings.extend(advanced)
    else:
        basic, advanced = [], []

    # ── Phase 3: AI analysis (capped, high-signal only) ───────────────────────
    console.print("\n[bold]Running AI analysis...[/bold]")
    ai_findings = asyncio.run(_run_ai(endpoints, basic + advanced))
    all_findings.extend(ai_findings)

    # ── Phase 4: Queue endpoints ───────────────────────────────────────────────
    if endpoints:
        for ep in endpoints:
            try:
                enqueue_endpoint(ep)
            except Exception:
                pass

    # ── Output ─────────────────────────────────────────────────────────────────
    console.print(f"\n[bold]Discovered endpoints:[/bold] {len(endpoints)}")
    for ep in endpoints:
        console.print(f"  {ep}")

    _print_findings(zap_findings, "ZAP Findings:")
    _print_findings(basic + advanced, "Custom Security Findings:")

    console.print("\n[bold]AI Risk Analysis:[/bold]")
    if ai_findings:
        for f in ai_findings:
            sev = f["severity"].upper()
            color = "red" if sev == "HIGH" else "yellow"
            console.print(f"\n  [[{color}]AI {sev} RISK[/{color}]]")
            console.print(f"  Endpoint: {f['endpoint']}")
            console.print(f"  Reason: {f['issue'].removeprefix('[AI] ')}")
    else:
        console.print("  [green]No AI-detected risks.[/green]")

    # ── Report ─────────────────────────────────────────────────────────────────
    generate_report(all_findings)
    console.print(
        f"\n[dim]↳ Report: {len(all_findings)} total finding(s) "
        "→ security_report.json, security_report.md[/dim]"
    )
    if endpoints:
        console.print(f"[dim]↳ {len(endpoints)} endpoint(s) queued for deep scan.[/dim]")


def main() -> None:
    app()


if __name__ == "__main__":
    main()
