from __future__ import annotations

import asyncio
import time

import httpx
from rich.console import Console

from ai_sec_scan.checks.advanced_checks import run_advanced_checks
from ai_sec_scan.checks.basic_checks import Finding, run_basic_checks
from ai_sec_scan.llm.analyzer import AnalysisResult, analyze_with_llm
from ai_sec_scan.reports.generator import generate_report
from ai_sec_scan.scanner.queue import dequeue_endpoint

console = Console()

_FETCH_TIMEOUT = 5
_IDLE_SLEEP = 2


async def _fetch(endpoint: str) -> httpx.Response | None:
    try:
        async with httpx.AsyncClient(timeout=_FETCH_TIMEOUT, follow_redirects=True) as client:
            return await client.get(endpoint)
    except httpx.HTTPError as exc:
        console.print(f"  [red]✗[/red] Fetch failed for {endpoint}: {exc}")
        return None


def _print_findings(findings: list[Finding]) -> None:
    if not findings:
        return
    for finding in findings:
        severity = finding["severity"].upper()
        color = "red" if severity == "HIGH" else "yellow" if severity == "MEDIUM" else "blue"
        console.print(f"  [[{color}]{severity}[/{color}]] {finding['issue']}")
        console.print(f"  Endpoint: {finding['endpoint']}")


def _print_ai_result(result: AnalysisResult) -> None:
    risk = result["ai_risk"].upper()
    if risk == "LOW":
        return
    color = "red" if risk == "HIGH" else "yellow"
    console.print(f"  [[{color}]AI {risk} RISK[/{color}]]")
    console.print(f"  Endpoint: {result['endpoint']}")
    console.print(f"  Reason: {result['explanation']}")


async def _process(endpoint: str, all_findings: list[Finding]) -> None:
    console.print(f"\n[bold]Scanning:[/bold] {endpoint}")

    response = await _fetch(endpoint)
    if response is None:
        return

    basic_findings, advanced_findings, ai_result = await asyncio.gather(
        run_basic_checks(endpoint),
        run_advanced_checks(endpoint, response),
        analyze_with_llm(endpoint, response.text),
    )

    endpoint_findings = basic_findings + advanced_findings
    all_findings.extend(endpoint_findings)

    # Promote non-low AI findings into the shared findings list
    if ai_result["ai_risk"] != "low":
        all_findings.append(
            Finding(
                endpoint=ai_result["endpoint"],
                issue=f"[AI] {ai_result['explanation']}",
                severity=ai_result["ai_risk"],
            )
        )

    console.print("\n  [bold]Security Findings:[/bold]")
    if endpoint_findings:
        _print_findings(endpoint_findings)
    else:
        console.print("  [green]No issues detected.[/green]")

    console.print("\n  [bold]AI Risk Analysis:[/bold]")
    if ai_result["ai_risk"] == "low":
        console.print("  [green]No AI-detected risks.[/green]")
    else:
        _print_ai_result(ai_result)

    generate_report(all_findings)
    console.print(
        f"  [dim]↳ Report updated: {len(all_findings)} total finding(s) "
        "→ security_report.json, security_report.md[/dim]"
    )


async def run_worker() -> None:
    console.print("[bold cyan]Worker started. Waiting for endpoints...[/bold cyan]")
    all_findings: list[Finding] = []
    while True:
        endpoint = dequeue_endpoint()
        if endpoint:
            await _process(endpoint, all_findings)
        else:
            time.sleep(_IDLE_SLEEP)


def main() -> None:
    from dotenv import load_dotenv

    load_dotenv()
    asyncio.run(run_worker())


if __name__ == "__main__":
    main()
