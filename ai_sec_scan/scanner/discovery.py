from __future__ import annotations

import asyncio
import re
import socket
from dataclasses import dataclass, field
from urllib.parse import urlparse, urlunparse

import httpx
from rich.console import Console

from ai_sec_scan.config import config

console = Console()

COMMON_API_PATHS: list[str] = [
    # Auth & identity
    "/login",
    "/logout",
    "/register",
    "/signup",
    "/auth",
    "/auth/login",
    "/auth/register",
    "/auth/token",
    "/oauth/token",
    "/token",
    "/forgot-password",
    "/reset-password",
    # User management
    "/users",
    "/user",
    "/profile",
    "/account",
    "/me",
    "/members",
    # Admin & internal
    "/admin",
    "/admin/login",
    "/admin/dashboard",
    "/admin/users",
    "/admin-panel",
    "/dashboard",
    "/internal",
    "/superadmin",
    "/manage",
    "/console",
    "/control",
    "/staff",
    # Config & debug
    "/config",
    "/configuration",
    "/settings",
    "/debug",
    "/env",
    "/.env",
    "/phpinfo.php",
    "/info",
    "/server-info",
    "/server-status",
    # E-commerce & CRM
    "/products",
    "/product",
    "/categories",
    "/category",
    "/orders",
    "/order",
    "/cart",
    "/checkout",
    "/invoices",
    "/invoice",
    "/customers",
    "/customer",
    "/leads",
    "/contacts",
    "/contact",
    "/quotes",
    "/payments",
    "/subscriptions",
    "/billing",
    "/reports",
    "/report",
    "/sales",
    "/inventory",
    "/pricing",
    "/price",
    "/estimates",
    "/quotations",
    # Content & misc
    "/search",
    "/posts",
    "/comments",
    "/upload",
    "/uploads",
    "/files",
    "/media",
    "/images",
    "/assets",
    "/docs",
    "/documentation",
    "/swagger",
    "/swagger-ui",
    "/swagger-ui.html",
    "/api-docs",
    "/openapi.json",
    "/openapi.yaml",
    # Health & infra
    "/health",
    "/healthz",
    "/ready",
    "/readyz",
    "/status",
    "/metrics",
    "/ping",
    "/version",
    "/changelog",
    # API versioned
    "/api",
    "/api/v1",
    "/api/v2",
    "/api/v3",
    "/api/users",
    "/api/auth",
    "/api/login",
    "/api/products",
    "/api/orders",
    "/api/customers",
    "/api/pricing",
    "/api/leads",
    "/api/reports",
    "/v1/users",
    "/v1/login",
    "/v1/products",
    "/v1/orders",
    "/v2/users",
    "/v2/products",
    "/api/v1/users",
    "/api/v1/login",
    "/api/v1/products",
    "/api/v1/orders",
    "/api/v1/auth",
    # Next.js / SSR internals
    "/_next/static",
    "/api/auth/session",
    "/api/auth/csrf",
    "/api/auth/providers",
    "/api/auth/signin",
    "/api/auth/signout",
    # WordPress / CMS
    "/wp-admin",
    "/wp-login.php",
    "/wp-json/wp/v2/users",
    "/xmlrpc.php",
    "/sitemap.xml",
    "/robots.txt",
    # Backup & exposed files
    "/.git/config",
    "/backup",
    "/dump",
    "/export",
    "/import",
    # Common pages (marketing/CMS sites)
    "/about",
    "/about-us",
    "/careers",
    "/clients",
    "/services",
    "/solutions",
    "/team",
    "/blog",
    "/news",
    "/faq",
    "/privacy-policy",
    "/terms",
    "/terms-of-service",
]

VALID_STATUSES: frozenset[int] = frozenset({200, 401, 403})

# Next.js apps return 200 with HTML for unknown routes (client-side routing).
# We detect this by checking if the response body contains Next.js fingerprints.
_NEXTJS_404_SIGNALS: list[str] = [
    "/_next/static/",
    "__next_f",
    "_not-found",
    "This page could not be found",
]

_SITEMAP_LOC_RE = re.compile(r"<loc>(https?://[^<]+)</loc>")


@dataclass
class DiscoveryResult:
    target: str
    normalized_url: str
    scheme: str
    host: str
    port: int | None
    ip_addresses: list[str] = field(default_factory=list)
    status_code: int | None = None
    redirect_chain: list[str] = field(default_factory=list)
    response_headers: dict[str, str] = field(default_factory=dict)
    server: str | None = None
    error: str | None = None


def normalize_url(target: str) -> str:
    """Ensure target has a scheme; default to https."""
    if "://" not in target:
        target = f"https://{target}"
    parsed = urlparse(target)
    normalized = urlunparse(parsed._replace(path=parsed.path.rstrip("/") or ""))
    return normalized


def resolve_host(host: str) -> list[str]:
    """Return all IPv4/IPv6 addresses for a hostname."""
    try:
        results = socket.getaddrinfo(host, None)
        seen: set[str] = set()
        addresses: list[str] = []
        for _family, _type, _proto, _canonname, sockaddr in results:
            ip = sockaddr[0]
            if ip not in seen:
                seen.add(ip)
                addresses.append(ip)
        return addresses
    except socket.gaierror:
        return []


def _is_nextjs_soft_404(response: httpx.Response) -> bool:
    """
    Next.js apps serve 200 for unknown routes with a client-side 404 page.
    Detect by looking for Next.js runtime fingerprints in the body.
    """
    if response.status_code != 200:
        return False
    content_type = response.headers.get("content-type", "")
    if "text/html" not in content_type:
        return False
    body = response.text
    return any(signal in body for signal in _NEXTJS_404_SIGNALS)


async def _fetch_sitemap_paths(client: httpx.AsyncClient, base_url: str) -> list[str]:
    """Extract path list from /sitemap.xml if available."""
    try:
        resp = await client.get(f"{base_url}/sitemap.xml")
        if resp.status_code == 200 and "xml" in resp.headers.get("content-type", ""):
            urls = _SITEMAP_LOC_RE.findall(resp.text)
            paths = []
            for url in urls:
                parsed = urlparse(url)
                path = parsed.path.rstrip("/") or "/"
                if path not in paths:
                    paths.append(path)
            return paths
    except httpx.HTTPError:
        pass
    return []


async def discover(target: str) -> DiscoveryResult:
    """
    Perform initial target discovery:
    - Normalize the URL
    - Resolve DNS
    - Make an HTTP HEAD (falling back to GET) to collect status, headers, redirects
    """
    normalized = normalize_url(target)
    parsed = urlparse(normalized)
    host = parsed.hostname or ""
    port = parsed.port

    ip_addresses = resolve_host(host)

    result = DiscoveryResult(
        target=target,
        normalized_url=normalized,
        scheme=parsed.scheme,
        host=host,
        port=port,
        ip_addresses=ip_addresses,
    )

    try:
        async with httpx.AsyncClient(
            headers=config.http_headers(),
            timeout=config.timeout,
            follow_redirects=True,
        ) as client:
            response = await client.head(normalized)

            if response.status_code == 405:
                response = await client.get(normalized)

            result.status_code = response.status_code
            result.response_headers = dict(response.headers)
            result.server = response.headers.get("server")
            result.redirect_chain = [str(r.url) for r in response.history]

    except httpx.ConnectError as exc:
        result.error = f"Connection failed: {exc}"
    except httpx.TimeoutException:
        result.error = f"Request timed out after {config.timeout}s"
    except httpx.HTTPError as exc:
        result.error = f"HTTP error: {exc}"

    return result


async def _probe(
    client: httpx.AsyncClient,
    url: str,
    discovered: list[str],
    semaphore: asyncio.Semaphore,
) -> None:
    async with semaphore:
        try:
            response = await client.get(url)
            if response.status_code in VALID_STATUSES and not _is_nextjs_soft_404(response):
                discovered.append(url)
                console.print(f"  [green]✓[/green] [{response.status_code}] {url}")
        except httpx.TimeoutException:
            pass
        except httpx.ConnectError:
            console.print(f"  [red]✗[/red] Unreachable: {url}")
        except httpx.HTTPError:
            pass


async def discover_endpoints(base_url: str) -> list[str]:
    """
    Discover live endpoints on base_url via:
    1. Sitemap parsing (pulls real known paths)
    2. Concurrent probing of COMMON_API_PATHS

    Next.js soft-404s (200 HTML with client-side not-found page) are filtered out.
    """
    base = base_url.rstrip("/")
    discovered: list[str] = []
    semaphore = asyncio.Semaphore(40)  # max 40 concurrent requests

    async with httpx.AsyncClient(
        headers=config.http_headers(),
        timeout=3,
        follow_redirects=True,
    ) as client:
        # Phase 1: extract real paths from sitemap
        sitemap_paths = await _fetch_sitemap_paths(client, base)
        if sitemap_paths:
            console.print(
                f"  [cyan]📄[/cyan] Sitemap found — {len(sitemap_paths)} paths loaded"
            )

        # Merge sitemap paths + static probe list, deduplicated
        all_paths = list(dict.fromkeys(sitemap_paths + COMMON_API_PATHS))

        # Phase 2: concurrent probing
        tasks = [
            _probe(client, f"{base}{path}", discovered, semaphore)
            for path in all_paths
            if path != "/"
        ]
        await asyncio.gather(*tasks)

    return discovered
