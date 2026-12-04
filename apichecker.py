#!/usr/bin/env python3
"""
apichecker.py — Automated API Endpoint Tester
Author : termireum
Version: 1.0.0
"""

import argparse
import asyncio
import json
import os
import re
import sys
import time
from datetime import datetime
from typing import Optional
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup
from rich.console import Console
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.table import Table
from rich import box
from rich.text import Text

# ─── Console ──────────────────────────────────────────────────────────────────
console = Console()

# ─── Constants ────────────────────────────────────────────────────────────────
BANNER = r"""
[bold cyan]
  █████╗ ██████╗ ██╗ ██████╗██╗  ██╗███████╗ ██████╗██╗  ██╗███████╗██████╗ 
 ██╔══██╗██╔══██╗██║██╔════╝██║  ██║██╔════╝██╔════╝██║ ██╔╝██╔════╝██╔══██╗
 ███████║██████╔╝██║██║     ███████║█████╗  ██║     █████╔╝ █████╗  ██████╔╝
 ██╔══██║██╔═══╝ ██║██║     ██╔══██║██╔══╝  ██║     ██╔═██╗ ██╔══╝  ██╔══██╗
 ██║  ██║██║     ██║╚██████╗██║  ██║███████╗╚██████╗██║  ██╗███████╗██║  ██║
 ╚═╝  ╚═╝╚═╝     ╚═╝ ╚═════╝╚═╝  ╚═╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝
[/bold cyan][dim]  Automated API Endpoint Tester v1.0.0 — by termireum[/dim]
"""

# Noise patterns to filter out from discovered endpoints
NOISE_PATTERNS = re.compile(
    r"(webpack|hot-update|\.map$|sockjs|__webpack|/static/|"
    r"node_modules|\.chunk\.|fonts\.|\.woff|\.ttf|\.eot|"
    r"\.svg|\.png|\.jpg|\.jpeg|\.gif|\.ico|\.css|\.scss|"
    r"googleapis\.com|gstatic\.com|cloudflare|cdnjs|jsdelivr|"
    r"unpkg\.com|analytics|gtag|facebook\.com|twitter\.com|"
    r"doubleclick|adsense|recaptcha)",
    re.IGNORECASE,
)

# Regex patterns to find API endpoints inside JS source
JS_ENDPOINT_PATTERNS = [
    # fetch("...", ...) / fetch(`...`)
    re.compile(r"""(?:fetch|axios\.(?:get|post|put|patch|delete|request))\s*\(\s*['"`]([^'"`\s]{3,})['"`]""", re.IGNORECASE),
    # axios({ url: "..." })
    re.compile(r"""url\s*:\s*['"`]([/][^'"`\s]{2,})['"`]""", re.IGNORECASE),
    # "/api/..." or '/v1/...' bare string literals (must start with /)
    re.compile(r"""['"`](/(?:api|v\d|graphql|rest|service|internal|user|auth|admin|public)[^'"`\s]{0,200})['"`]""", re.IGNORECASE),
    # XMLHttpRequest .open("GET", "...")
    re.compile(r"""\.open\s*\(\s*['"`](GET|POST|PUT|PATCH|DELETE|HEAD)['"`]\s*,\s*['"`]([^'"`\s]{3,})['"`]""", re.IGNORECASE),
    # baseURL or BASE_URL = "https://..."
    re.compile(r"""(?:baseURL|BASE_URL|apiUrl|API_URL|endpoint)\s*[=:]\s*['"`](https?://[^'"`\s]+)['"`]""", re.IGNORECASE),
    # template literals: `${...}/api/endpoint`
    re.compile(r"""`[^`]*?(/(?:api|v\d|graphql|rest|service|user|auth|admin)[^`\s]{0,150})`""", re.IGNORECASE),
]

# HTTP methods to try when brute-forcing
HTTP_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"]

# Auth-related JS keywords
AUTH_KEYWORDS = {
    "jwt": ["Authorization", "Bearer", "jwt", "jwtToken", "access_token", "id_token"],
    "cookie": ["document.cookie", "Set-Cookie", "withCredentials", "credentials: 'include'", "httpOnly"],
    "apikey": ["x-api-key", "X-API-Key", "api_key", "apiKey", "api-key"],
    "basic": ["Basic ", "btoa(", "Authorization: Basic"],
    "oauth": ["oauth", "OAuth", "access_token", "refresh_token", "client_id"],
}


# ─── Helpers ──────────────────────────────────────────────────────────────────

def normalize_url(domain: str) -> str:
    """Ensure the domain has a proper scheme."""
    if not domain.startswith(("http://", "https://")):
        return f"https://{domain}"
    return domain


def is_same_origin(url: str, base: str) -> bool:
    """Check if URL belongs to the same host as base."""
    try:
        u = urlparse(url)
        b = urlparse(base)
        return u.netloc == b.netloc or u.netloc == ""
    except Exception:
        return False


def resolve_endpoint(endpoint: str, base_url: str) -> Optional[str]:
    """
    Turn a raw endpoint string into a full absolute URL.
    Returns None if it cannot be resolved to same-origin.
    """
    endpoint = endpoint.strip()
    if not endpoint or len(endpoint) < 2:
        return None

    if endpoint.startswith("http://") or endpoint.startswith("https://"):
        if not is_same_origin(endpoint, base_url):
            return None
        return endpoint

    if endpoint.startswith("//"):
        scheme = urlparse(base_url).scheme
        full = f"{scheme}:{endpoint}"
        if not is_same_origin(full, base_url):
            return None
        return full

    if endpoint.startswith("/"):
        parsed = urlparse(base_url)
        return f"{parsed.scheme}://{parsed.netloc}{endpoint}"

    return None


def deduplicate(endpoints: list[str]) -> list[str]:
    """Remove duplicates while preserving order."""
    seen = set()
    result = []
    for ep in endpoints:
        if ep not in seen:
            seen.add(ep)
            result.append(ep)
    return result


def is_noise(url: str) -> bool:
    return bool(NOISE_PATTERNS.search(url))


def status_color(code: int) -> str:
    if 200 <= code < 300:
        return "bold green"
    if 300 <= code < 400:
        return "bold yellow"
    if code == 401:
        return "bold red"
    if code == 403:
        return "bold magenta"
    if 400 <= code < 500:
        return "bold yellow"
    if code >= 500:
        return "bold red"
    return "white"


def build_headers(auth_type: str, credential: str, extra_header: str = "") -> dict:
    """Build the Authorization / Cookie header dict from user input."""
    headers = {
        "User-Agent": "Mozilla/5.0 (compatible; APIChecker/1.0)",
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "en-US,en;q=0.9",
    }
    if auth_type == "jwt":
        token = credential.strip()
        if not token.startswith("Bearer "):
            token = f"Bearer {token}"
        headers["Authorization"] = token
    elif auth_type == "cookie":
        headers["Cookie"] = credential.strip()
    elif auth_type == "apikey":
        hdr = extra_header.strip() if extra_header else "X-API-Key"
        headers[hdr] = credential.strip()
    elif auth_type == "basic":
        headers["Authorization"] = f"Basic {credential.strip()}"
    elif auth_type == "oauth":
        token = credential.strip()
        if not token.startswith("Bearer "):
            token = f"Bearer {token}"
        headers["Authorization"] = token
    return headers


def warning_message(code: int, url: str) -> str:
    if code == 401:
        return (
            f"[bold red][401][/bold red] [cyan]{url}[/cyan]\n"
            "      [yellow]→ Token rejected or not recognized by server.[/yellow]\n"
            "      [yellow]→ Check: token expired, wrong format, or missing prefix (Bearer).[/yellow]\n"
            "      [yellow]→ Try: refresh your token and re-run.[/yellow]"
        )
    if code == 403:
        return (
            f"[bold magenta][403][/bold magenta] [cyan]{url}[/cyan]\n"
            "      [yellow]→ Credential valid but access is forbidden.[/yellow]\n"
            "      [bold red]→ ⚑  POTENTIAL BOLA / BROKEN AUTH-Z ISSUE — worth investigating![/bold red]\n"
            "      [yellow]→ Recommend: test with different user roles / privilege levels.[/yellow]"
        )
    return ""


# ─── JS Scanning ──────────────────────────────────────────────────────────────

async def fetch_html(client: httpx.AsyncClient, url: str) -> Optional[str]:
    try:
        resp = await client.get(url, follow_redirects=True)
        resp.raise_for_status()
        return resp.text
    except Exception as e:
        console.print(f"[red][WARN][/red] Could not fetch {url}: {e}")
        return None


async def fetch_js(client: httpx.AsyncClient, url: str) -> Optional[str]:
    try:
        resp = await client.get(url, follow_redirects=True)
        if resp.status_code == 200:
            return resp.text
        return None
    except Exception:
        return None


def parse_js_for_endpoints(js_source: str, base_url: str) -> list[str]:
    """Extract API endpoint strings from JS source using all patterns."""
    found = []
    for pattern in JS_ENDPOINT_PATTERNS:
        for match in pattern.finditer(js_source):
            # Some patterns have 2 groups (method, url), pick the URL group
            groups = [g for g in match.groups() if g]
            for raw in groups:
                raw = raw.strip()
                # Skip HTTP method strings
                if raw.upper() in HTTP_METHODS:
                    continue
                resolved = resolve_endpoint(raw, base_url)
                if resolved and not is_noise(resolved):
                    found.append(resolved)
    return found


async def collect_js_urls(client: httpx.AsyncClient, base_url: str, html: str) -> list[str]:
    """Find all <script src="..."> JS file URLs from HTML."""
    soup = BeautifulSoup(html, "html.parser")
    js_urls = []
    for tag in soup.find_all("script", src=True):
        src = tag["src"].strip()
        if not src or src.startswith("data:"):
            continue
        full = urljoin(base_url, src)
        if is_same_origin(full, base_url) and not is_noise(full):
            js_urls.append(full)
    return list(dict.fromkeys(js_urls))  # deduplicate


async def auto_scan(client: httpx.AsyncClient, base_url: str) -> list[str]:
    """Crawl HTML, find JS files, parse them for endpoints."""
    console.print(f"\n[bold cyan][SCAN][/bold cyan] Crawling [cyan]{base_url}[/cyan] ...")

    html = await fetch_html(client, base_url)
    if not html:
        console.print("[red][ERROR][/red] Failed to fetch the target page.")
        sys.exit(1)

    js_urls = await collect_js_urls(client, base_url, html)
    console.print(f"[bold cyan][SCAN][/bold cyan] Found [bold]{len(js_urls)}[/bold] JS file(s)")

    all_endpoints: list[str] = []

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("{task.completed}/{task.total}"),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        task = progress.add_task("[cyan]Parsing JS files...", total=len(js_urls))
        for js_url in js_urls:
            js_text = await fetch_js(client, js_url)
            if js_text:
                eps = parse_js_for_endpoints(js_text, base_url)
                all_endpoints.extend(eps)
            progress.advance(task)

    result = deduplicate([ep for ep in all_endpoints if ep])
    return result


# ─── Auth Detection ───────────────────────────────────────────────────────────

async def detect_auth(client: httpx.AsyncClient, base_url: str, js_sources: list[str]) -> dict:
    """
    Detect auth type by:
    1. Probing base URL without credentials → check WWW-Authenticate
    2. Scanning all collected JS source text for auth keywords
    Returns dict with keys: type (str), confidence (str), evidence (str)
    """
    scores = {k: 0 for k in AUTH_KEYWORDS}
    evidence_map = {k: [] for k in AUTH_KEYWORDS}

    # --- 1. Probe response headers ---
    try:
        resp = await client.get(base_url, follow_redirects=True)
        www_auth = resp.headers.get("www-authenticate", "")
        set_cookie = resp.headers.get("set-cookie", "")
        if "Bearer" in www_auth or "JWT" in www_auth.upper():
            scores["jwt"] += 10
            evidence_map["jwt"].append(f"WWW-Authenticate: {www_auth[:80]}")
        if "Basic" in www_auth:
            scores["basic"] += 10
            evidence_map["basic"].append(f"WWW-Authenticate: {www_auth[:80]}")
        if set_cookie:
            scores["cookie"] += 5
            evidence_map["cookie"].append(f"Set-Cookie header present")
    except Exception:
        pass

    # --- 2. Scan JS source text ---
    combined_js = " ".join(js_sources[:5])  # scan first 5 JS blobs (perf cap)
    for auth_type, keywords in AUTH_KEYWORDS.items():
        for kw in keywords:
            if kw.lower() in combined_js.lower():
                scores[auth_type] += 3
                evidence_map[auth_type].append(f'keyword: "{kw}"')

    # --- 3. Pick winner ---
    best_type = max(scores, key=lambda k: scores[k])
    best_score = scores[best_type]

    if best_score == 0:
        return {"type": "unknown", "confidence": "LOW", "evidence": "No auth signals found"}

    confidence = "HIGH" if best_score >= 10 else "MEDIUM" if best_score >= 5 else "LOW"
    evidence = ", ".join(evidence_map[best_type][:3])

    return {"type": best_type, "confidence": confidence, "evidence": evidence}


# ─── Load File Mode ───────────────────────────────────────────────────────────

def load_endpoints_file(path: str, base_url: str) -> list[str]:
    """Read endpoints.txt and resolve each line to full URL."""
    if not os.path.isfile(path):
        console.print(f"[red][ERROR][/red] File not found: {path}")
        sys.exit(1)

    raw_lines = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                raw_lines.append(line)

    resolved = []
    skipped = 0
    for raw in raw_lines:
        url = resolve_endpoint(raw, base_url)
        if url:
            resolved.append(url)
        else:
            skipped += 1

    resolved = deduplicate(resolved)
    if skipped:
        console.print(f"[yellow][WARN][/yellow] Skipped {skipped} lines (external/unresolvable)")
    return resolved


# ─── Credential Prompt ────────────────────────────────────────────────────────

def prompt_credentials(auth_info: dict) -> tuple[str, str, str]:
    """
    Interactive prompt for user credentials.
    Returns (auth_type, credential_string, extra_header_name).
    """
    auth_type = auth_info["type"]
    extra_header = ""

    # Map to friendly display names
    display = {
        "jwt": "JWT Bearer Token",
        "cookie": "Session Cookie",
        "apikey": "API Key",
        "basic": "HTTP Basic Auth (Base64 encoded)",
        "oauth": "OAuth Bearer Token",
        "unknown": "Unknown (manual select)",
    }

    console.print()
    console.print(Panel(
        f"[bold]Auth Type Detected:[/bold] [cyan]{display.get(auth_type, auth_type)}[/cyan]\n"
        f"[bold]Confidence:[/bold] [yellow]{auth_info['confidence']}[/yellow]\n"
        f"[bold]Evidence:[/bold] {auth_info['evidence']}",
        title="[bold yellow]⚑ AUTH DETECTION[/bold yellow]",
        border_style="yellow",
    ))

    if auth_type == "unknown":
        console.print("\n[yellow]Could not auto-detect auth type. Please select:[/yellow]")
        options = {"1": "jwt", "2": "cookie", "3": "apikey", "4": "basic", "5": "oauth", "6": "none"}
        for k, v in options.items():
            console.print(f"  [{k}] {display.get(v, v)}")
        choice = console.input("\n[bold]Select option [1-6]:[/bold] ").strip()
        auth_type = options.get(choice, "none")

    if auth_type == "none":
        return "none", "", ""

    if auth_type == "jwt":
        console.print("\n[dim]Paste your JWT token (with or without 'Bearer ' prefix):[/dim]")
        credential = console.input("[bold cyan]JWT Token:[/bold cyan] ").strip()

    elif auth_type == "cookie":
        console.print("\n[dim]Paste cookies in format: name1=value1; name2=value2[/dim]")
        credential = console.input("[bold cyan]Cookie:[/bold cyan] ").strip()

    elif auth_type == "apikey":
        console.print("\n[dim]Enter the header name (press Enter for default: X-API-Key):[/dim]")
        extra_header = console.input("[bold cyan]Header name:[/bold cyan] ").strip() or "X-API-Key"
        credential = console.input(f"[bold cyan]{extra_header} value:[/bold cyan] ").strip()

    elif auth_type == "basic":
        console.print("\n[dim]Paste Base64-encoded credentials (user:pass encoded) or raw user:pass:[/dim]")
        credential = console.input("[bold cyan]Basic Auth:[/bold cyan] ").strip()

    elif auth_type == "oauth":
        console.print("\n[dim]Paste your OAuth Bearer token:[/dim]")
        credential = console.input("[bold cyan]OAuth Token:[/bold cyan] ").strip()

    else:
        credential = ""

    return auth_type, credential, extra_header


# ─── Endpoint Testing ─────────────────────────────────────────────────────────

async def test_endpoint(
    client: httpx.AsyncClient,
    url: str,
    method: str,
    headers: dict,
    semaphore: asyncio.Semaphore,
    delay: float,
) -> dict:
    """
    Test a single endpoint. Returns result dict.
    Uses semaphore to limit concurrency and delay to be polite.
    """
    async with semaphore:
        start = time.monotonic()
        result = {
            "url": url,
            "method": method,
            "status_code": 0,
            "content_length": 0,
            "response_time_ms": 0,
            "warning": None,
            "error": None,
        }
        try:
            resp = await client.request(method, url, headers=headers, follow_redirects=False)
            elapsed = int((time.monotonic() - start) * 1000)
            content_len = len(resp.content)
            # Prefer Content-Length header if present
            cl_header = resp.headers.get("content-length")
            if cl_header and cl_header.isdigit():
                content_len = int(cl_header)

            result["status_code"] = resp.status_code
            result["content_length"] = content_len
            result["response_time_ms"] = elapsed

            if resp.status_code in (401, 403):
                result["warning"] = resp.status_code

        except httpx.TimeoutException:
            result["error"] = "TIMEOUT"
        except httpx.ConnectError:
            result["error"] = "CONNECT_ERROR"
        except Exception as e:
            result["error"] = str(e)[:60]

        await asyncio.sleep(delay)
        return result


async def run_tests(
    endpoints: list[str],
    headers: dict,
    method: str,
    threads: int,
    delay: float,
    timeout: float,
    proxy: Optional[str],
    verify_ssl: bool,
) -> list[dict]:
    """
    Run all endpoint tests concurrently with semaphore-limited concurrency.
    Prints a live table row for each result as it arrives.
    """
    semaphore = asyncio.Semaphore(threads)

    client_kwargs: dict = {
        "timeout": timeout,
        "verify": verify_ssl,
        "headers": {"User-Agent": headers.get("User-Agent", "APIChecker/1.0")},
    }
    if proxy:
        client_kwargs["proxies"] = {"http://": proxy, "https://": proxy}

    # Print table header
    console.print()
    console.rule("[bold cyan]Testing Endpoints[/bold cyan]")

    table = Table(
        box=box.SIMPLE_HEAD,
        show_header=True,
        header_style="bold white",
        show_lines=False,
        expand=False,
    )
    table.add_column("#", style="dim", width=4, justify="right")
    table.add_column("Method", width=8)
    table.add_column("Endpoint", width=55, no_wrap=True)
    table.add_column("Status", width=7, justify="center")
    table.add_column("Length", width=9, justify="right")
    table.add_column("Time(ms)", width=9, justify="right")
    table.add_column("", width=2)

    # We need to print rows live, so we use a live display trick:
    # collect results as tasks complete and print each row immediately.
    all_results: list[dict] = []
    index = 0

    # We'll use a different approach: print the header, then stream rows
    console.print(
        f"[bold]{'#':>4}  {'Method':<8}  {'Endpoint':<55}  {'Status':^7}  {'Length':>9}  {'Time':>8}  [/bold]"
    )
    console.print("─" * 100)

    async with httpx.AsyncClient(**client_kwargs) as client:
        tasks = [
            asyncio.create_task(
                test_endpoint(client, url, method, headers, semaphore, delay)
            )
            for url in endpoints
        ]

        for coro in asyncio.as_completed(tasks):
            result = await coro
            index += 1
            all_results.append(result)

            sc = result["status_code"]
            sc_style = status_color(sc)
            warn_flag = " ⚠" if result["warning"] else ""
            error_str = f"[dim]{result['error']}[/dim]" if result["error"] else ""

            status_display = f"[{sc_style}]{sc}[/{sc_style}]" if sc else f"[red]{result.get('error','ERR')[:7]}[/red]"
            endpoint_short = result["url"]
            if len(endpoint_short) > 55:
                endpoint_short = endpoint_short[:52] + "..."

            console.print(
                f"[dim]{index:>4}[/dim]  "
                f"[bold]{result['method']:<8}[/bold]  "
                f"[cyan]{endpoint_short:<55}[/cyan]  "
                f"{status_display:^7}  "
                f"[white]{result['content_length']:>9}[/white]  "
                f"[dim]{result['response_time_ms']:>7}ms[/dim]  "
                f"[bold yellow]{warn_flag}[/bold yellow]"
            )

    return all_results


# ─── Warnings Summary ─────────────────────────────────────────────────────────

def print_warnings(results: list[dict]) -> None:
    warnings = [r for r in results if r["warning"]]
    if not warnings:
        return

    console.print()
    console.rule("[bold yellow]⚠  WARNINGS[/bold yellow]")
    console.print()
    for r in warnings:
        msg = warning_message(r["warning"], r["url"])
        if msg:
            console.print(msg)
            console.print()


# ─── Summary ──────────────────────────────────────────────────────────────────

def print_summary(results: list[dict], target: str, mode: str, out_json: str, out_txt: str) -> None:
    total = len(results)
    counts: dict[str, int] = {}
    errors = sum(1 for r in results if r["error"])

    for r in results:
        sc = str(r["status_code"]) if r["status_code"] else "ERR"
        counts[sc] = counts.get(sc, 0) + 1

    console.print()
    console.rule("[bold green]Summary[/bold green]")

    summary_parts = [f"[bold]Total:[/bold] {total}"]
    for code, cnt in sorted(counts.items()):
        style = status_color(int(code)) if code.isdigit() else "red"
        summary_parts.append(f"[{style}]{code}[/{style}]: {cnt}")
    if errors:
        summary_parts.append(f"[red]Errors: {errors}[/red]")

    console.print("  " + "   ".join(summary_parts))
    console.print()
    if out_json:
        console.print(f"[green][SAVE][/green] JSON → [cyan]{out_json}[/cyan]")
    if out_txt:
        console.print(f"[green][SAVE][/green] TXT  → [cyan]{out_txt}[/cyan]")


# ─── Export ───────────────────────────────────────────────────────────────────

def export_results(
    results: list[dict],
    target: str,
    mode: str,
    auth_type: str,
    out_dir: str,
    no_export: bool,
) -> tuple[str, str]:
    if no_export:
        return "", ""

    os.makedirs(out_dir, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_target = urlparse(target).netloc.replace(":", "_") or "target"
    base_name = f"{safe_target}_{stamp}"

    json_path = os.path.join(out_dir, f"{base_name}.json")
    txt_path = os.path.join(out_dir, f"{base_name}.txt")

    # JSON
    total = len(results)
    status_counts: dict[str, int] = {}
    for r in results:
        key = str(r["status_code"]) if r["status_code"] else "error"
        status_counts[key] = status_counts.get(key, 0) + 1

    payload = {
        "meta": {
            "target": target,
            "mode": mode,
            "auth_type": auth_type,
            "timestamp": datetime.now().isoformat(),
            "total_endpoints": total,
        },
        "summary": status_counts,
        "warnings": [
            {"url": r["url"], "code": r["warning"], "method": r["method"]}
            for r in results
            if r["warning"]
        ],
        "results": results,
    }

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)

    # TXT
    with open(txt_path, "w", encoding="utf-8") as f:
        f.write(f"APIChecker Results\n")
        f.write(f"Target   : {target}\n")
        f.write(f"Mode     : {mode}\n")
        f.write(f"Auth     : {auth_type}\n")
        f.write(f"Time     : {datetime.now().isoformat()}\n")
        f.write(f"Total    : {total}\n")
        f.write("=" * 80 + "\n\n")

        for r in results:
            sc = r["status_code"] or r.get("error", "?")
            warn = " [WARN]" if r["warning"] else ""
            f.write(f"[{r['method']:>7}] {sc:>3}  {r['content_length']:>8}B  {r['response_time_ms']:>6}ms  {r['url']}{warn}\n")

        warnings = [r for r in results if r["warning"]]
        if warnings:
            f.write("\n\nWARNINGS\n" + "=" * 80 + "\n")
            for r in warnings:
                f.write(f"\n[{r['warning']}] {r['url']}\n")
                if r["warning"] == 403:
                    f.write("  → POTENTIAL BOLA/AuthZ issue\n")
                elif r["warning"] == 401:
                    f.write("  → Token rejected or expired\n")

    return json_path, txt_path


# ─── CLI ──────────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="apichecker.py",
        description="Automated API Endpoint Tester",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    p.add_argument("-d", "--domain", required=True, help="Target domain or URL (e.g. example.com)")
    p.add_argument("-f", "--file", metavar="FILE", help="Path to endpoints.txt (skips JS scan)")
    p.add_argument("-m", "--method", default="GET", choices=HTTP_METHODS + ["ALL"],
                   help="HTTP method to use (default: GET). ALL = tries all methods per endpoint")
    p.add_argument("--threads", type=int, default=5, help="Concurrent requests (default: 5)")
    p.add_argument("--delay", type=float, default=0.3, help="Delay between requests in seconds (default: 0.3)")
    p.add_argument("--timeout", type=float, default=10.0, help="Request timeout in seconds (default: 10)")
    p.add_argument("--proxy", metavar="URL", help="Proxy URL (e.g. http://127.0.0.1:8080 for Burp)")
    p.add_argument("--insecure", action="store_true", help="Skip SSL certificate verification")
    p.add_argument("--no-export", action="store_true", help="Do not save results to files")
    p.add_argument("--output-dir", default="results", metavar="DIR", help="Output directory (default: results/)")
    return p


# ─── Main ─────────────────────────────────────────────────────────────────────

async def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    console.print(BANNER)

    base_url = normalize_url(args.domain)
    mode = "file" if args.file else "auto_scan"
    verify_ssl = not args.insecure

    console.print(Panel(
        f"[bold]Target:[/bold]  [cyan]{base_url}[/cyan]\n"
        f"[bold]Mode:[/bold]    {'JS Auto-scan' if mode == 'auto_scan' else f'File: {args.file}'}\n"
        f"[bold]Threads:[/bold] {args.threads}   "
        f"[bold]Delay:[/bold] {args.delay}s   "
        f"[bold]Timeout:[/bold] {args.timeout}s   "
        f"[bold]SSL Verify:[/bold] {verify_ssl}",
        title="[bold cyan]Configuration[/bold cyan]",
        border_style="cyan",
    ))

    # Build a base client for scanning (no auth headers yet)
    base_client_kwargs: dict = {
        "timeout": args.timeout,
        "verify": verify_ssl,
        "follow_redirects": True,
    }
    if args.proxy:
        base_client_kwargs["proxies"] = {"http://": args.proxy, "https://": args.proxy}

    # ── Phase 1: Collect endpoints ──
    js_texts: list[str] = []
    endpoints: list[str] = []

    async with httpx.AsyncClient(**base_client_kwargs) as client:
        if mode == "auto_scan":
            # Collect JS sources for auth detection as well
            html = await fetch_html(client, base_url)
            if not html:
                console.print("[red][ERROR][/red] Cannot reach target. Check domain and connectivity.")
                sys.exit(1)

            js_urls = await collect_js_urls(client, base_url, html)
            console.print(f"[bold cyan][SCAN][/bold cyan] Found [bold]{len(js_urls)}[/bold] JS file(s), parsing...")

            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                BarColumn(),
                TextColumn("{task.completed}/{task.total}"),
                TimeElapsedColumn(),
                console=console,
            ) as progress:
                task = progress.add_task("[cyan]Parsing JS files...", total=max(len(js_urls), 1))
                for js_url in js_urls:
                    js_text = await fetch_js(client, js_url)
                    if js_text:
                        js_texts.append(js_text)
                        eps = parse_js_for_endpoints(js_text, base_url)
                        endpoints.extend(eps)
                    progress.advance(task)

            endpoints = deduplicate([ep for ep in endpoints if ep])

        else:  # file mode
            # Still try to fetch base page JS for auth detection
            try:
                html = await fetch_html(client, base_url)
                if html:
                    js_urls = await collect_js_urls(client, base_url, html)
                    for js_url in js_urls[:5]:  # just first 5 for auth detection
                        js_text = await fetch_js(client, js_url)
                        if js_text:
                            js_texts.append(js_text)
            except Exception:
                pass

            endpoints = load_endpoints_file(args.file, base_url)

        # ── Phase 2: Auth detection ──
        auth_info = await detect_auth(client, base_url, js_texts)

    console.print(
        f"\n[bold cyan][FOUND][/bold cyan] [bold]{len(endpoints)}[/bold] unique endpoint(s) collected"
    )

    if not endpoints:
        console.print(
            "[yellow][WARN][/yellow] No endpoints found.\n"
            "Tips: Try a different target, or use [bold]-f endpoints.txt[/bold] to supply them manually."
        )
        sys.exit(0)

    # ── Phase 3: Credential prompt ──
    auth_type, credential, extra_header = prompt_credentials(auth_info)
    headers = build_headers(auth_type, credential, extra_header)

    console.print()
    confirm = console.input(
        f"[bold green]Ready to test [bold]{len(endpoints)}[/bold] endpoint(s). Press Enter to start (or 'q' to quit): [/bold green]"
    ).strip().lower()
    if confirm == "q":
        console.print("[dim]Aborted.[/dim]")
        sys.exit(0)

    # ── Phase 4: Test all endpoints ──
    if args.method == "ALL":
        # Expand: test each endpoint with every HTTP method
        expanded: list[tuple[str, str]] = []
        for ep in endpoints:
            for m in HTTP_METHODS:
                expanded.append((ep, m))
        # We'll test them all by running once per method
        all_results: list[dict] = []
        for m in HTTP_METHODS:
            eps_for_method = [ep for ep in endpoints]
            results_m = await run_tests(
                eps_for_method, headers, m,
                args.threads, args.delay, args.timeout,
                args.proxy, verify_ssl,
            )
            all_results.extend(results_m)
        results = all_results
    else:
        results = await run_tests(
            endpoints, headers, args.method,
            args.threads, args.delay, args.timeout,
            args.proxy, verify_ssl,
        )

    # ── Phase 5: Warnings & Summary ──
    print_warnings(results)

    json_path, txt_path = export_results(
        results, base_url, mode, auth_type,
        args.output_dir, args.no_export,
    )

    print_summary(results, base_url, mode, json_path, txt_path)


# ─── Entry point ──────────────────────────────────────────────────────────────

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        console.print("\n[bold red]Interrupted by user.[/bold red]")
        sys.exit(0)
