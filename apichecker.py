#!/usr/bin/env python3
"""
apichecker.py — Automated API Endpoint Tester
Author : termireum
Version: 2.0.0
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
from urllib.parse import urljoin, urlparse, urlencode

import httpx
from bs4 import BeautifulSoup
from rich.console import Console
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich import box

# ─── Console ──────────────────────────────────────────────────────────────────
console = Console()

# ─── Banner ───────────────────────────────────────────────────────────────────
BANNER = r"""
[bold cyan]
  █████╗ ██████╗  ██╗ ██████╗██╗  ██╗███████╗ ██████╗██╗  ██╗███████╗██████╗ 
 ██╔══██╗██╔══██╗██║██╔════╝██║  ██║██╔════╝██╔════╝██║ ██╔╝██╔════╝██╔══██╗
 ███████║██████╔╝██║██║     ███████║█████╗  ██║     █████╔╝ █████╗  ██████╔╝
 ██╔══██║██╔═══╝ ██║██║     ██╔══██║██╔══╝  ██║     ██╔═██╗ ██╔══╝  ██╔══██╗
 ██║  ██║██║      ██║╚██████╗██║  ██║███████╗╚██████╗██║  ██╗███████╗██║  ██║
 ╚═╝  ╚═╝╚═╝      ╚═╝ ╚═════╝╚═╝  ╚═╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝
[/bold cyan][dim]  Automated API Endpoint Tester v2.0.0 — by termireum[/dim]
"""

# ─── HTTP Methods ─────────────────────────────────────────────────────────────
HTTP_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"]

# ─── Noise Filter ─────────────────────────────────────────────────────────────
# Applied only to API endpoint candidates, NOT to JS file URLs
NOISE_API = re.compile(
    r"(webpack|hot-update|\.map$|sockjs|__webpack|"
    r"node_modules|fonts\.|\.woff|\.ttf|\.eot|"
    r"\.svg|\.png|\.jpg|\.jpeg|\.gif|\.ico|\.css|\.scss|"
    r"googleapis\.com|gstatic\.com|cloudflare|cdnjs|jsdelivr|"
    r"unpkg\.com|analytics|gtag|facebook\.com|twitter\.com|"
    r"doubleclick|adsense|recaptcha)",
    re.IGNORECASE,
)

# Applied to JS file URLs — less strict, only skip obvious non-JS
NOISE_JS_URL = re.compile(
    r"\.(css|png|jpg|jpeg|gif|ico|svg|woff|woff2|ttf|eot|mp4|webp)(\?|$)",
    re.IGNORECASE,
)

# ─── JS Endpoint Extraction Patterns ─────────────────────────────────────────
JS_ENDPOINT_PATTERNS = [
    # fetch('/api/...') / fetch("...") / fetch(`...`)
    re.compile(r"""(?:fetch)\s*\(\s*['"`]([^'"`\s]{3,})['"`]""", re.IGNORECASE),
    # axios.get/post/put/patch/delete/request('/api/...')
    re.compile(r"""axios\.(?:get|post|put|patch|delete|request)\s*\(\s*['"`]([^'"`\s]{3,})['"`]""", re.IGNORECASE),
    # axios({ url: '/api/...' })
    re.compile(r"""(?:^|[,{;\s])url\s*:\s*['"`]([/][^'"`\s]{2,})['"`]""", re.IGNORECASE),
    # XMLHttpRequest .open("GET", "/api/...")
    re.compile(r"""\.open\s*\(\s*['"`](?:GET|POST|PUT|PATCH|DELETE|HEAD)['"`]\s*,\s*['"`]([^'"`\s]{3,})['"`]""", re.IGNORECASE),
    # baseURL / API_URL / apiUrl = "https://..."
    re.compile(r"""(?:baseURL|BASE_URL|apiUrl|API_URL|apiEndpoint|API_ENDPOINT)\s*[=:]\s*['"`](https?://[^'"`\s]+)['"`]""", re.IGNORECASE),
    # "/api/..." "/v1/..." "/graphql" "/rest/..." string literals
    re.compile(r"""['"`](/(?:api|v\d+|graphql|rest|service|internal|user|auth|admin|public|endpoint|rpc|query|mutation)[^'"`\s<>]{0,200})['"`]""", re.IGNORECASE),
    # template literals: `${base}/api/resource`
    re.compile(r"""`[^`]{0,80}(/(?:api|v\d+|graphql|rest|service|user|auth|admin)[^`\s]{0,150})`""", re.IGNORECASE),
    # router/route definitions: path: '/api/...' or route('/api/...')
    re.compile(r"""(?:path|route|endpoint)\s*[=:]\s*['"`](/[^'"`\s<>]{2,100})['"`]""", re.IGNORECASE),
    # $http.get/post('/api/...') — AngularJS
    re.compile(r"""\$http\.(?:get|post|put|patch|delete)\s*\(\s*['"`]([^'"`\s]{3,})['"`]""", re.IGNORECASE),
    # Vue/Nuxt $axios.$get('/api/...') / useNuxtApp().$api
    re.compile(r"""\$(?:axios|api|http)\.\$?(?:get|post|put|patch|delete)\s*\(\s*['"`]([^'"`\s]{3,})['"`]""", re.IGNORECASE),
]

# ─── Auth Keywords ────────────────────────────────────────────────────────────
AUTH_KEYWORDS = {
    "jwt":    ["Authorization", "Bearer", "jwt", "jwtToken", "access_token", "id_token"],
    "cookie": ["document.cookie", "Set-Cookie", "withCredentials", "credentials: 'include'", "httpOnly"],
    "apikey": ["x-api-key", "X-API-Key", "api_key", "apiKey", "api-key"],
    "basic":  ["Basic ", "btoa(", "Authorization: Basic"],
    "oauth":  ["oauth", "OAuth", "access_token", "refresh_token", "client_id"],
}

# ─── Framework-specific manifest / chunk URL patterns ─────────────────────────
# These are probed after fetching the main HTML to discover JS chunks
FRAMEWORK_PROBES = [
    # Next.js
    "/_next/static/chunks/main.js",
    "/_next/static/chunks/webpack.js",
    "/_next/static/chunks/pages/_app.js",
    "/_next/static/chunks/pages/index.js",
    # Nuxt
    "/_nuxt/manifest.json",
    "/_nuxt/app.js",
    "/_nuxt/index.js",
    # Vue CLI / Create React App
    "/asset-manifest.json",
    "/manifest.json",
    # Vite
    "/.vite/manifest.json",
    "/vite-manifest.json",
    # Laravel Mix
    "/mix-manifest.json",
    # Common entry points
    "/js/app.js",
    "/js/main.js",
    "/js/index.js",
    "/main.js",
    "/app.js",
    "/index.js",
    "/bundle.js",
    "/static/js/main.js",
    "/dist/js/app.js",
    "/assets/js/app.js",
    "/build/static/js/main.js",
]

# Pattern to find more JS chunk URLs referenced inside a JS file
JS_CHUNK_REF_PATTERNS = [
    # Next.js: "/_next/static/chunks/pages/something-abc123.js"
    re.compile(r"""['"`](/_next/static/[^'"`\s]+\.js)['"`]"""),
    # Nuxt: "/_nuxt/xxx.js"
    re.compile(r"""['"`](/_nuxt/[^'"`\s]+\.js)['"`]"""),
    # Webpack chunk loading: e+"abc123"+".js"  or  r+n+".chunk.js"
    re.compile(r"""['"` ]((?:/[a-zA-Z0-9_\-./]+)?/[a-zA-Z0-9_\-]{8,}\.[a-zA-Z0-9]+\.(?:chunk\.js|bundle\.js))['"`]"""),
    # import("./chunk-abc123.js") relative → kept for same-path resolution
    re.compile(r"""import\s*\(\s*['"`](\./[^'"`\s]+\.js)['"`]"""),
    # src: "/static/js/xxx.chunk.js"
    re.compile(r"""['"`](/(?:static|assets|dist|build|js)/[^'"`\s]+\.js)['"`]"""),
    # Generic .js path strings
    re.compile(r"""['"`](/[a-zA-Z0-9_\-./]+\.js)['"`]"""),
]

# Pattern to find __NEXT_DATA__ buildId → construct chunk paths
NEXT_DATA_PATTERN = re.compile(r'<script id="__NEXT_DATA__"[^>]*>(.*?)</script>', re.DOTALL)
NUXT_BUILD_PATTERN = re.compile(r'window\.__NUXT__\s*=\s*(\{.*?\});', re.DOTALL)


# ─── Helpers ──────────────────────────────────────────────────────────────────

def normalize_url(domain: str) -> str:
    if not domain.startswith(("http://", "https://")):
        return f"https://{domain}"
    return domain.rstrip("/")


def is_same_origin(url: str, base: str) -> bool:
    try:
        u = urlparse(url)
        b = urlparse(base)
        return u.netloc == b.netloc or u.netloc == ""
    except Exception:
        return False


def resolve_url(raw: str, base_url: str, js_file_url: str = "") -> Optional[str]:
    """
    Resolve raw string to absolute URL.
    base_url   = target root (e.g. https://example.com)
    js_file_url = URL of the JS file being parsed (for relative imports)
    """
    raw = raw.strip().split("?")[0].split("#")[0]
    if not raw or len(raw) < 2:
        return None
    # Already absolute
    if raw.startswith("http://") or raw.startswith("https://"):
        return raw  # allow cross-origin for JS discovery; filtered later for endpoints
    # Protocol-relative
    if raw.startswith("//"):
        scheme = urlparse(base_url).scheme
        return f"{scheme}:{raw}"
    # Root-relative
    if raw.startswith("/"):
        p = urlparse(base_url)
        return f"{p.scheme}://{p.netloc}{raw}"
    # Relative (./something or ../something) — resolve against JS file location
    if raw.startswith("./") or raw.startswith("../"):
        ref = js_file_url if js_file_url else base_url
        return urljoin(ref, raw)
    return None


def resolve_endpoint(endpoint: str, base_url: str) -> Optional[str]:
    """Resolve an API endpoint string to a full URL, same-origin only."""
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
        return full if is_same_origin(full, base_url) else None
    if endpoint.startswith("/"):
        p = urlparse(base_url)
        return f"{p.scheme}://{p.netloc}{endpoint}"
    return None


def deduplicate(lst: list) -> list:
    seen = set()
    out = []
    for x in lst:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def is_api_noise(url: str) -> bool:
    return bool(NOISE_API.search(url))


def is_js_noise(url: str) -> bool:
    return bool(NOISE_JS_URL.search(url))


def status_color(code: int) -> str:
    if 200 <= code < 300: return "bold green"
    if 300 <= code < 400: return "bold yellow"
    if code == 401:        return "bold red"
    if code == 403:        return "bold magenta"
    if 400 <= code < 500:  return "bold yellow"
    if code >= 500:        return "bold red"
    return "white"


def build_headers(auth_type: str, credential: str, extra_header: str = "") -> dict:
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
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
            "      [yellow]→ Check: expired token, wrong format, missing 'Bearer' prefix.[/yellow]\n"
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


# ─── JS Discovery Engine v2 ───────────────────────────────────────────────────

async def safe_get(client: httpx.AsyncClient, url: str) -> Optional[str]:
    """Fetch a URL, return text or None. Never raises."""
    try:
        resp = await client.get(url, follow_redirects=True)
        if resp.status_code == 200 and resp.text:
            return resp.text
        return None
    except Exception:
        return None


async def probe_url(client: httpx.AsyncClient, url: str) -> bool:
    """Check if a URL returns 200. Used for framework probe."""
    try:
        resp = await client.head(url, follow_redirects=True)
        return resp.status_code == 200
    except Exception:
        return False


def extract_js_urls_from_html(html: str, base_url: str) -> list[str]:
    """
    Multi-strategy extraction of JS file URLs from HTML.
    Covers: <script src>, <script type=module>, <link rel=preload/modulepreload>,
            inline __NEXT_DATA__, webpack jsonpScriptSrc patterns.
    """
    urls = []
    soup = BeautifulSoup(html, "html.parser")

    # 1. <script src="...">
    for tag in soup.find_all("script", src=True):
        src = tag.get("src", "").strip()
        if src and not is_js_noise(src):
            resolved = resolve_url(src, base_url)
            if resolved:
                urls.append(resolved)

    # 2. <link rel="preload" as="script"> and <link rel="modulepreload">
    for tag in soup.find_all("link", rel=True):
        rel = tag.get("rel", [])
        if isinstance(rel, list):
            rel = " ".join(rel)
        if "preload" in rel or "modulepreload" in rel:
            href = tag.get("href", "").strip()
            as_attr = tag.get("as", "")
            if href and (as_attr == "script" or href.endswith(".js")) and not is_js_noise(href):
                resolved = resolve_url(href, base_url)
                if resolved:
                    urls.append(resolved)

    # 3. __NEXT_DATA__ → extract buildId → probe common chunk paths
    next_match = NEXT_DATA_PATTERN.search(html)
    if next_match:
        try:
            next_data = json.loads(next_match.group(1))
            build_id = next_data.get("buildId", "")
            if build_id:
                p = urlparse(base_url)
                root = f"{p.scheme}://{p.netloc}"
                # Main chunks
                for chunk in ["main", "webpack", "framework", "pages/_app", "pages/index"]:
                    urls.append(f"{root}/_next/static/chunks/{chunk}.js")
                    urls.append(f"{root}/_next/static/{build_id}/_buildManifest.js")
                    urls.append(f"{root}/_next/static/{build_id}/_middlewareManifest.js")
        except Exception:
            pass

    # 4. Inline scripts — scan for JS chunk references in webpack bootstrap
    for tag in soup.find_all("script", src=False):
        content = tag.get_text()
        if not content:
            continue
        # webpack chunkMap: {0:"abc",1:"def"} + ".chunk.js"
        # find any /static/... or /_next/... paths embedded inline
        for pat in JS_CHUNK_REF_PATTERNS:
            for m in pat.finditer(content):
                raw = m.group(1)
                resolved = resolve_url(raw, base_url)
                if resolved and not is_js_noise(resolved):
                    urls.append(resolved)

    return deduplicate(urls)


async def discover_js_urls(
    client: httpx.AsyncClient,
    base_url: str,
    html: str,
) -> tuple[list[str], dict]:
    """
    Full JS URL discovery:
    1. Extract from HTML (multi-strategy)
    2. Parse manifests (Nuxt, Vite, Vue CLI, Laravel Mix, asset-manifest)
    3. Probe framework-specific entry points
    4. Recursively extract chunk refs from discovered JS files

    Returns (js_url_list, framework_info_dict)
    """
    found: set[str] = set()
    framework: dict = {"name": "unknown", "details": {}}
    p = urlparse(base_url)
    root = f"{p.scheme}://{p.netloc}"

    # Step 1: HTML extraction
    from_html = extract_js_urls_from_html(html, base_url)
    found.update(from_html)

    # Detect framework from HTML hints
    if "/_next/" in html or "__NEXT_DATA__" in html:
        framework["name"] = "nextjs"
    elif "/_nuxt/" in html or "__NUXT__" in html:
        framework["name"] = "nuxtjs"
    elif "window.__remixContext" in html:
        framework["name"] = "remix"
    elif "/wp-content/" in html or "/wp-includes/" in html:
        framework["name"] = "wordpress"

    # Step 2: Manifest files — fetch and extract JS URLs
    manifest_urls = {
        f"{root}/_nuxt/manifest.json":    "nuxt_manifest",
        f"{root}/asset-manifest.json":    "cra_manifest",
        f"{root}/manifest.json":          "generic_manifest",
        f"{root}/.vite/manifest.json":    "vite_manifest",
        f"{root}/vite-manifest.json":     "vite_manifest",
        f"{root}/mix-manifest.json":      "laravel_mix",
        f"{root}/webpack-manifest.json":  "webpack_manifest",
    }

    for manifest_url, mtype in manifest_urls.items():
        text = await safe_get(client, manifest_url)
        if not text:
            continue
        try:
            data = json.loads(text)
            framework["details"][mtype] = True
            if mtype == "nuxt_manifest":
                framework["name"] = "nuxtjs"
                # Nuxt manifest: { "app.js": { "file": "...", "imports": [...] } }
                for key, val in data.items():
                    if isinstance(val, dict):
                        f_val = val.get("file", "")
                        if f_val.endswith(".js"):
                            resolved = resolve_url(f"/_nuxt/{f_val}", base_url)
                            if resolved:
                                found.add(resolved)
                        for imp in val.get("imports", []):
                            if imp.endswith(".js"):
                                found.add(f"{root}/_nuxt/{imp}")
                    elif isinstance(val, str) and val.endswith(".js"):
                        found.add(f"{root}/_nuxt/{val}")

            elif mtype in ("cra_manifest", "generic_manifest", "webpack_manifest"):
                # CRA: { "files": { "main.js": "/static/js/main.abc.js" } }
                # or flat: { "main.js": "/static/js/main.abc.js" }
                files = data.get("files", data)
                if isinstance(files, dict):
                    for k, v in files.items():
                        if isinstance(v, str) and v.endswith(".js"):
                            resolved = resolve_url(v, base_url)
                            if resolved:
                                found.add(resolved)

            elif mtype == "vite_manifest":
                framework["name"] = "vite"
                # Vite: { "src/main.ts": { "file": "assets/main-abc.js", "imports": [...] } }
                for key, val in data.items():
                    if isinstance(val, dict):
                        f_val = val.get("file", "")
                        if f_val.endswith(".js"):
                            resolved = resolve_url(f"/{f_val}", base_url)
                            if resolved:
                                found.add(resolved)
                        for imp in val.get("imports", []):
                            if isinstance(imp, str) and imp.endswith(".js"):
                                found.add(f"{root}/{imp}")

            elif mtype == "laravel_mix":
                framework["name"] = "laravel"
                # Mix: { "/js/app.js": "/js/app.js?id=abc" }
                for k, v in data.items():
                    if isinstance(k, str) and k.endswith(".js"):
                        resolved = resolve_url(k, base_url)
                        if resolved:
                            found.add(resolved)

        except Exception:
            continue

    # Step 3: Probe framework entry points (async batch)
    probe_targets = [f"{root}{path}" for path in FRAMEWORK_PROBES]
    # Only probe URLs not already found
    to_probe = [u for u in probe_targets if u not in found]

    async def check_probe(url: str) -> Optional[str]:
        ok = await probe_url(client, url)
        return url if ok else None

    probe_tasks = [check_probe(u) for u in to_probe]
    probe_results = await asyncio.gather(*probe_tasks, return_exceptions=True)
    for res in probe_results:
        if isinstance(res, str):
            found.add(res)

    # Step 4: Recursive chunk discovery
    # Fetch all found JS so far, extract more chunk refs, repeat until stable
    visited: set[str] = set()
    queue = list(found)
    max_depth = 3  # safety cap

    for _ in range(max_depth):
        new_found: set[str] = set()
        to_fetch = [u for u in queue if u not in visited]
        if not to_fetch:
            break

        async def fetch_and_extract(js_url: str) -> list[str]:
            visited.add(js_url)
            text = await safe_get(client, js_url)
            if not text or len(text) < 20:
                return []
            refs = []
            for pat in JS_CHUNK_REF_PATTERNS:
                for m in pat.finditer(text):
                    raw = m.group(1)
                    resolved = resolve_url(raw, base_url, js_url)
                    if resolved and not is_js_noise(resolved):
                        # Only keep same-origin JS files
                        if is_same_origin(resolved, base_url) and resolved.endswith(".js"):
                            refs.append(resolved)
            return refs

        tasks = [fetch_and_extract(u) for u in to_fetch]
        all_refs = await asyncio.gather(*tasks, return_exceptions=True)
        for refs in all_refs:
            if isinstance(refs, list):
                for ref in refs:
                    if ref not in found:
                        new_found.add(ref)

        found.update(new_found)
        queue = list(new_found)

    # Final: filter to same-origin JS only, exclude obvious non-JS
    final = [u for u in found if is_same_origin(u, base_url) and not is_js_noise(u)]
    return deduplicate(final), framework


def parse_js_for_endpoints(js_source: str, base_url: str) -> list[str]:
    """Extract API endpoint strings from JS source."""
    found = []
    for pattern in JS_ENDPOINT_PATTERNS:
        for match in pattern.finditer(js_source):
            groups = [g for g in match.groups() if g]
            for raw in groups:
                raw = raw.strip()
                if raw.upper() in HTTP_METHODS:
                    continue
                if len(raw) < 3 or len(raw) > 300:
                    continue
                resolved = resolve_endpoint(raw, base_url)
                if resolved and not is_api_noise(resolved):
                    found.append(resolved)
    return found


async def collect_all_endpoints(
    client: httpx.AsyncClient,
    base_url: str,
) -> tuple[list[str], list[str], dict]:
    """
    Master collection function.
    Returns (endpoints, js_texts_sample, framework_info)
    """
    # Fetch main page
    html = await safe_get(client, base_url)
    if not html:
        return [], [], {}

    # Discover all JS URLs
    console.print(f"[bold cyan][SCAN][/bold cyan] Discovering JS files (multi-layer)...")
    js_urls, framework = await discover_js_urls(client, base_url, html)

    fw_name = framework.get("name", "unknown")
    if fw_name != "unknown":
        console.print(f"[bold cyan][SCAN][/bold cyan] Framework detected: [bold yellow]{fw_name}[/bold yellow]")

    console.print(f"[bold cyan][SCAN][/bold cyan] Found [bold]{len(js_urls)}[/bold] JS file(s), extracting endpoints...")

    all_endpoints: list[str] = []
    js_texts: list[str] = []

    if not js_urls:
        # Fallback: parse inline scripts from HTML directly
        console.print("[yellow][SCAN][/yellow] No external JS found — parsing inline scripts...")
        soup = BeautifulSoup(html, "html.parser")
        for tag in soup.find_all("script", src=False):
            content = tag.get_text()
            if content and len(content) > 50:
                js_texts.append(content)
                eps = parse_js_for_endpoints(content, base_url)
                all_endpoints.extend(eps)
    else:
        # Fetch and parse all JS files with progress bar
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("{task.completed}/{task.total}"),
            TimeElapsedColumn(),
            console=console,
        ) as progress:
            task = progress.add_task("[cyan]Parsing JS files...", total=len(js_urls))

            # Batch fetch with semaphore to avoid overwhelming server
            sem = asyncio.Semaphore(10)

            async def fetch_parse(js_url: str) -> tuple[str, list[str]]:
                async with sem:
                    text = await safe_get(client, js_url)
                    if text:
                        eps = parse_js_for_endpoints(text, base_url)
                        return text[:50000], eps  # cap text size for auth detection
                    return "", []

            tasks = [fetch_parse(u) for u in js_urls]
            for coro in asyncio.as_completed(tasks):
                text_sample, eps = await coro
                if text_sample:
                    js_texts.append(text_sample)
                all_endpoints.extend(eps)
                progress.advance(task)

    result = deduplicate([ep for ep in all_endpoints if ep])
    return result, js_texts[:10], framework  # keep up to 10 JS texts for auth detection


# ─── Auth Detection ───────────────────────────────────────────────────────────

async def detect_auth(client: httpx.AsyncClient, base_url: str, js_texts: list[str]) -> dict:
    scores = {k: 0 for k in AUTH_KEYWORDS}
    evidence_map = {k: [] for k in AUTH_KEYWORDS}

    # Probe response headers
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
            evidence_map["cookie"].append("Set-Cookie header present")
    except Exception:
        pass

    # Scan JS source
    combined = " ".join(js_texts[:5])
    for auth_type, keywords in AUTH_KEYWORDS.items():
        for kw in keywords:
            if kw.lower() in combined.lower():
                scores[auth_type] += 3
                evidence_map[auth_type].append(f'keyword: "{kw}"')

    best_type = max(scores, key=lambda k: scores[k])
    best_score = scores[best_type]

    if best_score == 0:
        return {"type": "unknown", "confidence": "LOW", "evidence": "No auth signals found"}

    confidence = "HIGH" if best_score >= 10 else "MEDIUM" if best_score >= 5 else "LOW"
    evidence = ", ".join(evidence_map[best_type][:3])
    return {"type": best_type, "confidence": confidence, "evidence": evidence}


# ─── File Mode ────────────────────────────────────────────────────────────────

def load_endpoints_file(path: str, base_url: str) -> list[str]:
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
    if skipped:
        console.print(f"[yellow][WARN][/yellow] Skipped {skipped} lines (external/unresolvable)")
    return deduplicate(resolved)


# ─── Credential Prompt ────────────────────────────────────────────────────────

def prompt_credentials(auth_info: dict) -> tuple[str, str, str]:
    auth_type = auth_info["type"]
    extra_header = ""
    display = {
        "jwt":    "JWT Bearer Token",
        "cookie": "Session Cookie",
        "apikey": "API Key",
        "basic":  "HTTP Basic Auth (Base64)",
        "oauth":  "OAuth Bearer Token",
        "unknown":"Unknown (manual select)",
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
        options = {"1":"jwt","2":"cookie","3":"apikey","4":"basic","5":"oauth","6":"none"}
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
        console.print("\n[dim]Header name (press Enter for default: X-API-Key):[/dim]")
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
    async with semaphore:
        start = time.monotonic()
        result = {
            "url": url, "method": method,
            "status_code": 0, "content_length": 0,
            "response_time_ms": 0, "warning": None, "error": None,
        }
        try:
            resp = await client.request(method, url, headers=headers, follow_redirects=False)
            elapsed = int((time.monotonic() - start) * 1000)
            content_len = len(resp.content)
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
    semaphore = asyncio.Semaphore(threads)
    client_kwargs: dict = {
        "timeout": timeout,
        "verify": verify_ssl,
        "headers": {"User-Agent": headers.get("User-Agent", "APIChecker/1.0")},
    }
    if proxy:
        client_kwargs["proxies"] = {"http://": proxy, "https://": proxy}

    console.print()
    console.rule("[bold cyan]Testing Endpoints[/bold cyan]")
    console.print(
        f"[bold]{'#':>4}  {'Method':<8}  {'Endpoint':<55}  {'Status':^7}  {'Length':>9}  {'Time':>8}  [/bold]"
    )
    console.print("─" * 100)

    all_results: list[dict] = []
    index = 0

    async with httpx.AsyncClient(**client_kwargs) as client:
        tasks = [
            asyncio.create_task(test_endpoint(client, url, method, headers, semaphore, delay))
            for url in endpoints
        ]
        for coro in asyncio.as_completed(tasks):
            result = await coro
            index += 1
            all_results.append(result)

            sc = result["status_code"]
            sc_style = status_color(sc)
            warn_flag = " ⚠" if result["warning"] else ""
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


# ─── Warnings & Summary ───────────────────────────────────────────────────────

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
    results: list[dict], target: str, mode: str, auth_type: str,
    out_dir: str, no_export: bool,
) -> tuple[str, str]:
    if no_export:
        return "", ""
    os.makedirs(out_dir, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_target = urlparse(target).netloc.replace(":", "_") or "target"
    base_name = f"{safe_target}_{stamp}"
    json_path = os.path.join(out_dir, f"{base_name}.json")
    txt_path  = os.path.join(out_dir, f"{base_name}.txt")

    total = len(results)
    status_counts: dict[str, int] = {}
    for r in results:
        key = str(r["status_code"]) if r["status_code"] else "error"
        status_counts[key] = status_counts.get(key, 0) + 1

    payload = {
        "meta": {
            "target": target, "mode": mode, "auth_type": auth_type,
            "timestamp": datetime.now().isoformat(), "total_endpoints": total,
        },
        "summary": status_counts,
        "warnings": [
            {"url": r["url"], "code": r["warning"], "method": r["method"]}
            for r in results if r["warning"]
        ],
        "results": results,
    }
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)

    with open(txt_path, "w", encoding="utf-8") as f:
        f.write("APIChecker Results\n")
        f.write(f"Target   : {target}\nMode     : {mode}\nAuth     : {auth_type}\n")
        f.write(f"Time     : {datetime.now().isoformat()}\nTotal    : {total}\n")
        f.write("=" * 80 + "\n\n")
        for r in results:
            sc   = r["status_code"] or r.get("error", "?")
            warn = " [WARN]" if r["warning"] else ""
            f.write(f"[{r['method']:>7}] {sc:>3}  {r['content_length']:>8}B  {r['response_time_ms']:>6}ms  {r['url']}{warn}\n")
        warnings = [r for r in results if r["warning"]]
        if warnings:
            f.write("\n\nWARNINGS\n" + "=" * 80 + "\n")
            for r in warnings:
                f.write(f"\n[{r['warning']}] {r['url']}\n")
                f.write("  → POTENTIAL BOLA/AuthZ issue\n" if r["warning"] == 403 else "  → Token rejected or expired\n")

    return json_path, txt_path


# ─── CLI ──────────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="apichecker.py",
        description="Automated API Endpoint Tester v2.0.0",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    p.add_argument("-d", "--domain",     required=True, help="Target domain or URL (e.g. example.com)")
    p.add_argument("-f", "--file",       metavar="FILE", help="Path to endpoints.txt (skips JS scan)")
    p.add_argument("-m", "--method",     default="GET", choices=HTTP_METHODS + ["ALL"],
                   help="HTTP method to use (default: GET). ALL = tries all methods")
    p.add_argument("--threads",          type=int,   default=5,    help="Concurrent requests (default: 5)")
    p.add_argument("--delay",            type=float, default=0.3,  help="Delay between requests in seconds (default: 0.3)")
    p.add_argument("--timeout",          type=float, default=10.0, help="Request timeout in seconds (default: 10)")
    p.add_argument("--proxy",            metavar="URL", help="Proxy URL (e.g. http://127.0.0.1:8080)")
    p.add_argument("--insecure",         action="store_true", help="Skip SSL certificate verification")
    p.add_argument("--no-export",        action="store_true", help="Do not save results to files")
    p.add_argument("--output-dir",       default="results", metavar="DIR", help="Output directory (default: results/)")
    return p


# ─── Main ─────────────────────────────────────────────────────────────────────

async def main() -> None:
    parser = build_parser()
    args   = parser.parse_args()
    console.print(BANNER)

    base_url   = normalize_url(args.domain)
    mode       = "file" if args.file else "auto_scan"
    verify_ssl = not args.insecure

    console.print(Panel(
        f"[bold]Target:[/bold]  [cyan]{base_url}[/cyan]\n"
        f"[bold]Mode:[/bold]    {'JS Auto-scan (multi-layer)' if mode == 'auto_scan' else f'File: {args.file}'}\n"
        f"[bold]Threads:[/bold] {args.threads}   "
        f"[bold]Delay:[/bold] {args.delay}s   "
        f"[bold]Timeout:[/bold] {args.timeout}s   "
        f"[bold]SSL Verify:[/bold] {verify_ssl}",
        title="[bold cyan]Configuration[/bold cyan]",
        border_style="cyan",
    ))

    base_client_kwargs: dict = {
        "timeout":          args.timeout,
        "verify":           verify_ssl,
        "follow_redirects": True,
        "headers": {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
        },
    }
    if args.proxy:
        base_client_kwargs["proxies"] = {"http://": args.proxy, "https://": args.proxy}

    js_texts:  list[str] = []
    endpoints: list[str] = []

    async with httpx.AsyncClient(**base_client_kwargs) as client:
        if mode == "auto_scan":
            endpoints, js_texts, framework = await collect_all_endpoints(client, base_url)
        else:
            # File mode — still scan JS for auth detection
            try:
                html = await safe_get(client, base_url)
                if html:
                    js_urls, _ = await discover_js_urls(client, base_url, html)
                    sem = asyncio.Semaphore(5)
                    async def fetch_for_auth(u: str) -> str:
                        async with sem:
                            t = await safe_get(client, u)
                            return t[:30000] if t else ""
                    texts = await asyncio.gather(*[fetch_for_auth(u) for u in js_urls[:5]])
                    js_texts = [t for t in texts if t]
            except Exception:
                pass
            endpoints = load_endpoints_file(args.file, base_url)

        auth_info = await detect_auth(client, base_url, js_texts)

    console.print(
        f"\n[bold cyan][FOUND][/bold cyan] [bold]{len(endpoints)}[/bold] unique endpoint(s) collected"
    )

    if not endpoints:
        console.print(
            "[yellow][WARN][/yellow] No endpoints found.\n"
            "Tips:\n"
            "  • Use [bold]-f endpoints.txt[/bold] to supply endpoints manually\n"
            "  • Capture from browser: F12 → Network → Fetch/XHR → export URLs"
        )
        sys.exit(0)

    # Credential prompt
    auth_type, credential, extra_header = prompt_credentials(auth_info)
    headers = build_headers(auth_type, credential, extra_header)

    console.print()
    confirm = console.input(
        f"[bold green]Ready to test [bold]{len(endpoints)}[/bold] endpoint(s). Press Enter to start (or 'q' to quit): [/bold green]"
    ).strip().lower()
    if confirm == "q":
        console.print("[dim]Aborted.[/dim]")
        sys.exit(0)

    # Run tests
    if args.method == "ALL":
        all_results: list[dict] = []
        for m in HTTP_METHODS:
            results_m = await run_tests(
                endpoints, headers, m,
                args.threads, args.delay, args.timeout, args.proxy, verify_ssl,
            )
            all_results.extend(results_m)
        results = all_results
    else:
        results = await run_tests(
            endpoints, headers, args.method,
            args.threads, args.delay, args.timeout, args.proxy, verify_ssl,
        )

    print_warnings(results)
    json_path, txt_path = export_results(
        results, base_url, mode, auth_type, args.output_dir, args.no_export,
    )
    print_summary(results, base_url, mode, json_path, txt_path)


# ─── Entry point ──────────────────────────────────────────────────────────────

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        console.print("\n[bold red]Interrupted by user.[/bold red]")
        sys.exit(0)
