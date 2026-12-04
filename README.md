# APIChecker

> Automated API Endpoint Tester for security researchers and bug bounty hunters.

Python 3.10+ | MIT License | Linux / macOS / Windows

---

## Overview

APIChecker is a command-line tool that automates the discovery and testing of API endpoints on web applications. Instead of testing each endpoint manually, APIChecker scans JavaScript source files to collect endpoints automatically, detects the authorization mechanism in use, prompts for your credentials, and fires off authenticated requests against every endpoint — all in one run.

Built for bug bounty hunters and penetration testers who need fast, reliable API surface coverage.

---

## Features

- **JS Auto-scan** — Crawls the target's HTML, downloads all same-origin JavaScript files, and extracts API endpoints using multiple regex patterns (`fetch`, `axios`, `XMLHttpRequest`, bare string literals, `baseURL`, template literals).
- **Local file mode** — Skip the scan entirely by supplying your own `endpoints.txt`. Useful when you already have a wordlist or prior recon output.
- **Auth detection** — Probes response headers and scans JS source for auth signals (JWT Bearer, Session Cookie, API Key, HTTP Basic, OAuth). Reports detected type, confidence level, and evidence before prompting for credentials.
- **Interactive credential prompt** — Based on the detected auth type, the tool asks for the right input (JWT token, cookie string, API key + header name, or Base64 Basic credentials). No credentials ever touch the command line.
- **Async + rate-limited testing** — Uses `httpx` with `asyncio` and a configurable semaphore so you control concurrency and delay. Polite by default (5 threads, 0.3 s delay) and WAF-friendly.
- **Realtime output** — Live table rows printed as each result arrives: method, endpoint, status code, content length, response time.
- **401 / 403 warnings** — Automatically flags and explains both codes. 403 responses are additionally labeled as **potential BOLA / Broken Authorization** issues.
- **Noise filtering** — Automatically discards webpack internals, source maps, CDN assets, analytics scripts, and other non-API URLs.
- **Proxy support** — Route traffic through Burp Suite or any HTTP proxy for further inspection.
- **Export** — Results saved as both JSON (machine-readable, structured) and TXT (human-readable summary) with timestamps.

---

## Requirements

- Python 3.10 or later
- The following third-party packages:

```
httpx
beautifulsoup4
rich
```

---

## Installation

```bash
# 1. Clone the repository
git clone https://github.com/termireum/apichecker.git
cd apichecker

# 2. Install dependencies
pip install httpx beautifulsoup4 rich

# 3. (Optional) make it executable globally
chmod +x apichecker.py
sudo ln -s "$(pwd)/apichecker.py" /usr/local/bin/apichecker
```

---

## Usage

### Basic syntax

```
python3 apichecker.py -d <domain> [options]
```

### Examples

```bash
# Auto-scan: discover endpoints from JS files, then test them
python3 apichecker.py -d example.com

# File mode: skip scan, use your own endpoints list
python3 apichecker.py -d example.com -f endpoints.txt

# Test with POST method instead of GET
python3 apichecker.py -d example.com -m POST

# Try ALL HTTP methods per endpoint (GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD)
python3 apichecker.py -d example.com -m ALL

# Route through Burp Suite for interception
python3 apichecker.py -d example.com --proxy http://127.0.0.1:8080 --insecure

# Aggressive: more threads, shorter delay
python3 apichecker.py -d example.com --threads 10 --delay 0.1

# Conservative: fewer threads, longer delay (avoid WAF)
python3 apichecker.py -d example.com --threads 2 --delay 1.0

# Save results to a custom directory
python3 apichecker.py -d example.com --output-dir ~/bounty/example

# Just test, do not save any files
python3 apichecker.py -d example.com --no-export
```

---

## Options Reference

| Flag | Default | Description |
| --- | --- | --- |
| `-d`, `--domain` | *(required)* | Target domain or full URL. Scheme is added automatically if omitted. |
| `-f`, `--file` | — | Path to a plaintext file of endpoints (one per line). Skips JS scanning. |
| `-m`, `--method` | `GET` | HTTP method: `GET POST PUT PATCH DELETE OPTIONS HEAD` or `ALL`. |
| `--threads` | `5` | Number of concurrent requests. |
| `--delay` | `0.3` | Seconds to wait between requests per thread. |
| `--timeout` | `10` | Request timeout in seconds. |
| `--proxy` | — | Proxy URL, e.g. `http://127.0.0.1:8080`. |
| `--insecure` | `false` | Disable SSL certificate verification. |
| `--no-export` | `false` | Do not write result files. |
| `--output-dir` | `results/` | Directory for JSON and TXT output files. |

---

## Endpoint File Format (`endpoints.txt`)

One entry per line. Lines starting with `#` are treated as comments and skipped. Empty lines are skipped. Both relative paths and absolute URLs are accepted — relative paths are resolved against the target domain.

```
# Authentication
/api/v1/login
/api/v1/logout
/api/v1/refresh

# Users
/api/v1/users
/api/v1/users/{id}
/api/v1/profile

# Admin — high value targets
/api/v1/admin/users
/api/v1/admin/settings
/api/v1/admin/logs

# Absolute URLs are accepted too
https://api.example.com/v2/payments
```

> **Note:** URLs pointing to a different host than the `-d` target are automatically filtered out to keep testing in scope.

---

## Workflow

```
1. Launch
   apichecker.py -d example.com

2. Scan phase (auto-scan mode)
   └─ Fetches the target HTML page
   └─ Extracts all same-origin <script src="..."> URLs
   └─ Downloads and parses each JS file
   └─ Applies 6 regex patterns to extract endpoint strings
   └─ Resolves relative paths → absolute URLs
   └─ Deduplicates and filters noise

   (file mode: reads and resolves your endpoints.txt instead)

3. Auth detection
   └─ Probes the base URL with no credentials → inspects headers
   └─ Scans JS source for auth-related keywords
   └─ Reports: type | confidence | evidence

4. Credential prompt
   └─ Asks for the right input based on detected auth type
   └─ Credentials are never passed via CLI arguments

5. Testing
   └─ Fires async requests against every collected endpoint
   └─ Prints live results as each response arrives
   └─ Flags 401 and 403 responses with warnings

6. Report
   └─ Prints warning details and summary
   └─ Exports results/example.com_<timestamp>.json
   └─ Exports results/example.com_<timestamp>.txt
```

---

## Output

### Terminal (live)

```
  #  Method    Endpoint                                            Status    Length    Time
──────────────────────────────────────────────────────────────────────────────────────────
  1  GET       https://example.com/api/v1/users                    200        2847     134ms
  2  GET       https://example.com/api/v1/profile                  200         431      89ms
  3  GET       https://example.com/api/v1/orders                   401          45      72ms  ⚠
  4  GET       https://example.com/api/v1/admin/users              403          89      91ms  ⚠
  5  GET       https://example.com/api/v1/settings                 200        1203     110ms

⚠ WARNINGS
──────────────────────────────────────────────────────────────────────────────────────────
[401] https://example.com/api/v1/orders
      → Token rejected or not recognized by server.
      → Check: token expired, wrong format, or missing prefix (Bearer).
      → Try: refresh your token and re-run.

[403] https://example.com/api/v1/admin/users
      → Credential valid but access is forbidden.
      → ⚑  POTENTIAL BOLA / BROKEN AUTH-Z ISSUE — worth investigating!
      → Recommend: test with different user roles / privilege levels.
```

### JSON export (`results/<target>_<timestamp>.json`)

```json
{
  "meta": {
    "target": "https://example.com",
    "mode": "auto_scan",
    "auth_type": "jwt",
    "timestamp": "2026-12-04T14:30:22",
    "total_endpoints": 47
  },
  "summary": {
    "200": 38,
    "401": 1,
    "403": 2,
    "404": 4,
    "error": 2
  },
  "warnings": [
    { "url": "https://example.com/api/v1/orders", "code": 401, "method": "GET" },
    { "url": "https://example.com/api/v1/admin/users", "code": 403, "method": "GET" }
  ],
  "results": [
    {
      "url": "https://example.com/api/v1/users",
      "method": "GET",
      "status_code": 200,
      "content_length": 2847,
      "response_time_ms": 134,
      "warning": null,
      "error": null
    }
  ]
}
```

---

## Understanding Warnings

### 401 Unauthorized

The server did not accept the credential. Possible causes:

- Token is expired — generate a fresh one and re-run.
- Token format is wrong — the tool adds ` Bearer  ` automatically for JWT, but verify the target's expected format.
- Wrong auth type selected — if auto-detect got it wrong, re-run and manually select the correct type.

### 403 Forbidden — Potential BOLA

The server accepted the credential but denied access to the resource. This is more interesting than a 401 from a security perspective.

A 403 on an endpoint that *should* belong to other users (e.g., `/api/v1/users/{other_id}`, `/api/v1/admin/*`) may indicate:

- **BOLA (Broken Object Level Authorization)** — the check exists but may be bypassable via ID manipulation.
- **Privilege escalation opportunity** — test the same endpoint with a higher-privilege account to confirm the boundary.
- **Missing authorization on a sibling endpoint** — explore related paths that might not enforce the same check.

Always verify 403 responses manually before reporting.

---

## Auth Detection Details

The tool scores each auth type from two sources:

1. **Response headers** — `WWW-Authenticate`, `Set-Cookie` from a bare probe of the base URL.
2. **JS keyword scan** — searches collected JS source for known tokens per auth type.

| Auth type | Detected keywords / headers |
| --- | --- |
| JWT | `Authorization`, `Bearer`, `jwt`, `access_token`, `WWW-Authenticate: Bearer` |
| Cookie | `document.cookie`, `withCredentials`, `credentials: 'include'`, `Set-Cookie` |
| API Key | `x-api-key`, `X-API-Key`, `api_key`, `apiKey` |
| Basic | ` Basic  `, `btoa(`, `Authorization: Basic` |
| OAuth | `oauth`, `access_token`, `refresh_token`, `client_id` |

If detection confidence is LOW or the type is Unknown, the tool presents a manual selection menu before prompting for credentials.

---

## Supported JS Patterns

APIChecker extracts endpoints from the following JavaScript patterns:

```js
// fetch()
fetch('/api/v1/users')
fetch(`/api/v2/${resource}`)

// axios
axios.get('/api/profile')
axios.post('/api/v1/login')
axios({ url: '/api/v1/settings' })

// XMLHttpRequest
xhr.open('GET', '/api/v1/data')

// Bare string literals
const ENDPOINT = '/api/v1/admin/users'

// baseURL / API_URL constants
const baseURL = 'https://api.example.com'
const API_URL = 'https://api.example.com/v2'

// Template literals
const url = `${BASE}/api/v1/resource`
```

---

## Tips for Better Results

**More endpoints from JS scan**

- Some SPAs lazy-load JS chunks. Navigate through the app in a browser first, then save the network log's JS URLs to `endpoints.txt` and use file mode.
- Use `--proxy` with Burp Suite running in the background — passive proxy logging will capture runtime requests that static scanning misses.

**Avoiding WAF blocks**

- Increase `--delay` (e.g. `1.5`) and lower `--threads` (e.g. `2`) for sensitive targets.
- Rotate `User-Agent` by modifying the `headers` dict if you plan to extend the tool.

**Chaining with other tools**

- Pipe endpoint discovery output from tools like `gau`, `waybackurls`, or `hakrawler` into `endpoints.txt` and use file mode for maximum coverage.

```bash
gau example.com | grep '/api/' > endpoints.txt
python3 apichecker.py -d example.com -f endpoints.txt
```

---

## Disclaimer

This tool is intended for **authorized security testing only**. Only use it against targets you own or have explicit written permission to test. Unauthorized use against systems you do not own may violate local and international law. The author assumes no liability for misuse.

---

## License

MIT License — see LICENSE for details.

---

*Made with coffee by [termireum](https://github.com/termireum)*
