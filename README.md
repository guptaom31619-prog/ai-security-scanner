# ai-sec-scan

> AI-powered API security scanner — discovers endpoints, runs OWASP ZAP, applies rule-based checks, and uses GPT-4 to detect vulnerabilities. Outputs a full JSON + Markdown report.

[![CI](https://github.com/your-username/ai-sec-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/your-username/ai-sec-scan/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

---

## How It Works

```
ai-sec-scan scan <target>
        |
        ├── 1. OWASP ZAP passive spider  →  passive recon, header issues, info leaks
        ├── 2. Endpoint discovery         →  sitemap + 150 common paths, concurrent
        ├── 3. Custom rule checks         →  missing auth, SQLi, sensitive data, headers
        ├── 4. AI analysis (GPT-4)        →  reads responses, flags nuanced risks
        └── 5. Report                     →  security_report.json + security_report.md
```

Discovered endpoints are pushed to a **Redis queue**. Run `ai-sec-worker` in a second terminal to deep-scan them in the background.

---

## Quick Start

### 1. Install

```bash
git clone https://github.com/your-username/ai-sec-scan.git
cd ai-sec-scan
make install
```

### 2. Configure

```bash
cp .env.example .env
```

Edit `.env` with your values:

```env
OPENAI_API_KEY=sk-...        # Enables GPT-4 AI analysis layer
REDIS_HOST=localhost          # Optional — default: localhost
REDIS_PORT=6379               # Optional — default: 6379
```

> **`.env` is git-ignored and will never be committed.**

### 3. Run

```bash
# Scan a target
make scan TARGET=https://target.com

# Or directly
ai-sec-scan scan https://target.com

# In a second terminal — process the queue
make worker
```

### 4. (Optional) Start OWASP ZAP

For the ZAP passive scan layer, run ZAP in daemon mode first:

```bash
zap.sh -daemon -port 8090 -config api.disablekey=true
```

If ZAP is not running, the scanner skips that layer gracefully and continues.

---

## Example Output

```
Scanning: http://testphp.vulnweb.com

Running OWASP ZAP scan...
  Spider: done (2s)
  ✓ ZAP done — 31 alert(s)

Discovering endpoints...
  ✓ [200] http://testphp.vulnweb.com/admin
  ✓ [200] http://testphp.vulnweb.com/images

Running custom checks on 2 endpoint(s)...
Running AI analysis...

ZAP Findings:
  [MEDIUM] Content Security Policy (CSP) Header Not Set
  [MEDIUM] Directory Browsing — /images/
  [LOW]    Server version leak via Server header

Custom Security Findings:
  [HIGH]   Potential missing authentication — /admin
  [HIGH]   Possible SQL injection signal — /admin
  [MEDIUM] Exposed admin/debug endpoint — /admin
  [MEDIUM] Missing security headers — /admin

AI Risk Analysis:
  [AI HIGH RISK]
  Endpoint: http://testphp.vulnweb.com/admin
  Reason: create.sql database schema file is publicly accessible, exposing the
  database structure. Directory listing is enabled with no access controls.

↳ Report: 37 finding(s) → security_report.json, security_report.md
↳ 2 endpoint(s) queued for deep scan.
```

---

## Development

### Prerequisites

- Python 3.11+
- [Poetry](https://python-poetry.org/docs/#installation)
- Redis (optional — only needed for the background worker queue)
- OWASP ZAP (optional — skipped gracefully if not running)

### Setup

```bash
make install        # install all dependencies (including dev)
```

### Makefile Commands

| Command | Description |
|---|---|
| `make install` | Install all dependencies (including dev) |
| `make lint` | Run ruff linter |
| `make lint-fix` | Auto-fix lint issues |
| `make format` | Format code with ruff |
| `make test` | Run test suite |
| `make test-cov` | Run tests with coverage report |
| `make ci` | Run full CI pipeline locally (lint + test) |
| `make scan TARGET=<url>` | Run the scanner against a target |
| `make worker` | Start the background worker |
| `make clean` | Remove build artifacts and caches |

### CI

GitHub Actions runs on every push and PR to `main` / `master`:

- **Lint** — ruff check on Python 3.11
- **Test** — pytest across Python 3.11 and 3.12

Run the same pipeline locally with `make ci`.

---

## Project Structure

```
ai-sec-scan/
├── ai_sec_scan/
│   ├── __init__.py
│   ├── cli.py                  # CLI entry point (ai-sec-scan)
│   ├── config.py               # Global config (timeout, headers)
│   ├── checks/
│   │   ├── basic_checks.py     # Missing auth, SQLi probe, open admin
│   │   └── advanced_checks.py  # Security headers, sensitive data, prompt injection
│   ├── llm/
│   │   └── analyzer.py         # GPT-4o-mini response analysis
│   ├── reports/
│   │   └── generator.py        # JSON + Markdown report writer
│   └── scanner/
│       ├── discovery.py        # Sitemap + concurrent endpoint probing
│       ├── queue.py            # Redis queue (enqueue / dequeue)
│       ├── worker.py           # Background worker (ai-sec-worker)
│       └── zap_scanner.py      # OWASP ZAP spider integration
├── tests/
│   ├── test_analyzer.py
│   ├── test_checks.py
│   ├── test_config.py
│   ├── test_discovery.py
│   └── test_reports.py
├── .github/
│   └── workflows/
│       └── ci.yml              # GitHub Actions CI pipeline
├── .env.example                # Environment variable template
├── .gitignore
├── Makefile
├── pyproject.toml
├── poetry.lock
└── README.md
```

---

## Security Checks Performed

| Check | Layer | Severity |
|---|---|---|
| Missing `Content-Security-Policy` | ZAP + Custom | Medium |
| Missing `X-Frame-Options` / HSTS | ZAP + Custom | Medium |
| Directory browsing exposed | ZAP | Medium |
| Anti-CSRF tokens missing | ZAP | Medium |
| Vulnerable JS libraries | ZAP | Medium |
| Insecure cookies (no HttpOnly/SameSite) | ZAP | Low |
| Server version / `X-Powered-By` leak | ZAP | Low |
| Open admin/debug endpoint | Custom | Medium |
| Unauthenticated access to sensitive paths | Custom | High |
| SQL injection signals in response | Custom | High |
| Sensitive data in response body | Custom | High |
| Prompt injection vulnerability | Custom | High |
| AI-detected nuanced risks | GPT-4 | High/Medium |

---

## Environment Variables

| Variable | Required | Default | Description |
|---|---|---|---|
| `OPENAI_API_KEY` | No | — | Enables GPT-4 AI analysis layer |
| `REDIS_HOST` | No | `localhost` | Redis host for the background worker |
| `REDIS_PORT` | No | `6379` | Redis port |

> All secrets are loaded from `.env` via `python-dotenv`. The `.env` file is git-ignored and excluded from Docker/Vercel/GCP builds by default.

---

## Dependencies

| Package | Purpose |
|---|---|
| `httpx` | Async HTTP requests |
| `typer` | CLI framework |
| `rich` | Terminal output formatting |
| `python-dotenv` | `.env` file loading |
| `redis` | Background job queue |
| `python-owasp-zap-v2.4` | ZAP API client |

**Dev dependencies:** `ruff`, `pytest`, `pytest-asyncio`

---

## Legal

This tool is for **authorized security testing only**. Only scan systems you own or have explicit written permission to test. Unauthorized scanning may be illegal.

---

## License

MIT
