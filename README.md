# AI Security Scanner

> Demo CLI that discovers API endpoints, runs OWASP ZAP + rule-based checks, and optionally uses GPT to flag nuanced risks. Outputs JSON and Markdown reports.

[![CI](https://github.com/guptaom31619-prog/ai-security-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/guptaom31619-prog/ai-security-scanner/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Status:** portfolio / demo project — not a production SaaS. Built to show scanner architecture, async discovery, layered checks, and CI.

---

## How it works

```
ai-sec-scan scan <target>
        |
        ├── 1. OWASP ZAP passive spider   → headers, info leaks, common issues
        ├── 2. Endpoint discovery         → sitemap + common paths (concurrent)
        ├── 3. Custom rule checks         → auth gaps, SQLi signals, sensitive data
        ├── 4. AI analysis (optional)     → GPT reads high-signal responses
        └── 5. Report                     → security_report.json + .md
```

Discovered endpoints can be pushed to a **Redis** queue. Run `ai-sec-worker` in another terminal for background deep scans.

---

## Quick start

### Prerequisites

- Python **3.11+**
- [Poetry](https://python-poetry.org/docs/#installation)
- Redis *(optional — worker queue only)*
- OWASP ZAP *(optional — skipped if not running)*

### Install

```bash
git clone https://github.com/guptaom31619-prog/ai-security-scanner.git
cd ai-security-scanner
make install
cp .env.example .env
```

Set `OPENAI_API_KEY` in `.env` only if you want the AI analysis layer.

### Run a scan

```bash
make scan TARGET=https://example.com
# or
poetry run ai-sec-scan scan https://example.com
```

### Optional: ZAP + worker

```bash
# Terminal 1 — ZAP daemon
zap.sh -daemon -port 8090 -config api.disablekey=true

# Terminal 2 — background worker
make worker
```

---

## Example output

```
Scanning: http://testphp.vulnweb.com

Running OWASP ZAP scan...
  ✓ ZAP done — 31 alert(s)

Discovering endpoints...
  ✓ [200] http://testphp.vulnweb.com/admin

Custom Security Findings:
  [HIGH]   Potential missing authentication — /admin
  [MEDIUM] Missing security headers — /admin

↳ Report: security_report.json, security_report.md
```

---

## Project structure

```
ai-security-scanner/
├── ai_sec_scan/                 # Application package
│   ├── cli.py                   # CLI entry (ai-sec-scan)
│   ├── config.py
│   ├── checks/                  # Rule-based security checks
│   ├── llm/                     # Optional GPT analysis
│   ├── reports/                 # JSON + Markdown reports
│   └── scanner/                 # Discovery, ZAP, Redis worker
├── tests/                       # pytest suite
├── .github/workflows/ci.yml     # Lint + test on every push
├── .env.example
├── Makefile
├── pyproject.toml
├── poetry.lock
├── LICENSE
└── README.md
```

---

## Makefile

| Command | Description |
|---------|-------------|
| `make install` | Install deps (incl. dev) |
| `make lint` | Ruff lint |
| `make format` | Ruff format |
| `make test` | Run tests |
| `make ci` | Lint + test (mirrors GitHub Actions) |
| `make scan TARGET=<url>` | Run scanner |
| `make worker` | Start Redis worker |
| `make clean` | Remove caches / build artifacts |

---

## CI

On every push and PR to `main`:

| Job | What it runs |
|-----|----------------|
| **Lint** | `ruff check` + `ruff format --check` |
| **Test** | `pytest` on Python 3.11 and 3.12 |

Locally: `make ci`.

---

## Security checks

| Check | Layer | Severity |
|-------|-------|----------|
| Missing CSP / X-Frame-Options / HSTS | ZAP + Custom | Medium |
| Directory browsing | ZAP | Medium |
| Server / `X-Powered-By` leak | ZAP | Low |
| Open admin / debug paths | Custom | Medium |
| Unauthenticated sensitive paths | Custom | High |
| SQLi signals in response | Custom | High |
| Sensitive data in body | Custom | High |
| Prompt injection probe | Custom | High |
| Nuanced risks | GPT (optional) | High / Medium |

---

## Environment

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `OPENAI_API_KEY` | No | — | Enables AI analysis |
| `REDIS_HOST` | No | `localhost` | Worker queue host |
| `REDIS_PORT` | No | `6379` | Worker queue port |

`.env` is git-ignored. Never commit secrets.

---

## Legal

**Authorized testing only.** Scan systems you own or have written permission to test. Unauthorized scanning may be illegal.

---

## License

[MIT](LICENSE)
