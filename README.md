# SentinelAudit (`cyber-ai-`)

A local-first, **defensive** AI-assisted auditor for web QA, bugs/glitches, passive HTTP/TLS security posture, offline static code hygiene, and performance profiling. Built with pure Python stdlib (`>=3.11`) so it runs immediately with zero required installs.

## Scope & Safety Design

This tool is strictly **defensive**:
- Read-only `GET`/`HEAD` inspection of requested pages and their linked assets.
- Zero exploit payloads, injection probes, fuzzing, hidden-path discovery, auth bypass, or port scanning.
- Concurrency benchmarking (`bench`) is hard-gated in code to **loopback addresses only** (`localhost`, `127.0.0.1`, `::1`, capped at 20 concurrent workers / 200 requests / 30s).
- Static code scanning runs offline and **redacts** detected secret values before writing reports or calling Gemini.
- The local web dashboard binds exclusively to `127.0.0.1` and enforces strict `Host` validation and security headers.

## What It Checks

1. **QA, Bugs, Glitches & Accessibility (`qa_audit.py`)**
   - Bounded same-origin crawl (1–50 pages, respects `robots.txt` by default) and broken link/asset checks (`4xx`/`5xx`/unreachable).
   - Missing/duplicate `<title>` and meta descriptions, missing charset/viewport/lang/doctype/favicon/OpenGraph/`<main>` landmark.
   - Missing/multiple `<h1>`, skipped heading hierarchy, duplicate DOM `id`s, broken same-page `#anchor` links, hardcoded `localhost` URLs on live pages.
   - Images missing `alt`, generic/filename `alt` values (`image`, `photo`, `logo.png`), missing intrinsic `width`/`height`, empty links/buttons, untyped `<button>` inside `<form>`, unlabeled form inputs.
   - Placeholder text (`lorem ipsum`, `TODO:`, `FIXME:`), inline event handlers (`onclick=`), and inline `console.log`/`debug` leftovers.
2. **Passive Security Posture (`security_audit.py`)**
   - HTTPS enforcement, HTTP→HTTPS redirect check, TLS protocol/cipher/certificate expiry metadata.
   - `Content-Security-Policy` directive parsing (`unsafe-eval`, `unsafe-inline`, wildcards, missing `object-src`).
   - `Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`/`frame-ancestors`, `Referrer-Policy`, `Permissions-Policy`, `COOP`.
   - Cookie flags (`Secure`, `HttpOnly`, `SameSite`), passive `CORS` header combos, stack/version disclosure banners, mixed content, missing SRI on cross-origin scripts/styles, `target="_blank"` missing `rel="noopener noreferrer"`.
3. **Performance, Asset Budgets & Loopback Load (`perf_audit.py`, `load_bench.py`)**
   - DNS, TCP, TLS, TTFB, transfer timing, redirect chains, compression, caching headers, render-blocking `<head>` scripts, inline CSS/JS bloat, missing lazy-load hints, third-party origin count.
   - Static asset header checks: oversized images (>300 KiB), legacy PNG/JPEG format hints (>150 KiB), uncompressed JS/CSS bundles (>50 KiB), missing `Cache-Control`/`ETag`.
   - Loopback-only concurrency benchmark returning req/s, status breakdown, min/avg/p50/p95/p99/max latency.
4. **Optional Browser Runtime Check (`browser_audit.py`)**
   - Uses Playwright (if installed) for console errors, uncaught JS exceptions, failed subresource requests, mobile (`390px`) & desktop (`1440px`) horizontal overflow, DOM size, and FCP/load timings.
5. **Offline Static Code, Dependency & CI Hygiene (`code_audit.py`, `dep_audit.py`)**
   - Python AST checks (`eval`/`exec`, `subprocess(..., shell=True)`, `yaml.load`, `pickle.load`, `hashlib.md5`/`sha1`, SQL f-strings, `verify=False`, `debug=True`, bare `except: pass`, syntax errors) plus JS/TS sinks and redacted secret patterns.
   - Manifest & lockfile checks (`package.json`, `requirements*.txt`) for unpinned deps, HTTP sources, lifecycle install scripts, and missing lockfiles.
   - GitHub Actions workflow checks (`.github/workflows/*.yml`) for `write-all` permissions, mutable `@main`/`@master` action refs, and unsafe `${{ github.event.* }}` interpolation.
6. **Report Regression Diff & Multi-Model AI Remediation Analyst (`diff.py`, `model_catalog.py`, `ai_analyst.py`)**
   - Compares any two saved JSON runs (`cyber-ai diff old.json new.json` or inside the dashboard) for score deltas, new regressions, and resolved fixes.
   - Supports **local open-weight models** (Ollama, LM Studio, llama.cpp, vLLM) and **free-tier APIs** (Groq, OpenRouter `:free`, Hugging Face Router, Gemini AI Studio) — strips `<think>...</think>` reasoning blocks and sends **redacted structured findings only**. Automatically falls back to the deterministic offline analyst with OWASP mappings and header templates (Nginx, Vercel, Express/Helmet).

## Quickstart

```powershell
# Scan a website or portfolio (generates HTML, Markdown, and JSON reports)
py -3.13 -m cyber_ai scan --url https://example.com --max-pages 8

# Audit a local project directory offline
py -3.13 -m cyber_ai code C:\path\to\your\project

# Combined URL + local code + loopback benchmark against your local dev server
py -3.13 -m cyber_ai scan --url http://127.0.0.1:3000 --code-dir . --bench --bench-requests 60 --bench-concurrency 8

# Compare baseline vs current JSON reports for regressions/fixes
py -3.13 -m cyber_ai diff .\reports\old.json .\reports\new.json

# Launch the localhost-only web dashboard (includes saved history & diff viewer)
py -3.13 -m cyber_ai serve --port 8787
```

Optional browser checks:

```powershell
py -3.13 -m pip install ".[browser]"
py -3.13 -m playwright install chromium
py -3.13 -m cyber_ai scan --url http://127.0.0.1:3000 --browser
```

## Free & Open-Weight Defensive Cybersecurity Models

List the full catalog and check configured backends (never prints secret values):

```powershell
py -3.13 -m cyber_ai tools
py -3.13 -m cyber_ai models --probe-local --discover
py -3.13 -m cyber_ai models --modelfile qwen2.5-coder-sec
```

Supported providers (`--ai-provider`):
- **`ollama`** (local/offline, zero API cost): auto-ranks pulled models preferring defensive security/coding weights (`foundation-sec`, `imperum`, `zysec`, `primus`, `qwen2.5-coder:7b`, `qwen3.5:4b`, `llama3.1:8b`) over unrelated fine-tunes. Also includes a `qwen2.5-coder-sec` Modelfile blueprint wrapping `qwen2.5-coder:7b`.
- **Open-weight defensive collections:** Cisco **`fdtn-ai/Foundation-Sec-8B-Instruct`** / **`-Reasoning`** / base (`Apache-2.0`), Trend Micro **`trendmicro-ailab/primus`**, **`IMPERUM/Imperum-CybersecurityLLM-v1.0-GGUF`**, **`ZySec-AI/SecurityLLM`**, **`Trendyol/Trendyol-Cybersecurity-LLM-Qwen3-32B`**, **`Qwen/Qwen2.5-Coder-32B-Instruct`**.
- **Optional offline OSS analyzers (`--oss-tools`):** auto-detects and merges JSON findings from **`bandit`**, **`gitleaks --redact`**, and **`pip-audit`** (never runs offensive/active scanners).
- **`openai_compat`** (`OPENAI_COMPAT_BASE_URL`): LM Studio (`http://127.0.0.1:1234/v1`), `llama.cpp` server, `vLLM`.
- **`openrouter`** (`OPENROUTER_API_KEY`): rotating `:free` router (`openrouter/free`) & live discovery (`--discover`, e.g., `nvidia/nemotron-3.5-lightning:free`).
- **`groq`** (`GROQ_API_KEY`): fast LPU free tier (`llama-3.1-8b-instant`).
- **`huggingface`** (`HF_TOKEN`): Hugging Face Inference Router (`router.huggingface.co/v1`).
- **`gemini`** (`GEMINI_API_KEY`): Google AI Studio free tier (`gemini-2.5-flash`).
- **`offline`**: deterministic rule engine with OWASP mappings, per-finding patch guidance, and report Q&A fallback.

> **Interactive local web app (`cyber-ai serve --port 8787`):** includes 4 tabs — **Audit Workbench**, **Reports & Regression Diff** (inline finding viewer with per-finding **Fix with AI**), **AI Assistant** (report-grounded defensive Q&A), and **Models & Tools** (Ollama picker, OpenRouter `:free` discovery, Modelfile blueprints, OSS tool status). Disk-backed AI response cache is stored at `~/.cache/sentinelaudit/ai_cache.json` (in-memory only on Vercel).

> **Privacy note:** Free cloud tiers may apply rate limits and vendor training policies (notably Google AI Studio free tier). For sensitive repositories or internal URLs, use **local Ollama / LM Studio** or `offline` mode. All providers receive redacted finding metadata only — never raw secrets.

```powershell
# Run with local Ollama open-weight model
py -3.13 -m cyber_ai scan --url http://127.0.0.1:3000 --ai-provider ollama --ai-model qwen3.5

# Run with OpenRouter free tier
$env:OPENROUTER_API_KEY = "<your-key>"
py -3.13 -m cyber_ai scan --url https://example.com --ai-provider openrouter --ai-model openrouter/free

# Run with Groq free tier
$env:GROQ_API_KEY = "<your-key>"
py -3.13 -m cyber_ai code . --ai-provider groq --ai-model llama-3.1-8b-instant

# Run with LM Studio / llama.cpp OpenAI-compatible server
py -3.13 -m cyber_ai code . --ai-provider openai_compat --ai-base-url http://127.0.0.1:1234/v1 --ai-model foundation-sec-8b-instruct
```

## Deploy to Vercel (Hosted Passive URL Mode)

SentinelAudit includes a pure-stdlib Vercel Python Function at `api/index.py` configured via `vercel.json`:
- Automatically enforces anti-SSRF blocking (private, loopback, link-local/metadata IPs blocked on initial fetch, redirects, `robots.txt`, and asset checks).
- Disables local `code_dir` scanning and loopback benchmarking on hosted deployments (use the CLI locally for those).
- Bounds requests to max 6 pages / 15 assets with inline HTML/MD/JSON downloads and live OpenRouter `:free` discovery.
- Set any free-tier keys (`GROQ_API_KEY`, `OPENROUTER_API_KEY`, `GEMINI_API_KEY`, `HF_TOKEN`) as **Secret** environment variables in Vercel Project Settings for automatic multi-provider failover.

```powershell
vercel --prod
```

## Run Tests

```powershell
py -3.13 -m unittest discover -s tests -v
```

## Push to GitHub

```powershell
git init -b main
git add .
git commit -m "Initial SentinelAudit defensive web QA, security posture, and perf auditor"
git remote add origin https://github.com/priyanrajj-hub/cyber-ai-.git
git push -u origin main
```
