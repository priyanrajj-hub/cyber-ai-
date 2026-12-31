from __future__ import annotations

import json
import os
import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

# Ensure package root is importable inside Vercel Python Functions.
ROOT_DIR = str(Path(__file__).resolve().parent.parent)
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

os.environ.setdefault("SENTINEL_HOSTED", "1")

from cyber_ai.http_client import is_public_url, validate_url  # noqa: E402
from cyber_ai.model_catalog import catalog_payload  # noqa: E402
from cyber_ai.reporter import render_html, render_markdown  # noqa: E402
from cyber_ai.scanner import run_audit  # noqa: E402

MAX_JSON_BODY = 32 * 1024
HOSTED_MAX_PAGES = 6
HOSTED_MAX_ASSETS = 15

HOSTED_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SentinelAudit — Defensive Web QA, Security Posture &amp; Perf AI</title>
<meta name="description" content="Read-only passive security posture, QA, accessibility, and performance auditor powered by free &amp; open-weight AI failover.">
<style>
  :root { --bg:#080c12; --panel:#101620; --card:#151d29; --border:#233043; --text:#e6edf3; --muted:#94a3b8; --accent:#38bdf8; --ok:#34d399; --warn:#f5c542; --err:#ff5c6c; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }
  .wrap { max-width:1040px; margin:0 auto; padding:32px 20px 64px; }
  header { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:12px; margin-bottom:24px; }
  h1 { margin:0; font-size:1.75rem; letter-spacing:-0.02em; }
  h2 { margin:0 0 10px; font-size:1.08rem; }
  .muted { color:var(--muted); font-size:0.9rem; margin:4px 0 0; }
  .badge { display:inline-block; font-size:0.7rem; padding:3px 9px; border-radius:999px; background:#142233; color:var(--accent); border:1px solid #244563; font-weight:700; letter-spacing:0.04em; }
  .panel { background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:20px; margin-bottom:18px; }
  label { display:block; font-size:0.75rem; color:var(--muted); margin:10px 0 4px; font-weight:600; letter-spacing:0.05em; text-transform:uppercase; }
  input[type=text], input[type=number], select { width:100%; background:var(--card); color:var(--text); border:1px solid var(--border); border-radius:9px; padding:10px 12px; font-size:0.94rem; }
  .row { display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:12px; }
  .checks { display:flex; flex-wrap:wrap; gap:18px; margin-top:12px; font-size:0.88rem; }
  .btns { display:flex; flex-wrap:wrap; gap:10px; margin-top:14px; }
  button { background:var(--accent); color:#05131c; border:0; border-radius:9px; padding:10px 18px; font-weight:700; cursor:pointer; font-size:0.92rem; }
  button.secondary { background:#1a2534; color:var(--text); border:1px solid var(--border); }
  button:disabled { opacity:0.5; cursor:wait; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(140px,1fr)); gap:12px; margin:14px 0; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px; }
  .stat .label { font-size:0.7rem; letter-spacing:0.08em; color:var(--muted); font-weight:700; }
  .stat .val { font-size:1.65rem; font-weight:700; margin-top:4px; }
  .ok { color:var(--ok); } .warn { color:var(--warn); } .err { color:var(--err); }
  .status { margin-top:12px; font-size:0.9rem; }
  table { width:100%; border-collapse:collapse; font-size:0.85rem; }
  th, td { text-align:left; padding:8px 8px; border-bottom:1px solid var(--border); vertical-align:top; }
  th { color:var(--muted); font-size:0.73rem; text-transform:uppercase; letter-spacing:0.05em; }
  .table-wrap { overflow-x:auto; }
  .hidden { display:none; }
  ul { margin:6px 0 0 18px; padding:0; }
  li { margin-bottom:4px; font-size:0.9rem; }
  .chip { display:inline-block; padding:2px 7px; border-radius:999px; font-size:0.7rem; border:1px solid var(--border); margin-right:6px; margin-bottom:4px; background:var(--card); }
  .chip.ready { color:var(--ok); border-color:#1e4b3c; background:#0f241e; }
  footer { color:var(--muted); font-size:0.8rem; margin-top:16px; text-align:center; }
</style>
</head>
<body>
<main class="wrap">
  <header>
    <div>
      <h1>SentinelAudit <span class="badge">VERCEL CLOUD &middot; DEFENSIVE</span></h1>
      <p class="muted">Passive HTTP/TLS security posture, QA/link/anchor/glitch audit, asset budgets, and multi-provider free AI failover.</p>
    </div>
    <div id="providerChips"></div>
  </header>

  <section class="panel">
    <h2>Audit a Public URL</h2>
    <form id="scanForm">
      <label for="url">Target Website or Portfolio URL (public https:// / http:// only)</label>
      <input id="url" type="text" placeholder="https://example.com" required>
      <div class="row">
        <div>
          <label for="maxPages">Max Pages (1–6)</label>
          <input id="maxPages" type="number" min="1" max="6" value="3">
        </div>
        <div>
          <label for="maxAssets">Max Assets (0–15)</label>
          <input id="maxAssets" type="number" min="0" max="15" value="12">
        </div>
        <div>
          <label for="aiProvider">AI Backend (auto failover)</label>
          <select id="aiProvider">
            <option value="auto">auto (Groq &gt; OpenRouter &gt; Gemini &gt; HF &gt; offline)</option>
            <option value="offline">offline (deterministic OWASP rules)</option>
            <option value="groq">groq (free tier)</option>
            <option value="openrouter">openrouter (:free router)</option>
            <option value="gemini">gemini (AI Studio free tier)</option>
            <option value="huggingface">huggingface (router API)</option>
          </select>
        </div>
        <div>
          <label for="aiModel">Model Override (optional)</label>
          <input id="aiModel" type="text" placeholder="openrouter/free or live :free ID">
        </div>
      </div>
      <div class="checks">
        <label style="display:inline-flex;align-items:center;gap:6px;text-transform:none;letter-spacing:0;color:var(--text)"><input type="checkbox" id="respectRobots" checked> Respect robots.txt</label>
        <label style="display:inline-flex;align-items:center;gap:6px;text-transform:none;letter-spacing:0;color:var(--text)"><input type="checkbox" id="useAi" checked> AI triage summary (compact &amp; cached)</label>
      </div>
      <div class="btns">
        <button id="submitBtn" type="submit">Run Passive Audit</button>
        <button id="discoverBtn" type="button" class="secondary">Discover Live Free Models</button>
      </div>
      <div id="status" class="status"></div>
    </form>
  </section>

  <section id="resultPanel" class="panel hidden">
    <h2 id="resTitle">Audit Result</h2>
    <div id="scoreGrid" class="grid"></div>
    <p id="aiMeta" class="muted"></p>
    <p id="aiSummary"></p>
    <div id="aiLists"></div>
    <div class="btns">
      <button id="openHtmlBtn" type="button">Open Full HTML Report</button>
      <button id="dlMdBtn" type="button" class="secondary">Download Markdown</button>
      <button id="dlJsonBtn" type="button" class="secondary">Download JSON</button>
    </div>
  </section>

  <section class="panel">
    <h2>Free &amp; Open-Weight Defensive Models</h2>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Model</th><th>ID / Source</th><th>Focus</th><th>Tier</th></tr></thead>
        <tbody id="modelsBody"><tr><td colspan="4" class="muted">Loading...</td></tr></tbody>
      </table>
    </div>
    <div id="liveFreeWrap" class="hidden" style="margin-top:14px">
      <h2>Live Discovered Free Models</h2>
      <div id="liveFreeList" class="muted"></div>
    </div>
  </section>

  <footer>Read-only passive checks only &middot; Private/loopback IPs blocked (anti-SSRF) &middot; Run the CLI locally for Ollama, code auditing, Playwright, and loopback benchmarks.</footer>
</main>
<script>
  let lastResult = null;
  function scoreCls(s) { return s >= 85 ? 'ok' : (s >= 65 ? 'warn' : 'err'); }

  function downloadText(content, filename, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = filename; a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function loadModels(discover) {
    const res = await fetch('/api/models' + (discover ? '?discover=1' : ''));
    const data = await res.json();
    const chips = document.getElementById('providerChips');
    chips.innerHTML = '';
    for (const [name, info] of Object.entries(data.providers || {})) {
      if (name === 'ollama') continue;
      const span = document.createElement('span');
      span.className = 'chip' + (info.configured ? ' ready' : '');
      span.textContent = name + (info.configured ? ' ready' : '');
      chips.appendChild(span);
    }
    const body = document.getElementById('modelsBody');
    body.innerHTML = '';
    for (const m of (data.models || [])) {
      const tr = document.createElement('tr');
      const t1 = document.createElement('td'); t1.textContent = m.name; t1.style.fontWeight = '600';
      const t2 = document.createElement('td'); t2.textContent = m.model_id + ' (' + m.source + ')';
      const t3 = document.createElement('td'); t3.textContent = m.focus;
      const t4 = document.createElement('td'); t4.className = 'muted'; t4.textContent = m.privacy;
      tr.append(t1, t2, t3, t4);
      body.appendChild(tr);
    }
    if (discover && data.discovered) {
      const wrap = document.getElementById('liveFreeWrap');
      const list = document.getElementById('liveFreeList');
      wrap.classList.remove('hidden');
      const orf = (data.discovered.openrouter_free || []).map(x => x.id);
      const gq = (data.discovered.groq_active || []).map(x => x.id);
      list.textContent = 'OpenRouter :free (' + orf.length + '): ' + (orf.slice(0, 10).join(', ') || 'none returned')
        + (gq.length ? '  |  Groq active (' + gq.length + '): ' + gq.slice(0, 8).join(', ') : '');
    }
  }

  document.getElementById('discoverBtn').addEventListener('click', async () => {
    const b = document.getElementById('discoverBtn');
    b.disabled = true;
    try { await loadModels(true); } finally { b.disabled = false; }
  });

  document.getElementById('openHtmlBtn').addEventListener('click', () => {
    if (!lastResult) return;
    const url = URL.createObjectURL(new Blob([lastResult.html], { type: 'text/html;charset=utf-8' }));
    window.open(url, '_blank', 'noopener,noreferrer');
    setTimeout(() => URL.revokeObjectURL(url), 5000);
  });
  document.getElementById('dlMdBtn').addEventListener('click', () => {
    if (lastResult) downloadText(lastResult.markdown, 'sentinelaudit-report.md', 'text/markdown;charset=utf-8');
  });
  document.getElementById('dlJsonBtn').addEventListener('click', () => {
    if (lastResult) downloadText(JSON.stringify(lastResult.report, null, 2), 'sentinelaudit-report.json', 'application/json');
  });

  document.getElementById('scanForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const status = document.getElementById('status');
    const btn = document.getElementById('submitBtn');
    status.className = 'status';
    status.textContent = 'Running passive audit...';
    btn.disabled = true;
    try {
      const payload = {
        url: document.getElementById('url').value.trim(),
        max_pages: parseInt(document.getElementById('maxPages').value || '3', 10),
        max_assets: parseInt(document.getElementById('maxAssets').value || '12', 10),
        ai_provider: document.getElementById('aiProvider').value,
        ai_model: document.getElementById('aiModel').value.trim() || null,
        respect_robots: document.getElementById('respectRobots').checked,
        use_ai: document.getElementById('useAi').checked,
      };
      const res = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) {
        status.className = 'status err';
        status.textContent = data.error || 'Audit failed.';
        return;
      }
      lastResult = data;
      const r = data.report;
      status.className = 'status ok';
      status.textContent = 'Complete — ' + r.pages_scanned + ' page(s), ' + r.assets_checked + ' asset(s), ' + r.findings.length + ' finding(s).';

      document.getElementById('resultPanel').classList.remove('hidden');
      document.getElementById('resTitle').textContent = 'Result — ' + r.target;
      const grid = document.getElementById('scoreGrid');
      grid.innerHTML = '';
      const addCard = (lbl, val, cls) => {
        const d = document.createElement('div'); d.className = 'card stat';
        const l = document.createElement('div'); l.className = 'label'; l.textContent = lbl;
        const v = document.createElement('div'); v.className = 'val ' + (cls || ''); v.textContent = val;
        d.append(l, v); grid.appendChild(d);
      };
      addCard('OVERALL', r.overall_score + '/100', scoreCls(r.overall_score));
      for (const [k, v] of Object.entries(r.scores || {})) {
        addCard(k.toUpperCase(), v + '/100', scoreCls(v));
      }
      const sc = r.severity_counts || {};
      addCard('C / H / M / L', (sc.critical || 0) + '/' + (sc.high || 0) + '/' + (sc.medium || 0) + '/' + (sc.low || 0), '');

      const ai = r.ai_summary || {};
      document.getElementById('aiMeta').textContent = 'Analyst: ' + (ai.provider || 'offline') + (ai.cached ? ' (cache hit, 0 tokens)' : '');
      document.getElementById('aiSummary').textContent = ai.executive_summary || '';
      const lists = document.getElementById('aiLists');
      lists.innerHTML = '';
      for (const [title, items] of [['Top Priorities', ai.top_priorities], ['Quick Wins', ai.quick_wins], ['OWASP Mapped', ai.standards_mapped]]) {
        if (!items || !items.length) continue;
        const h = document.createElement('h3'); h.style.fontSize = '0.92rem'; h.style.margin = '10px 0 4px'; h.textContent = title;
        const ul = document.createElement('ul');
        items.slice(0, 6).forEach(x => { const li = document.createElement('li'); li.textContent = String(x); ul.appendChild(li); });
        lists.append(h, ul);
      }
    } catch (err) {
      status.className = 'status err';
      status.textContent = String(err);
    } finally {
      btn.disabled = false;
    }
  });

  loadModels(false);
</script>
</body>
</html>"""


class handler(BaseHTTPRequestHandler):
    server_version = "SentinelAudit"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _headers(self, no_store: bool = False) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
            "object-src 'none'; base-uri 'self'; frame-ancestors 'none';",
        )
        if no_store:
            self.send_header("Cache-Control", "no-store")

    def _send_json(self, code: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self._headers(no_store=True)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > MAX_JSON_BODY:
            raise ValueError("Invalid request body size.")
        data = json.loads(self.rfile.read(length).decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Expected JSON object.")
        return data

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/health":
            self._send_json(200, {"status": "ok", "mode": "vercel-serverless", "hosted_guards": True})
            return

        if path == "/api/models":
            discover = "discover=1" in (parsed.query or "")
            self._send_json(200, catalog_payload(probe_local=False, discover=discover))
            return

        raw = HOSTED_HTML.encode("utf-8")
        self.send_response(200)
        self._headers(no_store=False)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        if path != "/api/scan":
            self._send_json(404, {"error": "Not found."})
            return

        try:
            body = self._read_json()
            if body.get("code_dir") or body.get("run_bench"):
                self._send_json(
                    400,
                    {"error": "Local code audits and loopback benchmarks are disabled on hosted Vercel deployments; use the local CLI."},
                )
                return

            raw_url = str(body.get("url") or "").strip()
            valid_url = validate_url(raw_url)
            pub, reason = is_public_url(valid_url)
            if not pub:
                self._send_json(400, {"error": f"Blocked target URL: {reason}"})
                return

            max_pages = max(1, min(int(body.get("max_pages", 3)), HOSTED_MAX_PAGES))
            max_assets = max(0, min(int(body.get("max_assets", 12)), HOSTED_MAX_ASSETS))
            report = run_audit(
                url=valid_url,
                max_pages=max_pages,
                max_assets=max_assets,
                use_browser=False,
                run_bench=False,
                use_ai=bool(body.get("use_ai", True)),
                ai_provider=body.get("ai_provider") or "auto",
                ai_model=body.get("ai_model") or None,
                respect_robots=bool(body.get("respect_robots", True)),
                block_private_ips=True,
                request_timeout=7.0,
            )
            self._send_json(
                200,
                {
                    "report": report.to_dict(),
                    "html": render_html(report),
                    "markdown": render_markdown(report),
                },
            )
        except Exception as exc:
            self._send_json(400, {"error": str(exc)})
