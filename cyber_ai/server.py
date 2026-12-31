from __future__ import annotations

import json
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .diff import diff_reports
from .load_bench import run_loopback_benchmark
from .model_catalog import catalog_payload
from .reporter import safe_slug, write_reports
from .scanner import run_audit

MAX_JSON_BODY = 64 * 1024
ALLOWED_HOSTS = {"127.0.0.1", "localhost", "[::1]"}
REPORT_NAME_RE = re.compile(r"^[a-zA-Z0-9._-]+\.(?:html|json|md)$")

INDEX_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SentinelAudit — Local Defensive Dashboard</title>
<style>
  :root { --bg:#0b0f14; --panel:#121821; --card:#171f2b; --border:#243041; --text:#e6edf3; --muted:#93a1b5; --accent:#38bdf8; --ok:#34d399; --warn:#f5c542; --err:#ff5c6c; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); }
  .wrap { max-width:1040px; margin:0 auto; padding:28px 20px 64px; }
  h1 { margin:0 0 6px; font-size:1.6rem; }
  h2 { margin:0 0 10px; font-size:1.1rem; }
  .muted { color:var(--muted); font-size:0.9rem; margin:0 0 20px; }
  .panel { background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:18px 20px; margin-bottom:18px; }
  label { display:block; font-size:0.78rem; color:var(--muted); margin:10px 0 4px; font-weight:600; letter-spacing:0.04em; text-transform:uppercase; }
  input[type=text], input[type=number], select { width:100%; background:var(--card); color:var(--text); border:1px solid var(--border); border-radius:8px; padding:9px 11px; font-size:0.92rem; }
  .row { display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; }
  .checks { display:flex; flex-wrap:wrap; gap:18px; margin-top:12px; font-size:0.88rem; }
  button { margin-top:14px; background:var(--accent); color:#05131c; border:0; border-radius:8px; padding:9px 16px; font-weight:700; cursor:pointer; font-size:0.9rem; }
  button.secondary { background:#1e293b; color:var(--text); border:1px solid var(--border); margin-top:0; padding:5px 10px; font-size:0.78rem; }
  button.danger { background:#3a1820; color:#ffb4bd; border:1px solid #6b2634; margin-top:0; padding:4px 9px; font-size:0.76rem; }
  button:disabled { opacity:0.5; cursor:wait; }
  .status { margin-top:12px; font-size:0.9rem; }
  .ok { color:var(--ok); }
  .warn { color:var(--warn); }
  .err { color:var(--err); }
  table { width:100%; border-collapse:collapse; font-size:0.86rem; }
  th, td { text-align:left; padding:9px 8px; border-bottom:1px solid var(--border); vertical-align:middle; }
  th { color:var(--muted); font-size:0.74rem; text-transform:uppercase; letter-spacing:0.05em; }
  a { color:var(--accent); text-decoration:none; }
  a:hover { text-decoration:underline; }
  .badge { display:inline-block; font-size:0.7rem; padding:2px 8px; border-radius:999px; background:#1c2633; color:var(--muted); border:1px solid var(--border); font-weight:700; }
  .diff-box { margin-top:12px; background:var(--card); border:1px solid var(--border); border-radius:10px; padding:12px 14px; font-size:0.88rem; }
  .diff-box ul { margin:6px 0 0 18px; padding:0; }
  .table-wrap { overflow-x:auto; }
</style>
</head>
<body>
<div class="wrap">
  <h1>SentinelAudit <span class="badge">LOCALHOST ONLY &middot; DEFENSIVE</span></h1>
  <p class="muted">Passive HTTP/TLS posture audit, QA/link/anchor/glitch scan, offline code &amp; CI hygiene, asset budgets, and loopback-only load benchmark.</p>

  <section class="panel">
    <h2>Run Audit</h2>
    <form id="scanForm">
      <label for="url">Target URL (optional if scanning local code)</label>
      <input id="url" name="url" type="text" placeholder="https://example.com or http://127.0.0.1:3000">
      <label for="codeDir">Local Code Directory (optional, scanned offline)</label>
      <input id="codeDir" name="codeDir" type="text" placeholder="C:\\path\\to\\your\\project">
      <div class="row">
        <div>
          <label for="maxPages">Max Pages (1-50)</label>
          <input id="maxPages" name="maxPages" type="number" min="1" max="50" value="8">
        </div>
        <div>
          <label for="maxAssets">Max Assets (0-50)</label>
          <input id="maxAssets" name="maxAssets" type="number" min="0" max="50" value="25">
        </div>
        <div>
          <label for="benchReq">Bench Requests (loopback)</label>
          <input id="benchReq" name="benchReq" type="number" min="1" max="200" value="40">
        </div>
        <div>
          <label for="benchConc">Concurrency (loopback)</label>
          <input id="benchConc" name="benchConc" type="number" min="1" max="20" value="5">
        </div>
      </div>
      <div class="row">
        <div>
          <label for="aiProvider">AI Backend (open-weight / free)</label>
          <select id="aiProvider">
            <option value="auto">auto (Ollama &gt; Groq &gt; OpenRouter &gt; HF &gt; Gemini &gt; offline)</option>
            <option value="offline">offline (deterministic rules)</option>
            <option value="ollama">ollama (local open weights)</option>
            <option value="openrouter">openrouter (:free router)</option>
            <option value="groq">groq (fast free tier)</option>
            <option value="huggingface">huggingface (router API)</option>
            <option value="gemini">gemini (AI Studio free tier)</option>
            <option value="openai_compat">openai_compat (LM Studio / llama.cpp / vLLM)</option>
          </select>
        </div>
        <div>
          <label for="aiModel">AI Model Override (optional)</label>
          <input id="aiModel" type="text" placeholder="e.g. qwen3.5, openrouter/free, llama-3.1-8b-instant">
        </div>
      </div>
      <div class="checks">
        <label style="display:inline-flex;align-items:center;gap:6px;text-transform:none;letter-spacing:0;color:var(--text)"><input type="checkbox" id="useBrowser"> Playwright browser check</label>
        <label style="display:inline-flex;align-items:center;gap:6px;text-transform:none;letter-spacing:0;color:var(--text)"><input type="checkbox" id="runBench"> Loopback load benchmark</label>
        <label style="display:inline-flex;align-items:center;gap:6px;text-transform:none;letter-spacing:0;color:var(--text)"><input type="checkbox" id="respectRobots" checked> Respect robots.txt</label>
        <label style="display:inline-flex;align-items:center;gap:6px;text-transform:none;letter-spacing:0;color:var(--text)"><input type="checkbox" id="useAi" checked> Enable AI summary</label>
      </div>
      <button id="submitBtn" type="submit">Start Defensive Audit</button>
      <div id="status" class="status"></div>
    </form>
  </section>

  <section class="panel">
    <h2>Compare Two Saved Runs (Regression Diff)</h2>
    <div class="row">
      <div>
        <label for="baseReport">Baseline JSON</label>
        <select id="baseReport"></select>
      </div>
      <div>
        <label for="currReport">Current JSON</label>
        <select id="currReport"></select>
      </div>
    </div>
    <button id="diffBtn" type="button">Compare Reports</button>
    <div id="diffOut"></div>
  </section>

  <section class="panel">
    <h2>Saved Reports</h2>
    <div class="table-wrap">
      <table>
        <thead>
          <tr><th>Target</th><th>Score</th><th>C / H / M / L</th><th>Generated</th><th>Files</th><th>Action</th></tr>
        </thead>
        <tbody id="reportsBody"><tr><td colspan="6" class="muted">Loading...</td></tr></tbody>
      </table>
    </div>
  </section>

  <section class="panel">
    <h2>Free &amp; Open-Weight Defensive Models</h2>
    <div class="table-wrap">
      <table>
        <thead>
          <tr><th>Model</th><th>ID / Source</th><th>Focus</th><th>Memory / Tier</th></tr>
        </thead>
        <tbody id="modelsBody"><tr><td colspan="4" class="muted">Loading...</td></tr></tbody>
      </table>
    </div>
  </section>
</div>
<script>
  const statusEl = document.getElementById('status');
  const btn = document.getElementById('submitBtn');
  const tbody = document.getElementById('reportsBody');
  const baseSel = document.getElementById('baseReport');
  const currSel = document.getElementById('currReport');
  const diffOut = document.getElementById('diffOut');

  function scoreClass(s) { return s >= 85 ? 'ok' : (s >= 65 ? 'warn' : 'err'); }

  async function loadReports() {
    const res = await fetch('/api/reports');
    const data = await res.json();
    const summaries = data.summaries || [];
    tbody.innerHTML = '';
    baseSel.innerHTML = '';
    currSel.innerHTML = '';

    if (!summaries.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="muted">No saved audits yet.</td></tr>';
      return;
    }

    summaries.forEach((s, idx) => {
      const opt1 = document.createElement('option');
      opt1.value = s.json_report; opt1.textContent = s.json_report + ' (' + s.overall_score + ')';
      const opt2 = opt1.cloneNode(true);
      baseSel.appendChild(opt1);
      currSel.appendChild(opt2);
      if (summaries.length >= 2 && idx === 1) baseSel.value = s.json_report;
      if (idx === 0) currSel.value = s.json_report;

      const tr = document.createElement('tr');
      const tdTarget = document.createElement('td');
      tdTarget.textContent = s.target || s.json_report;
      const tdScore = document.createElement('td');
      tdScore.className = scoreClass(s.overall_score);
      tdScore.style.fontWeight = '700';
      tdScore.textContent = s.overall_score + '/100';
      const tdCounts = document.createElement('td');
      const c = s.severity_counts || {};
      tdCounts.textContent = (c.critical || 0) + ' / ' + (c.high || 0) + ' / ' + (c.medium || 0) + ' / ' + (c.low || 0);
      const tdDate = document.createElement('td');
      tdDate.className = 'muted';
      tdDate.textContent = s.generated_at || '';
      const tdFiles = document.createElement('td');
      for (const [label, fname] of [['HTML', s.html_report], ['MD', s.md_report], ['JSON', s.json_report]]) {
        if (!fname) continue;
        const a = document.createElement('a');
        a.href = '/reports/' + encodeURIComponent(fname);
        a.target = '_blank'; a.rel = 'noopener noreferrer';
        a.textContent = label;
        a.style.marginRight = '8px';
        tdFiles.appendChild(a);
      }
      const tdAct = document.createElement('td');
      const del = document.createElement('button');
      del.type = 'button'; del.className = 'danger'; del.textContent = 'Delete';
      del.addEventListener('click', async () => {
        const stem = s.json_report.replace(/\\.json$/, '');
        await fetch('/api/reports/' + encodeURIComponent(stem), { method: 'DELETE' });
        await loadReports();
      });
      tdAct.appendChild(del);
      tr.append(tdTarget, tdScore, tdCounts, tdDate, tdFiles, tdAct);
      tbody.appendChild(tr);
    });
  }

  document.getElementById('diffBtn').addEventListener('click', async () => {
    if (!baseSel.value || !currSel.value) return;
    diffOut.innerHTML = '';
    const res = await fetch('/api/diff', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ baseline: baseSel.value, current: currSel.value }),
    });
    const d = await res.json();
    const box = document.createElement('div');
    box.className = 'diff-box';
    if (!res.ok) {
      box.className += ' err';
      box.textContent = d.error || 'Comparison failed.';
      diffOut.appendChild(box);
      return;
    }
    const sign = d.overall_delta > 0 ? '+' : '';
    const head = document.createElement('div');
    head.style.fontWeight = '700';
    head.textContent = 'Score: ' + d.overall_old + ' -> ' + d.overall_new + ' (' + sign + d.overall_delta + ')  |  +' + d.added_count + ' new, -' + d.fixed_count + ' fixed, ' + d.unchanged_count + ' unchanged';
    box.appendChild(head);
    if (d.added && d.added.length) {
      const lbl = document.createElement('div'); lbl.className = 'err'; lbl.style.marginTop = '8px'; lbl.textContent = 'New Issues';
      const ul = document.createElement('ul');
      d.added.slice(0, 12).forEach(f => { const li = document.createElement('li'); li.textContent = '[' + (f.severity || '').toUpperCase() + '] ' + f.title + ' (' + f.location + ')'; ul.appendChild(li); });
      box.append(lbl, ul);
    }
    if (d.fixed && d.fixed.length) {
      const lbl = document.createElement('div'); lbl.className = 'ok'; lbl.style.marginTop = '8px'; lbl.textContent = 'Fixed Issues';
      const ul = document.createElement('ul');
      d.fixed.slice(0, 12).forEach(f => { const li = document.createElement('li'); li.textContent = '[' + (f.severity || '').toUpperCase() + '] ' + f.title + ' (' + f.location + ')'; ul.appendChild(li); });
      box.append(lbl, ul);
    }
    diffOut.appendChild(box);
  });

  document.getElementById('scanForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    statusEl.className = 'status';
    statusEl.textContent = 'Running audit...';
    btn.disabled = true;
    try {
      const body = {
        url: document.getElementById('url').value.trim() || null,
        code_dir: document.getElementById('codeDir').value.trim() || null,
        max_pages: parseInt(document.getElementById('maxPages').value || '8', 10),
        max_assets: parseInt(document.getElementById('maxAssets').value || '25', 10),
        run_bench: document.getElementById('runBench').checked,
        bench_requests: parseInt(document.getElementById('benchReq').value || '40', 10),
        bench_concurrency: parseInt(document.getElementById('benchConc').value || '5', 10),
        use_browser: document.getElementById('useBrowser').checked,
        respect_robots: document.getElementById('respectRobots').checked,
        use_ai: document.getElementById('useAi').checked,
        ai_provider: document.getElementById('aiProvider').value,
        ai_model: document.getElementById('aiModel').value.trim() || null,
      };
      const res = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const data = await res.json();
      if (!res.ok) {
        statusEl.className = 'status err';
        statusEl.textContent = data.error || 'Audit failed.';
      } else {
        statusEl.className = 'status ok';
        statusEl.innerHTML = '';
        const txt = document.createTextNode('Done — Score ' + data.overall_score + '/100. ');
        const link = document.createElement('a');
        link.href = '/reports/' + encodeURIComponent(data.html_report);
        link.target = '_blank'; link.rel = 'noopener noreferrer';
        link.textContent = 'Open HTML report';
        statusEl.append(txt, link);
        await loadReports();
      }
    } catch (err) {
      statusEl.className = 'status err';
      statusEl.textContent = String(err);
    } finally {
      btn.disabled = false;
    }
  });

  async function loadModels() {
    const body = document.getElementById('modelsBody');
    const res = await fetch('/api/models');
    const data = await res.json();
    body.innerHTML = '';
    for (const m of (data.models || [])) {
      const tr = document.createElement('tr');
      const td1 = document.createElement('td'); td1.textContent = m.name; td1.style.fontWeight = '600';
      const td2 = document.createElement('td'); td2.textContent = m.model_id + ' (' + m.source + ')';
      const td3 = document.createElement('td'); td3.textContent = m.focus;
      const td4 = document.createElement('td'); td4.className = 'muted'; td4.textContent = m.memory_hint + ' / ' + m.privacy;
      tr.append(td1, td2, td3, td4);
      body.appendChild(tr);
    }
  }

  loadReports();
  loadModels();
</script>
</body>
</html>"""


def _collect_summaries(reports_dir: Path) -> tuple[list[str], list[dict[str, Any]]]:
    files = sorted(
        (p.name for p in reports_dir.iterdir() if p.is_file() and REPORT_NAME_RE.match(p.name)),
        reverse=True,
    )
    file_set = set(files)
    summaries: list[dict[str, Any]] = []
    for name in files:
        if not name.endswith(".json"):
            continue
        stem = name[:-5]
        try:
            data = json.loads((reports_dir / name).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict):
            continue
        summaries.append(
            {
                "target": data.get("target", stem),
                "generated_at": data.get("generated_at", ""),
                "overall_score": data.get("overall_score", 0),
                "severity_counts": data.get("severity_counts", {}),
                "json_report": name,
                "html_report": f"{stem}.html" if f"{stem}.html" in file_set else "",
                "md_report": f"{stem}.md" if f"{stem}.md" in file_set else "",
            }
        )
    return files, summaries


def _make_handler(reports_dir: Path) -> type[BaseHTTPRequestHandler]:
    reports_dir.mkdir(parents=True, exist_ok=True)
    stem_re = re.compile(r"^[a-zA-Z0-9._-]+$")

    class DashboardHandler(BaseHTTPRequestHandler):
        server_version = "SentinelAudit"
        sys_version = ""

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_security_headers(self) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Cache-Control", "no-store")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none';",
            )

        def _check_host(self) -> bool:
            host_hdr = (self.headers.get("Host") or "").strip().lower()
            host_only = host_hdr.rsplit(":", 1)[0] if not host_hdr.startswith("[") else host_hdr.split("]", 1)[0] + "]"
            return host_only in ALLOWED_HOSTS

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self._send_security_headers()
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > MAX_JSON_BODY:
                raise ValueError("Invalid request body size.")
            raw = self.rfile.read(length)
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("Expected JSON object.")
            return data

        def _safe_report_path(self, name: str) -> Path | None:
            if not REPORT_NAME_RE.match(name):
                return None
            target = (reports_dir / name).resolve()
            if target.parent != reports_dir.resolve() or not target.exists():
                return None
            return target

        def do_GET(self) -> None:
            if not self._check_host():
                self._send_json(403, {"error": "Invalid Host header."})
                return

            path = urlparse(self.path).path
            if path in ("/", "/index.html"):
                raw = INDEX_HTML.encode("utf-8")
                self.send_response(200)
                self._send_security_headers()
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return

            if path == "/api/health":
                self._send_json(200, {"status": "ok", "mode": "defensive-local"})
                return

            if path == "/api/models":
                q = urlparse(self.path).query
                probe = "probe=1" in q
                discover = "discover=1" in q
                self._send_json(200, catalog_payload(probe_local=probe, discover=discover))
                return

            if path == "/api/reports":
                files, summaries = _collect_summaries(reports_dir)
                self._send_json(200, {"reports": files, "summaries": summaries})
                return

            if path.startswith("/reports/"):
                name = path[len("/reports/") :]
                target = self._safe_report_path(name)
                if target is None:
                    code = 400 if not REPORT_NAME_RE.match(name) else 404
                    self._send_json(code, {"error": "Invalid or missing report."})
                    return
                data = target.read_bytes()
                ctype = (
                    "text/html; charset=utf-8"
                    if name.endswith(".html")
                    else "application/json; charset=utf-8"
                    if name.endswith(".json")
                    else "text/markdown; charset=utf-8"
                )
                self.send_response(200)
                self._send_security_headers()
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return

            self._send_json(404, {"error": "Not found."})

        def do_DELETE(self) -> None:
            if not self._check_host():
                self._send_json(403, {"error": "Invalid Host header."})
                return
            path = urlparse(self.path).path
            if path.startswith("/api/reports/"):
                stem = path[len("/api/reports/") :]
                if not stem_re.match(stem) or ".." in stem:
                    self._send_json(400, {"error": "Invalid report stem."})
                    return
                removed = []
                for ext in (".json", ".html", ".md"):
                    p = (reports_dir / f"{stem}{ext}").resolve()
                    if p.parent == reports_dir.resolve() and p.exists():
                        p.unlink()
                        removed.append(p.name)
                self._send_json(200, {"deleted": removed})
                return
            self._send_json(404, {"error": "Not found."})

        def do_POST(self) -> None:
            if not self._check_host():
                self._send_json(403, {"error": "Invalid Host header."})
                return

            path = urlparse(self.path).path
            if path == "/api/scan":
                try:
                    body = self._read_json()
                    report = run_audit(
                        url=body.get("url") or None,
                        code_dir=body.get("code_dir") or None,
                        max_pages=int(body.get("max_pages", 8)),
                        max_assets=int(body.get("max_assets", 25)),
                        use_browser=bool(body.get("use_browser", False)),
                        run_bench=bool(body.get("run_bench", False)),
                        bench_requests=int(body.get("bench_requests", 40)),
                        bench_concurrency=int(body.get("bench_concurrency", 5)),
                        use_ai=bool(body.get("use_ai", True)),
                        ai_provider=body.get("ai_provider") or None,
                        ai_model=body.get("ai_model") or None,
                        ai_base_url=body.get("ai_base_url") or None,
                        respect_robots=bool(body.get("respect_robots", True)),
                    )
                    stamp = time.strftime("%Y%m%d_%H%M%S")
                    paths = write_reports(report, reports_dir, stem=f"{stamp}_{safe_slug(report.target)}")
                    self._send_json(
                        200,
                        {
                            "overall_score": report.overall_score,
                            "scores": report.scores,
                            "severity_counts": report.severity_counts,
                            "html_report": paths["html"].name,
                            "json_report": paths["json"].name,
                            "md_report": paths["markdown"].name,
                        },
                    )
                except Exception as exc:
                    self._send_json(400, {"error": str(exc)})
                return

            if path == "/api/diff":
                try:
                    body = self._read_json()
                    base_name = str(body.get("baseline", ""))
                    curr_name = str(body.get("current", ""))
                    base_p = self._safe_report_path(base_name)
                    curr_p = self._safe_report_path(curr_name)
                    if not base_p or not curr_p or not base_name.endswith(".json") or not curr_name.endswith(".json"):
                        self._send_json(400, {"error": "Select two valid saved JSON reports."})
                        return
                    base_data = json.loads(base_p.read_text(encoding="utf-8"))
                    curr_data = json.loads(curr_p.read_text(encoding="utf-8"))
                    self._send_json(200, diff_reports(base_data, curr_data))
                except Exception as exc:
                    self._send_json(400, {"error": str(exc)})
                return

            if path == "/api/bench":
                try:
                    body = self._read_json()
                    res = run_loopback_benchmark(
                        str(body.get("url", "")),
                        requests_count=int(body.get("requests", 40)),
                        concurrency=int(body.get("concurrency", 5)),
                    )
                    self._send_json(200, res.to_dict())
                except Exception as exc:
                    self._send_json(400, {"error": str(exc)})
                return

            self._send_json(404, {"error": "Not found."})

    return DashboardHandler


def create_server(port: int = 8787, reports_dir: str | Path = "./reports") -> ThreadingHTTPServer:
    handler = _make_handler(Path(reports_dir).expanduser().resolve())
    return ThreadingHTTPServer(("127.0.0.1", port), handler)


def serve(port: int = 8787, reports_dir: str | Path = "./reports") -> None:
    srv = create_server(port=port, reports_dir=reports_dir)
    actual_port = srv.server_address[1]
    print(f"SentinelAudit local dashboard running at http://127.0.0.1:{actual_port} (Ctrl+C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down dashboard.")
    finally:
        srv.server_close()
