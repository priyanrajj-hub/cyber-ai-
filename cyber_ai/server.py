from __future__ import annotations

import gzip
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .ai_analyst import chat_about_report, remediate_finding
from .diff import diff_reports
from .load_bench import run_loopback_benchmark
from .model_catalog import catalog_payload, get_modelfile_template
from .oss_tools import detect_oss_tools
from .reporter import safe_slug, write_reports
from .scanner import run_audit

MAX_JSON_BODY = 128 * 1024
ALLOWED_HOSTS = {"127.0.0.1", "localhost", "[::1]"}
REPORT_NAME_RE = re.compile(r"^[a-zA-Z0-9._-]+\.(?:html|json|md)$")
STEM_RE = re.compile(r"^[a-zA-Z0-9._-]+$")

INDEX_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SentinelAudit — Local Defensive Cybersecurity &amp; AI Workbench</title>
<meta name="description" content="Local-first defensive cybersecurity, QA, accessibility, performance, and open-weight AI audit workbench.">
<style>
  :root {
    color-scheme: dark;
    --bg:#070b11; --sidebar:#0c121b; --panel:#101722; --card:#151f2d; --card2:#1a2636;
    --border:#223044; --text:#e6edf5; --muted:#91a2b8; --accent:#2dd4bf; --accent2:#38bdf8;
    --ok:#34d399; --warn:#f5c542; --err:#fb7185; --high:#fb923c;
  }
  * { box-sizing:border-box; }
  html, body { margin:0; padding:0; background:var(--bg); color:var(--text); font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif; min-height:100vh; overflow-x:hidden; }
  .shell { display:grid; grid-template-columns:250px minmax(0, 1fr); min-height:100vh; }
  aside { background:var(--sidebar); border-right:1px solid var(--border); padding:20px 14px; display:flex; flex-direction:column; gap:18px; position:sticky; top:0; height:100vh; }
  .brand { display:flex; align-items:center; gap:10px; padding:4px 4px; }
  .logo { width:34px; height:34px; border-radius:9px; background:linear-gradient(135deg,#0f766e,#0284c7); display:flex; align-items:center; justify-content:center; font-weight:900; font-size:0.95rem; color:#ecfeff; flex-shrink:0; }
  .brand-name { font-weight:800; font-size:1.05rem; letter-spacing:-0.02em; }
  .brand-sub { font-size:0.62rem; color:var(--accent); font-weight:700; letter-spacing:0.06em; white-space:nowrap; }
  nav { display:flex; flex-direction:column; gap:4px; }
  .nav-btn { display:flex; align-items:center; gap:10px; width:100%; text-align:left; background:transparent; color:var(--muted); border:1px solid transparent; border-radius:9px; padding:10px 12px; font-size:0.9rem; font-weight:600; cursor:pointer; margin:0; }
  .nav-btn:hover { background:var(--card); color:var(--text); }
  .nav-btn.active { background:#11292d; color:var(--accent); border-color:#1f4d4f; }
  .sys-card { margin-top:auto; background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:12px; font-size:0.78rem; color:var(--muted); display:flex; flex-direction:column; gap:6px; }
  .sys-row { display:flex; justify-content:space-between; align-items:center; gap:6px; }
  .dot { width:8px; height:8px; border-radius:50%; background:var(--muted); display:inline-block; margin-right:6px; }
  .dot.ok { background:var(--ok); box-shadow:0 0 8px #34d39988; }
  main { padding:24px 28px 64px; max-width:1180px; width:100%; min-width:0; }
  .top-bar { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:10px; margin-bottom:20px; }
  h1 { margin:0; font-size:1.48rem; letter-spacing:-0.02em; }
  h2 { margin:0 0 10px; font-size:1.05rem; }
  h3 { margin:0 0 6px; font-size:0.94rem; }
  .muted { color:var(--muted); font-size:0.86rem; margin:2px 0 0; }
  .panel { background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:18px 20px; margin-bottom:16px; min-width:0; max-width:100%; overflow:hidden; }
  .tab { display:none; min-width:0; }
  .tab.active { display:block; }
  label { display:block; font-size:0.72rem; color:var(--muted); margin:10px 0 4px; font-weight:700; letter-spacing:0.06em; text-transform:uppercase; }
  input[type=text], input[type=number], select, textarea { width:100%; background:var(--card); color:var(--text); border:1px solid var(--border); border-radius:9px; padding:9px 11px; font-size:0.9rem; font-family:inherit; }
  textarea { resize:vertical; min-height:70px; }
  input:focus, select:focus, textarea:focus { outline:none; border-color:var(--accent); }
  .grid2 { display:grid; grid-template-columns:repeat(auto-fit,minmax(240px,1fr)); gap:12px; align-items:end; }
  .grid4 { display:grid; grid-template-columns:repeat(auto-fit,minmax(145px,1fr)); gap:10px; align-items:end; }
  .checks { display:flex; flex-wrap:wrap; gap:14px; margin-top:12px; font-size:0.84rem; }
  .chk { display:inline-flex; align-items:center; gap:6px; cursor:pointer; color:var(--text); text-transform:none; letter-spacing:0; margin:0; font-weight:500; font-size:0.85rem; }
  .btns { display:flex; flex-wrap:wrap; gap:8px; margin-top:14px; align-items:center; }
  button { background:linear-gradient(135deg,var(--accent),var(--accent2)); color:#04131a; border:0; border-radius:9px; padding:9px 16px; font-weight:800; cursor:pointer; font-size:0.88rem; }
  button.secondary { background:var(--card2); color:var(--text); border:1px solid var(--border); font-weight:600; }
  button.chip { background:var(--card); color:var(--muted); border:1px solid var(--border); border-radius:999px; padding:5px 11px; font-size:0.77rem; font-weight:600; }
  button.chip:hover, button.chip.active { color:var(--accent); border-color:var(--accent); background:#0f282a; }
  button.danger { background:#351620; color:#fda4af; border:1px solid #6b2434; padding:5px 10px; font-size:0.76rem; }
  button.small { padding:5px 10px; font-size:0.78rem; }
  button:disabled { opacity:0.5; cursor:wait; }
  .status { margin-top:10px; font-size:0.88rem; min-height:20px; }
  .ok { color:var(--ok); } .warn { color:var(--warn); } .err { color:var(--err); } .high { color:var(--high); }
  .stat { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:12px 14px; }
  .stat .lbl { font-size:0.68rem; color:var(--muted); text-transform:uppercase; letter-spacing:0.08em; font-weight:700; }
  .stat .val { font-size:1.55rem; font-weight:800; margin-top:2px; }
  .pill { display:inline-block; padding:2px 8px; border-radius:999px; font-size:0.68rem; font-weight:800; border:1px solid var(--border); letter-spacing:0.04em; background:var(--card2); color:var(--muted); }
  .pill.critical { color:#fda4af; border-color:#7f1d1d; background:#3b0f18; }
  .pill.high { color:#fdba74; border-color:#7c2d12; background:#36180a; }
  .pill.medium { color:#fde047; border-color:#713f12; background:#2c1e07; }
  .pill.low { color:#7dd3fc; border-color:#075985; background:#0b2333; }
  .pill.info { color:#cbd5e1; }
  .pill.ready { color:#6ee7b7; border-color:#065f46; background:#06281f; }
  .table-wrap { overflow-x:auto; max-width:100%; -webkit-overflow-scrolling:touch; }
  table { width:100%; border-collapse:collapse; font-size:0.84rem; }
  th, td { text-align:left; padding:9px 8px; border-bottom:1px solid var(--border); vertical-align:middle; }
  th { color:var(--muted); font-size:0.71rem; text-transform:uppercase; letter-spacing:0.05em; white-space:nowrap; }
  td.nowrap { white-space:nowrap; }
  td.target-cell { max-width:260px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  a { color:var(--accent2); text-decoration:none; }
  a:hover { text-decoration:underline; }
  .finding { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:12px 14px; margin-bottom:9px; min-width:0; overflow-wrap:anywhere; }
  .finding-head { display:flex; flex-wrap:wrap; align-items:center; gap:7px; margin-bottom:5px; }
  .finding p { margin:4px 0; font-size:0.87rem; color:#d2dceb; overflow-wrap:anywhere; }
  .meta { font-size:0.78rem; color:var(--muted); overflow-wrap:anywhere; word-break:break-word; }
  .fix-box { margin-top:7px; background:#0b241d; border:1px solid #1b4d3e; border-radius:8px; padding:8px 10px; font-size:0.83rem; color:#b7f5dc; overflow-wrap:anywhere; word-break:break-word; }
  .patch-out { margin-top:8px; background:#0b111a; border:1px solid #244059; border-radius:8px; padding:10px; font-size:0.82rem; overflow-wrap:anywhere; }
  pre { background:#060a0f; border:1px solid var(--border); border-radius:8px; padding:10px; overflow-x:auto; font-size:0.79rem; margin:6px 0 0; color:#d9f99d; white-space:pre-wrap; word-break:break-word; }
  code { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:0.84em; background:#0a1017; padding:1px 5px; border-radius:4px; }
  .chat-log { max-height:420px; overflow-y:auto; display:flex; flex-direction:column; gap:10px; margin-bottom:12px; padding-right:4px; }
  .msg { padding:10px 13px; border-radius:10px; font-size:0.88rem; word-break:break-word; max-width:92%; line-height:1.5; }
  .msg.user { align-self:flex-end; background:#0f2d3a; border:1px solid #1e5670; color:#e0f2fe; white-space:pre-wrap; }
  .msg.assistant { align-self:flex-start; background:var(--card); border:1px solid var(--border); }
  .msg .m-meta { font-size:0.7rem; color:var(--muted); margin-top:6px; }
  .mobile-status { display:none; font-size:0.74rem; color:var(--muted); gap:10px; flex-wrap:wrap; padding:2px 2px; }
  .hidden { display:none !important; }
  .progress { height:4px; background:var(--card2); border-radius:999px; overflow:hidden; margin-top:8px; }
  .progress > div { height:100%; width:40%; background:linear-gradient(90deg,var(--accent),var(--accent2)); animation:slide 1.1s infinite ease-in-out; }
  @keyframes slide { 0%{transform:translateX(-100%)} 100%{transform:translateX(260%)} }
  ul.clean { margin:5px 0 0 18px; padding:0; }
  ul.clean li { margin-bottom:4px; font-size:0.86rem; overflow-wrap:anywhere; }
  @media (max-width:860px) {
    .shell { grid-template-columns:1fr; }
    aside { position:static; height:auto; border-right:0; border-bottom:1px solid var(--border); padding:12px 14px; gap:10px; }
    nav { flex-direction:row; flex-wrap:wrap; }
    .nav-btn { width:auto; padding:7px 11px; font-size:0.82rem; }
    .sys-card { display:none; }
    .mobile-status { display:flex; }
    main { padding:16px 12px 48px; }
  }
</style>
</head>
<body>
<div class="shell">
  <aside>
    <div class="brand">
      <div class="logo">SA</div>
      <div>
        <div class="brand-name">SentinelAudit</div>
        <div class="brand-sub">LOCALHOST &middot; DEFENSIVE AI</div>
      </div>
    </div>
    <nav>
      <button class="nav-btn active" data-tab="audit">Audit Workbench</button>
      <button class="nav-btn" data-tab="reports">Reports &amp; Diff</button>
      <button class="nav-btn" data-tab="chat">AI Assistant</button>
      <button class="nav-btn" data-tab="models">Models &amp; Tools</button>
    </nav>
    <div class="mobile-status" id="mobileStatus">Ollama: probing &middot; OSS: 0</div>
    <div class="sys-card">
      <div class="sys-row"><span><span id="dotOllama" class="dot"></span>Ollama</span><strong id="lblOllama">probing</strong></div>
      <div class="sys-row"><span><span id="dotCloud" class="dot"></span>Free Cloud</span><strong id="lblCloud">0</strong></div>
      <div class="sys-row"><span><span id="dotTools" class="dot"></span>OSS Tools</span><strong id="lblTools">0</strong></div>
      <div class="sys-row"><span>Cache</span><span>disk + mem</span></div>
    </div>
  </aside>

  <main>
    <!-- AUDIT TAB -->
    <section id="tab-audit" class="tab active">
      <div class="top-bar">
        <div>
          <h1>Defensive Audit Workbench</h1>
          <p class="muted">Passive HTTP/TLS posture, QA/link/anchor/glitch scan, offline code &amp; OSS SAST/SCA, performance &amp; loopback bench.</p>
        </div>
        <div class="btns" style="margin:0">
          <button type="button" class="chip" id="presetSelfRepo">Preset: This Repo</button>
          <button type="button" class="chip" id="presetSelfUrl">Preset: This App :port</button>
        </div>
      </div>

      <div class="panel">
        <form id="scanForm">
          <div class="grid2">
            <div>
              <label for="url">Target URL (optional if auditing code)</label>
              <input id="url" type="text" placeholder="https://example.com or http://127.0.0.1:3000">
            </div>
            <div>
              <label for="codeDir">Local Code Directory (scanned offline)</label>
              <input id="codeDir" type="text" placeholder="C:\path\to\project">
            </div>
          </div>
          <div class="grid4">
            <div>
              <label for="maxPages">Max Pages (1–50)</label>
              <input id="maxPages" type="number" min="1" max="50" value="8">
            </div>
            <div>
              <label for="maxAssets">Max Assets (0–50)</label>
              <input id="maxAssets" type="number" min="0" max="50" value="25">
            </div>
            <div>
              <label for="benchReq">Bench Req (loopback)</label>
              <input id="benchReq" type="number" min="1" max="200" value="40">
            </div>
            <div>
              <label for="benchConc">Concurrency (1–20)</label>
              <input id="benchConc" type="number" min="1" max="20" value="5">
            </div>
          </div>
          <div class="grid2">
            <div>
              <label for="aiProvider">AI Backend (open-weight / free failover)</label>
              <select id="aiProvider">
                <option value="auto">auto (best local / free failover)</option>
                <option value="ollama">ollama (local open weights)</option>
                <option value="openrouter">openrouter (:free router)</option>
                <option value="groq">groq (fast free tier)</option>
                <option value="gemini">gemini (AI Studio free tier)</option>
                <option value="huggingface">huggingface (router API)</option>
                <option value="openai_compat">openai_compat (LM Studio / llama.cpp)</option>
                <option value="offline">offline (OWASP rules)</option>
              </select>
            </div>
            <div>
              <label for="aiModel">Model Override (optional)</label>
              <input id="aiModel" type="text" list="ollamaModelList" placeholder="auto-picks best local model">
              <datalist id="ollamaModelList"></datalist>
            </div>
          </div>
          <div class="checks">
            <label class="chk"><input type="checkbox" id="useOssTools" checked> Run installed OSS tools (Bandit / Gitleaks / pip-audit)</label>
            <label class="chk"><input type="checkbox" id="useBrowser"> Playwright browser check</label>
            <label class="chk"><input type="checkbox" id="runBench"> Loopback load benchmark</label>
            <label class="chk"><input type="checkbox" id="respectRobots" checked> Respect robots.txt</label>
            <label class="chk"><input type="checkbox" id="useAi" checked> AI summary (compact &amp; cached)</label>
          </div>
          <div class="btns">
            <button id="submitBtn" type="submit">Start Defensive Audit</button>
            <button id="clearBtn" type="button" class="secondary">Clear</button>
          </div>
          <div id="scanBar" class="progress hidden"><div></div></div>
          <div id="status" class="status"></div>
        </form>
      </div>

      <div id="liveResult" class="panel hidden">
        <div class="top-bar" style="margin-bottom:10px">
          <h2 id="liveTitle" style="margin:0">Latest Audit</h2>
          <div class="btns" style="margin:0">
            <button type="button" class="secondary small" id="liveOpenViewer">Inspect Findings &amp; Fix</button>
            <button type="button" class="secondary small" id="liveAskAi">Ask AI About This</button>
          </div>
        </div>
        <div id="liveScores" class="grid4"></div>
        <p id="liveAiMeta" class="muted" style="margin-top:10px"></p>
        <p id="liveAiText" style="margin:6px 0 8px;font-size:0.92rem"></p>
        <div id="liveLists"></div>
      </div>
    </section>

    <!-- REPORTS & DIFF TAB -->
    <section id="tab-reports" class="tab">
      <div class="top-bar">
        <div>
          <h1>Reports &amp; Regression Diff</h1>
          <p class="muted">Inspect findings interactively, trigger per-finding AI fixes, export files, or diff two runs.</p>
        </div>
        <input id="repSearch" type="text" aria-label="Filter saved reports by target" placeholder="Filter by target..." style="max-width:240px">
      </div>

      <div class="panel">
        <div class="table-wrap">
          <table>
            <thead><tr><th>Target</th><th>Score</th><th>C / H / M / L</th><th>Generated</th><th>Actions</th></tr></thead>
            <tbody id="reportsBody"><tr><td colspan="5" class="muted">Loading...</td></tr></tbody>
          </table>
        </div>
      </div>

      <div id="viewerPanel" class="panel hidden">
        <div class="top-bar" style="margin-bottom:10px">
          <div>
            <h2 id="viewerTitle" style="margin:0">Report Viewer</h2>
            <p id="viewerMeta" class="muted"></p>
          </div>
          <div class="btns" style="margin:0">
            <button type="button" class="secondary small" id="viewerAskAi">Open in AI Assistant</button>
            <button type="button" class="secondary small" id="viewerClose">Close</button>
          </div>
        </div>
        <div class="grid2" style="margin-bottom:12px">
          <select id="vSev" aria-label="Filter findings by severity"><option value="">All severities</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option><option value="info">Info</option></select>
          <select id="vCat" aria-label="Filter findings by category"><option value="">All categories</option><option value="security">Security</option><option value="qa">QA</option><option value="performance">Performance</option><option value="code">Code</option><option value="browser">Browser</option></select>
        </div>
        <div id="viewerFindings"></div>
      </div>

      <div class="panel">
        <h2>Compare Two Saved Runs</h2>
        <div class="grid2">
          <div><label for="baseReport">Baseline JSON</label><select id="baseReport"></select></div>
          <div><label for="currReport">Current JSON</label><select id="currReport"></select></div>
        </div>
        <div class="btns"><button id="diffBtn" type="button">Compare Reports</button></div>
        <div id="diffOut" style="margin-top:12px"></div>
      </div>
    </section>

    <!-- AI ASSISTANT TAB -->
    <section id="tab-chat" class="tab">
      <div class="top-bar">
        <div>
          <h1>Defensive AI Assistant</h1>
          <p class="muted">Ask remediation, CSP, OWASP, or performance questions grounded in any saved audit report.</p>
        </div>
        <select id="chatReportSel" aria-label="Select saved report context for AI Assistant" style="max-width:340px"><option value="">No report selected (general guidance)</option></select>
      </div>

      <div class="panel">
        <div class="btns" style="margin:0 0 12px">
          <button type="button" class="chip qp">Top 3 fixes for a 15-minute sprint</button>
          <button type="button" class="chip qp">Draft hardened Nginx &amp; Vercel headers for this report</button>
          <button type="button" class="chip qp">Explain the OWASP/CWE risks in plain English</button>
          <button type="button" class="chip qp">What are the best performance quick wins?</button>
        </div>
        <div id="chatLog" class="chat-log"></div>
        <form id="chatForm">
          <textarea id="chatInput" aria-label="Ask a defensive security question" placeholder="Ask a defensive security, bug-fix, or performance question..."></textarea>
          <div class="btns">
            <button id="chatSendBtn" type="submit">Send</button>
            <button id="chatClearBtn" type="button" class="secondary">Clear Chat</button>
            <span id="chatStatus" class="muted"></span>
          </div>
        </form>
      </div>
    </section>

    <!-- MODELS & TOOLS TAB -->
    <section id="tab-models" class="tab">
      <div class="top-bar">
        <div>
          <h1>Open-Source Models &amp; Security Tools</h1>
          <p class="muted">Local Ollama weights, free-tier APIs, Modelfile blueprints, and detected offline SAST/SCA tools.</p>
        </div>
        <div class="btns" style="margin:0">
          <button id="discoverBtn" type="button">Discover Live :free Models</button>
          <button id="refreshToolsBtn" type="button" class="secondary">Refresh Local Probe</button>
        </div>
      </div>

      <div class="panel">
        <h2>Provider Readiness &amp; Local Ollama Models</h2>
        <div id="providerCards" class="grid4" style="margin-bottom:12px"></div>
        <h3>Pulled Ollama Models (click to pre-fill Audit form)</h3>
        <div id="ollamaChips" class="btns" style="margin-top:6px"></div>
      </div>

      <div id="liveDiscPanel" class="panel hidden">
        <h2>Live Discovered Free Cloud Models</h2>
        <p class="muted" id="liveDiscMeta"></p>
        <div id="liveDiscChips" class="btns" style="margin-top:8px"></div>
      </div>

      <div class="panel">
        <h2>Detected Defensive Open-Source Security Tools</h2>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Tool</th><th>Status</th><th>Type</th><th>Purpose / Install</th></tr></thead>
            <tbody id="toolsBody"><tr><td colspan="4" class="muted">Loading...</td></tr></tbody>
          </table>
        </div>
      </div>

      <div class="panel">
        <h2>Curated Open-Weight &amp; Free Defensive Models</h2>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Model</th><th>ID / Source</th><th>Focus</th><th>Memory / Tier</th></tr></thead>
            <tbody id="modelsBody"><tr><td colspan="4" class="muted">Loading...</td></tr></tbody>
          </table>
        </div>
      </div>

      <div class="panel">
        <h2>Ollama Modelfile Blueprints</h2>
        <div id="modelfileChips" class="btns" style="margin:0 0 10px"></div>
        <pre id="modelfilePre">Click a blueprint above to inspect the defensive Modelfile snippet.</pre>
        <div class="btns"><button type="button" class="secondary small" id="copyMfBtn">Copy Modelfile</button><span id="mfNote" class="muted"></span></div>
      </div>
    </section>
  </main>
</div>

<script>
  const state = {
    summaries: [],
    currentReportJson: '',
    currentReportObj: null,
    chatHistory: [],
    repoPath: __REPO_PATH_JSON__,
  };

  function scoreCls(s) { return s >= 85 ? 'ok' : (s >= 65 ? 'warn' : 'err'); }

  function switchTab(tab) {
    document.querySelectorAll('.nav-btn').forEach(b => b.classList.toggle('active', b.dataset.tab === tab));
    document.querySelectorAll('.tab').forEach(p => p.classList.toggle('active', p.id === 'tab-' + tab));
  }
  document.querySelectorAll('.nav-btn').forEach(b => b.addEventListener('click', () => switchTab(b.dataset.tab)));

  document.getElementById('presetSelfRepo').addEventListener('click', () => {
    document.getElementById('url').value = '';
    document.getElementById('codeDir').value = state.repoPath;
  });
  document.getElementById('presetSelfUrl').addEventListener('click', () => {
    document.getElementById('url').value = location.origin + '/';
    document.getElementById('codeDir').value = '';
  });
  document.getElementById('clearBtn').addEventListener('click', () => {
    document.getElementById('url').value = '';
    document.getElementById('codeDir').value = '';
    document.getElementById('status').textContent = '';
  });

  function renderScoresGrid(container, r) {
    container.innerHTML = '';
    const add = (lbl, val, cls) => {
      const d = document.createElement('div'); d.className = 'stat';
      const l = document.createElement('div'); l.className = 'lbl'; l.textContent = lbl;
      const v = document.createElement('div'); v.className = 'val ' + (cls || ''); v.textContent = val;
      d.append(l, v); container.appendChild(d);
    };
    add('OVERALL', r.overall_score + '/100', scoreCls(r.overall_score));
    for (const [k, v] of Object.entries(r.scores || {})) {
      add(k.toUpperCase(), v + '/100', scoreCls(v));
    }
    const sc = r.severity_counts || {};
    add('C / H / M / L', (sc.critical || 0) + '/' + (sc.high || 0) + '/' + (sc.medium || 0) + '/' + (sc.low || 0), '');
  }

  function appendListSection(parent, heading, items) {
    if (!items || !items.length) return;
    const h = document.createElement('h3'); h.style.marginTop = '10px'; h.textContent = heading;
    const ul = document.createElement('ul'); ul.className = 'clean';
    items.slice(0, 6).forEach(x => { const li = document.createElement('li'); li.textContent = String(x); ul.appendChild(li); });
    parent.append(h, ul);
  }

  function renderViewerFindings() {
    const wrap = document.getElementById('viewerFindings');
    wrap.innerHTML = '';
    const r = state.currentReportObj;
    if (!r) return;
    const sf = document.getElementById('vSev').value;
    const cf = document.getElementById('vCat').value;
    const items = (r.findings || []).filter(f => (!sf || f.severity === sf) && (!cf || f.category === cf));
    if (!items.length) {
      const p = document.createElement('p'); p.className = 'muted'; p.textContent = 'No findings match the current filter.';
      wrap.appendChild(p); return;
    }
    for (const f of items) {
      const art = document.createElement('article'); art.className = 'finding';
      const head = document.createElement('div'); head.className = 'finding-head';
      const sevP = document.createElement('span'); sevP.className = 'pill ' + f.severity; sevP.textContent = f.severity.toUpperCase();
      const catP = document.createElement('span'); catP.className = 'pill'; catP.textContent = f.category;
      const t = document.createElement('strong'); t.textContent = f.title;
      head.append(sevP, catP);
      if (f.reference) { const rp = document.createElement('span'); rp.className = 'pill'; rp.textContent = f.reference; head.appendChild(rp); }
      head.appendChild(t);
      const meta = document.createElement('div'); meta.className = 'meta'; meta.textContent = 'Location: ' + f.location + ' · Rule: ' + f.id;
      const desc = document.createElement('p'); desc.textContent = f.description;
      art.append(head, meta, desc);
      if (f.evidence) { const ev = document.createElement('div'); ev.className = 'meta'; ev.textContent = 'Evidence: ' + f.evidence; art.appendChild(ev); }
      const fix = document.createElement('div'); fix.className = 'fix-box'; fix.textContent = 'Fix: ' + f.remediation;
      art.appendChild(fix);

      const actRow = document.createElement('div'); actRow.className = 'btns'; actRow.style.marginTop = '8px';
      const aiBtn = document.createElement('button'); aiBtn.type = 'button'; aiBtn.className = 'secondary small'; aiBtn.textContent = 'Fix with AI';
      const patchDiv = document.createElement('div'); patchDiv.className = 'patch-out hidden';
      aiBtn.addEventListener('click', async () => {
        aiBtn.disabled = true; aiBtn.textContent = 'Generating fix...';
        try {
          const res = await fetch('/api/remediate', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              finding: f,
              ai_provider: document.getElementById('aiProvider').value,
              ai_model: document.getElementById('aiModel').value.trim() || null,
            }),
          });
          const p = await res.json();
          patchDiv.innerHTML = ''; patchDiv.classList.remove('hidden');
          const m = document.createElement('div'); m.className = 'meta';
          m.textContent = 'Provider: ' + p.provider + (p.cached ? ' (cached)' : '') + (p.latency_ms ? ' · ' + p.latency_ms + 'ms' : '');
          const ex = document.createElement('p'); ex.style.margin = '4px 0'; ex.textContent = p.explanation || '';
          const pre = document.createElement('pre'); pre.textContent = p.snippet || '';
          const ver = document.createElement('div'); ver.className = 'meta'; ver.style.marginTop = '6px'; ver.textContent = 'Verify: ' + (p.verify || '');
          patchDiv.append(m, ex, pre, ver);
        } finally {
          aiBtn.disabled = false; aiBtn.textContent = 'Fix with AI';
        }
      });
      actRow.appendChild(aiBtn);
      art.append(actRow, patchDiv);
      wrap.appendChild(art);
    }
  }
  document.getElementById('vSev').addEventListener('change', renderViewerFindings);
  document.getElementById('vCat').addEventListener('change', renderViewerFindings);
  document.getElementById('viewerClose').addEventListener('click', () => document.getElementById('viewerPanel').classList.add('hidden'));
  document.getElementById('viewerAskAi').addEventListener('click', () => {
    if (state.currentReportJson) document.getElementById('chatReportSel').value = state.currentReportJson;
    switchTab('chat');
  });

  async function openReportViewer(jsonName) {
    const res = await fetch('/api/reports/' + encodeURIComponent(jsonName));
    if (!res.ok) return;
    const obj = await res.json();
    state.currentReportJson = jsonName;
    state.currentReportObj = obj;
    document.getElementById('viewerTitle').textContent = obj.target || jsonName;
    document.getElementById('viewerMeta').textContent = 'Overall ' + obj.overall_score + '/100 · ' + (obj.generated_at || '') + ' · ' + (obj.findings || []).length + ' finding(s)';
    document.getElementById('viewerPanel').classList.remove('hidden');
    renderViewerFindings();
    switchTab('reports');
  }

  function renderReportsTable() {
    const q = (document.getElementById('repSearch').value || '').toLowerCase();
    const tbody = document.getElementById('reportsBody');
    tbody.innerHTML = '';
    const rows = state.summaries.filter(s => !q || (s.target || '').toLowerCase().includes(q) || s.json_report.toLowerCase().includes(q));
    if (!rows.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="muted">No matching saved reports.</td></tr>'; return;
    }
    for (const s of rows) {
      const tr = document.createElement('tr');
      const t1 = document.createElement('td'); t1.className = 'target-cell'; t1.textContent = s.target || s.json_report; t1.title = s.target || s.json_report;
      const t2 = document.createElement('td'); t2.className = 'nowrap ' + scoreCls(s.overall_score); t2.style.fontWeight = '800'; t2.textContent = s.overall_score + '/100';
      const c = s.severity_counts || {};
      const t3 = document.createElement('td'); t3.className = 'nowrap'; t3.textContent = (c.critical || 0) + ' / ' + (c.high || 0) + ' / ' + (c.medium || 0) + ' / ' + (c.low || 0);
      const t4 = document.createElement('td'); t4.className = 'muted nowrap'; t4.textContent = (s.generated_at || '').replace('T', ' ').replace('+00:00', 'Z');
      const t5 = document.createElement('td'); t5.className = 'nowrap';
      const rowBtns = document.createElement('div'); rowBtns.style.display = 'inline-flex'; rowBtns.style.flexWrap = 'nowrap'; rowBtns.style.gap = '6px'; rowBtns.style.alignItems = 'center';
      const inspect = document.createElement('button'); inspect.type = 'button'; inspect.className = 'secondary small'; inspect.textContent = 'Inspect';
      inspect.addEventListener('click', () => openReportViewer(s.json_report));
      rowBtns.appendChild(inspect);
      for (const [lbl, fname] of [['HTML', s.html_report], ['MD', s.md_report], ['JSON', s.json_report]]) {
        if (!fname) continue;
        const a = document.createElement('a'); a.href = '/reports/' + encodeURIComponent(fname); a.target = '_blank'; a.rel = 'noopener noreferrer'; a.textContent = lbl; a.style.fontSize = '0.78rem';
        rowBtns.appendChild(a);
      }
      const del = document.createElement('button'); del.type = 'button'; del.className = 'danger'; del.textContent = 'Del';
      del.addEventListener('click', async () => {
        const stem = s.json_report.replace(/\.json$/, '');
        await fetch('/api/reports/' + encodeURIComponent(stem), { method: 'DELETE' });
        await loadReports();
      });
      rowBtns.appendChild(del);
      t5.appendChild(rowBtns);
      tr.append(t1, t2, t3, t4, t5);
      tbody.appendChild(tr);
    }
  }
  document.getElementById('repSearch').addEventListener('input', renderReportsTable);

  async function loadReports() {
    const res = await fetch('/api/reports');
    const data = await res.json();
    state.summaries = data.summaries || [];
    const baseSel = document.getElementById('baseReport');
    const currSel = document.getElementById('currReport');
    const chatSel = document.getElementById('chatReportSel');
    const prevChat = chatSel.value;
    baseSel.innerHTML = ''; currSel.innerHTML = '';
    chatSel.innerHTML = '<option value="">No report selected (general guidance)</option>';
    state.summaries.forEach((s, idx) => {
      const o1 = document.createElement('option'); o1.value = s.json_report; o1.textContent = s.json_report + ' (' + s.overall_score + ')';
      baseSel.appendChild(o1); currSel.appendChild(o1.cloneNode(true));
      const oc = document.createElement('option'); oc.value = s.json_report; oc.textContent = (s.target || s.json_report) + ' [' + s.overall_score + '/100]';
      chatSel.appendChild(oc);
      if (state.summaries.length >= 2 && idx === 1) baseSel.value = s.json_report;
      if (idx === 0) currSel.value = s.json_report;
    });
    if (prevChat) chatSel.value = prevChat;
    else if (state.summaries[0]) chatSel.value = state.summaries[0].json_report;
    renderReportsTable();
  }

  document.getElementById('diffBtn').addEventListener('click', async () => {
    const b = document.getElementById('baseReport').value;
    const c = document.getElementById('currReport').value;
    const out = document.getElementById('diffOut'); out.innerHTML = '';
    if (!b || !c) return;
    const res = await fetch('/api/diff', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ baseline: b, current: c }) });
    const d = await res.json();
    const box = document.createElement('div'); box.className = 'finding';
    if (!res.ok) { box.className += ' err'; box.textContent = d.error || 'Diff failed.'; out.appendChild(box); return; }
    const sign = d.overall_delta > 0 ? '+' : '';
    const head = document.createElement('div'); head.style.fontWeight = '800';
    head.textContent = 'Overall: ' + d.overall_old + ' → ' + d.overall_new + ' (' + sign + d.overall_delta + ')  |  +' + d.added_count + ' new · -' + d.fixed_count + ' fixed · ' + d.unchanged_count + ' unchanged';
    box.appendChild(head);
    appendListSection(box, 'New Regressions', (d.added || []).map(f => '[' + (f.severity || '').toUpperCase() + '] ' + f.title + ' (' + f.location + ')'));
    appendListSection(box, 'Fixed Issues', (d.fixed || []).map(f => '[' + (f.severity || '').toUpperCase() + '] ' + f.title + ' (' + f.location + ')'));
    out.appendChild(box);
  });

  document.getElementById('scanForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const status = document.getElementById('status');
    const bar = document.getElementById('scanBar');
    const btn = document.getElementById('submitBtn');
    status.className = 'status'; status.textContent = 'Running defensive audit (analyzing target + OSS tools + AI)...';
    bar.classList.remove('hidden'); btn.disabled = true;
    try {
      const body = {
        url: document.getElementById('url').value.trim() || null,
        code_dir: document.getElementById('codeDir').value.trim() || null,
        max_pages: parseInt(document.getElementById('maxPages').value || '8', 10),
        max_assets: parseInt(document.getElementById('maxAssets').value || '25', 10),
        run_bench: document.getElementById('runBench').checked,
        bench_requests: parseInt(document.getElementById('benchReq').value || '40', 10),
        bench_concurrency: parseInt(document.getElementById('benchConc').value || '5', 10),
        use_oss_tools: document.getElementById('useOssTools').checked,
        use_browser: document.getElementById('useBrowser').checked,
        respect_robots: document.getElementById('respectRobots').checked,
        use_ai: document.getElementById('useAi').checked,
        ai_provider: document.getElementById('aiProvider').value,
        ai_model: document.getElementById('aiModel').value.trim() || null,
      };
      const res = await fetch('/api/scan', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
      const data = await res.json();
      if (!res.ok) { status.className = 'status err'; status.textContent = data.error || 'Audit failed.'; return; }
      status.className = 'status ok';
      status.textContent = 'Audit complete — ' + data.overall_score + '/100 saved as ' + data.json_report;
      const repRes = await fetch('/api/reports/' + encodeURIComponent(data.json_report));
      const rep = await repRes.json();
      state.currentReportJson = data.json_report;
      state.currentReportObj = rep;
      document.getElementById('liveResult').classList.remove('hidden');
      document.getElementById('liveTitle').textContent = 'Result — ' + rep.target;
      renderScoresGrid(document.getElementById('liveScores'), rep);
      const ai = rep.ai_summary || {};
      document.getElementById('liveAiMeta').textContent = 'Analyst: ' + (ai.provider || 'offline') + (ai.cached ? ' · cache hit' : '') + (ai.latency_ms ? ' · ' + ai.latency_ms + 'ms' : '');
      document.getElementById('liveAiText').textContent = ai.executive_summary || '';
      const lists = document.getElementById('liveLists'); lists.innerHTML = '';
      appendListSection(lists, 'Top Priorities', ai.top_priorities);
      appendListSection(lists, 'Quick Wins', ai.quick_wins);
      appendListSection(lists, 'OWASP / Standards Mapped', ai.standards_mapped);
      await loadReports();
    } catch (err) {
      status.className = 'status err'; status.textContent = String(err);
    } finally {
      bar.classList.add('hidden'); btn.disabled = false;
    }
  });
  document.getElementById('liveOpenViewer').addEventListener('click', () => { if (state.currentReportJson) openReportViewer(state.currentReportJson); });
  document.getElementById('liveAskAi').addEventListener('click', () => {
    if (state.currentReportJson) document.getElementById('chatReportSel').value = state.currentReportJson;
    switchTab('chat');
  });

  function appendFormattedText(container, text) {
    const parts = String(text || '').split(/```/);
    parts.forEach((seg, idx) => {
      if (idx % 2 === 1) {
        const cleaned = seg.replace(/^[a-zA-Z0-9_+-]*\n/, '');
        const pre = document.createElement('pre'); pre.textContent = cleaned.trim();
        container.appendChild(pre);
      } else {
        const lines = seg.split('\n');
        lines.forEach((line, li) => {
          const boldParts = line.split(/(\*\*[^*]+\*\*)/g);
          for (const bp of boldParts) {
            if (bp.startsWith('**') && bp.endsWith('**') && bp.length > 4) {
              const st = document.createElement('strong'); st.textContent = bp.slice(2, -2);
              container.appendChild(st);
            } else if (bp) {
              container.appendChild(document.createTextNode(bp));
            }
          }
          if (li < lines.length - 1) container.appendChild(document.createElement('br'));
        });
      }
    });
  }

  function pushChat(role, text, meta) {
    const log = document.getElementById('chatLog');
    const div = document.createElement('div'); div.className = 'msg ' + role;
    if (role === 'assistant') appendFormattedText(div, text);
    else div.textContent = text;
    if (meta) { const m = document.createElement('div'); m.className = 'm-meta'; m.textContent = meta; div.appendChild(m); }
    log.appendChild(div); log.scrollTop = log.scrollHeight;
  }
  pushChat('assistant', 'Ready. Pick a saved report above and ask about fixes, CSP/headers, OWASP risks, or performance tuning.', 'SentinelAudit Defensive Assistant');

  document.querySelectorAll('.qp').forEach(btn => btn.addEventListener('click', () => {
    document.getElementById('chatInput').value = btn.textContent;
    document.getElementById('chatForm').dispatchEvent(new Event('submit'));
  }));
  document.getElementById('chatClearBtn').addEventListener('click', () => {
    state.chatHistory = []; document.getElementById('chatLog').innerHTML = '';
  });
  document.getElementById('chatForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const inp = document.getElementById('chatInput');
    const q = inp.value.trim(); if (!q) return;
    inp.value = '';
    pushChat('user', q);
    const st = document.getElementById('chatStatus'); const sendBtn = document.getElementById('chatSendBtn');
    st.textContent = 'Thinking...'; sendBtn.disabled = true;
    try {
      const res = await fetch('/api/chat', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          report_json: document.getElementById('chatReportSel').value || null,
          question: q,
          history: state.chatHistory.slice(-6),
          ai_provider: document.getElementById('aiProvider').value,
          ai_model: document.getElementById('aiModel').value.trim() || null,
        }),
      });
      const data = await res.json();
      if (!res.ok) { pushChat('assistant', 'Error: ' + (data.error || 'failed')); return; }
      state.chatHistory.push({ role: 'user', content: q }, { role: 'assistant', content: data.answer });
      pushChat('assistant', data.answer, (data.provider || 'offline') + (data.latency_ms ? ' · ' + data.latency_ms + 'ms' : ''));
    } finally {
      st.textContent = ''; sendBtn.disabled = false;
    }
  });

  async function loadModels(discover) {
    const res = await fetch('/api/models?probe=1' + (discover ? '&discover=1' : ''));
    const data = await res.json();
    const providers = data.providers || {};
    const ol = providers.ollama || {};
    document.getElementById('dotOllama').className = 'dot' + (ol.configured ? ' ok' : '');
    document.getElementById('lblOllama').textContent = ol.configured ? (ol.default_model || 'ready') : 'offline';
    const mob = document.getElementById('mobileStatus');
    if (mob) mob.textContent = 'Ollama: ' + (ol.configured ? (ol.default_model || 'ready') : 'offline') + ' · OSS: ' + (document.getElementById('lblTools').textContent || '0');
    const cloudReady = ['groq', 'openrouter', 'gemini', 'huggingface'].filter(k => (providers[k] || {}).configured).length;
    document.getElementById('dotCloud').className = 'dot' + (cloudReady > 0 ? ' ok' : '');
    document.getElementById('lblCloud').textContent = cloudReady + ' key(s)';

    const pc = document.getElementById('providerCards'); pc.innerHTML = '';
    for (const [name, info] of Object.entries(providers)) {
      const c = document.createElement('div'); c.className = 'stat';
      const l = document.createElement('div'); l.className = 'lbl'; l.textContent = name.toUpperCase();
      const s = document.createElement('div'); s.style.marginTop = '4px';
      const pill = document.createElement('span'); pill.className = 'pill' + (info.configured ? ' ready' : ''); pill.textContent = info.configured ? 'READY' : 'UNSET';
      const m = document.createElement('div'); m.className = 'meta'; m.style.marginTop = '5px'; m.textContent = info.default_model || '';
      s.appendChild(pill); c.append(l, s, m); pc.appendChild(c);
    }

    const oChips = document.getElementById('ollamaChips'); oChips.innerHTML = '';
    const dList = document.getElementById('ollamaModelList'); dList.innerHTML = '';
    for (const mdl of (ol.local_models || [])) {
      const opt = document.createElement('option'); opt.value = mdl; dList.appendChild(opt);
      const b = document.createElement('button'); b.type = 'button'; b.className = 'chip' + (mdl === ol.default_model ? ' active' : '');
      b.textContent = mdl;
      b.addEventListener('click', () => {
        document.getElementById('aiProvider').value = 'ollama';
        document.getElementById('aiModel').value = mdl;
        switchTab('audit');
      });
      oChips.appendChild(b);
    }
    if (!(ol.local_models || []).length) {
      const span = document.createElement('span'); span.className = 'muted'; span.textContent = 'No local Ollama models detected.';
      oChips.appendChild(span);
    }

    const mb = document.getElementById('modelsBody'); mb.innerHTML = '';
    for (const m of (data.models || [])) {
      const tr = document.createElement('tr');
      const a = document.createElement('td'); a.style.fontWeight = '700'; a.textContent = m.name;
      const b = document.createElement('td'); b.textContent = m.model_id + ' (' + m.source + ')';
      const c = document.createElement('td'); c.textContent = m.focus;
      const d = document.createElement('td'); d.className = 'muted'; d.textContent = m.memory_hint + ' · ' + m.privacy;
      tr.append(a, b, c, d); mb.appendChild(tr);
    }

    const mfc = document.getElementById('modelfileChips'); mfc.innerHTML = '';
    for (const alias of (data.modelfile_aliases || [])) {
      const btn = document.createElement('button'); btn.type = 'button'; btn.className = 'chip'; btn.textContent = alias;
      btn.addEventListener('click', async () => {
        const mr = await fetch('/api/modelfile/' + encodeURIComponent(alias));
        const md = await mr.json();
        document.getElementById('modelfilePre').textContent = md.template || md.error || '';
      });
      mfc.appendChild(btn);
    }

    if (discover && data.discovered) {
      document.getElementById('liveDiscPanel').classList.remove('hidden');
      const orf = data.discovered.openrouter_free || [];
      const gq = data.discovered.groq_active || [];
      document.getElementById('liveDiscMeta').textContent = orf.length + ' OpenRouter :free text model(s)' + (gq.length ? ' · ' + gq.length + ' Groq active' : '') + ' — click to select.';
      const dc = document.getElementById('liveDiscChips'); dc.innerHTML = '';
      for (const item of orf.slice(0, 18)) {
        const btn = document.createElement('button'); btn.type = 'button'; btn.className = 'chip'; btn.textContent = item.id;
        btn.addEventListener('click', () => {
          document.getElementById('aiProvider').value = 'openrouter';
          document.getElementById('aiModel').value = item.id;
          switchTab('audit');
        });
        dc.appendChild(btn);
      }
    }
  }

  document.getElementById('copyMfBtn').addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(document.getElementById('modelfilePre').textContent);
      document.getElementById('mfNote').textContent = 'Copied.';
      setTimeout(() => { document.getElementById('mfNote').textContent = ''; }, 1500);
    } catch { document.getElementById('mfNote').textContent = 'Select & copy manually.'; }
  });

  async function loadTools() {
    const res = await fetch('/api/tools');
    const data = await res.json();
    const tools = data.tools || [];
    const readyCount = tools.filter(t => t.available).length;
    document.getElementById('dotTools').className = 'dot' + (readyCount > 0 ? ' ok' : '');
    document.getElementById('lblTools').textContent = readyCount + '/' + tools.length;
    const mob = document.getElementById('mobileStatus');
    if (mob) mob.textContent = 'Ollama: ' + (document.getElementById('lblOllama').textContent || 'offline') + ' · OSS: ' + readyCount + '/' + tools.length;
    const tb = document.getElementById('toolsBody'); tb.innerHTML = '';
    for (const t of tools) {
      const tr = document.createElement('tr');
      const a = document.createElement('td'); a.style.fontWeight = '700'; a.textContent = t.name;
      const b = document.createElement('td');
      const p = document.createElement('span'); p.className = 'pill' + (t.available ? ' ready' : ''); p.textContent = t.available ? 'READY' : 'MISSING';
      b.appendChild(p);
      const c = document.createElement('td'); c.textContent = t.kind;
      const d = document.createElement('td'); d.className = 'muted'; d.textContent = t.available ? t.purpose : (t.purpose + ' — Install: ' + t.install);
      tr.append(a, b, c, d); tb.appendChild(tr);
    }
  }

  document.getElementById('discoverBtn').addEventListener('click', async () => {
    const b = document.getElementById('discoverBtn'); b.disabled = true;
    try { await loadModels(true); } finally { b.disabled = false; }
  });
  document.getElementById('refreshToolsBtn').addEventListener('click', async () => {
    await Promise.all([loadModels(false), loadTools()]);
  });

  loadReports();
  loadModels(false);
  loadTools();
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
    repo_root = str(Path(__file__).resolve().parent.parent)
    rendered_index = INDEX_HTML.replace("__REPO_PATH_JSON__", json.dumps(repo_root))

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
                "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
                "object-src 'none'; base-uri 'self'; frame-ancestors 'none';",
            )

        def _check_host(self) -> bool:
            host_hdr = (self.headers.get("Host") or "").strip().lower()
            host_only = host_hdr.rsplit(":", 1)[0] if not host_hdr.startswith("[") else host_hdr.split("]", 1)[0] + "]"
            return host_only in ALLOWED_HOSTS

        def _send_bytes(self, code: int, raw: bytes, content_type: str) -> None:
            accept_enc = (self.headers.get("Accept-Encoding") or "").lower()
            use_gzip = "gzip" in accept_enc and len(raw) > 1024
            payload = gzip.compress(raw, compresslevel=5) if use_gzip else raw
            self.send_response(code)
            self._send_security_headers()
            self.send_header("Content-Type", content_type)
            if use_gzip:
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Vary", "Accept-Encoding")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self._send_bytes(code, raw, "application/json; charset=utf-8")

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > MAX_JSON_BODY:
                raise ValueError("Invalid request body size.")
            data = json.loads(self.rfile.read(length).decode("utf-8"))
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

            parsed = urlparse(self.path)
            path = parsed.path
            if path in ("/", "/index.html"):
                self._send_bytes(200, rendered_index.encode("utf-8"), "text/html; charset=utf-8")
                return

            if path == "/api/health":
                self._send_json(200, {"status": "ok", "mode": "defensive-local"})
                return

            if path == "/api/tools":
                self._send_json(200, {"tools": detect_oss_tools()})
                return

            if path == "/api/models":
                q = parsed.query
                probe = "probe=1" in q
                discover = "discover=1" in q
                self._send_json(200, catalog_payload(probe_local=probe, discover=discover))
                return

            if path.startswith("/api/modelfile/"):
                alias = path[len("/api/modelfile/") :]
                try:
                    self._send_json(200, {"alias": alias, "template": get_modelfile_template(alias)})
                except ValueError as exc:
                    self._send_json(404, {"error": str(exc)})
                return

            if path == "/api/reports":
                files, summaries = _collect_summaries(reports_dir)
                self._send_json(200, {"reports": files, "summaries": summaries})
                return

            if path.startswith("/api/reports/"):
                name = path[len("/api/reports/") :]
                target = self._safe_report_path(name)
                if target is None or not name.endswith(".json"):
                    self._send_json(404 if REPORT_NAME_RE.match(name) else 400, {"error": "Report not found."})
                    return
                try:
                    self._send_json(200, json.loads(target.read_text(encoding="utf-8")))
                except (OSError, json.JSONDecodeError) as exc:
                    self._send_json(500, {"error": str(exc)})
                return

            if path.startswith("/reports/"):
                name = path[len("/reports/") :]
                target = self._safe_report_path(name)
                if target is None:
                    self._send_json(400 if not REPORT_NAME_RE.match(name) else 404, {"error": "Invalid or missing report."})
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
                if not STEM_RE.match(stem) or ".." in stem:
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
                        use_oss_tools=bool(body.get("use_oss_tools", False)),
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

            if path == "/api/remediate":
                try:
                    body = self._read_json()
                    finding = body.get("finding")
                    if not isinstance(finding, dict):
                        self._send_json(400, {"error": "Expected finding object."})
                        return
                    out = remediate_finding(
                        finding,
                        provider=body.get("ai_provider") or None,
                        model=body.get("ai_model") or None,
                        base_url=body.get("ai_base_url") or None,
                    )
                    self._send_json(200, out)
                except Exception as exc:
                    self._send_json(400, {"error": str(exc)})
                return

            if path == "/api/chat":
                try:
                    body = self._read_json()
                    report_obj: dict[str, Any] | None = None
                    rname = str(body.get("report_json") or "").strip()
                    if rname:
                        rp = self._safe_report_path(rname)
                        if rp and rname.endswith(".json"):
                            report_obj = json.loads(rp.read_text(encoding="utf-8"))
                    out = chat_about_report(
                        report_obj,
                        str(body.get("question", "")),
                        history=body.get("history") if isinstance(body.get("history"), list) else None,
                        provider=body.get("ai_provider") or None,
                        model=body.get("ai_model") or None,
                        base_url=body.get("ai_base_url") or None,
                    )
                    self._send_json(200, out)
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
                    self._send_json(
                        200,
                        diff_reports(
                            json.loads(base_p.read_text(encoding="utf-8")),
                            json.loads(curr_p.read_text(encoding="utf-8")),
                        ),
                    )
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
    os.environ.setdefault("SENTINEL_LOCAL_PORT", str(actual_port))
    print(f"SentinelAudit local dashboard running at http://127.0.0.1:{actual_port} (Ctrl+C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down dashboard.")
    finally:
        srv.server_close()
