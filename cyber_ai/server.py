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
<title>SentinelAudit — Security, QA &amp; Performance Workbench</title>
<meta name="description" content="Local-first defensive web security posture, QA, accessibility, performance, and open-weight AI audit workbench.">
<style>
  :root {
    color-scheme: dark;
    --bg:#060a10; --sidebar:#0a0f18; --panel:#0e1521; --card:#131c2b; --card2:#192436;
    --border:#202d42; --border2:#2b3d57; --text:#ecf2f8; --muted:#8fa0b5;
    --accent:#14b8a6; --accent2:#38bdf8;
    --ok:#22c55e; --warn:#f59e0b; --err:#f43f5e; --high:#fb923c;
  }
  * { box-sizing:border-box; }
  html, body { margin:0; padding:0; background:var(--bg); color:var(--text); font-family:Inter,ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif; min-height:100vh; overflow-x:hidden; -webkit-font-smoothing:antialiased; }
  .shell { display:grid; grid-template-columns:236px minmax(0,1fr); min-height:100vh; }
  aside { background:var(--sidebar); border-right:1px solid var(--border); padding:20px 14px; display:flex; flex-direction:column; gap:18px; position:sticky; top:0; height:100vh; }
  .brand { display:flex; align-items:center; gap:10px; padding:2px 4px; }
  .logo { width:34px; height:34px; border-radius:10px; background:linear-gradient(135deg,#0d9488,#0284c7); display:flex; align-items:center; justify-content:center; font-weight:900; font-size:0.9rem; color:#f0fdfa; flex-shrink:0; box-shadow:0 4px 16px #0d948833; }
  .brand-name { font-weight:800; font-size:1.02rem; letter-spacing:-0.02em; }
  .brand-sub { font-size:0.62rem; color:var(--accent); font-weight:700; letter-spacing:0.08em; white-space:nowrap; }
  nav { display:flex; flex-direction:column; gap:3px; }
  .nav-btn { display:flex; align-items:center; gap:10px; width:100%; text-align:left; background:transparent; color:var(--muted); border:1px solid transparent; border-radius:9px; padding:9px 12px; font-size:0.88rem; font-weight:600; cursor:pointer; }
  .nav-btn:hover { background:var(--card); color:var(--text); }
  .nav-btn.active { background:#0d2528; color:#5eead4; border-color:#1a484a; }
  .sys-card { margin-top:auto; background:var(--panel); border:1px solid var(--border); border-radius:11px; padding:11px 12px; font-size:0.76rem; color:var(--muted); display:flex; flex-direction:column; gap:7px; }
  .sys-row { display:flex; justify-content:space-between; align-items:center; gap:8px; min-width:0; }
  .sys-label { display:inline-flex; align-items:center; gap:6px; white-space:nowrap; flex-shrink:0; }
  .sys-val { color:var(--text); font-weight:600; max-width:118px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; text-align:right; }
  .dot { width:7px; height:7px; border-radius:50%; background:var(--muted); display:inline-block; flex-shrink:0; }
  .dot.ok { background:var(--ok); box-shadow:0 0 8px #22c55e88; }
  main { padding:24px 26px 64px; max-width:1160px; width:100%; min-width:0; margin:0 auto; }
  .top-bar { display:flex; flex-wrap:wrap; justify-content:space-between; align-items:flex-end; gap:12px; margin-bottom:18px; min-width:0; }
  .top-bar > div { min-width:0; max-width:100%; flex:1 1 220px; }
  h1 { margin:0; font-size:1.52rem; letter-spacing:-0.025em; font-weight:800; }
  h2 { margin:0 0 12px; font-size:1.02rem; letter-spacing:-0.01em; font-weight:700; overflow-wrap:anywhere; }
  h2.title-clip { white-space:nowrap; overflow:hidden; text-overflow:ellipsis; max-width:100%; }
  .url-sub { font-size:0.78rem; color:var(--muted); white-space:nowrap; overflow:hidden; text-overflow:ellipsis; max-width:100%; margin:2px 0 0; }
  h3 { margin:0 0 6px; font-size:0.9rem; font-weight:700; color:#d7e3f0; }
  .muted { color:var(--muted); font-size:0.86rem; margin:3px 0 0; }
  .panel { background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:20px 22px; margin-bottom:16px; min-width:0; max-width:100%; overflow:hidden; }
  .tab { display:none; min-width:0; }
  .tab.active { display:block; }

  /* Hero search bar */
  .mode-pills { display:inline-flex; background:var(--card); border:1px solid var(--border); border-radius:10px; padding:3px; margin-bottom:14px; gap:2px; }
  .mode-btn { background:transparent; color:var(--muted); border:0; border-radius:7px; padding:6px 14px; font-size:0.82rem; font-weight:700; cursor:pointer; }
  .mode-btn.active { background:var(--card2); color:var(--text); box-shadow:0 1px 4px #0006; }
  .hero-bar { display:flex; gap:10px; align-items:stretch; }
  .input-wrap { position:relative; flex:1; min-width:0; display:flex; align-items:center; }
  .input-wrap input { width:100%; background:#090e16; border:1px solid var(--border2); border-radius:11px; padding:12px 42px 12px 15px; font-size:0.96rem; color:var(--text); min-width:0; }
  .input-wrap input:focus { outline:none; border-color:var(--accent); box-shadow:0 0 0 3px #14b8a622; }
  .clear-x { position:absolute; right:8px; width:26px; height:26px; border-radius:7px; background:transparent; border:0; color:var(--muted); font-size:1.05rem; font-weight:700; padding:0; display:flex; align-items:center; justify-content:center; cursor:pointer; }
  .clear-x:hover { background:var(--card2); color:var(--text); }
  .hero-bar > button { padding:0 22px; border-radius:11px; font-size:0.93rem; white-space:nowrap; }
  .paste-warn { margin-top:8px; font-size:0.8rem; color:#fde047; background:#2c1e07; border:1px solid #713f12; border-radius:8px; padding:7px 10px; }
  details.opts { margin-top:12px; }
  details.opts summary { cursor:pointer; color:var(--muted); font-size:0.82rem; font-weight:600; user-select:none; }
  details.opts summary:hover { color:var(--text); }
  .opts-body { margin-top:12px; padding-top:12px; border-top:1px solid var(--border); }

  label { display:block; font-size:0.71rem; color:var(--muted); margin:10px 0 4px; font-weight:700; letter-spacing:0.06em; text-transform:uppercase; }
  input[type=text], input[type=number], select, textarea { width:100%; background:var(--card); color:var(--text); border:1px solid var(--border); border-radius:9px; padding:9px 11px; font-size:0.9rem; font-family:inherit; }
  textarea { resize:vertical; min-height:70px; }
  input:focus, select:focus, textarea:focus { outline:none; border-color:var(--accent); }
  .grid2 { display:grid; grid-template-columns:repeat(auto-fit,minmax(240px,1fr)); gap:12px; align-items:end; }
  .grid4 { display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; align-items:end; }
  .checks { display:flex; flex-wrap:wrap; gap:14px; margin-top:12px; }
  .chk { display:inline-flex; align-items:center; gap:6px; cursor:pointer; color:var(--text); text-transform:none; letter-spacing:0; margin:0; font-weight:500; font-size:0.84rem; }
  .btns { display:flex; flex-wrap:wrap; gap:8px; margin-top:12px; align-items:center; }
  button { background:linear-gradient(135deg,#14b8a6,#0ea5e9); color:#04131a; border:0; border-radius:9px; padding:9px 16px; font-weight:800; cursor:pointer; font-size:0.88rem; }
  button:hover:not(:disabled) { filter:brightness(1.06); }
  button.secondary { background:var(--card2); color:var(--text); border:1px solid var(--border); font-weight:600; }
  button.chip { background:var(--card); color:var(--muted); border:1px solid var(--border); border-radius:999px; padding:5px 11px; font-size:0.76rem; font-weight:600; }
  button.chip:hover, button.chip.active { color:#5eead4; border-color:#14b8a6; background:#0d2528; }
  button.danger { background:#33141e; color:#fda4af; border:1px solid #6b2236; padding:5px 10px; font-size:0.76rem; font-weight:700; }
  button.small { padding:5px 10px; font-size:0.77rem; }
  button:disabled { opacity:0.55; cursor:wait; }
  .status { margin-top:10px; font-size:0.86rem; min-height:18px; }
  .ok { color:var(--ok); } .warn { color:var(--warn); } .err { color:var(--err); }

  /* Score Rings */
  .rings-row { display:grid; grid-template-columns:repeat(auto-fit,minmax(108px,1fr)); gap:10px; margin-bottom:14px; }
  .ring-card { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:12px 8px; display:flex; flex-direction:column; align-items:center; text-align:center; min-width:0; }
  .ring-wrap { position:relative; width:72px; height:72px; }
  .ring-wrap svg { transform:rotate(-90deg); width:72px; height:72px; }
  .ring-num { position:absolute; inset:0; display:flex; align-items:center; justify-content:center; font-size:1.22rem; font-weight:900; letter-spacing:-0.03em; }
  .ring-lbl { margin-top:7px; font-size:0.68rem; font-weight:800; letter-spacing:0.07em; color:var(--muted); text-transform:uppercase; }

  /* Telemetry & Header Matrix */
  .tele-strip { display:flex; flex-wrap:wrap; gap:8px; margin-bottom:14px; }
  .tele-pill { background:var(--card); border:1px solid var(--border); border-radius:8px; padding:6px 10px; font-size:0.78rem; color:var(--muted); }
  .tele-pill strong { color:var(--text); }
  .hdr-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(215px,1fr)); gap:8px; }
  .hdr-tile { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:10px 12px; display:flex; flex-direction:column; gap:4px; min-width:0; }
  .hdr-top { display:flex; justify-content:space-between; align-items:center; gap:8px; }
  .hdr-name { font-size:0.8rem; font-weight:700; color:var(--text); overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  .hdr-val { font-size:0.73rem; color:var(--muted); overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }

  .stat { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:12px 14px; }
  .stat .lbl { font-size:0.68rem; color:var(--muted); text-transform:uppercase; letter-spacing:0.08em; font-weight:700; }
  .stat .val { font-size:1.45rem; font-weight:800; margin-top:2px; }
  .pill { display:inline-block; padding:2px 8px; border-radius:999px; font-size:0.67rem; font-weight:800; border:1px solid var(--border); letter-spacing:0.04em; background:var(--card2); color:var(--muted); white-space:nowrap; }
  .pill.critical { color:#fda4af; border-color:#7f1d1d; background:#3b0f18; }
  .pill.high { color:#fdba74; border-color:#7c2d12; background:#36180a; }
  .pill.medium { color:#fde047; border-color:#713f12; background:#2c1e07; }
  .pill.low { color:#7dd3fc; border-color:#075985; background:#0b2333; }
  .pill.info { color:#cbd5e1; }
  .pill.pass, .pill.ready { color:#86efac; border-color:#14532d; background:#052e16; }
  .pill.weak { color:#fde047; border-color:#713f12; background:#2c1e07; }
  .pill.missing { color:#fda4af; border-color:#7f1d1d; background:#3b0f18; }
  .pill.count { color:#5eead4; border-color:#115e59; background:#042f2e; }

  .table-wrap { overflow-x:auto; max-width:100%; -webkit-overflow-scrolling:touch; }
  table { width:100%; border-collapse:collapse; font-size:0.83rem; }
  th, td { text-align:left; padding:9px 8px; border-bottom:1px solid var(--border); vertical-align:middle; }
  th { color:var(--muted); font-size:0.7rem; text-transform:uppercase; letter-spacing:0.06em; white-space:nowrap; }
  td.nowrap { white-space:nowrap; }
  td.target-cell { max-width:260px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  a { color:var(--accent2); text-decoration:none; }
  a:hover { text-decoration:underline; }

  .finding { background:var(--card); border:1px solid var(--border); border-radius:11px; padding:13px 15px; margin-bottom:9px; min-width:0; overflow-wrap:anywhere; }
  .finding-head { display:flex; flex-wrap:wrap; align-items:center; gap:7px; margin-bottom:5px; }
  .finding p { margin:4px 0; font-size:0.86rem; color:#d2dceb; overflow-wrap:anywhere; }
  .meta { font-size:0.77rem; color:var(--muted); overflow-wrap:anywhere; word-break:break-word; }
  .fix-box { margin-top:7px; background:#07231b; border:1px solid #164e3e; border-radius:8px; padding:8px 10px; font-size:0.82rem; color:#bbf7d0; overflow-wrap:anywhere; word-break:break-word; }
  .patch-out { margin-top:8px; background:#0a111a; border:1px solid #1e4263; border-radius:8px; padding:10px; font-size:0.82rem; overflow-wrap:anywhere; }
  pre { background:#05080d; border:1px solid var(--border); border-radius:8px; padding:10px; overflow-x:auto; font-size:0.79rem; margin:6px 0 0; color:#d9f99d; white-space:pre-wrap; word-break:break-word; }
  code { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:0.84em; background:#090f17; padding:1px 5px; border-radius:4px; }
  .chat-log { max-height:440px; overflow-y:auto; display:flex; flex-direction:column; gap:10px; margin-bottom:12px; padding-right:4px; }
  .msg { padding:11px 14px; border-radius:11px; font-size:0.88rem; word-break:break-word; max-width:92%; line-height:1.55; }
  .msg.user { align-self:flex-end; background:#0e2f3d; border:1px solid #1c5a75; color:#e0f2fe; white-space:pre-wrap; }
  .msg.assistant { align-self:flex-start; background:var(--card); border:1px solid var(--border); }
  .msg h4 { margin:8px 0 3px; font-size:0.9rem; color:#5eead4; }
  .msg .m-meta { font-size:0.7rem; color:var(--muted); margin-top:6px; }
  .mobile-status { display:none; font-size:0.74rem; color:var(--muted); gap:10px; flex-wrap:wrap; padding:2px 2px; }
  .hidden { display:none !important; }
  .progress { height:4px; background:var(--card2); border-radius:999px; overflow:hidden; margin-top:10px; }
  .progress > div { height:100%; width:36%; background:linear-gradient(90deg,var(--accent),var(--accent2)); animation:slide 1.1s infinite ease-in-out; }
  @keyframes slide { 0%{transform:translateX(-100%)} 100%{transform:translateX(300%)} }
  ul.clean { margin:5px 0 0 18px; padding:0; }
  ul.clean li { margin-bottom:4px; font-size:0.86rem; overflow-wrap:anywhere; }
  details.samples { margin-top:6px; font-size:0.77rem; color:var(--muted); }
  details.samples summary { cursor:pointer; color:#7dd3fc; }
  @media (max-width:1040px) {
    .shell { grid-template-columns:1fr; grid-template-rows:auto 1fr; }
    aside { position:static; height:auto; border-right:0; border-bottom:1px solid var(--border); padding:11px 16px; flex-direction:row; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:10px; }
    nav { flex-direction:row; flex-wrap:wrap; gap:4px; }
    .nav-btn { width:auto; padding:6px 11px; font-size:0.82rem; }
    .sys-card { display:none; }
    .mobile-status { display:flex; width:100%; }
    main { padding:16px 16px 48px; }
  }
  @media (max-width:540px) {
    .hero-bar { flex-direction:column; }
    .hero-bar > button { padding:12px; }
    main { padding:14px 12px 48px; }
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
      <button class="nav-btn active" data-tab="audit">Audit</button>
      <button class="nav-btn" data-tab="reports">Reports &amp; Diff</button>
      <button class="nav-btn" data-tab="chat">AI Assistant</button>
      <button class="nav-btn" data-tab="models">Models &amp; Tools</button>
    </nav>
    <div class="mobile-status" id="mobileStatus">Ollama: probing &middot; OSS: 0</div>
    <div class="sys-card">
      <div class="sys-row"><span class="sys-label"><span id="dotOllama" class="dot"></span>Ollama</span><span class="sys-val" id="lblOllama">probing</span></div>
      <div class="sys-row"><span class="sys-label"><span id="dotCloud" class="dot"></span>Cloud</span><span class="sys-val" id="lblCloud">0 keys</span></div>
      <div class="sys-row"><span class="sys-label"><span id="dotTools" class="dot"></span>OSS Tools</span><span class="sys-val" id="lblTools">0/7</span></div>
      <div class="sys-row"><span class="sys-label">Cache</span><span class="sys-val">disk + mem</span></div>
    </div>
  </aside>

  <main>
    <!-- AUDIT TAB -->
    <section id="tab-audit" class="tab active">
      <div class="top-bar">
        <div>
          <h1>Audit a website or repo</h1>
          <p class="muted">Read-only security headers, TLS, QA glitches, performance timings, and offline static analysis — deduplicated &amp; scored fairly.</p>
        </div>
        <div class="btns" style="margin:0">
          <button type="button" class="chip" id="presetSelfRepo">This Repo</button>
          <button type="button" class="chip" id="presetSelfUrl">This App</button>
        </div>
      </div>

      <div class="panel">
        <div class="mode-pills" role="tablist" aria-label="Scan mode">
          <button type="button" class="mode-btn active" id="modeUrlBtn">Website URL</button>
          <button type="button" class="mode-btn" id="modeCodeBtn">Local Codebase</button>
        </div>

        <form id="scanForm">
          <div id="urlGroup" class="hero-bar">
            <div class="input-wrap">
              <input id="url" type="text" aria-label="Website URL" placeholder="https://example.com or http://127.0.0.1:3000">
              <button type="button" class="clear-x" id="clearUrlX" aria-label="Clear URL">&times;</button>
            </div>
            <button id="submitBtn" type="submit">Run Audit</button>
          </div>
          <div id="codeGroup" class="hero-bar hidden">
            <div class="input-wrap">
              <input id="codeDir" type="text" aria-label="Local project folder path" placeholder="C:\path\to\your\project">
              <button type="button" class="clear-x" id="clearCodeX" aria-label="Clear folder path">&times;</button>
            </div>
            <button id="submitCodeBtn" type="submit">Audit Code</button>
          </div>
          <div id="pasteWarn" class="paste-warn hidden">Looks like two URLs got pasted together — click &times; and paste a single URL.</div>

          <details class="opts">
            <summary>Options &amp; AI model settings</summary>
            <div class="opts-body">
              <div class="grid4">
                <div><label for="maxPages">Max Pages</label><input id="maxPages" type="number" min="1" max="50" value="8"></div>
                <div><label for="maxAssets">Max Assets</label><input id="maxAssets" type="number" min="0" max="50" value="25"></div>
                <div><label for="benchReq">Bench Req (local)</label><input id="benchReq" type="number" min="1" max="200" value="40"></div>
                <div><label for="benchConc">Concurrency</label><input id="benchConc" type="number" min="1" max="20" value="5"></div>
              </div>
              <div class="grid2">
                <div>
                  <label for="aiProvider">AI Backend</label>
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
                  <label for="aiModel">Model Override</label>
                  <input id="aiModel" type="text" list="ollamaModelList" placeholder="auto-picks best local model">
                  <datalist id="ollamaModelList"></datalist>
                </div>
              </div>
              <div class="checks">
                <label class="chk"><input type="checkbox" id="useBrowser" checked> Playwright check</label>
                <label class="chk"><input type="checkbox" id="useOssTools" checked> Bandit / Gitleaks / pip-audit</label>
                <label class="chk"><input type="checkbox" id="respectRobots" checked> Respect robots.txt</label>
                <label class="chk"><input type="checkbox" id="runBench"> Loopback benchmark</label>
                <label class="chk"><input type="checkbox" id="useAi" checked> AI executive summary</label>
              </div>
            </div>
          </details>

          <div id="scanBar" class="progress hidden"><div></div></div>
          <div id="status" class="status"></div>
        </form>
      </div>

      <!-- EXECUTIVE RESULT DASHBOARD (LIVE OR LOADED) -->
      <div id="resultDash" class="hidden">
        <div class="panel">
          <div class="top-bar" style="margin-bottom:12px">
            <div>
              <h2 id="dashTitle" class="title-clip" style="margin:0;font-size:1.18rem">Audit Result</h2>
              <p id="dashUrlSub" class="url-sub"></p>
              <p id="dashMeta" class="muted"></p>
            </div>
            <div class="btns" style="margin:0">
              <button type="button" class="secondary small" id="dashAskAi">Ask AI</button>
              <a id="dashHtmlLink" class="pill" target="_blank" rel="noopener noreferrer">Open HTML</a>
              <a id="dashMdLink" class="pill" target="_blank" rel="noopener noreferrer">Markdown</a>
              <a id="dashJsonLink" class="pill" target="_blank" rel="noopener noreferrer">JSON</a>
            </div>
          </div>

          <div id="dashRings" class="rings-row"></div>
          <div id="dashTele" class="tele-strip"></div>

          <div style="background:var(--card);border:1px solid var(--border);border-radius:11px;padding:14px 16px">
            <div class="meta" id="dashAiMeta"></div>
            <p id="dashAiText" style="margin:6px 0 6px;font-size:0.91rem;line-height:1.55"></p>
            <div id="dashAiLists"></div>
          </div>
        </div>

        <div id="dashHdrPanel" class="panel hidden">
          <h2>Security Headers &amp; TLS Matrix</h2>
          <div id="dashHdrGrid" class="hdr-grid"></div>
        </div>

        <div id="dashFindingsPanel" class="panel">
          <div class="top-bar" style="margin-bottom:12px">
            <h2 id="dashFindingsTitle" style="margin:0">Unique Findings</h2>
            <div style="display:flex;gap:8px;flex-wrap:wrap">
              <select id="dSev" aria-label="Filter findings by severity" style="width:auto"><option value="">All severities</option><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option><option value="info">Info</option></select>
              <select id="dCat" aria-label="Filter findings by category" style="width:auto"><option value="">All categories</option><option value="security">Security</option><option value="qa">QA</option><option value="performance">Performance</option><option value="code">Code</option><option value="browser">Browser</option></select>
            </div>
          </div>
          <div id="dashFindings"></div>
        </div>

        <div id="dashTimingsPanel" class="panel hidden">
          <h2>Page Timings (ms)</h2>
          <div class="table-wrap">
            <table>
              <thead><tr><th>URL</th><th>Status</th><th>TTFB</th><th>Total</th><th>Size</th><th>Encoding</th></tr></thead>
              <tbody id="dashTimingsBody"></tbody>
            </table>
          </div>
        </div>
      </div>
    </section>

    <!-- REPORTS & DIFF TAB -->
    <section id="tab-reports" class="tab">
      <div class="top-bar">
        <div>
          <h1>Saved Reports &amp; Diff</h1>
          <p class="muted">Click Inspect to open any scan inside the full visual dashboard, export files, or compare two runs.</p>
        </div>
        <input id="repSearch" type="text" aria-label="Filter saved reports" placeholder="Filter by target..." style="max-width:240px">
      </div>

      <div class="panel">
        <div class="table-wrap">
          <table>
            <thead><tr><th>Target</th><th>Score</th><th>C / H / M / L</th><th>Generated</th><th>Actions</th></tr></thead>
            <tbody id="reportsBody"><tr><td colspan="5" class="muted">Loading...</td></tr></tbody>
          </table>
        </div>
      </div>

      <div class="panel">
        <h2>Compare Two Runs (Regression Diff)</h2>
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
          <p class="muted">Ask remediation, CSP, OWASP, or performance questions grounded in any saved audit.</p>
        </div>
        <select id="chatReportSel" aria-label="Select report context" style="max-width:340px"><option value="">No report selected</option></select>
      </div>

      <div class="panel">
        <div class="btns" style="margin:0 0 12px">
          <button type="button" class="chip qp">Top 3 fixes for a 15-minute sprint</button>
          <button type="button" class="chip qp">Draft hardened Nginx &amp; Vercel headers</button>
          <button type="button" class="chip qp">Explain the OWASP/CWE risks simply</button>
          <button type="button" class="chip qp">Best performance quick wins?</button>
        </div>
        <div id="chatLog" class="chat-log"></div>
        <form id="chatForm">
          <textarea id="chatInput" aria-label="Ask a defensive security question" placeholder="Ask about a finding, header config, or patch..."></textarea>
          <div class="btns">
            <button id="chatSendBtn" type="submit">Send</button>
            <button id="chatClearBtn" type="button" class="secondary">Clear</button>
            <span id="chatStatus" class="muted"></span>
          </div>
        </form>
      </div>
    </section>

    <!-- MODELS & TOOLS TAB -->
    <section id="tab-models" class="tab">
      <div class="top-bar">
        <div>
          <h1>Open-Source Models &amp; Tools</h1>
          <p class="muted">Local Ollama weights, free-tier APIs, Modelfile blueprints, and offline SAST/SCA tools.</p>
        </div>
        <div class="btns" style="margin:0">
          <button id="discoverBtn" type="button">Discover Live :free Models</button>
          <button id="refreshToolsBtn" type="button" class="secondary">Refresh</button>
        </div>
      </div>

      <div class="panel">
        <h2>Providers &amp; Pulled Ollama Models</h2>
        <div id="providerCards" class="grid4" style="margin-bottom:12px;align-items:stretch"></div>
        <h3>Local Ollama Models (click to select)</h3>
        <div id="ollamaChips" class="btns" style="margin-top:6px"></div>
      </div>

      <div id="liveDiscPanel" class="panel hidden">
        <h2>Live OpenRouter :free Models</h2>
        <p class="muted" id="liveDiscMeta"></p>
        <div id="liveDiscChips" class="btns" style="margin-top:8px"></div>
      </div>

      <div class="panel">
        <h2>Local OSS Security Analyzers</h2>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Tool</th><th>Status</th><th>Type</th><th>Purpose / Install</th></tr></thead>
            <tbody id="toolsBody"><tr><td colspan="4" class="muted">Loading...</td></tr></tbody>
          </table>
        </div>
      </div>

      <div class="panel">
        <h2>Curated Defensive Open-Weight Catalog</h2>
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
        <pre id="modelfilePre">Select a blueprint above to preview its Modelfile.</pre>
        <div class="btns"><button type="button" class="secondary small" id="copyMfBtn">Copy</button><span id="mfNote" class="muted"></span></div>
      </div>
    </section>
  </main>
</div>

<script>
  const state = {
    mode: 'url',
    summaries: [],
    currentReportJson: '',
    currentReportObj: null,
    chatHistory: [],
    repoPath: __REPO_PATH_JSON__,
  };

  function shortModel(m) {
    if (!m) return 'offline';
    const s = String(m).replace(/^hf\.co\/[^/]+\//, '').replace(/-GGUF.*$/i, '').replace(/:latest$/, '');
    return s.length > 22 ? s.slice(0, 21) + '…' : s;
  }
  function scoreColor(s) { return s >= 85 ? '#22c55e' : (s >= 65 ? '#f59e0b' : '#f43f5e'); }
  function scoreCls(s) { return s >= 85 ? 'ok' : (s >= 65 ? 'warn' : 'err'); }

  function switchTab(tab) {
    document.querySelectorAll('.nav-btn').forEach(b => b.classList.toggle('active', b.dataset.tab === tab));
    document.querySelectorAll('.tab').forEach(p => p.classList.toggle('active', p.id === 'tab-' + tab));
  }
  document.querySelectorAll('.nav-btn').forEach(b => b.addEventListener('click', () => switchTab(b.dataset.tab)));

  function setMode(mode) {
    state.mode = mode;
    document.getElementById('modeUrlBtn').classList.toggle('active', mode === 'url');
    document.getElementById('modeCodeBtn').classList.toggle('active', mode === 'code');
    document.getElementById('urlGroup').classList.toggle('hidden', mode !== 'url');
    document.getElementById('codeGroup').classList.toggle('hidden', mode !== 'code');
  }
  document.getElementById('modeUrlBtn').addEventListener('click', () => setMode('url'));
  document.getElementById('modeCodeBtn').addEventListener('click', () => setMode('code'));

  document.getElementById('presetSelfRepo').addEventListener('click', () => {
    setMode('code');
    document.getElementById('codeDir').value = state.repoPath;
  });
  document.getElementById('presetSelfUrl').addEventListener('click', () => {
    setMode('url');
    document.getElementById('url').value = location.origin + '/';
  });

  function cleanTargetLabel(raw) {
    if (!raw) return 'Audit Result';
    try {
      const u = new URL(raw);
      const p = u.pathname === '/' ? '' : u.pathname.replace(/\/$/, '');
      const label = u.hostname + (p.length > 36 ? p.slice(0, 35) + '…' : p);
      return label || raw;
    } catch {
      const parts = String(raw).split(/[\\/]/).filter(Boolean);
      return parts.slice(-2).join('/') || raw;
    }
  }
  function checkPastedUrl() {
    const val = document.getElementById('url').value.trim();
    const glued = /[^\s?&=]https?:\/\//i.test(val.slice(8));
    document.getElementById('pasteWarn').classList.toggle('hidden', !glued);
  }
  document.getElementById('url').addEventListener('input', checkPastedUrl);
  document.getElementById('clearUrlX').addEventListener('click', () => {
    const el = document.getElementById('url'); el.value = ''; el.focus(); checkPastedUrl();
  });
  document.getElementById('clearCodeX').addEventListener('click', () => {
    const el = document.getElementById('codeDir'); el.value = ''; el.focus();
  });

  function makeRingCard(label, score) {
    const r = 30, circ = 2 * Math.PI * r;
    const pct = Math.max(0, Math.min(100, Number(score || 0)));
    const dash = (pct / 100) * circ;
    const col = scoreColor(pct);
    const card = document.createElement('div'); card.className = 'ring-card';
    const wrap = document.createElement('div'); wrap.className = 'ring-wrap';
    const NS = 'http://www.w3.org/2000/svg';
    const svg = document.createElementNS(NS, 'svg'); svg.setAttribute('viewBox', '0 0 72 72');
    const bg = document.createElementNS(NS, 'circle');
    bg.setAttribute('cx', '36'); bg.setAttribute('cy', '36'); bg.setAttribute('r', String(r));
    bg.setAttribute('fill', 'none'); bg.setAttribute('stroke', '#1f2b3d'); bg.setAttribute('stroke-width', '6');
    const fg = document.createElementNS(NS, 'circle');
    fg.setAttribute('cx', '36'); fg.setAttribute('cy', '36'); fg.setAttribute('r', String(r));
    fg.setAttribute('fill', 'none'); fg.setAttribute('stroke', col); fg.setAttribute('stroke-width', '6');
    fg.setAttribute('stroke-linecap', 'round');
    fg.setAttribute('stroke-dasharray', dash.toFixed(1) + ' ' + circ.toFixed(1));
    svg.append(bg, fg);
    const num = document.createElement('div'); num.className = 'ring-num'; num.style.color = col; num.textContent = String(pct);
    wrap.append(svg, num);
    const lbl = document.createElement('div'); lbl.className = 'ring-lbl'; lbl.textContent = label;
    card.append(wrap, lbl);
    return card;
  }

  function appendListSection(parent, heading, items) {
    if (!items || !items.length) return;
    const h = document.createElement('h3'); h.style.marginTop = '10px'; h.textContent = heading;
    const ul = document.createElement('ul'); ul.className = 'clean';
    items.slice(0, 6).forEach(x => { const li = document.createElement('li'); li.textContent = String(x); ul.appendChild(li); });
    parent.append(h, ul);
  }

  function renderDashFindings() {
    const wrap = document.getElementById('dashFindings'); wrap.innerHTML = '';
    const r = state.currentReportObj; if (!r) return;
    const sf = document.getElementById('dSev').value;
    const cf = document.getElementById('dCat').value;
    const items = (r.findings || []).filter(f => (!sf || f.severity === sf) && (!cf || f.category === cf));
    document.getElementById('dashFindingsTitle').textContent = 'Unique Findings (' + items.length + ')';
    if (!items.length) {
      const p = document.createElement('p'); p.className = 'muted'; p.textContent = 'No findings match the current filter.';
      wrap.appendChild(p); return;
    }
    for (const f of items) {
      const art = document.createElement('article'); art.className = 'finding';
      const head = document.createElement('div'); head.className = 'finding-head';
      const sevP = document.createElement('span'); sevP.className = 'pill ' + f.severity; sevP.textContent = f.severity.toUpperCase();
      const catP = document.createElement('span'); catP.className = 'pill'; catP.textContent = f.category;
      head.append(sevP, catP);
      if (f.count && f.count > 1) {
        const cntP = document.createElement('span'); cntP.className = 'pill count'; cntP.textContent = f.count + ' pages';
        head.appendChild(cntP);
      }
      if (f.reference) {
        const rp = document.createElement('span'); rp.className = 'pill'; rp.textContent = f.reference;
        head.appendChild(rp);
      }
      const t = document.createElement('strong'); t.textContent = f.title;
      head.appendChild(t);
      const meta = document.createElement('div'); meta.className = 'meta'; meta.textContent = f.location + ' · ' + f.id;
      const desc = document.createElement('p'); desc.textContent = f.description;
      art.append(head, meta, desc);
      if (f.evidence) { const ev = document.createElement('div'); ev.className = 'meta'; ev.textContent = 'Evidence: ' + f.evidence; art.appendChild(ev); }
      if (f.samples && f.samples.length > 1) {
        const det = document.createElement('details'); det.className = 'samples';
        const sum = document.createElement('summary'); sum.textContent = 'Sample affected URLs (' + f.samples.length + ')';
        const ul = document.createElement('ul'); ul.className = 'clean';
        f.samples.forEach(s => { const li = document.createElement('li'); li.textContent = s; ul.appendChild(li); });
        det.append(sum, ul); art.appendChild(det);
      }
      const fix = document.createElement('div'); fix.className = 'fix-box'; fix.textContent = 'Fix: ' + f.remediation;
      art.appendChild(fix);

      const actRow = document.createElement('div'); actRow.className = 'btns'; actRow.style.marginTop = '8px';
      const aiBtn = document.createElement('button'); aiBtn.type = 'button'; aiBtn.className = 'secondary small'; aiBtn.textContent = 'Fix with AI';
      const patchDiv = document.createElement('div'); patchDiv.className = 'patch-out hidden';
      aiBtn.addEventListener('click', async () => {
        aiBtn.disabled = true; aiBtn.textContent = 'Generating...';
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
          m.textContent = shortModel(p.provider) + (p.cached ? ' · cached' : '') + (p.latency_ms ? ' · ' + p.latency_ms + 'ms' : '');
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
  document.getElementById('dSev').addEventListener('change', renderDashFindings);
  document.getElementById('dCat').addEventListener('change', renderDashFindings);

  function displayReportDashboard(r, jsonName) {
    state.currentReportJson = jsonName;
    state.currentReportObj = r;
    document.getElementById('resultDash').classList.remove('hidden');
    const rawTarget = r.target || jsonName;
    const titleEl = document.getElementById('dashTitle');
    titleEl.textContent = cleanTargetLabel(rawTarget);
    titleEl.title = rawTarget;
    const subEl = document.getElementById('dashUrlSub');
    subEl.textContent = rawTarget;
    subEl.title = rawTarget;
    document.getElementById('dashMeta').textContent = (r.generated_at || '').replace('T', ' ').replace('+00:00', 'Z')
      + ' · ' + (r.pages_scanned || 0) + ' page(s) · ' + (r.assets_checked || 0) + ' asset(s) · ' + (r.files_scanned || 0) + ' file(s)';
    const stem = jsonName.replace(/\.json$/, '');
    document.getElementById('dashHtmlLink').href = '/reports/' + encodeURIComponent(stem + '.html');
    document.getElementById('dashMdLink').href = '/reports/' + encodeURIComponent(stem + '.md');
    document.getElementById('dashJsonLink').href = '/reports/' + encodeURIComponent(jsonName);

    const rings = document.getElementById('dashRings'); rings.innerHTML = '';
    rings.appendChild(makeRingCard('Overall', r.overall_score));
    for (const [k, v] of Object.entries(r.scores || {})) {
      rings.appendChild(makeRingCard(k.toUpperCase(), v));
    }

    const tele = document.getElementById('dashTele'); tele.innerHTML = '';
    const addTele = (k, v) => {
      const sp = document.createElement('span'); sp.className = 'tele-pill';
      const st = document.createElement('strong'); st.textContent = v;
      sp.append(document.createTextNode(k + ': '), st); tele.appendChild(sp);
    };
    const sc = r.severity_counts || {};
    addTele('Critical', String(sc.critical || 0));
    addTele('High', String(sc.high || 0));
    addTele('Medium', String(sc.medium || 0));
    addTele('Low', String(sc.low || 0));
    if (r.tls_info && r.tls_info.enabled) {
      addTele('TLS', r.tls_info.protocol + (r.tls_info.verified ? ' ✓' : ' !') + (r.tls_info.days_remaining != null ? ' (' + r.tls_info.days_remaining + 'd)' : ''));
    }
    if (r.timings && r.timings.length) {
      const okT = r.timings.filter(t => !t.error && t.status_code > 0);
      if (okT.length) {
        const avgTtfb = Math.round(okT.reduce((a, b) => a + b.ttfb_ms, 0) / okT.length);
        addTele('Avg TTFB', avgTtfb + 'ms');
      }
    }
    if (r.benchmark) addTele('Throughput', r.benchmark.rps + ' req/s (p95 ' + r.benchmark.p95_ms + 'ms)');

    const ai = r.ai_summary || {};
    document.getElementById('dashAiMeta').textContent = 'AI Analyst: ' + (ai.provider || 'offline')
      + (ai.cached ? ' · cache hit' : '') + (ai.latency_ms ? ' · ' + ai.latency_ms + 'ms' : '');
    document.getElementById('dashAiText').textContent = ai.executive_summary || '';
    const lists = document.getElementById('dashAiLists'); lists.innerHTML = '';
    appendListSection(lists, 'Top Priorities', ai.top_priorities);
    appendListSection(lists, 'Quick Wins', ai.quick_wins);
    appendListSection(lists, 'OWASP / CWE Mapped', ai.standards_mapped);

    const hm = r.header_matrix || [];
    const hp = document.getElementById('dashHdrPanel');
    if (hm.length) {
      hp.classList.remove('hidden');
      const hg = document.getElementById('dashHdrGrid'); hg.innerHTML = '';
      for (const row of hm) {
        const tile = document.createElement('div'); tile.className = 'hdr-tile';
        const top = document.createElement('div'); top.className = 'hdr-top';
        const nm = document.createElement('span'); nm.className = 'hdr-name'; nm.textContent = row.header;
        const st = document.createElement('span'); st.className = 'pill ' + row.status; st.textContent = row.status.toUpperCase();
        top.append(nm, st);
        const val = document.createElement('div'); val.className = 'hdr-val'; val.textContent = row.value || ''; val.title = row.value || '';
        tile.append(top, val); hg.appendChild(tile);
      }
    } else hp.classList.add('hidden');

    const tp = document.getElementById('dashTimingsPanel');
    if (r.timings && r.timings.length) {
      tp.classList.remove('hidden');
      const tb = document.getElementById('dashTimingsBody'); tb.innerHTML = '';
      for (const t of r.timings.slice(0, 20)) {
        const tr = document.createElement('tr');
        const c1 = document.createElement('td'); c1.className = 'target-cell'; c1.textContent = t.final_url || t.url; c1.title = t.final_url || t.url;
        const c2 = document.createElement('td'); c2.className = 'nowrap ' + (t.status_code >= 400 || t.status_code === 0 ? 'err' : 'ok'); c2.textContent = String(t.status_code || 'ERR');
        const c3 = document.createElement('td'); c3.className = 'nowrap'; c3.textContent = Math.round(t.ttfb_ms) + ' ms';
        const c4 = document.createElement('td'); c4.className = 'nowrap'; c4.textContent = Math.round(t.total_ms) + ' ms';
        const c5 = document.createElement('td'); c5.className = 'nowrap'; c5.textContent = Math.round((t.transfer_bytes || 0) / 1024) + ' KiB';
        const c6 = document.createElement('td'); c6.className = 'nowrap muted'; c6.textContent = t.content_encoding || 'none';
        tr.append(c1, c2, c3, c4, c5, c6); tb.appendChild(tr);
      }
    } else tp.classList.add('hidden');

    renderDashFindings();
  }

  document.getElementById('dashAskAi').addEventListener('click', () => {
    if (state.currentReportJson) document.getElementById('chatReportSel').value = state.currentReportJson;
    switchTab('chat');
  });

  async function openReportViewer(jsonName) {
    const res = await fetch('/api/reports/' + encodeURIComponent(jsonName));
    if (!res.ok) return;
    const obj = await res.json();
    switchTab('audit');
    displayReportDashboard(obj, jsonName);
    document.getElementById('resultDash').scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function renderReportsTable() {
    const q = (document.getElementById('repSearch').value || '').toLowerCase();
    const tbody = document.getElementById('reportsBody'); tbody.innerHTML = '';
    const rows = state.summaries.filter(s => !q || (s.target || '').toLowerCase().includes(q) || s.json_report.toLowerCase().includes(q));
    if (!rows.length) { tbody.innerHTML = '<tr><td colspan="5" class="muted">No matching saved reports.</td></tr>'; return; }
    for (const s of rows) {
      const tr = document.createElement('tr');
      const t1 = document.createElement('td'); t1.className = 'target-cell'; t1.textContent = s.target || s.json_report; t1.title = s.target || s.json_report;
      const t2 = document.createElement('td'); t2.className = 'nowrap ' + scoreCls(s.overall_score); t2.style.fontWeight = '800'; t2.textContent = s.overall_score + '/100';
      const c = s.severity_counts || {};
      const t3 = document.createElement('td'); t3.className = 'nowrap'; t3.textContent = (c.critical || 0) + ' / ' + (c.high || 0) + ' / ' + (c.medium || 0) + ' / ' + (c.low || 0);
      const t4 = document.createElement('td'); t4.className = 'muted nowrap'; t4.textContent = (s.generated_at || '').replace('T', ' ').replace('+00:00', 'Z');
      const t5 = document.createElement('td'); t5.className = 'nowrap';
      const rowBtns = document.createElement('div'); rowBtns.style.display = 'inline-flex'; rowBtns.style.gap = '6px'; rowBtns.style.alignItems = 'center';
      const inspect = document.createElement('button'); inspect.type = 'button'; inspect.className = 'secondary small'; inspect.textContent = 'Inspect';
      inspect.addEventListener('click', () => openReportViewer(s.json_report));
      rowBtns.appendChild(inspect);
      for (const [lbl, fname] of [['HTML', s.html_report], ['MD', s.md_report]]) {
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
      rowBtns.appendChild(del); t5.appendChild(rowBtns);
      tr.append(t1, t2, t3, t4, t5); tbody.appendChild(tr);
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
    chatSel.innerHTML = '<option value="">No report selected</option>';
    state.summaries.forEach((s, idx) => {
      const o1 = document.createElement('option'); o1.value = s.json_report; o1.textContent = (s.target || s.json_report) + ' (' + s.overall_score + ')';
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
    head.textContent = 'Overall: ' + d.overall_old + ' → ' + d.overall_new + ' (' + sign + d.overall_delta + ') · +' + d.added_count + ' new · -' + d.fixed_count + ' fixed · ' + d.unchanged_count + ' unchanged';
    box.appendChild(head);
    appendListSection(box, 'New Issues', (d.added || []).map(f => '[' + (f.severity || '').toUpperCase() + '] ' + f.title + ' (' + f.location + ')'));
    appendListSection(box, 'Fixed Issues', (d.fixed || []).map(f => '[' + (f.severity || '').toUpperCase() + '] ' + f.title + ' (' + f.location + ')'));
    out.appendChild(box);
  });

  document.getElementById('scanForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const status = document.getElementById('status');
    const bar = document.getElementById('scanBar');
    const b1 = document.getElementById('submitBtn');
    const b2 = document.getElementById('submitCodeBtn');
    const urlVal = state.mode === 'url' ? document.getElementById('url').value.trim() : '';
    const codeVal = state.mode === 'code' ? document.getElementById('codeDir').value.trim() : '';
    if (!urlVal && !codeVal) { status.className = 'status err'; status.textContent = 'Enter a target URL or project folder.'; return; }
    status.className = 'status'; status.textContent = 'Auditing… (deduplicating findings, checking TLS/headers, summarizing with AI)';
    bar.classList.remove('hidden'); b1.disabled = true; b2.disabled = true;
    try {
      const body = {
        url: urlVal || null,
        code_dir: codeVal || null,
        max_pages: parseInt(document.getElementById('maxPages').value || '8', 10),
        max_assets: parseInt(document.getElementById('maxAssets').value || '25', 10),
        run_bench: state.mode === 'url' && document.getElementById('runBench').checked,
        bench_requests: parseInt(document.getElementById('benchReq').value || '40', 10),
        bench_concurrency: parseInt(document.getElementById('benchConc').value || '5', 10),
        use_oss_tools: state.mode === 'code' && document.getElementById('useOssTools').checked,
        use_browser: state.mode === 'url' && document.getElementById('useBrowser').checked,
        respect_robots: document.getElementById('respectRobots').checked,
        use_ai: document.getElementById('useAi').checked,
        ai_provider: document.getElementById('aiProvider').value,
        ai_model: document.getElementById('aiModel').value.trim() || null,
      };
      const res = await fetch('/api/scan', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
      const data = await res.json();
      if (!res.ok) { status.className = 'status err'; status.textContent = data.error || 'Audit failed.'; return; }
      status.className = 'status ok';
      status.textContent = 'Complete — ' + data.overall_score + '/100 saved.';
      const repRes = await fetch('/api/reports/' + encodeURIComponent(data.json_report));
      const rep = await repRes.json();
      displayReportDashboard(rep, data.json_report);
      await loadReports();
    } catch (err) {
      status.className = 'status err'; status.textContent = String(err);
    } finally {
      bar.classList.add('hidden'); b1.disabled = false; b2.disabled = false;
    }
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
          const hm = line.match(/^#{1,4}\s+(.+)$/);
          if (hm) {
            const h4 = document.createElement('h4'); h4.textContent = hm[1].replace(/\*\*/g, '');
            container.appendChild(h4);
            return;
          }
          const boldParts = line.split(/(\*\*[^*]+\*\*)/g);
          for (const bp of boldParts) {
            if (bp.startsWith('**') && bp.endsWith('**') && bp.length > 4) {
              const st = document.createElement('strong'); st.textContent = bp.slice(2, -2);
              container.appendChild(st);
            } else if (bp) container.appendChild(document.createTextNode(bp));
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
  pushChat('assistant', 'Ready. Pick a saved report above and ask about fixes, headers, OWASP risks, or performance.', 'SentinelAudit Defensive Assistant');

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
    inp.value = ''; pushChat('user', q);
    const st = document.getElementById('chatStatus'); const sendBtn = document.getElementById('chatSendBtn');
    st.textContent = 'Thinking…'; sendBtn.disabled = true;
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
      pushChat('assistant', data.answer, shortModel(data.provider) + (data.latency_ms ? ' · ' + data.latency_ms + 'ms' : ''));
    } finally { st.textContent = ''; sendBtn.disabled = false; }
  });

  async function loadModels(discover) {
    const res = await fetch('/api/models?probe=1' + (discover ? '&discover=1' : ''));
    const data = await res.json();
    const providers = data.providers || {};
    const ol = providers.ollama || {};
    const olShort = ol.configured ? shortModel(ol.default_model) : 'offline';
    document.getElementById('dotOllama').className = 'dot' + (ol.configured ? ' ok' : '');
    const lblOl = document.getElementById('lblOllama');
    lblOl.textContent = olShort; lblOl.title = ol.default_model || '';
    const cloudReady = ['groq', 'openrouter', 'gemini', 'huggingface'].filter(k => (providers[k] || {}).configured).length;
    document.getElementById('dotCloud').className = 'dot' + (cloudReady > 0 ? ' ok' : '');
    document.getElementById('lblCloud').textContent = cloudReady + ' keys';
    const mob = document.getElementById('mobileStatus');
    if (mob) mob.textContent = 'Ollama: ' + olShort + ' · OSS: ' + (document.getElementById('lblTools').textContent || '0/7');

    const pc = document.getElementById('providerCards'); pc.innerHTML = '';
    for (const [name, info] of Object.entries(providers)) {
      const c = document.createElement('div'); c.className = 'stat';
      const l = document.createElement('div'); l.className = 'lbl'; l.textContent = name.toUpperCase();
      const s = document.createElement('div'); s.style.marginTop = '4px';
      const pill = document.createElement('span'); pill.className = 'pill' + (info.configured ? ' ready' : ''); pill.textContent = info.configured ? 'READY' : 'UNSET';
      const m = document.createElement('div'); m.className = 'meta'; m.style.marginTop = '5px'; m.textContent = shortModel(info.default_model); m.title = info.default_model || '';
      s.appendChild(pill); c.append(l, s, m); pc.appendChild(c);
    }

    const oChips = document.getElementById('ollamaChips'); oChips.innerHTML = '';
    const dList = document.getElementById('ollamaModelList'); dList.innerHTML = '';
    for (const mdl of (ol.local_models || [])) {
      const opt = document.createElement('option'); opt.value = mdl; dList.appendChild(opt);
      const b = document.createElement('button'); b.type = 'button'; b.className = 'chip' + (mdl === ol.default_model ? ' active' : '');
      b.textContent = shortModel(mdl); b.title = mdl;
      b.addEventListener('click', () => {
        document.getElementById('aiProvider').value = 'ollama';
        document.getElementById('aiModel').value = mdl;
        switchTab('audit');
      });
      oChips.appendChild(b);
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
            self._send_bytes(code, json.dumps(payload, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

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
                self._send_json(200, catalog_payload(probe_local="probe=1" in q, discover="discover=1" in q))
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
                ctype = (
                    "text/html; charset=utf-8" if name.endswith(".html")
                    else "application/json; charset=utf-8" if name.endswith(".json")
                    else "text/markdown; charset=utf-8"
                )
                self._send_bytes(200, target.read_bytes(), ctype)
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
                    self._send_json(
                        200,
                        remediate_finding(
                            finding,
                            provider=body.get("ai_provider") or None,
                            model=body.get("ai_model") or None,
                            base_url=body.get("ai_base_url") or None,
                        ),
                    )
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
                    self._send_json(
                        200,
                        chat_about_report(
                            report_obj,
                            str(body.get("question", "")),
                            history=body.get("history") if isinstance(body.get("history"), list) else None,
                            provider=body.get("ai_provider") or None,
                            model=body.get("ai_model") or None,
                            base_url=body.get("ai_base_url") or None,
                        ),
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
