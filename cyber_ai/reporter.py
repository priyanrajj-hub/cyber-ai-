from __future__ import annotations

import html
import json
import re
from pathlib import Path

from .models import AuditReport

SEVERITY_COLORS = {
    "critical": "#ff4d5a",
    "high": "#ff8f3f",
    "medium": "#f5c542",
    "low": "#57b8ff",
    "info": "#9aa4b2",
}


def safe_slug(value: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "_", value.strip()).strip("._-")
    return (cleaned or "report")[:64]


def render_markdown(report: AuditReport) -> str:
    lines: list[str] = [
        f"# SentinelAudit Report — `{report.target}`",
        "",
        f"- **Generated:** {report.generated_at}",
        f"- **Overall Score:** **{report.overall_score}/100**",
        f"- **Pages Scanned:** {report.pages_scanned} | **Assets Checked:** {report.assets_checked} | **Files Scanned:** {report.files_scanned}",
        f"- **Severity Counts:** Critical `{report.severity_counts.get('critical', 0)}` | "
        f"High `{report.severity_counts.get('high', 0)}` | "
        f"Medium `{report.severity_counts.get('medium', 0)}` | "
        f"Low `{report.severity_counts.get('low', 0)}` | "
        f"Info `{report.severity_counts.get('info', 0)}`",
        "",
    ]

    if report.scores:
        lines.append("## Category Scores")
        lines.append("")
        lines.append("| Category | Score |")
        lines.append("| --- | ---: |")
        for cat, score in report.scores.items():
            lines.append(f"| {cat.title()} | {score}/100 |")
        lines.append("")

    if report.ai_summary:
        lines.append(f"## Analyst Summary (`{report.ai_summary.get('provider', 'offline')}`)")
        lines.append("")
        lines.append(report.ai_summary.get("executive_summary", ""))
        lines.append("")
        priorities = report.ai_summary.get("top_priorities") or []
        if priorities:
            lines.append("### Top Priorities")
            for p in priorities:
                lines.append(f"- {p}")
            lines.append("")
        correlations = report.ai_summary.get("correlations") or []
        if correlations:
            lines.append("### Correlated Risks")
            for c in correlations:
                lines.append(f"- {c}")
            lines.append("")
        quick_wins = report.ai_summary.get("quick_wins") or []
        if quick_wins:
            lines.append("### Quick Wins")
            for q in quick_wins:
                lines.append(f"- {q}")
            lines.append("")
        standards = report.ai_summary.get("standards_mapped") or []
        if standards:
            lines.append("### OWASP / Standards Mapped")
            for s in standards:
                lines.append(f"- {s}")
            lines.append("")

    if report.tls_info and report.tls_info.enabled:
        t = report.tls_info
        lines.extend(
            [
                "## TLS Certificate",
                "",
                f"- **Protocol:** {t.protocol} | **Cipher:** {t.cipher}",
                f"- **Verified:** {t.verified} | **Issuer:** {t.issuer_cn or 'N/A'} | **Days Left:** {t.days_remaining}",
                "",
            ]
        )

    if report.timings:
        lines.extend(
            [
                "## Page Timings",
                "",
                "| URL | Status | DNS (ms) | TCP (ms) | TLS (ms) | TTFB (ms) | Total (ms) | Size (B) | Encoding |",
                "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
            ]
        )
        for tm in report.timings:
            lines.append(
                f"| `{tm.final_url}` | {tm.status_code} | {tm.dns_ms} | {tm.tcp_ms} | {tm.tls_ms} | "
                f"{tm.ttfb_ms} | {tm.total_ms} | {tm.transfer_bytes} | {tm.content_encoding or 'none'} |"
            )
        lines.append("")

    if report.benchmark:
        b = report.benchmark
        lines.extend(
            [
                "## Loopback Load Benchmark",
                "",
                f"- **Target:** `{b.target_url}` ({b.total_requests} req, concurrency {b.concurrency})",
                f"- **Throughput:** {b.rps} req/s | **Duration:** {b.duration_s}s | **OK/Fail:** {b.succeeded}/{b.failed}",
                f"- **Latency (ms):** min `{b.min_ms}` | avg `{b.avg_ms}` | p50 `{b.p50_ms}` | p95 `{b.p95_ms}` | p99 `{b.p99_ms}` | max `{b.max_ms}`",
                "",
            ]
        )

    lines.append("## Findings")
    lines.append("")
    if not report.findings:
        lines.append("No issues detected.")
    else:
        for f in report.findings:
            ref = f" ({f.reference})" if f.reference else ""
            lines.append(f"### [{f.severity.upper()}] {f.title}{ref}")
            lines.append(f"- **Rule:** `{f.id}` | **Category:** `{f.category}` | **Location:** `{f.location}`")
            lines.append(f"- **Issue:** {f.description}")
            if f.evidence:
                lines.append(f"- **Evidence:** `{f.evidence}`")
            lines.append(f"- **Fix:** {f.remediation}")
            lines.append("")

    if report.notes:
        lines.append("## Notes")
        for n in report.notes:
            lines.append(f"- {n}")
        lines.append("")

    return "\n".join(lines)


def render_html(report: AuditReport) -> str:
    esc = html.escape
    score_cards = []
    for cat, score in report.scores.items():
        color = "#34d399" if score >= 85 else "#f5c542" if score >= 65 else "#ff5c6c"
        score_cards.append(
            f'<div class="card stat"><div class="label">{esc(cat.upper())}</div>'
            f'<div class="val" style="color:{color}">{score}<span class="denom">/100</span></div></div>'
        )

    rows = []
    for f in report.findings:
        sev_color = SEVERITY_COLORS.get(f.severity, "#9aa4b2")
        ev_block = f'<div class="meta"><strong>Evidence:</strong> <code>{esc(f.evidence)}</code></div>' if f.evidence else ""
        ref_badge = f' <span class="pill subtle">{esc(f.reference)}</span>' if f.reference else ""
        rows.append(
            f'<article class="finding" data-cat="{esc(f.category)}" data-sev="{esc(f.severity)}">'
            f'<div class="finding-head">'
            f'<span class="pill" style="background:{sev_color}22;color:{sev_color};border-color:{sev_color}66">{esc(f.severity.upper())}</span>'
            f'<span class="pill subtle">{esc(f.category)}</span>{ref_badge}'
            f'<h3>{esc(f.title)}</h3>'
            f'</div>'
            f'<div class="meta"><strong>Location:</strong> <code>{esc(f.location)}</code> &middot; <strong>Rule:</strong> <code>{esc(f.id)}</code></div>'
            f'<p>{esc(f.description)}</p>'
            f'{ev_block}'
            f'<div class="fix"><strong>Fix:</strong> {esc(f.remediation)}</div>'
            f'</article>'
        )

    timing_rows = "".join(
        f"<tr><td><code>{esc(t.final_url)}</code></td><td>{t.status_code}</td>"
        f"<td>{t.dns_ms}</td><td>{t.tcp_ms}</td><td>{t.tls_ms}</td><td>{t.ttfb_ms}</td>"
        f"<td>{t.total_ms}</td><td>{t.transfer_bytes:,}</td><td>{esc(t.content_encoding or 'none')}</td></tr>"
        for t in report.timings
    )
    timings_section = (
        '<section class="panel"><h2>Page Timings (ms)</h2>'
        '<div class="table-wrap"><table><thead><tr>'
        '<th>URL</th><th>Status</th><th>DNS</th><th>TCP</th><th>TLS</th><th>TTFB</th><th>Total</th><th>Bytes</th><th>Encoding</th>'
        f"</tr></thead><tbody>{timing_rows}</tbody></table></div></section>"
        if report.timings
        else ""
    )

    bench_section = ""
    if report.benchmark:
        b = report.benchmark
        bench_section = (
            '<section class="panel"><h2>Loopback Load Benchmark</h2>'
            f'<p class="muted">{esc(b.target_url)} &middot; {b.total_requests} requests &middot; concurrency {b.concurrency} &middot; {b.duration_s}s</p>'
            '<div class="grid">'
            f'<div class="card stat"><div class="label">THROUGHPUT</div><div class="val">{b.rps} <span class="denom">req/s</span></div></div>'
            f'<div class="card stat"><div class="label">P50</div><div class="val">{b.p50_ms} <span class="denom">ms</span></div></div>'
            f'<div class="card stat"><div class="label">P95</div><div class="val">{b.p95_ms} <span class="denom">ms</span></div></div>'
            f'<div class="card stat"><div class="label">P99</div><div class="val">{b.p99_ms} <span class="denom">ms</span></div></div>'
            f'<div class="card stat"><div class="label">OK / FAIL</div><div class="val">{b.succeeded}/{b.failed}</div></div>'
            '</div></section>'
        )

    ai = report.ai_summary or {}
    priorities_html = "".join(f"<li>{esc(str(p))}</li>" for p in (ai.get("top_priorities") or []))
    corr_html = "".join(f"<li>{esc(str(c))}</li>" for c in (ai.get("correlations") or []))
    qw_html = "".join(f"<li>{esc(str(q))}</li>" for q in (ai.get("quick_wins") or []))
    std_html = "".join(f"<li>{esc(str(s))}</li>" for s in (ai.get("standards_mapped") or []))
    ai_templates = ai.get("recommended_header_templates") or {}
    templates_html = "".join(
        f"<details><summary>{esc(k)}</summary><pre><code>{esc(v)}</code></pre></details>"
        for k, v in ai_templates.items()
    )
    overall_color = "#34d399" if report.overall_score >= 85 else "#f5c542" if report.overall_score >= 65 else "#ff5c6c"
    notes_html = "".join(f"<li>{esc(n)}</li>" for n in report.notes)
    notes_section = f'<section class="panel"><h2>Notes</h2><ul>{notes_html}</ul></section>' if notes_html else ""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SentinelAudit Report — {esc(report.target)}</title>
<style>
  :root {{
    --bg: #0b0f14; --panel: #121821; --card: #171f2b; --border: #243041;
    --text: #e6edf3; --muted: #93a1b5; --accent: #38bdf8;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }}
  .wrap {{ max-width: 1120px; margin: 0 auto; padding: 28px 20px 64px; }}
  header {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 16px; border-bottom: 1px solid var(--border); padding-bottom: 18px; margin-bottom: 24px; }}
  h1 {{ margin: 0; font-size: 1.5rem; letter-spacing: -0.02em; }}
  h2 {{ margin: 0 0 12px; font-size: 1.1rem; }}
  h3 {{ margin: 0; font-size: 0.98rem; font-weight: 600; }}
  .muted {{ color: var(--muted); font-size: 0.88rem; margin: 4px 0 0; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 20px; }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }}
  .stat .label {{ font-size: 0.72rem; letter-spacing: 0.08em; color: var(--muted); font-weight: 600; }}
  .stat .val {{ font-size: 1.7rem; font-weight: 700; margin-top: 4px; }}
  .stat .denom {{ font-size: 0.85rem; color: var(--muted); font-weight: 500; }}
  .panel {{ background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 18px 20px; margin-bottom: 18px; }}
  .pill {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.7rem; font-weight: 700; border: 1px solid var(--border); letter-spacing: 0.04em; }}
  .pill.subtle {{ color: var(--muted); background: #1c2633; }}
  .filters {{ display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }}
  select {{ background: var(--card); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 6px 10px; font-size: 0.88rem; }}
  .finding {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; margin-bottom: 10px; }}
  .finding-head {{ display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-bottom: 6px; }}
  .finding p {{ margin: 6px 0; font-size: 0.92rem; color: #cfd9e6; }}
  .meta {{ font-size: 0.82rem; color: var(--muted); overflow-wrap: anywhere; }}
  .fix {{ margin-top: 8px; font-size: 0.88rem; background: #0f241e; border: 1px solid #1e4b3c; border-radius: 8px; padding: 8px 10px; color: #b7f5dc; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.84em; background: #0e141c; padding: 1px 5px; border-radius: 4px; }}
  pre {{ background: #0b0f14; border: 1px solid var(--border); border-radius: 8px; padding: 12px; overflow-x: auto; font-size: 0.82rem; }}
  pre code {{ background: none; padding: 0; }}
  details {{ margin-top: 8px; }}
  summary {{ cursor: pointer; color: var(--accent); font-size: 0.9rem; font-weight: 600; }}
  .table-wrap {{ overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.84rem; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }}
  th {{ color: var(--muted); font-size: 0.76rem; text-transform: uppercase; letter-spacing: 0.05em; }}
  ul {{ margin: 6px 0 0 18px; padding: 0; }}
  li {{ margin-bottom: 4px; font-size: 0.91rem; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>SentinelAudit Defensive Report</h1>
      <p class="muted">{esc(report.target)} &middot; {esc(report.generated_at)} &middot; Pages: {report.pages_scanned} &middot; Assets: {report.assets_checked} &middot; Files: {report.files_scanned}</p>
    </div>
    <div class="card stat" style="min-width:140px;text-align:center">
      <div class="label">OVERALL</div>
      <div class="val" style="color:{overall_color}">{report.overall_score}<span class="denom">/100</span></div>
    </div>
  </header>

  <div class="grid">
    {"".join(score_cards)}
    <div class="card stat"><div class="label">CRITICAL / HIGH</div><div class="val" style="color:#ff8f3f">{report.severity_counts.get('critical', 0)} / {report.severity_counts.get('high', 0)}</div></div>
    <div class="card stat"><div class="label">MED / LOW / INFO</div><div class="val" style="color:#f5c542;font-size:1.35rem">{report.severity_counts.get('medium', 0)} / {report.severity_counts.get('low', 0)} / {report.severity_counts.get('info', 0)}</div></div>
  </div>

  <section class="panel">
    <h2>Analyst Summary <span class="pill subtle">{esc(str(ai.get('provider', 'offline')))}</span></h2>
    <p>{esc(str(ai.get('executive_summary', '')))}</p>
    {"<h3>Top Priorities</h3><ul>" + priorities_html + "</ul>" if priorities_html else ""}
    {"<h3>Correlated Risks</h3><ul>" + corr_html + "</ul>" if corr_html else ""}
    {"<h3>Quick Wins</h3><ul>" + qw_html + "</ul>" if qw_html else ""}
    {"<h3>OWASP / Standards Mapped</h3><ul>" + std_html + "</ul>" if std_html else ""}
    {templates_html}
  </section>

  {timings_section}
  {bench_section}

  <section class="panel">
    <h2>Findings ({len(report.findings)})</h2>
    <div class="filters">
      <select id="sevFilter" aria-label="Filter by severity">
        <option value="">All severities</option>
        <option value="critical">Critical</option>
        <option value="high">High</option>
        <option value="medium">Medium</option>
        <option value="low">Low</option>
        <option value="info">Info</option>
      </select>
      <select id="catFilter" aria-label="Filter by category">
        <option value="">All categories</option>
        <option value="security">Security</option>
        <option value="qa">QA</option>
        <option value="performance">Performance</option>
        <option value="code">Code</option>
        <option value="browser">Browser</option>
      </select>
    </div>
    <div id="findingsList">
      {"".join(rows) if rows else '<p class="muted">No issues detected.</p>'}
    </div>
  </section>
  {notes_section}
</div>
<script>
  const sev = document.getElementById('sevFilter');
  const cat = document.getElementById('catFilter');
  function applyFilters() {{
    const s = sev.value, c = cat.value;
    document.querySelectorAll('.finding').forEach(el => {{
      const ok = (!s || el.dataset.sev === s) && (!c || el.dataset.cat === c);
      el.style.display = ok ? '' : 'none';
    }});
  }}
  sev.addEventListener('change', applyFilters);
  cat.addEventListener('change', applyFilters);
</script>
</body>
</html>"""


def write_reports(report: AuditReport, out_dir: str | Path, stem: str | None = None) -> dict[str, Path]:
    target_dir = Path(out_dir).expanduser().resolve()
    target_dir.mkdir(parents=True, exist_ok=True)
    name = safe_slug(stem or f"audit_{report.target}")
    json_path = target_dir / f"{name}.json"
    md_path = target_dir / f"{name}.md"
    html_path = target_dir / f"{name}.html"

    json_path.write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    html_path.write_text(render_html(report), encoding="utf-8")
    return {"json": json_path, "markdown": md_path, "html": html_path}
