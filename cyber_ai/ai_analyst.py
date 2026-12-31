from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any

from .models import AuditReport

HEADER_SNIPPETS = {
    "nginx": """add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "DENY" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
add_header Content-Security-Policy "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none';" always;
server_tokens off;""",
    "vercel_json": """{
  "headers": [
    {
      "source": "/(.*)",
      "headers": [
        { "key": "X-Content-Type-Options", "value": "nosniff" },
        { "key": "X-Frame-Options", "value": "DENY" },
        { "key": "Referrer-Policy", "value": "strict-origin-when-cross-origin" },
        { "key": "Permissions-Policy", "value": "camera=(), microphone=(), geolocation=()" },
        { "key": "Strict-Transport-Security", "value": "max-age=31536000; includeSubDomains" }
      ]
    }
  ]
}""",
    "express_helmet": """import helmet from "helmet";
app.disable("x-powered-by");
app.use(helmet());""",
}


def _build_redacted_digest(report: AuditReport) -> dict[str, Any]:
    """Strip any sensitive payloads; send strictly redacted metadata and top findings."""
    top_findings = [
        {
            "id": f.id,
            "category": f.category,
            "severity": f.severity,
            "title": f.title,
            "location": f.location,
            "remediation": f.remediation,
        }
        for f in report.findings[:35]
    ]
    return {
        "target": report.target,
        "overall_score": report.overall_score,
        "scores": report.scores,
        "severity_counts": report.severity_counts,
        "pages_scanned": report.pages_scanned,
        "files_scanned": report.files_scanned,
        "top_findings": top_findings,
        "benchmark": report.benchmark.to_dict() if report.benchmark else None,
    }


def _offline_analyst(report: AuditReport, fallback_reason: str = "") -> dict[str, Any]:
    counts = report.severity_counts
    crit = counts.get("critical", 0)
    high = counts.get("high", 0)
    med = counts.get("medium", 0)

    if report.overall_score >= 90 and crit == 0 and high == 0:
        verdict = "Strong defensive baseline with minor polish items remaining."
    elif report.overall_score >= 70 and crit == 0:
        verdict = "Solid foundation; resolve medium/high hygiene and config gaps before release."
    else:
        verdict = "Action required: address critical/high security, code, or availability issues first."

    seen_ids: set[str] = set()
    priorities: list[str] = []
    for f in report.findings:
        if f.id in seen_ids or f.severity == "info":
            continue
        seen_ids.add(f.id)
        priorities.append(f"[{f.severity.upper()}] {f.title} ({f.location}) — {f.remediation}")
        if len(priorities) >= 6:
            break

    correlations: list[str] = []
    ids = {f.id for f in report.findings}
    if "SEC_MISSING_CSP" in ids and ("QA_INLINE_CONSOLE_LOG" in ids or "CODE_JS_DANGEROUS_HTML" in ids):
        correlations.append(
            "Missing Content-Security-Policy combined with inline scripts or unsafe HTML sinks raises DOM-XSS risk."
        )
    if "SEC_MISSING_HSTS" in ids and "SEC_NO_HTTPS_REDIRECT" in ids:
        correlations.append(
            "Both HTTP->HTTPS redirect and HSTS are missing, leaving first-visit downgrade exposure."
        )
    if "PERF_NO_COMPRESSION" in ids and "PERF_RENDER_BLOCKING_JS" in ids:
        correlations.append(
            "Uncompressed HTML paired with render-blocking <head> scripts compounds slow first paint."
        )
    if "SEC_MISSING_SRI" in ids and "PERF_MANY_THIRD_PARTY_ORIGINS" in ids:
        correlations.append(
            "Multiple external origins without Subresource Integrity increase both latency and supply-chain exposure."
        )

    out: dict[str, Any] = {
        "provider": "offline-deterministic",
        "executive_summary": (
            f"Overall score: {report.overall_score}/100 ({crit} critical, {high} high, {med} medium). {verdict}"
        ),
        "top_priorities": priorities or ["No actionable medium+ issues detected across scanned targets."],
        "correlations": correlations,
        "recommended_header_templates": HEADER_SNIPPETS,
    }
    if fallback_reason:
        out["note"] = fallback_reason
    return out


def analyze_report(report: AuditReport, use_ai: bool = True, model: str | None = None) -> dict[str, Any]:
    """Synthesize prioritized defensive guidance using Gemini API when configured, else offline rules."""
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not use_ai or not api_key:
        reason = "GEMINI_API_KEY not set — used built-in deterministic analyst." if use_ai else "AI disabled via flag."
        return _offline_analyst(report, fallback_reason=reason)

    model_name = (model or os.environ.get("GEMINI_MODEL", "gemini-2.5-flash")).strip()
    digest = _build_redacted_digest(report)
    prompt = (
        "You are a defensive software quality, web performance, and application security engineer. "
        "Analyze ONLY the redacted audit JSON below and return strictly valid JSON with keys: "
        '"executive_summary" (string, 2-3 sentences), '
        '"top_priorities" (array of up to 6 concise strings ordered by impact), '
        '"correlations" (array of strings linking related risks), and '
        '"quick_wins" (array of up to 4 low-effort fixes). '
        "Stay strictly defensive: focus on remediation, hardening, bug fixes, and performance tuning. "
        "Do not generate exploit payloads or attack instructions.\n\n"
        f"AUDIT_JSON:\n{json.dumps(digest, ensure_ascii=False)}"
    )

    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent"
    payload = json.dumps(
        {
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": 0.2, "responseMimeType": "application/json"},
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        url,
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "x-goog-api-key": api_key,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = json.loads(resp.read().decode("utf-8", errors="replace"))
        text = (
            raw.get("candidates", [{}])[0]
            .get("content", {})
            .get("parts", [{}])[0]
            .get("text", "")
            .strip()
        )
        parsed = json.loads(text)
        return {
            "provider": f"gemini:{model_name}",
            "executive_summary": str(parsed.get("executive_summary", "")),
            "top_priorities": [str(x) for x in parsed.get("top_priorities", [])][:8],
            "correlations": [str(x) for x in parsed.get("correlations", [])][:6],
            "quick_wins": [str(x) for x in parsed.get("quick_wins", [])][:6],
            "recommended_header_templates": HEADER_SNIPPETS,
        }
    except (urllib.error.URLError, TimeoutError, KeyError, json.JSONDecodeError, ValueError) as exc:
        return _offline_analyst(report, fallback_reason=f"Gemini API fallback ({type(exc).__name__}: {exc})")
