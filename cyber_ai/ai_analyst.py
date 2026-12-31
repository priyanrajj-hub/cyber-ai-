from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from typing import Any

from .model_catalog import (
    DEFAULT_ENDPOINTS,
    DEFAULT_MODELS,
    SUPPORTED_PROVIDERS,
    probe_ollama_models,
)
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

OWASP_HINTS: dict[str, str] = {
    "SEC_NO_HTTPS": "OWASP A02:2021 Cryptographic Failures",
    "SEC_TLS_EXPIRED": "OWASP A02:2021 Cryptographic Failures",
    "SEC_TLS_INVALID_CERT": "OWASP A02:2021 Cryptographic Failures",
    "SEC_TLS_LEGACY_PROTOCOL": "OWASP A02:2021 Cryptographic Failures",
    "SEC_MISSING_HSTS": "OWASP A05:2021 Security Misconfiguration",
    "SEC_MISSING_CSP": "OWASP A05:2021 Security Misconfiguration",
    "SEC_CSP_UNSAFE_EVAL": "OWASP A03:2021 Injection / A05:2021",
    "SEC_CSP_UNSAFE_INLINE_SCRIPT": "OWASP A03:2021 Injection / A05:2021",
    "SEC_MISSING_FRAME_PROTECTION": "OWASP A05:2021 Security Misconfiguration",
    "SEC_CORS_WILDCARD_CREDENTIALS": "OWASP A01:2021 Broken Access Control",
    "SEC_COOKIE_FLAGS": "OWASP A07:2021 Auth & Session Management",
    "SEC_MIXED_CONTENT": "OWASP A02:2021 Cryptographic Failures",
    "SEC_MISSING_SRI": "OWASP A08:2021 Software & Data Integrity",
    "CODE_SQL_FSTRING": "OWASP A03:2021 Injection (CWE-89)",
    "CODE_PY_SHELL_TRUE": "OWASP A03:2021 Injection (CWE-78)",
    "CODE_JS_DANGEROUS_HTML": "OWASP A03:2021 Injection (CWE-79)",
    "CODE_PRIVATE_KEY": "OWASP A07:2021 Secrets Exposure (CWE-798)",
    "CODE_AWS_KEY": "OWASP A07:2021 Secrets Exposure (CWE-798)",
    "CODE_GITHUB_TOKEN": "OWASP A07:2021 Secrets Exposure (CWE-798)",
    "CODE_GENERIC_SECRET_ASSIGN": "OWASP A07:2021 Secrets Exposure (CWE-798)",
    "DEP_NPM_UNPINNED": "OWASP A06:2021 Vulnerable/Outdated Components",
    "CI_UNSAFE_EVENT_INTERP": "OWASP A03:2021 CI Script Injection (CWE-78)",
}

THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", re.DOTALL | re.IGNORECASE)
FENCE_RE = re.compile(r"^```(?:json)?\s*(.*?)\s*```$", re.DOTALL | re.IGNORECASE)

DEFENSIVE_SYSTEM_PROMPT = (
    "You are a defensive software quality, web performance, and application security engineer. "
    "Analyze ONLY the redacted audit JSON provided by the user and return strictly valid JSON with keys: "
    '"executive_summary" (string, 2-3 sentences), '
    '"top_priorities" (array of up to 6 concise strings ordered by impact), '
    '"correlations" (array of strings linking related risks), and '
    '"quick_wins" (array of up to 4 low-effort fixes). '
    "Stay strictly defensive: focus on remediation, hardening, bug fixes, OWASP/CWE context, and performance tuning. "
    "Never generate exploit payloads, vulnerability scanning commands, or attack instructions."
)


def _validate_base_url(url: str) -> str:
    cleaned = url.strip().rstrip("/")
    if not cleaned.startswith(("http://", "https://")):
        raise ValueError(f"Unsupported AI endpoint URL '{url}'. Must start with http:// or https://.")
    return cleaned


def _extract_json_object(raw_text: str) -> dict[str, Any]:
    """Extract a JSON object even if a reasoning model emits <think> blocks or markdown fences."""
    cleaned = THINK_BLOCK_RE.sub("", raw_text or "").strip()
    fence = FENCE_RE.match(cleaned)
    if fence:
        cleaned = fence.group(1).strip()
    try:
        parsed = json.loads(cleaned)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass
    start = cleaned.find("{")
    end = cleaned.rfind("}")
    if start != -1 and end > start:
        parsed = json.loads(cleaned[start : end + 1])
        if isinstance(parsed, dict):
            return parsed
    raise ValueError("Model output did not contain a valid JSON object.")


def _normalize_ai_result(provider_label: str, parsed: dict[str, Any]) -> dict[str, Any]:
    return {
        "provider": provider_label,
        "executive_summary": str(parsed.get("executive_summary", "")).strip(),
        "top_priorities": [str(x) for x in parsed.get("top_priorities", [])][:8],
        "correlations": [str(x) for x in parsed.get("correlations", [])][:6],
        "quick_wins": [str(x) for x in parsed.get("quick_wins", [])][:6],
        "recommended_header_templates": HEADER_SNIPPETS,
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
            "reference": f.reference or OWASP_HINTS.get(f.id, ""),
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
    owasp_seen: list[str] = []
    for f in report.findings:
        hint = OWASP_HINTS.get(f.id)
        if hint and hint not in owasp_seen:
            owasp_seen.append(hint)
        if f.id in seen_ids or f.severity == "info":
            continue
        seen_ids.add(f.id)
        tag = f" [{hint}]" if hint else ""
        priorities.append(f"[{f.severity.upper()}]{tag} {f.title} ({f.location}) — {f.remediation}")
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
    if "QA_INLINE_EVENT_HANDLERS" in ids and ("SEC_MISSING_CSP" in ids or "SEC_CSP_UNSAFE_INLINE_SCRIPT" in ids):
        correlations.append(
            "Inline DOM event handlers prevent enforcing a strict nonce-based CSP without refactoring to addEventListener."
        )

    out: dict[str, Any] = {
        "provider": "offline-deterministic",
        "executive_summary": (
            f"Overall score: {report.overall_score}/100 ({crit} critical, {high} high, {med} medium). {verdict}"
        ),
        "top_priorities": priorities or ["No actionable medium+ issues detected across scanned targets."],
        "correlations": correlations,
        "standards_mapped": owasp_seen[:8],
        "recommended_header_templates": HEADER_SNIPPETS,
    }
    if fallback_reason:
        out["note"] = fallback_reason
    return out


def _call_gemini(digest: dict[str, Any], model: str, api_key: str, timeout: float = 25.0) -> dict[str, Any]:
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    prompt = f"{DEFENSIVE_SYSTEM_PROMPT}\n\nAUDIT_JSON:\n{json.dumps(digest, ensure_ascii=False)}"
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
        headers={"Content-Type": "application/json", "x-goog-api-key": api_key},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = json.loads(resp.read().decode("utf-8", errors="replace"))
    text = (
        raw.get("candidates", [{}])[0]
        .get("content", {})
        .get("parts", [{}])[0]
        .get("text", "")
        .strip()
    )
    return _normalize_ai_result(f"gemini:{model}", _extract_json_object(text))


def _call_ollama(digest: dict[str, Any], model: str, base_url: str, timeout: float = 60.0) -> dict[str, Any]:
    endpoint = f"{_validate_base_url(base_url)}/api/chat"
    payload = json.dumps(
        {
            "model": model,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0.2},
            "messages": [
                {"role": "system", "content": DEFENSIVE_SYSTEM_PROMPT},
                {"role": "user", "content": f"AUDIT_JSON:\n{json.dumps(digest, ensure_ascii=False)}"},
            ],
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=payload,
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = json.loads(resp.read().decode("utf-8", errors="replace"))
    text = str((raw.get("message") or {}).get("content", "")).strip()
    return _normalize_ai_result(f"ollama:{model}", _extract_json_object(text))


def _call_openai_compat(
    provider_name: str,
    digest: dict[str, Any],
    model: str,
    base_url: str,
    api_key: str = "",
    timeout: float = 35.0,
) -> dict[str, Any]:
    endpoint = f"{_validate_base_url(base_url)}/chat/completions"
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    if provider_name == "openrouter":
        headers["X-Title"] = "SentinelAudit"
    payload = json.dumps(
        {
            "model": model,
            "temperature": 0.2,
            "messages": [
                {"role": "system", "content": DEFENSIVE_SYSTEM_PROMPT},
                {"role": "user", "content": f"AUDIT_JSON:\n{json.dumps(digest, ensure_ascii=False)}"},
            ],
        }
    ).encode("utf-8")
    req = urllib.request.Request(endpoint, data=payload, method="POST", headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = json.loads(resp.read().decode("utf-8", errors="replace"))
    choices = raw.get("choices") or [{}]
    content = (choices[0].get("message") or {}).get("content", "")
    if isinstance(content, list):
        content = "".join(str(part.get("text", "")) for part in content if isinstance(part, dict))
    return _normalize_ai_result(f"{provider_name}:{model}", _extract_json_object(str(content)))


def _resolve_auto_provider(base_url_override: str | None = None) -> tuple[str, str]:
    """Select the best available free/local provider without probing remote hosts."""
    env_provider = os.environ.get("AI_PROVIDER", "").strip().lower()
    if env_provider and env_provider in SUPPORTED_PROVIDERS and env_provider != "auto":
        return env_provider, "from AI_PROVIDER"

    if base_url_override or os.environ.get("OPENAI_COMPAT_BASE_URL", "").strip():
        return "openai_compat", "from OPENAI_COMPAT_BASE_URL"

    ollama_host = os.environ.get("OLLAMA_HOST", DEFAULT_ENDPOINTS["ollama"]).strip()
    if os.environ.get("OLLAMA_MODEL", "").strip():
        return "ollama", "from OLLAMA_MODEL"
    reachable, local_models = probe_ollama_models(ollama_host, timeout=0.6)
    if reachable and local_models:
        return "ollama", f"detected local Ollama ({local_models[0]})"

    if os.environ.get("GROQ_API_KEY", "").strip():
        return "groq", "from GROQ_API_KEY"
    if os.environ.get("OPENROUTER_API_KEY", "").strip():
        return "openrouter", "from OPENROUTER_API_KEY"
    if os.environ.get("HF_TOKEN", "").strip():
        return "huggingface", "from HF_TOKEN"
    if os.environ.get("GEMINI_API_KEY", "").strip():
        return "gemini", "from GEMINI_API_KEY"
    return "offline", "no local Ollama or free-tier API key configured"


def _scrub_secret(msg: str, secret: str) -> str:
    if secret and len(secret) >= 4:
        return msg.replace(secret, "***REDACTED***")
    return msg


def analyze_report(
    report: AuditReport,
    use_ai: bool = True,
    model: str | None = None,
    provider: str | None = None,
    base_url: str | None = None,
) -> dict[str, Any]:
    """Synthesize prioritized defensive guidance using open-weight local or free-tier cloud LLMs."""
    if not use_ai:
        return _offline_analyst(report, fallback_reason="AI disabled via flag.")

    selected = (provider or os.environ.get("AI_PROVIDER", "auto")).strip().lower()
    if selected not in SUPPORTED_PROVIDERS:
        return _offline_analyst(
            report,
            fallback_reason=f"Unsupported provider '{selected}'. Choose from: {', '.join(SUPPORTED_PROVIDERS)}.",
        )

    if selected == "auto":
        selected, _reason = _resolve_auto_provider(base_url_override=base_url)

    if selected == "offline":
        return _offline_analyst(
            report,
            fallback_reason="No local Ollama server or free-tier API key configured — used deterministic analyst.",
        )

    digest = _build_redacted_digest(report)
    secret_for_scrub = ""

    try:
        if selected == "gemini":
            secret_for_scrub = os.environ.get("GEMINI_API_KEY", "").strip()
            if not secret_for_scrub:
                return _offline_analyst(report, fallback_reason="GEMINI_API_KEY not set.")
            mdl = (model or os.environ.get("GEMINI_MODEL", DEFAULT_MODELS["gemini"])).strip()
            return _call_gemini(digest, mdl, secret_for_scrub)

        if selected == "ollama":
            endpoint = (base_url or os.environ.get("OLLAMA_HOST", DEFAULT_ENDPOINTS["ollama"])).strip()
            mdl = (model or os.environ.get("OLLAMA_MODEL", "")).strip()
            if not mdl:
                reachable, local_models = probe_ollama_models(endpoint, timeout=1.0)
                mdl = local_models[0] if reachable and local_models else DEFAULT_MODELS["ollama"]
            return _call_ollama(digest, mdl, endpoint)

        if selected == "groq":
            secret_for_scrub = os.environ.get("GROQ_API_KEY", "").strip()
            if not secret_for_scrub:
                return _offline_analyst(report, fallback_reason="GROQ_API_KEY not set.")
            endpoint = (base_url or DEFAULT_ENDPOINTS["groq"]).strip()
            mdl = (model or os.environ.get("GROQ_MODEL", DEFAULT_MODELS["groq"])).strip()
            return _call_openai_compat("groq", digest, mdl, endpoint, api_key=secret_for_scrub)

        if selected == "openrouter":
            secret_for_scrub = os.environ.get("OPENROUTER_API_KEY", "").strip()
            if not secret_for_scrub:
                return _offline_analyst(report, fallback_reason="OPENROUTER_API_KEY not set.")
            endpoint = (base_url or DEFAULT_ENDPOINTS["openrouter"]).strip()
            mdl = (model or os.environ.get("OPENROUTER_MODEL", DEFAULT_MODELS["openrouter"])).strip()
            return _call_openai_compat("openrouter", digest, mdl, endpoint, api_key=secret_for_scrub)

        if selected == "huggingface":
            secret_for_scrub = os.environ.get("HF_TOKEN", "").strip()
            if not secret_for_scrub:
                return _offline_analyst(report, fallback_reason="HF_TOKEN not set.")
            endpoint = (base_url or DEFAULT_ENDPOINTS["huggingface"]).strip()
            mdl = (model or os.environ.get("HF_MODEL", DEFAULT_MODELS["huggingface"])).strip()
            return _call_openai_compat("huggingface", digest, mdl, endpoint, api_key=secret_for_scrub)

        if selected == "openai_compat":
            endpoint = (base_url or os.environ.get("OPENAI_COMPAT_BASE_URL", "")).strip()
            if not endpoint:
                return _offline_analyst(report, fallback_reason="OPENAI_COMPAT_BASE_URL not set.")
            secret_for_scrub = os.environ.get("OPENAI_COMPAT_API_KEY", "").strip()
            mdl = (model or os.environ.get("OPENAI_COMPAT_MODEL", DEFAULT_MODELS["openai_compat"])).strip()
            return _call_openai_compat("openai_compat", digest, mdl, endpoint, api_key=secret_for_scrub)

        return _offline_analyst(report, fallback_reason=f"Unhandled provider '{selected}'.")
    except (urllib.error.URLError, TimeoutError, OSError, KeyError, json.JSONDecodeError, ValueError) as exc:
        safe_err = _scrub_secret(f"{type(exc).__name__}: {exc}", secret_for_scrub)
        return _offline_analyst(report, fallback_reason=f"{selected} fallback ({safe_err})")
