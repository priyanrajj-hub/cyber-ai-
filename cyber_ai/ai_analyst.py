from __future__ import annotations

import collections
import hashlib
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .model_catalog import (
    DEFAULT_ENDPOINTS,
    DEFAULT_MODELS,
    SUPPORTED_PROVIDERS,
    _is_hosted,
    best_ollama_model,
    probe_ollama_models,
)
from .models import AuditReport

CACHE_MAX_ITEMS = 64
_CACHE_LOCK = threading.Lock()
_RESULT_CACHE: collections.OrderedDict[str, tuple[float, dict[str, Any]]] = collections.OrderedDict()
_DISK_LOADED = False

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
    "Analyze ONLY the grouped, redacted audit JSON below and return strictly valid JSON with keys: "
    '"executive_summary" (string, 2-3 sentences), '
    '"top_priorities" (array of up to 6 concise strings ordered by impact), '
    '"correlations" (array of up to 4 strings linking related risks), and '
    '"quick_wins" (array of up to 4 low-effort fixes). '
    "Only cite issues present in the JSON; do not invent missing files or controls. "
    "Do not call medium/low/info findings 'critical' when counts.critical and counts.high are 0. "
    "Stay strictly defensive: focus on remediation, hardening, bug fixes, OWASP/CWE context, and performance tuning. "
    "Never generate exploit payloads, vulnerability scanning commands, or attack instructions."
)

DEFENSIVE_CHAT_PROMPT = (
    "You are SentinelAudit, a strictly defensive cybersecurity, QA, and performance advisor. "
    "Answer the user's question concisely using the redacted audit report context provided. "
    "Provide actionable fixes, server header snippets, code patches, and OWASP/CWE explanations. "
    "Never generate exploit payloads, offensive attack steps, or vulnerability-scanning commands."
)

DEFENSIVE_PATCH_PROMPT = (
    "You are SentinelAudit, a strictly defensive remediation engineer. "
    "Given ONE redacted audit finding JSON object, return strictly valid JSON with keys: "
    '"explanation" (string, 1-2 concise sentences on why this matters), '
    '"snippet" (string, exact defensive fix config/header/code snippet), '
    '"verify" (string, safe local or curl -I verification step). '
    "Never generate exploit payloads or attack instructions."
)


def _cache_ttl() -> float:
    return 3600.0 if _is_hosted() else 86400.0


def _disk_cache_path() -> Path | None:
    if _is_hosted():
        return None
    return Path.home() / ".cache" / "sentinelaudit" / "ai_cache.json"


def _load_disk_cache_once() -> None:
    global _DISK_LOADED
    if _DISK_LOADED:
        return
    _DISK_LOADED = True
    path = _disk_cache_path()
    if path is None or not path.exists():
        return
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        now = time.time()
        ttl = _cache_ttl()
        if isinstance(raw, dict):
            for k, v in raw.items():
                if isinstance(v, list) and len(v) == 2 and isinstance(v[1], dict) and now - float(v[0]) <= ttl:
                    _RESULT_CACHE[k] = (float(v[0]), v[1])
    except Exception:
        pass


def _persist_disk_cache() -> None:
    path = _disk_cache_path()
    if path is None:
        return
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {k: [ts, val] for k, (ts, val) in list(_RESULT_CACHE.items())[-CACHE_MAX_ITEMS:]}
        path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    except Exception:
        pass


def clear_ai_cache(clear_disk: bool = False) -> None:
    with _CACHE_LOCK:
        _RESULT_CACHE.clear()
        if clear_disk:
            p = _disk_cache_path()
            if p is not None and p.exists():
                try:
                    p.unlink()
                except OSError:
                    pass


def _cache_get(key: str) -> dict[str, Any] | None:
    now = time.time()
    ttl = _cache_ttl()
    with _CACHE_LOCK:
        _load_disk_cache_once()
        entry = _RESULT_CACHE.get(key)
        if not entry:
            return None
        ts, val = entry
        if now - ts > ttl:
            _RESULT_CACHE.pop(key, None)
            return None
        _RESULT_CACHE.move_to_end(key)
        cloned = dict(val)
        cloned["cached"] = True
        return cloned


def _cache_put(key: str, val: dict[str, Any]) -> None:
    with _CACHE_LOCK:
        _load_disk_cache_once()
        _RESULT_CACHE[key] = (time.time(), dict(val))
        _RESULT_CACHE.move_to_end(key)
        while len(_RESULT_CACHE) > CACHE_MAX_ITEMS:
            _RESULT_CACHE.popitem(last=False)
        _persist_disk_cache()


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


def _strip_think(raw_text: str) -> str:
    return THINK_BLOCK_RE.sub("", raw_text or "").strip()


def _normalize_ai_result(provider_label: str, parsed: dict[str, Any], latency_ms: int = 0) -> dict[str, Any]:
    return {
        "provider": provider_label,
        "executive_summary": str(parsed.get("executive_summary", "")).strip(),
        "top_priorities": [str(x) for x in parsed.get("top_priorities", [])][:8],
        "correlations": [str(x) for x in parsed.get("correlations", [])][:6],
        "quick_wins": [str(x) for x in parsed.get("quick_wins", [])][:6],
        "recommended_header_templates": HEADER_SNIPPETS,
        "latency_ms": latency_ms,
        "cached": False,
    }


def _build_redacted_digest(report: AuditReport) -> dict[str, Any]:
    """Group findings by rule ID to cut token usage ~60-80% while preserving full signal."""
    grouped: dict[tuple[str, str, str], dict[str, Any]] = {}
    owasp_seen: list[str] = []
    for f in report.findings:
        key = (f.severity, f.category, f.id)
        ref = f.reference or OWASP_HINTS.get(f.id, "")
        if ref and ref not in owasp_seen:
            owasp_seen.append(ref)
        if key not in grouped:
            initial_samples = list(f.samples[:3]) if f.samples else ([f.location] if f.location else [])
            grouped[key] = {
                "id": f.id,
                "cat": f.category,
                "sev": f.severity,
                "title": f.title,
                "count": max(1, int(getattr(f, "count", 1) or 1)),
                "samples": initial_samples,
                "fix": f.remediation,
                "ref": ref,
            }
        else:
            entry = grouped[key]
            entry["count"] += max(1, int(getattr(f, "count", 1) or 1))
            for s in (f.samples or [f.location]):
                if s and len(entry["samples"]) < 3 and s not in entry["samples"]:
                    entry["samples"].append(s)

    return {
        "target": report.target,
        "overall": report.overall_score,
        "scores": report.scores,
        "counts": report.severity_counts,
        "pages": report.pages_scanned,
        "files": report.files_scanned,
        "standards": owasp_seen[:8],
        "rules": list(grouped.values())[:25],
        "bench": report.benchmark.to_dict() if report.benchmark else None,
    }


def _compact_report_dict_digest(report_dict: dict[str, Any]) -> dict[str, Any]:
    grouped: dict[str, dict[str, Any]] = {}
    for f in report_dict.get("findings", [])[:80]:
        if not isinstance(f, dict):
            continue
        rid = str(f.get("id", "RULE"))
        f_count = max(1, int(f.get("count", 1) or 1))
        if rid not in grouped:
            grouped[rid] = {
                "id": rid,
                "sev": f.get("severity", "info"),
                "title": f.get("title", ""),
                "count": f_count,
                "fix": f.get("remediation", ""),
                "sample": f.get("location", ""),
            }
        else:
            grouped[rid]["count"] += f_count
    return {
        "target": report_dict.get("target", ""),
        "overall": report_dict.get("overall_score", 0),
        "scores": report_dict.get("scores", {}),
        "counts": report_dict.get("severity_counts", {}),
        "rules": list(grouped.values())[:20],
    }


def _offline_analyst(report: AuditReport, fallback_reason: str = "") -> dict[str, Any]:
    counts = report.severity_counts
    crit = counts.get("critical", 0)
    high = counts.get("high", 0)
    med = counts.get("medium", 0)

    if report.overall_score == 0 and report.pages_scanned > 0:
        verdict = "Target could not be reached — security and performance were not audited."
    elif report.overall_score >= 90 and crit == 0 and high == 0:
        verdict = "Strong defensive baseline with minor polish items remaining."
    elif report.overall_score >= 70 and crit == 0:
        verdict = "Solid foundation; resolve medium/high hygiene and config gaps before release."
    else:
        verdict = "Action required: address critical/high security, code, or availability issues first."

    seen_ids: set[str] = set()
    priorities: list[str] = []
    quick_wins: list[str] = []
    owasp_seen: list[str] = []
    for f in report.findings:
        hint = OWASP_HINTS.get(f.id)
        if hint and hint not in owasp_seen:
            owasp_seen.append(hint)
        if f.id in seen_ids or f.severity == "info":
            continue
        seen_ids.add(f.id)
        tag = f" [{hint}]" if hint else ""
        if len(priorities) < 6:
            priorities.append(f"[{f.severity.upper()}]{tag} {f.title} ({f.location}) — {f.remediation}")
        if f.severity in ("low", "medium") and len(quick_wins) < 4:
            quick_wins.append(f"{f.title}: {f.remediation}")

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
        "quick_wins": quick_wins,
        "standards_mapped": owasp_seen[:8],
        "recommended_header_templates": HEADER_SNIPPETS,
        "latency_ms": 0,
        "cached": False,
    }
    if fallback_reason:
        out["note"] = fallback_reason
    return out


def _raw_chat_gemini(messages: list[dict[str, str]], model: str, api_key: str, json_mode: bool, timeout: float = 22.0) -> str:
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
    prompt = "\n\n".join(f"{m['role'].upper()}:\n{m['content']}" for m in messages)
    gen_cfg: dict[str, Any] = {"temperature": 0.15}
    if json_mode:
        gen_cfg["responseMimeType"] = "application/json"
    payload = json.dumps({"contents": [{"parts": [{"text": prompt}]}], "generationConfig": gen_cfg}).encode("utf-8")
    req = urllib.request.Request(
        url, data=payload, method="POST", headers={"Content-Type": "application/json", "x-goog-api-key": api_key}
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = json.loads(resp.read().decode("utf-8", errors="replace"))
    return (
        raw.get("candidates", [{}])[0].get("content", {}).get("parts", [{}])[0].get("text", "").strip()
    )


def _raw_chat_ollama(messages: list[dict[str, str]], model: str, base_url: str, json_mode: bool, timeout: float = 90.0) -> str:
    endpoint = f"{_validate_base_url(base_url)}/api/chat"
    body: dict[str, Any] = {
        "model": model,
        "stream": False,
        "keep_alive": "15m",
        "options": {"temperature": 0.15},
        "messages": messages,
    }
    if json_mode:
        body["format"] = "json"
    req = urllib.request.Request(
        endpoint, data=json.dumps(body).encode("utf-8"), method="POST", headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = json.loads(resp.read().decode("utf-8", errors="replace"))
    return str((raw.get("message") or {}).get("content", "")).strip()


def _raw_chat_openai(
    provider_name: str,
    messages: list[dict[str, str]],
    model: str,
    base_url: str,
    api_key: str = "",
    timeout: float = 28.0,
) -> str:
    endpoint = f"{_validate_base_url(base_url)}/chat/completions"
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    if provider_name == "openrouter":
        headers["X-Title"] = "SentinelAudit"
    payload = json.dumps({"model": model, "temperature": 0.15, "messages": messages}).encode("utf-8")
    req = urllib.request.Request(endpoint, data=payload, method="POST", headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = json.loads(resp.read().decode("utf-8", errors="replace"))
    choices = raw.get("choices") or [{}]
    content = (choices[0].get("message") or {}).get("content", "")
    if isinstance(content, list):
        content = "".join(str(part.get("text", "")) for part in content if isinstance(part, dict))
    return str(content)


def _scrub_secret(msg: str, secret: str) -> str:
    if secret and len(secret) >= 4:
        return msg.replace(secret, "***REDACTED***")
    return msg


def _provider_secret(name: str) -> str:
    env_map = {
        "groq": "GROQ_API_KEY",
        "openrouter": "OPENROUTER_API_KEY",
        "huggingface": "HF_TOKEN",
        "gemini": "GEMINI_API_KEY",
        "openai_compat": "OPENAI_COMPAT_API_KEY",
    }
    key = env_map.get(name, "")
    return os.environ.get(key, "").strip() if key else ""


def _build_candidate_chain(explicit_provider: str | None, base_url_override: str | None) -> list[str]:
    hosted = _is_hosted()
    selected = (explicit_provider or os.environ.get("AI_PROVIDER", "auto")).strip().lower()
    if selected not in SUPPORTED_PROVIDERS:
        return []
    if selected != "auto":
        if hosted and selected == "ollama":
            return ["offline"]
        return [selected]

    chain_env = os.environ.get("AI_FALLBACK_CHAIN", "").strip()
    if chain_env:
        preferred = [p.strip().lower() for p in chain_env.split(",") if p.strip().lower() in SUPPORTED_PROVIDERS]
    elif hosted:
        preferred = ["groq", "openrouter", "gemini", "huggingface", "openai_compat"]
    else:
        preferred = ["ollama", "groq", "openrouter", "gemini", "huggingface", "openai_compat"]

    candidates: list[str] = []
    for p in preferred:
        if p in ("auto", "offline"):
            continue
        if p == "ollama":
            if hosted:
                continue
            ollama_host = base_url_override or os.environ.get("OLLAMA_HOST", DEFAULT_ENDPOINTS["ollama"]).strip()
            if os.environ.get("OLLAMA_MODEL", "").strip():
                candidates.append("ollama")
            else:
                reachable, local_models = probe_ollama_models(ollama_host, timeout=0.5)
                if reachable and local_models:
                    candidates.append("ollama")
        elif p == "openai_compat":
            if base_url_override or os.environ.get("OPENAI_COMPAT_BASE_URL", "").strip():
                candidates.append("openai_compat")
        elif _provider_secret(p):
            candidates.append(p)
    return candidates


def _resolve_model(selected: str, model: str | None, base_url: str | None) -> str:
    """Resolve the concrete model ID before cache lookup so model changes never hit stale entries."""
    explicit = (model or "").strip()
    if explicit:
        return explicit
    if selected == "gemini":
        return os.environ.get("GEMINI_MODEL", DEFAULT_MODELS["gemini"]).strip()
    if selected == "ollama":
        endpoint = (base_url or os.environ.get("OLLAMA_HOST", DEFAULT_ENDPOINTS["ollama"])).strip()
        env_mdl = os.environ.get("OLLAMA_MODEL", "").strip()
        if env_mdl:
            return env_mdl
        reachable, local_models = probe_ollama_models(endpoint, timeout=1.0)
        return best_ollama_model(local_models) if reachable and local_models else DEFAULT_MODELS["ollama"]
    if selected in ("groq", "openrouter", "huggingface"):
        env_name = f"{selected.upper() if selected != 'huggingface' else 'HF'}_MODEL"
        return os.environ.get(env_name, DEFAULT_MODELS[selected]).strip()
    if selected == "openai_compat":
        return os.environ.get("OPENAI_COMPAT_MODEL", DEFAULT_MODELS["openai_compat"]).strip()
    return DEFAULT_MODELS.get(selected, "default")


def _invoke_raw(
    selected: str,
    messages: list[dict[str, str]],
    model: str | None,
    base_url: str | None,
    json_mode: bool,
) -> tuple[str, str, int]:
    t0 = time.perf_counter()
    mdl = _resolve_model(selected, model, base_url)
    if selected == "gemini":
        key = _provider_secret("gemini")
        if not key:
            raise ValueError("GEMINI_API_KEY not set")
        text = _raw_chat_gemini(messages, mdl, key, json_mode=json_mode)
        return f"gemini:{mdl}", text, int((time.perf_counter() - t0) * 1000)

    if selected == "ollama":
        endpoint = (base_url or os.environ.get("OLLAMA_HOST", DEFAULT_ENDPOINTS["ollama"])).strip()
        text = _raw_chat_ollama(messages, mdl, endpoint, json_mode=json_mode)
        return f"ollama:{mdl}", text, int((time.perf_counter() - t0) * 1000)

    if selected in ("groq", "openrouter", "huggingface"):
        key = _provider_secret(selected)
        if not key:
            raise ValueError(f"{selected} API key not set")
        endpoint = (base_url or DEFAULT_ENDPOINTS[selected]).strip()
        text = _raw_chat_openai(selected, messages, mdl, endpoint, api_key=key)
        return f"{selected}:{mdl}", text, int((time.perf_counter() - t0) * 1000)

    if selected == "openai_compat":
        endpoint = (base_url or os.environ.get("OPENAI_COMPAT_BASE_URL", "")).strip()
        if not endpoint:
            raise ValueError("OPENAI_COMPAT_BASE_URL not set")
        key = _provider_secret("openai_compat")
        text = _raw_chat_openai("openai_compat", messages, mdl, endpoint, api_key=key)
        return f"openai_compat:{mdl}", text, int((time.perf_counter() - t0) * 1000)

    raise ValueError(f"Unsupported provider '{selected}'")


def analyze_report(
    report: AuditReport,
    use_ai: bool = True,
    model: str | None = None,
    provider: str | None = None,
    base_url: str | None = None,
    use_cache: bool = True,
) -> dict[str, Any]:
    """Synthesize prioritized defensive guidance with compact digests, disk/mem caching, and free-API failover."""
    if not use_ai:
        return _offline_analyst(report, fallback_reason="AI disabled via flag.")

    raw_provider = (provider or os.environ.get("AI_PROVIDER", "auto")).strip().lower()
    if raw_provider not in SUPPORTED_PROVIDERS:
        return _offline_analyst(
            report,
            fallback_reason=f"Unsupported provider '{raw_provider}'. Choose from: {', '.join(SUPPORTED_PROVIDERS)}.",
        )
    if raw_provider == "offline":
        return _offline_analyst(report, fallback_reason="Offline deterministic mode selected.")

    candidates = _build_candidate_chain(raw_provider, base_url)
    if not candidates or candidates == ["offline"]:
        return _offline_analyst(
            report,
            fallback_reason="No local Ollama server or free-tier API key configured — used deterministic analyst.",
        )

    digest = _build_redacted_digest(report)
    digest_json = json.dumps(digest, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    messages = [
        {"role": "system", "content": DEFENSIVE_SYSTEM_PROMPT},
        {"role": "user", "content": f"AUDIT_JSON:\n{digest_json}"},
    ]
    attempts: list[str] = []

    for idx, cand in enumerate(candidates):
        use_model = model if (raw_provider != "auto" or idx == 0) else None
        cand_base = base_url if raw_provider != "auto" or cand in ("ollama", "openai_compat") else None
        resolved_model = _resolve_model(cand, use_model, cand_base)
        cache_key = hashlib.sha256(f"summary:v2|{cand}|{resolved_model}|{digest_json}".encode("utf-8")).hexdigest()
        if use_cache:
            cached = _cache_get(cache_key)
            if cached is not None:
                if attempts:
                    cached["failover_attempts"] = attempts
                return cached
        try:
            label, text, latency_ms = _invoke_raw(cand, messages, resolved_model, cand_base, json_mode=True)
            result = _normalize_ai_result(label, _extract_json_object(text), latency_ms=latency_ms)
            result["standards_mapped"] = digest.get("standards", [])
            if attempts:
                result["failover_attempts"] = attempts
            if use_cache:
                _cache_put(cache_key, result)
            return result
        except (urllib.error.URLError, TimeoutError, OSError, KeyError, json.JSONDecodeError, ValueError) as exc:
            safe_err = _scrub_secret(f"{type(exc).__name__}: {exc}", _provider_secret(cand))
            attempts.append(f"{cand} -> {safe_err}")

    fallback = _offline_analyst(report, fallback_reason="; ".join(attempts) or "All AI providers failed.")
    fallback["failover_attempts"] = attempts
    return fallback


def remediate_finding(
    finding: dict[str, Any],
    provider: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
    use_cache: bool = True,
) -> dict[str, Any]:
    """Generate a targeted defensive remediation snippet for a single redacted finding."""
    safe_finding = {
        "id": str(finding.get("id", "")),
        "category": str(finding.get("category", "")),
        "severity": str(finding.get("severity", "")),
        "title": str(finding.get("title", "")),
        "description": str(finding.get("description", ""))[:300],
        "location": str(finding.get("location", ""))[:180],
        "remediation": str(finding.get("remediation", ""))[:300],
        "reference": str(finding.get("reference", "")) or OWASP_HINTS.get(str(finding.get("id", "")), ""),
    }
    raw_provider = (provider or os.environ.get("AI_PROVIDER", "auto")).strip().lower()
    candidates = [] if raw_provider == "offline" else _build_candidate_chain(raw_provider, base_url)
    payload_str = json.dumps(safe_finding, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    messages = [
        {"role": "system", "content": DEFENSIVE_PATCH_PROMPT},
        {"role": "user", "content": f"FINDING_JSON:\n{payload_str}"},
    ]

    for idx, cand in enumerate(candidates):
        if cand == "offline":
            break
        use_model = model if (raw_provider != "auto" or idx == 0) else None
        cand_base = base_url if raw_provider != "auto" or cand in ("ollama", "openai_compat") else None
        resolved_model = _resolve_model(cand, use_model, cand_base)
        cache_key = hashlib.sha256(f"patch:v2|{cand}|{resolved_model}|{payload_str}".encode("utf-8")).hexdigest()
        if use_cache:
            cached = _cache_get(cache_key)
            if cached is not None:
                return cached
        try:
            label, text, latency_ms = _invoke_raw(cand, messages, resolved_model, cand_base, json_mode=True)
            parsed = _extract_json_object(text)
            out = {
                "provider": label,
                "explanation": str(parsed.get("explanation", safe_finding["description"])).strip(),
                "snippet": str(parsed.get("snippet", safe_finding["remediation"])).strip(),
                "verify": str(parsed.get("verify", "Re-run SentinelAudit to confirm this finding clears.")).strip(),
                "latency_ms": latency_ms,
                "cached": False,
            }
            if use_cache:
                _cache_put(cache_key, out)
            return out
        except Exception:
            continue

    fid = safe_finding["id"]
    snippet = HEADER_SNIPPETS["nginx"] if fid.startswith("SEC_MISSING_") else safe_finding["remediation"]
    return {
        "provider": "offline-deterministic",
        "explanation": safe_finding["description"] or safe_finding["title"],
        "snippet": snippet,
        "verify": "Re-run `cyber-ai scan` or `curl -sI <your-url>` to verify the fix is active.",
        "latency_ms": 0,
        "cached": False,
    }


def chat_about_report(
    report_dict: dict[str, Any] | None,
    question: str,
    history: list[dict[str, str]] | None = None,
    provider: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
) -> dict[str, Any]:
    """Defensive Q&A grounded in a saved report's compact redacted digest."""
    q = (question or "").strip()
    if not q:
        raise ValueError("Question cannot be empty.")

    context_json = (
        json.dumps(_compact_report_dict_digest(report_dict), ensure_ascii=False, separators=(",", ":"))
        if report_dict
        else "{}"
    )
    msgs: list[dict[str, str]] = [
        {"role": "system", "content": f"{DEFENSIVE_CHAT_PROMPT}\n\nREPORT_CONTEXT:\n{context_json}"},
    ]
    for item in (history or [])[-6:]:
        role = item.get("role", "")
        content = str(item.get("content", "")).strip()
        if role in ("user", "assistant") and content:
            msgs.append({"role": role, "content": content[:800]})
    msgs.append({"role": "user", "content": q[:1000]})

    raw_provider = (provider or os.environ.get("AI_PROVIDER", "auto")).strip().lower()
    candidates = [] if raw_provider == "offline" else _build_candidate_chain(raw_provider, base_url)
    for idx, cand in enumerate(candidates):
        if cand == "offline":
            break
        use_model = model if (raw_provider != "auto" or idx == 0) else None
        try:
            label, text, latency_ms = _invoke_raw(
                cand,
                msgs,
                use_model,
                base_url if raw_provider != "auto" or cand in ("ollama", "openai_compat") else None,
                json_mode=False,
            )
            return {
                "provider": label,
                "answer": _strip_think(text) or "No response text returned.",
                "latency_ms": latency_ms,
            }
        except Exception:
            continue

    # Deterministic offline response grounded in the selected report
    ql = q.lower()
    if report_dict and ("header" in ql or "csp" in ql or "nginx" in ql or "vercel" in ql):
        answer = "Recommended baseline headers for Nginx / Vercel:\n\n" + HEADER_SNIPPETS["nginx"]
    elif report_dict and ("priorit" in ql or "first" in ql or "sprint" in ql or "top" in ql):
        items = (report_dict.get("ai_summary") or {}).get("top_priorities") or []
        answer = (
            "Top defensive priorities for this report:\n- " + "\n- ".join(str(x) for x in items[:5])
            if items
            else f"Score is {report_dict.get('overall_score', 0)}/100 with no high-priority items recorded."
        )
    elif report_dict:
        sc = report_dict.get("severity_counts") or {}
        answer = (
            f"Report `{report_dict.get('target', '')}` scored {report_dict.get('overall_score', 0)}/100 "
            f"(critical={sc.get('critical', 0)}, high={sc.get('high', 0)}, medium={sc.get('medium', 0)}, low={sc.get('low', 0)}). "
            "Start Ollama or set a free-tier API key (`GROQ_API_KEY`, `OPENROUTER_API_KEY`, `GEMINI_API_KEY`) for conversational answers."
        )
    else:
        answer = "Select a saved report (or run an audit first) and start Ollama or configure a free-tier API key for tailored Q&A."
    return {"provider": "offline-deterministic", "answer": answer, "latency_ms": 0}
