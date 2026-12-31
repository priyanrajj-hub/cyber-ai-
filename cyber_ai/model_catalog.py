from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from typing import Any

SUPPORTED_PROVIDERS = (
    "auto",
    "offline",
    "ollama",
    "openai_compat",
    "groq",
    "openrouter",
    "huggingface",
    "gemini",
)

DEFAULT_ENDPOINTS: dict[str, str] = {
    "ollama": "http://127.0.0.1:11434",
    "groq": "https://api.groq.com/openai/v1",
    "openrouter": "https://openrouter.ai/api/v1",
    "huggingface": "https://router.huggingface.co/v1",
}

DEFAULT_MODELS: dict[str, str] = {
    "ollama": "llama3.1:8b",
    "groq": "llama-3.1-8b-instant",
    "openrouter": "openrouter/free",
    "huggingface": "meta-llama/Llama-3.1-8B-Instruct:fastest",
    "gemini": "gemini-2.5-flash",
    "openai_compat": "local-model",
}


@dataclass(frozen=True)
class ModelEntry:
    alias: str
    name: str
    source: str  # huggingface | ollama | openrouter | groq | gemini
    model_id: str
    params: str
    license: str
    privacy: str  # local-offline | free-tier-cloud | router-credits
    focus: str
    memory_hint: str
    defensive_note: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


DEFENSIVE_MODEL_CATALOG: tuple[ModelEntry, ...] = (
    ModelEntry(
        alias="foundation-sec-instruct",
        name="Cisco Foundation-Sec-8B-Instruct",
        source="huggingface",
        model_id="fdtn-ai/Foundation-Sec-8B-Instruct",
        params="8B (Llama-3.1 backbone)",
        license="See repo NOTICE.md (open weights)",
        privacy="local-offline",
        focus="Defensive SecOps triage, security posture reviews, remediation guidance",
        memory_hint="~5.5 GB RAM/VRAM (Q4 GGUF)",
        defensive_note="Run locally via GGUF + llama.cpp/Ollama Modelfile; keeps audit data on-machine.",
    ),
    ModelEntry(
        alias="foundation-sec-reasoning",
        name="Cisco Foundation-Sec-8B-Reasoning",
        source="huggingface",
        model_id="fdtn-ai/Foundation-Sec-8B-Reasoning",
        params="8B (reasoning RL-tuned)",
        license="See repo NOTICE.md (open weights)",
        privacy="local-offline",
        focus="Multi-step threat analysis, CVE/CWE mapping, ATT&CK alignment",
        memory_hint="~5.6 GB RAM/VRAM (Q4 GGUF)",
        defensive_note="Emits <think> reasoning blocks; analyst strips them before JSON parsing.",
    ),
    ModelEntry(
        alias="foundation-sec-base",
        name="Cisco Foundation-Sec-8B (Base)",
        source="huggingface",
        model_id="fdtn-ai/Foundation-Sec-8B",
        params="8B",
        license="Apache-2.0",
        privacy="local-offline",
        focus="Custom fine-tuning / RAG over defensive security corpora",
        memory_hint="~5.5 GB RAM/VRAM (Q4 GGUF)",
        defensive_note="Base checkpoint intended for fine-tuning rather than direct chat prompts.",
    ),
    ModelEntry(
        alias="imperum-sec",
        name="Imperum-CybersecurityLLM-v1.0",
        source="huggingface",
        model_id="IMPERUM/Imperum-CybersecurityLLM-v1.0-GGUF",
        params="35B MoE (~3B active)",
        license="Open weights (verify HF card)",
        privacy="local-offline",
        focus="AppSec, DFIR, detection engineering",
        memory_hint="~20 GB RAM/VRAM (Q4_K_M)",
        defensive_note="Supports <think> reasoning blocks; ideal on a workstation/single GPU.",
    ),
    ModelEntry(
        alias="zysec-7b",
        name="ZySec-AI SecurityLLM",
        source="huggingface",
        model_id="ZySec-AI/SecurityLLM",
        params="7B (DPO-tuned)",
        license="Open weights (verify HF card)",
        privacy="local-offline",
        focus="Cloud security compliance (ISO 27001, PCI-DSS, FedRAMP), kill-chain review",
        memory_hint="~5 GB RAM/VRAM (Q4 GGUF)",
        defensive_note="Can run via Ollama/Docker Model Runner with HF GGUF weights.",
    ),
    ModelEntry(
        alias="qwen3-security-32b",
        name="Trendyol-Cybersecurity-LLM-Qwen3-32B",
        source="huggingface",
        model_id="Trendyol/Trendyol-Cybersecurity-LLM-Qwen3-32B",
        params="32B",
        license="Open weights (verify HF card)",
        privacy="local-offline",
        focus="Deep security review & structured remediation",
        memory_hint="~20+ GB VRAM (Q4)",
        defensive_note="Check exact HF repo card/quant availability before pulling.",
    ),
    ModelEntry(
        alias="qwen3.5",
        name="Qwen 3.5 (Ollama native)",
        source="ollama",
        model_id="qwen3.5",
        params="9B / 32B variants",
        license="Open weights",
        privacy="local-offline",
        focus="Structured JSON triage, log parsing, fast code fixes",
        memory_hint="~6-20 GB depending on tag",
        defensive_note="Pull with `ollama pull qwen3.5`; zero data leaves localhost.",
    ),
    ModelEntry(
        alias="llama3.1",
        name="Llama 3.1 8B (Ollama native)",
        source="ollama",
        model_id="llama3.1:8b",
        params="8B",
        license="Llama 3.1 Community License",
        privacy="local-offline",
        focus="Lightweight local report summaries and remediation checklists",
        memory_hint="~5.5 GB RAM/VRAM",
        defensive_note="Fast baseline default for local Ollama setups.",
    ),
    ModelEntry(
        alias="openrouter-free",
        name="OpenRouter Free Router",
        source="openrouter",
        model_id="openrouter/free",
        params="Rotating open-weight pool",
        license="Free tier (rate-limited)",
        privacy="free-tier-cloud",
        focus="Zero-GPU multi-model failover with tool-calling support",
        memory_hint="None (cloud API)",
        defensive_note="Set OPENROUTER_API_KEY; sends redacted finding summaries only.",
    ),
    ModelEntry(
        alias="groq-free",
        name="Groq Fast Open-Weight Tier",
        source="groq",
        model_id="llama-3.1-8b-instant",
        params="8B+ LPU-accelerated",
        license="Free tier (rate-limited)",
        privacy="free-tier-cloud",
        focus="Sub-second CLI triage & log summaries",
        memory_hint="None (cloud API)",
        defensive_note="Set GROQ_API_KEY; check `GET /openai/v1/models` for active free IDs.",
    ),
    ModelEntry(
        alias="gemini-flash",
        name="Google Gemini Flash (AI Studio Free Tier)",
        source="gemini",
        model_id="gemini-2.5-flash",
        params="Cloud frontier fast",
        license="Free tier (check AI Studio training policy)",
        privacy="free-tier-cloud",
        focus="Long-context synthesis over large redacted reports",
        memory_hint="None (cloud API)",
        defensive_note="Set GEMINI_API_KEY; free tier data may be used to improve models.",
    ),
    ModelEntry(
        alias="hf-router",
        name="Hugging Face Inference Router",
        source="huggingface",
        model_id="meta-llama/Llama-3.1-8B-Instruct:fastest",
        params="Router across open weights",
        license="Account credits / PRO $2 monthly credit",
        privacy="router-credits",
        focus="Unified OpenAI-compatible gateway across open-weight hosts",
        memory_hint="None (cloud API)",
        defensive_note="Set HF_TOKEN; check `router.huggingface.co/v1/models` for pricing.",
    ),
)

MODELFILE_TEMPLATES: dict[str, str] = {
    "foundation-sec-instruct": """# Replace path with your downloaded GGUF checkpoint from fdtn-ai/Foundation-Sec-8B-Instruct
FROM ./Foundation-Sec-8B-Instruct.Q4_K_M.gguf
PARAMETER num_ctx 8192
PARAMETER temperature 0.2
SYSTEM "You are a defensive application security and QA engineer. Analyze redacted audit JSON and return concise remediation steps only. Never output exploit payloads or attack instructions."
""",
    "foundation-sec-reasoning": """# Replace path with your downloaded GGUF checkpoint from fdtn-ai/Foundation-Sec-8B-Reasoning
FROM ./Foundation-Sec-8B-Reasoning.Q4_K_M.gguf
PARAMETER num_ctx 8192
PARAMETER temperature 0.2
SYSTEM "You are a defensive cybersecurity analyst. Map findings to OWASP/CWE concepts and prioritize safe remediations in strict JSON."
""",
    "imperum-sec": """# Replace path with your downloaded GGUF from IMPERUM/Imperum-CybersecurityLLM-v1.0-GGUF
FROM ./Imperum-CybersecurityLLM-v1.0.Q4_K_M.gguf
PARAMETER num_ctx 8192
PARAMETER temperature 0.2
SYSTEM "You are a defensive AppSec, DFIR, and detection engineer. Focus strictly on fixing defects, hardening headers, and improving reliability."
""",
    "zysec-7b": """# Replace path with your downloaded GGUF from ZySec-AI/SecurityLLM
FROM ./SecurityLLM.Q4_K_M.gguf
PARAMETER num_ctx 4096
PARAMETER temperature 0.2
SYSTEM "You are a defensive security compliance and posture analyst. Provide actionable hardening advice."
""",
}


def _is_hosted() -> bool:
    return bool(os.environ.get("VERCEL") or os.environ.get("SENTINEL_HOSTED"))


def get_provider_status(probe_local: bool = False) -> dict[str, dict[str, Any]]:
    """Report provider readiness using boolean flags only (never returns secret key values)."""
    hosted = _is_hosted()
    ollama_host = os.environ.get("OLLAMA_HOST", DEFAULT_ENDPOINTS["ollama"]).strip().rstrip("/")
    local_tags: list[str] = []
    ollama_reachable = False
    if probe_local and not hosted:
        ollama_reachable, local_tags = probe_ollama_models(ollama_host, timeout=1.5)

    return {
        "offline": {
            "configured": True,
            "privacy": "local-offline",
            "default_model": "deterministic-rules",
            "env_var": None,
        },
        "ollama": {
            "configured": (not hosted) and (ollama_reachable or bool(os.environ.get("OLLAMA_MODEL"))),
            "reachable": ollama_reachable if (probe_local and not hosted) else None,
            "base_url": ollama_host if not hosted else None,
            "default_model": os.environ.get("OLLAMA_MODEL", DEFAULT_MODELS["ollama"]).strip(),
            "local_models": local_tags[:20],
            "privacy": "local-offline",
            "env_var": "OLLAMA_HOST / OLLAMA_MODEL",
            "hosted_available": False,
        },
        "openai_compat": {
            "configured": bool(os.environ.get("OPENAI_COMPAT_BASE_URL", "").strip()),
            "base_url": os.environ.get("OPENAI_COMPAT_BASE_URL", "").strip() or None,
            "default_model": os.environ.get("OPENAI_COMPAT_MODEL", DEFAULT_MODELS["openai_compat"]).strip(),
            "privacy": "depends-on-endpoint",
            "env_var": "OPENAI_COMPAT_BASE_URL",
        },
        "groq": {
            "configured": bool(os.environ.get("GROQ_API_KEY", "").strip()),
            "base_url": DEFAULT_ENDPOINTS["groq"],
            "default_model": os.environ.get("GROQ_MODEL", DEFAULT_MODELS["groq"]).strip(),
            "privacy": "free-tier-cloud",
            "env_var": "GROQ_API_KEY",
        },
        "openrouter": {
            "configured": bool(os.environ.get("OPENROUTER_API_KEY", "").strip()),
            "base_url": DEFAULT_ENDPOINTS["openrouter"],
            "default_model": os.environ.get("OPENROUTER_MODEL", DEFAULT_MODELS["openrouter"]).strip(),
            "privacy": "free-tier-cloud",
            "env_var": "OPENROUTER_API_KEY",
        },
        "huggingface": {
            "configured": bool(os.environ.get("HF_TOKEN", "").strip()),
            "base_url": DEFAULT_ENDPOINTS["huggingface"],
            "default_model": os.environ.get("HF_MODEL", DEFAULT_MODELS["huggingface"]).strip(),
            "privacy": "router-credits",
            "env_var": "HF_TOKEN",
        },
        "gemini": {
            "configured": bool(os.environ.get("GEMINI_API_KEY", "").strip()),
            "default_model": os.environ.get("GEMINI_MODEL", DEFAULT_MODELS["gemini"]).strip(),
            "privacy": "free-tier-cloud",
            "env_var": "GEMINI_API_KEY",
        },
    }


def discover_free_models(timeout: float = 5.0) -> dict[str, Any]:
    """Query public OpenRouter free models (and Groq active models if GROQ_API_KEY is set)."""
    discovered: dict[str, list[dict[str, str]]] = {"openrouter_free": [], "groq_active": []}
    errors: list[str] = []

    # OpenRouter /api/v1/models is public (no key required).
    try:
        req = urllib.request.Request(
            f"{DEFAULT_ENDPOINTS['openrouter']}/models",
            method="GET",
            headers={"Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = json.loads(resp.read().decode("utf-8", errors="replace"))
        for item in raw.get("data", []):
            if not isinstance(item, dict):
                continue
            mid = str(item.get("id", ""))
            pricing = item.get("pricing") or {}
            is_free = mid.endswith(":free") or (
                str(pricing.get("prompt", "")) == "0" and str(pricing.get("completion", "")) == "0"
            )
            if is_free and mid:
                discovered["openrouter_free"].append(
                    {
                        "id": mid,
                        "name": str(item.get("name", mid))[:80],
                        "context": str(item.get("context_length", "")),
                    }
                )
        discovered["openrouter_free"] = discovered["openrouter_free"][:25]
    except Exception as exc:
        errors.append(f"openrouter discovery failed: {type(exc).__name__}")

    groq_key = os.environ.get("GROQ_API_KEY", "").strip()
    if groq_key:
        try:
            req = urllib.request.Request(
                f"{DEFAULT_ENDPOINTS['groq']}/models",
                method="GET",
                headers={"Authorization": f"Bearer {groq_key}", "Accept": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = json.loads(resp.read().decode("utf-8", errors="replace"))
            for item in raw.get("data", []):
                if isinstance(item, dict) and item.get("id"):
                    mid = str(item["id"])
                    if "whisper" in mid.lower() or "tts" in mid.lower() or "guard" in mid.lower():
                        continue
                    discovered["groq_active"].append(
                        {"id": mid, "name": mid, "context": str(item.get("context_window", ""))}
                    )
            discovered["groq_active"] = discovered["groq_active"][:20]
        except Exception as exc:
            errors.append(f"groq discovery failed: {type(exc).__name__}")

    return {"discovered": discovered, "errors": errors}


def probe_ollama_models(host: str | None = None, timeout: float = 1.0) -> tuple[bool, list[str]]:
    """Return (reachable, model_names) from a local Ollama server's /api/tags endpoint."""
    base = (host or os.environ.get("OLLAMA_HOST", DEFAULT_ENDPOINTS["ollama"])).strip().rstrip("/")
    if not base.startswith(("http://", "https://")):
        return False, []
    req = urllib.request.Request(f"{base}/api/tags", method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                return False, []
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
        models = [str(m.get("name", "")).strip() for m in data.get("models", []) if isinstance(m, dict)]
        return True, [m for m in models if m]
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError, ValueError):
        return False, []


def get_modelfile_template(alias: str) -> str:
    key = alias.strip().lower()
    if key not in MODELFILE_TEMPLATES:
        available = ", ".join(sorted(MODELFILE_TEMPLATES))
        raise ValueError(f"No Modelfile template for '{alias}'. Available: {available}")
    return MODELFILE_TEMPLATES[key]


def catalog_payload(probe_local: bool = False, discover: bool = False) -> dict[str, Any]:
    out: dict[str, Any] = {
        "hosted": _is_hosted(),
        "providers": get_provider_status(probe_local=probe_local),
        "models": [m.to_dict() for m in DEFENSIVE_MODEL_CATALOG],
        "modelfile_aliases": sorted(MODELFILE_TEMPLATES),
    }
    if discover:
        out.update(discover_free_models())
    return out
