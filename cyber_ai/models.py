from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}

SEVERITY_WEIGHTS = {
    "critical": 18,
    "high": 11,
    "medium": 5,
    "low": 2,
    "info": 0,
}

CATEGORIES = ("qa", "security", "performance", "code", "browser")


@dataclass
class Finding:
    id: str
    category: str  # qa | security | performance | code | browser
    severity: str  # critical | high | medium | low | info
    title: str
    description: str
    location: str
    remediation: str
    evidence: str = ""
    reference: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TimingMetrics:
    url: str
    final_url: str
    status_code: int
    redirects: int = 0
    dns_ms: float = 0.0
    tcp_ms: float = 0.0
    tls_ms: float = 0.0
    ttfb_ms: float = 0.0
    transfer_ms: float = 0.0
    total_ms: float = 0.0
    transfer_bytes: int = 0
    decoded_bytes: int = 0
    content_encoding: str = ""
    content_type: str = ""
    http_version: str = ""
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class TLSInfo:
    enabled: bool = False
    protocol: str = ""
    cipher: str = ""
    subject_cn: str = ""
    issuer_cn: str = ""
    not_after: str = ""
    days_remaining: int | None = None
    verified: bool = False
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class PageSnapshot:
    url: str
    final_url: str
    status_code: int
    headers: dict[str, str]
    raw_headers: list[tuple[str, str]]
    body: bytes
    text: str
    timing: TimingMetrics
    tls: TLSInfo | None = None
    redirect_chain: list[dict[str, Any]] = field(default_factory=list)
    http_to_https_redirect: bool | None = None
    error: str = ""


@dataclass
class BenchmarkResult:
    target_url: str
    total_requests: int
    concurrency: int
    duration_s: float
    rps: float
    succeeded: int
    failed: int
    status_counts: dict[str, int]
    min_ms: float
    avg_ms: float
    p50_ms: float
    p95_ms: float
    p99_ms: float
    max_ms: float
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AuditReport:
    target: str
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds")
    )
    mode: str = "full"
    pages_scanned: int = 0
    files_scanned: int = 0
    assets_checked: int = 0
    scores: dict[str, int] = field(default_factory=dict)
    overall_score: int = 100
    severity_counts: dict[str, int] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    timings: list[TimingMetrics] = field(default_factory=list)
    tls_info: TLSInfo | None = None
    browser_summary: dict[str, Any] = field(default_factory=dict)
    benchmark: BenchmarkResult | None = None
    ai_summary: dict[str, Any] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def finalize(self) -> None:
        # Deduplicate findings by (category, id, location, title)
        seen: set[tuple[str, str, str, str]] = set()
        unique: list[Finding] = []
        for f in self.findings:
            key = (f.category, f.id, f.location, f.title)
            if key not in seen:
                seen.add(key)
                unique.append(f)

        unique.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.category, f.id, f.location))
        self.findings = unique

        counts = {k: 0 for k in SEVERITY_ORDER}
        for f in self.findings:
            if f.severity in counts:
                counts[f.severity] += 1
        self.severity_counts = counts

        scores: dict[str, int] = {}
        active_categories: list[str] = []
        url_attempted = self.pages_scanned > 0
        url_loaded = any(not t.error and t.status_code > 0 for t in self.timings)
        if url_attempted and not url_loaded:
            # Target could not be reached: never report 100/100 for uninspected categories.
            scores["qa"] = 0
        elif url_loaded:
            active_categories.extend(["qa", "security", "performance"])
        if self.files_scanned > 0:
            active_categories.append("code")
        if self.browser_summary.get("enabled"):
            active_categories.append("browser")

        for cat in active_categories:
            penalty = 0
            per_rule_cap: dict[str, int] = {}
            for f in self.findings:
                if f.category != cat:
                    continue
                weight = SEVERITY_WEIGHTS.get(f.severity, 0)
                used = per_rule_cap.get(f.id, 0)
                cap = max(weight * 2, 10) if weight > 0 else 0
                if used >= cap:
                    continue
                add = min(weight, cap - used)
                penalty += add
                per_rule_cap[f.id] = used + add
            scores[cat] = max(0, 100 - min(penalty, 100))

        self.scores = scores
        if url_attempted and not url_loaded and self.files_scanned == 0:
            self.overall_score = 0
        elif scores:
            self.overall_score = round(sum(scores.values()) / len(scores))
        else:
            self.overall_score = 100

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "generated_at": self.generated_at,
            "mode": self.mode,
            "pages_scanned": self.pages_scanned,
            "files_scanned": self.files_scanned,
            "assets_checked": self.assets_checked,
            "overall_score": self.overall_score,
            "scores": self.scores,
            "severity_counts": self.severity_counts,
            "tls_info": self.tls_info.to_dict() if self.tls_info else None,
            "timings": [t.to_dict() for t in self.timings],
            "browser_summary": self.browser_summary,
            "benchmark": self.benchmark.to_dict() if self.benchmark else None,
            "ai_summary": self.ai_summary,
            "notes": self.notes,
            "findings": [f.to_dict() for f in self.findings],
        }
