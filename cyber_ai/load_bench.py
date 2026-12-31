from __future__ import annotations

import concurrent.futures
import time
from collections import Counter

from .http_client import _single_request, is_loopback_url, validate_url
from .models import BenchmarkResult

MAX_CONCURRENCY = 20
MAX_REQUESTS = 200
MAX_DURATION_S = 30.0


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 2)
    idx = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = int(idx)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = idx - lo
    return round(sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac, 2)


def run_loopback_benchmark(
    url: str,
    requests_count: int = 40,
    concurrency: int = 5,
    timeout: float = 8.0,
) -> BenchmarkResult:
    """Bounded concurrency latency benchmark strictly limited to loopback dev servers."""
    target = validate_url(url)
    ok, reason = is_loopback_url(target)
    if not ok:
        raise ValueError(
            "Loopback-only safety guard: concurrency benchmarking is restricted to "
            f"localhost / 127.0.0.1 / ::1 ({reason}). "
            "For remote production sites, use single-pass timing profiling or run this benchmark "
            "against your local staging instance."
        )

    requests_count = max(1, min(int(requests_count), MAX_REQUESTS))
    concurrency = max(1, min(int(concurrency), MAX_CONCURRENCY))

    latencies: list[float] = []
    statuses: Counter[str] = Counter()
    errors: list[str] = []
    succeeded = 0
    failed = 0
    deadline = time.monotonic() + MAX_DURATION_S
    t0 = time.perf_counter()

    def _hit(_: int) -> tuple[int, float, str]:
        if time.monotonic() > deadline:
            return 0, 0.0, "Time budget exceeded (30s cap)"
        status, _, _, _, timing, _ = _single_request(target, method="GET", timeout=timeout)
        return status, timing.total_ms, timing.error

    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
        futures = [pool.submit(_hit, i) for i in range(requests_count)]
        for fut in concurrent.futures.as_completed(futures):
            status, elapsed_ms, err = fut.result()
            if err or status == 0:
                failed += 1
                if err and len(errors) < 5:
                    errors.append(err)
                statuses["ERR"] += 1
            else:
                if status >= 500:
                    failed += 1
                else:
                    succeeded += 1
                latencies.append(elapsed_ms)
                statuses[str(status)] += 1

    duration_s = max(time.perf_counter() - t0, 0.001)
    latencies.sort()
    avg_ms = round(sum(latencies) / len(latencies), 2) if latencies else 0.0

    return BenchmarkResult(
        target_url=target,
        total_requests=requests_count,
        concurrency=concurrency,
        duration_s=round(duration_s, 3),
        rps=round((succeeded + failed) / duration_s, 2),
        succeeded=succeeded,
        failed=failed,
        status_counts=dict(statuses),
        min_ms=round(latencies[0], 2) if latencies else 0.0,
        avg_ms=avg_ms,
        p50_ms=_percentile(latencies, 50),
        p95_ms=_percentile(latencies, 95),
        p99_ms=_percentile(latencies, 99),
        max_ms=round(latencies[-1], 2) if latencies else 0.0,
        errors=errors,
    )
