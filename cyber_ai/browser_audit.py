from __future__ import annotations

from typing import Any

from .models import Finding


def run_browser_audit(url: str, timeout_ms: int = 15000) -> tuple[list[Finding], dict[str, Any]]:
    """Optional Playwright headless check for console errors, failed requests, overflow, and Web Vitals."""
    try:
        from playwright.sync_api import sync_playwright  # type: ignore
    except ImportError:
        return [], {
            "enabled": False,
            "reason": "Playwright not installed (optional). Install with: pip install '.[browser]' && playwright install chromium",
        }

    findings: list[Finding] = []
    console_errors: list[str] = []
    page_errors: list[str] = []
    failed_requests: list[str] = []
    metrics: dict[str, Any] = {}
    overflow_report: dict[str, bool] = {}

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1440, "height": 900})
            page = context.new_page()

            page.on(
                "console",
                lambda msg: console_errors.append(msg.text[:200]) if msg.type == "error" else None,
            )
            page.on("pageerror", lambda err: page_errors.append(str(err)[:200]))
            page.on(
                "response",
                lambda resp: failed_requests.append(f"{resp.status} {resp.url[:120]}")
                if resp.status >= 400
                else None,
            )

            page.goto(url, wait_until="domcontentloaded", timeout=20000)
            page.wait_for_timeout(1500)

            metrics = page.evaluate(
                """() => {
                    const nav = performance.getEntriesByType('navigation')[0];
                    const paints = performance.getEntriesByType('paint');
                    const fcp = paints.find(p => p.name === 'first-contentful-paint');
                    return {
                        dom_nodes: document.querySelectorAll('*').length,
                        ttfb_ms: nav ? Math.round(nav.responseStart) : null,
                        dom_content_loaded_ms: nav ? Math.round(nav.domContentLoadedEventEnd) : null,
                        load_ms: nav ? Math.round(nav.loadEventEnd) : null,
                        fcp_ms: fcp ? Math.round(fcp.startTime) : null,
                        desktop_overflow: document.documentElement.scrollWidth > window.innerWidth + 2,
                    };
                }"""
            )
            overflow_report["desktop_1440"] = bool(metrics.pop("desktop_overflow", False))

            page.set_viewport_size({"width": 390, "height": 844})
            page.wait_for_timeout(200)
            overflow_report["mobile_390"] = bool(
                page.evaluate("() => document.documentElement.scrollWidth > window.innerWidth + 2")
            )
            browser.close()
    except Exception as exc:
        return [], {"enabled": False, "reason": f"Playwright check failed: {type(exc).__name__}: {exc}"}

    if console_errors:
        findings.append(
            Finding(
                id="BRW_CONSOLE_ERRORS",
                category="browser",
                severity="medium",
                title=f"{len(console_errors)} browser console error(s)",
                description="Runtime JS or resource errors occurred during page load.",
                location=url,
                evidence=" | ".join(console_errors[:4]),
                remediation="Inspect and resolve the console errors before shipping.",
            )
        )
    if page_errors:
        findings.append(
            Finding(
                id="BRW_UNCAUGHT_EXCEPTIONS",
                category="browser",
                severity="high",
                title=f"{len(page_errors)} uncaught runtime JS exception(s)",
                description="Unhandled exceptions can break UI components or interactivity.",
                location=url,
                evidence=" | ".join(page_errors[:4]),
                remediation="Fix the throwing code path and add error boundaries / defensive guards.",
            )
        )
    if failed_requests:
        findings.append(
            Finding(
                id="BRW_FAILED_REQUESTS",
                category="browser",
                severity="medium",
                title=f"{len(failed_requests)} failed subresource request(s) (4xx/5xx)",
                description="Subresources returned HTTP error status codes during rendering.",
                location=url,
                evidence=" | ".join(failed_requests[:5]),
                remediation="Fix broken API endpoints, missing assets, or stale asset paths.",
            )
        )
    if overflow_report.get("mobile_390"):
        findings.append(
            Finding(
                id="BRW_MOBILE_OVERFLOW",
                category="browser",
                severity="medium",
                title="Horizontal overflow detected on mobile viewport (390px)",
                description="Content extends wider than the mobile viewport, causing sideways scrolling.",
                location=url,
                remediation="Check fixed-width containers, large tables, images (`max-width: 100%`), and code blocks.",
            )
        )
    if overflow_report.get("desktop_1440"):
        findings.append(
            Finding(
                id="BRW_DESKTOP_OVERFLOW",
                category="browser",
                severity="low",
                title="Horizontal overflow detected on desktop viewport (1440px)",
                description="Content extends wider than 1440px viewport width.",
                location=url,
                remediation="Audit `100vw` wrappers, negative margins, and unconstrained flex/grid children.",
            )
        )
    if isinstance(metrics.get("dom_nodes"), int) and metrics["dom_nodes"] > 1500:
        findings.append(
            Finding(
                id="BRW_LARGE_DOM",
                category="performance",
                severity="low",
                title=f"Large DOM tree ({metrics['dom_nodes']} nodes)",
                description="Large DOMs increase layout recalculation and memory overhead.",
                location=url,
                remediation="Virtualize long lists and simplify nested wrapper elements.",
            )
        )

    summary = {
        "enabled": True,
        "metrics": metrics,
        "overflow": overflow_report,
        "console_errors": len(console_errors),
        "page_errors": len(page_errors),
        "failed_requests": len(failed_requests),
    }
    return findings, summary
