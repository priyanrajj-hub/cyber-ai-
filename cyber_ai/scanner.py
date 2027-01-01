from __future__ import annotations

import collections
import concurrent.futures
import urllib.parse
import urllib.robotparser
from pathlib import Path

from .ai_analyst import analyze_report
from .browser_audit import run_browser_audit
from .code_audit import audit_code_directory
from .dep_audit import audit_dependencies_and_ci
from .http_client import USER_AGENT, check_http_to_https_redirect, check_resource_status, fetch_page, validate_url
from .load_bench import run_loopback_benchmark
from .models import AuditReport, Finding
from .oss_tools import run_oss_code_tools
from .perf_audit import audit_page_performance, audit_static_asset_headers
from .qa_audit import (
    audit_page_qa,
    extract_assets_and_links,
    extract_same_origin_pages,
    parse_html,
)
from .security_audit import audit_page_security_passive, build_header_matrix

MAX_CRAWL_PAGES = 50
MAX_ASSET_CHECKS = 50


def _load_robots_parser(
    start_url: str, block_private_ips: bool = False
) -> tuple[urllib.robotparser.RobotFileParser | None, str]:
    parsed = urllib.parse.urlsplit(start_url)
    robots_url = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, "/robots.txt", "", ""))
    snap = fetch_page(robots_url, timeout=6.0, max_redirects=2, block_private_ips=block_private_ips)
    if snap.error or snap.status_code != 200 or not snap.text:
        return None, ""
    rp = urllib.robotparser.RobotFileParser()
    rp.set_url(robots_url)
    rp.parse(snap.text.splitlines())
    return rp, f"Loaded robots.txt ({len(snap.text.splitlines())} lines)."


def run_audit(
    url: str | None = None,
    code_dir: str | Path | None = None,
    max_pages: int = 10,
    max_assets: int = 30,
    use_browser: bool = False,
    run_bench: bool = False,
    bench_requests: int = 40,
    bench_concurrency: int = 5,
    use_ai: bool = True,
    ai_model: str | None = None,
    ai_provider: str | None = None,
    ai_base_url: str | None = None,
    respect_robots: bool = True,
    block_private_ips: bool = False,
    request_timeout: float = 12.0,
    use_oss_tools: bool = False,
) -> AuditReport:
    if not url and not code_dir:
        raise ValueError("Provide at least one target: --url and/or --code-dir.")

    label = url or str(Path(code_dir).resolve())  # type: ignore[arg-type]
    report = AuditReport(target=label)
    max_pages = max(1, min(int(max_pages), MAX_CRAWL_PAGES))
    max_assets = max(0, min(int(max_assets), MAX_ASSET_CHECKS))

    if url:
        start_url = validate_url(url)
        report.target = start_url
        queue: collections.deque[str] = collections.deque([start_url])
        visited: set[str] = set()
        seen_titles: dict[str, str] = {}
        seen_descriptions: dict[str, str] = {}
        assets_to_check: dict[str, tuple[str, str]] = {}
        robots_parser: urllib.robotparser.RobotFileParser | None = None
        if respect_robots:
            robots_parser, robots_note = _load_robots_parser(start_url, block_private_ips=block_private_ips)
            if robots_note:
                report.notes.append(robots_note)

        while queue and len(visited) < max_pages:
            current = queue.popleft()
            if current in visited:
                continue
            if robots_parser is not None and current != start_url and not robots_parser.can_fetch(USER_AGENT, current):
                report.notes.append(f"Skipped disallowed path per robots.txt: {current}")
                continue
            visited.add(current)

            snapshot = fetch_page(current, timeout=request_timeout, block_private_ips=block_private_ips)
            is_primary = len(visited) == 1
            if is_primary:
                snapshot.http_to_https_redirect = check_http_to_https_redirect(
                    snapshot.final_url, timeout=min(request_timeout, 6.0), block_private_ips=block_private_ips
                )
                report.tls_info = snapshot.tls
                if not snapshot.error and snapshot.status_code not in (403, 429, 503):
                    report.header_matrix = build_header_matrix(snapshot)

            report.timings.append(snapshot.timing)
            report.pages_scanned += 1

            if snapshot.error:
                report.findings.append(
                    Finding(
                        id="QA_FETCH_FAILED",
                        category="qa",
                        severity="high" if is_primary else "medium",
                        title=f"Failed to fetch page: {snapshot.error}",
                        description="Could not retrieve the page cleanly within timeout/redirect limits.",
                        location=current,
                        remediation="Verify host availability, DNS, TLS certificate, and server responsiveness.",
                    )
                )
                continue

            parsed = parse_html(snapshot.text)
            report.findings.extend(audit_page_qa(snapshot, parsed, seen_titles, seen_descriptions))
            report.findings.extend(audit_page_security_passive(snapshot, parsed, is_primary=is_primary))
            report.findings.extend(audit_page_performance(snapshot, parsed))

            if len(visited) < max_pages:
                for next_page in extract_same_origin_pages(snapshot.final_url, parsed):
                    if next_page not in visited and next_page not in queue:
                        queue.append(next_page)

            for kind, asset_url in extract_assets_and_links(snapshot.final_url, parsed):
                if asset_url not in assets_to_check and len(assets_to_check) < max_assets:
                    assets_to_check[asset_url] = (kind, snapshot.final_url)

        # Bounded parallel read-only HEAD/GET status checks on linked assets
        if assets_to_check:
            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                fut_map = {
                    pool.submit(
                        check_resource_status,
                        asset_url,
                        timeout=min(request_timeout, 8.0),
                        block_private_ips=block_private_ips,
                    ): (asset_url, meta)
                    for asset_url, meta in assets_to_check.items()
                }
                for fut in concurrent.futures.as_completed(fut_map):
                    asset_url, (kind, source_page) = fut_map[fut]
                    report.assets_checked += 1
                    status, err, asset_headers = fut.result()
                    if err or status == 0:
                        report.findings.append(
                            Finding(
                                id="QA_BROKEN_RESOURCE",
                                category="qa",
                                severity="low",
                                title=f"Unreachable {kind}: {asset_url}",
                                description=f"Resource linked from {source_page} could not be fetched ({err or 'no response'}).",
                                location=source_page,
                                evidence=asset_url,
                                remediation="Fix or remove the broken URL.",
                            )
                        )
                    elif status >= 400:
                        sev = "medium" if kind in ("script", "stylesheet", "image") else "low"
                        report.findings.append(
                            Finding(
                                id="QA_BROKEN_LINK" if kind == "link" else "QA_BROKEN_ASSET",
                                category="qa",
                                severity=sev,
                                title=f"Broken {kind} (HTTP {status})",
                                description=f"Referenced from {source_page} and returned HTTP {status}.",
                                location=source_page,
                                evidence=asset_url,
                                remediation="Update the reference to a working URL or remove the dead resource.",
                            )
                        )
                    else:
                        report.findings.extend(
                            audit_static_asset_headers(asset_url, kind, asset_headers, source_page)
                        )

        if use_browser:
            b_findings, b_summary = run_browser_audit(start_url)
            report.findings.extend(b_findings)
            report.browser_summary = b_summary
            if not b_summary.get("enabled"):
                report.notes.append(str(b_summary.get("reason", "Browser check skipped.")))

        if run_bench:
            try:
                report.benchmark = run_loopback_benchmark(
                    start_url, requests_count=bench_requests, concurrency=bench_concurrency
                )
            except ValueError as exc:
                report.notes.append(str(exc))

    if code_dir:
        code_findings, files_count, code_notes = audit_code_directory(code_dir)
        dep_findings = audit_dependencies_and_ci(code_dir)
        report.findings.extend(code_findings)
        report.findings.extend(dep_findings)
        if use_oss_tools and not block_private_ips:
            oss_findings, oss_notes = run_oss_code_tools(code_dir)
            report.findings.extend(oss_findings)
            report.notes.extend(oss_notes)
        report.files_scanned = files_count
        report.notes.extend(code_notes)

    report.finalize()
    report.ai_summary = analyze_report(
        report,
        use_ai=use_ai,
        model=ai_model,
        provider=ai_provider,
        base_url=ai_base_url,
    )
    return report
