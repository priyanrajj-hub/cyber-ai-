from __future__ import annotations

import urllib.parse

from .models import Finding, PageSnapshot
from .qa_audit import ParsedHTML


def audit_page_performance(snapshot: PageSnapshot, parsed: ParsedHTML) -> list[Finding]:
    findings: list[Finding] = []
    if snapshot.status_code in (403, 429, 503):
        return findings
    loc = snapshot.final_url
    t = snapshot.timing
    headers = snapshot.headers
    is_html = "html" in headers.get("content-type", "").lower() or "<html" in snapshot.text.lower()

    if t.ttfb_ms > 800:
        sev = "high" if t.ttfb_ms > 1800 else "medium"
        findings.append(
            Finding(
                id="PERF_SLOW_TTFB",
                category="performance",
                severity=sev,
                title=f"Slow Time to First Byte (TTFB: {t.ttfb_ms:.0f} ms)",
                description="Server took longer than 800 ms to start sending the response.",
                location=loc,
                evidence=f"dns={t.dns_ms}ms tcp={t.tcp_ms}ms tls={t.tls_ms}ms ttfb={t.ttfb_ms}ms",
                remediation="Cache server responses, optimize DB queries/SSR, or place a CDN edge layer in front.",
            )
        )

    if t.redirects >= 2:
        findings.append(
            Finding(
                id="PERF_REDIRECT_CHAIN",
                category="performance",
                severity="low",
                title=f"Multiple redirects ({t.redirects}) before final page",
                description="Redirect chains add round-trip latency to every initial visit.",
                location=loc,
                remediation="Point links directly to the canonical final URL.",
            )
        )

    if t.decoded_bytes > 1024 and not t.content_encoding:
        findings.append(
            Finding(
                id="PERF_NO_COMPRESSION",
                category="performance",
                severity="medium",
                title="Text/HTML response served without compression",
                description=f"Transferred {t.transfer_bytes:,} uncompressed bytes (gzip/br not negotiated).",
                location=loc,
                remediation="Enable Brotli (`br`) or `gzip` compression at the web server or CDN.",
            )
        )

    if t.decoded_bytes > 200 * 1024 and is_html:
        findings.append(
            Finding(
                id="PERF_LARGE_HTML",
                category="performance",
                severity="high" if t.decoded_bytes > 750 * 1024 else "medium",
                title=f"Large HTML document ({t.decoded_bytes // 1024} KiB decoded)",
                description="Oversized HTML delays parsing, hydration, and First Contentful Paint.",
                location=loc,
                remediation="Paginate content, trim inline SVG/JSON bloat, and move scripts/styles to cached bundles.",
            )
        )

    cache_control = headers.get("cache-control", "").lower()
    etag = headers.get("etag", "")
    if not cache_control and not etag and not headers.get("last-modified"):
        findings.append(
            Finding(
                id="PERF_NO_CACHE_HEADERS",
                category="performance",
                severity="low",
                title="Missing caching headers (Cache-Control / ETag)",
                description="Repeat visits must re-download or fail conditional validation cleanly.",
                location=loc,
                remediation="Configure `Cache-Control` (plus `ETag` for HTML and immutable long-TTL for hashed assets).",
            )
        )

    if not is_html:
        return findings

    blocking_scripts = [
        str(s.get("src", ""))
        for s in parsed.scripts
        if s.get("in_head")
        and s.get("src")
        and not s.get("async")
        and not s.get("defer")
        and s.get("type") != "module"
    ]
    if blocking_scripts:
        findings.append(
            Finding(
                id="PERF_RENDER_BLOCKING_JS",
                category="performance",
                severity="medium",
                title=f"{len(blocking_scripts)} render-blocking script(s) in <head>",
                description="Synchronous `<script>` tags in `<head>` pause HTML parsing and delay first paint.",
                location=loc,
                evidence=", ".join(blocking_scripts[:4]),
                remediation="Add `defer` or `async`, use `type=\"module\"`, or move non-critical scripts to footer.",
            )
        )

    if parsed.inline_style_tag_bytes > 50 * 1024 or parsed.inline_styles_count > 30:
        findings.append(
            Finding(
                id="PERF_INLINE_STYLE_BLOAT",
                category="performance",
                severity="low",
                title="Heavy inline CSS usage",
                description=(
                    f"Found {parsed.inline_styles_count} inline style attributes and "
                    f"{parsed.inline_style_tag_bytes // 1024} KiB of inline <style> tags."
                ),
                location=loc,
                remediation="Extract shared styles into cacheable external stylesheets.",
            )
        )

    if parsed.inline_script_tag_bytes > 60 * 1024:
        findings.append(
            Finding(
                id="PERF_INLINE_SCRIPT_BLOAT",
                category="performance",
                severity="low",
                title=f"Large inline JavaScript payload ({parsed.inline_script_tag_bytes // 1024} KiB)",
                description="Large inline scripts inflate HTML and cannot be independently cached across routes.",
                location=loc,
                remediation="Split and serve large JS via cacheable hashed bundles.",
            )
        )

    lazy_candidates = [img for img in parsed.images if img.get("src") and not img.get("loading")]
    if len(parsed.images) >= 8 and len(lazy_candidates) >= 6:
        findings.append(
            Finding(
                id="PERF_MISSING_LAZY_LOAD",
                category="performance",
                severity="info",
                title=f"{len(lazy_candidates)}/{len(parsed.images)} images omit loading=\"lazy\"",
                description="Below-the-fold images without lazy loading compete with LCP resources.",
                location=loc,
                remediation="Add `loading=\"lazy\"` on below-the-fold images (keep hero image eager).",
            )
        )

    # Third-party origin count
    base_host = (urllib.parse.urlsplit(loc).hostname or "").lower()
    third_party: set[str] = set()
    for s in parsed.scripts:
        src = str(s.get("src", ""))
        if src:
            h = (urllib.parse.urlsplit(urllib.parse.urljoin(loc, src)).hostname or "").lower()
            if h and h != base_host:
                third_party.add(h)
    for sh in parsed.stylesheets:
        href = sh.get("href", "")
        if href:
            h = (urllib.parse.urlsplit(urllib.parse.urljoin(loc, href)).hostname or "").lower()
            if h and h != base_host:
                third_party.add(h)
    if len(third_party) >= 4:
        findings.append(
            Finding(
                id="PERF_MANY_THIRD_PARTY_ORIGINS",
                category="performance",
                severity="low",
                title=f"{len(third_party)} third-party script/CSS origins loaded",
                description="Each external origin adds DNS/TCP/TLS latency and third-party failure risk.",
                location=loc,
                evidence=", ".join(sorted(third_party)[:6]),
                remediation="Audit and remove unused third-party embeds, self-host fonts/libs, or add `preconnect`.",
            )
        )

    return findings


def audit_static_asset_headers(
    asset_url: str,
    kind: str,
    headers: dict[str, str],
    source_page: str,
) -> list[Finding]:
    """Evaluate response headers returned during the normal HEAD/GET check of a linked asset."""
    findings: list[Finding] = []
    if kind not in ("image", "script", "stylesheet"):
        return findings

    lower_path = urllib.parse.urlsplit(asset_url).path.lower()
    raw_len = headers.get("content-length", "").strip()
    size_bytes = int(raw_len) if raw_len.isdigit() else 0
    encoding = headers.get("content-encoding", "").strip()
    cache_control = headers.get("cache-control", "").strip()

    if kind == "image" and size_bytes > 300 * 1024:
        findings.append(
            Finding(
                id="PERF_OVERSIZED_IMAGE",
                category="performance",
                severity="medium" if size_bytes > 900 * 1024 else "low",
                title=f"Large image asset ({size_bytes // 1024} KiB)",
                description=f"Oversized image referenced from {source_page} slows LCP and mobile bandwidth.",
                location=asset_url,
                evidence=f"Content-Length: {size_bytes:,} bytes",
                remediation="Resize to display dimensions and compress to WebP or AVIF.",
            )
        )
    elif kind == "image" and size_bytes > 150 * 1024 and lower_path.endswith((".png", ".jpg", ".jpeg", ".bmp")):
        findings.append(
            Finding(
                id="PERF_LEGACY_IMAGE_FORMAT",
                category="performance",
                severity="info",
                title=f"Legacy raster image format could be smaller ({size_bytes // 1024} KiB)",
                description="Converting large PNG/JPEG assets to WebP or AVIF typically saves 25-60% bytes.",
                location=asset_url,
                remediation="Export optimized WebP/AVIF variants with responsive `srcset`.",
            )
        )

    if kind in ("script", "stylesheet") and size_bytes > 50 * 1024 and not encoding:
        findings.append(
            Finding(
                id="PERF_UNCOMPRESSED_ASSET",
                category="performance",
                severity="low",
                title=f"Large {kind} served without compression ({size_bytes // 1024} KiB)",
                description="Uncompressed JS/CSS bundles increase download and parse time.",
                location=asset_url,
                remediation="Enable Brotli (`br`) or `gzip` compression for JS/CSS assets.",
            )
        )

    if not cache_control and not headers.get("etag"):
        findings.append(
            Finding(
                id="PERF_STATIC_NO_CACHE",
                category="performance",
                severity="info",
                title=f"Static {kind} missing Cache-Control/ETag",
                description="Repeat visitors re-fetch unchanged static assets unnecessarily.",
                location=asset_url,
                remediation="Use content-hashed filenames with `Cache-Control: public, max-age=31536000, immutable`.",
            )
        )

    return findings
