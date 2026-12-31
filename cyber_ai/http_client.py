from __future__ import annotations

import gzip
import http.client
import ipaddress
import socket
import ssl
import time
import urllib.parse
import zlib
from datetime import datetime, timezone
from typing import Any

from .models import PageSnapshot, TLSInfo, TimingMetrics

USER_AGENT = "SentinelAudit-Defensive/0.1 (read-only QA and passive posture check)"
MAX_BODY_BYTES = 5 * 1024 * 1024  # 5 MiB cap per response
MAX_REDIRECTS = 5
DEFAULT_TIMEOUT = 12.0


def validate_url(url: str) -> str:
    url = url.strip()
    if not url:
        raise ValueError("URL cannot be empty.")
    if "://" not in url:
        url = "https://" + url
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme '{parsed.scheme}'. Only http and https are allowed.")
    if not parsed.hostname:
        raise ValueError(f"Invalid URL (missing hostname): {url}")
    if parsed.username or parsed.password:
        raise ValueError("URLs containing embedded credentials are not accepted.")
    normalized = urllib.parse.urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path or "/", parsed.query, "")
    )
    return normalized


def is_public_url(url: str) -> tuple[bool, str]:
    """Return (True, reason) only if every resolved address is globally routable (anti-SSRF)."""
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False, "Missing hostname."
    if host == "localhost" or host.endswith(".localhost") or host.endswith(".local"):
        return False, f"Blocked non-public hostname '{host}'."
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            return False, f"Blocked non-public IP address {ip}."
        return True, f"Public IP {ip}"
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except OSError as exc:
        return False, f"DNS resolution failed for '{host}': {exc}"
    if not infos:
        return False, f"No addresses resolved for '{host}'."
    for info in infos:
        ip_str = info[4][0].split("%")[0]
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            return False, f"Non-IP address resolved for '{host}': {ip_str}"
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            return False, f"Host '{host}' resolves to non-public address {ip_str}."
    return True, f"Host '{host}' resolves to public IP(s)."


def is_loopback_url(url: str) -> tuple[bool, str]:
    """Return (True, reason) only if the URL resolves exclusively to loopback addresses."""
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname or ""
    if not host:
        return False, "Missing hostname."
    lowered = host.lower()
    if lowered == "localhost":
        return True, "localhost"
    try:
        ip = ipaddress.ip_address(lowered)
        return (ip.is_loopback, f"IP {ip} is loopback" if ip.is_loopback else f"IP {ip} is not loopback")
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except OSError as exc:
        return False, f"DNS resolution failed for '{host}': {exc}"
    if not infos:
        return False, f"No addresses resolved for '{host}'."
    for info in infos:
        ip_str = info[4][0].split("%")[0]
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            return False, f"Non-IP address resolved for '{host}': {ip_str}"
        if not ip.is_loopback:
            return False, f"Host '{host}' resolves to non-loopback address {ip_str}."
    return True, f"Host '{host}' resolves solely to loopback."


def _extract_cert_cn(entries: Any) -> str:
    if not entries:
        return ""
    for rdn in entries:
        for key, value in rdn:
            if key == "commonName":
                return str(value)
    return ""


def _parse_tls_info(tls_sock: ssl.SSLSocket, verified: bool, error: str = "") -> TLSInfo:
    cipher = tls_sock.cipher()
    cert = tls_sock.getpeercert() or {}
    not_after_raw = cert.get("notAfter", "")
    days_remaining: int | None = None
    if not_after_raw:
        try:
            expires = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_remaining = int((expires - datetime.now(timezone.utc)).total_seconds() // 86400)
        except ValueError:
            days_remaining = None
    return TLSInfo(
        enabled=True,
        protocol=tls_sock.version() or "",
        cipher=f"{cipher[0]} ({cipher[2]} bits)" if cipher else "",
        subject_cn=_extract_cert_cn(cert.get("subject")),
        issuer_cn=_extract_cert_cn(cert.get("issuer")),
        not_after=not_after_raw,
        days_remaining=days_remaining,
        verified=verified,
        error=error,
    )


def _decompress_body(data: bytes, content_encoding: str) -> bytes:
    enc = content_encoding.lower().strip()
    if not data or not enc or enc == "identity":
        return data
    try:
        if "gzip" in enc:
            return gzip.decompress(data)
        if "deflate" in enc:
            try:
                return zlib.decompress(data)
            except zlib.error:
                return zlib.decompress(data, -zlib.MAX_WBITS)
    except Exception:
        return data
    return data


def _read_limited(resp: http.client.HTTPResponse, limit: int = MAX_BODY_BYTES) -> tuple[bytes, bool]:
    chunks: list[bytes] = []
    total = 0
    truncated = False
    while True:
        chunk = resp.read(65536)
        if not chunk:
            break
        remaining = limit - total
        if len(chunk) > remaining:
            chunks.append(chunk[:remaining])
            truncated = True
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks), truncated


def _decode_text(data: bytes, content_type: str) -> str:
    charset = "utf-8"
    lower_ct = content_type.lower()
    if "charset=" in lower_ct:
        part = lower_ct.split("charset=", 1)[1].split(";", 1)[0].strip().strip('"').strip("'")
        if part:
            charset = part
    try:
        return data.decode(charset, errors="replace")
    except LookupError:
        return data.decode("utf-8", errors="replace")


def _single_request(
    url: str,
    method: str = "GET",
    timeout: float = DEFAULT_TIMEOUT,
    accept_encoding: str = "gzip, deflate",
    read_body: bool = True,
    block_private_ips: bool = False,
) -> tuple[int, list[tuple[str, str]], bytes, bytes, TimingMetrics, TLSInfo | None]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme
    host = parsed.hostname or ""
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    t_start = time.perf_counter()
    timing = TimingMetrics(url=url, final_url=url, status_code=0)
    tls_info: TLSInfo | None = None
    sock: socket.socket | None = None
    conn: http.client.HTTPConnection | None = None

    try:
        # 1. DNS
        t_dns0 = time.perf_counter()
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        timing.dns_ms = round((time.perf_counter() - t_dns0) * 1000.0, 2)
        if block_private_ips:
            for info in infos:
                ip_str = info[4][0].split("%")[0]
                ip = ipaddress.ip_address(ip_str)
                if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
                    raise ValueError(f"Blocked non-public address {ip_str} (hosted anti-SSRF guard).")
        family, socktype, proto, _, sockaddr = infos[0]

        # 2. TCP
        t_tcp0 = time.perf_counter()
        raw_sock = socket.socket(family, socktype, proto)
        raw_sock.settimeout(timeout)
        raw_sock.connect(sockaddr)
        timing.tcp_ms = round((time.perf_counter() - t_tcp0) * 1000.0, 2)
        sock = raw_sock

        # 3. TLS (if HTTPS)
        if scheme == "https":
            t_tls0 = time.perf_counter()
            ctx = ssl.create_default_context()
            try:
                tls_sock = ctx.wrap_socket(raw_sock, server_hostname=host)
                tls_info = _parse_tls_info(tls_sock, verified=True)
                sock = tls_sock
            except ssl.SSLCertVerificationError as cert_exc:
                # Re-connect once without verification solely to inspect certificate metadata.
                raw_sock.close()
                raw_sock = socket.socket(family, socktype, proto)
                raw_sock.settimeout(timeout)
                raw_sock.connect(sockaddr)
                inspect_ctx = ssl.create_default_context()
                inspect_ctx.check_hostname = False
                inspect_ctx.verify_mode = ssl.CERT_NONE
                tls_sock = inspect_ctx.wrap_socket(raw_sock, server_hostname=host)
                tls_info = _parse_tls_info(tls_sock, verified=False, error=str(cert_exc))
                sock = tls_sock
            timing.tls_ms = round((time.perf_counter() - t_tls0) * 1000.0, 2)
            conn = http.client.HTTPSConnection(host, port, timeout=timeout)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)

        conn.sock = sock

        # 4. Request & TTFB
        req_headers = {
            "User-Agent": USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Encoding": accept_encoding,
            "Connection": "close",
        }
        t_req0 = time.perf_counter()
        conn.request(method, path, headers=req_headers)
        resp = conn.getresponse()
        timing.ttfb_ms = round((time.perf_counter() - t_req0) * 1000.0, 2)

        raw_headers = [(k, v) for k, v in resp.getheaders()]
        header_map = {k.lower(): v for k, v in raw_headers}
        timing.status_code = resp.status
        timing.http_version = f"HTTP/{resp.version / 10:.1f}"
        timing.content_encoding = header_map.get("content-encoding", "")
        timing.content_type = header_map.get("content-type", "")

        # 5. Transfer
        t_tr0 = time.perf_counter()
        if method == "HEAD" or not read_body:
            raw_body = b""
            decoded = b""
        else:
            raw_body, _ = _read_limited(resp)
            decoded = _decompress_body(raw_body, timing.content_encoding)
        timing.transfer_ms = round((time.perf_counter() - t_tr0) * 1000.0, 2)
        timing.transfer_bytes = len(raw_body)
        timing.decoded_bytes = len(decoded)
        timing.total_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
        return resp.status, raw_headers, raw_body, decoded, timing, tls_info
    except Exception as exc:
        timing.total_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
        timing.error = f"{type(exc).__name__}: {exc}"
        return 0, [], b"", b"", timing, tls_info
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        elif sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def fetch_page(
    url: str,
    timeout: float = DEFAULT_TIMEOUT,
    max_redirects: int = MAX_REDIRECTS,
    block_private_ips: bool = False,
) -> PageSnapshot:
    """Safely fetch a page with bounded redirect tracking and full timing/TLS telemetry."""
    current = validate_url(url)
    if block_private_ips:
        pub, reason = is_public_url(current)
        if not pub:
            t = TimingMetrics(url=url, final_url=current, status_code=0, error=reason)
            return PageSnapshot(
                url=url, final_url=current, status_code=0, headers={}, raw_headers=[],
                body=b"", text="", timing=t, error=reason,
            )
    chain: list[dict[str, Any]] = []
    total_ms = 0.0

    for step in range(max_redirects + 1):
        status, raw_headers, _raw_body, decoded, timing, tls_info = _single_request(
            current, method="GET", timeout=timeout, block_private_ips=block_private_ips
        )
        total_ms += timing.total_ms
        header_map = {k.lower(): v for k, v in raw_headers}

        if timing.error:
            timing.url = url
            timing.final_url = current
            timing.redirects = len(chain)
            timing.total_ms = round(total_ms, 2)
            return PageSnapshot(
                url=url,
                final_url=current,
                status_code=0,
                headers=header_map,
                raw_headers=raw_headers,
                body=b"",
                text="",
                timing=timing,
                tls=tls_info,
                redirect_chain=chain,
                error=timing.error,
            )

        if status in (301, 302, 303, 307, 308) and header_map.get("location"):
            next_url = urllib.parse.urljoin(current, header_map["location"].strip())
            parsed_next = urllib.parse.urlsplit(next_url)
            if parsed_next.scheme not in ("http", "https"):
                timing.error = f"Blocked redirect to unsupported scheme: {parsed_next.scheme}"
                return PageSnapshot(
                    url=url,
                    final_url=current,
                    status_code=status,
                    headers=header_map,
                    raw_headers=raw_headers,
                    body=b"",
                    text="",
                    timing=timing,
                    tls=tls_info,
                    redirect_chain=chain,
                    error=timing.error,
                )
            chain.append({"url": current, "status": status, "location": next_url})
            current = urllib.parse.urlunsplit(
                (parsed_next.scheme, parsed_next.netloc, parsed_next.path or "/", parsed_next.query, "")
            )
            if step == max_redirects:
                timing.url = url
                timing.final_url = current
                timing.redirects = len(chain)
                timing.total_ms = round(total_ms, 2)
                timing.error = f"Exceeded maximum redirects ({max_redirects})"
                return PageSnapshot(
                    url=url,
                    final_url=current,
                    status_code=status,
                    headers=header_map,
                    raw_headers=raw_headers,
                    body=b"",
                    text="",
                    timing=timing,
                    tls=tls_info,
                    redirect_chain=chain,
                    error=timing.error,
                )
            continue

        timing.url = url
        timing.final_url = current
        timing.redirects = len(chain)
        timing.total_ms = round(total_ms, 2)
        text = ""
        ct = header_map.get("content-type", "")
        if "html" in ct.lower() or "xml" in ct.lower() or "text/" in ct.lower() or "json" in ct.lower() or not ct:
            text = _decode_text(decoded, ct)

        return PageSnapshot(
            url=url,
            final_url=current,
            status_code=status,
            headers=header_map,
            raw_headers=raw_headers,
            body=decoded,
            text=text,
            timing=timing,
            tls=tls_info,
            redirect_chain=chain,
        )

    raise RuntimeError("Unreachable redirect loop exit.")


def check_http_to_https_redirect(
    url: str, timeout: float = 6.0, block_private_ips: bool = False
) -> bool | None:
    """Single passive check: does plain HTTP for this host redirect cleanly to HTTPS?"""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname:
        return None
    loopback, _ = is_loopback_url(url)
    if loopback:
        return None
    http_url = urllib.parse.urlunsplit(("http", parsed.netloc, parsed.path or "/", parsed.query, ""))
    status, raw_headers, _, _, timing, _ = _single_request(
        http_url, method="HEAD", timeout=timeout, read_body=False, block_private_ips=block_private_ips
    )
    if timing.error or status == 0:
        return None
    header_map = {k.lower(): v for k, v in raw_headers}
    if status in (301, 302, 303, 307, 308):
        loc = header_map.get("location", "").strip()
        if loc.lower().startswith("https://"):
            return True
    return False


def check_resource_status(
    url: str, timeout: float = 8.0, block_private_ips: bool = False
) -> tuple[int, str, dict[str, str]]:
    """Check if a linked URL/asset responds cleanly (HEAD first, fallback GET without full read)."""
    try:
        target = validate_url(url)
    except ValueError as exc:
        return 0, str(exc), {}
    if block_private_ips:
        pub, reason = is_public_url(target)
        if not pub:
            return 0, reason, {}
    status, raw_headers, _, _, timing, _ = _single_request(
        target, method="HEAD", timeout=timeout, read_body=False, block_private_ips=block_private_ips
    )
    if timing.error or status in (403, 405, 501, 0):
        status, raw_headers, _, _, timing, _ = _single_request(
            target, method="GET", timeout=timeout, read_body=False, block_private_ips=block_private_ips
        )
    header_map = {k.lower(): v for k, v in raw_headers}
    if status in (301, 302, 303, 307, 308) and header_map.get("location"):
        next_url = urllib.parse.urljoin(target, header_map["location"].strip())
        try:
            next_valid = validate_url(next_url)
            status, raw_headers, _, _, timing, _ = _single_request(
                next_valid, method="HEAD", timeout=timeout, read_body=False, block_private_ips=block_private_ips
            )
            header_map = {k.lower(): v for k, v in raw_headers}
        except ValueError:
            pass
    return status, timing.error, header_map
