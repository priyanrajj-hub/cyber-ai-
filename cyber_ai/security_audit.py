from __future__ import annotations

import re
import urllib.parse

from .models import Finding, PageSnapshot
from .qa_audit import ParsedHTML

VERSION_DISCLOSURE_RE = re.compile(r"\d+\.\d+(\.\d+)?")
PASSWORD_AUTOCOMPLETE_HEADERS = ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version")
ANALYTICS_COOKIE_PREFIXES = (
    "_ga", "_gid", "_gat", "_gcl_", "_fbp", "_uet", "kndctr_", "amcv_", "amcvs_",
    "mbox", "consent", "visitor_info", "ysc", "gps", "nid", "1p_jar", "_cfuvid", "cf_clearance",
    "utm_", "gclid", "fbclid", "msclkid", "handl_", "_hs", "_mkto", "sbjs_",
)
SESSION_COOKIE_TOKENS = ("session", "jsessionid", "phpsessid", "auth", "token", "jwt", "sid", "csrf")


def build_header_matrix(snapshot: PageSnapshot) -> list[dict[str, str]]:
    """Build a crisp PASS/WEAK/MISSING matrix for the primary page's transport & security headers."""
    h = snapshot.headers
    parsed = urllib.parse.urlsplit(snapshot.final_url)
    is_https = parsed.scheme == "https"
    csp = h.get("content-security-policy", "").strip()
    csp_d = _parse_csp(csp) if csp else {}
    has_script_policy = ("script-src" in csp_d) or ("default-src" in csp_d)
    script_src = csp_d.get("script-src") or csp_d.get("default-src") or []
    csp_status = "missing"
    if csp:
        weak = (not has_script_policy) or ("'unsafe-eval'" in script_src) or (
            "'unsafe-inline'" in script_src and not any(t.startswith(("'nonce-", "'sha256-", "'sha384-")) for t in script_src)
        )
        csp_status = "weak" if weak else "pass"

    hsts = h.get("strict-transport-security", "").strip()
    hsts_status = "pass" if hsts else ("na" if not is_https else "missing")
    if hsts:
        m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
        if m and int(m.group(1)) < 15552000:
            hsts_status = "weak"

    nosniff = h.get("x-content-type-options", "").strip()
    xfo = h.get("x-frame-options", "").strip()
    frame_ok = bool(xfo) or ("frame-ancestors" in csp_d)
    ref_pol = h.get("referrer-policy", "").strip()
    perm_pol = h.get("permissions-policy", "").strip()
    coop = h.get("cross-origin-opener-policy", "").strip()

    tls_status = "na"
    tls_val = "Plain HTTP"
    if is_https and snapshot.tls:
        if snapshot.tls.verified and snapshot.tls.protocol in ("TLSv1.2", "TLSv1.3"):
            tls_status = "pass"
            tls_val = f"{snapshot.tls.protocol} ({snapshot.tls.days_remaining}d left)" if snapshot.tls.days_remaining is not None else snapshot.tls.protocol
        else:
            tls_status = "weak"
            tls_val = snapshot.tls.error or snapshot.tls.protocol or "Unverified"

    coop_status = "missing"
    if coop:
        coop_status = "weak" if "unsafe-none" in coop.lower() else "pass"
    return [
        {"header": "HTTPS / TLS", "status": tls_status, "value": tls_val},
        {"header": "Content-Security-Policy", "status": csp_status, "value": csp[:90] if csp else "Not set"},
        {"header": "Strict-Transport-Security", "status": hsts_status, "value": hsts[:90] if hsts else "Not set"},
        {"header": "X-Content-Type-Options", "status": "pass" if nosniff.lower() == "nosniff" else "missing", "value": nosniff or "Not set"},
        {"header": "Frame Protection (XFO / CSP)", "status": "pass" if frame_ok else "missing", "value": xfo or ("frame-ancestors set" if "frame-ancestors" in csp_d else "Not set")},
        {"header": "Referrer-Policy", "status": "pass" if ref_pol else "missing", "value": ref_pol or "Not set"},
        {"header": "Permissions-Policy", "status": "pass" if perm_pol else "missing", "value": perm_pol[:90] if perm_pol else "Not set"},
        {"header": "Cross-Origin-Opener-Policy", "status": coop_status, "value": coop or "Not set"},
    ]


def _parse_csp(csp: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for part in csp.split(";"):
        part = part.strip()
        if not part:
            continue
        tokens = part.split()
        name = tokens[0].lower()
        values = tokens[1:]
        directives[name] = values
    return directives


def audit_page_security_passive(
    snapshot: PageSnapshot,
    parsed: ParsedHTML,
    is_primary: bool = False,
) -> list[Finding]:
    """Strictly passive security posture inspection of normal HTTP/TLS responses."""
    findings: list[Finding] = []
    if snapshot.status_code in (403, 429, 503):
        return findings
    loc = snapshot.final_url
    headers = snapshot.headers
    parsed_url = urllib.parse.urlsplit(loc)
    is_https = parsed_url.scheme == "https"
    is_html = "html" in headers.get("content-type", "").lower() or "<html" in snapshot.text.lower()

    # 1. HTTPS & TLS posture
    if not is_https and is_primary:
        host_lower = (parsed_url.hostname or "").lower()
        if host_lower not in ("localhost", "127.0.0.1", "::1"):
            findings.append(
                Finding(
                    id="SEC_NO_HTTPS",
                    category="security",
                    severity="high",
                    title="Site served over unencrypted HTTP",
                    description="Traffic over HTTP can be intercepted or altered in transit.",
                    location=loc,
                    remediation="Enable TLS (e.g., Let's Encrypt / managed HTTPS) and redirect all HTTP requests to HTTPS.",
                )
            )
        else:
            findings.append(
                Finding(
                    id="SEC_LOCAL_HTTP",
                    category="security",
                    severity="info",
                    title="Local target is using plain HTTP (expected for dev)",
                    description="HTTPS/HSTS checks are relaxed for loopback development servers.",
                    location=loc,
                    remediation="Ensure HTTPS and HSTS are enabled in staging and production.",
                )
            )

    if is_https and snapshot.tls is not None and is_primary:
        tls = snapshot.tls
        if not tls.verified:
            findings.append(
                Finding(
                    id="SEC_TLS_INVALID_CERT",
                    category="security",
                    severity="high",
                    title="TLS certificate verification failed",
                    description="Clients may see security warnings or fail to connect securely.",
                    location=loc,
                    evidence=tls.error[:200],
                    remediation="Install a valid, trusted certificate matching the domain and full intermediate chain.",
                )
            )
        if tls.protocol in ("TLSv1", "TLSv1.1", "SSLv3"):
            findings.append(
                Finding(
                    id="SEC_TLS_LEGACY_PROTOCOL",
                    category="security",
                    severity="high",
                    title=f"Legacy TLS protocol negotiated ({tls.protocol})",
                    description="TLS 1.0/1.1 are deprecated due to known cryptographic weaknesses.",
                    location=loc,
                    remediation="Disable TLS 1.0/1.1 and allow only TLS 1.2 and TLS 1.3.",
                )
            )
        if tls.days_remaining is not None:
            if tls.days_remaining < 0:
                findings.append(
                    Finding(
                        id="SEC_TLS_EXPIRED",
                        category="security",
                        severity="critical",
                        title="TLS certificate is expired",
                        description=f"Certificate expired {abs(tls.days_remaining)} day(s) ago ({tls.not_after}).",
                        location=loc,
                        remediation="Renew and deploy the TLS certificate immediately and automate renewal.",
                    )
                )
            elif tls.days_remaining < 21:
                findings.append(
                    Finding(
                        id="SEC_TLS_EXPIRING_SOON",
                        category="security",
                        severity="medium",
                        title=f"TLS certificate expires in {tls.days_remaining} day(s)",
                        description=f"Certificate notAfter: {tls.not_after}.",
                        location=loc,
                        remediation="Renew certificate and verify automated renewal monitoring.",
                    )
                )

    if is_primary and snapshot.http_to_https_redirect is False:
        findings.append(
            Finding(
                id="SEC_NO_HTTPS_REDIRECT",
                category="security",
                severity="medium",
                title="Plain HTTP does not redirect to HTTPS",
                description="Visitors typing the bare domain without https:// may land on cleartext HTTP.",
                location=loc,
                remediation="Configure a 301/308 redirect from http:// to https:// at your reverse proxy or CDN.",
            )
        )

    # 2. Security headers
    has_password_form = any(inp.get("type") == "password" for inp in parsed.inputs)
    csp = headers.get("content-security-policy", "").strip()
    csp_directives = _parse_csp(csp) if csp else {}

    if not csp and is_html:
        findings.append(
            Finding(
                id="SEC_MISSING_CSP",
                category="security",
                severity="high" if has_password_form else "medium",
                title="Missing Content-Security-Policy (CSP) header" + (" on login page" if has_password_form else ""),
                description="CSP restricts allowed script/style/frame origins and mitigates XSS blast radius.",
                location=loc,
                remediation=(
                    "Start with Content-Security-Policy-Report-Only, then enforce a strict policy such as: "
                    "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'."
                ),
            )
        )
    elif csp:
        if "default-src" not in csp_directives and "script-src" not in csp_directives:
            findings.append(
                Finding(
                    id="SEC_CSP_MISSING_SCRIPT_POLICY",
                    category="security",
                    severity="medium",
                    title="CSP defines no default-src or script-src directive",
                    description=f"Current CSP (`{csp[:120]}`) does not restrict script or resource origins (no XSS protection).",
                    location=loc,
                    evidence=csp[:160],
                    remediation="Add `default-src 'self'; script-src 'self' 'nonce-...'; object-src 'none';` alongside `frame-ancestors`.",
                )
            )
        script_src = csp_directives.get("script-src") or csp_directives.get("default-src") or []
        if "'unsafe-eval'" in script_src:
            findings.append(
                Finding(
                    id="SEC_CSP_UNSAFE_EVAL",
                    category="security",
                    severity="medium",
                    title="CSP allows 'unsafe-eval'",
                    description="Permitting eval-style code execution weakens XSS defense-in-depth.",
                    location=loc,
                    evidence=" ".join(script_src)[:160],
                    remediation="Remove 'unsafe-eval' by eliminating dynamic eval/Function usage.",
                )
            )
        if "'unsafe-inline'" in script_src and not any(t.startswith(("'nonce-", "'sha256-", "'sha384-")) for t in script_src):
            findings.append(
                Finding(
                    id="SEC_CSP_UNSAFE_INLINE_SCRIPT",
                    category="security",
                    severity="medium",
                    title="CSP script policy allows 'unsafe-inline' without nonces/hashes",
                    description="Inline scripts without cryptographic nonces weaken script-injection protection.",
                    location=loc,
                    evidence=" ".join(script_src)[:160],
                    remediation="Move inline JS to external files or adopt CSP nonces/hashes.",
                )
            )
        if "*" in script_src or "https:" in script_src:
            findings.append(
                Finding(
                    id="SEC_CSP_WILDCARD",
                    category="security",
                    severity="medium",
                    title="Overly broad wildcard source in CSP",
                    description="Wildcard script origins allow untrusted hosts to supply executable code.",
                    location=loc,
                    evidence=" ".join(script_src)[:160],
                    remediation="Allowlist only explicit trusted domains or use 'strict-dynamic' with nonces.",
                )
            )
        if "object-src" not in csp_directives:
            findings.append(
                Finding(
                    id="SEC_CSP_NO_OBJECT_SRC",
                    category="security",
                    severity="low",
                    title="CSP missing object-src 'none'",
                    description="Restricting plugin/object embeds closes legacy browser embed risks.",
                    location=loc,
                    remediation="Add `object-src 'none';` to your Content-Security-Policy.",
                )
            )

    if is_https and "strict-transport-security" not in headers:
        findings.append(
            Finding(
                id="SEC_MISSING_HSTS",
                category="security",
                severity="high" if has_password_form else "medium",
                title="Missing Strict-Transport-Security (HSTS) header" + (" on login page" if has_password_form else ""),
                description="Without HSTS, browsers may attempt downgradeable HTTP connections on first visit.",
                location=loc,
                remediation="Add `Strict-Transport-Security: max-age=31536000; includeSubDomains` over HTTPS.",
            )
        )
    elif is_https:
        hsts = headers.get("strict-transport-security", "")
        m = re.search(r"max-age\s*=\s*(\d+)", hsts, re.IGNORECASE)
        if m and int(m.group(1)) < 15552000:
            findings.append(
                Finding(
                    id="SEC_WEAK_HSTS",
                    category="security",
                    severity="low",
                    title="HSTS max-age is shorter than 180 days",
                    description=f"Current header: {hsts}",
                    location=loc,
                    remediation="Increase `max-age` to at least `31536000` (1 year) once HTTPS is verified stable.",
                )
            )

    if headers.get("x-content-type-options", "").lower().strip() != "nosniff":
        findings.append(
            Finding(
                id="SEC_MISSING_NOSNIFF",
                category="security",
                severity="low",
                title="Missing X-Content-Type-Options: nosniff",
                description="Prevents browsers from MIME-sniffing responses into executable script/HTML types.",
                location=loc,
                remediation="Send `X-Content-Type-Options: nosniff` on all responses.",
            )
        )

    has_frame_ancestors = "frame-ancestors" in csp_directives
    if is_html and not has_frame_ancestors and "x-frame-options" not in headers:
        findings.append(
            Finding(
                id="SEC_MISSING_FRAME_PROTECTION",
                category="security",
                severity="high" if has_password_form else "medium",
                title="Missing clickjacking protection (frame-ancestors / X-Frame-Options)" + (" on login page" if has_password_form else ""),
                description="Pages without framing restrictions can be embedded in malicious iframes.",
                location=loc,
                remediation="Add `frame-ancestors 'none'` (or `'self'`) in CSP and `X-Frame-Options: DENY`.",
            )
        )

    if is_html and "referrer-policy" not in headers:
        findings.append(
            Finding(
                id="SEC_MISSING_REFERRER_POLICY",
                category="security",
                severity="low",
                title="Missing Referrer-Policy header",
                description="Default browser policies can leak query/path details to third-party origins.",
                location=loc,
                remediation="Add `Referrer-Policy: strict-origin-when-cross-origin`.",
            )
        )

    if is_html and "permissions-policy" not in headers:
        findings.append(
            Finding(
                id="SEC_MISSING_PERMISSIONS_POLICY",
                category="security",
                severity="info",
                title="Missing Permissions-Policy header",
                description="Explicitly disabling unused APIs (camera, microphone, geolocation) shrinks attack surface.",
                location=loc,
                remediation="Add e.g. `Permissions-Policy: camera=(), microphone=(), geolocation=()`.",
            )
        )

    if is_html and "cross-origin-opener-policy" not in headers:
        findings.append(
            Finding(
                id="SEC_MISSING_COOP",
                category="security",
                severity="info",
                title="Missing Cross-Origin-Opener-Policy (COOP) header",
                description="COOP isolates top-level browsing contexts against cross-window references.",
                location=loc,
                remediation="Consider `Cross-Origin-Opener-Policy: same-origin` if cross-origin popups aren't needed.",
            )
        )

    # 3. Passive CORS check (strictly inspects returned headers, sends no forged Origin)
    acao = headers.get("access-control-allow-origin", "").strip()
    acac = headers.get("access-control-allow-credentials", "").strip().lower()
    if acao == "*" and acac == "true":
        findings.append(
            Finding(
                id="SEC_CORS_WILDCARD_CREDENTIALS",
                category="security",
                severity="high",
                title="CORS combines wildcard origin (*) with Allow-Credentials: true",
                description="Misconfigured credentialed CORS policies risk cross-origin data exposure.",
                location=loc,
                evidence=f"ACAO={acao}, ACAC={acac}",
                remediation="Never combine `*` with credentials; allowlist explicit trusted origins.",
            )
        )
    elif acao == "*" and is_html:
        findings.append(
            Finding(
                id="SEC_CORS_WILDCARD_HTML",
                category="security",
                severity="info",
                title="HTML response exposes Access-Control-Allow-Origin: *",
                description="Wildcard CORS is rarely necessary on full HTML documents.",
                location=loc,
                remediation="Restrict wildcard CORS to explicitly public static/API assets only.",
            )
        )

    # 4. Version / stack disclosure headers
    server_hdr = headers.get("server", "").strip()
    if server_hdr and VERSION_DISCLOSURE_RE.search(server_hdr):
        findings.append(
            Finding(
                id="SEC_SERVER_VERSION_BANNER",
                category="security",
                severity="info",
                title="Server header exposes exact software version",
                description="Advertising exact version numbers makes passive fingerprinting easier.",
                location=loc,
                evidence=f"Server: {server_hdr}",
                remediation="Disable version tokens (e.g., `server_tokens off;` in Nginx).",
            )
        )
    for hdr_name in PASSWORD_AUTOCOMPLETE_HEADERS:
        val = headers.get(hdr_name, "").strip()
        if val:
            findings.append(
                Finding(
                    id="SEC_STACK_DISCLOSURE",
                    category="security",
                    severity="info",
                    title=f"Response header discloses backend stack ({hdr_name})",
                    description="Suppressing framework version headers reduces unnecessary metadata leakage.",
                    location=loc,
                    evidence=f"{hdr_name}: {val}",
                    remediation=f"Remove the `{hdr_name}` header (e.g., `app.disable('x-powered-by')` in Express).",
                )
            )

    # 5. Cookie attribute inspection
    for key, val in snapshot.raw_headers:
        if key.lower() != "set-cookie":
            continue
        cookie_name = val.split("=", 1)[0].strip() if "=" in val else "(unnamed)"
        lower_val = val.lower()
        missing_flags: list[str] = []
        if is_https and "secure" not in lower_val:
            missing_flags.append("Secure")
        if "httponly" not in lower_val:
            missing_flags.append("HttpOnly")
        if "samesite=" not in lower_val:
            missing_flags.append("SameSite")
        if missing_flags:
            cname_l = cookie_name.lower()
            is_auth = any(k in cname_l for k in SESSION_COOKIE_TOKENS)
            is_analytics = any(cname_l.startswith(pfx) for pfx in ANALYTICS_COOKIE_PREFIXES)
            if is_analytics and not is_auth:
                if "Secure" not in missing_flags:
                    continue
                sev = "info"
                cookie_title = "Marketing/analytics cookie(s) missing Secure flag"
                cookie_id = "SEC_TRACKING_COOKIE_FLAGS"
            else:
                if is_auth and ("Secure" in missing_flags or "HttpOnly" in missing_flags):
                    sev = "high"
                else:
                    sev = "medium" if is_auth else "low"
                cookie_title = f"Cookie '{cookie_name}' missing flag(s): {', '.join(missing_flags)}"
                cookie_id = "SEC_COOKIE_FLAGS"
            findings.append(
                Finding(
                    id=cookie_id,
                    category="security",
                    severity=sev,
                    title=cookie_title,
                    description="Missing cookie flags increase exposure to interception, script access, or CSRF.",
                    location=loc,
                    evidence=f"Set-Cookie: {cookie_name}=<redacted>; flags missing: {', '.join(missing_flags)}",
                    remediation="Set `Secure; HttpOnly; SameSite=Lax` (or `Strict`) on session/sensitive cookies.",
                )
            )
        if "samesite=none" in lower_val and "secure" not in lower_val:
            findings.append(
                Finding(
                    id="SEC_COOKIE_SAMESITE_NONE_INSECURE",
                    category="security",
                    severity="medium",
                    title=f"Cookie '{cookie_name}' uses SameSite=None without Secure",
                    description="Modern browsers reject SameSite=None cookies lacking the Secure attribute.",
                    location=loc,
                    remediation="Add the `Secure` attribute whenever `SameSite=None` is required.",
                )
            )

    if not is_html:
        return findings

    # 6. Mixed content, SRI, reverse tabnabbing
    origin = (parsed_url.scheme, parsed_url.netloc.lower())
    if is_https:
        mixed_refs: list[str] = []
        for s in parsed.scripts:
            src = str(s.get("src", ""))
            if src.lower().startswith("http://"):
                mixed_refs.append(src)
        for sh in parsed.stylesheets:
            href = sh.get("href", "")
            if href.lower().startswith("http://"):
                mixed_refs.append(href)
        for im in parsed.images:
            src = im.get("src", "")
            if src.lower().startswith("http://"):
                mixed_refs.append(src)
        if mixed_refs:
            findings.append(
                Finding(
                    id="SEC_MIXED_CONTENT",
                    category="security",
                    severity="high",
                    title=f"{len(mixed_refs)} HTTP resource(s) loaded on HTTPS page (mixed content)",
                    description="Active/passive HTTP subresources undermine TLS integrity or get blocked by browsers.",
                    location=loc,
                    evidence=", ".join(mixed_refs[:4]),
                    remediation="Serve all scripts, stylesheets, and images over `https://` or relative URLs.",
                )
            )

    sri_missing: list[str] = []
    for s in parsed.scripts:
        src = str(s.get("src", "")).strip()
        if not src:
            continue
        abs_url = urllib.parse.urljoin(loc, src)
        parts = urllib.parse.urlsplit(abs_url)
        if parts.scheme in ("http", "https") and (parts.scheme, parts.netloc.lower()) != origin:
            if not s.get("integrity"):
                sri_missing.append(abs_url)
    for sh in parsed.stylesheets:
        href = sh.get("href", "").strip()
        if not href:
            continue
        abs_url = urllib.parse.urljoin(loc, href)
        parts = urllib.parse.urlsplit(abs_url)
        if parts.scheme in ("http", "https") and (parts.scheme, parts.netloc.lower()) != origin:
            if not sh.get("integrity"):
                sri_missing.append(abs_url)
    if sri_missing:
        findings.append(
            Finding(
                id="SEC_MISSING_SRI",
                category="security",
                severity="low",
                title=f"{len(sri_missing)} cross-origin script/stylesheet(s) missing Subresource Integrity",
                description="Third-party CDN assets without `integrity` hashes leave pages exposed if a CDN is compromised.",
                location=loc,
                evidence=", ".join(sri_missing[:3]),
                remediation="Add `integrity=\"sha384-...\"` and `crossorigin=\"anonymous\"` (or self-host the assets).",
            )
        )

    unsafe_blank = []
    for link in parsed.links:
        if link.get("target", "").lower() == "_blank":
            rel_tokens = set(link.get("rel", "").lower().split())
            if "noopener" not in rel_tokens and "noreferrer" not in rel_tokens:
                unsafe_blank.append(link.get("href", "(link)"))
    if unsafe_blank:
        findings.append(
            Finding(
                id="SEC_TARGET_BLANK_NOOPENER",
                category="security",
                severity="low",
                title=f"{len(unsafe_blank)} target=\"_blank\" link(s) missing rel=\"noopener noreferrer\"",
                description="Explicit `noopener noreferrer` protects legacy browsers and prevents referrer leakage.",
                location=loc,
                evidence=", ".join(unsafe_blank[:4]),
                remediation="Add `rel=\"noopener noreferrer\"` on external `target=\"_blank\"` links.",
            )
        )

    return findings
