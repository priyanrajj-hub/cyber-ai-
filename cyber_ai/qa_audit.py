from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any

from .models import Finding, PageSnapshot

PLACEHOLDER_RE = re.compile(r"\b(lorem ipsum|dolor sit amet|todo:|fixme:|coming soon placeholder)\b", re.IGNORECASE)
GENERIC_ALT_RE = re.compile(
    r"^(image|img|photo|picture|pic|graphic|icon|logo|banner|untitled|screenshot|img[-_ ]?\d+|dsc[-_ ]?\d+|\S+\.(?:png|jpe?g|gif|webp|svg))$",
    re.IGNORECASE,
)
LOCAL_HOST_REF_RE = re.compile(r"^https?://(?:localhost|127\.0\.0\.1|0\.0\.0\.0)(?::\d+)?(?:/|$)", re.IGNORECASE)
INLINE_EVENT_ATTRS = frozenset({
    "onclick", "ondblclick", "onmouseover", "onmouseout", "onload", "onerror",
    "onsubmit", "onchange", "oninput", "onkeydown", "onkeyup", "onfocus", "onblur",
})
CONSOLE_LOG_RE = re.compile(r"\bconsole\.(log|debug)\s*\(")
SKIP_SCHEMES = ("mailto:", "tel:", "javascript:", "data:", "blob:", "#")
NON_HTML_EXTS = (
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".avif",
    ".css", ".js", ".mjs", ".map", ".json", ".xml", ".txt", ".pdf",
    ".zip", ".tar", ".gz", ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp4", ".webm", ".mp3", ".wav",
)


@dataclass
class ParsedHTML:
    has_doctype: bool = False
    html_lang: str = ""
    has_charset: bool = False
    has_main: bool = False
    title: str = ""
    meta_description: str = ""
    viewport: str = ""
    canonical: str = ""
    has_favicon: bool = False
    has_og_title: bool = False
    has_og_image: bool = False
    headings: list[tuple[int, str]] = field(default_factory=list)
    links: list[dict[str, str]] = field(default_factory=list)
    images: list[dict[str, str]] = field(default_factory=list)
    scripts: list[dict[str, Any]] = field(default_factory=list)
    stylesheets: list[dict[str, str]] = field(default_factory=list)
    preconnects: list[str] = field(default_factory=list)
    forms: list[dict[str, Any]] = field(default_factory=list)
    inputs: list[dict[str, str]] = field(default_factory=list)
    labels_for: set[str] = field(default_factory=set)
    buttons: list[dict[str, str]] = field(default_factory=list)
    ids: list[str] = field(default_factory=list)
    inline_event_handlers: int = 0
    inline_styles_count: int = 0
    inline_style_tag_bytes: int = 0
    inline_script_tag_bytes: int = 0
    inline_script_bodies: list[str] = field(default_factory=list)
    visible_text_chunks: list[str] = field(default_factory=list)


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.data = ParsedHTML()
        self._in_title = False
        self._in_head = False
        self._in_script = False
        self._in_style = False
        self._current_heading_level: int | None = None
        self._current_heading_buf: list[str] = []
        self._current_link: dict[str, str] | None = None
        self._current_link_buf: list[str] = []
        self._current_button: dict[str, str] | None = None
        self._current_button_buf: list[str] = []
        self._current_script: dict[str, Any] | None = None
        self._current_script_buf: list[str] = []
        self._current_style_buf: list[str] = []
        self._current_link_has_img = False
        self._current_button_has_img = False
        self._label_depth = 0
        self._form_depth = 0
        self._svg_depth = 0

    def handle_decl(self, decl: str) -> None:
        if decl.lower().startswith("doctype html"):
            self.data.has_doctype = True

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if t == "svg":
            self._svg_depth += 1
        if attr_map.get("id") and self._svg_depth == 0:
            self.data.ids.append(attr_map["id"])
        if "style" in attr_map and attr_map["style"].strip():
            self.data.inline_styles_count += 1
        for k in attr_map:
            if k in INLINE_EVENT_ATTRS:
                self.data.inline_event_handlers += 1

        if t == "html":
            self.data.html_lang = attr_map.get("lang", "").strip()
        elif t == "main":
            self.data.has_main = True
        elif t == "head":
            self._in_head = True
        elif t == "title":
            self._in_title = True
        elif t == "meta":
            if attr_map.get("charset", "").strip() or (
                attr_map.get("http-equiv", "").lower() == "content-type"
                and "charset=" in attr_map.get("content", "").lower()
            ):
                self.data.has_charset = True
            name = attr_map.get("name", "").lower()
            prop = attr_map.get("property", "").lower()
            content = attr_map.get("content", "").strip()
            if name == "description" and content:
                self.data.meta_description = content
            elif name == "viewport" and content:
                self.data.viewport = content
            elif prop == "og:title" and content:
                self.data.has_og_title = True
            elif prop == "og:image" and content:
                self.data.has_og_image = True
        elif t == "link":
            rel = attr_map.get("rel", "").lower()
            rel_tokens = set(rel.split())
            href = attr_map.get("href", "").strip()
            if "canonical" in rel_tokens and href:
                self.data.canonical = href
            if "icon" in rel_tokens or "shortcut" in rel_tokens and "icon" in rel:
                self.data.has_favicon = True
            if "stylesheet" in rel_tokens and href:
                self.data.stylesheets.append({
                    "href": href,
                    "integrity": attr_map.get("integrity", "").strip(),
                    "crossorigin": attr_map.get("crossorigin", "").strip(),
                    "in_head": "true" if self._in_head else "false",
                })
            if "preconnect" in rel_tokens and href:
                self.data.preconnects.append(href)
        elif t in ("h1", "h2", "h3", "h4", "h5", "h6"):
            self._current_heading_level = int(t[1])
            self._current_heading_buf = []
        elif t == "a":
            self._current_link = {
                "href": attr_map.get("href", "").strip(),
                "target": attr_map.get("target", "").strip(),
                "rel": attr_map.get("rel", "").strip(),
                "aria_label": attr_map.get("aria-label", "").strip(),
                "title": attr_map.get("title", "").strip(),
                "text": "",
            }
            self._current_link_buf = []
            self._current_link_has_img = False
        elif t == "img":
            alt = attr_map.get("alt")
            self.data.images.append({
                "src": attr_map.get("src", "").strip(),
                "alt": alt if "alt" in attr_map else "__MISSING__",
                "width": attr_map.get("width", "").strip(),
                "height": attr_map.get("height", "").strip(),
                "loading": attr_map.get("loading", "").strip(),
            })
            if self._current_link is not None:
                self._current_link_has_img = True
            if self._current_button is not None:
                self._current_button_has_img = True
        elif t == "svg":
            if self._current_link is not None:
                self._current_link_has_img = True
            if self._current_button is not None:
                self._current_button_has_img = True
        elif t == "script":
            self._in_script = True
            self._current_script_buf = []
            self._current_script = {
                "src": attr_map.get("src", "").strip(),
                "type": attr_map.get("type", "").strip().lower(),
                "async": "async" in attr_map,
                "defer": "defer" in attr_map,
                "in_head": self._in_head,
                "integrity": attr_map.get("integrity", "").strip(),
                "crossorigin": attr_map.get("crossorigin", "").strip(),
            }
        elif t == "style":
            self._in_style = True
            self._current_style_buf = []
        elif t == "form":
            self._form_depth += 1
            self.data.forms.append({
                "action": attr_map.get("action", "").strip(),
                "method": attr_map.get("method", "").strip().lower(),
            })
        elif t == "label":
            self._label_depth += 1
            if attr_map.get("for"):
                self.data.labels_for.add(attr_map["for"].strip())
        elif t in ("input", "select", "textarea"):
            itype = attr_map.get("type", "text").lower() if t == "input" else t
            self.data.inputs.append({
                "tag": t,
                "type": itype,
                "id": attr_map.get("id", "").strip(),
                "name": attr_map.get("name", "").strip(),
                "aria_label": attr_map.get("aria-label", "").strip(),
                "aria_labelledby": attr_map.get("aria-labelledby", "").strip(),
                "wrapped_label": "true" if self._label_depth > 0 else "false",
                "autocomplete": attr_map.get("autocomplete", "").strip(),
            })
        elif t == "button":
            self._current_button = {
                "aria_label": attr_map.get("aria-label", "").strip(),
                "title": attr_map.get("title", "").strip(),
                "type": attr_map.get("type", "").strip(),
                "in_form": "true" if self._form_depth > 0 else "false",
                "text": "",
            }
            self._current_button_buf = []
            self._current_button_has_img = False

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "head":
            self._in_head = False
        elif t == "title":
            self._in_title = False
            self.data.title = self.data.title.strip()
        elif t in ("h1", "h2", "h3", "h4", "h5", "h6") and self._current_heading_level is not None:
            txt = " ".join("".join(self._current_heading_buf).split())
            self.data.headings.append((self._current_heading_level, txt))
            self._current_heading_level = None
            self._current_heading_buf = []
        elif t == "a" and self._current_link is not None:
            self._current_link["text"] = " ".join("".join(self._current_link_buf).split())
            if self._current_link_has_img and not self._current_link["text"]:
                self._current_link["has_media"] = "true"
            self.data.links.append(self._current_link)
            self._current_link = None
            self._current_link_buf = []
        elif t == "button" and self._current_button is not None:
            self._current_button["text"] = " ".join("".join(self._current_button_buf).split())
            if self._current_button_has_img and not self._current_button["text"]:
                self._current_button["has_media"] = "true"
            self.data.buttons.append(self._current_button)
            self._current_button = None
            self._current_button_buf = []
        elif t == "script":
            body = "".join(self._current_script_buf)
            if self._current_script is not None:
                self._current_script["inline_bytes"] = len(body.encode("utf-8", errors="ignore"))
                self.data.scripts.append(self._current_script)
                if not self._current_script.get("src") and body.strip():
                    self.data.inline_script_tag_bytes += self._current_script["inline_bytes"]
                    self.data.inline_script_bodies.append(body)
            self._current_script = None
            self._current_script_buf = []
            self._in_script = False
        elif t == "style":
            body = "".join(self._current_style_buf)
            self.data.inline_style_tag_bytes += len(body.encode("utf-8", errors="ignore"))
            self._current_style_buf = []
            self._in_style = False
        elif t == "label" and self._label_depth > 0:
            self._label_depth -= 1
        elif t == "form" and self._form_depth > 0:
            self._form_depth -= 1
        elif t == "svg" and self._svg_depth > 0:
            self._svg_depth -= 1

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.data.title += data
        if self._current_heading_level is not None:
            self._current_heading_buf.append(data)
        if self._current_link is not None:
            self._current_link_buf.append(data)
        if self._current_button is not None:
            self._current_button_buf.append(data)
        if self._in_script:
            self._current_script_buf.append(data)
            return
        if self._in_style:
            self._current_style_buf.append(data)
            return
        stripped = data.strip()
        if stripped:
            self.data.visible_text_chunks.append(stripped)


def parse_html(html_text: str) -> ParsedHTML:
    parser = _PageParser()
    parser.feed(html_text or "")
    parser.close()
    return parser.data


def extract_same_origin_pages(base_url: str, parsed: ParsedHTML) -> list[str]:
    base = urllib.parse.urlsplit(base_url)
    origin = (base.scheme, base.netloc.lower())
    out: list[str] = []
    seen: set[str] = set()
    for link in parsed.links:
        href = link.get("href", "").strip()
        if not href or href.lower().startswith(SKIP_SCHEMES):
            continue
        joined = urllib.parse.urljoin(base_url, href)
        parts = urllib.parse.urlsplit(joined)
        if (parts.scheme, parts.netloc.lower()) != origin:
            continue
        path_lower = parts.path.lower()
        if any(path_lower.endswith(ext) for ext in NON_HTML_EXTS):
            continue
        normalized = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))
        if normalized not in seen:
            seen.add(normalized)
            out.append(normalized)
    return out


def extract_assets_and_links(base_url: str, parsed: ParsedHTML) -> list[tuple[str, str]]:
    """Return unique (kind, absolute_url) pairs for broken-link / asset checking."""
    items: list[tuple[str, str]] = []
    seen: set[str] = set()

    def _add(kind: str, raw: str) -> None:
        raw = raw.strip()
        if not raw or raw.lower().startswith(SKIP_SCHEMES):
            return
        abs_url = urllib.parse.urljoin(base_url, raw)
        parts = urllib.parse.urlsplit(abs_url)
        if parts.scheme not in ("http", "https"):
            return
        normalized = urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))
        if normalized not in seen:
            seen.add(normalized)
            items.append((kind, normalized))

    for link in parsed.links:
        _add("link", link.get("href", ""))
    for img in parsed.images:
        _add("image", img.get("src", ""))
    for script in parsed.scripts:
        _add("script", str(script.get("src", "")))
    for sheet in parsed.stylesheets:
        _add("stylesheet", sheet.get("href", ""))
    return items


def audit_page_qa(
    snapshot: PageSnapshot,
    parsed: ParsedHTML,
    seen_titles: dict[str, str],
    seen_descriptions: dict[str, str] | None = None,
) -> list[Finding]:
    findings: list[Finding] = []
    loc = snapshot.final_url

    if snapshot.status_code in (403, 429, 503):
        findings.append(
            Finding(
                id="QA_WAF_CHALLENGE",
                category="qa",
                severity="info",
                title=f"Automated fetch challenged/rate-limited (HTTP {snapshot.status_code})",
                description="Site WAF or rate limiter blocked this request; HTML/security header grading was skipped for this route.",
                location=loc,
                evidence=f"HTTP {snapshot.status_code}",
                remediation="Expected on WAF-protected sites during crawling; reduce max pages or audit staging directly.",
            )
        )
        return findings

    if snapshot.status_code >= 400:
        findings.append(
            Finding(
                id="QA_HTTP_ERROR",
                category="qa",
                severity="high" if snapshot.status_code >= 500 else "medium",
                title=f"Page returned HTTP {snapshot.status_code}",
                description="Requested page failed to return a healthy 2xx/3xx status code.",
                location=loc,
                evidence=f"HTTP {snapshot.status_code}",
                remediation="Fix server route handling or redirect dead URLs to valid pages.",
            )
        )
        return findings

    if "html" not in snapshot.headers.get("content-type", "").lower() and "<html" not in snapshot.text.lower():
        return findings

    if not parsed.has_doctype:
        findings.append(
            Finding(
                id="QA_MISSING_DOCTYPE",
                category="qa",
                severity="low",
                title="Missing <!DOCTYPE html> declaration",
                description="Without a standards-mode doctype, browsers may fall back to quirks mode layout.",
                location=loc,
                remediation="Add `<!DOCTYPE html>` as the very first line of your HTML document.",
            )
        )

    if not parsed.html_lang:
        findings.append(
            Finding(
                id="QA_MISSING_LANG",
                category="qa",
                severity="low",
                title="Missing lang attribute on <html>",
                description="Screen readers and translation tools rely on `<html lang=\"en\">`.",
                location=loc,
                remediation="Set the primary language on the root element, e.g., `<html lang=\"en\">`.",
            )
        )

    if not parsed.has_charset and "charset=" not in snapshot.headers.get("content-type", "").lower():
        findings.append(
            Finding(
                id="QA_MISSING_CHARSET",
                category="qa",
                severity="low",
                title="Missing UTF-8 charset declaration",
                description="Neither `<meta charset=\"utf-8\">` nor a Content-Type `charset` header was found.",
                location=loc,
                remediation="Add `<meta charset=\"utf-8\">` near the top of `<head>`.",
            )
        )

    if not parsed.has_main:
        findings.append(
            Finding(
                id="QA_MISSING_MAIN_LANDMARK",
                category="qa",
                severity="info",
                title="Missing <main> semantic landmark",
                description="A `<main>` element lets keyboard/screen-reader users jump straight to primary content.",
                location=loc,
                remediation="Wrap primary page content in a single `<main>` element.",
            )
        )

    if not parsed.title:
        findings.append(
            Finding(
                id="QA_MISSING_TITLE",
                category="qa",
                severity="medium",
                title="Missing or empty <title> tag",
                description="Pages without titles degrade UX, browser tab usability, and SEO indexing.",
                location=loc,
                remediation="Add a concise, descriptive `<title>` (30-60 characters) inside `<head>`.",
            )
        )
    else:
        if len(parsed.title) > 70:
            findings.append(
                Finding(
                    id="QA_LONG_TITLE",
                    category="qa",
                    severity="info",
                    title="Page <title> may be truncated in search results",
                    description=f"Title length is {len(parsed.title)} characters (>70).",
                    location=loc,
                    evidence=parsed.title[:100],
                    remediation="Tighten the `<title>` to roughly 50-60 characters.",
                )
            )
        prev = seen_titles.get(parsed.title)
        if prev and prev != loc:
            findings.append(
                Finding(
                    id="QA_DUPLICATE_TITLE",
                    category="qa",
                    severity="low",
                    title="Duplicate <title> across multiple pages",
                    description=f"Same title is also used on {prev}.",
                    location=loc,
                    evidence=parsed.title[:100],
                    remediation="Give every route a unique, page-specific `<title>`.",
                )
            )
        else:
            seen_titles[parsed.title] = loc

    if not parsed.meta_description:
        findings.append(
            Finding(
                id="QA_MISSING_META_DESC",
                category="qa",
                severity="low",
                title="Missing meta description",
                description="Search engines and link previews fall back to arbitrary body text.",
                location=loc,
                remediation="Add `<meta name=\"description\" content=\"...\">` (120-160 characters).",
            )
        )
    elif seen_descriptions is not None:
        prev_desc = seen_descriptions.get(parsed.meta_description)
        if prev_desc and prev_desc != loc:
            findings.append(
                Finding(
                    id="QA_DUPLICATE_META_DESC",
                    category="qa",
                    severity="low",
                    title="Duplicate meta description across multiple pages",
                    description=f"Same meta description is also used on {prev_desc}.",
                    location=loc,
                    evidence=parsed.meta_description[:100],
                    remediation="Write a distinct meta description for each route.",
                )
            )
        else:
            seen_descriptions[parsed.meta_description] = loc

    if not parsed.viewport:
        findings.append(
            Finding(
                id="QA_MISSING_VIEWPORT",
                category="qa",
                severity="medium",
                title="Missing responsive viewport meta tag",
                description="Mobile devices will render the page zoomed out at desktop width.",
                location=loc,
                remediation="Add `<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">`.",
            )
        )

    if not parsed.has_favicon:
        findings.append(
            Finding(
                id="QA_MISSING_FAVICON",
                category="qa",
                severity="info",
                title="No favicon link declared",
                description="Missing `<link rel=\"icon\">` can trigger extra 404 requests to `/favicon.ico`.",
                location=loc,
                remediation="Declare a crisp SVG/PNG favicon in `<head>`.",
            )
        )

    if not parsed.has_og_title or not parsed.has_og_image:
        findings.append(
            Finding(
                id="QA_MISSING_OPENGRAPH",
                category="qa",
                severity="info",
                title="Incomplete OpenGraph social preview tags",
                description="Links shared on Discord, Slack, LinkedIn, or X may render bare previews.",
                location=loc,
                evidence=f"og:title={parsed.has_og_title}, og:image={parsed.has_og_image}",
                remediation="Add `og:title`, `og:description`, and `og:image` meta tags.",
            )
        )

    # Headings check
    h1_count = sum(1 for lvl, _ in parsed.headings if lvl == 1)
    if h1_count == 0:
        findings.append(
            Finding(
                id="QA_MISSING_H1",
                category="qa",
                severity="low",
                title="Missing <h1> heading",
                description="A single descriptive `<h1>` improves document outline and accessibility.",
                location=loc,
                remediation="Add one primary `<h1>` describing the main page purpose.",
            )
        )
    elif h1_count > 1:
        findings.append(
            Finding(
                id="QA_MULTIPLE_H1",
                category="qa",
                severity="info",
                title=f"Multiple <h1> headings detected ({h1_count})",
                description="Prefer one primary `<h1>` and use `<h2>`-`<h6>` for subsections.",
                location=loc,
                remediation="Demote secondary `<h1>` elements to `<h2>`.",
            )
        )

    prev_lvl = 0
    for lvl, txt in parsed.headings:
        if prev_lvl and lvl > prev_lvl + 1:
            findings.append(
                Finding(
                    id="QA_HEADING_SKIP",
                    category="qa",
                    severity="low",
                    title=f"Skipped heading level (h{prev_lvl} -> h{lvl})",
                    description="Jumping heading levels breaks screen-reader navigation hierarchy.",
                    location=loc,
                    evidence=f"<h{lvl}> {txt[:60]}",
                    remediation=f"Use <h{prev_lvl + 1}> instead of jumping straight to <h{lvl}>.",
                )
            )
            break
        prev_lvl = lvl

    # Duplicate IDs
    seen_ids: set[str] = set()
    dup_ids: set[str] = set()
    for elem_id in parsed.ids:
        if elem_id in seen_ids:
            dup_ids.add(elem_id)
        seen_ids.add(elem_id)
    if dup_ids:
        findings.append(
            Finding(
                id="QA_DUPLICATE_IDS",
                category="qa",
                severity="medium",
                title=f"Duplicate DOM id attribute(s): {', '.join(sorted(dup_ids)[:5])}",
                description="Duplicate `id` values break `<label for>`, ARIA references, and JS selectors.",
                location=loc,
                evidence=", ".join(sorted(dup_ids)[:10]),
                remediation="Ensure every `id` attribute is unique within a document.",
            )
        )

    # Images missing alt, generic alt, or dimensions (CLS)
    missing_alt = [img["src"] for img in parsed.images if img["alt"] == "__MISSING__"]
    if missing_alt:
        findings.append(
            Finding(
                id="QA_IMG_MISSING_ALT",
                category="qa",
                severity="medium",
                title=f"{len(missing_alt)} image(s) missing alt attribute",
                description="Images without `alt` fail accessibility and degrade when images fail to load.",
                location=loc,
                evidence=", ".join(missing_alt[:4]),
                remediation="Add descriptive `alt` text (or `alt=\"\"` for purely decorative images).",
            )
        )

    generic_alt = [
        img["alt"]
        for img in parsed.images
        if img["alt"] not in ("__MISSING__", "") and GENERIC_ALT_RE.match(img["alt"].strip())
    ]
    if generic_alt:
        findings.append(
            Finding(
                id="QA_IMG_GENERIC_ALT",
                category="qa",
                severity="low",
                title=f"{len(generic_alt)} image(s) use generic/filename alt text",
                description="Placeholder alt values like `image`, `photo`, or filenames add little context.",
                location=loc,
                evidence=", ".join(generic_alt[:4]),
                remediation="Describe what the image communicates in plain language.",
            )
        )

    unsized_imgs = [img["src"] for img in parsed.images if img["src"] and (not img["width"] or not img["height"])]
    if unsized_imgs:
        findings.append(
            Finding(
                id="QA_IMG_MISSING_DIMENSIONS",
                category="performance",
                severity="low",
                title=f"{len(unsized_imgs)} image(s) missing width/height attributes",
                description="Missing intrinsic dimensions can cause Cumulative Layout Shift (CLS) on load.",
                location=loc,
                evidence=", ".join(unsized_imgs[:4]),
                remediation="Set explicit `width` and `height` attributes (or CSS `aspect-ratio`).",
            )
        )

    # Empty links / buttons
    empty_links = [
        l["href"] or "(no href)"
        for l in parsed.links
        if not l.get("text") and not l.get("aria_label") and not l.get("title") and not l.get("has_media")
    ]
    if empty_links:
        findings.append(
            Finding(
                id="QA_EMPTY_LINK",
                category="qa",
                severity="low",
                title=f"{len(empty_links)} link(s) without accessible text",
                description="Icon-only or empty `<a>` elements are unannounced or confusing to assistive tech.",
                location=loc,
                evidence=", ".join(empty_links[:4]),
                remediation="Add visible text or a descriptive `aria-label` to each link.",
            )
        )

    empty_buttons = [
        b for b in parsed.buttons
        if not b.get("text") and not b.get("aria_label") and not b.get("title") and not b.get("has_media")
    ]
    if empty_buttons:
        findings.append(
            Finding(
                id="QA_EMPTY_BUTTON",
                category="qa",
                severity="low",
                title=f"{len(empty_buttons)} button(s) without accessible name",
                description="Buttons lacking text or `aria-label` are unusable with screen readers.",
                location=loc,
                remediation="Provide button text or an explicit `aria-label`.",
            )
        )

    untyped_form_buttons = [
        b for b in parsed.buttons if b.get("in_form") == "true" and not b.get("type")
    ]
    if untyped_form_buttons:
        findings.append(
            Finding(
                id="QA_BUTTON_MISSING_TYPE",
                category="qa",
                severity="info",
                title=f"{len(untyped_form_buttons)} <button> inside <form> missing explicit type",
                description="Buttons inside forms default to `type=\"submit\"`, which can trigger accidental submits.",
                location=loc,
                remediation="Explicitly set `type=\"button\"` or `type=\"submit\"` on buttons inside forms.",
            )
        )

    # Broken same-page #anchor links
    id_set = set(seen_ids)
    broken_anchors: list[str] = []
    for link in parsed.links:
        href = link.get("href", "").strip()
        if href.startswith("#") and len(href) > 1:
            frag = urllib.parse.unquote(href[1:])
            if frag.lower() != "top" and frag not in id_set:
                broken_anchors.append(href)
    if broken_anchors:
        findings.append(
            Finding(
                id="QA_BROKEN_ANCHOR",
                category="qa",
                severity="low",
                title=f"{len(broken_anchors)} broken same-page anchor link(s)",
                description="In-page fragment links point to `id` targets that do not exist in this document.",
                location=loc,
                evidence=", ".join(sorted(set(broken_anchors))[:5]),
                remediation="Add matching `id` attributes or fix the `#fragment` typos.",
            )
        )

    # Hardcoded localhost links in non-loopback production pages
    page_host = (urllib.parse.urlsplit(loc).hostname or "").lower()
    if page_host not in ("localhost", "127.0.0.1", "::1"):
        dev_refs: list[str] = []
        for link in parsed.links:
            if LOCAL_HOST_REF_RE.match(link.get("href", "")):
                dev_refs.append(link["href"])
        for img in parsed.images:
            if LOCAL_HOST_REF_RE.match(img.get("src", "")):
                dev_refs.append(img["src"])
        for s in parsed.scripts:
            if LOCAL_HOST_REF_RE.match(str(s.get("src", ""))):
                dev_refs.append(str(s["src"]))
        if dev_refs:
            findings.append(
                Finding(
                    id="QA_LOCALHOST_REF_IN_PROD",
                    category="qa",
                    severity="high",
                    title=f"{len(dev_refs)} hardcoded localhost/127.0.0.1 URL(s) on live page",
                    description="Development URLs left in production break navigation, images, or API calls for visitors.",
                    location=loc,
                    evidence=", ".join(sorted(set(dev_refs))[:4]),
                    remediation="Replace hardcoded dev URLs with environment-configured origins or relative paths.",
                )
            )

    if parsed.inline_event_handlers > 0:
        findings.append(
            Finding(
                id="QA_INLINE_EVENT_HANDLERS",
                category="security",
                severity="low",
                title=f"{parsed.inline_event_handlers} inline DOM event handler attribute(s) found",
                description="Attributes like `onclick=`/`onerror=` force `'unsafe-inline'` scripts in CSP.",
                location=loc,
                remediation="Attach listeners via `addEventListener()` in external JS files to enable strict CSP.",
            )
        )

    # Unlabeled inputs
    unlabeled_inputs = []
    for inp in parsed.inputs:
        if inp["type"] in ("hidden", "submit", "button", "reset", "image"):
            continue
        has_label = (
            inp["wrapped_label"] == "true"
            or bool(inp["aria_label"])
            or bool(inp["aria_labelledby"])
            or (inp["id"] and inp["id"] in parsed.labels_for)
        )
        if not has_label:
            unlabeled_inputs.append(inp["name"] or inp["id"] or inp["type"])
    if unlabeled_inputs:
        findings.append(
            Finding(
                id="QA_UNLABELED_INPUT",
                category="qa",
                severity="medium",
                title=f"{len(unlabeled_inputs)} form control(s) missing labels",
                description="Inputs without an associated `<label>` or ARIA label hurt usability and a11y.",
                location=loc,
                evidence=", ".join(unlabeled_inputs[:6]),
                remediation="Bind `<label for=\"id\">` to each input or add `aria-label`.",
            )
        )

    # Placeholder copy & debug leftovers
    body_text = " ".join(parsed.visible_text_chunks)
    ph_match = PLACEHOLDER_RE.search(body_text)
    if ph_match:
        findings.append(
            Finding(
                id="QA_PLACEHOLDER_TEXT",
                category="qa",
                severity="low",
                title="Placeholder/draft text detected in visible page copy",
                description="Live pages should not ship filler or TODO markers.",
                location=loc,
                evidence=ph_match.group(0),
                remediation="Replace placeholder text with finalized production copy.",
            )
        )

    console_hits = sum(len(CONSOLE_LOG_RE.findall(b)) for b in parsed.inline_script_bodies)
    if console_hits > 0:
        findings.append(
            Finding(
                id="QA_INLINE_CONSOLE_LOG",
                category="qa",
                severity="info",
                title=f"Inline scripts contain {console_hits} console.log/debug call(s)",
                description="Debug logging left in production can clutter devtools and expose internal state.",
                location=loc,
                remediation="Strip debug `console.log`/`console.debug` calls during your build step.",
            )
        )

    return findings
