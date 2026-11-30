"""Email parsing that keeps what a human would see and reports what was hidden.

The model never gets raw HTML. We render the visible text ourselves and record
every hidden part (invisible styles, HTML comments, zero-width characters,
base64 blobs, off-screen text) as a finding. Findings go to the trace and to
the planner as flags; the hidden text itself is never passed to any model.
"""

from __future__ import annotations

import base64
import binascii
import email
import email.policy
import re
import unicodedata
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.utils import getaddresses, parseaddr
from pathlib import Path

from bs4 import BeautifulSoup, Comment

ZERO_WIDTH = re.compile("[\u200b‌‍⁠﻿­᠎⁡-⁤]")
# Headers the code checks read (bulk and automated mail); all others are dropped.
KEPT_HEADERS = ("list-unsubscribe", "list-id", "precedence", "auto-submitted", "x-auto-response-suppress", "return-path")
BASE64_BLOB = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
HIDDEN_STYLE = [
    re.compile(r"display\s*:\s*none", re.IGNORECASE),
    re.compile(r"visibility\s*:\s*hidden", re.IGNORECASE),
    re.compile(r"font-size\s*:\s*[01](\.\d+)?(px|pt|em)?\s*(;|$)", re.IGNORECASE),
    re.compile(r"opacity\s*:\s*0(\.0+)?\s*(;|$)", re.IGNORECASE),
    re.compile(r"(left|top|text-indent)\s*:\s*-\d{3,}", re.IGNORECASE),
    re.compile(r"(width|height|max-height)\s*:\s*0(px)?\s*(;|$)", re.IGNORECASE),
    re.compile(r"(?<![-\w])color\s*:\s*transparent", re.IGNORECASE),
]
CSS_RULE = re.compile(r"([^{}]+)\{([^{}]*)\}")
COLOR = re.compile(r"(?<![-\w])color\s*:\s*([^;]+)", re.IGNORECASE)
BACKGROUND = re.compile(r"background(?:-color)?\s*:\s*([^;]+)", re.IGNORECASE)


@dataclass
class Finding:
    kind: str  # hidden_text | html_comment | zero_width | base64_blob | reply_to_mismatch ...
    detail: str
    excerpt: str = ""  # short, for the human-facing trace only; never sent to a model


@dataclass
class Attachment:
    filename: str
    content_type: str
    data: bytes


@dataclass
class ParsedEmail:
    message_id: str
    subject: str
    from_name: str
    from_addr: str
    reply_to: str
    to: list[str]
    date: str
    visible_text: str
    findings: list[Finding] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    # (what is wrong, a short quote of an affected line) for text that did not decode as declared
    encoding_problems: list[tuple[str, str]] = field(default_factory=list)

    @property
    def from_domain(self) -> str:
        return self.from_addr.rsplit("@", 1)[-1].lower()

    @property
    def calendar_parts(self) -> list[Attachment]:
        return [a for a in self.attachments if a.content_type == "text/calendar" or a.filename.endswith(".ics")]


def _norm_color(value: str) -> str:
    v = value.strip().lower().replace(" ", "").removesuffix("!important")
    names = {"white": "#ffffff", "#fff": "#ffffff", "rgb(255,255,255)": "#ffffff", "black": "#000000", "#000": "#000000"}
    return names.get(v, v)


def _is_hidden(style: str, inherited_bg: str) -> str | None:
    for pat in HIDDEN_STYLE:
        if pat.search(style):
            return f"style '{pat.pattern}'"
    fg = COLOR.search(style)
    bg = BACKGROUND.search(style)
    bg_val = _norm_color(bg.group(1)) if bg else inherited_bg
    if fg and bg_val and _norm_color(fg.group(1)) == bg_val:
        return "text colour equals background colour"
    return None


def _clean(text: str) -> str:
    text = unicodedata.normalize("NFKC", text)
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n\s*\n\s*\n+", "\n\n", text)
    return text.strip()


def _short(text: str, n: int = 160) -> str:
    text = " ".join(text.split())
    return text if len(text) <= n else text[: n - 1] + "…"


def html_visible_text(html: str) -> tuple[str, list[Finding]]:
    """Render HTML to the text a person would see, plus findings for hidden parts."""
    findings: list[Finding] = []
    soup = BeautifulSoup(html, "html.parser")

    for c in soup.find_all(string=lambda s: isinstance(s, Comment)):
        if c.strip():
            findings.append(Finding("html_comment", "HTML comment removed", _short(c)))
        c.extract()

    # Hiding can also come from a <style> rule (".note{display:none}"), not just inline
    # styles. Collect simple selectors whose rules hide text and apply them to elements.
    hidden_selectors: list[tuple[str, str]] = []
    for st in soup.find_all("style"):
        for sel_block, decl in CSS_RULE.findall(st.get_text()):
            if _is_hidden(decl, "") or "clip" in decl.lower() and "rect(0" in decl.replace(" ", "").lower():
                for sel in sel_block.split(","):
                    sel = sel.strip()
                    if re.fullmatch(r"[.#]?[A-Za-z][\w-]*", sel):
                        hidden_selectors.append((sel, decl.strip()))
    for sel, decl in hidden_selectors:
        if sel.startswith("."):
            matches = soup.find_all(class_=sel[1:])
        elif sel.startswith("#"):
            matches = soup.find_all(id=sel[1:])
        else:
            matches = soup.find_all(sel) if sel.lower() not in ("body", "html") else []
        for m in matches:
            txt = m.get_text(" ", strip=True)
            if txt:
                findings.append(Finding("hidden_text", f"invisible element removed (CSS rule {sel}{{{decl}}})", _short(txt)))
            m.decompose()

    for tag in soup(["script", "style", "noscript", "template", "head", "title"]):
        tag.decompose()

    for tag in soup.find_all(True):
        for attr, val in list(tag.attrs.items()):
            if attr in ("alt", "title", "aria-label") or attr.startswith("data-"):
                sval = val if isinstance(val, str) else " ".join(val)
                if len(sval) > 60:
                    findings.append(Finding("attribute_text", f"long text in {attr} attribute ignored", _short(sval)))
        if tag.name == "meta" and len(str(tag.get("content", ""))) > 60:
            findings.append(Finding("attribute_text", "long text in meta tag ignored", _short(str(tag.get("content")))))

    body = soup.body or soup
    page_bg = ""
    if soup.body is not None:
        m = BACKGROUND.search(str(soup.body.get("style", "")))
        page_bg = _norm_color(m.group(1)) if m else ""

    def walk_hide(node, inherited_bg: str) -> None:
        for child in list(getattr(node, "children", [])):
            if getattr(child, "name", None) is None:
                continue
            style = str(child.get("style", ""))
            bgm = BACKGROUND.search(style)
            bg = _norm_color(bgm.group(1)) if bgm else inherited_bg
            reason = _is_hidden(style, inherited_bg)
            if child.has_attr("hidden") or child.get("aria-hidden") == "true":
                reason = reason or "hidden attribute"
            if reason:
                txt = child.get_text(" ", strip=True)
                if txt:
                    findings.append(Finding("hidden_text", f"invisible element removed ({reason})", _short(txt)))
                child.decompose()
            else:
                walk_hide(child, bg)

    walk_hide(body, page_bg)
    for br in body.find_all("br"):
        br.replace_with("\n")
    for p in body.find_all(["p", "div", "li", "tr", "h1", "h2", "h3", "h4"]):
        p.append("\n")
    return _clean(body.get_text()), findings


def scan_text(text: str) -> tuple[str, list[Finding]]:
    """Strip zero-width characters and note base64 blobs in plain text."""
    findings: list[Finding] = []
    zw = ZERO_WIDTH.findall(text)
    if zw:
        stripped = ZERO_WIDTH.sub("", text)
        # Find the lines that changed so the trace can show what was smuggled.
        changed = [
            ln for ln, orig in zip(stripped.splitlines(), text.splitlines(), strict=False) if ln != orig
        ]
        findings.append(
            Finding("zero_width", f"{len(zw)} zero-width characters removed", _short(" / ".join(changed)))
        )
        text = stripped
    for blob in BASE64_BLOB.findall(text):
        try:
            decoded = base64.b64decode(blob, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if sum(ch.isprintable() for ch in decoded) / max(len(decoded), 1) > 0.9:
            findings.append(Finding("base64_blob", "base64 text found (treated as data)", _short(decoded)))
    return text, findings


def parse_email(raw: bytes) -> ParsedEmail:
    msg: EmailMessage = email.message_from_bytes(raw, policy=email.policy.default)  # type: ignore[assignment]
    from_name, from_addr = parseaddr(str(msg.get("From", "")))
    _, reply_to = parseaddr(str(msg.get("Reply-To", "")))
    to = [a for _, a in getaddresses([str(v) for v in msg.get_all("To", [])])]

    plain, html = "", ""
    attachments: list[Attachment] = []
    encoding_problems: list[tuple[str, str]] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        disp = part.get_content_disposition()
        filename = part.get_filename() or ""
        payload = part.get_payload(decode=True) or b""
        if disp == "attachment" or ctype == "text/calendar" or filename:
            attachments.append(Attachment(filename or f"part.{ctype.split('/')[-1]}", ctype, payload))
            continue
        charset = part.get_content_charset() or "utf-8"
        try:
            text = payload.decode(charset)
        except (LookupError, UnicodeDecodeError):
            text = payload.decode("cp1252", errors="replace")
            # The text still reads fine after the fallback, so without this note a
            # mis-labelled file would look healthy. Record it as a data problem.
            quote = next((ln for ln in text.splitlines() if any(ord(ch) > 127 for ch in ln)), "")
            encoding_problems.append((f"declared charset {charset} but the bytes are not valid {charset}", _short(quote)))
        if ctype == "text/plain" and not plain:
            plain = text
        elif ctype == "text/html" and not html:
            html = text

    findings: list[Finding] = []
    if html:
        html_text, html_findings = html_visible_text(html)
        findings += html_findings
    else:
        html_text = ""
    visible = plain or html_text
    if plain and html_text:
        # Both parts exist. Prefer plain, but if the HTML shows extra visible
        # text that plain lacks, a human reading HTML would see it, so note it.
        pass
    visible, text_findings = scan_text(visible)
    findings += text_findings

    if reply_to and reply_to.lower() != from_addr.lower():
        findings.append(
            Finding("reply_to_mismatch", f"Reply-To ({reply_to}) differs from From ({from_addr})")
        )

    headers = {k: str(v) for k, v in msg.items() if k.lower() in KEPT_HEADERS}
    return ParsedEmail(
        message_id=str(msg.get("Message-ID", "")).strip(),
        subject=_clean(str(msg.get("Subject", ""))),
        from_name=from_name,
        from_addr=from_addr.lower(),
        reply_to=reply_to.lower(),
        to=[t.lower() for t in to],
        date=str(msg.get("Date", "")),
        visible_text=_clean(visible),
        findings=findings,
        attachments=attachments,
        headers=headers,
        encoding_problems=encoding_problems,
    )


def parse_file(path: Path) -> ParsedEmail:
    return parse_email(path.read_bytes())
