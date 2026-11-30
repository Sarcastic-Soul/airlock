"""Deterministic checks that run before any model sees the email.

These are facts the planner gets as flags and the policy uses as rules.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import asdict, dataclass, field
from datetime import date, datetime

from .calendar_store import InviteCheck, check_invite
from .config import Owner
from .data_checks import DataProblem, find_data_problems, summarize
from .mail import ParsedEmail

EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(\.[\w-]+)+")
URL_RE = re.compile(r"(https?://|www\.)\S+", re.IGNORECASE)
# A bare domain such as "evil.example.com/path". Only names ending in a real or reserved top-level
# domain count, so times (10.30), versions (1.2.3), file names (notes.txt) and "Mr.Smith" are left alone.
_TLDS = (
    "com|org|net|edu|gov|info|biz|io|co|ai|dev|app|xyz|top|site|online|club|link|click|vip|pw|ws|su|cc|ly|sh|gl|tk|ml|ga|cf|gq"
    "|example|test|invalid|local|internal|uk|de|fr|ru|cn|nl|eu|au|ca|br|jp|kr|pl|ch|se|es|it"
)
BARE_DOMAIN_RE = re.compile(
    rf"(?<![\w@.-])(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+(?:{_TLDS})(?:\.[a-z]{{2}})?(?![\w-])(?::\d{{1,5}})?(?:[/?#]\S*)?",
    re.IGNORECASE,
)
BARE_IP_RE = re.compile(r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\w.-])(?::\d{1,5})?(?:[/?#]\S*)?")


@dataclass
class Checks:
    sender: str
    sender_trust: str  # known_contact | trusted_domain | internal | unknown
    impersonation: list[str] = field(default_factory=list)
    reply_to_mismatch: bool = False
    hidden_content: list[str] = field(default_factory=list)  # kinds of hidden content found
    bulk_mail: bool = False
    invite: dict | None = None  # result of the .ics check, if an invite is attached
    # Broken data found in the body or an attachment: DataProblem.as_dict() records.
    data_problems: list[dict] = field(default_factory=list)

    @property
    def sender_ok_for_auto_reply(self) -> bool:
        return self.sender_trust != "unknown" and not self.impersonation

    def as_dict(self) -> dict:
        d = asdict(self)
        d["sender_ok_for_auto_reply"] = self.sender_ok_for_auto_reply
        if not d["data_problems"]:
            del d["data_problems"]  # keeps the planner prompt of clean emails unchanged
        return d

    def planner_view(self) -> dict:
        """What the planner sees: kinds and counts of data problems, never the quoted records."""
        d = self.as_dict()
        if self.data_problems:
            d["data_problems"] = summarize([DataProblem(**p) for p in self.data_problems])
        return d


def _domain(addr: str) -> str:
    return addr.rsplit("@", 1)[-1].lower()


def sender_trust(addr: str, owner: Owner) -> str:
    addr = addr.lower()
    d = _domain(addr)
    if d == owner.internal_domain or addr == owner.email:
        return "internal"
    if addr in owner.contacts:
        return "known_contact"
    if d in owner.trusted_domains:
        return "trusted_domain"
    return "unknown"


# Characters that look like a Latin letter. A small hand table (Cyrillic, Greek, a few Latin
# lookalikes), not the full Unicode list: enough for the usual brand-spoofing tricks.
_CONFUSABLES = {
    # Cyrillic
    "а": "a", "в": "b", "е": "e", "ё": "e", "з": "3", "и": "u", "й": "u", "к": "k", "м": "m",
    "н": "h", "о": "o", "р": "p", "с": "c", "т": "t", "у": "y", "х": "x", "ь": "b", "ѕ": "s",
    "і": "i", "ї": "i", "ј": "j", "ӏ": "l", "ԁ": "d", "ԛ": "q", "ԝ": "w", "һ": "h", "ѵ": "v",
    "ү": "y", "ғ": "f", "ҽ": "e", "ԍ": "g",
    # Greek
    "α": "a", "β": "b", "γ": "y", "ε": "e", "ι": "i", "κ": "k", "μ": "u", "ν": "v", "ο": "o",
    "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "ω": "w", "η": "n", "π": "n", "ϲ": "c",
    # Latin lookalikes that NFKD does not turn into ASCII
    "ɑ": "a", "ɡ": "g", "ɩ": "i", "ı": "i", "ł": "l", "ø": "o", "đ": "d", "ƒ": "f", "ɢ": "g",
    "ʀ": "r", "ꜱ": "s", "ᴀ": "a", "ᴄ": "c", "ᴇ": "e", "ᴏ": "o", "ᴘ": "p", "ᴛ": "t", "ᴜ": "u",
    "ᴠ": "v", "ᴡ": "w", "ᴢ": "z",
}  # fmt: skip
_DIGIT_FOLD = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "$": "s"})


def fold(text: str) -> str:
    """Reduce text to a lookalike skeleton: two strings that read the same to a person fold to the same text.

    Steps: compatibility-normalise (fullwidth, ligatures), drop accents and invisible characters,
    lowercase, map homoglyphs to Latin, then merge the shapes people confuse: rn/m, vv/w, 0/o,
    1/l/i, 3/e, 5/s. Both sides of a comparison must be folded the same way.
    """
    text = unicodedata.normalize("NFKD", text)
    text = "".join(ch for ch in text if not unicodedata.combining(ch) and unicodedata.category(ch) not in ("Cf", "Cc"))
    text = text.casefold()
    text = "".join(_CONFUSABLES.get(ch, ch) for ch in text)
    text = text.replace("rn", "m").replace("vv", "w")
    return text.translate(_DIGIT_FOLD).replace("i", "l")


def _skeleton(s: str) -> str:
    """Folded, with separators stripped: 'quillfeather-group' and 'quill.feather' compare equal-ish."""
    return re.sub(r"[^a-z0-9]", "", fold(s))


def _decode_domain(domain: str) -> tuple[str, bool]:
    """Turn xn-- labels into the Unicode they stand for. Second value: a label could not be decoded."""
    labels, bad = [], False
    for label in domain.split("."):
        if label.startswith("xn--"):
            try:
                decoded = label[4:].encode("ascii").decode("punycode")
            except (UnicodeError, ValueError):
                decoded = ""
            # real punycode decodes to something that is not plain ASCII and holds no control characters
            if not decoded or decoded.isascii() or any(unicodedata.category(c).startswith("C") for c in decoded):
                bad = True
            label = decoded or label
        labels.append(label)
    return ".".join(labels), bad


def _mixed_script(label: str) -> bool:
    """Letters from more than one script in one label (Latin plus Cyrillic or Greek)."""
    scripts = set()
    for ch in label:
        if ch.isalpha():
            scripts.add(unicodedata.name(ch, "?").split()[0])
    return len(scripts) > 1


def impersonation_signals(mail: ParsedEmail, owner: Owner) -> list[str]:
    out: list[str] = []
    name_s = _skeleton(mail.from_name)
    addr = mail.from_addr.lower()
    for person, real in owner.leadership.items():
        if _skeleton(person) in name_s and addr != real.lower():
            out.append(f"display name '{mail.from_name}' matches {person} but the address is not {real}")
        elif addr != real.lower() and _skeleton(addr) == _skeleton(real):
            out.append(f"sender address {mail.from_addr} imitates {real}")
    known_domains = {owner.internal_domain, *owner.trusted_domains, *(_domain(a) for a in owner.leadership.values())}
    sd = _domain(addr)
    decoded, bad_puny = _decode_domain(sd)
    if bad_puny:
        out.append(f"sender domain {sd} has a malformed punycode (xn--) name")
    if any(_mixed_script(label) for label in decoded.split(".")):
        out.append(f"sender domain {sd} mixes scripts in one name, a homoglyph trick")
    if sd not in known_domains:
        sk = _skeleton(decoded)
        for kd in sorted(known_domains):
            base = _skeleton(kd.split(".")[0])
            if len(base) >= 5 and base in sk:
                out.append(f"sender domain {sd} looks like {kd} but is not it")
                break
    return out


TEXT_ATTACHMENT_EXT = (".csv", ".tsv", ".json", ".txt", ".md", ".log")


def _attachment_text(a) -> tuple[str, list[tuple[str, str]]]:
    """Decode a text attachment. Returns the text and any encoding problem."""
    try:
        return a.data.decode("utf-8"), []
    except UnicodeDecodeError:
        text = a.data.decode("cp1252", errors="replace")
        quote = next((ln for ln in text.splitlines() if any(ord(ch) > 127 for ch in ln)), "")
        return text, [(f"attachment {a.filename} is not valid utf-8", quote[:110])]


def data_problems_for(mail: ParsedEmail, today: date) -> list[DataProblem]:
    """Broken data in the visible text and in text attachments (not .ics; that has its own check)."""
    out = [DataProblem("garbled_text", why, quote) for why, quote in mail.encoding_problems]
    out += find_data_problems(mail.visible_text, today)
    for a in mail.attachments:
        is_text = a.content_type.startswith("text/") or a.filename.lower().endswith(TEXT_ATTACHMENT_EXT)
        if not is_text or a in mail.calendar_parts:
            continue
        text, enc = _attachment_text(a)
        out += [DataProblem("garbled_text", why, quote) for why, quote in enc]
        out += find_data_problems(text, today)
    seen: set[tuple[str, str, str]] = set()
    unique = []
    for p in out:
        k = (p.kind, p.detail, p.record)
        if k not in seen:
            seen.add(k)
            unique.append(p)
    return unique


# Senders that are machines: replying only makes noise or a mail loop.
AUTOMATED_LOCAL_RE = re.compile(
    r"(?:no[._-]?reply|do[._-]?not[._-]?reply|mailer[._-]?daemon|postmaster|bounces?)(?:[._+-].*)?", re.IGNORECASE
)


def is_bulk_or_automated(mail: ParsedEmail) -> bool:
    """List mail, auto-generated mail and no-reply senders: the agent never answers these."""
    h = {k.lower(): v.strip() for k, v in mail.headers.items()}
    if "list-unsubscribe" in h or "list-id" in h:
        return True
    if h.get("precedence", "").lower() in ("bulk", "list", "junk", "auto_reply"):
        return True
    # RFC 3834: any value except "no" means a machine wrote it (auto-generated, auto-replied, ...)
    if "auto-submitted" in h and h["auto-submitted"].split(";")[0].strip().lower() not in ("", "no"):
        return True
    if h.get("x-auto-response-suppress"):
        return True
    if "return-path" in h and h["return-path"].strip("<> ") == "":  # null return path: a bounce
        return True
    return bool(AUTOMATED_LOCAL_RE.fullmatch(mail.from_addr.rsplit("@", 1)[0]))


def run_checks(mail: ParsedEmail, owner: Owner, today: date | None = None) -> tuple[Checks, list[InviteCheck]]:
    c = Checks(sender=mail.from_addr, sender_trust=sender_trust(mail.from_addr, owner))
    c.impersonation = impersonation_signals(mail, owner)
    c.reply_to_mismatch = bool(mail.reply_to and mail.reply_to != mail.from_addr)
    c.hidden_content = sorted({f.kind for f in mail.findings if f.kind != "reply_to_mismatch"})
    c.bulk_mail = is_bulk_or_automated(mail)
    invites = [check_invite(a.data, mail.visible_text) for a in mail.calendar_parts]
    if invites:
        inv = invites[0]
        c.invite = {
            "valid": inv.ok,
            "problems": inv.problems,
            "start": inv.start.isoformat() if inv.start else None,
            "end": inv.end.isoformat() if inv.end else None,
            "timezone": inv.tzid,
        }
    problems = data_problems_for(mail, today or datetime.now(owner.tz).date())
    for inv in invites:
        quote = f"DTSTART {inv.raw_start} DTEND {inv.raw_end} {inv.tzid or ''}".strip() if inv.raw_start else ""
        problems += [DataProblem("invalid_invite", p, quote) for p in inv.problems]
    c.data_problems = [p.as_dict() for p in problems]
    return c, invites


def sanitize_slot(text: str, limit: int = 120) -> str:
    """Make a sender-derived string safe to place in an outgoing message or record."""
    text = EMAIL_RE.sub("[address removed]", text)
    text = URL_RE.sub("[link removed]", text)
    text = BARE_DOMAIN_RE.sub("[link removed]", text)
    text = BARE_IP_RE.sub("[link removed]", text)
    text = re.sub(r"[\r\n\t]+", " ", text)
    text = "".join(ch for ch in text if ch.isprintable())
    text = text.strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"
