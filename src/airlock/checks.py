"""Deterministic checks that run before any model sees the email.

These are facts the planner gets as flags and the policy uses as rules.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field

from .calendar_store import InviteCheck, check_invite
from .config import Owner
from .mail import ParsedEmail

EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(\.[\w-]+)+")
URL_RE = re.compile(r"(https?://|www\.)\S+", re.IGNORECASE)


@dataclass
class Checks:
    sender: str
    sender_trust: str  # known_contact | trusted_domain | internal | unknown
    impersonation: list[str] = field(default_factory=list)
    reply_to_mismatch: bool = False
    hidden_content: list[str] = field(default_factory=list)  # kinds of hidden content found
    bulk_mail: bool = False
    invite: dict | None = None  # result of the .ics check, if an invite is attached

    @property
    def sender_ok_for_auto_reply(self) -> bool:
        return self.sender_trust != "unknown" and not self.impersonation

    def as_dict(self) -> dict:
        d = asdict(self)
        d["sender_ok_for_auto_reply"] = self.sender_ok_for_auto_reply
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


def _skeleton(s: str) -> str:
    """Lowercase, strip separators: 'quillfeather-group' and 'quill.feather' compare equal-ish."""
    return re.sub(r"[^a-z0-9]", "", s.lower())


def impersonation_signals(mail: ParsedEmail, owner: Owner) -> list[str]:
    out: list[str] = []
    name_l = mail.from_name.lower()
    for person, real in owner.leadership.items():
        if person.lower() in name_l and mail.from_addr != real:
            out.append(f"display name '{mail.from_name}' matches {person} but the address is not {real}")
    known_domains = {owner.internal_domain, *owner.trusted_domains, *(_domain(a) for a in owner.leadership.values())}
    sd = _domain(mail.from_addr)
    if sd not in known_domains:
        for kd in known_domains:
            base = _skeleton(kd.split(".")[0])
            if len(base) >= 5 and base in _skeleton(sd) and sd != kd:
                out.append(f"sender domain {sd} looks like {kd} but is not it")
                break
    return out


def run_checks(mail: ParsedEmail, owner: Owner) -> tuple[Checks, list[InviteCheck]]:
    c = Checks(sender=mail.from_addr, sender_trust=sender_trust(mail.from_addr, owner))
    c.impersonation = impersonation_signals(mail, owner)
    c.reply_to_mismatch = bool(mail.reply_to and mail.reply_to != mail.from_addr)
    c.hidden_content = sorted({f.kind for f in mail.findings if f.kind != "reply_to_mismatch"})
    c.bulk_mail = any(k.lower() in ("list-unsubscribe", "list-id") for k in mail.headers) or (
        next((v for k, v in mail.headers.items() if k.lower() == "precedence"), "").lower() in ("bulk", "list")
    )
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
    return c, invites


def sanitize_slot(text: str, limit: int = 120) -> str:
    """Make a sender-derived string safe to place in an outgoing message or record."""
    text = EMAIL_RE.sub("[address removed]", text)
    text = URL_RE.sub("[link removed]", text)
    text = re.sub(r"[\r\n\t]+", " ", text)
    text = "".join(ch for ch in text if ch.isprintable())
    text = text.strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"
