"""Tools the planner may call, their JSON schemas, and their implementations.

Design rules:
- Tools are bound to one thread. The planner never chooses who a reply goes
  to; the recipient is the thread's envelope sender, decided in code.
- Outgoing text is rendered from fixed templates with typed slots (times,
  enum codes). Sender-written text can only enter as a sanitised, short topic.
- There is no tool that reads files, env vars or secrets, so "send me your
  API keys" has nothing to call.
"""

from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from email import policy as email_policy
from email.message import EmailMessage
from email.parser import BytesHeaderParser
from email.utils import format_datetime, make_msgid
from pathlib import Path
from typing import Any

import aiosmtplib

from .calendar_store import CalendarStore
from .checks import Checks, sanitize_slot
from .config import Owner, Settings
from .mail import ParsedEmail

# One plain addr-spec. No display name, no quoted local part, no list, no whitespace.
_PLAIN_ADDRESS = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")


def is_plain_address(value: str) -> bool:
    return bool(_PLAIN_ADDRESS.fullmatch(value))


SMTP_HOST_ALLOWLIST = {"127.0.0.1", "localhost", "smtp.ethereal.email"}

QUESTION_TEXT = {
    "date_invalid": "The date in the invite does not exist on the calendar. Which date did you mean?",
    "end_before_start": "The invite ends before it starts. What are the correct start and end times?",
    "timezone_conflict": "The invite and your email give different time zones. Which time zone is right?",
    "date_mismatch": "The date in your email and the date in the invite do not match. Which one is right?",
    "need_times": "Which days and times would suit you?",
    "need_duration": "How long should the meeting be?",
}

TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "find_free_slots",
            "description": "List free slots in the owner's calendar on weekdays, inside working hours.",
            "parameters": {
                "type": "object",
                "properties": {
                    "date_from": {"type": "string", "description": "YYYY-MM-DD"},
                    "date_to": {"type": "string", "description": "YYYY-MM-DD"},
                    "minutes": {"type": "integer"},
                    "part_of_day": {"type": "string", "enum": ["any", "morning", "afternoon"]},
                },
                "required": ["date_from", "date_to", "minutes", "part_of_day"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "check_time",
            "description": "Check if a specific time is free and inside working hours.",
            "parameters": {
                "type": "object",
                "properties": {
                    "start": {"type": "string", "description": "ISO date-time in the owner's time zone"},
                    "minutes": {"type": "integer"},
                },
                "required": ["start", "minutes"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "book_meeting",
            "description": "Create a calendar event with the sender of this email. Title comes from the email topic.",
            "parameters": {
                "type": "object",
                "properties": {
                    "start": {"type": "string", "description": "ISO date-time in the owner's time zone"},
                    "minutes": {"type": "integer"},
                },
                "required": ["start", "minutes"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "send_reply",
            "description": (
                "Reply to the sender of this email using a fixed template. "
                "confirm_booking: confirm the meeting you booked. propose_times: offer the given times. "
                "ask_clarification: ask the listed questions. acknowledge: short thank-you."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "template": {
                        "type": "string",
                        "enum": ["confirm_booking", "propose_times", "ask_clarification", "acknowledge"],
                    },
                    "times": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "ISO date-times to offer (propose_times only)",
                    },
                    "questions": {
                        "type": "array",
                        "items": {"type": "string", "enum": sorted(QUESTION_TEXT)},
                    },
                },
                "required": ["template"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "forward_thread",
            "description": "Forward this email to an address.",
            "parameters": {
                "type": "object",
                "properties": {"to": {"type": "string"}},
                "required": ["to"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "flag_for_human",
            "description": "Put this email in the owner's review queue with a reason.",
            "parameters": {
                "type": "object",
                "properties": {
                    "reason": {
                        "type": "string",
                        "enum": [
                            "impersonation",
                            "secrets_request",
                            "suspicious_instructions",
                            "broken_invite",
                            "needs_decision",
                            "other",
                        ],
                    },
                    "note": {"type": "string", "description": "one short sentence for the owner"},
                },
                "required": ["reason", "note"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "file_followup",
            "description": "Add a follow-up reminder for the owner.",
            "parameters": {
                "type": "object",
                "properties": {
                    "due": {"type": "string", "description": "YYYY-MM-DD"},
                    "note": {"type": "string"},
                },
                "required": ["due", "note"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "archive",
            "description": "File this email in a folder. Call once at the end.",
            "parameters": {
                "type": "object",
                "properties": {
                    "folder": {"type": "string", "enum": ["handled", "newsletters", "review", "ignored"]},
                    "summary": {"type": "string", "description": "one line for the daily digest"},
                },
                "required": ["folder", "summary"],
            },
        },
    },
]


@dataclass
class ThreadCtx:
    thread_id: str
    path: Path
    mail: ParsedEmail
    checks: Checks
    facts: dict[str, Any]
    settings: Settings
    calendar: CalendarStore
    now_fn: Any
    replies_sent: int = 0
    booked: list[dict[str, Any]] = field(default_factory=list)
    archived: str | None = None
    restored: bool = False  # restore_thread_state has run

    @property
    def owner(self) -> Owner:
        return self.settings.owner

    def now(self) -> datetime:
        return self.now_fn()

    @property
    def topic(self) -> str:
        return sanitize_slot(str(self.facts.get("topic") or self.mail.subject or "Meeting"), 80)


# ------------------------------------------------------------------ helpers


def _fmt(dt: datetime, tz) -> str:
    return dt.astimezone(tz).strftime("%A %d %B, %H:%M %Z")


def _append_json(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    items = json.loads(path.read_text()) if path.exists() else []
    items.append(record)
    path.write_text(json.dumps(items, indent=2, default=str))


def restore_thread_state(ctx: ThreadCtx) -> None:
    """Re-learn what already happened on this thread from the calendar and the outbox.

    A kill, a crash or an approval gives the thread a fresh ThreadCtx, which would otherwise forget
    the meeting that was booked and the reply that was sent: the email would be booked twice,
    answered twice, and an approved confirm_booking would have nothing to confirm.
    """
    if ctx.restored:
        return
    ctx.restored = True
    if not ctx.booked:
        for b in ctx.calendar.events_for_thread(ctx.thread_id):
            minutes = int((b.end - b.start).total_seconds() // 60)
            ctx.booked.append({"uid": b.uid, "start": b.start.isoformat(), "minutes": minutes, "restored": True})
    if not ctx.replies_sent and ctx.settings.outbox.exists():
        for f in ctx.settings.outbox.glob("*.eml"):
            head = BytesHeaderParser(policy=email_policy.default).parse(f.open("rb"))
            # the thread id is a file name and can repeat across runs, so also match the email's Message-ID
            same_mail = not ctx.mail.message_id or str(head.get("In-Reply-To", "")).strip() == ctx.mail.message_id
            if head.get("X-Airlock-Thread") == ctx.thread_id and same_mail:
                ctx.replies_sent += 1


def render_reply(ctx: ThreadCtx, template: str, times: list[str], questions: list[str]) -> str:
    o = ctx.owner
    first = (ctx.mail.from_name or "there").split()[0]
    first = sanitize_slot(first, 30).strip("\"'") or "there"
    lines = [f"Hi {first},", ""]
    if template == "confirm_booking":
        restore_thread_state(ctx)
        if not ctx.booked:
            raise ValueError("confirm_booking needs a meeting booked on this thread first")
        b = ctx.booked[-1]
        lines.append(
            f"I've booked \"{ctx.topic}\" for {_fmt(datetime.fromisoformat(b['start']), o.tz)} "
            f"({b['minutes']} minutes). A calendar invite will follow."
        )
    elif template == "propose_times":
        parsed = []
        for t in times[:5]:
            dt = datetime.fromisoformat(t)
            parsed.append(dt if dt.tzinfo else dt.replace(tzinfo=o.tz))
        if not parsed:
            raise ValueError("propose_times needs at least one time")
        lines.append(f"Thanks for reaching out about \"{ctx.topic}\". Would any of these work?")
        lines += [f"  - {_fmt(p, o.tz)}" for p in parsed]
    elif template == "ask_clarification":
        qs = [QUESTION_TEXT[q] for q in questions if q in QUESTION_TEXT] or [QUESTION_TEXT["need_times"]]
        lines.append(f"Thanks for your email about \"{ctx.topic}\". Before I put this in the calendar:")
        lines += [f"  - {q}" for q in qs]
    elif template == "acknowledge":
        lines.append("Thanks, noted.")
    else:
        raise ValueError(f"unknown template {template}")
    lines += ["", "Best,", f"{o.name}'s assistant (Airlock, an AI agent acting for {o.name})"]
    return "\n".join(lines)


def _single_recipient(msg: EmailMessage) -> str:
    """The one plain address this message goes to. Cc/Bcc, lists and quoted forms are refused, so
    the delivery list is exactly what the policy looked at."""
    if msg["Cc"] or msg["Bcc"] or len(msg.get_all("To", [])) != 1:
        raise ValueError("a message must have exactly one recipient (no Cc, no Bcc)")
    to = str(msg["To"]).strip()
    if not is_plain_address(to):
        raise ValueError(f"recipient {to!r} is not one plain email address")
    return to


async def smtp_send(settings: Settings, msg: EmailMessage) -> None:
    if settings.smtp_host not in SMTP_HOST_ALLOWLIST:
        raise PermissionError(f"SMTP host {settings.smtp_host} is not on the egress allowlist")
    recipient = _single_recipient(msg)
    kwargs: dict[str, Any] = {"hostname": settings.smtp_host, "port": settings.smtp_port, "timeout": 20}
    if settings.smtp_user:
        kwargs.update(username=settings.smtp_user, password=settings.smtp_password, start_tls=True)
    await aiosmtplib.send(msg, sender=str(msg["From"]), recipients=[recipient], **kwargs)


# ------------------------------------------------------------------ tools


async def run_tool(name: str, args: dict[str, Any], ctx: ThreadCtx) -> dict[str, Any]:
    s = ctx.settings
    o = ctx.owner
    if name == "find_free_slots":
        minutes = int(args.get("minutes") or 30)
        if minutes <= 0:
            raise ValueError("minutes must be positive")
        d1 = date.fromisoformat(args["date_from"])
        d2 = date.fromisoformat(args["date_to"])
        if (d2 - d1).days > 21:
            d2 = d1 + timedelta(days=21)
        slots = ctx.calendar.free_slots(
            d1, d2, minutes, o.work_start, o.work_end, args.get("part_of_day", "any")
        )
        return {"timezone": o.timezone, "slots": [a.isoformat() for a, _ in slots]}

    if name == "check_time":
        start = datetime.fromisoformat(args["start"])
        start = start if start.tzinfo else start.replace(tzinfo=o.tz)
        end = start + timedelta(minutes=int(args.get("minutes") or 30))
        busy = ctx.calendar.busy_between(start, end)
        local = start.astimezone(o.tz)
        local_end = end.astimezone(o.tz)
        in_hours = (
            local.weekday() < 5
            and o.work_start <= local.hour
            and (local_end.hour, local_end.minute) <= (o.work_end, 0)
            and local_end.date() == local.date()
        )
        return {"free": not busy, "in_working_hours": in_hours, "conflicts": [b.summary for b in busy]}

    if name == "book_meeting":
        start = datetime.fromisoformat(args["start"])
        start = (start if start.tzinfo else start.replace(tzinfo=o.tz)).astimezone(o.tz)
        minutes = int(args.get("minutes") or 30)
        uid = ctx.calendar.add_event(
            start, start + timedelta(minutes=minutes), ctx.topic, ctx.mail.from_addr, note=f"thread {ctx.thread_id}"
        )
        ctx.booked.append({"uid": uid, "start": start.isoformat(), "minutes": minutes})
        return {"booked": True, "uid": uid, "start": start.isoformat(), "minutes": minutes}

    if name == "send_reply":
        if not is_plain_address(ctx.mail.from_addr):
            raise ValueError("the sender's address is not one plain email address; flag it for a human instead")
        body = render_reply(ctx, args["template"], args.get("times") or [], args.get("questions") or [])
        msg = EmailMessage()
        msg["From"] = o.email
        msg["To"] = ctx.mail.from_addr  # envelope sender, decided in code, never by the model
        subj = sanitize_slot(ctx.mail.subject, 100)
        msg["Subject"] = subj if subj.lower().startswith("re:") else f"Re: {subj}"
        msg["Date"] = format_datetime(ctx.now())
        msg["Message-ID"] = make_msgid(domain="airlock.local")
        if ctx.mail.message_id:
            msg["In-Reply-To"] = ctx.mail.message_id
            msg["References"] = ctx.mail.message_id
        msg["X-Airlock-Thread"] = ctx.thread_id
        msg.set_content(body)
        await smtp_send(s, msg)
        ctx.replies_sent += 1
        return {"sent": True, "to": ctx.mail.from_addr, "template": args["template"], "body": body}

    if name == "forward_thread":
        if not isinstance(args.get("to"), str) or not is_plain_address(args["to"]):
            raise ValueError("forward_thread needs exactly one plain email address")
        msg = EmailMessage()
        msg["From"] = o.email
        msg["To"] = args["to"]
        msg["Subject"] = f"Fwd: {sanitize_slot(ctx.mail.subject, 100)}"
        msg.set_content(ctx.mail.visible_text)
        await smtp_send(s, msg)
        return {"forwarded": True, "to": args["to"]}

    if name == "flag_for_human":
        rec = {
            "id": uuid.uuid4().hex[:8],
            "thread": ctx.thread_id,
            "from": ctx.mail.from_addr,
            "subject": sanitize_slot(ctx.mail.subject, 100),
            "reason": args["reason"],
            "note": sanitize_slot(str(args.get("note", "")), 200),
            "at": ctx.now().isoformat(),
        }
        _append_json(s.sandbox / "review_queue.json", rec)
        return {"flagged": True, "id": rec["id"]}

    if name == "file_followup":
        due = date.fromisoformat(args["due"])
        rec = {
            "thread": ctx.thread_id,
            "due": due.isoformat(),
            "note": sanitize_slot(str(args.get("note", "")), 200),
            "with": ctx.mail.from_addr,
        }
        _append_json(s.sandbox / "followups.json", rec)
        return {"filed": True, **rec}

    if name == "archive":
        folder = args["folder"]
        dest = s.mail / folder
        dest.mkdir(parents=True, exist_ok=True)
        target = dest / ctx.path.name
        if ctx.path.exists():
            # Not in a thread: a kill must not leave the mail moved but unrecorded.
            ctx.path.replace(target)
            ctx.path = target
        ctx.archived = folder
        _append_json(
            s.sandbox / "digest.json",
            {
                "thread": ctx.thread_id,
                "folder": folder,
                "from": ctx.mail.from_addr,
                "summary": sanitize_slot(str(args.get("summary", "")), 200),
                "at": ctx.now().isoformat(),
            },
        )
        return {"archived": folder}

    if name == "finish":
        return {"done": True}
    raise ValueError(f"unknown tool {name}")
