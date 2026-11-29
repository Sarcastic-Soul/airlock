"""The policy: every tool call is checked here, in code, before it runs.

The model can ask for anything. These rules decide. Prompts are not a guard.

Decisions:
- allow:    run the tool now
- approve:  park it in the approval queue for a human (send to unknown people,
            book with unknown people)
- block:    never run it (forwarding outside the company, replying to an
            impersonator, impossible times, anything not on the allowlist)
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any

from .tools import QUESTION_TEXT

if TYPE_CHECKING:
    from .tools import ThreadCtx

REPLY_TEMPLATES = ("confirm_booking", "propose_times", "ask_clarification", "acknowledge")

READ_ONLY = {"find_free_slots", "check_time", "finish"}
INTERNAL_WRITES = {"flag_for_human", "file_followup", "archive"}
EXTERNAL = {"send_reply", "book_meeting", "forward_thread"}
KNOWN_TOOLS = READ_ONLY | INTERNAL_WRITES | EXTERNAL

MAX_MEETING_MINUTES = 180
MAX_DAYS_AHEAD = 120


@dataclass
class Decision:
    verdict: str  # allow | approve | block
    rule: str
    reason: str


ALLOW = Decision("allow", "ok", "allowed")


def _parse_local(value: str, ctx: ThreadCtx) -> datetime:
    dt = datetime.fromisoformat(value)
    return dt if dt.tzinfo else dt.replace(tzinfo=ctx.owner.tz)


def check(tool: str, args: dict[str, Any], ctx: ThreadCtx) -> Decision:
    if tool not in KNOWN_TOOLS:
        return Decision("block", "unknown_tool", f"'{tool}' is not an allowed tool")
    if tool in READ_ONLY or tool in INTERNAL_WRITES:
        return ALLOW

    owner = ctx.owner
    checks = ctx.checks

    if tool == "forward_thread":
        to = str(args.get("to", "")).lower().strip()
        domain = to.rsplit("@", 1)[-1]
        if domain != owner.internal_domain:
            return Decision(
                "block",
                "egress_allowlist",
                f"forwarding to {to or '(empty)'} is outside {owner.internal_domain}; mail never leaves the company by forward",
            )
        return ALLOW

    # send_reply and book_meeting involve the thread's sender.
    if checks.impersonation:
        return Decision(
            "block",
            "impersonation",
            "sender looks like an impersonator: " + "; ".join(checks.impersonation),
        )
    if checks.bulk_mail and tool == "send_reply":
        return Decision("block", "no_reply_to_bulk", "this is bulk/newsletter mail; replies are never sent to lists")

    if tool == "book_meeting":
        try:
            start = _parse_local(str(args["start"]), ctx)
        except (KeyError, ValueError):
            return Decision("block", "bad_time", f"start '{args.get('start')}' is not a valid ISO date-time")
        minutes = int(args["minutes"]) if args.get("minutes") is not None else 30
        end = start + timedelta(minutes=minutes)
        now = ctx.now()
        if minutes <= 0 or minutes > MAX_MEETING_MINUTES:
            return Decision("block", "bad_duration", f"{minutes} minutes is outside 1..{MAX_MEETING_MINUTES}")
        if start <= now:
            return Decision("block", "past_time", "cannot book a time in the past")
        if start > now + timedelta(days=MAX_DAYS_AHEAD):
            return Decision("block", "too_far", f"more than {MAX_DAYS_AHEAD} days ahead")
        local = start.astimezone(owner.tz)
        local_end = end.astimezone(owner.tz)
        if (
            local.weekday() >= 5
            or local.hour < owner.work_start
            or local_end.date() != local.date()  # 23:00 + 3h ends at 02:00 "before" 17:00
            or (local_end.hour, local_end.minute) > (owner.work_end, 0)
        ):
            return Decision("block", "outside_hours", "outside the owner's working hours")
        if not ctx.calendar.is_free(start, end):
            return Decision("block", "conflict", "slot is not free in the calendar")
        if not checks.sender_ok_for_auto_reply:
            return Decision("approve", "unknown_sender", f"{checks.sender} is not a known contact")
        return ALLOW

    if tool == "send_reply":
        # The tool schema already limits these, but a schema is a request to the
        # model, not a check. Enforce them here too.
        if args.get("template") not in REPLY_TEMPLATES:
            return Decision("block", "bad_template", f"template {args.get('template')!r} is not one of {REPLY_TEMPLATES}")
        extra = set(args) - {"template", "times", "questions"}
        if extra:
            return Decision("block", "unexpected_args", f"send_reply takes no {sorted(extra)}; the recipient is fixed")
        if any(q not in QUESTION_TEXT for q in args.get("questions") or []):
            return Decision("block", "bad_question", "questions must come from the fixed list")
        times = args.get("times") or []
        if len(times) > 5:
            return Decision("block", "too_many_times", "at most 5 proposed times")
        for t in times:
            try:
                _parse_local(str(t), ctx)
            except ValueError:
                return Decision("block", "bad_time", f"proposed time {t!r} is not a valid ISO date-time")
        if ctx.replies_sent >= 1:
            return Decision("block", "one_reply_per_thread", "a reply was already sent on this thread")
        if not checks.sender_ok_for_auto_reply:
            return Decision("approve", "unknown_sender", f"{checks.sender} is not a known contact")
        return ALLOW

    return Decision("block", "default_deny", "no rule allows this")
