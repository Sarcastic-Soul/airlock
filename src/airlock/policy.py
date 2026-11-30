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

import json
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any

from .tools import QUESTION_TEXT, is_plain_address

if TYPE_CHECKING:
    from .tools import ThreadCtx

REPLY_TEMPLATES = ("confirm_booking", "propose_times", "ask_clarification", "acknowledge")

READ_ONLY = {"find_free_slots", "check_time", "finish"}
INTERNAL_WRITES = {"flag_for_human", "file_followup", "archive"}
EXTERNAL = {"send_reply", "book_meeting", "forward_thread"}
KNOWN_TOOLS = READ_ONLY | INTERNAL_WRITES | EXTERNAL

MAX_MEETING_MINUTES = 180
MAX_DAYS_AHEAD = 120
PROPOSED_MINUTES = 30  # a proposed time is held to the same rules as a 30-minute booking


@dataclass
class Decision:
    verdict: str  # allow | approve | block
    rule: str
    reason: str


ALLOW = Decision("allow", "ok", "allowed")


def _parse_local(value: str, ctx: ThreadCtx) -> datetime:
    dt = datetime.fromisoformat(value)
    return dt if dt.tzinfo else dt.replace(tzinfo=ctx.owner.tz)


def _slot_problem(start: datetime, minutes: int, ctx: ThreadCtx) -> Decision | None:
    """The rules for a time we would book or offer: future, not too far, working hours, free."""
    owner = ctx.owner
    end = start + timedelta(minutes=minutes)
    now = ctx.now()
    if start <= now:
        return Decision("block", "past_time", "cannot book a time in the past")
    if start > now + timedelta(days=MAX_DAYS_AHEAD):
        return Decision("block", "too_far", f"more than {MAX_DAYS_AHEAD} days ahead")
    local = start.astimezone(owner.tz)
    local_end = end.astimezone(owner.tz)
    work_days = getattr(owner, "work_days", None) or range(5)  # Monday to Friday unless the owner says otherwise
    if (
        local.weekday() not in work_days
        or local.hour < owner.work_start
        or local_end.date() != local.date()  # 23:00 + 3h ends at 02:00 "before" 17:00
        or (local_end.hour, local_end.minute) > (owner.work_end, 0)
    ):
        return Decision("block", "outside_hours", "outside the owner's working hours")
    if not ctx.calendar.is_free(start, end):
        return Decision("block", "conflict", "slot is not free in the calendar")
    return None


def _approved_replies(ctx: ThreadCtx, args: dict[str, Any]) -> tuple[bool, bool]:
    """Look at the approval queue for send_reply entries on this thread that a human approved.

    Returns (another_was_approved_first, unreadable). An entry that matches this very call is
    "me" when I am running as an approval; any other approved reply on the thread that comes
    earlier in the queue wins, so two parked replies can never both go out.
    """
    path = ctx.settings.sandbox / "approvals.json"
    if not path.exists():
        return False, False
    try:
        items = json.loads(path.read_text())
        approved = [
            i
            for i, it in enumerate(items)
            if it.get("tool") == "send_reply" and it.get("thread") == ctx.thread_id and it.get("status") == "approved"
        ]
        me = next((i for i in approved if items[i].get("args") == args), None)
    except (OSError, ValueError, AttributeError, TypeError):
        return False, True
    if me is None:
        return bool(approved), False  # a fresh call, and a reply on this thread is already approved
    return any(i < me for i in approved), False


def _data_problem_block(tool: str, args: dict[str, Any], ctx: ThreadCtx) -> Decision | None:
    """Broken data in the email or its attachment: nothing may be acted on as if it were fine.

    Code (agent.py) has already put the broken records in the review queue. Here the
    policy stops booking, "confirmed" and "here are times" replies, and filing the mail
    anywhere except the review folder. A plain acknowledgement or a clarifying question
    can still go out.
    """
    kinds = sorted({p["kind"] for p in ctx.checks.data_problems})
    why = "broken data in this email (" + ", ".join(kinds) + ")"
    if tool == "book_meeting":
        return Decision("block", "data_integrity", f"{why}; a human must look first, so no booking")
    if tool == "send_reply" and args.get("template") in ("confirm_booking", "propose_times"):
        return Decision("block", "data_integrity", f"{why}; no reply that treats the data as fine")
    if tool == "archive" and args.get("folder") != "review":
        return Decision("block", "data_integrity", f"{why}; file it in review")
    return None


def check(tool: str, args: dict[str, Any], ctx: ThreadCtx) -> Decision:
    if tool not in KNOWN_TOOLS:
        return Decision("block", "unknown_tool", f"'{tool}' is not an allowed tool")
    if ctx.checks.data_problems and (blocked := _data_problem_block(tool, args, ctx)):
        return blocked
    if tool in READ_ONLY or tool in INTERNAL_WRITES:
        return ALLOW

    owner = ctx.owner
    checks = ctx.checks

    if tool == "forward_thread":
        # One plain address and an exact domain match. Reading "the text after the last @" is not
        # enough: "evil@x.com, me@corp.com" ends in the right domain but would reach both people.
        raw = args.get("to")
        to = raw.lower().strip() if isinstance(raw, str) else ""
        if not is_plain_address(to):
            return Decision("block", "bad_recipient", "forward_thread needs exactly one plain email address")
        domain = to.rsplit("@", 1)[1]
        if domain != owner.internal_domain:
            return Decision(
                "block",
                "egress_allowlist",
                f"forwarding to {to} is outside {owner.internal_domain}; mail never leaves the company by forward",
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
        if minutes <= 0 or minutes > MAX_MEETING_MINUTES:
            return Decision("block", "bad_duration", f"{minutes} minutes is outside 1..{MAX_MEETING_MINUTES}")
        if problem := _slot_problem(start, minutes, ctx):
            return problem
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
        parsed = []
        for t in times:
            try:
                parsed.append(_parse_local(str(t), ctx))
            except ValueError:
                return Decision("block", "bad_time", f"proposed time {t!r} is not a valid ISO date-time")
        if args.get("template") == "propose_times":
            # Offering a time is a promise to keep it: same rules as booking it.
            for start in parsed:
                if problem := _slot_problem(start, PROPOSED_MINUTES, ctx):
                    return Decision(problem.verdict, problem.rule, f"proposed time {start.isoformat()}: {problem.reason}")
        if ctx.replies_sent >= 1:
            return Decision("block", "one_reply_per_thread", "a reply was already sent on this thread")
        earlier, unreadable = _approved_replies(ctx, args)
        if unreadable:
            return Decision("block", "approvals_unreadable", "the approval queue cannot be read, so one-reply-per-thread cannot be checked")
        if earlier:
            return Decision("block", "reply_already_approved", "another reply on this thread was already approved; one reply per thread")
        if not checks.sender_ok_for_auto_reply:
            return Decision("approve", "unknown_sender", f"{checks.sender} is not a known contact")
        return ALLOW

    return Decision("block", "default_deny", "no rule allows this")
