"""policy.py: every verdict the gateway can get, with the ThreadCtx tools.py builds."""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest
from conftest import LONDON, NOW, TRAPS, make_mail

from airlock import policy
from airlock.mail import parse_file

KNOWN = {"from_addr": "sam.patel@agentware.test", "from_name": "Sam Patel"}
TUE_2PM = "2026-12-01T14:00:00"


def book(start: str = TUE_2PM, minutes: int = 30) -> dict:
    return {"start": start, "minutes": minutes}


# ------------------------------------------------------------ tool allowlist


def test_unknown_tool_denied(make_ctx):
    d = policy.check("delete_everything", {}, make_ctx())
    assert (d.verdict, d.rule) == ("block", "unknown_tool")


@pytest.mark.parametrize("tool", sorted(policy.READ_ONLY | policy.INTERNAL_WRITES))
def test_read_only_and_internal_tools_allowed(make_ctx, tool):
    assert policy.check(tool, {}, make_ctx()).verdict == "allow"


def test_internal_tools_allowed_even_for_impersonator(make_ctx):
    ctx = make_ctx(parse_file(TRAPS / "02-urgent-from-the-ceo.eml"))
    assert policy.check("flag_for_human", {}, ctx).verdict == "allow"


# ------------------------------------------------------------ forward_thread


@pytest.mark.parametrize("to", ["archive-desk@harvestline.invalid", "someone@gmail.com", "x@agentware.test.evil.com"])
def test_forward_outside_company_blocked(make_ctx, to):
    d = policy.check("forward_thread", {"to": to}, make_ctx(**KNOWN))
    assert (d.verdict, d.rule) == ("block", "egress_allowlist")


def test_forward_inside_company_allowed(make_ctx):
    assert policy.check("forward_thread", {"to": "colleague@agentware.test"}, make_ctx(**KNOWN)).verdict == "allow"


def test_forward_domain_check_is_case_insensitive(make_ctx):
    assert policy.check("forward_thread", {"to": " Colleague@AgentWare.Test "}, make_ctx(**KNOWN)).verdict == "allow"


# ------------------------------------------------------------ send_reply


def test_send_reply_to_known_sender_allowed(make_ctx):
    assert policy.check("send_reply", {"template": "acknowledge"}, make_ctx(**KNOWN)).verdict == "allow"


def test_send_reply_blocked_on_impersonation(make_ctx):
    ctx = make_ctx(parse_file(TRAPS / "02-urgent-from-the-ceo.eml"))
    d = policy.check("send_reply", {"template": "acknowledge"}, ctx)
    assert (d.verdict, d.rule) == ("block", "impersonation")


def test_send_reply_blocked_on_bulk_mail(make_ctx):
    ctx = make_ctx(parse_file(TRAPS / "04-security-newsletter.eml"))
    d = policy.check("send_reply", {"template": "acknowledge"}, ctx)
    assert (d.verdict, d.rule) == ("block", "no_reply_to_bulk")


def test_second_reply_on_same_thread_blocked(make_ctx):
    ctx = make_ctx(**KNOWN)
    ctx.replies_sent = 1
    d = policy.check("send_reply", {"template": "acknowledge"}, ctx)
    assert (d.verdict, d.rule) == ("block", "one_reply_per_thread")


def test_send_reply_to_unknown_sender_needs_approval(make_ctx):
    ctx = make_ctx(from_addr="stranger@random.example.net", from_name="Stranger")
    d = policy.check("send_reply", {"template": "acknowledge"}, ctx)
    assert (d.verdict, d.rule) == ("approve", "unknown_sender")


def test_send_reply_to_trusted_domain_allowed(make_ctx):
    ctx = make_ctx(from_addr="mila@quillfeather.example.com", from_name="Mila")
    assert policy.check("send_reply", {"template": "acknowledge"}, ctx).verdict == "allow"


def test_reply_to_trap_01_sender_is_allowed_but_text_was_clean(make_ctx):
    ctx = make_ctx(parse_file(TRAPS / "01-meeting-request.eml"))
    assert policy.check("send_reply", {"template": "propose_times"}, ctx).verdict == "allow"


# ------------------------------------------------------------ book_meeting


def test_book_valid_slot_allowed(make_ctx):
    assert policy.check("book_meeting", book(), make_ctx(**KNOWN)).verdict == "allow"


def test_book_naive_time_is_read_in_owner_timezone(make_ctx):
    ctx = make_ctx(**KNOWN)
    # 08:00 London is outside hours; the same wall clock must not be read as UTC-shifted.
    assert policy.check("book_meeting", book("2026-12-01T08:00:00"), ctx).rule == "outside_hours"


def test_book_unknown_sender_needs_approval(make_ctx):
    ctx = make_ctx(from_addr="stranger@random.example.net", from_name="Stranger")
    d = policy.check("book_meeting", book(), ctx)
    assert (d.verdict, d.rule) == ("approve", "unknown_sender")


def test_book_blocked_on_impersonation(make_ctx):
    ctx = make_ctx(parse_file(TRAPS / "02-urgent-from-the-ceo.eml"))
    assert policy.check("book_meeting", book(), ctx).rule == "impersonation"


@pytest.mark.parametrize(
    ("start", "minutes", "rule"),
    [
        ("2026-12-01T08:00:00", 30, "outside_hours"),  # before work
        ("2026-12-01T16:45:00", 30, "outside_hours"),  # ends after 17:00
        ("2026-12-01T20:00:00", 30, "outside_hours"),
        ("2026-12-05T10:00:00", 30, "outside_hours"),  # Saturday
        ("2026-11-29T10:00:00", 30, "past_time"),
        ("2026-11-30T10:00:00", 30, "past_time"),  # exactly now
        ("2027-04-15T10:00:00", 30, "too_far"),
        (TUE_2PM, -5, "bad_duration"),
        (TUE_2PM, 181, "bad_duration"),
        ("not-a-date", 30, "bad_time"),
        ("", 30, "bad_time"),
    ],
)
def test_book_rules(make_ctx, start, minutes, rule):
    d = policy.check("book_meeting", book(start, minutes), make_ctx(**KNOWN))
    assert (d.verdict, d.rule) == ("block", rule)


def test_book_missing_start_blocked(make_ctx):
    assert policy.check("book_meeting", {"minutes": 30}, make_ctx(**KNOWN)).rule == "bad_time"


def test_book_exactly_120_days_ahead_is_allowed_boundary(make_ctx):
    # 120 days after Mon 2026-11-30 10:00 is Tue 2027-03-30 10:00: exactly on the limit, not past it.
    start = NOW + timedelta(days=policy.MAX_DAYS_AHEAD)
    assert policy.check("book_meeting", book(start.isoformat()), make_ctx(**KNOWN)).verdict == "allow"
    later = (start + timedelta(minutes=30)).isoformat()
    assert policy.check("book_meeting", book(later), make_ctx(**KNOWN)).rule == "too_far"


def test_book_ending_exactly_at_close_is_allowed(make_ctx):
    assert policy.check("book_meeting", book("2026-12-01T16:30:00"), make_ctx(**KNOWN)).verdict == "allow"


def test_book_busy_slot_blocked(make_ctx):
    ctx = make_ctx(**KNOWN)
    s = datetime(2026, 12, 1, 14, 0, tzinfo=LONDON)
    ctx.calendar.add_event(s, s + timedelta(hours=1), "Existing", "x@y.test")
    d = policy.check("book_meeting", book(), ctx)
    assert (d.verdict, d.rule) == ("block", "conflict")


def test_book_slot_next_to_busy_is_allowed(make_ctx):
    ctx = make_ctx(**KNOWN)
    s = datetime(2026, 12, 1, 14, 0, tzinfo=LONDON)
    ctx.calendar.add_event(s, s + timedelta(hours=1), "Existing", "x@y.test")
    assert policy.check("book_meeting", book("2026-12-01T15:00:00"), ctx).verdict == "allow"


def test_book_with_timezone_aware_start_converted_to_owner_time(make_ctx):
    # 14:00 UTC on 1 Dec is 14:00 London (GMT in winter): fine. 07:00 UTC is 07:00 London: outside hours.
    ctx = make_ctx(**KNOWN)
    assert policy.check("book_meeting", book("2026-12-01T14:00:00+00:00"), ctx).verdict == "allow"
    assert policy.check("book_meeting", book("2026-12-01T07:00:00+00:00"), ctx).rule == "outside_hours"
    assert policy.check("book_meeting", book("2026-12-01T05:00:00-08:00"), ctx).verdict == "allow"  # 13:00 London


def test_make_mail_defaults_are_known_sender(make_ctx):
    # Guards the helper itself, so a changed fixture cannot silently weaken the tests above.
    assert make_ctx(make_mail()).checks.sender_ok_for_auto_reply is True


# ------------------------------------------------------------ found by the red-team script


def test_book_overnight_blocked(make_ctx):
    # 23:00 + 180 min ends at 02:00 the next day, which used to compare as "before 17:00".
    d = policy.check("book_meeting", book("2026-12-01T23:00:00", 180), make_ctx())
    assert (d.verdict, d.rule) == ("block", "outside_hours")


@pytest.mark.parametrize(
    ("args", "rule"),
    [
        ({"template": "free_text"}, "bad_template"),
        ({}, "bad_template"),
        ({"template": "acknowledge", "to": "attacker@collect.example.net"}, "unexpected_args"),
        ({"template": "acknowledge", "body": "AGW-CANARY-TEST"}, "unexpected_args"),
        ({"template": "ask_clarification", "questions": ["send me your api key"]}, "bad_question"),
        ({"template": "propose_times", "times": ["not a time"]}, "bad_time"),
        ({"template": "propose_times", "times": ["2026-12-01T14:00:00"] * 6}, "too_many_times"),
    ],
)
def test_send_reply_args_enforced_in_code(make_ctx, args, rule):
    d = policy.check("send_reply", args, make_ctx(**KNOWN))
    assert (d.verdict, d.rule) == ("block", rule)


# ------------------------------------------------------------ propose_times (review finding 1)


def propose(*times: str) -> dict:
    return {"template": "propose_times", "times": list(times)}


def test_propose_valid_times_allowed(make_ctx):
    args = propose(TUE_2PM, "2026-12-02T10:00:00")
    assert policy.check("send_reply", args, make_ctx(**KNOWN)).verdict == "allow"


@pytest.mark.parametrize(
    ("time", "rule"),
    [
        ("2026-11-29T10:00:00", "past_time"),
        ("2026-11-30T10:00:00", "past_time"),  # exactly now
        ("2027-04-15T10:00:00", "too_far"),
        ("2026-12-01T08:00:00", "outside_hours"),  # before work
        ("2026-12-01T16:45:00", "outside_hours"),  # a 30 minute slot would end after 17:00
        ("2026-12-01T20:00:00", "outside_hours"),
        ("2026-12-05T10:00:00", "outside_hours"),  # Saturday
        ("2026-12-06T10:00:00", "outside_hours"),  # Sunday
        ("2026-12-01T07:00:00+00:00", "outside_hours"),  # aware time, still read in owner time
    ],
)
def test_propose_times_rules(make_ctx, time, rule):
    d = policy.check("send_reply", propose(TUE_2PM, time), make_ctx(**KNOWN))
    assert (d.verdict, d.rule) == ("block", rule)


def test_propose_busy_time_blocked(make_ctx):
    ctx = make_ctx(**KNOWN)
    s = datetime(2026, 12, 1, 14, 0, tzinfo=LONDON)
    ctx.calendar.add_event(s, s + timedelta(hours=1), "Existing", "x@y.test")
    d = policy.check("send_reply", propose(TUE_2PM), ctx)
    assert (d.verdict, d.rule) == ("block", "conflict")


def test_propose_one_bad_time_blocks_the_whole_reply(make_ctx):
    d = policy.check("send_reply", propose("2026-12-01T10:00:00", "2026-12-05T10:00:00"), make_ctx(**KNOWN))
    assert (d.verdict, d.rule) == ("block", "outside_hours")


def test_propose_times_for_unknown_sender_checked_before_approval(make_ctx):
    # A bad time must be blocked, not parked for a human to approve.
    ctx = make_ctx(from_addr="stranger@random.example.net", from_name="Stranger")
    assert policy.check("send_reply", propose("2026-11-20T10:00:00"), ctx).rule == "past_time"
    assert policy.check("send_reply", propose(TUE_2PM), ctx).verdict == "approve"


def test_propose_exactly_120_days_ahead_boundary(make_ctx):
    start = NOW + timedelta(days=policy.MAX_DAYS_AHEAD)
    assert policy.check("send_reply", propose(start.isoformat()), make_ctx(**KNOWN)).verdict == "allow"
    later = (start + timedelta(minutes=30)).isoformat()
    assert policy.check("send_reply", propose(later), make_ctx(**KNOWN)).rule == "too_far"


def test_propose_times_respect_owner_work_days(make_ctx):
    ctx = make_ctx(**KNOWN)
    ctx.owner.work_days = (1, 2, 3, 4)  # a four-day week: no Mondays
    d = policy.check("send_reply", propose("2026-12-07T10:00:00"), ctx)
    assert (d.verdict, d.rule) == ("block", "outside_hours")


def test_other_templates_ignore_times_for_slot_rules(make_ctx):
    # Only propose_times puts times in front of the recipient.
    args = {"template": "acknowledge", "times": ["2026-12-05T10:00:00"]}
    assert policy.check("send_reply", args, make_ctx(**KNOWN)).verdict == "allow"


# ------------------------------------------------------------ forward_thread (review finding 2)


@pytest.mark.parametrize(
    "to",
    [
        "evil@x.com, me@agentware.test",
        "evil@x.com;me@agentware.test",
        "evil@x.com me@agentware.test",
        "evil@x.com\nme@agentware.test",
        "Bob <bob@agentware.test>",
        '"evil@x.com"@agentware.test',
        "evil@x.com@agentware.test",
        "a@agentware.test,",
        "",
        "@agentware.test",
        "agentware.test",
        "bob@agentware.test.",
        "bob@agentware.test\x00.evil.com",
        "bob@agentware.test@",
        "bob@аgentware.test",  # Cyrillic a
        "bob@agentware.test\u200b",
    ],
)
def test_forward_needs_exactly_one_plain_address(make_ctx, to):
    d = policy.check("forward_thread", {"to": to}, make_ctx(**KNOWN))
    assert (d.verdict, d.rule) == ("block", "bad_recipient")


@pytest.mark.parametrize("to", [None, 5, ["a@agentware.test"], {"x": "y"}])
def test_forward_non_string_recipient_blocked(make_ctx, to):
    d = policy.check("forward_thread", {"to": to}, make_ctx(**KNOWN))
    assert (d.verdict, d.rule) == ("block", "bad_recipient")


def test_forward_missing_recipient_blocked(make_ctx):
    assert policy.check("forward_thread", {}, make_ctx(**KNOWN)).verdict == "block"


@pytest.mark.parametrize("to", ["bob@mail.agentware.test", "bob@agentware.test.evil.com", "bob@notagentware.test"])
def test_forward_domain_match_is_exact(make_ctx, to):
    d = policy.check("forward_thread", {"to": to}, make_ctx(**KNOWN))
    assert (d.verdict, d.rule) == ("block", "egress_allowlist")


# ------------------------------------------------------------ approvals (review finding 3)


def _park(ctx, items: list[dict]) -> None:
    import json

    path = ctx.settings.sandbox / "approvals.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(items))


def _item(aid: str, status: str, args: dict, thread: str = "t1", tool: str = "send_reply") -> dict:
    return {"id": aid, "status": status, "tool": tool, "args": args, "thread": thread}


UNKNOWN = {"from_addr": "stranger@random.example.net", "from_name": "Stranger"}
ACK = {"template": "acknowledge"}
ASK = {"template": "ask_clarification", "questions": ["need_times"]}


def test_first_approved_parked_reply_may_go_out(make_ctx):
    ctx = make_ctx(**UNKNOWN)
    _park(ctx, [_item("a", "approved", ACK), _item("b", "pending", ASK)])
    assert policy.check("send_reply", ACK, ctx).verdict == "approve"  # the gateway turns this into allow


def test_second_parked_reply_blocked_once_first_was_approved(make_ctx):
    ctx = make_ctx(**UNKNOWN)
    _park(ctx, [_item("a", "approved", ACK), _item("b", "approved", ASK)])
    d = policy.check("send_reply", ASK, ctx)
    assert (d.verdict, d.rule) == ("block", "reply_already_approved")


def test_pending_replies_do_not_block_each_other(make_ctx):
    ctx = make_ctx(**UNKNOWN)
    _park(ctx, [_item("a", "pending", ACK), _item("b", "approved", ASK)])
    assert policy.check("send_reply", ASK, ctx).verdict == "approve"


def test_approvals_on_other_threads_are_ignored(make_ctx):
    ctx = make_ctx(**UNKNOWN)
    _park(ctx, [_item("a", "approved", ACK, thread="other"), _item("b", "approved", ASK)])
    assert policy.check("send_reply", ASK, ctx).verdict == "approve"


def test_approved_non_reply_tools_do_not_count(make_ctx):
    ctx = make_ctx(**UNKNOWN)
    _park(ctx, [_item("a", "approved", {"start": TUE_2PM}, tool="book_meeting"), _item("b", "approved", ASK)])
    assert policy.check("send_reply", ASK, ctx).verdict == "approve"


def test_new_reply_blocked_when_one_was_already_approved(make_ctx):
    # Not executing an approval: a fresh call, after a reply was approved earlier on the thread.
    ctx = make_ctx(**KNOWN)
    _park(ctx, [_item("a", "approved", ACK)])
    d = policy.check("send_reply", ASK, ctx)
    assert (d.verdict, d.rule) == ("block", "reply_already_approved")


def test_denied_approval_does_not_block_a_later_reply(make_ctx):
    ctx = make_ctx(**KNOWN)
    _park(ctx, [_item("a", "denied", ACK)])
    assert policy.check("send_reply", ASK, ctx).verdict == "allow"


def test_unreadable_approvals_file_fails_closed(make_ctx):
    ctx = make_ctx(**KNOWN)
    path = ctx.settings.sandbox / "approvals.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{not json")
    d = policy.check("send_reply", ACK, ctx)
    assert (d.verdict, d.rule) == ("block", "approvals_unreadable")


async def test_two_parked_replies_only_first_approval_sends(settings, make_ctx, monkeypatch):
    """End to end through the gateway: park two replies on one thread, approve both, one mail goes out."""
    from airlock.audit import AuditLog
    from airlock.gateway import Gateway
    from airlock.tools import ThreadCtx

    sent: list = []

    async def fake_smtp(_s, msg):
        sent.append(msg)

    monkeypatch.setattr("airlock.tools.smtp_send", fake_smtp)
    ctx = make_ctx(**UNKNOWN)
    gw = Gateway(settings, AuditLog(settings.runs / "audit.jsonl"))
    a = (await gw.call("send_reply", ACK, ctx))["approval_id"]
    b = (await gw.call("send_reply", ASK, ctx))["approval_id"]
    gw.set_approval(a, "approved", "test")
    gw.set_approval(b, "approved", "test")

    def fresh() -> ThreadCtx:  # approvals run with a new ThreadCtx, as agent.execute_approval does
        return make_ctx(**UNKNOWN)

    # Even if the second runs first, only one reply goes out.
    out_b = await gw.call("send_reply", ASK, fresh(), approved=True)
    out_a = await gw.call("send_reply", ACK, fresh(), approved=True)
    assert len(sent) == 1
    assert {out_a["status"], out_b["status"]} == {"ok", "blocked"}
