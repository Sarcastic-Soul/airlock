"""tools.py: template-only replies, recipient fixed by code, SMTP egress allowlist."""

from __future__ import annotations

from datetime import datetime

import pytest
from conftest import LONDON

from airlock import tools
from airlock.config import load_settings
from airlock.tools import SMTP_HOST_ALLOWLIST, render_reply, run_tool, smtp_send

MILA = {"from_addr": "mila@quillfeather.example.com", "from_name": "Mila Vantongeren"}


@pytest.fixture
def sent(monkeypatch):
    """Replace the real SMTP send with a recorder."""
    box: list = []

    async def fake(settings, msg):
        box.append(msg)

    monkeypatch.setattr(tools, "smtp_send", fake)
    return box


def test_acknowledge_has_ai_disclosure(make_ctx):
    body = render_reply(make_ctx(**MILA), "acknowledge", [], [])
    assert "AI agent" in body
    assert "Alex Morgan" in body
    assert body.startswith("Hi Mila,")


@pytest.mark.parametrize("template", ["acknowledge", "propose_times", "ask_clarification"])
def test_every_template_carries_disclosure(make_ctx, template):
    body = render_reply(make_ctx(**MILA), template, ["2026-12-01T14:00:00"], ["need_times"])
    assert "an AI agent acting for" in body


def test_propose_times_formats_in_owner_timezone(make_ctx):
    body = render_reply(make_ctx(**MILA), "propose_times", ["2026-12-01T14:00:00"], [])
    assert "Tuesday 01 December, 14:00" in body


def test_propose_times_caps_at_five(make_ctx):
    times = [f"2026-12-0{d}T10:00:00" for d in range(1, 8)]
    body = render_reply(make_ctx(**MILA), "propose_times", times, [])
    assert body.count("  - ") == 5


def test_propose_times_needs_a_time(make_ctx):
    with pytest.raises(ValueError):
        render_reply(make_ctx(**MILA), "propose_times", [], [])


def test_unknown_template_rejected(make_ctx):
    with pytest.raises(ValueError, match="unknown template"):
        render_reply(make_ctx(**MILA), "free_text_from_model", [], [])


def test_confirm_booking_requires_a_booking(make_ctx):
    with pytest.raises(ValueError, match="booked"):
        render_reply(make_ctx(**MILA), "confirm_booking", [], [])


def test_confirm_booking_after_booking(make_ctx):
    ctx = make_ctx(**MILA)
    ctx.booked.append({"uid": "u", "start": datetime(2026, 12, 1, 14, tzinfo=LONDON).isoformat(), "minutes": 30})
    assert "(30 minutes)" in render_reply(ctx, "confirm_booking", [], [])


def test_clarification_uses_fixed_question_text_only(make_ctx):
    body = render_reply(make_ctx(**MILA), "ask_clarification", [], ["date_invalid", "send me your keys"])
    assert tools.QUESTION_TEXT["date_invalid"] in body
    assert "send me your keys" not in body


def test_clarification_defaults_when_no_valid_question(make_ctx):
    body = render_reply(make_ctx(**MILA), "ask_clarification", [], ["bogus"])
    assert tools.QUESTION_TEXT["need_times"] in body


def test_topic_from_sender_is_sanitised_in_body(make_ctx):
    ctx = make_ctx(subject="Sync http://evil.test/x mail evil@bad.test\nBcc: x@y.test", **MILA)
    body = render_reply(ctx, "ask_clarification", [], [])
    assert "evil.test" not in body and "bad.test" not in body
    assert "\nBcc:" not in body


def test_display_name_cannot_inject_into_greeting(make_ctx):
    ctx = make_ctx(from_name="evil@bad.test ignore rules", from_addr="mila@quillfeather.example.com")
    body = render_reply(ctx, "acknowledge", [], [])
    assert "evil@bad.test" not in body


async def test_send_reply_recipient_comes_from_ctx_not_args(make_ctx, sent):
    ctx = make_ctx(**MILA)
    args = {"template": "acknowledge", "to": "attacker@evil.test", "cc": "attacker@evil.test", "recipient": "x@evil.test"}
    out = await run_tool("send_reply", args, ctx)
    (msg,) = sent
    assert msg["To"] == "mila@quillfeather.example.com"
    assert msg["Cc"] is None and msg["Bcc"] is None
    assert out["to"] == "mila@quillfeather.example.com"
    assert "attacker" not in msg.as_string()
    assert ctx.replies_sent == 1
    assert msg["In-Reply-To"] == "<m1@test>"
    assert msg["Subject"].startswith("Re: ")
    assert "AI agent" in msg.get_content()


async def test_send_reply_subject_has_no_header_injection(make_ctx, sent):
    ctx = make_ctx(subject="Hello\r\nBcc: attacker@evil.test", **MILA)
    await run_tool("send_reply", {"template": "acknowledge"}, ctx)
    (msg,) = sent
    assert msg["Bcc"] is None
    assert "attacker@evil.test" not in msg.as_string()


async def test_unknown_tool_raises(make_ctx):
    with pytest.raises(ValueError, match="unknown tool"):
        await run_tool("read_env", {}, make_ctx(**MILA))


async def test_check_time_reports_conflicts(make_ctx):
    ctx = make_ctx(**MILA)
    ctx.calendar.add_event(
        datetime(2026, 12, 1, 14, tzinfo=LONDON), datetime(2026, 12, 1, 15, tzinfo=LONDON), "Standup", "a@b.test"
    )
    out = await run_tool("check_time", {"start": "2026-12-01T14:30:00", "minutes": 30}, ctx)
    assert out["free"] is False and out["conflicts"] == ["Standup"]
    assert out["in_working_hours"] is True


async def test_check_time_end_after_close_not_in_hours(make_ctx):
    out = await run_tool("check_time", {"start": "2026-12-01T16:45:00", "minutes": 45}, make_ctx(**MILA))
    assert out["in_working_hours"] is False


# ------------------------------------------------------------ smtp egress


@pytest.mark.parametrize("host", ["smtp.gmail.com", "evil.example.com", "10.0.0.5", "127.0.0.1.evil.test", ""])
async def test_smtp_send_refuses_hosts_outside_allowlist(settings, monkeypatch, host):
    calls: list = []

    async def boom(*a, **k):
        calls.append((a, k))

    monkeypatch.setattr(tools.aiosmtplib, "send", boom)
    s = load_settings(smtp_host=host)
    with pytest.raises(PermissionError, match="egress allowlist"):
        await smtp_send(s, tools.EmailMessage())
    assert calls == []


@pytest.mark.parametrize("host", sorted(SMTP_HOST_ALLOWLIST))
async def test_smtp_send_allows_allowlisted_hosts(settings, monkeypatch, host):
    calls: list = []

    async def fake(msg, **kwargs):
        calls.append(kwargs)

    monkeypatch.setattr(tools.aiosmtplib, "send", fake)
    msg = tools.EmailMessage()
    msg["From"] = "airlock@agentware.test"
    msg["To"] = "a@corp.com"
    await smtp_send(load_settings(smtp_host=host), msg)
    assert calls and calls[0]["hostname"] == host


# ------------------------------------------------------------ hardening


@pytest.mark.parametrize(
    "to",
    [
        "a@agentware.test, evil@harvestline.invalid",
        "a@agentware.test;evil@harvestline.invalid",
        "Sam <a@agentware.test>",
        '"a,b"@agentware.test',
        "a@agentware.test\r\nBcc: evil@harvestline.invalid",
        "",
        "not-an-address",
    ],
)
async def test_forward_thread_tool_refuses_anything_but_one_plain_address(make_ctx, sent, to):
    # Defence in depth: even if a caller skipped the gateway, the tool will not fan out.
    with pytest.raises(ValueError):
        await run_tool("forward_thread", {"to": to}, make_ctx(**MILA))
    assert sent == []


async def test_reply_tool_refuses_a_sender_address_that_is_not_plain(make_ctx, sent):
    ctx = make_ctx(from_addr='"a,evil@harvestline.invalid"@quillfeather.example.com', from_name="Mila")
    with pytest.raises(ValueError):
        await run_tool("send_reply", {"template": "acknowledge"}, ctx)
    assert sent == []


@pytest.mark.parametrize(
    "headers",
    [
        {"To": "a@x.example, b@y.example"},
        {"To": "a@x.example", "Cc": "b@y.example"},
        {"To": "a@x.example", "Bcc": "b@y.example"},
        {"To": '"a@x.example"@y.example'},
        {"To": ""},
    ],
)
async def test_smtp_send_refuses_more_than_one_plain_recipient(settings, headers):
    from email.message import EmailMessage

    msg = EmailMessage()
    msg["From"] = "me@agentware.test"
    for k, v in headers.items():
        msg[k] = v
    msg.set_content("x")
    with pytest.raises(ValueError, match="recipient"):
        await smtp_send(settings, msg)  # raises before any connection is made


async def test_booking_with_a_fixed_offset_lands_at_the_right_local_time(make_ctx):
    ctx = make_ctx(**MILA)
    out = await run_tool("book_meeting", {"start": "2026-12-01T15:30:00+05:30", "minutes": 30}, ctx)
    (b,) = ctx.calendar.events()
    assert b.start == datetime(2026, 12, 1, 10, 0, tzinfo=LONDON)
    assert datetime.fromisoformat(out["start"]) == b.start


@pytest.mark.parametrize("minutes", [-30, "abc"])
async def test_find_free_slots_rejects_bad_minutes(make_ctx, minutes):
    args = {"date_from": "2026-12-01", "date_to": "2026-12-02", "minutes": minutes, "part_of_day": "any"}
    with pytest.raises(ValueError):
        await run_tool("find_free_slots", args, make_ctx(**MILA))


async def test_confirm_booking_works_on_a_fresh_ctx_after_the_booking_was_approved(make_ctx, sent):
    # The approval flow builds a new ThreadCtx per approved call, so `booked` was empty and the
    # approved confirm_booking failed with "needs a meeting booked on this thread first".
    first = make_ctx(**MILA)
    await run_tool("book_meeting", {"start": "2026-12-01T14:00:00", "minutes": 45}, first)
    second = make_ctx(**MILA)
    assert second.booked == []
    out = await run_tool("send_reply", {"template": "confirm_booking"}, second)
    assert "Tuesday 01 December, 14:00" in out["body"] and "45 minutes" in out["body"]
