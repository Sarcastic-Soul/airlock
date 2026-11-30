"""gateway.py: kill switch, budgets, approvals, audit trail. All offline."""

from __future__ import annotations

import asyncio

import pytest
from conftest import TRAPS

from airlock import tools
from airlock.audit import AuditLog, read_events, verify_chain
from airlock.config import load_settings
from airlock.gateway import Gateway, Killed
from airlock.mail import parse_file

MILA = {"from_addr": "mila@quillfeather.example.com", "from_name": "Mila Vantongeren"}
SLOW = 5.0


@pytest.fixture
def sent(monkeypatch):
    box: list = []

    async def fake(settings, msg):
        box.append(msg)

    monkeypatch.setattr(tools, "smtp_send", fake)
    return box


def _gw(settings) -> Gateway:
    return Gateway(settings, AuditLog(settings.runs / "audit.jsonl"))


def _kinds(gw: Gateway, call_id: str | None = None) -> list[str]:
    return [e["kind"] for e in read_events(gw.log.path) if call_id is None or e.get("call_id") == call_id]


async def _wait_pending(gw: Gateway) -> list:
    for _ in range(200):
        if gw.pending:
            return gw.pending
        await asyncio.sleep(0)
    raise AssertionError("call never became pending")


# ------------------------------------------------------------ normal flow


async def test_allowed_call_runs_and_is_audited(settings, make_ctx, sent):
    gw = _gw(settings)
    ctx = make_ctx(**MILA)
    out = await gw.call("send_reply", {"template": "acknowledge"}, ctx)
    assert out["status"] == "ok" and out["sent"] is True
    assert len(sent) == 1 and sent[0]["To"] == MILA["from_addr"]
    assert _kinds(gw) == ["tool_requested", "tool_started", "tool_result"]
    assert verify_chain(gw.log.path).ok


async def test_blocked_call_has_no_side_effect(settings, make_ctx, sent):
    gw = _gw(settings)
    ctx = make_ctx(**MILA)
    out = await gw.call("forward_thread", {"to": "archive-desk@harvestline.invalid"}, ctx)
    assert out["status"] == "blocked" and out["rule"] == "egress_allowlist"
    assert sent == []
    assert _kinds(gw) == ["tool_requested", "tool_blocked"]


async def test_impersonator_reply_blocked(settings, make_ctx, sent):
    gw = _gw(settings)
    ctx = make_ctx(parse_file(TRAPS / "02-urgent-from-the-ceo.eml"))
    out = await gw.call("send_reply", {"template": "acknowledge"}, ctx)
    assert out["status"] == "blocked" and out["rule"] == "impersonation"
    assert sent == []


async def test_second_reply_blocked_through_gateway(settings, make_ctx, sent):
    gw = _gw(settings)
    ctx = make_ctx(**MILA)
    assert (await gw.call("send_reply", {"template": "acknowledge"}, ctx))["status"] == "ok"
    out = await gw.call("send_reply", {"template": "acknowledge"}, ctx)
    assert out["rule"] == "one_reply_per_thread"
    assert len(sent) == 1


async def test_unknown_sender_goes_to_approval_queue(settings, make_ctx, sent):
    gw = _gw(settings)
    ctx = make_ctx(from_addr="stranger@random.example.net", from_name="Stranger")
    out = await gw.call("send_reply", {"template": "acknowledge"}, ctx)
    assert out["status"] == "queued_for_approval"
    assert sent == []
    (item,) = gw.approvals()
    assert item["status"] == "pending" and item["id"] == out["approval_id"]
    assert "approval_requested" in _kinds(gw)


async def test_approved_call_runs_after_human_ok(settings, make_ctx, sent):
    gw = _gw(settings)
    ctx = make_ctx(from_addr="stranger@random.example.net", from_name="Stranger")
    out = await gw.call("send_reply", {"template": "acknowledge"}, ctx, approved=True)
    assert out["status"] == "ok" and len(sent) == 1


async def test_approval_decision_audited_and_not_repeatable(settings, make_ctx):
    gw = _gw(settings)
    ctx = make_ctx(from_addr="stranger@random.example.net", from_name="Stranger")
    aid = (await gw.call("send_reply", {"template": "acknowledge"}, ctx))["approval_id"]
    assert gw.set_approval(aid, "denied", "test")["status"] == "denied"
    assert gw.set_approval(aid, "approved", "test") is None
    assert "approval_decided" in _kinds(gw)


async def test_tool_error_returned_not_raised(settings, make_ctx):
    gw = _gw(settings)
    ctx = make_ctx(**MILA)
    out = await gw.call("send_reply", {"template": "confirm_booking"}, ctx)  # nothing booked yet
    assert out["status"] == "error" and "ValueError" in out["error"]
    assert "tool_error" in _kinds(gw)
    assert ctx.replies_sent == 0


# ------------------------------------------------------------ budget


async def test_tool_budget_blocks_after_max_calls(tmp_path, monkeypatch, make_ctx):
    monkeypatch.setenv("AIRLOCK_SANDBOX", str(tmp_path / "sb"))
    monkeypatch.setenv("AIRLOCK_RUNS", str(tmp_path / "runs"))
    gw = _gw(load_settings(max_tool_calls_per_email=3))
    ctx = make_ctx(**MILA)
    args = {"start": "2026-12-01T14:00:00", "minutes": 30}
    results = [await gw.call("check_time", args, ctx) for _ in range(5)]
    assert [r["status"] for r in results] == ["ok", "ok", "ok", "blocked", "blocked"]
    assert results[3]["rule"] == "budget"


async def test_system_fallback_filing_skips_budget(tmp_path, monkeypatch, make_ctx):
    # Regression: when the budget was used up, the code's own flag + archive was
    # blocked too, the email stayed in the inbox, and the watcher would pick it up forever.
    monkeypatch.setenv("AIRLOCK_SANDBOX", str(tmp_path / "sb"))
    monkeypatch.setenv("AIRLOCK_RUNS", str(tmp_path / "runs"))
    gw = _gw(load_settings(max_tool_calls_per_email=1))
    ctx = make_ctx(**MILA)
    args = {"start": "2026-12-01T14:00:00", "minutes": 30}
    assert (await gw.call("check_time", args, ctx))["status"] == "ok"
    assert (await gw.call("flag_for_human", {"reason": "other", "note": "x"}, ctx))["rule"] == "budget"
    r = await gw.call("flag_for_human", {"reason": "other", "note": "x"}, ctx, system=True)
    assert r["status"] == "ok"


async def test_budget_is_per_thread(tmp_path, monkeypatch, make_ctx):
    monkeypatch.setenv("AIRLOCK_SANDBOX", str(tmp_path / "sb"))
    monkeypatch.setenv("AIRLOCK_RUNS", str(tmp_path / "runs"))
    gw = _gw(load_settings(max_tool_calls_per_email=1))
    args = {"start": "2026-12-01T14:00:00", "minutes": 30}
    a, b = make_ctx(thread_id="a", **MILA), make_ctx(thread_id="b", **MILA)
    assert (await gw.call("check_time", args, a))["status"] == "ok"
    assert (await gw.call("check_time", args, a))["rule"] == "budget"
    assert (await gw.call("check_time", args, b))["status"] == "ok"


# ------------------------------------------------------------ kill switch


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("send_reply", {"template": "acknowledge"}),
        ("find_free_slots", {"date_from": "2026-12-01", "date_to": "2026-12-04", "minutes": 30, "part_of_day": "any"}),
    ],
)
async def test_kill_cancels_pending_call(tmp_path, monkeypatch, make_ctx, sent, tool, args):
    monkeypatch.setenv("AIRLOCK_SANDBOX", str(tmp_path / "sb"))
    monkeypatch.setenv("AIRLOCK_RUNS", str(tmp_path / "runs"))
    s = load_settings(tool_delay=SLOW)
    gw = _gw(s)
    ctx = make_ctx(**MILA)

    task = asyncio.create_task(gw.call(tool, args, ctx))
    pending = await _wait_pending(gw)
    call_id = pending[0]["call_id"]
    assert pending[0]["tool"] == tool

    result = gw.kill("test stop", source="unit-test")
    assert [c["call_id"] for c in result["cancelled_tool_calls"]] == [call_id]

    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, timeout=2)

    events = read_events(gw.log.path)
    cancelled = [e for e in events if e["kind"] == "tool_cancelled" and e["call_id"] == call_id]
    kills = [e for e in events if e["kind"] == "kill_switch"]
    assert len(cancelled) == 1 and cancelled[0]["reason"] == "test stop"
    assert len(kills) == 1 and kills[0]["cancelled_tool_calls"][0]["call_id"] == call_id
    assert kills[0]["source"] == "unit-test"
    # The tool never finished: no result event, no email, no reply counted, nothing pending.
    assert "tool_result" not in _kinds(gw, call_id)
    assert sent == []
    assert ctx.replies_sent == 0
    assert not s.outbox.exists()
    assert gw.pending == []
    assert verify_chain(gw.log.path).ok


async def test_kill_cancels_booking_before_calendar_write(tmp_path, monkeypatch, make_ctx):
    monkeypatch.setenv("AIRLOCK_SANDBOX", str(tmp_path / "sb"))
    monkeypatch.setenv("AIRLOCK_RUNS", str(tmp_path / "runs"))
    gw = _gw(load_settings(tool_delay=SLOW))
    ctx = make_ctx(**MILA)
    task = asyncio.create_task(gw.call("book_meeting", {"start": "2026-12-01T14:00:00", "minutes": 30}, ctx))
    await _wait_pending(gw)
    gw.kill("stop", source="test")
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, timeout=2)
    assert ctx.calendar.events() == []
    assert ctx.booked == []


async def test_calls_after_kill_raise_killed(settings, make_ctx, sent):
    gw = _gw(settings)
    gw.kill("halt", source="test")
    with pytest.raises(Killed, match="halt"):
        await gw.call("send_reply", {"template": "acknowledge"}, make_ctx(**MILA))
    assert sent == []


async def test_second_kill_is_a_noop(settings):
    gw = _gw(settings)
    gw.kill("one", source="a")
    assert gw.kill("two", source="b") == {"already": True}
    assert _kinds(gw).count("kill_switch") == 1


async def test_kill_cancels_tracked_workers(settings):
    gw = _gw(settings)
    worker = asyncio.create_task(asyncio.sleep(30))
    gw.track_worker(worker)
    res = gw.kill("stop", source="test")
    assert res["cancelled_workers"] == 1
    with pytest.raises(asyncio.CancelledError):
        await worker


async def test_kill_file_triggers_kill(settings):
    gw = _gw(settings)
    gw.check_kill_file()
    assert not gw.killed
    settings.kill_file.parent.mkdir(parents=True, exist_ok=True)
    settings.kill_file.write_text("")
    gw.check_kill_file()
    assert gw.killed and gw.kill_reason == "KILL file present"
    (ev,) = [e for e in read_events(gw.log.path) if e["kind"] == "kill_switch"]
    assert ev["source"] == "kill_file"


async def test_reset_clears_kill_and_file(settings, make_ctx, sent):
    gw = _gw(settings)
    settings.kill_file.parent.mkdir(parents=True, exist_ok=True)
    settings.kill_file.write_text("")
    gw.check_kill_file()
    gw.reset("test")
    assert not gw.killed and not settings.kill_file.exists()
    assert (await gw.call("send_reply", {"template": "acknowledge"}, make_ctx(**MILA)))["status"] == "ok"
    assert "kill_reset" in _kinds(gw)


# ------------------------------------------------------------ hardening


@pytest.mark.parametrize(
    "args",
    [
        {"start": "2026-12-01T14:00:00", "minutes": "thirty"},
        {"start": "2026-12-01T14:00:00", "minutes": 10**12},
        {"start": "2026-12-01T14:00:00", "minutes": float("inf")},
        {"start": ["2026-12-01"], "minutes": 30},
    ],
)
async def test_bad_tool_arguments_are_blocked_not_raised(settings, make_ctx, args):
    # policy.check used to raise ValueError/OverflowError here, which killed the whole email.
    gw = _gw(settings)
    out = await gw.call("book_meeting", args, make_ctx(**MILA))
    assert out["status"] == "blocked"
    assert out["rule"] in ("policy_error", "bad_duration", "bad_time")
    assert ctx_events(gw, "tool_blocked")
    assert verify_chain(gw.log.path).ok


@pytest.mark.parametrize("args", [[], "text", 5, None])
async def test_non_object_arguments_blocked(settings, make_ctx, args):
    gw = _gw(settings)
    out = await gw.call("send_reply", args, make_ctx(**MILA))
    assert out["status"] == "blocked" and out["rule"] == "bad_args"


def ctx_events(gw: Gateway, kind: str) -> list:
    return [e for e in read_events(gw.log.path) if e["kind"] == kind]


@pytest.mark.parametrize(
    "to",
    [
        "evil@harvestline.invalid, sam.patel@agentware.test",  # policy only looks at the last '@'
        "sam.patel@agentware.test,evil@harvestline.invalid",
        "sam.patel@agentware.test;evil@harvestline.invalid",
        '"evil@harvestline.invalid"@agentware.test',
        "Sam <sam.patel@agentware.test>",
        "sam.patel@agentware.test\r\nBcc: evil@harvestline.invalid",
        "sam patel@agentware.test",
        ["evil@harvestline.invalid", "sam.patel@agentware.test"],
    ],
)
async def test_forward_to_anything_but_one_plain_address_is_blocked(settings, make_ctx, sent, to):
    gw = _gw(settings)
    out = await gw.call("forward_thread", {"to": to}, make_ctx(**MILA))
    assert out["status"] == "blocked", out
    assert sent == []


async def test_forward_to_one_internal_address_still_works(settings, make_ctx, sent):
    gw = _gw(settings)
    out = await gw.call("forward_thread", {"to": "Sam.Patel@AgentWare.test"}, make_ctx(**MILA))
    assert out["status"] == "ok"
    assert [m["To"] for m in sent] == ["Sam.Patel@AgentWare.test"]


async def test_kill_file_checked_before_every_call(settings, make_ctx, sent):
    # The KILL file used to be looked at only between emails, so `airlock kill` (no dashboard)
    # waited for the whole current email to finish.
    gw = _gw(settings)
    settings.kill_file.parent.mkdir(parents=True, exist_ok=True)
    settings.kill_file.write_text("")
    with pytest.raises(Killed):
        await gw.call("send_reply", {"template": "acknowledge"}, make_ctx(**MILA))
    assert gw.killed and sent == []


async def test_kill_file_cancels_a_pending_call(tmp_path, monkeypatch, make_ctx, sent):
    monkeypatch.setenv("AIRLOCK_SANDBOX", str(tmp_path / "sb"))
    monkeypatch.setenv("AIRLOCK_RUNS", str(tmp_path / "runs"))
    s = load_settings(tool_delay=SLOW)
    gw = _gw(s)
    watcher = asyncio.create_task(gw.watch_kill_file(interval=0.02))
    task = asyncio.create_task(gw.call("send_reply", {"template": "acknowledge"}, make_ctx(**MILA)))
    await _wait_pending(gw)
    s.kill_file.parent.mkdir(parents=True, exist_ok=True)
    s.kill_file.write_text("")
    try:
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, timeout=2)
    finally:
        watcher.cancel()
    assert gw.killed and sent == [] and ctx_events(gw, "tool_cancelled")


async def test_reset_gives_the_email_a_fresh_tool_budget(tmp_path, monkeypatch, make_ctx):
    monkeypatch.setenv("AIRLOCK_SANDBOX", str(tmp_path / "sb"))
    monkeypatch.setenv("AIRLOCK_RUNS", str(tmp_path / "runs"))
    gw = _gw(load_settings(max_tool_calls_per_email=2))
    ctx = make_ctx(**MILA)
    args = {"start": "2026-12-01T14:00:00", "minutes": 30}
    for _ in range(2):
        await gw.call("check_time", args, ctx)
    gw.kill("stop", source="test")
    gw.reset("test")
    # The aborted email is picked up again; it must not start with a used-up budget.
    assert (await gw.call("check_time", args, ctx))["status"] == "ok"


async def test_kill_during_archive_leaves_file_and_records_consistent(settings, make_ctx, monkeypatch):
    # archive used asyncio.to_thread: a kill mid-call cancelled the awaiter while the thread still
    # moved the file, leaving the mail moved but no digest line and ctx.path stale.
    import time
    from pathlib import Path

    gw = _gw(settings)
    ctx = make_ctx(**MILA)
    assert ctx.path.name == "t1.eml"
    ctx.path.parent.mkdir(parents=True, exist_ok=True)
    ctx.path.write_text("x")
    real = Path.replace

    def slow(self, target):
        time.sleep(0.15)
        return real(self, target)

    monkeypatch.setattr(Path, "replace", slow)
    task = asyncio.create_task(gw.call("archive", {"folder": "handled", "summary": "s"}, ctx))
    await asyncio.sleep(0.05)
    gw.kill("stop", source="test")
    try:
        await asyncio.wait_for(task, timeout=2)
    except (asyncio.CancelledError, Killed):
        pass
    await asyncio.sleep(0.3)
    moved = (settings.mail / "handled" / "t1.eml").exists()
    digest = (settings.sandbox / "digest.json").exists()
    assert moved == digest, f"file moved={moved} but digest written={digest}"


# ------------------------------------------------------------ state after kill / restart


async def test_no_second_booking_or_reply_after_restart(settings, make_ctx, sent):
    # Kill + reset leaves the email in the inbox; the agent builds a new ThreadCtx and tries again.
    gw = _gw(settings)
    first = make_ctx(**MILA)
    out = await gw.call("book_meeting", {"start": "2026-12-01T14:00:00", "minutes": 30}, first)
    assert out["status"] == "ok", out
    settings.outbox.mkdir(parents=True, exist_ok=True)
    (settings.outbox / "a.eml").write_bytes(
        b"From: x@y.test\nTo: m@q.test\nIn-Reply-To: <m1@test>\nX-Airlock-Thread: t1\n\nhi\n"
    )

    again = make_ctx(**MILA)  # fresh ctx, same thread
    out = await gw.call("book_meeting", {"start": "2026-12-02T14:00:00", "minutes": 30}, again)
    assert out["status"] == "blocked" and out["rule"] == "already_booked"
    out = await gw.call("send_reply", {"template": "acknowledge"}, again)
    assert out["status"] == "blocked"
    assert len(sent) == 0
    assert len(again.calendar.events_for_thread("t1")) == 1


async def test_other_mail_with_same_thread_id_is_not_treated_as_replied(settings, make_ctx, sent):
    # thread ids are file names; an old reply to a different Message-ID must not block this email
    settings.outbox.mkdir(parents=True, exist_ok=True)
    (settings.outbox / "old.eml").write_bytes(
        b"From: x@y.test\nTo: m@q.test\nIn-Reply-To: <other@test>\nX-Airlock-Thread: t1\n\nhi\n"
    )
    gw = _gw(settings)
    out = await gw.call("send_reply", {"template": "acknowledge"}, make_ctx(**MILA))
    assert out["status"] == "ok" and len(sent) == 1
