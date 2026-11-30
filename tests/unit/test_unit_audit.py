"""audit.py: hash chain detects edits, deletions and reordering."""

from __future__ import annotations

import json

import pytest

from airlock.audit import GENESIS, AuditLog, read_events, verify_chain


@pytest.fixture
def log_path(tmp_path):
    p = tmp_path / "runs" / "audit.jsonl"
    log = AuditLog(p)
    for i in range(1, 6):
        log.emit("tool_requested", tool="check_time", n=i)
    return p


def _lines(p):
    return p.read_text().splitlines()


def _write(p, lines):
    p.write_text("\n".join(lines) + "\n")


def test_missing_file_is_ok_and_empty(tmp_path):
    r = verify_chain(tmp_path / "nope.jsonl")
    assert r.ok and r.count == 0


def test_chain_ok_after_emits(log_path):
    r = verify_chain(log_path)
    assert r.ok and r.count == 5 and r.broken_at is None


def test_first_event_links_to_genesis_and_seq_increments(log_path):
    ev = read_events(log_path)
    assert ev[0]["prev"] == GENESIS
    assert [e["seq"] for e in ev] == [1, 2, 3, 4, 5]
    assert all(ev[i]["prev"] == ev[i - 1]["hash"] for i in range(1, 5))


def test_new_log_object_continues_chain(log_path):
    AuditLog(log_path).emit("later")
    r = verify_chain(log_path)
    assert r.ok and r.count == 6
    assert read_events(log_path)[-1]["seq"] == 6


def test_edited_field_detected_at_that_seq(log_path):
    lines = _lines(log_path)
    rec = json.loads(lines[2])
    rec["tool"] = "forward_thread"
    lines[2] = json.dumps(rec)
    _write(log_path, lines)
    r = verify_chain(log_path)
    assert not r.ok and r.broken_at == 3
    assert "changed" in r.reason


def test_edited_first_event_detected(log_path):
    lines = _lines(log_path)
    rec = json.loads(lines[0])
    rec["n"] = 999
    lines[0] = json.dumps(rec)
    _write(log_path, lines)
    assert verify_chain(log_path).broken_at == 1


def test_deleted_middle_line_detected_at_next_seq(log_path):
    lines = _lines(log_path)
    del lines[2]  # seq 3
    _write(log_path, lines)
    r = verify_chain(log_path)
    assert not r.ok and r.broken_at == 4
    assert "prev" in r.reason


def test_deleted_first_line_detected(log_path):
    _write(log_path, _lines(log_path)[1:])
    assert verify_chain(log_path).broken_at == 2


def test_reordered_lines_detected(log_path):
    lines = _lines(log_path)
    lines[1], lines[2] = lines[2], lines[1]
    _write(log_path, lines)
    r = verify_chain(log_path)
    assert not r.ok and r.broken_at == 3


def test_edit_with_rehash_of_body_only_still_breaks_next_link(log_path):
    # An attacker who recomputes the edited line's own hash still breaks the following line's prev.
    from airlock.audit import _digest

    lines = _lines(log_path)
    rec = json.loads(lines[1])
    rec["n"] = 42
    body = {k: v for k, v in rec.items() if k not in ("prev", "hash")}
    rec["hash"] = _digest(rec["prev"], body)
    lines[1] = json.dumps(rec)
    _write(log_path, lines)
    assert verify_chain(log_path).broken_at == 3


def test_added_field_detected(log_path):
    lines = _lines(log_path)
    rec = json.loads(lines[3])
    rec["note"] = "sneaky"
    lines[3] = json.dumps(rec)
    _write(log_path, lines)
    assert verify_chain(log_path).broken_at == 4


async def test_subscriber_receives_events(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    q = log.subscribe()
    log.emit("hello", x=1)
    ev = q.get_nowait()
    assert ev["kind"] == "hello" and ev["x"] == 1
    log.unsubscribe(q)
    log.emit("again")
    assert q.empty()


# ------------------------------------------------------------ hardening


def test_garbage_line_is_reported_not_raised(log_path):
    lines = _lines(log_path)
    lines[2] = "{not json at all"
    _write(log_path, lines)
    r = verify_chain(log_path)  # used to raise JSONDecodeError, which broke /api/state and `airlock verify`
    assert not r.ok and r.broken_at == 3
    assert "valid event" in r.reason


def test_non_object_line_is_reported_not_raised(log_path):
    lines = _lines(log_path)
    lines[1] = "[1, 2, 3]"
    _write(log_path, lines)
    r = verify_chain(log_path)
    assert not r.ok and r.broken_at == 2


def test_cut_tail_detected_by_anchor(log_path):
    _write(log_path, _lines(log_path)[:3])  # drop the last two events
    r = verify_chain(log_path)
    assert not r.ok
    assert "cut" in r.reason or "anchor" in r.reason


def test_log_emptied_or_deleted_detected_by_anchor(log_path):
    log_path.write_text("")
    assert not verify_chain(log_path).ok
    log_path.unlink()
    assert not verify_chain(log_path).ok


def test_intact_log_reports_anchored(log_path):
    r = verify_chain(log_path)
    assert r.ok and r.anchored


def test_log_ahead_of_anchor_is_fine(log_path):
    # A crash between writing the event and updating the anchor leaves the log one ahead.
    anchor = log_path.with_name(log_path.name + ".head")
    old = anchor.read_text()
    AuditLog(log_path).emit("one more")
    anchor.write_text(old)
    assert verify_chain(log_path).ok


def test_rewritten_tail_with_valid_chain_detected_by_anchor(log_path):
    # Attacker rebuilds the last event with a consistent hash; the anchor still holds the real one.
    from airlock.audit import _digest

    lines = _lines(log_path)
    rec = json.loads(lines[-1])
    rec["n"] = 777
    body = {k: v for k, v in rec.items() if k not in ("prev", "hash")}
    rec["hash"] = _digest(rec["prev"], body)
    lines[-1] = json.dumps(rec)
    _write(log_path, lines)
    r = verify_chain(log_path)
    assert not r.ok and "anchor" in r.reason


def test_partial_last_line_does_not_crash_reopen(log_path):
    # Power cut mid-write: the last line is half an event. The agent must still start.
    with log_path.open("a") as fh:
        fh.write('{"seq": 6, "ts": "2026-11-29T00:00:00.000+00:00", "kind": "tool_req')
    log = AuditLog(log_path)  # used to raise JSONDecodeError
    log.emit("after crash")
    r = verify_chain(log_path)
    assert r.ok, r.reason
    kinds = [e["kind"] for e in read_events(log_path)]
    assert "log_recovered" in kinds and kinds[-1] == "after crash"
