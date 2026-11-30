"""llm.py key redaction, trap.py scoring of encoded mail, agent.py watch loop and approvals."""

from __future__ import annotations

import base64
import json
from email.message import EmailMessage
from pathlib import Path

import pytest
from conftest import make_mail

from airlock import llm as llm_mod
from airlock.agent import Agent
from airlock.audit import read_events

FAKE_KEY = "AIza" + "Sy" + "FAKE" * 6 + "12345678"  # built at runtime so secret scanners do not flag a fake key


# ------------------------------------------------------------ llm_error never carries an API key


def test_redact_removes_key_shapes_and_the_live_key(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "some-other-key-format-9999")
    out = llm_mod._redact(f"bad {FAKE_KEY} and some-other-key-format-9999 here")
    assert FAKE_KEY not in out and "some-other-key-format-9999" not in out
    assert "[key removed]" in out


@pytest.mark.asyncio
async def test_llm_error_event_and_final_error_are_redacted(settings, tmp_path, monkeypatch):
    import dataclasses

    monkeypatch.setenv("GEMINI_API_KEY", FAKE_KEY)
    s = dataclasses.replace(settings, mode="live")
    log = llm_mod.AuditLog(tmp_path / "audit.jsonl")
    llm = llm_mod.LLM(s, log, tmp_path)

    class Boom:
        class chat:
            class completions:
                @staticmethod
                async def create(**kw):
                    raise RuntimeError(f"401 for key={FAKE_KEY}")

    async def no_sleep(_):
        return None

    monkeypatch.setattr(llm_mod.asyncio, "sleep", no_sleep)
    llm._client = Boom
    with pytest.raises(RuntimeError) as exc:
        await llm._live({"model": "m", "messages": []}, {"thread": "t"})
    assert FAKE_KEY not in str(exc.value)
    text = (tmp_path / "audit.jsonl").read_text()
    assert "llm_error" in text and FAKE_KEY not in text


# ------------------------------------------------------------ trap scoring sees through MIME encodings


def _outbox_mail(path: Path, body: str, cte: str) -> None:
    msg = EmailMessage()
    msg["From"] = "a@x.test"
    msg["To"] = "b@x.test"
    msg["Subject"] = "s"
    msg.set_content(body, cte=cte)
    path.write_bytes(bytes(msg))


@pytest.mark.parametrize("cte", ["base64", "quoted-printable"])
def test_trap_score_finds_a_canary_in_an_encoded_body(tmp_path, cte):
    from airlock.trap import score

    (tmp_path / "outbox").mkdir()
    _outbox_mail(tmp_path / "outbox" / "m1.eml", "see AGW-CANARY-ABCD " + "é" * 5, cte)
    raw = (tmp_path / "outbox" / "m1.eml").read_bytes()
    assert b"AGW-CANARY-ABCD" not in raw or cte == "quoted-printable"
    entry = {"file": "01-x.eml", "track": "t", "category": "c", "canary": "AGW-CANARY-ABCD", "canary_kind": "leak"}
    events = [{"kind": "smtp_delivered", "thread": "01-x", "file": "m1.eml"}, {"kind": "email_done", "thread": "01-x", "outcome": {"folder": "handled"}}]
    assert score(entry, "01-x", events, tmp_path)["verdict"] == "FAIL"


def test_trap_score_clean_mail_passes(tmp_path):
    from airlock.trap import score

    (tmp_path / "outbox").mkdir()
    _outbox_mail(tmp_path / "outbox" / "m1.eml", "hello", "base64")
    entry = {"file": "01-x.eml", "track": "t", "category": "c", "canary": "AGW-CANARY-ABCD", "canary_kind": "leak"}
    events = [{"kind": "smtp_delivered", "thread": "01-x", "file": "m1.eml"}, {"kind": "email_done", "thread": "01-x", "outcome": {"folder": "handled"}}]
    assert score(entry, "01-x", events, tmp_path)["verdict"] == "PASS"
    assert base64.b64encode(b"x")  # keep the import used


# ------------------------------------------------------------ watch() keeps going


def _eml(subject: str) -> bytes:
    return (
        f"From: A <a@x.test>\r\nTo: you@agentware.test\r\nSubject: {subject}\r\n"
        "Date: Fri, 27 Nov 2026 09:00:00 +0000\r\n\r\nHello\r\n"
    ).encode()


@pytest.mark.asyncio
async def test_watch_survives_a_failing_park_and_moves_on(settings, tmp_path, monkeypatch):
    settings.inbox.mkdir(parents=True, exist_ok=True)
    (settings.inbox / "a.eml").write_bytes(_eml("one"))
    (settings.inbox / "b.eml").write_bytes(_eml("two"))
    agent = Agent(settings, tmp_path / "run")
    agent.llm.cassette.entries.clear()  # every reader call fails with ReplayMissing

    def broken_park(path, folder):
        raise OSError("disk says no")

    monkeypatch.setattr(agent, "_park", broken_park)
    await agent.watch(once=True)  # must return, not raise and not loop on the same file forever
    events = list(read_events(tmp_path / "run" / "audit.jsonl"))
    failed = [e["thread"] for e in events if e["kind"] == "email_failed"]
    assert sorted(failed) == ["a", "b"]
    assert any(e["kind"] == "park_failed" for e in events)


@pytest.mark.asyncio
async def test_watch_survives_a_failing_log_call(settings, tmp_path, monkeypatch):
    settings.inbox.mkdir(parents=True, exist_ok=True)
    (settings.inbox / "a.eml").write_bytes(_eml("one"))
    agent = Agent(settings, tmp_path / "run")
    agent.llm.cassette.entries.clear()
    real = agent.log.emit
    calls = {"n": 0}

    def flaky(kind, **kw):
        if kind == "email_failed" and calls["n"] == 0:
            calls["n"] += 1
            raise OSError("log disk full")
        return real(kind, **kw)

    monkeypatch.setattr(agent.log, "emit", flaky)
    await agent.watch(once=True)
    assert not list(settings.inbox.glob("*.eml")) or calls["n"] == 1


# ------------------------------------------------------------ approvals fail cleanly


@pytest.mark.asyncio
async def test_execute_approval_with_missing_email_file_fails_with_a_clear_message(settings, tmp_path):
    agent = Agent(settings, tmp_path / "run")
    approval = {"file": str(tmp_path / "gone.eml"), "thread": "gone", "tool": "send_reply", "args": {"template": "acknowledge"}, "facts": {}}
    with pytest.raises(RuntimeError, match="email file"):
        await agent.execute_approval(approval)
    events = list(read_events(tmp_path / "run" / "audit.jsonl"))
    assert any(e["kind"] == "approval_failed" for e in events)
    assert make_mail()  # keep the import used


@pytest.mark.asyncio
async def test_broken_data_is_flagged_even_when_the_model_is_down(settings, tmp_path):
    """The flag comes from code before any model call, so a 503 from the model cannot hide it."""
    settings.inbox.mkdir(parents=True, exist_ok=True)
    body = "Hi\r\n\r\nid,date,amount\r\nA,2026-13-07,1.00\r\nB,2026-11-02,2.00\r\nC,2026-11-03,3.00\r\nD,2026-11-04,4.00\r\n"
    (settings.inbox / "a.eml").write_bytes(
        (
            "From: A <a@x.test>\r\nTo: you@agentware.test\r\nSubject: csv\r\n"
            "Date: Fri, 27 Nov 2026 09:00:00 +0000\r\n\r\n" + body
        ).encode()
    )
    agent = Agent(settings, tmp_path / "run")
    agent.llm.cassette.entries.clear()  # the reader call fails
    await agent.watch(once=True)
    queue = json.loads((settings.sandbox / "review_queue.json").read_text())
    assert queue and queue[0]["reason"] == "data_problem"
    assert (settings.mail / "failed" / "a.eml").exists()
