"""imap_source.py: fetch to .eml, mark seen, allowlist, size and count caps, kill switch, no password in logs.

A fake IMAP client stands in for the server. No network."""

from __future__ import annotations

import asyncio
import imaplib

import pytest

from airlock import imap_source
from airlock.audit import AuditLog, verify_chain

PASSWORD = "s3cret-pa55word"
USER = "someone@ethereal.email"


def _eml(n: int = 1, extra: str = "") -> bytes:
    return (
        f"From: Sam <sam{n}@example.test>\r\nTo: {USER}\r\nSubject: Hi {n}\r\n"
        f"Message-ID: <m{n}@example.test>\r\n\r\nCan we meet? {extra}\r\n"
    ).encode()


class FakeImap:
    """Just enough of imaplib.IMAP4_SSL: login, select, uid SEARCH/FETCH/STORE, close, logout."""

    def __init__(self, messages: dict[int, bytes], fail_login: str | None = None):
        self.messages = dict(messages)
        self.unseen = set(messages)
        self.fail_login = fail_login
        self.calls: list[tuple] = []
        self.logged_out = False

    def login(self, user, password):
        self.calls.append(("login", user))
        if self.fail_login:
            raise imaplib.IMAP4.error(self.fail_login.format(password=password, user=user))
        return "OK", [b"logged in"]

    def select(self, folder):
        self.calls.append(("select", folder))
        return "OK", [b"1"]

    def uid(self, cmd, *args):
        self.calls.append(("uid", cmd, *args))
        if cmd == "SEARCH":
            return "OK", [b" ".join(str(u).encode() for u in sorted(self.unseen))]
        if cmd == "FETCH":
            uid, what = int(args[0]), args[1]
            raw = self.messages[uid]
            if what == "(RFC822.SIZE)":
                return "OK", [f"{uid} (UID {uid} RFC822.SIZE {len(raw)})".encode()]
            assert what == "(BODY.PEEK[])", "must not use a fetch that sets \\Seen by itself"
            return "OK", [(f"{uid} (UID {uid} BODY[] {{{len(raw)}}}".encode(), raw), b")"]
        if cmd == "STORE":
            assert args[1:] == ("+FLAGS", "(\\Seen)")
            self.unseen.discard(int(args[0]))
            return "OK", [b"done"]
        raise AssertionError(cmd)

    def close(self):
        return "OK", [b"closed"]

    def logout(self):
        self.logged_out = True
        return "BYE", [b"bye"]


@pytest.fixture
def imap_settings(settings, monkeypatch):
    monkeypatch.delenv("AIRLOCK_IMAP_ALLOW", raising=False)
    settings.imap_host = "imap.ethereal.email"
    settings.imap_user = USER
    settings.imap_password = PASSWORD
    return settings


@pytest.fixture
def log(tmp_path):
    return AuditLog(tmp_path / "audit.jsonl")


def _events(log: AuditLog, kind: str) -> list[dict]:
    return [e for e in log.read_all() if e["kind"] == kind]


def test_fetch_writes_eml_and_marks_seen(imap_settings, log):
    fake = FakeImap({4: _eml(4), 9: _eml(9)})
    res = imap_source.fetch_unseen(imap_settings, log, client_factory=lambda h, p: fake)
    assert (res.saved, res.failed) == (2, False)
    files = sorted(imap_settings.inbox.glob("*.eml"))
    assert len(files) == 2
    assert {f.read_bytes() for f in files} == {_eml(4), _eml(9)}
    assert fake.unseen == set()  # both marked seen
    assert fake.logged_out
    assert list(imap_settings.inbox.glob(".*")) == []  # no temp files left
    (ev,) = _events(log, "imap_fetched")
    assert (ev["count"], ev["folder"], ev["host"]) == (2, "INBOX", "imap.ethereal.email")


def test_file_names_are_ours_not_the_senders(imap_settings, log):
    evil = b"From: ../../etc/passwd <a@b.test>\r\nSubject: ../../x\r\nMessage-ID: <../../../y@z>\r\n\r\nhi\r\n"
    imap_source.fetch_unseen(imap_settings, log, client_factory=lambda h, p: FakeImap({7: evil}))
    (f,) = imap_settings.inbox.iterdir()
    assert f.parent == imap_settings.inbox
    assert f.name.startswith("imap-") and f.name.endswith("-7-" + f.name.split("-")[-1])
    assert all(c.isalnum() or c in "-." for c in f.name)
    assert f.read_bytes() == evil


def test_second_poll_fetches_nothing_new(imap_settings, log):
    fake = FakeImap({1: _eml(1)})
    imap_source.fetch_unseen(imap_settings, log, client_factory=lambda h, p: fake)
    res = imap_source.fetch_unseen(imap_settings, log, client_factory=lambda h, p: fake)
    assert res.saved == 0
    assert len(list(imap_settings.inbox.glob("*.eml"))) == 1
    assert len(_events(log, "imap_fetched")) == 1  # an empty poll is not logged


def test_unlisted_host_is_refused_without_connecting(imap_settings, log):
    imap_settings.imap_host = "imap.gmail.com"
    called = []
    res = imap_source.fetch_unseen(imap_settings, log, client_factory=lambda h, p: called.append(h))
    assert called == [] and res.saved == 0 and res.failed
    (err,) = _events(log, "imap_error")
    assert "not on the allowlist" in err["error"] and "imap.ethereal.email" in err["error"]
    assert "not on the allowlist" in imap_source.config_problem(imap_settings)


def test_allow_env_adds_a_host(imap_settings, monkeypatch):
    imap_settings.imap_host = "mail.example.test"
    assert imap_source.config_problem(imap_settings)
    monkeypatch.setenv("AIRLOCK_IMAP_ALLOW", "Mail.Example.test, other.test")
    assert imap_source.config_problem(imap_settings) == ""
    imap_settings.imap_host = "IMAP.Ethereal.Email"  # case does not matter
    assert imap_source.config_problem(imap_settings) == ""


def test_half_configured_and_unconfigured(settings, monkeypatch):
    monkeypatch.delenv("AIRLOCK_IMAP_ALLOW", raising=False)
    assert not imap_source.is_configured(settings)
    assert imap_source.config_problem(settings) == ""
    settings.imap_host = "imap.ethereal.email"
    assert not imap_source.is_configured(settings)
    problem = imap_source.config_problem(settings)
    assert "AIRLOCK_IMAP_USER" in problem and "AIRLOCK_IMAP_PASSWORD" in problem


def test_oversized_message_is_skipped_and_logged(imap_settings, log):
    big = _eml(2, extra="x" * (imap_source.MAX_BYTES + 10))
    fake = FakeImap({1: _eml(1), 2: big})
    skip: set[int] = set()
    res = imap_source.fetch_unseen(imap_settings, log, skip=skip, client_factory=lambda h, p: fake)
    assert res.saved == 1
    assert len(list(imap_settings.inbox.glob("*.eml"))) == 1
    assert fake.unseen == {2}  # the big one is left alone in the mailbox
    assert ("uid", "FETCH", "2", "(BODY.PEEK[])") not in fake.calls  # never downloaded
    (sk,) = _events(log, "imap_skipped")
    assert sk["uid"] == 2 and sk["size"] == len(big)
    (ev,) = _events(log, "imap_fetched")
    assert ev["skipped_too_large"] == 1
    # the next poll does not look at it again
    fake.calls.clear()
    imap_source.fetch_unseen(imap_settings, log, skip=skip, client_factory=lambda h, p: fake)
    assert not any(c[:2] == ("uid", "FETCH") for c in fake.calls)


def test_cap_per_poll(imap_settings, log):
    n = imap_source.MAX_PER_POLL + 5
    fake = FakeImap({i: _eml(i) for i in range(1, n + 1)})
    res = imap_source.fetch_unseen(imap_settings, log, client_factory=lambda h, p: fake)
    assert res.saved == imap_source.MAX_PER_POLL
    assert len(fake.unseen) == 5
    assert min(fake.unseen) == imap_source.MAX_PER_POLL + 1  # oldest first
    res = imap_source.fetch_unseen(imap_settings, log, client_factory=lambda h, p: fake)
    assert res.saved == 5


def test_kill_switch_blocks_fetching(imap_settings, log):
    called = []
    res = imap_source.fetch_unseen(
        imap_settings, log, is_killed=lambda: True, client_factory=lambda h, p: called.append(h)
    )
    assert called == [] and res.saved == 0 and not res.failed
    assert list(imap_settings.inbox.glob("*.eml")) == []
    assert log.read_all() == []


def test_kill_switch_stops_mid_poll(imap_settings, log):
    fake = FakeImap({1: _eml(1), 2: _eml(2), 3: _eml(3)})
    state = {"n": 0}

    def killed() -> bool:
        state["n"] += 1
        return state["n"] > 2  # alive for the poll start and the first message only

    res = imap_source.fetch_unseen(imap_settings, log, is_killed=killed, client_factory=lambda h, p: fake)
    assert res.saved == 1
    assert fake.unseen == {2, 3}
    assert fake.logged_out


async def test_poll_forever_skips_while_killed(imap_settings, log):
    killed = {"on": True}
    fake = FakeImap({1: _eml(1)})
    task = asyncio.create_task(
        imap_source.poll_forever(imap_settings, log, is_killed=lambda: killed["on"], interval=0.01,
                                 client_factory=lambda h, p: fake)
    )
    await asyncio.sleep(0.1)
    assert fake.calls == [] and list(imap_settings.inbox.glob("*.eml")) == []
    killed["on"] = False
    for _ in range(100):
        await asyncio.sleep(0.02)
        if list(imap_settings.inbox.glob("*.eml")):
            break
    task.cancel()
    assert len(list(imap_settings.inbox.glob("*.eml"))) == 1


def test_password_never_reaches_the_audit_log(imap_settings, log):
    # A server that echoes the credentials back in its error text.
    fake = FakeImap({}, fail_login="LOGIN failed for {user} with {password}")
    res = imap_source.fetch_unseen(imap_settings, log, client_factory=lambda h, p: fake)
    assert res.failed
    (err,) = _events(log, "imap_error")
    assert err["host"] == "imap.ethereal.email" and "LOGIN failed" in err["error"]
    ok = imap_source.fetch_unseen(imap_settings, log, client_factory=lambda h, p: FakeImap({1: _eml(1)}))
    assert ok.saved == 1
    raw = log.path.read_text()
    assert PASSWORD not in raw and USER not in err["error"]
    assert PASSWORD not in repr(imap_settings)
    assert verify_chain(log.path).ok


def test_connection_error_is_logged_not_raised(imap_settings, log):
    def boom(host, port):
        raise OSError(f"cannot connect {host}:{port} as {PASSWORD}")

    res = imap_source.fetch_unseen(imap_settings, log, client_factory=boom)
    assert res.failed and res.saved == 0
    (err,) = _events(log, "imap_error")
    assert PASSWORD not in err["error"]


def test_default_client_is_tls_with_cert_check(monkeypatch):
    seen = {}

    class Spy:
        def __init__(self, host, port, ssl_context=None, timeout=None):
            seen.update(host=host, port=port, ctx=ssl_context, timeout=timeout)

    monkeypatch.setattr(imap_source.imaplib, "IMAP4_SSL", Spy)
    imap_source._default_client("imap.ethereal.email", 993)
    import ssl

    assert seen["ctx"].verify_mode == ssl.CERT_REQUIRED and seen["ctx"].check_hostname
    assert seen["port"] == 993 and seen["timeout"]


def test_settings_read_the_env(monkeypatch, settings):
    from airlock.config import load_settings

    monkeypatch.setenv("AIRLOCK_IMAP_HOST", "imap.ethereal.email")
    monkeypatch.setenv("AIRLOCK_IMAP_USER", USER)
    monkeypatch.setenv("AIRLOCK_IMAP_PASSWORD", PASSWORD)
    s = load_settings()
    assert (s.imap_port, s.imap_folder) == (993, "INBOX")
    assert imap_source.is_configured(s)
    monkeypatch.setenv("AIRLOCK_IMAP_PORT", "1993")
    monkeypatch.setenv("AIRLOCK_IMAP_FOLDER", "Archive")
    s = load_settings()
    assert (s.imap_port, s.imap_folder) == (1993, "Archive")


def test_run_refuses_a_bad_imap_setup(monkeypatch, settings):
    import sys

    from airlock import cli

    monkeypatch.delenv("AIRLOCK_IMAP_ALLOW", raising=False)
    monkeypatch.setenv("AIRLOCK_IMAP_HOST", "imap.gmail.com")
    monkeypatch.setenv("AIRLOCK_IMAP_USER", USER)
    monkeypatch.setenv("AIRLOCK_IMAP_PASSWORD", PASSWORD)
    monkeypatch.setattr(sys, "argv", ["airlock", "run", "--once"])
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert "not on the allowlist" in str(exc.value.code) and PASSWORD not in str(exc.value.code)


def _own_reply(owner: str, extra_header: str = "") -> bytes:
    return (
        f"From: {owner}\r\nTo: sam@example.test\r\nSubject: Re: Hi\r\n{extra_header}"
        "Message-ID: <abc@example.test>\r\n\r\nBooked.\r\n"
    ).encode()


@pytest.mark.parametrize(
    "raw_for",
    [
        lambda o: _own_reply(o),  # From is the owner
        lambda o: _own_reply("Someone <x@example.test>", "X-Airlock-Thread: 01-sam.eml\r\n"),
        lambda o: _own_reply("Someone <x@example.test>").replace(b"<abc@example.test>", b"<1.2@airlock.local>"),
    ],
)
def test_own_outgoing_mail_is_skipped_and_marked_seen(imap_settings, log, raw_for):
    # Ethereal drops every message sent through its SMTP into the same INBOX. Fetching the
    # agent's own reply would make it read (and maybe answer) itself on the next poll.
    owner = imap_settings.owner.email
    fake = FakeImap({1: _eml(1), 2: raw_for(owner)})
    res = imap_source.fetch_unseen(imap_settings, log, client_factory=lambda h, p: fake)
    assert res.saved == 1
    (f,) = imap_settings.inbox.glob("*.eml")
    assert f.read_bytes() == _eml(1)
    assert fake.unseen == set()  # the own reply is marked seen too, so it is not fetched again
    (skip,) = _events(log, "imap_skipped")
    assert skip["uid"] == 2 and skip["reason"].startswith("own outgoing mail")
    (ev,) = _events(log, "imap_fetched")
    assert (ev["count"], ev["skipped_own"]) == (1, 1)
    again = imap_source.fetch_unseen(imap_settings, log, client_factory=lambda h, p: fake)
    assert again.saved == 0 and len(_events(log, "imap_skipped")) == 1
