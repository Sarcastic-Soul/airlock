"""Optional real mailbox: pull UNSEEN mail over IMAP into the sandbox inbox.

Off unless AIRLOCK_IMAP_HOST, AIRLOCK_IMAP_USER and AIRLOCK_IMAP_PASSWORD are all set.
It only *delivers* raw messages as `.eml` files into `sandbox/inbox/`. From there the
normal pipeline (parser, checks, reader, planner, gateway, policy) handles them
unchanged, so a real mailbox gets exactly the same guardrails as the demo folder.

Guardrails in code:
- Host allowlist: only `imap.ethereal.email`, plus hosts in AIRLOCK_IMAP_ALLOW.
- Always TLS (IMAP4_SSL, certificate and host name checked). There is no plain option.
- At most MAX_PER_POLL messages per poll, and messages over MAX_BYTES are skipped and logged.
- File names are made by us (`imap-<time>-<uid>-<random>.eml`); nothing from the message
  (sender, subject, Message-ID) goes into a path.
- Nothing is fetched while the kill switch is on.
- The password is never logged; error text is scrubbed before it reaches the audit log.
- Our own outgoing mail is never fed back in. Test mailboxes such as Ethereal put every
  message sent through their SMTP into the same INBOX, so without this the agent would read
  its own reply as a new email on the next poll, and could answer itself in a loop.
"""

from __future__ import annotations

import asyncio
import email
import email.policy
import imaplib
import os
import re
import secrets
import ssl
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parseaddr
from pathlib import Path
from typing import Any

from .audit import AuditLog
from .config import Settings

DEFAULT_HOST_ALLOWLIST = frozenset({"imap.ethereal.email"})
MAX_PER_POLL = 20
MAX_BYTES = 2 * 1024 * 1024
POLL_SECONDS = 15.0
MAX_BACKOFF_SECONDS = 300.0
TIMEOUT_SECONDS = 30

_SIZE_RE = re.compile(rb"RFC822\.SIZE\s+(\d+)")

# (host, port) -> something that behaves like imaplib.IMAP4_SSL. Tests pass a fake.
ClientFactory = Callable[[str, int], Any]


def host_allowlist() -> set[str]:
    extra = {h.strip().lower() for h in os.environ.get("AIRLOCK_IMAP_ALLOW", "").split(",") if h.strip()}
    return set(DEFAULT_HOST_ALLOWLIST) | extra


def is_configured(s: Settings) -> bool:
    return bool(s.imap_host and s.imap_user and s.imap_password)


def config_problem(s: Settings) -> str:
    """One clear line if IMAP is half set up or points at a host that is not allowed; else ''."""
    given = {"AIRLOCK_IMAP_HOST": s.imap_host, "AIRLOCK_IMAP_USER": s.imap_user, "AIRLOCK_IMAP_PASSWORD": s.imap_password}
    if not any(given.values()):
        return ""
    missing = [k for k, v in given.items() if not v]
    if missing:
        return f"IMAP is half configured: set {', '.join(missing)} too (or unset the other AIRLOCK_IMAP_* values)"
    host = s.imap_host.strip().lower()
    if host not in host_allowlist():
        return (
            f"IMAP host {s.imap_host!r} is not on the allowlist ({', '.join(sorted(host_allowlist()))}). "
            "Use a free Ethereal test account, or add the host to AIRLOCK_IMAP_ALLOW if you mean it."
        )
    return ""


def redact(text: str, s: Settings) -> str:
    """Scrub the password (and the login name, which servers sometimes echo) from error text."""
    for secret, label in ((s.imap_password, "[password removed]"), (s.imap_user, "[user removed]")):
        if secret:
            text = text.replace(secret, label)
    return text[:300]


def _default_client(host: str, port: int) -> imaplib.IMAP4_SSL:
    return imaplib.IMAP4_SSL(host, port, ssl_context=ssl.create_default_context(), timeout=TIMEOUT_SECONDS)


def _quote(folder: str) -> str:
    return '"' + folder.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _ok(resp: tuple[str, list]) -> list:
    typ, data = resp
    if typ != "OK":
        raise imaplib.IMAP4.error(f"server said {typ}")
    return data


def _message_bytes(data: list) -> bytes:
    for item in data:
        if isinstance(item, tuple) and len(item) >= 2 and isinstance(item[1], bytes):
            return item[1]
    raise imaplib.IMAP4.error("fetch returned no message body")


def _message_size(data: list) -> int | None:
    for item in data:
        raw = item[0] if isinstance(item, tuple) else item
        if isinstance(raw, bytes) and (m := _SIZE_RE.search(raw)):
            return int(m.group(1))
    return None


def _write_eml(inbox: Path, uid: int, raw: bytes) -> Path:
    """Write atomically under a name made only from our own values. The agent globs *.eml, so a
    half-written file must never carry that extension."""
    inbox.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    path = inbox / f"imap-{stamp}-{int(uid)}-{secrets.token_hex(3)}.eml"
    tmp = inbox / f".{path.name}.part"
    tmp.write_bytes(raw)
    os.replace(tmp, path)
    return path


def own_mail_reason(raw: bytes, s: Settings) -> str:
    """Why this message is our own outgoing mail, or '' if it is not.

    Skipping is the safe direction: a sender who forges these headers only gets their own
    email ignored (and logged), never acted on."""
    try:
        head = email.message_from_bytes(raw, policy=email.policy.compat32, _class=email.message.Message)
    except Exception:  # noqa: BLE001  unreadable headers go to the normal pipeline, which flags them
        return ""
    if head.get("X-Airlock-Thread") is not None:
        return "own outgoing mail (X-Airlock-Thread header)"
    if str(head.get("Message-ID", "")).strip().lower().endswith("@airlock.local>"):
        return "own outgoing mail (Message-ID from airlock)"
    sender = parseaddr(str(head.get("From", "")))[1].strip().lower()
    if sender and sender == s.owner.email.strip().lower():
        return "own outgoing mail (From is the owner)"
    return ""


@dataclass
class PollResult:
    saved: int = 0
    failed: bool = False


def fetch_unseen(
    s: Settings,
    log: AuditLog,
    *,
    is_killed: Callable[[], bool] = lambda: False,
    skip: set[int] | None = None,
    client_factory: ClientFactory = _default_client,
) -> PollResult:
    """One poll. Blocking, so run it with `asyncio.to_thread`. Returns how many files were written, and whether the poll failed.

    `skip` holds UIDs this process must not try again (too big, or already saved but not marked
    seen); the caller keeps it between polls.
    """
    if is_killed():
        return PollResult()
    problem = config_problem(s)
    if problem or not is_configured(s):
        log.emit("imap_error", host=s.imap_host, folder=s.imap_folder, error=problem or "IMAP not configured")
        return PollResult(failed=True)
    skip = skip if skip is not None else set()
    host = s.imap_host.strip().lower()
    saved: list[str] = []
    too_big: list[int] = []
    own: list[int] = []
    client = None
    failed = False
    try:
        client = client_factory(host, s.imap_port)
        _ok(client.login(s.imap_user, s.imap_password))
        _ok(client.select(_quote(s.imap_folder)))
        uids = sorted(int(u) for u in _ok(client.uid("SEARCH", None, "UNSEEN"))[0].split())
        for uid in [u for u in uids if u not in skip][:MAX_PER_POLL]:
            if is_killed():
                break
            size = _message_size(_ok(client.uid("FETCH", str(uid), "(RFC822.SIZE)")))
            if size is None or size > MAX_BYTES:
                too_big.append(uid)
                skip.add(uid)
                log.emit("imap_skipped", host=host, folder=s.imap_folder, uid=uid, size=size, limit=MAX_BYTES,
                         reason="message too large" if size else "message size unknown")
                continue
            raw = _message_bytes(_ok(client.uid("FETCH", str(uid), "(BODY.PEEK[])")))
            if len(raw) > MAX_BYTES:  # the server's size and the real body disagreed
                too_big.append(uid)
                skip.add(uid)
                log.emit("imap_skipped", host=host, folder=s.imap_folder, uid=uid, size=len(raw), limit=MAX_BYTES,
                         reason="message too large")
                continue
            reason = own_mail_reason(raw, s)
            if reason:
                own.append(uid)
                skip.add(uid)
                log.emit("imap_skipped", host=host, folder=s.imap_folder, uid=uid, size=len(raw), reason=reason)
                _ok(client.uid("STORE", str(uid), "+FLAGS", "(\\Seen)"))
                continue
            saved.append(_write_eml(s.inbox, uid, raw).name)
            skip.add(uid)  # if marking it seen fails below, do not save it twice
            _ok(client.uid("STORE", str(uid), "+FLAGS", "(\\Seen)"))
    except Exception as e:  # noqa: BLE001  network, TLS, login and protocol errors all end the poll
        failed = True
        log.emit("imap_error", host=host, folder=s.imap_folder, error=redact(f"{type(e).__name__}: {e}", s))
    finally:
        if client is not None:
            for step in (client.close, client.logout):
                try:
                    step()
                except Exception:  # noqa: BLE001, S110  closing a broken connection may fail
                    pass
    if saved or too_big or own:
        log.emit("imap_fetched", host=host, folder=s.imap_folder, count=len(saved), skipped_too_large=len(too_big),
                 skipped_own=len(own), files=saved)
    return PollResult(saved=len(saved), failed=failed)


async def poll_forever(
    s: Settings,
    log: AuditLog,
    *,
    is_killed: Callable[[], bool],
    interval: float | None = None,
    client_factory: ClientFactory = _default_client,
) -> None:
    """Poll until cancelled. Errors back off (up to 5 minutes) so a bad password cannot hammer the server."""
    base = interval if interval is not None else float(os.environ.get("AIRLOCK_IMAP_INTERVAL", POLL_SECONDS))
    delay, skip = base, set[int]()
    while True:
        if not is_killed():
            res = await asyncio.to_thread(
                fetch_unseen, s, log, is_killed=is_killed, skip=skip, client_factory=client_factory
            )
            delay = min(delay * 2, MAX_BACKOFF_SECONDS) if res.failed else base
        await asyncio.sleep(delay)
