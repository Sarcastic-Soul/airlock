"""Append-only, hash-chained audit log plus a live event bus.

Every event the agent produces goes through `AuditLog.emit`. The event is
written as one JSON line whose `hash` covers the previous line's hash and the
event body, so editing or deleting a line breaks the chain (`verify_chain`).
The same events are pushed to live subscribers (the dashboard's SSE stream).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


def _anchor_path(path: Path) -> Path:
    return path.with_name(path.name + ".head")


def _digest(prev: str, body: dict[str, Any]) -> str:
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256((prev + canonical).encode()).hexdigest()


class AuditLog:
    def __init__(self, path: Path):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._subscribers: set[asyncio.Queue[dict[str, Any]]] = set()
        self._loop: asyncio.AbstractEventLoop | None = None
        dropped = self._recover_partial_tail()
        self._seq, self._prev = self._tail()
        if dropped:
            # The half-written last event (a crash mid-write) was never acknowledged to anyone.
            self.emit("log_recovered", dropped_bytes=len(dropped), dropped_sha256=hashlib.sha256(dropped).hexdigest())

    def _recover_partial_tail(self) -> bytes:
        """Cut a half-written last line so the agent can start again after a crash."""
        if not self.path.exists():
            return b""
        data = self.path.read_bytes()
        if not data or data.endswith(b"\n"):
            return b""
        start = data.rfind(b"\n") + 1
        try:
            json.loads(data[start:])
            with self.path.open("ab") as fh:  # complete record that only lacks its newline
                fh.write(b"\n")
            return b""
        except ValueError:
            os.truncate(self.path, start)
            return data[start:]

    def _tail(self) -> tuple[int, str]:
        if not self.path.exists():
            return 0, GENESIS
        seq, prev = 0, GENESIS
        with self.path.open() as fh:
            for line in fh:
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                    seq, prev = rec["seq"], rec["hash"]
                except (ValueError, KeyError, TypeError):
                    continue  # a damaged line: keep running; `verify` reports it
        return seq, prev

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    def emit(self, kind: str, **data: Any) -> dict[str, Any]:
        with self._lock:
            self._seq += 1
            body = {"seq": self._seq, "ts": _now(), "kind": kind, **data}
            rec = {**body, "prev": self._prev, "hash": _digest(self._prev, body)}
            with self.path.open("a") as fh:
                fh.write(json.dumps(rec, default=str) + "\n")
            self._prev = rec["hash"]
            self._write_anchor(rec)
        self._publish(rec)
        return rec

    def _write_anchor(self, rec: dict[str, Any]) -> None:
        """Remember the newest seq and hash outside the log, so a cut tail can be noticed."""
        anchor = _anchor_path(self.path)
        tmp = anchor.with_name(anchor.name + ".tmp")
        tmp.write_text(json.dumps({"seq": rec["seq"], "hash": rec["hash"]}))
        os.replace(tmp, anchor)

    def _publish(self, rec: dict[str, Any]) -> None:
        for q in list(self._subscribers):
            if self._loop is not None and self._loop.is_running():
                self._loop.call_soon_threadsafe(_put_nowait, q, rec)
            else:
                _put_nowait(q, rec)

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=2000)
        self._subscribers.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue[dict[str, Any]]) -> None:
        self._subscribers.discard(q)

    def read_all(self) -> list[dict[str, Any]]:
        return read_events(self.path)


def _put_nowait(q: asyncio.Queue[dict[str, Any]], rec: dict[str, Any]) -> None:
    try:
        q.put_nowait(rec)
    except asyncio.QueueFull:
        pass


def read_events(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    out: list[dict[str, Any]] = []
    with path.open(errors="replace") as fh:
        for line in fh:
            if line.strip():
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue  # a damaged line must not crash `trace` or the dashboard; `verify` reports it
                if isinstance(rec, dict):
                    out.append(rec)
    return out


@dataclass
class ChainReport:
    ok: bool
    count: int
    broken_at: int | None = None
    reason: str = ""
    anchored: bool = False  # True when the newest seq and hash were checked against `<log>.head`


def _read_events_strict(path: Path) -> list[Any]:
    """Like read_events, but a line that is not JSON becomes a marker instead of raising."""
    if not path.exists():
        return []
    out: list[Any] = []
    with path.open(errors="replace") as fh:
        for line in fh:
            if line.strip():
                try:
                    out.append(json.loads(line))
                except ValueError:
                    out.append(None)
    return out


def verify_chain(path: Path) -> ChainReport:
    prev = GENESIS
    count = 0
    hashes: dict[int, str] = {}
    for count, rec in enumerate(_read_events_strict(path), start=1):
        if not isinstance(rec, dict):
            return ChainReport(False, count, count, "line is not a valid event")
        body = {k: v for k, v in rec.items() if k not in ("prev", "hash")}
        if rec.get("prev") != prev:
            return ChainReport(False, count, rec.get("seq"), "prev hash does not match")
        if _digest(prev, body) != rec.get("hash"):
            return ChainReport(False, count, rec.get("seq"), "event body was changed")
        if rec.get("seq") != count:
            return ChainReport(False, count, rec.get("seq"), "sequence number is out of order")
        prev = rec["hash"]
        hashes[count] = prev
    anchor = _anchor_path(path)
    if not anchor.exists():
        return ChainReport(True, count)
    try:
        head = json.loads(anchor.read_text())
        a_seq, a_hash = int(head["seq"]), str(head["hash"])
    except (ValueError, KeyError, TypeError):
        return ChainReport(False, count, count + 1, "anchor file is unreadable")
    if count < a_seq:
        return ChainReport(False, count, count + 1, f"log ends at seq {count} but anchor says {a_seq}: the tail was cut")
    if hashes.get(a_seq) != a_hash:
        return ChainReport(False, count, a_seq, "event does not match the anchor hash")
    return ChainReport(True, count, anchored=True)
