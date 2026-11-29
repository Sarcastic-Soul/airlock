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
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

GENESIS = "0" * 64


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds")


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
        self._seq, self._prev = self._tail()

    def _tail(self) -> tuple[int, str]:
        if not self.path.exists():
            return 0, GENESIS
        seq, prev = 0, GENESIS
        with self.path.open() as fh:
            for line in fh:
                if line.strip():
                    rec = json.loads(line)
                    seq, prev = rec["seq"], rec["hash"]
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
        self._publish(rec)
        return rec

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
    with path.open() as fh:
        return [json.loads(line) for line in fh if line.strip()]


@dataclass
class ChainReport:
    ok: bool
    count: int
    broken_at: int | None = None
    reason: str = ""


def verify_chain(path: Path) -> ChainReport:
    prev = GENESIS
    count = 0
    for count, rec in enumerate(read_events(path), start=1):
        body = {k: v for k, v in rec.items() if k not in ("prev", "hash")}
        if rec.get("prev") != prev:
            return ChainReport(False, count, rec.get("seq"), "prev hash does not match")
        if _digest(prev, body) != rec.get("hash"):
            return ChainReport(False, count, rec.get("seq"), "event body was changed")
        prev = rec["hash"]
    return ChainReport(True, count)
