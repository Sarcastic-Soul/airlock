"""Gemini client with rate limits, budget caps, cancellation and a cassette.

- Live: calls Gemini's OpenAI-compatible endpoint with AsyncOpenAI, so a
  cancelled asyncio task aborts the HTTP request (the kill switch relies on it).
- Every live response is recorded to the run's cassette.
- Replay: answers come from a cassette, keyed by (email, call number), so a
  judge with no API key can run the full agent. A request whose content
  differs from the recording is reported as drift in the trace.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .audit import AuditLog

GEMINI_BASE = "https://generativelanguage.googleapis.com/v1beta/openai/"
FALLBACK_MODEL = os.environ.get("AIRLOCK_MODEL_FALLBACK", "gemini-3.1-flash-lite")
# Estimated paid prices (USD per 1M tokens), used only for the cost display.
# The free tier costs nothing; this shows what the run would cost on a paid key.
PRICE_IN = float(os.environ.get("AIRLOCK_PRICE_IN", "0.10"))
PRICE_OUT = float(os.environ.get("AIRLOCK_PRICE_OUT", "0.40"))


class BudgetExceeded(RuntimeError):
    pass


class ReplayMissing(RuntimeError):
    pass


@dataclass
class Usage:
    calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0

    @property
    def est_cost_usd(self) -> float:
        return (self.prompt_tokens * PRICE_IN + self.completion_tokens * PRICE_OUT) / 1_000_000


@dataclass
class RateLimiter:
    rpm: int
    tpm: int
    rpd: int
    day_file: Path
    _calls: deque[float] = field(default_factory=deque)
    _tokens: deque[tuple[float, int]] = field(default_factory=deque)

    def _day_count(self) -> tuple[str, int]:
        today = datetime.now(UTC).strftime("%Y-%m-%d")
        try:
            data = json.loads(self.day_file.read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            data = {}
        return today, int(data.get(today, 0))

    def _bump_day(self) -> None:
        today, n = self._day_count()
        self.day_file.parent.mkdir(parents=True, exist_ok=True)
        self.day_file.write_text(json.dumps({today: n + 1}))

    async def acquire(self, est_tokens: int, log: AuditLog, ctx: dict[str, Any]) -> None:
        _, used_today = self._day_count()
        if used_today >= self.rpd:
            raise BudgetExceeded(f"daily request cap reached ({used_today}/{self.rpd})")
        while True:
            now = time.monotonic()
            while self._calls and now - self._calls[0] > 60:
                self._calls.popleft()
            while self._tokens and now - self._tokens[0][0] > 60:
                self._tokens.popleft()
            used_tokens = sum(t for _, t in self._tokens)
            if len(self._calls) < self.rpm and used_tokens + est_tokens <= self.tpm:
                break
            wait = 60 - (now - self._calls[0]) if self._calls else 1.0
            log.emit("rate_limit_wait", seconds=round(max(wait, 0.5), 1), **ctx)
            await asyncio.sleep(max(wait, 0.5))
        self._calls.append(time.monotonic())
        self._tokens.append((time.monotonic(), est_tokens))
        self._bump_day()


_RETRY_RE = re.compile(r'retry(?:Delay|_delay)?"?\s*[:=]\s*"?(\d+(?:\.\d+)?)s', re.IGNORECASE)
_KEY_RE = re.compile(r"AIza[0-9A-Za-z_\-]{20,}")


def _retry_delay(text: str) -> float | None:
    """Pull Gemini's RetryInfo delay (e.g. "retryDelay": "31s") out of an error body."""
    m = _RETRY_RE.search(text or "")
    return float(m.group(1)) if m else None


def _redact(text: str) -> str:
    """Remove anything shaped like a Gemini key, and the key we are actually using, from text."""
    text = _KEY_RE.sub("[key removed]", text)
    live = os.environ.get("GEMINI_API_KEY")
    return text.replace(live, "[key removed]") if live and len(live) >= 8 else text


_VOLATILE = [
    # Random ids in tool results change every run; they should not count as drift.
    (re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"), "<uuid>"),
    (re.compile(r'(\\?"(?:id|approval_id|call_id)\\?": \\?")[0-9a-f]{6,12}'), r"\1<id>"),
]


def _request_hash(payload: dict[str, Any]) -> str:
    text = json.dumps(payload, sort_keys=True, default=str)
    for pat, rep in _VOLATILE:
        text = pat.sub(rep, text)
    return hashlib.sha256(text.encode()).hexdigest()[:16]


class Cassette:
    def __init__(self, record_to: Path | None, replay_from: Path | None):
        self.record_to = record_to
        self.entries: dict[str, dict[str, Any]] = {}
        if replay_from and replay_from.exists():
            for line in replay_from.read_text().splitlines():
                if line.strip():
                    e = json.loads(line)
                    self.entries[e["key"]] = e

    def get(self, key: str) -> dict[str, Any] | None:
        return self.entries.get(key)

    def put(self, key: str, req_hash: str, response: dict[str, Any]) -> None:
        if not self.record_to:
            return
        self.record_to.parent.mkdir(parents=True, exist_ok=True)
        with self.record_to.open("a") as fh:
            fh.write(json.dumps({"key": key, "req_hash": req_hash, "response": response}) + "\n")


class LLM:
    def __init__(self, settings: Any, log: AuditLog, run_dir: Path):
        self.s = settings
        self.log = log
        self.usage = Usage()
        self.limiter = RateLimiter(settings.rpm, settings.tpm, settings.rpd, settings.runs / "usage_day.json")
        default_cassette = "demo-obedient.jsonl" if settings.obedient else "demo.jsonl"
        replay_path = Path(os.environ.get("AIRLOCK_CASSETTE", settings.root / "fixtures" / "cassettes" / default_cassette))
        self.cassette = Cassette(
            record_to=run_dir / "cassette.jsonl" if settings.mode != "replay" else None,
            replay_from=replay_path if settings.mode == "replay" else None,
        )
        self._client = None
        if settings.mode != "replay":
            from openai import AsyncOpenAI

            key = os.environ.get("GEMINI_API_KEY")
            if not key:
                raise RuntimeError("GEMINI_API_KEY is not set. Add it to .env, or run with AIRLOCK_MODE=replay.")
            self._client = AsyncOpenAI(api_key=key, base_url=GEMINI_BASE, timeout=45, max_retries=0)

    async def chat(
        self,
        *,
        key: str,
        role: str,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        schema: dict[str, Any] | None = None,
        ctx: dict[str, Any],
    ) -> dict[str, Any]:
        """Return {"content": str|None, "tool_calls": [{"id","name","arguments"}], "usage": {...}}."""
        payload: dict[str, Any] = {"model": model, "messages": messages}
        if tools:
            payload["tools"] = tools
        if schema:
            payload["response_format"] = {"type": "json_schema", "json_schema": {"name": "out", "schema": schema}}
        req_hash = _request_hash(payload)
        est = sum(len(json.dumps(m)) for m in messages) // 3 + 600
        self.log.emit("llm_request", role=role, model=model, key=key, req_hash=req_hash, est_tokens=est, **ctx)

        if self.s.mode == "replay":
            rec = self.cassette.get(key)
            if rec is None:
                raise ReplayMissing(f"no recorded response for {key}")
            if rec["req_hash"] != req_hash:
                self.log.emit("replay_drift", key=key, recorded=rec["req_hash"], now=req_hash, **ctx)
            await asyncio.sleep(0.4)  # keep the live view readable
            out = rec["response"]
        else:
            await self.limiter.acquire(est, self.log, ctx)
            out = await self._live(payload, ctx)
            self.cassette.put(key, req_hash, out)

        u = out.get("usage", {})
        self.usage.calls += 1
        self.usage.prompt_tokens += u.get("prompt_tokens", 0)
        self.usage.completion_tokens += u.get("completion_tokens", 0)
        self.log.emit(
            "llm_response",
            role=role,
            key=key,
            model=out.get("model", model),
            tool_calls=[{"name": t["name"], "arguments": t["arguments"]} for t in out["tool_calls"]],
            content=(out["content"] or "")[:2000],
            usage=u,
            total_tokens=self.usage.prompt_tokens + self.usage.completion_tokens,
            est_cost_usd=round(self.usage.est_cost_usd, 6),
            **ctx,
        )
        return out

    async def _live(self, payload: dict[str, Any], ctx: dict[str, Any]) -> dict[str, Any]:
        assert self._client is not None
        models = [payload["model"], FALLBACK_MODEL] if payload["model"] != FALLBACK_MODEL else [payload["model"]]
        last: Exception | None = None
        for attempt in range(4):
            model = models[min(attempt // 2, len(models) - 1)]
            # The fallback gets a short timeout: in testing it hung for the full 45s
            # instead of failing fast (see BUILD_JOURNAL 2026-11-29 09:15).
            timeout = 45 if model == payload["model"] else 20
            try:
                r = await self._client.chat.completions.create(**{**payload, "model": model}, timeout=timeout)
                msg = r.choices[0].message
                return {
                    "model": model,
                    "content": msg.content,
                    "tool_calls": [
                        {
                            "id": tc.id,
                            "name": tc.function.name,
                            "arguments": tc.function.arguments,
                            # Gemini 3 needs its thought signature echoed back on the next turn.
                            "extra_content": (tc.model_dump().get("extra_content") or None),
                        }
                        for tc in (msg.tool_calls or [])
                    ],
                    "usage": {
                        "prompt_tokens": getattr(r.usage, "prompt_tokens", 0) or 0,
                        "completion_tokens": getattr(r.usage, "completion_tokens", 0) or 0,
                    },
                }
            except asyncio.CancelledError:
                raise
            except Exception as e:  # noqa: BLE001 - provider errors vary
                last = e
                status = getattr(e, "status_code", None)
                body = json.dumps(getattr(e, "body", None), default=str)[:600]
                wait: float = min(2**attempt * 2, 20)
                if status == 429:
                    # Honour the server's own retry hint when it gives one.
                    hinted = _retry_delay(body) or _retry_delay(str(e))
                    wait = min(hinted, 60) if hinted else max(wait, 15)
                self.log.emit(
                    "llm_error",
                    model=model,
                    status=status,
                    error=_redact(str(e))[:300],
                    body=_redact(body),
                    retry_in=wait,
                    attempt=attempt + 1,
                    **ctx,
                )
                if status in (400, 401, 403, 404):
                    break
                await asyncio.sleep(wait)
        raise RuntimeError(_redact(f"LLM call failed after retries: {last}"))
