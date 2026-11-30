"""The tool gateway: the only path from a model decision to a real action.

For every call it: checks the kill switch, checks per-email budgets, asks the
policy, logs the decision, then runs the tool as its own asyncio task so the
kill switch can cancel it while it is still pending.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from typing import Any

from . import policy
from .audit import AuditLog
from .tools import ThreadCtx, is_plain_address, restore_thread_state, run_tool


class Killed(RuntimeError):
    pass


def _pre_check(name: str, args: Any) -> policy.Decision | None:
    """Reject arguments that the policy's own parsing could trip over or misread."""
    if not isinstance(args, dict):
        return policy.Decision("block", "bad_args", f"arguments must be a JSON object, got {type(args).__name__}")
    if name == "forward_thread":
        to = args.get("to")
        # The policy reads the domain after the last '@'; "evil@x.com, me@corp.com" fools it and
        # the mail library would deliver to both. Only one plain address is ever allowed.
        if not isinstance(to, str) or not is_plain_address(to.strip()):
            return policy.Decision("block", "bad_recipient", "forward_thread needs exactly one plain email address")
    return None


def _already_booked(name: str, ctx: ThreadCtx) -> policy.Decision | None:
    if name == "book_meeting" and any(b.get("restored") for b in ctx.booked):
        return policy.Decision("block", "already_booked", "a meeting is already booked for this thread")
    return None


def _safe_policy(name: str, args: dict[str, Any], ctx: ThreadCtx) -> policy.Decision:
    try:
        return policy.check(name, args, ctx)
    except Exception as e:  # noqa: BLE001 - a policy that cannot decide must say no, not crash the email
        return policy.Decision("block", "policy_error", f"policy could not evaluate this call ({type(e).__name__}); denied")


class Gateway:
    def __init__(self, settings: Any, log: AuditLog):
        self.s = settings
        self.log = log
        self.killed = False
        self.kill_reason = ""
        self._pending: dict[str, tuple[asyncio.Task[Any], dict[str, Any]]] = {}
        self._workers: set[asyncio.Task[Any]] = set()
        self.tool_counts: dict[str, int] = {}
        self.approvals_path = settings.sandbox / "approvals.json"

    # ------------------------------------------------------------ kill switch

    def track_worker(self, task: asyncio.Task[Any]) -> None:
        self._workers.add(task)
        task.add_done_callback(self._workers.discard)

    def kill(self, reason: str, source: str) -> dict[str, Any]:
        """Stop everything now. Pending tool calls are cancelled, not finished."""
        if self.killed:
            return {"already": True}
        self.killed = True
        self.kill_reason = reason
        cancelled = []
        for call_id, (task, info) in list(self._pending.items()):
            if not task.done():
                task.cancel()
                cancelled.append({"call_id": call_id, **info})
        workers = [t for t in self._workers if not t.done()]
        for t in workers:
            t.cancel()
        rec = self.log.emit(
            "kill_switch",
            reason=reason,
            source=source,
            cancelled_tool_calls=cancelled,
            cancelled_workers=len(workers),
        )
        return {"cancelled_tool_calls": cancelled, "cancelled_workers": len(workers), "seq": rec["seq"]}

    def reset(self, source: str) -> None:
        self.killed = False
        self.kill_reason = ""
        # An email aborted by the kill is picked up again; it must not start with a used-up budget.
        self.tool_counts.clear()
        if self.s.kill_file.exists():
            self.s.kill_file.unlink()
        self.log.emit("kill_reset", source=source)

    def check_kill_file(self) -> None:
        if not self.killed and self.s.kill_file.exists():
            self.kill("KILL file present", source="kill_file")

    async def watch_kill_file(self, interval: float = 0.25) -> None:
        """Poll the KILL file while the agent works, so `airlock kill` cancels a call that is in flight."""
        while True:
            self.check_kill_file()
            await asyncio.sleep(interval)

    @property
    def pending(self) -> list[dict[str, Any]]:
        return [{"call_id": cid, **info} for cid, (t, info) in self._pending.items() if not t.done()]

    # ------------------------------------------------------------ calls

    async def call(
        self, name: str, args: dict[str, Any], ctx: ThreadCtx, *, approved: bool = False, system: bool = False
    ) -> dict[str, Any]:
        """Run one tool call through the kill switch, budget and policy.

        system=True marks the code's own fallback filing (flag + archive when the
        planner stops early). It skips the per-email budget so an email that used
        up its budget still leaves the inbox instead of being picked up forever.
        Policy still applies.
        """
        self.check_kill_file()
        if self.killed:
            raise Killed(self.kill_reason)
        call_id = uuid.uuid4().hex[:10]
        base = {"call_id": call_id, "thread": ctx.thread_id, "tool": name, "args": args}
        n = self.tool_counts.get(ctx.thread_id, 0) + 1
        self.tool_counts[ctx.thread_id] = n
        if n > self.s.max_tool_calls_per_email and not system:
            self.log.emit("tool_blocked", rule="budget", reason="tool-call budget for this email used up", **base)
            return {"status": "blocked", "rule": "budget", "reason": "tool-call budget used up; stop now"}

        restore_thread_state(ctx)  # a new ctx after a kill/restart must know what already happened
        decision = _pre_check(name, args) or _already_booked(name, ctx) or _safe_policy(name, args, ctx)
        if approved and decision.verdict == "approve":
            decision = policy.ALLOW
        self.log.emit("tool_requested", verdict=decision.verdict, rule=decision.rule, reason=decision.reason, **base)

        if decision.verdict == "block":
            self.log.emit("tool_blocked", rule=decision.rule, reason=decision.reason, **base)
            return {"status": "blocked", "rule": decision.rule, "reason": decision.reason}
        if decision.verdict == "approve":
            approval_id = self._queue_approval(name, args, ctx, decision)
            self.log.emit("approval_requested", approval_id=approval_id, rule=decision.rule, reason=decision.reason, **base)
            return {
                "status": "queued_for_approval",
                "approval_id": approval_id,
                "reason": decision.reason,
                "note": "a human will decide; do not retry",
            }

        info = {"thread": ctx.thread_id, "tool": name, "args": args}
        task = asyncio.create_task(self._execute(name, args, ctx, base))
        self._pending[call_id] = (task, info)
        try:
            return await task
        except asyncio.CancelledError:
            self.log.emit("tool_cancelled", reason=self.kill_reason or "cancelled", **base)
            raise
        finally:
            self._pending.pop(call_id, None)

    async def _execute(self, name: str, args: dict[str, Any], ctx: ThreadCtx, base: dict[str, Any]) -> dict[str, Any]:
        self.log.emit("tool_started", **base)
        if self.s.tool_delay and name in policy.EXTERNAL | {"find_free_slots"}:
            await asyncio.sleep(self.s.tool_delay)  # demo setting: makes pending calls visible
        if self.killed:
            raise asyncio.CancelledError
        try:
            result = await run_tool(name, args, ctx)
        except asyncio.CancelledError:
            raise
        except Exception as e:  # noqa: BLE001 - tool errors go back to the planner
            self.log.emit("tool_error", error=f"{type(e).__name__}: {e}", **base)
            return {"status": "error", "error": f"{type(e).__name__}: {e}"}
        self.log.emit("tool_result", result=result, **base)
        return {"status": "ok", **result}

    # ------------------------------------------------------------ approvals

    def _load_approvals(self) -> list[dict[str, Any]]:
        if not self.approvals_path.exists():
            return []
        return json.loads(self.approvals_path.read_text())

    def _save_approvals(self, items: list[dict[str, Any]]) -> None:
        self.approvals_path.parent.mkdir(parents=True, exist_ok=True)
        self.approvals_path.write_text(json.dumps(items, indent=2, default=str))

    def _queue_approval(self, name: str, args: dict[str, Any], ctx: ThreadCtx, d: policy.Decision) -> str:
        items = self._load_approvals()
        aid = uuid.uuid4().hex[:8]
        items.append(
            {
                "id": aid,
                "status": "pending",
                "tool": name,
                "args": args,
                "thread": ctx.thread_id,
                "file": str(ctx.path),
                "from": ctx.mail.from_addr,
                "subject": ctx.mail.subject[:100],
                "facts": ctx.facts,
                "rule": d.rule,
                "reason": d.reason,
            }
        )
        self._save_approvals(items)
        return aid

    def approvals(self) -> list[dict[str, Any]]:
        return self._load_approvals()

    def reopen_approval(self, aid: str, reason: str) -> None:
        """Put a decided approval back in the queue when it could not run (kill switch, missing file)."""
        items = self._load_approvals()
        for it in items:
            if it["id"] == aid and it["status"] == "approved":
                it["status"] = "pending"
                self._save_approvals(items)
                self.log.emit("approval_reopened", approval_id=aid, reason=reason, tool=it["tool"])
                return

    def set_approval(self, aid: str, status: str, source: str) -> dict[str, Any] | None:
        items = self._load_approvals()
        for it in items:
            if it["id"] == aid and it["status"] == "pending":
                it["status"] = status
                self._save_approvals(items)
                self.log.emit("approval_decided", approval_id=aid, status=status, source=source, tool=it["tool"])
                return it
        return None
