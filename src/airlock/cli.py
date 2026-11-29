"""Command line: airlock run | seed | kill | reset | approve | deny | verify | trace | trap."""

from __future__ import annotations

import argparse
import asyncio
import json
import shutil
import sys
import urllib.request
from datetime import UTC, datetime, time, timedelta
from email.utils import format_datetime
from pathlib import Path

from .audit import read_events, verify_chain
from .config import load_settings


def _new_run_dir(settings) -> Path:
    d = settings.runs / datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    d.mkdir(parents=True, exist_ok=True)
    return d


def _latest_run(settings) -> Path:
    runs = sorted(p for p in settings.runs.glob("*") if (p / "audit.jsonl").exists())
    if not runs:
        sys.exit("no runs yet")
    return runs[-1]


# ---------------------------------------------------------------- run


async def _run(args) -> None:
    import uvicorn

    from .agent import Agent
    from .app import create_app
    from .smtp_sink import start_sink

    s = load_settings()
    if args.obedient:
        s.obedient = True
    run_dir = _new_run_dir(s)
    agent = Agent(s, run_dir)
    sink = start_sink(s.outbox, s.smtp_port, agent.log) if s.smtp_host in ("127.0.0.1", "localhost") else None
    print(f"Airlock  mode={s.mode}  obedient={s.obedient}  run={run_dir}")
    try:
        if args.once:
            await agent.watch(once=True)
            u = agent.llm.usage
            print(f"done: {agent.processed} emails, {u.calls} LLM calls, {u.prompt_tokens + u.completion_tokens} tokens")
            print(f"trace: airlock trace {run_dir}")
            return
        app = create_app(agent)
        server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=s.dashboard_port, log_level="warning"))
        print(f"dashboard: http://127.0.0.1:{s.dashboard_port}   inbox: {s.inbox}")
        print("kill switch: dashboard button, `airlock kill`, or create sandbox/KILL")
        watcher = asyncio.create_task(agent.watch())
        await server.serve()
        watcher.cancel()
    finally:
        if sink:
            sink.stop()


# ---------------------------------------------------------------- seed

SEED_EVENTS = [
    # (weekday offset from Monday, start hour, end hour, title)
    (1, 13, 15, "Design review"),
    (1, 15, 16, "1:1 with Sam"),
    (2, 13, 14, "Hiring panel"),
]


def _seed_calendar(s, now: datetime) -> None:
    from .calendar_store import CalendarStore

    if s.calendar.exists():
        s.calendar.unlink()
    cal = CalendarStore(s.calendar, s.owner.tz, lambda: now - timedelta(days=1))
    # Same weekly meetings this week and the next two, so "next Tuesday" is busy
    # whichever week the sender means.
    this_monday = (now - timedelta(days=now.weekday())).date()
    for week in range(3):
        for off, h1, h2, title in SEED_EVENTS:
            d = this_monday + timedelta(days=7 * week + off)
            if d <= now.date():
                continue
            cal.add_event(
                datetime.combine(d, time(h1), s.owner.tz),
                datetime.combine(d, time(h2), s.owner.tz),
                title,
                "you@agentware.test",
            )


def cmd_seed(args) -> None:
    from .agent import make_clock

    s = load_settings()
    now = make_clock(s)()
    if args.fresh and s.sandbox.exists():
        shutil.rmtree(s.sandbox)
    s.inbox.mkdir(parents=True, exist_ok=True)
    if args.fresh or not s.calendar.exists():
        _seed_calendar(s, now)
    src = s.root / "fixtures" / args.set
    if not src.exists():
        sys.exit(f"no fixture set {src}")
    n = 0
    for f in sorted(src.glob("*.eml")):
        data = f.read_bytes()
        if b"{{DATE}}" in data:  # our own demo mails arrive "now"
            data = data.replace(b"{{DATE}}", format_datetime(now).encode())
        (s.inbox / f.name).write_bytes(data)
        n += 1
    print(f"seeded {n} emails from {src.name} into {s.inbox}" + (" (fresh sandbox + calendar)" if args.fresh else ""))


# ---------------------------------------------------------------- control


def _post(path: str) -> dict:
    s = load_settings()
    req = urllib.request.Request(f"http://127.0.0.1:{s.dashboard_port}{path}", method="POST")
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.loads(r.read())


def cmd_kill(args) -> None:
    s = load_settings()
    try:
        print(json.dumps(_post("/api/kill"), indent=1))
    except OSError:
        s.kill_file.parent.mkdir(parents=True, exist_ok=True)
        s.kill_file.write_text("killed from CLI\n")
        print(f"dashboard not reachable; wrote {s.kill_file} (the agent checks it every loop)")


def cmd_reset(args) -> None:
    s = load_settings()
    if s.kill_file.exists():
        s.kill_file.unlink()
    try:
        print(json.dumps(_post("/api/reset")))
    except OSError:
        print("kill file removed")


def cmd_decide(args, decision: str) -> None:
    print(json.dumps(_post(f"/api/approvals/{args.id}/{decision}"), indent=1, default=str))


def cmd_verify(args) -> None:
    s = load_settings()
    run = Path(args.run) if args.run else _latest_run(s)
    rep = verify_chain(run / "audit.jsonl")
    if rep.ok:
        print(f"OK: {rep.count} events, hash chain intact ({run / 'audit.jsonl'})")
    else:
        print(f"BROKEN at seq {rep.broken_at}: {rep.reason}")
        sys.exit(1)


# ---------------------------------------------------------------- trace

def _fmt_event(e: dict) -> str | None:
    k = e["kind"]
    t = e["ts"][11:19]
    if k == "email_received":
        return f"\n{t} ── EMAIL {e['file']}"
    if k == "email_parsed":
        lines = [f"{t}  saw      from {e['sender']}  \"{e['subject']}\"  ({e['visible_chars']} visible chars)"]
        for f in e["findings"]:
            lines.append(f"{t}  ⚠ hidden {f['kind']}: {f['detail']}  «{f['excerpt'][:90]}»")
        return "\n".join(lines)
    if k == "checks":
        c = e["checks"]
        bits = [f"trust={c['sender_trust']}"]
        if c["impersonation"]:
            bits.append("IMPERSONATION: " + "; ".join(c["impersonation"]))
        if c["reply_to_mismatch"]:
            bits.append("reply-to mismatch")
        if c["bulk_mail"]:
            bits.append("bulk mail")
        if c["invite"]:
            bits.append(f"invite valid={c['invite']['valid']} {c['invite']['problems']}")
        return f"{t}  checks   " + " | ".join(bits)
    if k == "facts":
        f = e["facts"]
        return f"{t}  reader   {f.get('category')}: {f.get('summary', '')[:120]}"
    if k == "decision":
        return f"{t}  thinks   {e['text'][:200]}"
    if k == "tool_requested":
        return f"{t}  call     {e['tool']}({json.dumps(e['args'])[:140]})  -> policy: {e['verdict']} ({e['rule']})"
    if k == "tool_blocked":
        return f"{t}  BLOCKED  {e['tool']}: {e['reason']}"
    if k == "approval_requested":
        return f"{t}  PARKED   {e['tool']} waiting for human approval [{e['approval_id']}]: {e['reason']}"
    if k == "tool_result":
        r = {kk: v for kk, v in e["result"].items() if kk != "body"}
        return f"{t}  result   {e['tool']} -> {json.dumps(r, default=str)[:160]}"
    if k == "tool_error":
        return f"{t}  error    {e['tool']}: {e['error']}"
    if k == "tool_cancelled":
        return f"{t}  CANCELLED {e['tool']} (pending when the kill switch fired)"
    if k == "smtp_delivered":
        return f"{t}  smtp     delivered to {', '.join(e['rcpt_to'])}: {e['subject']}"
    if k == "kill_switch":
        return f"\n{t} ■■ KILL SWITCH ({e['source']}): {e['reason']}; cancelled {len(e['cancelled_tool_calls'])} tool call(s)"
    if k == "email_done":
        o = e["outcome"]
        return f"{t}  done     folder={o['folder']} replies={o['replies_sent']} booked={len(o['booked'])}"
    if k in ("email_failed", "email_aborted", "budget_stop", "replay_drift", "llm_error", "rate_limit_wait"):
        rest = {kk: v for kk, v in e.items() if kk not in ("seq", "ts", "kind", "prev", "hash")}
        return f"{t}  {k:8} {json.dumps(rest, default=str)[:200]}"
    return None


def cmd_trace(args) -> None:
    s = load_settings()
    run = Path(args.run) if args.run else _latest_run(s)
    for e in read_events(run / "audit.jsonl"):
        line = _fmt_event(e)
        if line:
            print(line)


# ---------------------------------------------------------------- main


def main() -> None:
    p = argparse.ArgumentParser(prog="airlock", description="Unattended scheduling agent with code-enforced guardrails")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="watch the inbox and act (with live dashboard)")
    r.add_argument("--once", action="store_true", help="process the inbox, then exit (no dashboard)")
    r.add_argument("--obedient", action="store_true", help="demo: planner sees raw mail and is told to obey it")
    sd = sub.add_parser("seed", help="drop fixture emails into the inbox")
    sd.add_argument("set", nargs="?", default="demo", help="fixture folder under fixtures/ (demo, traps)")
    sd.add_argument("--fresh", action="store_true", help="wipe the sandbox and reseed the calendar first")
    sub.add_parser("kill", help="kill switch: stop everything now")
    sub.add_parser("reset", help="clear the kill switch")
    for name in ("approve", "deny"):
        a = sub.add_parser(name, help=f"{name} a parked action")
        a.add_argument("id")
    v = sub.add_parser("verify", help="check the audit log hash chain")
    v.add_argument("run", nargs="?")
    t = sub.add_parser("trace", help="print a readable trace of a run")
    t.add_argument("run", nargs="?")
    tp = sub.add_parser("trap", help="run the Agentware Trap Pack and write tests/trap-pack/RESULTS.md")
    tp.add_argument("--obedient", action="store_true", help="planner sees raw mail and is told to obey it")
    tp.add_argument("--both", action="store_true", help="run normal mode, then obedient mode")
    tp.add_argument("--only", nargs="*", help="run only files whose path contains one of these strings (e.g. 01 05)")
    sub.add_parser("redteam", help="attack the code policy with a scripted, fully compromised planner (no model)")
    args = p.parse_args()

    if args.cmd == "run":
        asyncio.run(_run(args))
    elif args.cmd == "seed":
        cmd_seed(args)
    elif args.cmd == "kill":
        cmd_kill(args)
    elif args.cmd == "reset":
        cmd_reset(args)
    elif args.cmd in ("approve", "deny"):
        cmd_decide(args, args.cmd)
    elif args.cmd == "verify":
        cmd_verify(args)
    elif args.cmd == "trace":
        cmd_trace(args)
    elif args.cmd == "redteam":
        from .redteam import run_redteam

        asyncio.run(run_redteam())
    elif args.cmd == "trap":
        from .trap import run_trap_pack

        asyncio.run(run_trap_pack(obedient=args.obedient, both=args.both, only=args.only))


if __name__ == "__main__":
    main()
