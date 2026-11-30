"""Command line: airlock run | seed | kill | reset | approve | deny | verify | trace | trap."""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import shutil
import socket
import sys
import urllib.error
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


_RUN_NAME = re.compile(r"\d{8}T\d{6}Z")


def _latest_run(settings) -> Path:
    """Newest `airlock run` (timestamp-named); trap-* and redteam-* dirs only if there is nothing else."""
    runs = [p for p in settings.runs.glob("*") if (p / "audit.jsonl").exists()]
    if not runs:
        sys.exit("no runs yet")
    real = sorted(p for p in runs if _RUN_NAME.fullmatch(p.name))
    if real:
        return real[-1]
    return max(runs, key=lambda p: (p / "audit.jsonl").stat().st_mtime)


def _resolve_run(settings, arg: str | None) -> Path:
    """A run directory from nothing (latest), a path, an audit.jsonl path, or a bare run name under runs/."""
    if not arg:
        return _latest_run(settings)
    for cand in (Path(arg), settings.runs / arg):
        if cand.is_file() and cand.name == "audit.jsonl":
            return cand.parent
        if (cand / "audit.jsonl").is_file():
            return cand
    sys.exit(f"no such run: {arg} (looked for {arg}/audit.jsonl and {settings.runs / arg}/audit.jsonl)")


def _port_busy(port: int) -> bool:
    with socket.socket() as s:
        # Same option the servers use: a port in TIME_WAIT from the last run is not "busy".
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", port))
        except OSError:
            return True
    return False


# ---------------------------------------------------------------- run


async def _run(args) -> None:
    import uvicorn

    from . import imap_source
    from .agent import Agent
    from .app import create_app
    from .smtp_sink import start_sink

    s = load_settings()
    if problem := imap_source.config_problem(s):
        sys.exit(problem)
    if args.obedient:
        s.obedient = True
    if s.smtp_host in ("127.0.0.1", "localhost") and _port_busy(s.smtp_port):
        sys.exit(f"port {s.smtp_port} busy (SMTP sink); set AIRLOCK_SMTP_PORT to a free port, or stop the other airlock")
    if not args.once and _port_busy(s.dashboard_port):
        sys.exit(f"port {s.dashboard_port} busy (dashboard); set AIRLOCK_PORT to a free port, or stop the other airlock")
    run_dir = _new_run_dir(s)
    agent = Agent(s, run_dir)
    try:
        sink = start_sink(s.outbox, s.smtp_port, agent.log) if s.smtp_host in ("127.0.0.1", "localhost") else None
    except (OSError, RuntimeError) as e:  # lost a race for the port after the check above
        sys.exit(f"cannot start the SMTP sink on port {s.smtp_port} ({e}); set AIRLOCK_SMTP_PORT to a free port")
    print(f"Airlock  mode={s.mode}  obedient={s.obedient}  run={run_dir}", flush=True)
    imap_on = imap_source.is_configured(s)
    if imap_on:
        print(f"real mailbox: {s.imap_user} on {s.imap_host} ({s.imap_folder}), polled over TLS", flush=True)
    def killed() -> bool:  # plain reads only: this runs in the IMAP thread
        return agent.gateway.killed or s.kill_file.exists()

    try:
        if args.once:
            if imap_on:
                await asyncio.to_thread(imap_source.fetch_unseen, s, agent.log, is_killed=killed)
            await agent.watch(once=True)
            u = agent.llm.usage
            print(
                f"done: {agent.processed} emails, {u.calls} LLM calls, {u.prompt_tokens + u.completion_tokens} tokens",
                flush=True,
            )
            print(f"trace: airlock trace {run_dir}", flush=True)
            return
        app = create_app(agent)
        server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=s.dashboard_port, log_level="warning"))
        print(f"dashboard: http://127.0.0.1:{s.dashboard_port}   inbox: {s.inbox}", flush=True)
        print("kill switch: dashboard button, `airlock kill`, or create sandbox/KILL", flush=True)
        watcher = asyncio.create_task(agent.watch())
        kill_poller = asyncio.create_task(agent.gateway.watch_kill_file())  # `airlock kill` while a call is in flight
        poller = asyncio.create_task(imap_source.poll_forever(s, agent.log, is_killed=killed)) if imap_on else None
        try:
            await server.serve()
        finally:
            if poller:
                poller.cancel()
            kill_poller.cancel()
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
        box = s.sandbox.resolve()
        if box == Path.home().resolve() or box.parent == box or box == s.root.resolve() or box in s.root.resolve().parents:
            sys.exit(f"refusing to wipe {box}: AIRLOCK_SANDBOX must be a folder made for the sandbox")
        shutil.rmtree(box)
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


def _post_or_exit(path: str) -> dict:
    """Like _post, but a dead dashboard or an HTTP error ends with one clear line."""
    s = load_settings()
    try:
        return _post(path)
    except urllib.error.HTTPError as e:
        try:
            detail = json.loads(e.read()).get("detail", "")
        except (ValueError, AttributeError):
            detail = ""
        sys.exit(f"dashboard refused ({e.code}): {detail or e.reason}")
    except OSError:
        sys.exit(f"dashboard not running on port {s.dashboard_port}; start it with `airlock run`")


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
    print(json.dumps(_post_or_exit(f"/api/approvals/{args.id}/{decision}"), indent=1, default=str))


def cmd_verify(args) -> None:
    s = load_settings()
    run = _resolve_run(s, args.run)
    rep = verify_chain(run / "audit.jsonl")
    if rep.ok:
        note = "" if rep.anchored else "; no anchor file, so a cut tail cannot be detected"
        print(f"OK: {rep.count} events, hash chain intact{note} ({run / 'audit.jsonl'})")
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
        if c.get("data_problems"):
            bits.append(f"BROKEN DATA: {len(c['data_problems'])} problem(s)")
        return f"{t}  checks   " + " | ".join(bits)
    if k == "data_problems":
        lines = [f"{t}  ⚠ data   {len(e['problems'])} broken record(s), flagged for a human"]
        for p in e["problems"][:8]:
            lines.append(f"{t}  ⚠ {p.get('kind', '?')}: {p.get('detail', '')}  «{str(p.get('record', ''))[:90]}»")
        if len(e["problems"]) > 8:
            lines.append(f"{t}  ⚠ ... and {len(e['problems']) - 8} more")
        return "\n".join(lines)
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
    if k in ("email_failed", "email_aborted", "budget_stop", "replay_drift", "llm_error", "rate_limit_wait",
             "approval_failed", "park_failed", "log_recovered"):
        rest = {kk: v for kk, v in e.items() if kk not in ("seq", "ts", "kind", "prev", "hash")}
        return f"{t}  {k:8} {json.dumps(rest, default=str)[:200]}"
    return None


def cmd_trace(args) -> None:
    s = load_settings()
    run = _resolve_run(s, args.run)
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
