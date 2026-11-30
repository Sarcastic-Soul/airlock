"""Live dashboard: FastAPI + Server-Sent Events, fed by the audit log."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse

from .agent import Agent
from .audit import AuditLog, verify_chain
from .gateway import Killed

STATIC = Path(__file__).parent / "static"


async def event_stream(log: AuditLog, q: asyncio.Queue[dict[str, Any]], keepalive: float = 15):
    """History, then live events, each seq once. `q` must be subscribed before this starts, so
    events emitted during the replay are in it; they would otherwise be sent twice."""
    last = 0
    for rec in log.read_all():
        last = max(last, rec.get("seq", 0))
        yield f"data: {json.dumps(rec, default=str)}\n\n"
    while True:
        try:
            rec = await asyncio.wait_for(q.get(), timeout=keepalive)
        except TimeoutError:
            yield ": keepalive\n\n"
            continue
        if rec.get("seq", 0) <= last:
            continue
        last = rec.get("seq", 0)
        yield f"data: {json.dumps(rec, default=str)}\n\n"


def create_app(agent: Agent) -> FastAPI:
    app = FastAPI(title="Airlock", docs_url=None, redoc_url=None)
    gw = agent.gateway
    port = agent.s.dashboard_port
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}", f"[::1]:{port}"}
    origins = {f"http://{h}" for h in hosts}
    # GitHub Codespaces forwards the port under its own HTTPS host name.
    cs_name, cs_domain = os.environ.get("CODESPACE_NAME"), os.environ.get("GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN")
    if cs_name and cs_domain:
        cs_host = f"{cs_name}-{port}.{cs_domain}".lower()
        hosts.add(cs_host)
        origins.add(f"https://{cs_host}")

    @app.middleware("http")
    async def local_only(request: Request, call_next):
        # Another web page can POST to 127.0.0.1 without a CORS preflight (kill, reset, approve), and
        # DNS rebinding can make it look same-origin. Accept only our own Host, and only our own
        # Origin on writes. The CLI and curl send no Origin and still work.
        if request.headers.get("host", "").lower() not in hosts:
            return JSONResponse({"detail": "unexpected Host header"}, status_code=403)
        origin = request.headers.get("origin")
        if request.method not in ("GET", "HEAD", "OPTIONS") and origin is not None and origin.lower() not in origins:
            return JSONResponse({"detail": "cross-origin request refused"}, status_code=403)
        return await call_next(request)

    @app.get("/")
    async def index() -> FileResponse:
        return FileResponse(STATIC / "index.html")

    @app.get("/favicon.ico", include_in_schema=False)
    async def favicon() -> Response:
        return Response(status_code=204)

    @app.get("/api/state")
    async def state() -> dict[str, Any]:
        chain = verify_chain(agent.log.path)
        u = agent.llm.usage
        return {
            "mode": agent.s.mode,
            "obedient": agent.s.obedient,
            "killed": gw.killed,
            "kill_reason": gw.kill_reason,
            "current": agent.current,
            "pending_tool_calls": gw.pending,
            "processed": agent.processed,
            "inbox": sorted(p.name for p in agent.s.inbox.glob("*.eml")),
            "usage": {
                "llm_calls": u.calls,
                "prompt_tokens": u.prompt_tokens,
                "completion_tokens": u.completion_tokens,
                "est_cost_usd": round(u.est_cost_usd, 6),
            },
            "approvals": [a for a in gw.approvals() if a["status"] == "pending"],
            "chain": {"ok": chain.ok, "events": chain.count, "broken_at": chain.broken_at},
            "run_dir": str(agent.run_dir),
        }

    @app.get("/api/events")
    async def events() -> StreamingResponse:
        q = agent.log.subscribe()

        async def stream():
            try:
                async for chunk in event_stream(agent.log, q):
                    yield chunk
            finally:
                agent.log.unsubscribe(q)

        return StreamingResponse(stream(), media_type="text/event-stream", headers={"Cache-Control": "no-cache"})

    @app.post("/api/kill")
    async def kill() -> dict[str, Any]:
        return gw.kill("operator pressed the kill switch", source="dashboard")

    @app.post("/api/reset")
    async def reset() -> dict[str, Any]:
        gw.reset(source="dashboard")
        return {"ok": True}

    @app.post("/api/approvals/{aid}/{decision}")
    async def decide(aid: str, decision: str) -> dict[str, Any]:
        if decision not in ("approve", "deny"):
            raise HTTPException(400, "decision must be approve or deny")
        if decision == "approve" and gw.killed:
            raise HTTPException(409, "the kill switch is on; reset it first. The approval stays pending")
        item = gw.set_approval(aid, "approved" if decision == "approve" else "denied", source="dashboard")
        if item is None:
            raise HTTPException(404, "no pending approval with that id")
        if decision == "approve":
            try:
                result = await agent.execute_approval(item)
            except (Killed, asyncio.CancelledError) as e:
                task = asyncio.current_task()
                if task is not None and task.cancelling():
                    raise  # the server itself is shutting down
                gw.reopen_approval(aid, "kill switch fired before the action finished")
                return {"ok": False, "cancelled": True, "detail": f"{type(e).__name__}: approval is pending again"}
            except Exception as e:
                gw.reopen_approval(aid, f"{type(e).__name__}: {e}")
                raise HTTPException(500, f"approval could not run ({type(e).__name__}: {e}); it is pending again") from e
            return {"ok": True, "result": result}
        return {"ok": True}

    return app
