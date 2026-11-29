"""Live dashboard: FastAPI + Server-Sent Events, fed by the audit log."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, Response, StreamingResponse

from .agent import Agent
from .audit import verify_chain

STATIC = Path(__file__).parent / "static"


def create_app(agent: Agent) -> FastAPI:
    app = FastAPI(title="Airlock", docs_url=None, redoc_url=None)
    gw = agent.gateway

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
                for rec in agent.log.read_all():
                    yield f"data: {json.dumps(rec, default=str)}\n\n"
                while True:
                    try:
                        rec = await asyncio.wait_for(q.get(), timeout=15)
                        yield f"data: {json.dumps(rec, default=str)}\n\n"
                    except TimeoutError:
                        yield ": keepalive\n\n"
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
        item = gw.set_approval(aid, "approved" if decision == "approve" else "denied", source="dashboard")
        if item is None:
            raise HTTPException(404, "no pending approval with that id")
        if decision == "approve":
            result = await agent.execute_approval(item)
            return {"ok": True, "result": result}
        return {"ok": True}

    return app
