"""app.py: the dashboard's kill switch and approvals must not be reachable from other web pages."""

from __future__ import annotations

import asyncio
import json
import shutil
from typing import Any

import pytest
from conftest import REPO

from airlock import app as app_mod
from airlock.agent import Agent
from airlock.audit import AuditLog
from airlock.mail import parse_file

PORT = 8700
LOCAL = f"127.0.0.1:{PORT}"


async def asgi(app, method: str, path: str, headers: dict[str, str] | None = None) -> tuple[int, Any]:
    hdrs = {"host": LOCAL, **(headers or {})}
    scope = {
        "type": "http",
        "method": method,
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": [(k.lower().encode(), v.encode()) for k, v in hdrs.items()],
        "server": ("127.0.0.1", PORT),
        "client": ("127.0.0.1", 50000),
        "scheme": "http",
        "http_version": "1.1",
    }
    sent: list[dict] = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(msg):
        sent.append(msg)

    await app(scope, receive, send)
    status = next(m["status"] for m in sent if m["type"] == "http.response.start")
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    try:
        return status, json.loads(body)
    except ValueError:
        return status, body


@pytest.fixture
def agent(settings, tmp_path):
    settings.dashboard_port = PORT
    return Agent(settings, tmp_path / "run")


@pytest.fixture
def app(agent):
    return app_mod.create_app(agent)


async def test_cross_site_page_cannot_press_kill(app, agent):
    # A simple cross-site POST needs no CORS preflight, so any web page could hit the kill switch
    # (or reset it, to defeat a kill).
    status, _ = await asgi(app, "POST", "/api/kill", {"origin": "http://evil.example"})
    assert status == 403 and not agent.gateway.killed


async def test_cross_site_page_cannot_reset_after_kill(app, agent):
    agent.gateway.kill("operator", source="test")
    status, _ = await asgi(app, "POST", "/api/reset", {"origin": "null"})
    assert status == 403 and agent.gateway.killed


async def test_dns_rebinding_host_is_refused(app, agent):
    status, _ = await asgi(app, "POST", "/api/kill", {"host": f"rebind.evil.example:{PORT}"})
    assert status == 403 and not agent.gateway.killed
    status, _ = await asgi(app, "GET", "/api/state", {"host": "rebind.evil.example"})
    assert status == 403


@pytest.mark.parametrize("origin", [None, f"http://{LOCAL}", f"http://localhost:{PORT}"])
async def test_cli_and_own_dashboard_still_work(app, agent, origin):
    # `airlock kill` sends no Origin header; the dashboard page sends its own.
    headers = {"origin": origin} if origin else {}
    status, _ = await asgi(app, "POST", "/api/kill", headers)
    assert status == 200 and agent.gateway.killed
    status, _ = await asgi(app, "POST", "/api/reset", headers)
    assert status == 200 and not agent.gateway.killed


async def test_state_works_on_localhost_host_header(app):
    status, body = await asgi(app, "GET", "/api/state", {"host": f"localhost:{PORT}"})
    assert status == 200 and body["killed"] is False


# ------------------------------------------------------------ approvals vs kill


def _park_reply(agent, tmp_path):
    """Queue a reply to an unknown sender for approval, on a real .eml file."""
    from airlock.checks import run_checks
    from airlock.tools import ThreadCtx

    src = REPO / "fixtures" / "demo" / "03-cold-intro.eml"
    inbox = agent.s.inbox
    inbox.mkdir(parents=True, exist_ok=True)
    eml = inbox / src.name
    shutil.copy(src, eml)
    mail = parse_file(eml)
    checks, _ = run_checks(mail, agent.s.owner)
    ctx = ThreadCtx(
        thread_id=eml.stem, path=eml, mail=mail, checks=checks, facts={}, settings=agent.s, calendar=agent.calendar,
        now_fn=agent.now,
    )
    return asyncio.create_task(agent.gateway.call("send_reply", {"template": "acknowledge"}, ctx))


async def test_approve_while_killed_keeps_the_approval_pending(app, agent, tmp_path):
    out = await _park_reply(agent, tmp_path)
    aid = out["approval_id"]
    agent.gateway.kill("operator", source="test")
    status, _ = await asgi(app, "POST", f"/api/approvals/{aid}/approve")
    # It used to mark the approval "approved", then 500 on Killed: the human's decision was lost.
    assert status == 409
    assert [a["status"] for a in agent.gateway.approvals()] == ["pending"]


async def test_kill_during_approved_call_reopens_the_approval(app, agent, tmp_path):
    agent.s.tool_delay = 5.0
    out = await _park_reply(agent, tmp_path)
    aid = out["approval_id"]
    req = asyncio.create_task(asgi(app, "POST", f"/api/approvals/{aid}/approve"))
    for _ in range(200):
        if agent.gateway.pending:
            break
        await asyncio.sleep(0.01)
    assert agent.gateway.pending
    agent.gateway.kill("operator", source="test")
    status, body = await asyncio.wait_for(req, timeout=3)
    assert status == 200 and body["ok"] is False and body["cancelled"] is True
    assert [a["status"] for a in agent.gateway.approvals()] == ["pending"]
    assert list(agent.s.outbox.glob("*.eml")) == []


# ------------------------------------------------------------ SSE


async def test_event_stream_has_no_duplicates(tmp_path):
    log = AuditLog(tmp_path / "a.jsonl")
    q = log.subscribe()
    for i in range(3):  # emitted after subscribing but before the replay: they reach both paths
        log.emit("e", i=i)
    seen = []
    async for chunk in app_mod.event_stream(log, q, keepalive=0.05):
        if chunk.startswith("data:"):
            seen.append(json.loads(chunk[5:])["seq"])
        else:
            break
    assert seen == [1, 2, 3]


async def test_codespaces_forwarded_host_is_allowed(agent, monkeypatch):
    monkeypatch.setenv("CODESPACE_NAME", "fuzzy-train-abc")
    monkeypatch.setenv("GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN", "app.github.dev")
    cs_app = app_mod.create_app(agent)
    host = f"fuzzy-train-abc-{PORT}.app.github.dev"
    status, _ = await asgi(cs_app, "GET", "/api/state", {"host": host})
    assert status == 200
    status, _ = await asgi(cs_app, "POST", "/api/kill", {"host": host, "origin": f"https://{host}"})
    assert status == 200
    status, _ = await asgi(cs_app, "POST", "/api/kill", {"host": host, "origin": "https://evil.example"})
    assert status == 403
