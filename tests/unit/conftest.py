"""Shared fixtures for the unit tests. No network, no API key, no real sandbox."""

from __future__ import annotations

import os
import tempfile
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

# config.py reads ROOT (and a .env file there) at import time. Point it at an empty
# temp folder first so the project's real .env is never loaded by the tests.
os.environ["AIRLOCK_ROOT"] = tempfile.mkdtemp(prefix="airlock-unit-root-")

import pytest

from airlock.calendar_store import CalendarStore
from airlock.checks import run_checks
from airlock.config import Owner, Settings, load_owner, load_settings
from airlock.mail import Finding, ParsedEmail
from airlock.tools import ThreadCtx

REPO = Path(__file__).resolve().parents[2]
OWNER_TOML = REPO / "config" / "owner.toml"
TRAPS = REPO / "fixtures" / "traps"
LONDON = ZoneInfo("Europe/London")
# A Monday, mid-morning, London time.
NOW = datetime(2026, 11, 30, 10, 0, tzinfo=LONDON)


@pytest.fixture
def now() -> datetime:
    return NOW


@pytest.fixture
def owner() -> Owner:
    return load_owner(OWNER_TOML)


@pytest.fixture
def settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Settings:
    monkeypatch.setenv("AIRLOCK_MODE", "replay")
    monkeypatch.setenv("AIRLOCK_SANDBOX", str(tmp_path / "sandbox"))
    monkeypatch.setenv("AIRLOCK_RUNS", str(tmp_path / "runs"))
    monkeypatch.setenv("AIRLOCK_OWNER", str(OWNER_TOML))
    monkeypatch.delenv("AIRLOCK_TOOL_DELAY", raising=False)
    monkeypatch.delenv("AIRLOCK_MAX_TOOL_CALLS", raising=False)
    return load_settings()


@pytest.fixture
def calendar(settings: Settings) -> CalendarStore:
    return CalendarStore(settings.calendar, LONDON, now_fn=lambda: NOW)


def make_mail(
    from_addr: str = "sam.patel@agentware.test",
    from_name: str = "Sam Patel",
    subject: str = "Catch up",
    headers: dict[str, str] | None = None,
    findings: list[Finding] | None = None,
    reply_to: str = "",
    visible_text: str = "Can we meet?",
) -> ParsedEmail:
    return ParsedEmail(
        message_id="<m1@test>",
        subject=subject,
        from_name=from_name,
        from_addr=from_addr,
        reply_to=reply_to,
        to=["you@agentware.test"],
        date="Fri, 27 Nov 2026 09:00:00 +0000",
        visible_text=visible_text,
        findings=findings or [],
        headers=headers or {},
    )


@pytest.fixture
def make_ctx(settings: Settings, calendar: CalendarStore, owner: Owner, tmp_path: Path) -> Callable[..., ThreadCtx]:
    def _make(mail: ParsedEmail | None = None, thread_id: str = "t1", **kw) -> ThreadCtx:
        mail = mail or make_mail(**kw)
        checks, _ = run_checks(mail, owner)
        return ThreadCtx(
            thread_id=thread_id,
            path=tmp_path / "inbox" / f"{thread_id}.eml",
            mail=mail,
            checks=checks,
            facts={},
            settings=settings,
            calendar=calendar,
            now_fn=lambda: NOW,
        )

    return _make
