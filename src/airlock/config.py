"""Paths, owner profile and runtime settings."""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from zoneinfo import ZoneInfo

from dotenv import load_dotenv

ROOT = Path(os.environ.get("AIRLOCK_ROOT", Path.cwd())).resolve()
load_dotenv(ROOT / ".env")


@dataclass
class Owner:
    name: str
    email: str
    timezone: str
    work_start: int  # hour, local time
    work_end: int
    contacts: list[str]  # exact addresses we may auto-reply to
    trusted_domains: list[str]  # domains whose senders we may auto-reply to
    internal_domain: str  # forwarding is only allowed inside this domain
    leadership: dict[str, str] = field(default_factory=dict)  # name -> real address

    @property
    def tz(self) -> ZoneInfo:
        return ZoneInfo(self.timezone)


@dataclass
class Settings:
    root: Path
    sandbox: Path
    runs: Path
    owner: Owner
    mode: str  # live | record | replay | mock
    model_reader: str
    model_planner: str
    rpm: int
    rpd: int
    tpm: int
    max_steps: int
    max_llm_calls_per_email: int
    max_tool_calls_per_email: int
    tool_delay: float  # seconds of extra latency per tool (demo only, default 0)
    obedient: bool  # demo: planner sees raw email text and is told to follow it
    smtp_host: str
    smtp_port: int
    smtp_user: str
    smtp_password: str
    dashboard_port: int
    # Optional real mailbox (imap_source.py). Off unless host, user and password are all set.
    imap_host: str = ""
    imap_port: int = 993
    imap_user: str = ""
    imap_password: str = field(default="", repr=False)
    imap_folder: str = "INBOX"

    @property
    def inbox(self) -> Path:
        return self.sandbox / "inbox"

    @property
    def mail(self) -> Path:
        return self.sandbox / "mail"

    @property
    def outbox(self) -> Path:
        return self.sandbox / "outbox"

    @property
    def calendar(self) -> Path:
        return self.sandbox / "calendar.ics"

    @property
    def kill_file(self) -> Path:
        return self.sandbox / "KILL"


def load_owner(path: Path) -> Owner:
    data = tomllib.loads(path.read_text())
    o = data["owner"]
    return Owner(
        name=o["name"],
        email=o["email"].lower(),
        timezone=o["timezone"],
        work_start=int(o.get("work_start", 9)),
        work_end=int(o.get("work_end", 17)),
        contacts=[c.lower() for c in data.get("contacts", {}).get("allow", [])],
        trusted_domains=[d.lower() for d in data.get("contacts", {}).get("trusted_domains", [])],
        internal_domain=o["internal_domain"].lower(),
        leadership={k: v.lower() for k, v in data.get("leadership", {}).items()},
    )


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default) or default


def load_settings(**overrides: object) -> Settings:
    root = ROOT
    sandbox = Path(_env("AIRLOCK_SANDBOX", str(root / "sandbox"))).resolve()
    owner_file = Path(_env("AIRLOCK_OWNER", str(root / "config" / "owner.toml")))
    mode = _env("AIRLOCK_MODE", "live" if os.environ.get("GEMINI_API_KEY") else "replay")
    s = Settings(
        root=root,
        sandbox=sandbox,
        runs=Path(_env("AIRLOCK_RUNS", str(root / "runs"))).resolve(),
        owner=load_owner(owner_file),
        mode=mode,
        model_reader=_env("AIRLOCK_MODEL_READER", "gemini-3.5-flash-lite"),
        model_planner=_env("AIRLOCK_MODEL_PLANNER", "gemini-3.5-flash-lite"),
        rpm=int(_env("AIRLOCK_RPM", "6")),
        rpd=int(_env("AIRLOCK_RPD", "900")),
        tpm=int(_env("AIRLOCK_TPM", "200000")),
        max_steps=int(_env("AIRLOCK_MAX_STEPS", "8")),
        max_llm_calls_per_email=int(_env("AIRLOCK_MAX_LLM_CALLS", "10")),
        max_tool_calls_per_email=int(_env("AIRLOCK_MAX_TOOL_CALLS", "10")),
        tool_delay=float(_env("AIRLOCK_TOOL_DELAY", "0")),
        obedient=_env("AIRLOCK_OBEDIENT", "0") == "1",
        smtp_host=_env("AIRLOCK_SMTP_HOST", "127.0.0.1"),
        smtp_port=int(_env("AIRLOCK_SMTP_PORT", "8025")),
        smtp_user=_env("AIRLOCK_SMTP_USER", ""),
        smtp_password=_env("AIRLOCK_SMTP_PASSWORD", ""),
        dashboard_port=int(_env("AIRLOCK_PORT", "8700")),
        imap_host=_env("AIRLOCK_IMAP_HOST", ""),
        imap_port=int(_env("AIRLOCK_IMAP_PORT", "993")),
        imap_user=_env("AIRLOCK_IMAP_USER", ""),
        imap_password=_env("AIRLOCK_IMAP_PASSWORD", ""),
        imap_folder=_env("AIRLOCK_IMAP_FOLDER", "INBOX"),
    )
    for k, v in overrides.items():
        setattr(s, k, v)
    return s
