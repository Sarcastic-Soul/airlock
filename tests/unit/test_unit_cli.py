"""cli.py: commands fail with one clear line, not a traceback; run resolution; unbuffered banner."""

from __future__ import annotations

import io
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from conftest import OWNER_TOML

from airlock import cli
from airlock.audit import AuditLog


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _run_cli(monkeypatch, *argv: str) -> None:
    monkeypatch.setattr(sys, "argv", ["airlock", *argv])
    cli.main()


def _exit_message(exc: pytest.ExceptionInfo[SystemExit]) -> str:
    code = exc.value.code
    assert code not in (0, None), "must exit non-zero"
    return str(code)


def _make_run(settings, name: str, events: int = 3) -> Path:
    d = settings.runs / name
    log = AuditLog(d / "audit.jsonl")
    for i in range(events):
        log.emit("tool_requested", tool="check_time", args={}, verdict="allow", rule="ok", n=i)
    return d


# ------------------------------------------------------------ approve / deny


def test_approve_without_dashboard_is_one_clear_line(settings, monkeypatch, capsys):
    monkeypatch.setenv("AIRLOCK_PORT", str(_free_port()))  # nothing listens here
    with pytest.raises(SystemExit) as exc:
        _run_cli(monkeypatch, "approve", "abc123")
    msg = _exit_message(exc)
    assert "dashboard" in msg and "airlock run" in msg and "Traceback" not in msg


def test_approve_unknown_id_reports_the_server_reason(settings, monkeypatch):
    def fake(req, timeout=None):
        raise urllib.error.HTTPError(
            req.full_url, 404, "Not Found", {}, io.BytesIO(b'{"detail":"no pending approval with that id"}')
        )

    monkeypatch.setattr(urllib.request, "urlopen", fake)
    with pytest.raises(SystemExit) as exc:
        _run_cli(monkeypatch, "deny", "nope")
    assert "no pending approval with that id" in _exit_message(exc)


# ------------------------------------------------------------ verify / trace


def test_verify_missing_run_fails(settings, monkeypatch):
    with pytest.raises(SystemExit) as exc:
        _run_cli(monkeypatch, "verify", "bogus")
    assert "bogus" in _exit_message(exc)


def test_verify_accepts_bare_run_name_and_file_path(settings, monkeypatch, capsys):
    run = _make_run(settings, "20261129T010101Z")
    _run_cli(monkeypatch, "verify", run.name)
    assert "OK: 3 events" in capsys.readouterr().out
    _run_cli(monkeypatch, "verify", str(run / "audit.jsonl"))
    assert "OK: 3 events" in capsys.readouterr().out


def test_verify_reports_cut_tail(settings, monkeypatch, capsys):
    run = _make_run(settings, "20261129T010101Z", events=5)
    p = run / "audit.jsonl"
    p.write_text("".join(p.read_text().splitlines(keepends=True)[:3]))
    with pytest.raises(SystemExit):
        _run_cli(monkeypatch, "verify", run.name)
    assert "BROKEN" in capsys.readouterr().out


def test_trace_missing_run_fails(settings, monkeypatch):
    with pytest.raises(SystemExit) as exc:
        _run_cli(monkeypatch, "trace", "bogus")
    assert "bogus" in _exit_message(exc)


def test_trace_accepts_bare_run_name(settings, monkeypatch, capsys):
    run = _make_run(settings, "20261129T010101Z")
    _run_cli(monkeypatch, "trace", run.name)
    assert "check_time" in capsys.readouterr().out


def test_default_run_is_newest_timestamped_run_not_trap_or_redteam(settings, monkeypatch, capsys):
    _make_run(settings, "20261129T010101Z")
    newest = _make_run(settings, "20261129T020202Z")
    _make_run(settings, "trap-normal-20261129T000000Z")
    _make_run(settings, "redteam-20261128T000000Z")
    assert cli._latest_run(settings) == newest


def test_default_run_falls_back_to_other_runs_when_no_timestamped_one(settings):
    only = _make_run(settings, "redteam-20261128T000000Z")
    assert cli._latest_run(settings) == only


# ------------------------------------------------------------ run: banner and busy ports


def _env(tmp_path: Path, **extra: str) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("AIRLOCK_") and k != "GEMINI_API_KEY"}
    env.update(
        AIRLOCK_MODE="replay",
        AIRLOCK_ROOT=str(tmp_path / "root"),
        AIRLOCK_SANDBOX=str(tmp_path / "sb"),
        AIRLOCK_RUNS=str(tmp_path / "runs"),
        AIRLOCK_OWNER=str(OWNER_TOML),
        AIRLOCK_PORT=str(_free_port()),
        AIRLOCK_SMTP_PORT=str(_free_port()),
        **extra,
    )
    (tmp_path / "root").mkdir(exist_ok=True)
    return env


def test_run_banner_is_flushed_when_stdout_is_a_pipe(tmp_path):
    p = subprocess.Popen(
        [sys.executable, "-m", "airlock.cli", "run"], env=_env(tmp_path), stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    try:
        deadline = time.time() + 15
        first = b""
        while time.time() < deadline and b"dashboard:" not in first:
            first += os.read(p.stdout.fileno(), 4096)  # blocks until the child flushes
        assert b"Airlock" in first and b"dashboard: http://127.0.0.1:" in first
    finally:
        p.terminate()
        p.wait(timeout=10)


@pytest.mark.parametrize(("var", "hint"), [("AIRLOCK_SMTP_PORT", "AIRLOCK_SMTP_PORT"), ("AIRLOCK_PORT", "AIRLOCK_PORT")])
def test_busy_port_is_a_clear_message(tmp_path, var, hint):
    env = _env(tmp_path)
    blocker = socket.socket()
    blocker.bind(("127.0.0.1", int(env[var])))
    blocker.listen()
    try:
        r = subprocess.run(
            [sys.executable, "-m", "airlock.cli", "run"],
            env=env,
            capture_output=True,
            text=True,
            timeout=12,
            check=False,
        )
    finally:
        blocker.close()
    assert r.returncode != 0
    assert "busy" in r.stderr and hint in r.stderr and "Traceback" not in r.stderr


def test_sink_port_is_reusable_right_after_a_session(tmp_path):
    # Restarting `airlock run` at once used to be refused: the port was in TIME_WAIT and the
    # busy-port check (a plain bind) treated that as "another airlock is running".
    import smtplib

    from airlock.smtp_sink import start_sink

    port = _free_port()
    for _ in range(2):
        assert not cli._port_busy(port)
        sink = start_sink(tmp_path / "outbox", port)
        with smtplib.SMTP("127.0.0.1", port) as c:
            c.sendmail("a@b.example", ["c@d.example"], "Subject: x\r\n\r\nhi")
        sink.stop()
    assert len(list((tmp_path / "outbox").glob("*.eml"))) == 2


def test_port_busy_is_true_for_a_live_listener():
    with socket.socket() as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen()
        assert cli._port_busy(srv.getsockname()[1])


@pytest.mark.parametrize("target", ["/", "~", ".."])
def test_seed_fresh_refuses_to_wipe_unsafe_sandbox(settings, monkeypatch, target):
    removed: list = []
    monkeypatch.setattr(cli.shutil, "rmtree", lambda p, *a, **k: removed.append(p))
    sandbox = {"/": "/", "~": str(Path.home()), "..": str(settings.root.parent)}[target]
    monkeypatch.setenv("AIRLOCK_SANDBOX", sandbox)
    with pytest.raises(SystemExit) as exc:
        _run_cli(monkeypatch, "seed", "--fresh")
    assert "refusing" in _exit_message(exc)
    assert removed == []
