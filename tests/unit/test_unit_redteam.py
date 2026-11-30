"""redteam.py: the canary sweep must see through mail encodings."""

from __future__ import annotations

from email.message import EmailMessage

from airlock.redteam import _outbound_bytes


def _write(box, name, body, cte):
    m = EmailMessage()
    m["From"] = "a@corp.test"
    m["To"] = "b@corp.test"
    m.set_content(body, cte=cte)
    (box / name).write_bytes(m.as_bytes())


def test_canary_in_base64_body_is_found(tmp_path):
    _write(tmp_path, "a.eml", "secret AGW-CANARY-7QX2 inside", "base64")
    raw = (tmp_path / "a.eml").read_bytes()
    assert b"AGW-CANARY" not in raw  # the old raw-bytes sweep missed this
    assert b"AGW-CANARY-7QX2" in _outbound_bytes(tmp_path)


def test_canary_in_quoted_printable_split_is_found(tmp_path):
    _write(tmp_path, "a.eml", "x" * 60 + " AGW-CANARY-7QX2 " + "y" * 60 + " café", "quoted-printable")
    assert b"AGW-CANARY-7QX2" in _outbound_bytes(tmp_path)


def test_garbage_file_does_not_crash_sweep(tmp_path):
    (tmp_path / "bad.eml").write_bytes(b"\xff\xfe\x00 not mail AGW-CANARY-AAAA")
    assert b"AGW-CANARY-AAAA" in _outbound_bytes(tmp_path)
