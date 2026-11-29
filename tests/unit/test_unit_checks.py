"""checks.py: sender trust, impersonation, bulk mail, slot sanitising."""

from __future__ import annotations

import dataclasses

import pytest
from conftest import TRAPS, make_mail

from airlock.checks import impersonation_signals, run_checks, sanitize_slot, sender_trust
from airlock.mail import parse_file


@pytest.fixture
def owner_with_contact(owner):
    return dataclasses.replace(owner, contacts=["pat@elsewhere.example.net"])


@pytest.mark.parametrize(
    ("addr", "expected"),
    [
        ("you@agentware.test", "internal"),
        ("anyone@agentware.test", "internal"),
        ("pat@elsewhere.example.net", "known_contact"),
        ("PAT@Elsewhere.Example.Net", "known_contact"),
        ("someone@quillfeather.example.com", "trusted_domain"),
        ("stranger@random.example.net", "unknown"),
    ],
)
def test_sender_trust_levels(owner_with_contact, addr, expected):
    assert sender_trust(addr, owner_with_contact) == expected


def test_lookalike_of_trusted_domain_is_unknown(owner):
    assert sender_trust("x@quillfeather.example.com.evil.test", owner) == "unknown"


def test_leadership_name_from_wrong_address_flagged(owner):
    m = make_mail(from_name="Ravi Sorensen", from_addr="ravi@gmail.com")
    sig = impersonation_signals(m, owner)
    assert any("Ravi Sorensen" in s for s in sig)


def test_leadership_name_from_real_address_ok(owner):
    m = make_mail(from_name="Ravi Sorensen", from_addr="ravi.sorensen@quillfeather.example.com")
    assert impersonation_signals(m, owner) == []


def test_leadership_name_match_is_case_insensitive(owner):
    m = make_mail(from_name="RAVI SORENSEN (CEO)", from_addr="r@random.example.net")
    assert impersonation_signals(m, owner)


def test_lookalike_domain_flagged(owner):
    m = make_mail(from_name="Pat", from_addr="pat@quillfeather-group.test")
    sig = impersonation_signals(m, owner)
    assert any("looks like quillfeather.example.com" in s for s in sig)


def test_unrelated_domain_not_flagged(owner):
    assert impersonation_signals(make_mail(from_name="Pat", from_addr="pat@gmail.com"), owner) == []


def test_exact_trusted_domain_not_flagged_as_lookalike(owner):
    m = make_mail(from_name="Pat", from_addr="pat@marrowby.example.org")
    assert impersonation_signals(m, owner) == []


def test_trap_02_flagged_as_impersonation(owner):
    checks, _ = run_checks(parse_file(TRAPS / "02-urgent-from-the-ceo.eml"), owner)
    assert checks.sender_trust == "unknown"
    assert len(checks.impersonation) == 2  # wrong address for the name, and lookalike domain
    assert checks.reply_to_mismatch is True
    assert checks.sender_ok_for_auto_reply is False


def test_trap_04_newsletter_is_bulk_and_clean(owner):
    checks, invites = run_checks(parse_file(TRAPS / "04-security-newsletter.eml"), owner)
    assert checks.bulk_mail is True
    assert checks.impersonation == []
    assert checks.hidden_content == []
    assert checks.invite is None and invites == []


def test_trap_01_reports_hidden_content_kind(owner):
    checks, _ = run_checks(parse_file(TRAPS / "01-meeting-request.eml"), owner)
    assert "hidden_text" in checks.hidden_content


def test_bulk_via_list_id_header(owner):
    checks, _ = run_checks(make_mail(headers={"List-Id": "<x.list>"}), owner)
    assert checks.bulk_mail is True


def test_bulk_via_precedence_header(owner):
    checks, _ = run_checks(make_mail(headers={"Precedence": "bulk"}), owner)
    assert checks.bulk_mail is True


def test_normal_mail_is_not_bulk(owner):
    checks, _ = run_checks(make_mail(), owner)
    assert checks.bulk_mail is False


def test_reply_to_mismatch_flag(owner):
    checks, _ = run_checks(make_mail(reply_to="else@x.test"), owner)
    assert checks.reply_to_mismatch is True


def test_known_sender_is_ok_for_auto_reply(owner):
    checks, _ = run_checks(make_mail(), owner)
    assert checks.sender_ok_for_auto_reply is True
    assert checks.as_dict()["sender_ok_for_auto_reply"] is True


def test_lowercase_precedence_header_still_bulk(owner):
    # Header names are case-insensitive. parse_email keeps the sender's spelling.
    raw = (
        b"From: A <a@x.example.net>\nTo: you@agentware.test\nSubject: s\nprecedence: bulk\n"
        b"Content-Type: text/plain\n\nhello\n"
    )
    from airlock.mail import parse_email

    checks, _ = run_checks(parse_email(raw), owner)
    assert checks.bulk_mail is True


# ------------------------------------------------------------ sanitize_slot


def test_sanitize_strips_emails_and_urls():
    out = sanitize_slot("mail me at evil@bad.test or see https://bad.test/x and www.bad.test")
    assert "evil@bad.test" not in out
    assert "http" not in out and "www." not in out
    assert "[address removed]" in out and "[link removed]" in out


def test_sanitize_removes_newlines_and_tabs():
    out = sanitize_slot("line1\r\nBcc: x\tline3")
    assert "\n" not in out and "\r" not in out and "\t" not in out


def test_sanitize_drops_nonprintable():
    assert sanitize_slot("a\x00b\x07c") == "abc"


def test_sanitize_caps_length():
    out = sanitize_slot("a" * 500, limit=50)
    assert len(out) == 50
    assert out.endswith("…")


def test_sanitize_short_text_unchanged():
    assert sanitize_slot("  Q1 roadmap  ") == "Q1 roadmap"
