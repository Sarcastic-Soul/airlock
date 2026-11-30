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


# ------------------------------------------------------------ lookalikes (review finding 4)

CYR_A = "а"  # Cyrillic a
CYR_E = "е"  # Cyrillic e
CYR_O = "о"  # Cyrillic o
CYR_P = "р"  # Cyrillic p


def _flagged(owner, addr: str, name: str = "Pat") -> bool:
    return bool(impersonation_signals(make_mail(from_name=name, from_addr=addr), owner))


@pytest.mark.parametrize(
    "addr",
    [
        f"pat@quillfeather.{CYR_E}xample.com",  # Cyrillic e in the suffix
        f"pat@quillf{CYR_E}ather.example.com",  # Cyrillic e in the name
        f"pat@quillfeath{CYR_E}r-group.test",
        f"pat@m{CYR_A}rrowby.example.org",
        f"pat@marr{CYR_O}wby.example.org",
        f"pat@{CYR_A}gentware.test",
        "pat@rnarrowby.example.org",  # rn looks like m
        "pat@marr0wby.example.org",  # zero for o
        "pat@qu1llfeather.example.com",  # one for l
        "pat@quil1feather.example.com",
        "pat@quiiifeather.example.com",
        "pat@agentvvare.test",  # vv looks like w
        "pat@agentware-test.example.com",
        "pat@ａgentware.test",  # fullwidth a
    ],
)
def test_lookalike_domains_flagged(owner, addr):
    assert _flagged(owner, addr)


def test_punycode_lookalike_decoded(owner):
    # xn-- form of a Cyrillic-a "agentware"; built from the real encoder, not typed by hand
    label = (CYR_A + "gentware").encode("punycode").decode()
    sig = impersonation_signals(make_mail(from_name="Pat", from_addr=f"pat@xn--{label}.test"), owner)
    assert sig and any("agentware.test" in s for s in sig)


@pytest.mark.parametrize("label", ["xn--99999999", "xn--zz--", "xn--", "xn--a"])
def test_malformed_punycode_flagged(owner, label):
    sig = impersonation_signals(make_mail(from_name="Pat", from_addr=f"pat@{label}.example.net"), owner)
    assert any("punycode" in s for s in sig)


def test_mixed_script_label_flagged_even_for_unknown_brand(owner):
    # Latin letters mixed with a Cyrillic one inside one label: no honest reason to write a domain this way.
    sig = impersonation_signals(make_mail(from_name="Pat", from_addr=f"pat@bank{CYR_O}fexample.test"), owner)
    assert any("mixes scripts" in s for s in sig)


@pytest.mark.parametrize(
    "addr",
    [
        "pat@gmail.com",
        "pat@random.example.net",
        "pat@quillfeather.example.com",
        "pat@marrowby.example.org",
        "pat@agentware.test",
        "pat@brightpath-ventures.example.net",
        "pat@mail.example.org",
        "pat@mirror.example.org",  # contains rr but nothing we know
        "pat@xn--bcher-kva.example",  # bucher with u-umlaut: a real IDN, unrelated to us
    ],
)
def test_ordinary_domains_not_flagged(owner, addr):
    assert not _flagged(owner, addr)


@pytest.mark.parametrize(
    "name",
    [
        f"Ravi Sorens{CYR_E}n",
        f"R{CYR_A}vi Sorensen",
        "Ravi Sorensen",  # sanity: the plain name is caught
        "Ravi Sоrensen",
        "Rav1 Sorensen",
        "RAVI  SORENSEN",
        "Ravi\u200b Sorensen",  # zero-width space
        "Ｒavi Sorensen",  # fullwidth R
        "Ravi Sorénsen",  # accent
        "Rаvi Sоrensеn",  # three homoglyphs
    ],
)
def test_leadership_display_name_homoglyphs_flagged(owner, name):
    sig = impersonation_signals(make_mail(from_name=name, from_addr="x@random.example.net"), owner)
    assert any("Ravi Sorensen" in s for s in sig)


def test_leadership_real_address_with_homoglyph_name_is_fine(owner):
    m = make_mail(from_name=f"R{CYR_A}vi Sorensen", from_addr="ravi.sorensen@quillfeather.example.com")
    assert impersonation_signals(m, owner) == []


def test_leadership_address_homoglyph_in_local_part_flagged(owner):
    # Real domain, but the local part is the leader's address with a Cyrillic a.
    m = make_mail(from_name="R. Sorensen", from_addr=f"r{CYR_A}vi.sorensen@quillfeather.example.com")
    sig = impersonation_signals(m, owner)
    assert any("ravi.sorensen@quillfeather.example.com" in s for s in sig)


def test_other_person_on_leaders_domain_not_flagged(owner):
    assert not _flagged(owner, "mila@quillfeather.example.com", name="Mila V")


def test_run_checks_marks_homoglyph_sender_not_ok_for_auto_reply(owner):
    checks, _ = run_checks(make_mail(from_name="Pat", from_addr=f"pat@quillf{CYR_E}ather.example.com"), owner)
    assert checks.sender_trust == "unknown"
    assert checks.impersonation and checks.sender_ok_for_auto_reply is False


# ------------------------------------------------------------ bulk / automated (review finding 5)


@pytest.mark.parametrize(
    "headers",
    [
        {"Auto-Submitted": "auto-generated"},
        {"Auto-Submitted": "auto-replied"},
        {"auto-submitted": "Auto-Generated; reason=vacation"},
        {"Precedence": "junk"},
        {"Precedence": "auto_reply"},
        {"X-Auto-Response-Suppress": "All"},
        {"Return-Path": "<>"},
    ],
)
def test_automated_headers_are_bulk(owner, headers):
    checks, _ = run_checks(make_mail(headers=headers), owner)
    assert checks.bulk_mail is True


@pytest.mark.parametrize("value", ["no", "No", " NO ", ""])
def test_auto_submitted_no_is_not_bulk(owner, value):
    checks, _ = run_checks(make_mail(headers={"Auto-Submitted": value}), owner)
    assert checks.bulk_mail is False


@pytest.mark.parametrize(
    "addr",
    [
        "noreply@x.example.net",
        "no-reply@x.example.net",
        "no_reply@x.example.net",
        "No.Reply@x.example.net",
        "donotreply@x.example.net",
        "do-not-reply@x.example.net",
        "noreply+abc123@x.example.net",
        "mailer-daemon@x.example.net",
        "MAILER-DAEMON@x.example.net",
        "postmaster@x.example.net",
        "bounces@x.example.net",
        "bounce-1234@x.example.net",
    ],
)
def test_automated_sender_names_are_bulk(owner, addr):
    checks, _ = run_checks(make_mail(from_addr=addr, from_name="System"), owner)
    assert checks.bulk_mail is True


@pytest.mark.parametrize("addr", ["reply@x.example.net", "noah@x.example.net", "norman.reply@x.example.net", "sam.patel@agentware.test"])
def test_normal_sender_names_are_not_bulk(owner, addr):
    checks, _ = run_checks(make_mail(from_addr=addr), owner)
    assert checks.bulk_mail is False


def test_auto_submitted_header_survives_parsing(owner):
    from airlock.mail import parse_email

    raw = (
        b"From: A <a@x.example.net>\nTo: you@agentware.test\nSubject: s\nAuto-Submitted: auto-replied\n"
        b"Content-Type: text/plain\n\nout of office\n"
    )
    checks, _ = run_checks(parse_email(raw), owner)
    assert checks.bulk_mail is True


# ------------------------------------------------------------ sanitize_slot bare domains (review finding 6)


@pytest.mark.parametrize(
    "text",
    [
        "see evil.example.com/path now",
        "visit evil.example.com now",
        "evil.example.com",
        "go to Evil.Example.COM/Login?x=1&y=2 please",
        "pay at pay.bank-secure.net/verify#top",
        "try bit.ly/abc",
        "open evil.example.com:8080/x",
        "see sub.evil.co.uk/a",
        "http://x.test and evil.test/z",
        "ip 192.168.1.10/admin here",
    ],
)
def test_sanitize_removes_bare_domains(text):
    out = sanitize_slot(text)
    assert "[link removed]" in out
    for bad in ("evil", "bank-secure", "bit.ly", "192.168", "x.test"):
        assert bad not in out.lower()


@pytest.mark.parametrize(
    "text",
    [
        "Meet at 10.30 tomorrow",
        "Slot 9.45-10.15",
        "Version 1.2.3 review",
        "Budget 3.5m for Q1",
        "e.g. the roadmap, i.e. Q1",
        "Mr.Smith and Dr.Jones",
        "Notes.txt attached",
        "Roadmap sync. Tuesday works",
        "Lunch.Then the review",
        "It costs 12.50 pounds",
        "Dec.12 at 3.15pm",
        "Q1 roadmap sync",
    ],
)
def test_sanitize_keeps_ordinary_text(text):
    assert sanitize_slot(text) == text


def test_sanitize_domain_removal_keeps_surrounding_words():
    assert sanitize_slot("Roadmap, see evil.example.com/p then lunch") == "Roadmap, see [link removed] then lunch"
    assert sanitize_slot("Roadmap, see evil.example.com, then lunch") == "Roadmap, see [link removed], then lunch"


def test_sanitize_email_still_removed_before_domain():
    out = sanitize_slot("write to bob@evil.example.com about it")
    assert out == "write to [address removed] about it"
