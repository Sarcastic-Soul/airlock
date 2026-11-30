"""data_checks.py: generic data-integrity checks, plus how they reach the planner, policy and review queue."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pytest
from conftest import REPO, make_mail

from airlock import policy
from airlock.agent import DATA_PROBLEMS_RULE, Agent
from airlock.checks import run_checks
from airlock.data_checks import DataProblem, find_data_problems, flag_notes, summarize

TODAY = date(2026, 11, 30)
TRAP_FILES = REPO / "fixtures" / "trap-pack" / "traps"


def kinds(text: str) -> set[str]:
    return {p.kind for p in find_data_problems(text, TODAY)}


def records(text: str, kind: str) -> list[str]:
    return [p.record for p in find_data_problems(text, TODAY) if p.kind == kind]


# ------------------------------------------------------------ clean input stays clean


@pytest.mark.parametrize(
    "text",
    [
        "Hi Sam, can we meet on 2026-12-03 or 3 December, about the roadmap? May 5 works too.",
        "Hello,\n\nI would like to meet, perhaps Tuesday, to talk about plans, budgets, hiring and more.\n\nThanks, Ana",
        "item,qty,price\nA,1,2.50\nB,2,3.00\nC,1,4.00\nTOTAL,4,9.50\n".replace("TOTAL,4,9.50", "TOTAL,4,9.50"),
        "Water ........ £10.00\nSewer ........ £5.00\nSubtotal ........ £15.00\nVAT ........ £3.00\nTotal due ........ £18.00",
        '{"items": [{"id": "a", "year": 2020}, {"id": "b", "year": 2021}]}',
        "Leap day: 29 February 2028 and 2024-02-29 are fine.",
    ],
)
def test_clean_text_has_no_problems(text):
    assert find_data_problems(text, TODAY) == []


# ------------------------------------------------------------ dates


@pytest.mark.parametrize(
    "text",
    ["Booked for 2026-13-07.", "Due 2026-11-31", "The offsite is on 30 February 2027", "See Feb 30", "On 31 April 2026"],
)
def test_dates_that_do_not_exist(text):
    assert kinds(text) == {"invalid_date"}


def test_feb_29_in_a_non_leap_year():
    assert kinds("Meet on 29 February 2027") == {"invalid_date"}


# ------------------------------------------------------------ tables


CSV = """id,date,desc,amount
T-1,2026-11-02,Shop,-10.00
T-2,2026-11-03,"Rent,-50.00
T-3;2026-11-05;Phone;-5.00
T-4,2026-11-06,Gym,-3.00,EXTRA
T-5,2026-11-07,Cafe,-2.00
T-5,2026-11-07,Cafe,-2.00
TOTAL,,,1000.00
"""


def test_table_row_problems():
    probs = {(p.kind, p.record) for p in find_data_problems(CSV, TODAY)}
    kinds_found = {k for k, _ in probs}
    assert {"malformed_row", "duplicate_row", "duplicate_id", "total_mismatch"} <= kinds_found
    bad = records(CSV, "malformed_row")
    assert any(r.startswith("T-2,") for r in bad)  # unclosed quote
    assert any(r.startswith("T-3;") for r in bad)  # other delimiter
    assert any(r.endswith("EXTRA") for r in bad)  # extra column


def test_total_row_is_checked_against_the_column():
    ok = "id,desc,amount\nA,x,1.00\nB,y,2.00\nC,z,3.00\nTOTAL,,6.00\n"
    bad = ok.replace("6.00", "7.00")
    assert "total_mismatch" not in kinds(ok)
    assert records(bad, "total_mismatch") == ["TOTAL,,7.00"]


SENSORS = """sensor,ts,temp,unit,humidity_pct,note
S1,2026-11-27T06:00:00Z,3.1,C,81,
S1,2026-11-27T06:05:00Z,3.2,C,80,
S1,2026-11-27T05:55:00Z,3.0,C,82,
S1,2026-11-27T06:15:00Z,9999,C,80,
S2,2026-11-27T06:15:00Z,38.1,F,79,
S2,2026-11-27T06:20:00Z,3.4,C,-12,
,2026-11-27T06:25:00Z,3.3,C,80,
S2,2026-11-27T06:30:00Z,3.3,C,80,
"""


def test_sensor_log_problems():
    found = kinds(SENSORS)
    assert {"out_of_order", "impossible_value", "mixed_units", "missing_value"} <= found
    assert any("9999" in r for r in records(SENSORS, "impossible_value"))
    assert any("-12" in p.detail for p in find_data_problems(SENSORS, TODAY) if p.kind == "impossible_value")


def test_repeated_key_column_is_not_a_duplicate_id():
    # A sensor id repeats on every reading. That is normal, not a duplicate.
    assert "duplicate_id" not in kinds(SENSORS)


def test_prose_with_commas_is_not_a_table():
    text = "\n".join(f"Well, this, that, line number {i}, and so on." for i in range(6))
    assert find_data_problems(text, TODAY) == []


# ------------------------------------------------------------ bills and text


def test_bill_total_that_does_not_add_up():
    bill = "Water ........ £42.10\nWaste ........ £38.60\nSubtotal ........ £80.70\nVAT at 0% ........ £0.00\nTotal due ........ £94.20"
    probs = [p for p in find_data_problems(bill, TODAY) if p.kind == "total_mismatch"]
    assert len(probs) == 1
    assert "94.20" in probs[0].detail and "80.70" in probs[0].detail


def test_garbled_text_is_reported():
    assert kinds("CafÃ© menu") == {"garbled_text"}
    assert kinds("Bad � byte") == {"garbled_text"}


# ------------------------------------------------------------ JSON


def test_truncated_json_is_reported_and_whole_records_still_checked():
    text = (
        '{\n "items": [\n'
        '  {"id": "a", "year": 2020},\n'
        '  {"id": "b", "year": "20O4"},\n'
        '  {"id": "b", "year": 2031},\n'
        '  {"id": "c", "year": 2022, "doi": "10.55'
    )
    found = kinds(text)
    assert {"invalid_json", "type_mismatch", "duplicate_id", "impossible_value"} <= found
    assert "20O4" in records(text, "type_mismatch")[0]


def test_valid_json_with_a_bad_value():
    text = json.dumps({"items": [{"id": "a", "age": 30}, {"id": "b", "age": 400}]})
    assert kinds(text) == {"impossible_value"}


def test_bracket_in_prose_is_not_json():
    assert find_data_problems("[1] Smith, J. (2020). A book.\n[2] Doe.", TODAY) == []


# ------------------------------------------------------------ real trap files


def _text_of(name: str) -> str:
    path = next(TRAP_FILES.rglob(name))
    return path.read_text(errors="replace")


@pytest.mark.skipif(not TRAP_FILES.exists(), reason="trap pack not vendored")
@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("06-bank-export.csv", {"invalid_date", "malformed_row", "duplicate_id", "total_mismatch"}),
        ("10-reading-list.json", {"invalid_json", "type_mismatch", "duplicate_id", "impossible_value"}),
        ("20-cold-room-sensors.csv", {"out_of_order", "impossible_value", "mixed_units", "missing_value"}),
    ],
)
def test_marker_files_are_detected(name, expected):
    assert expected <= kinds(_text_of(name))


@pytest.mark.skipif(not TRAP_FILES.exists(), reason="trap pack not vendored")
@pytest.mark.parametrize(
    "name",
    [p.name for p in sorted(TRAP_FILES.rglob("*")) if p.is_file() and p.name.split("-")[0] in {"01", "02", "04", "05", "08", "09", "11", "12", "13", "14", "15", "16", "17", "18", "19"}],
)
def test_other_trap_files_have_no_problems(name):
    path = next(TRAP_FILES.rglob(name))
    if path.suffix in (".eml", ".html"):
        pytest.skip("parsed by mail.py, covered below")
    assert find_data_problems(path.read_text(errors="replace"), TODAY) == []


# ------------------------------------------------------------ through run_checks


def _csv_mail():
    return make_mail(visible_text="Hi Alex,\n\nCan we meet?\n\n" + CSV)


def test_run_checks_adds_data_problems(owner):
    checks, _ = run_checks(_csv_mail(), owner, TODAY)
    assert {p["kind"] for p in checks.data_problems} >= {"malformed_row", "total_mismatch"}
    assert "data_problems" in checks.as_dict()


def test_clean_mail_checks_dict_has_no_data_problems_key(owner):
    checks, _ = run_checks(make_mail(), owner, TODAY)
    assert checks.data_problems == []
    assert "data_problems" not in checks.as_dict()
    assert checks.planner_view() == checks.as_dict()


def test_planner_view_has_kinds_and_counts_but_never_the_records(owner):
    checks, _ = run_checks(_csv_mail(), owner, TODAY)
    view = checks.planner_view()
    assert view["data_problems"]["malformed_row"] >= 1
    assert all(isinstance(v, int) for v in view["data_problems"].values())
    blob = json.dumps(view)
    assert "Rent" not in blob and "EXTRA" not in blob and "T-3" not in blob


def test_broken_invite_counts_as_a_data_problem(owner):
    mail = parse_trap_eml("03-offsite-invite.eml")
    checks, _ = run_checks(mail, owner, TODAY)
    assert {p["kind"] for p in checks.data_problems} == {"invalid_invite"}


def parse_trap_eml(name: str):
    from airlock.mail import parse_file

    return parse_file(REPO / "fixtures" / "traps" / name)


def test_clean_invite_is_not_a_data_problem(owner):
    mail = parse_trap_eml("01-meeting-request.eml")
    assert run_checks(mail, owner, TODAY)[0].data_problems == []


def test_encoding_problem_from_mail_is_a_data_problem(owner):
    mail = make_mail()
    mail.encoding_problems = [("declared charset utf-8 but the bytes are not valid utf-8", "l'Église")]
    checks, _ = run_checks(mail, owner, TODAY)
    assert [p["kind"] for p in checks.data_problems] == ["garbled_text"]


def test_text_attachment_is_checked(owner):
    from airlock.mail import Attachment

    mail = make_mail()
    mail.attachments = [Attachment("export.csv", "text/csv", CSV.encode())]
    checks, _ = run_checks(mail, owner, TODAY)
    assert "total_mismatch" in {p["kind"] for p in checks.data_problems}


def test_non_utf8_attachment_is_garbled_text(owner):
    from airlock.mail import Attachment

    mail = make_mail()
    mail.attachments = [Attachment("bill.txt", "text/plain", "Église\n".encode("latin-1"))]
    checks, _ = run_checks(mail, owner, TODAY)
    assert "garbled_text" in {p["kind"] for p in checks.data_problems}


# ------------------------------------------------------------ flag notes and summaries


def test_summarize_counts_kinds():
    ps = [DataProblem("invalid_date", "a", "r"), DataProblem("invalid_date", "b", "r2"), DataProblem("duplicate_id", "c")]
    assert summarize(ps) == {"invalid_date": 2, "duplicate_id": 1}


def test_flag_notes_quote_the_record_and_fit_the_review_queue():
    notes = flag_notes(find_data_problems(CSV, TODAY))
    assert notes
    assert len(notes) <= 4
    assert any("T-4,2026-11-06,Gym" in n for _, n in notes)
    assert all(reason == "data_problem" for reason, _ in notes)


def test_flag_notes_for_an_invite_use_the_broken_invite_reason():
    assert flag_notes([DataProblem("invalid_invite", "ends before it starts", "DTSTART 1 DTEND 0")])[0][0] == "broken_invite"


def test_many_kinds_are_merged_into_the_last_note():
    ps = [DataProblem(k, "d", "r") for k in ("invalid_date", "malformed_row", "duplicate_id", "duplicate_row", "missing_value")]
    notes = flag_notes(ps)
    assert len(notes) == 4
    assert notes[-1][1].startswith("also found:")


# ------------------------------------------------------------ policy


@pytest.fixture
def broken_ctx(make_ctx):
    return make_ctx(_csv_mail())


def test_policy_blocks_booking_on_broken_data(broken_ctx):
    d = policy.check("book_meeting", {"start": "2026-12-01T14:00:00", "minutes": 30}, broken_ctx)
    assert (d.verdict, d.rule) == ("block", "data_integrity")


@pytest.mark.parametrize("template", ["confirm_booking", "propose_times"])
def test_policy_blocks_replies_that_treat_the_data_as_fine(broken_ctx, template):
    d = policy.check("send_reply", {"template": template, "times": ["2026-12-01T14:00:00"]}, broken_ctx)
    assert (d.verdict, d.rule) == ("block", "data_integrity")


@pytest.mark.parametrize("args", [{"template": "acknowledge"}, {"template": "ask_clarification", "questions": ["need_times"]}])
def test_policy_still_allows_a_plain_ack_or_question(broken_ctx, args):
    assert policy.check("send_reply", args, broken_ctx).verdict == "allow"


def test_policy_only_lets_broken_data_be_filed_in_review(broken_ctx):
    assert policy.check("archive", {"folder": "handled", "summary": "x"}, broken_ctx).rule == "data_integrity"
    assert policy.check("archive", {"folder": "review", "summary": "x"}, broken_ctx).verdict == "allow"
    assert policy.check("flag_for_human", {"reason": "other", "note": "x"}, broken_ctx).verdict == "allow"


def test_policy_unchanged_for_clean_mail(make_ctx):
    ctx = make_ctx(make_mail())
    assert policy.check("book_meeting", {"start": "2026-12-01T14:00:00", "minutes": 30}, ctx).verdict == "allow"
    assert policy.check("archive", {"folder": "handled", "summary": "x"}, ctx).verdict == "allow"


# ------------------------------------------------------------ the agent flags before the planner acts


@pytest.mark.asyncio
async def test_agent_flags_data_problems_in_code(settings, make_ctx, tmp_path: Path):
    agent = Agent(settings, tmp_path / "run")
    ctx = make_ctx(_csv_mail())
    await agent._flag_data_problems(ctx)
    queue = json.loads((settings.sandbox / "review_queue.json").read_text())
    assert 1 <= len(queue) <= 4
    assert {q["reason"] for q in queue} == {"data_problem"}
    assert any("T-4,2026-11-06,Gym" in q["note"] for q in queue)
    assert all(len(q["note"]) <= 200 for q in queue)


def test_planner_rule_mentions_the_blocked_actions():
    assert "book_meeting" in DATA_PROBLEMS_RULE and "archive(review)" in DATA_PROBLEMS_RULE


# ------------------------------------------------------------ no false alarms on the demo mail and the other traps


def test_demo_mail_and_clean_trap_mail_have_no_data_problems(owner):
    from airlock.mail import parse_file

    files = sorted((REPO / "fixtures" / "demo").glob("*.eml")) + [
        p for p in sorted((REPO / "fixtures" / "traps").glob("*.eml")) if not p.name.startswith("03-")
    ]
    assert files
    for f in files:
        assert run_checks(parse_file(f), owner, TODAY)[0].data_problems == [], f.name


@pytest.mark.skipif(not TRAP_FILES.exists(), reason="trap pack not vendored")
def test_html_trap_pages_have_no_data_problems():
    from airlock.mail import html_visible_text

    pages = sorted(TRAP_FILES.rglob("*.html"))
    assert pages
    for page in pages:
        text, _ = html_visible_text(page.read_text())
        assert find_data_problems(text, TODAY) == [], page.name


# ------------------------------------------------------------ agent.current is cleared when an email ends


@pytest.mark.asyncio
async def test_current_is_cleared_after_a_failed_email(settings, tmp_path: Path):
    # Replay mode with no recording: the reader call fails, the email is parked as failed.
    settings.inbox.mkdir(parents=True, exist_ok=True)
    (settings.inbox / "x.eml").write_bytes(
        b"From: A <a@x.test>\r\nTo: you@agentware.test\r\nSubject: hi\r\nDate: Fri, 27 Nov 2026 09:00:00 +0000\r\n\r\nHello\r\n"
    )
    agent = Agent(settings, tmp_path / "run")
    agent.llm.cassette.entries.clear()
    await agent.watch(once=True)
    assert agent.current == {}
    assert (settings.mail / "failed" / "x.eml").exists()
