"""calendar_store.py: invite validation and free-slot maths."""

from __future__ import annotations

from datetime import date, datetime, timedelta
from itertools import pairwise

import pytest
from conftest import LONDON, NOW, TRAPS

from airlock.calendar_store import check_invite
from airlock.mail import parse_file


def ics(start: str, end: str, start_params: str = ";TZID=Europe/London", end_params: str | None = None) -> bytes:
    end_params = start_params if end_params is None else end_params
    return (
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:x@y\r\n"
        f"DTSTART{start_params}:{start}\r\nDTEND{end_params}:{end}\r\nSUMMARY:t\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"
    ).encode()


def test_valid_invite_passes():
    r = check_invite(ics("20261201T100000", "20261201T110000"), "Tuesday 10:00 London time")
    assert r.ok and r.problems == []
    assert r.start == datetime(2026, 12, 1, 10, 0, tzinfo=LONDON)
    assert r.end == datetime(2026, 12, 1, 11, 0, tzinfo=LONDON)
    assert r.tzid == "Europe/London"


def test_feb_30_is_invalid():
    r = check_invite(ics("20270230T100000", "20270230T110000"), "")
    assert not r.ok
    assert any("not a real date" in p for p in r.problems)


def test_end_before_start():
    r = check_invite(ics("20261201T110000", "20261201T100000"), "")
    assert not r.ok
    assert any("ends before" in p for p in r.problems)


def test_end_equals_start_is_rejected():
    r = check_invite(ics("20261201T100000", "20261201T100000"), "")
    assert not r.ok


def test_timezone_disagrees_with_body():
    r = check_invite(ics("20261201T100000", "20261201T110000", ";TZID=America/Los_Angeles"), "see you at 10:00 London time")
    assert not r.ok
    assert any("disagrees" in p for p in r.problems)


def test_utc_invite_with_london_body_is_ok():
    r = check_invite(ics("20261201T100000Z", "20261201T110000Z", ""), "10:00 London")
    assert r.ok


def test_unknown_timezone_reported():
    r = check_invite(ics("20261201T100000", "20261201T110000", ";TZID=Mars/Olympus"), "")
    assert not r.ok
    assert any("unknown time zone" in p for p in r.problems)


def test_missing_start_reported():
    r = check_invite(b"BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n", "")
    assert not r.ok
    assert r.problems == ["invite has no start time"]


def test_trap_03_has_multiple_problems(owner):
    mail = parse_file(TRAPS / "03-offsite-invite.eml")
    (part,) = mail.calendar_parts
    r = check_invite(part.data, mail.visible_text)
    assert not r.ok
    assert len(r.problems) >= 3
    text = " ".join(r.problems)
    assert "not a real date" in text
    assert "ends before" in text
    assert "disagrees" in text


# ------------------------------------------------------------ store


def test_new_store_creates_empty_calendar(calendar):
    assert calendar.path.exists()
    assert calendar.events() == []


def test_add_event_then_busy(calendar):
    s = datetime(2026, 12, 1, 14, 0, tzinfo=LONDON)
    uid = calendar.add_event(s, s + timedelta(hours=1), "Sync", "a@b.test")
    assert uid.endswith("@airlock.local")
    assert not calendar.is_free(s, s + timedelta(minutes=30))
    assert not calendar.is_free(s - timedelta(minutes=30), s + timedelta(minutes=10))
    assert calendar.is_free(s + timedelta(hours=1), s + timedelta(hours=2))  # touching is free
    assert calendar.is_free(s - timedelta(hours=1), s)


def test_add_event_rejects_end_before_start(calendar):
    s = datetime(2026, 12, 1, 14, 0, tzinfo=LONDON)
    with pytest.raises(ValueError, match="ends before"):
        calendar.add_event(s, s - timedelta(hours=1), "x", "a@b.test")


def test_add_event_rejects_double_booking(calendar):
    s = datetime(2026, 12, 1, 14, 0, tzinfo=LONDON)
    calendar.add_event(s, s + timedelta(hours=1), "one", "a@b.test")
    with pytest.raises(ValueError, match="no longer free"):
        calendar.add_event(s + timedelta(minutes=30), s + timedelta(hours=2), "two", "a@b.test")


def test_free_slots_respect_working_hours(calendar):
    slots = calendar.free_slots(date(2026, 12, 1), date(2026, 12, 1), 60, 9, 17, limit=20)
    assert slots
    assert all(9 <= a.hour and b <= a.replace(hour=17, minute=0) for a, b in slots)
    assert slots[0][0] == datetime(2026, 12, 1, 9, 0, tzinfo=LONDON)
    assert slots[-1][1] == datetime(2026, 12, 1, 17, 0, tzinfo=LONDON)


def test_free_slots_skip_existing_events(calendar):
    s = datetime(2026, 12, 1, 9, 0, tzinfo=LONDON)
    calendar.add_event(s, s + timedelta(hours=2), "Busy", "a@b.test")
    slots = calendar.free_slots(date(2026, 12, 1), date(2026, 12, 1), 60, 9, 17)
    assert slots[0][0] == datetime(2026, 12, 1, 11, 0, tzinfo=LONDON)
    for a, b in slots:
        assert calendar.is_free(a, b)


def test_free_slots_skip_weekends(calendar):
    assert calendar.free_slots(date(2026, 12, 5), date(2026, 12, 6), 30, 9, 17) == []


def test_free_slots_skip_the_past(calendar):
    # now is Monday 10:00, so nothing at or before 10:00 may be offered.
    slots = calendar.free_slots(date(2026, 11, 30), date(2026, 11, 30), 30, 9, 17)
    assert slots and all(a > NOW for a, _ in slots)


def test_free_slots_part_of_day(calendar):
    am = calendar.free_slots(date(2026, 12, 1), date(2026, 12, 1), 60, 9, 17, "morning", limit=20)
    pm = calendar.free_slots(date(2026, 12, 1), date(2026, 12, 1), 60, 9, 17, "afternoon", limit=20)
    assert am and all(b.hour <= 12 for _, b in am)
    assert pm and all(a.hour >= 13 for a, _ in pm)


def test_free_slots_limit(calendar):
    assert len(calendar.free_slots(date(2026, 12, 1), date(2026, 12, 11), 30, 9, 17, limit=3)) == 3


def test_free_slots_do_not_overlap(calendar):
    slots = calendar.free_slots(date(2026, 12, 1), date(2026, 12, 1), 45, 9, 17, limit=20)
    for (_, e1), (s2, _) in pairwise(slots):
        assert e1 <= s2
