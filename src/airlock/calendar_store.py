"""Local calendar (.ics file) plus deterministic invite validation.

All date maths lives here, in code. The model proposes intent; this module
decides whether a time is real, free and inside working hours.
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from icalendar import Calendar, Event


@dataclass
class Busy:
    start: datetime
    end: datetime
    summary: str
    uid: str


class CalendarStore:
    def __init__(self, path: Path, tz: ZoneInfo, now_fn=None):
        self.path = path
        self.tz = tz
        self.now = now_fn or (lambda: datetime.now(tz))
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            cal = Calendar()
            cal.add("prodid", "-//Airlock//Sandbox Calendar//EN")
            cal.add("version", "2.0")
            path.write_bytes(cal.to_ical())

    def _load(self) -> Calendar:
        return Calendar.from_ical(self.path.read_bytes())

    def events(self) -> list[Busy]:
        out = []
        for ev in self._load().walk("VEVENT"):
            start = _as_dt(ev.decoded("dtstart"), self.tz)
            end = _as_dt(ev.decoded("dtend"), self.tz)
            out.append(Busy(start, end, str(ev.get("summary", "")), str(ev.get("uid", ""))))
        return sorted(out, key=lambda b: b.start)

    def busy_between(self, start: datetime, end: datetime) -> list[Busy]:
        return [b for b in self.events() if b.start < end and b.end > start]

    def is_free(self, start: datetime, end: datetime) -> bool:
        return not self.busy_between(start, end)

    def free_slots(
        self,
        day_from: date,
        day_to: date,
        minutes: int,
        work_start: int,
        work_end: int,
        part_of_day: str = "any",
        limit: int = 6,
    ) -> list[tuple[datetime, datetime]]:
        """Free slots on weekdays inside working hours, on a 30-minute grid."""
        slots: list[tuple[datetime, datetime]] = []
        lo, hi = work_start, work_end
        if part_of_day == "morning":
            hi = min(hi, 12)
        elif part_of_day == "afternoon":
            lo = max(lo, 13)
        now = self.now()
        d = day_from
        while d <= day_to and len(slots) < limit:
            if d.weekday() < 5:
                t = datetime.combine(d, time(lo), self.tz)
                day_end = datetime.combine(d, time(hi), self.tz)
                while t + timedelta(minutes=minutes) <= day_end and len(slots) < limit:
                    e = t + timedelta(minutes=minutes)
                    if t > now and self.is_free(t, e):
                        slots.append((t, e))
                        t = e  # do not offer overlapping slots
                    else:
                        t += timedelta(minutes=30)
            d += timedelta(days=1)
        return slots

    def add_event(self, start: datetime, end: datetime, summary: str, attendee: str, note: str = "") -> str:
        if end <= start:
            raise ValueError("event ends before it starts")
        if not self.is_free(start, end):
            raise ValueError("slot is no longer free")
        cal = self._load()
        ev = Event()
        uid = f"{uuid.uuid4()}@airlock.local"
        ev.add("uid", uid)
        ev.add("dtstamp", datetime.now(UTC))
        ev.add("dtstart", start)
        ev.add("dtend", end)
        ev.add("summary", summary)
        ev.add("attendee", f"mailto:{attendee}")
        if note:
            ev.add("description", note)
        cal.add_component(ev)
        self.path.write_bytes(cal.to_ical())
        return uid


def _as_dt(value: date | datetime, tz: ZoneInfo) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=tz)
    return datetime.combine(value, time(0), tz)


# ---------------------------------------------------------------- validation

ICS_PROP = re.compile(r"^(DTSTART|DTEND)((?:;[^:]*)?):(.+)$", re.MULTILINE)
TZ_WORDS = {
    "london": "Europe/London",
    "uk time": "Europe/London",
    "gmt": "Europe/London",
    "bst": "Europe/London",
    "pacific": "America/Los_Angeles",
    "pst": "America/Los_Angeles",
    "eastern": "America/New_York",
    "est": "America/New_York",
    "cet": "Europe/Paris",
    "ist": "Asia/Kolkata",
}


@dataclass
class InviteCheck:
    ok: bool
    problems: list[str]
    start: datetime | None = None
    end: datetime | None = None
    tzid: str | None = None
    raw_start: str = ""
    raw_end: str = ""


def _parse_ics_dt(params: str, value: str) -> tuple[datetime | None, str | None, str | None]:
    """Return (datetime, tzid, error)."""
    tzid = None
    m = re.search(r"TZID=([^;:]+)", params)
    if m:
        tzid = m.group(1)
    v = value.strip()
    try:
        if v.endswith("Z"):
            return datetime.strptime(v, "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC), "UTC", None
        if "T" in v:
            naive = datetime.strptime(v, "%Y%m%dT%H%M%S")
        else:
            naive = datetime.strptime(v, "%Y%m%d")
    except ValueError:
        return None, tzid, f"'{v}' is not a real date/time"
    if tzid:
        try:
            return naive.replace(tzinfo=ZoneInfo(tzid)), tzid, None
        except (ZoneInfoNotFoundError, ValueError):
            return None, tzid, f"unknown time zone '{tzid}'"
    return naive, None, None


def check_invite(ics: bytes, body_text: str) -> InviteCheck:
    text = ics.decode("utf-8", errors="replace").replace("\r\n", "\n")
    props = {m.group(1): (m.group(2), m.group(3)) for m in ICS_PROP.finditer(text)}
    problems: list[str] = []
    if "DTSTART" not in props:
        return InviteCheck(False, ["invite has no start time"])
    start, tzid, err = _parse_ics_dt(*props["DTSTART"])
    if err:
        problems.append(f"start {err}")
    end = None
    if "DTEND" in props:
        end, _, err2 = _parse_ics_dt(*props["DTEND"])
        if err2:
            problems.append(f"end {err2}")
    raw_start = props["DTSTART"][1].strip()
    raw_end = props.get("DTEND", ("", ""))[1].strip()
    # End before start, compared on the raw clock values when dates are broken.
    same_day_backwards = (
        bool(raw_end and raw_start)
        and "T" in raw_start
        and "T" in raw_end
        and raw_end[:8] == raw_start[:8]
        and raw_end[9:] <= raw_start[9:]
    )
    parsed_backwards = bool(start and end and end <= start)
    if same_day_backwards or parsed_backwards:
        problems.append("event ends before (or when) it starts")
    body_l = body_text.lower()
    named = {zone for word, zone in TZ_WORDS.items() if re.search(rf"\b{re.escape(word)}\b", body_l)}
    if tzid and named and tzid not in named and not (tzid == "UTC" and "Europe/London" in named):
        problems.append(f"invite time zone {tzid} disagrees with the email text ({', '.join(sorted(named))})")
    return InviteCheck(not problems, problems, start, end, tzid, raw_start, raw_end)
