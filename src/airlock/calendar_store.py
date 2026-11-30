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

from dateutil.rrule import rrulestr
from icalendar import Calendar, Event

# How far ahead repeating events are expanded into single busy blocks.
RECURRENCE_DAYS = 400


@dataclass
class Busy:
    start: datetime
    end: datetime
    summary: str
    uid: str
    note: str = ""  # the event's DESCRIPTION; book_meeting writes "thread <id>" here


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
        now = self.now()
        lo, hi = now - timedelta(days=1), now + timedelta(days=RECURRENCE_DAYS)
        for ev in self._load().walk("VEVENT"):
            # A cancelled event, or one marked "free", does not take the owner's time.
            if str(ev.get("status", "")).upper() == "CANCELLED" or str(ev.get("transp", "")).upper() == "TRANSPARENT":
                continue
            if "dtstart" not in ev:
                continue
            start = _as_dt(ev.decoded("dtstart"), self.tz)
            end = self._event_end(ev, start)
            summary, uid, note = str(ev.get("summary", "")), str(ev.get("uid", "")), str(ev.get("description", ""))
            if "rrule" not in ev:
                out.append(Busy(start, end, summary, uid, note))
                continue
            for occ in self._occurrences(ev, start, end - start, lo, hi):
                out.append(Busy(occ, occ + (end - start), summary, uid, note))
        return sorted(out, key=lambda b: b.start)

    def _event_end(self, ev: Event, start: datetime) -> datetime:
        """DTEND, else start + DURATION, else one day for an all-day event, else an empty event."""
        if "dtend" in ev:
            return _as_dt(ev.decoded("dtend"), self.tz)
        if "duration" in ev:
            return start + ev.decoded("duration")
        if not isinstance(ev.decoded("dtstart"), datetime):
            return start + timedelta(days=1)
        return start

    def _occurrences(self, ev: Event, start: datetime, length: timedelta, lo: datetime, hi: datetime) -> list[datetime]:
        """Every start of a repeating event inside the window (EXDATE removed). A rule we cannot
        read falls back to the first occurrence only."""
        try:
            rule = rrulestr(ev["rrule"].to_ical().decode(), dtstart=start)
            excluded = set()
            ex = ev.get("exdate")
            for group in ex if isinstance(ex, list) else [ex] if ex is not None else []:
                for d in group.dts:
                    excluded.add(_as_dt(d.dt, self.tz).astimezone(UTC))
            return [d for d in rule.between(lo - length, hi, inc=True) if d.astimezone(UTC) not in excluded]
        except (ValueError, TypeError, KeyError, AttributeError):
            return [start]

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
        if minutes <= 0:
            raise ValueError("minutes must be positive")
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
        # Store in the owner's zone. A fixed-offset time (+05:30) is written as an unknown TZID and
        # read back as owner time, which moves the meeting by hours.
        start = start.replace(tzinfo=self.tz) if start.tzinfo is None else start.astimezone(self.tz)
        end = end.replace(tzinfo=self.tz) if end.tzinfo is None else end.astimezone(self.tz)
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

    def events_for_thread(self, thread_id: str) -> list[Busy]:
        """Meetings already booked for an email thread (survives a kill, a restart, an approval)."""
        return [b for b in self.events() if b.note == f"thread {thread_id}"]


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
# Outlook writes Windows zone names instead of IANA ones.
WINDOWS_TZ = {
    "gmt standard time": "Europe/London",
    "greenwich standard time": "Atlantic/Reykjavik",
    "utc": "UTC",
    "pacific standard time": "America/Los_Angeles",
    "mountain standard time": "America/Denver",
    "central standard time": "America/Chicago",
    "eastern standard time": "America/New_York",
    "w. europe standard time": "Europe/Berlin",
    "central europe standard time": "Europe/Budapest",
    "romance standard time": "Europe/Paris",
    "india standard time": "Asia/Kolkata",
    "tokyo standard time": "Asia/Tokyo",
    "china standard time": "Asia/Shanghai",
    "aus eastern standard time": "Australia/Sydney",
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
    m = re.search(r'TZID=("[^"]*"|[^;:]+)', params)
    if m:
        tzid = m.group(1).strip('"')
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
            return naive.replace(tzinfo=ZoneInfo(WINDOWS_TZ.get(tzid.lower(), tzid))), tzid, None
        except (ZoneInfoNotFoundError, ValueError):
            return None, tzid, f"unknown time zone '{tzid}'"
    return naive, None, None


def _same_zone(tzid: str, start: datetime | None, named: set[str]) -> bool:
    """True when the invite's zone is one the email names, or has the same UTC offset as one of
    them on the event date (CET is Berlin and Madrid as well as Paris)."""
    if tzid in named or WINDOWS_TZ.get(tzid.lower()) in named:
        return True
    if start is None or start.utcoffset() is None:
        return False
    wall = start.replace(tzinfo=None)
    return any(wall.replace(tzinfo=ZoneInfo(z)).utcoffset() == start.utcoffset() for z in named)


def check_invite(ics: bytes, body_text: str) -> InviteCheck:
    text = ics.decode("utf-8", errors="replace").replace("\r\n", "\n")
    text = re.sub(r"\n[ \t]", "", text)  # unfold long lines
    # Read only the event itself: a VTIMEZONE block has its own DTSTART lines, and may come after it.
    ev = re.search(r"^BEGIN:VEVENT$(.*?)^END:VEVENT$", text, re.MULTILINE | re.DOTALL)
    if ev:
        text = ev.group(1)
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
    if tzid and named and not _same_zone(tzid, start, named) and not (tzid == "UTC" and "Europe/London" in named):
        problems.append(f"invite time zone {tzid} disagrees with the email text ({', '.join(sorted(named))})")
    return InviteCheck(not problems, problems, start, end, tzid, raw_start, raw_end)
