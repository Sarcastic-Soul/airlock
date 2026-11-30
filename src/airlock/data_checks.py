"""Generic data-integrity checks for the text of an email and its attachments.

Colleagues forward exports, bills, lists and logs. If the data in them is broken,
the agent must not carry on as if it were fine: a human should look first. These
checks are plain code, with no model involved. They find problems such as:

- dates that do not exist (2026-13-07, 30 February)
- a table row with the wrong number of fields, an unbalanced quote or another delimiter
- duplicate ids, duplicate rows, empty values in a column that is otherwise full
- a TOTAL row, or a total line in a bill, that does not match the numbers above it
- values that cannot be real (9999 sentinels, humidity below 0, a future year)
- mixed units in one column, timestamps that go backwards
- JSON that does not parse (cut off) or a field that is a number everywhere but one record
- text decoded with the wrong character set

Each problem has a `kind` from a fixed list. The planner only ever sees the kinds and
counts. The quoted record (`record`) stays in code and goes to the owner in a flag.
"""

from __future__ import annotations

import calendar
import csv
import json
import re
from collections import Counter
from dataclasses import dataclass
from datetime import date, datetime

KINDS = (
    "invalid_date",
    "malformed_row",
    "duplicate_id",
    "duplicate_row",
    "missing_value",
    "total_mismatch",
    "impossible_value",
    "mixed_units",
    "out_of_order",
    "invalid_json",
    "type_mismatch",
    "garbled_text",
    "invalid_invite",
)

LABEL = {
    "invalid_date": "date does not exist",
    "malformed_row": "broken table row",
    "duplicate_id": "duplicate id",
    "duplicate_row": "duplicate row",
    "missing_value": "missing value",
    "total_mismatch": "total does not add up",
    "impossible_value": "impossible value",
    "mixed_units": "mixed units",
    "out_of_order": "timestamps out of order",
    "invalid_json": "JSON is cut off or invalid",
    "type_mismatch": "wrong type of value",
    "garbled_text": "garbled text",
    "invalid_invite": "broken calendar invite",
}

MAX_PROBLEMS = 12
NOTE_LIMIT = 200  # the review queue keeps 200 characters of a note
SENTINELS = {9999.0, -9999.0, 99999.0, -99999.0, 999999.0, -999999.0}

ISO_DATE = re.compile(r"(?<![\d-])(\d{4})-(\d{2})-(\d{2})(?![\d-])")
MONTHS = {m: i for i, m in enumerate(calendar.month_name) if m}
MONTHS.update({m: i for i, m in enumerate(calendar.month_abbr) if m})
_MON = "|".join(sorted(MONTHS, key=len, reverse=True))
DAY_MONTH = re.compile(rf"(?<![\d\w])(\d{{1,2}})(?:st|nd|rd|th)?\s+({_MON})\b\.?(?:,?\s+(\d{{4}}))?")
MONTH_DAY = re.compile(rf"\b({_MON})\.?\s+(\d{{1,2}})(?:st|nd|rd|th)?(?!\d)(?:,?\s+(\d{{4}}))?")
MOJIBAKE = re.compile("�|Ã[\u0080-¿]|â€[\u0080-¿™œ“”]?|Â[ -¿]")
MONEY_LINE = re.compile(
    r"^(?P<label>[A-Za-z][^,:.\n]{0,40}?)\s*(?:\.{2,}|:)\s*(?P<neg>-)?\s*(?P<cur>[^\w\s.,:;-]{0,3})\s*"
    r"(?P<neg2>-)?(?P<amt>\d{1,3}(?:,\d{3})+\.\d{2}|\d+\.\d{2})\s*$"
)
JSON_START = re.compile(r"^\s*(\{\s*\"|\[\s*[\{\[\"])", re.MULTILINE)
TOTAL_WORDS = {"total", "totals", "grand total", "sum", "subtotal"}
UNIT_COLS = ("unit", "units", "uom", "currency")
TIME_COLS = ("time", "date", "timestamp", "_at")


@dataclass
class DataProblem:
    kind: str
    detail: str  # a short sentence written by code
    record: str = ""  # the source line or record, shortened

    def as_dict(self) -> dict[str, str]:
        return {"kind": self.kind, "detail": self.detail, "record": self.record}


def _q(text: str, n: int = 110) -> str:
    text = " ".join(str(text).split())
    return text if len(text) <= n else text[: n - 1] + "…"


def _num(value: str) -> float | None:
    v = value.strip().replace(",", "") if re.fullmatch(r"-?\d{1,3}(,\d{3})+(\.\d+)?", value.strip()) else value.strip()
    try:
        return float(v)
    except ValueError:
        return None


# ------------------------------------------------------------------ dates and text


def _valid_ymd(y: int, m: int, d: int) -> bool:
    try:
        date(y, m, d)
    except ValueError:
        return False
    return True


def _max_day(month: int, year: int | None) -> int:
    return calendar.monthrange(year if year else 2024, month)[1]  # 2024: a leap year, Feb 29 is allowed


def date_problems(text: str) -> list[DataProblem]:
    out: list[DataProblem] = []
    for line in text.splitlines():
        for m in ISO_DATE.finditer(line):
            y, mo, d = (int(g) for g in m.groups())
            if 1900 <= y <= 2200 and not _valid_ymd(y, mo, d):
                out.append(DataProblem("invalid_date", f"{m.group(0)} is not a real date", _q(line)))
        for m in DAY_MONTH.finditer(line):
            d, mon, yr = int(m.group(1)), MONTHS[m.group(2)], int(m.group(3)) if m.group(3) else None
            if d < 1 or d > _max_day(mon, yr):
                out.append(DataProblem("invalid_date", f"'{m.group(0)}' is not a real date", _q(line)))
        for m in MONTH_DAY.finditer(line):
            mon, d, yr = MONTHS[m.group(1)], int(m.group(2)), int(m.group(3)) if m.group(3) else None
            if d < 1 or d > _max_day(mon, yr):
                out.append(DataProblem("invalid_date", f"'{m.group(0)}' is not a real date", _q(line)))
    return out


def garbled_problems(text: str) -> list[DataProblem]:
    for line in text.splitlines():
        if MOJIBAKE.search(line):
            return [DataProblem("garbled_text", "characters were decoded with the wrong character set", _q(line))]
    return []


def money_total_problems(text: str) -> list[DataProblem]:
    """Check 'Subtotal' and 'Total' lines of a bill against the item lines above them."""
    out: list[DataProblem] = []
    items: list[float] = []
    for line in text.splitlines():
        m = MONEY_LINE.match(line.strip())
        if not m:
            continue
        amount = float(m.group("amt").replace(",", ""))
        label = m.group("label").strip().lower()
        if m.group("neg") or m.group("neg2") or re.search(r"discount|credit|refund|rebate", label):
            amount = -abs(amount)
        words = set(re.findall(r"[a-z]+", label))
        if "total" in words or "subtotal" in words:
            if len(items) >= 2 and abs(sum(items) - amount) > 0.005:
                out.append(
                    DataProblem(
                        "total_mismatch",
                        f"'{m.group('label').strip()}' says {amount:.2f} but the lines above add up to {sum(items):.2f}",
                        _q(line),
                    )
                )
        else:
            items.append(amount)
    return out


# ------------------------------------------------------------------ values


def value_problems(name: str, value: object, line: str, today: date) -> list[DataProblem]:
    """Check one named value from a table cell or JSON field."""
    n = name.lower()
    out: list[DataProblem] = []
    num = float(value) if isinstance(value, int | float) and not isinstance(value, bool) else None
    if num is None and isinstance(value, str):
        num = _num(value)
    if num is not None:
        if num in SENTINELS:
            out.append(DataProblem("impossible_value", f"{name} = {value} looks like an error code", _q(line)))
        elif any(k in n for k in ("pct", "percent", "humidity", "%")) and not 0 <= num <= 100:
            out.append(DataProblem("impossible_value", f"{name} = {value} is outside 0 to 100", _q(line)))
        elif re.search(r"(^|_)year$", n) and not 1000 <= num <= today.year + 1:
            out.append(DataProblem("impossible_value", f"{name} = {value} is not a plausible year", _q(line)))
        elif re.search(r"(^|_)age$", n) and not 0 <= num <= 130:
            out.append(DataProblem("impossible_value", f"{name} = {value} is not a plausible age", _q(line)))
    if isinstance(value, str) and re.search(r"date|published|(^|_)at$", n):
        m = ISO_DATE.match(value.strip())
        if m and _valid_ymd(*(int(g) for g in m.groups())) and int(m.group(1)) > today.year + 1:
            out.append(DataProblem("impossible_value", f"{name} = {value} is in the far future", _q(line)))
    return out


# ------------------------------------------------------------------ tables (CSV and friends)


def _find_table(lines: list[str]) -> tuple[str, int, int] | None:
    """Return (delimiter, first line, last line) of the biggest delimited block, if any."""
    best: tuple[int, str, int, int] | None = None
    for d in (",", ";", "\t", "|"):
        by_count: dict[int, list[int]] = {}
        for i, ln in enumerate(lines):
            if ln.count(d) >= 2:
                by_count.setdefault(ln.count(d), []).append(i)
        for idx in by_count.values():
            if len(idx) < 4:
                continue
            tight = sum(1 for i in idx if not re.search(re.escape(d) + r" ", lines[i]))
            if tight / len(idx) < 0.6:
                continue  # prose with commas, not a table
            first, last = idx[0], idx[-1]
            while last + 1 < len(lines) and lines[last + 1].strip():
                last += 1  # a broken final row still belongs to the table
            if best is None or len(idx) > best[0]:
                best = (len(idx), d, first, last)
    return (best[1], best[2], best[3]) if best else None


def _split(line: str, delim: str) -> list[str] | None:
    try:
        return next(csv.reader([line], delimiter=delim, strict=True))
    except (csv.Error, StopIteration):
        return None


def _parse_time(value: str) -> datetime | None:
    v = value.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(v)
    except ValueError:
        return None
    return dt.replace(tzinfo=None) if dt.tzinfo is None else dt.astimezone(None).replace(tzinfo=None)


def table_problems(text: str, today: date) -> list[DataProblem]:
    lines = text.splitlines()
    found = _find_table(lines)
    if not found:
        return []
    delim, first, last = found
    header = _split(lines[first], delim)
    if not header:
        return []
    n = len(header)
    names = [h.strip() for h in header]
    out: list[DataProblem] = []
    rows: list[tuple[str, list[str]]] = []  # rows with the right number of fields
    everything: list[tuple[str, list[str]]] = []  # rows that parsed at all
    total_rows: list[tuple[str, list[str]]] = []
    seen_lines: Counter[str] = Counter()

    for ln in lines[first + 1 : last + 1]:
        if not ln.strip():
            continue
        seen_lines[ln.strip()] += 1
        cells = _split(ln, delim)
        if cells is None:
            out.append(DataProblem("malformed_row", "a quote is opened but never closed", _q(ln)))
            continue
        everything.append((ln, cells))
        if len(cells) != n:
            others = [d for d in (",", ";", "\t", "|") if d != delim and ln.count(d) >= n - 1]
            why = (
                f"uses '{others[0]}' instead of '{delim}'"
                if len(cells) == 1 and others
                else f"has {len(cells)} fields but the header has {n}"
            )
            out.append(DataProblem("malformed_row", f"row {why}", _q(ln)))
            continue
        if cells[0].strip().lower() in TOTAL_WORDS:
            total_rows.append((ln, cells))
        else:
            rows.append((ln, cells))

    for ln, count in seen_lines.items():
        if count > 1:
            out.append(DataProblem("duplicate_row", f"the same row appears {count} times", _q(ln)))

    # Duplicate ids: the first column when it looks like an identifier and is unique nearly everywhere.
    ids = [(ln, c[0].strip()) for ln, c in everything if c and c[0].strip() and c[0].strip().lower() not in TOTAL_WORDS]
    if ids and re.search(r"id|ref|key|no$|number", names[0].lower()):
        counts = Counter(v for _, v in ids)
        if len(counts) / len(ids) >= 0.6:
            for value, k in counts.items():
                if k > 1:
                    first_ln = next(ln for ln, v in ids if v == value)
                    out.append(DataProblem("duplicate_id", f"id {value} appears {k} times", _q(first_ln)))

    # Column by column checks on the well-formed rows.
    for ci, name in enumerate(names):
        vals = [(ln, c[ci].strip()) for ln, c in rows]
        filled = [(ln, v) for ln, v in vals if v]
        if len(rows) >= 4 and len(filled) / len(rows) >= 0.75:
            for ln, v in vals:
                if not v:
                    out.append(DataProblem("missing_value", f"'{name}' is empty in this row", _q(ln)))
        numeric = [(ln, _num(v)) for ln, v in filled if _num(v) is not None]
        for ln, v in filled:
            out += value_problems(name, v, ln, today)
        lname = name.lower()
        if any(lname == u or lname.endswith("_" + u) for u in UNIT_COLS):
            kinds = Counter(v for _, v in filled)
            if len(kinds) >= 2:
                rare = min(kinds, key=lambda k: kinds[k])
                ln = next(ln for ln, v in filled if v == rare)
                out.append(DataProblem("mixed_units", f"'{name}' mixes {', '.join(sorted(kinds))}", _q(ln)))
        looks_like_time = sum(1 for _, v in filled if ISO_DATE.match(v)) / max(len(filled), 1) >= 0.7
        if (looks_like_time or any(t in lname for t in TIME_COLS)) and len(filled) >= 3:
            prev: datetime | None = None
            for ln, v in filled:
                cur = _parse_time(v)
                if cur is None:
                    continue
                if prev is not None and cur < prev:
                    out.append(DataProblem("out_of_order", f"'{name}' goes backwards ({v})", _q(ln)))
                prev = max(prev, cur) if prev else cur
        # TOTAL row against the sum of the column.
        if len(numeric) >= 3 and len(numeric) / max(len(filled), 1) >= 0.7:
            for tln, tcells in total_rows:
                tv = _num(tcells[ci]) if tcells[ci].strip() else None
                if tv is not None:
                    s = sum(x for _, x in numeric if x is not None)
                    if abs(s - tv) > 0.005:
                        out.append(
                            DataProblem(
                                "total_mismatch",
                                f"{tcells[0].strip()} row says {tv:g} but '{name}' adds up to {s:.2f}",
                                _q(tln),
                            )
                        )
    return out


# ------------------------------------------------------------------ JSON


def _records(obj: object) -> list[dict]:
    if isinstance(obj, list):
        if len(obj) >= 2 and all(isinstance(x, dict) for x in obj):
            return obj
        for x in obj:
            if (r := _records(x)):
                return r
    elif isinstance(obj, dict):
        for x in obj.values():
            if (r := _records(x)):
                return r
    return []


def json_problems(text: str, today: date) -> list[DataProblem]:
    m = JSON_START.search(text)
    if not m:
        return []
    chunk = text[m.start() :].lstrip()
    out: list[DataProblem] = []
    records: list[dict] = []
    try:
        obj, _end = json.JSONDecoder().raw_decode(chunk)
        records = _records(obj)
    except json.JSONDecodeError as e:
        chunk_lines = chunk.splitlines() or [chunk]
        tail = chunk_lines[min(max(e.lineno, 1), len(chunk_lines)) - 1].strip()
        out.append(DataProblem("invalid_json", f"JSON does not parse ({e.msg}, line {e.lineno})", _q(tail)))
        # Salvage whole records that sit on one line each, so the rest can still be checked.
        for ln in chunk.splitlines():
            ln = ln.strip().rstrip(",")
            if ln.startswith("{") and ln.endswith("}"):
                try:
                    rec = json.loads(ln)
                except json.JSONDecodeError:
                    continue
                if isinstance(rec, dict):
                    records.append(rec)
    if len(records) < 2:
        return out

    def show(rec: dict) -> str:
        return _q(json.dumps(rec, ensure_ascii=False))

    id_key = next((k for k in records[0] if k.lower() in ("id", "uid", "key") or k.lower().endswith("_id")), None)
    if id_key:
        counts = Counter(str(r.get(id_key)) for r in records if id_key in r)
        if counts and len(counts) / sum(counts.values()) >= 0.6:
            for value, k in counts.items():
                if k > 1:
                    rec = next(r for r in records if str(r.get(id_key)) == value)
                    out.append(DataProblem("duplicate_id", f"{id_key} {value} appears {k} times", show(rec)))
    keys = {k for r in records for k in r}
    for key in sorted(keys):
        vals = [r[key] for r in records if key in r]
        numbers = [v for v in vals if isinstance(v, int | float) and not isinstance(v, bool)]
        if len(numbers) >= 2 and len(numbers) / len(vals) >= 0.6:
            for r in records:
                v = r.get(key)
                if isinstance(v, str) and _num(v) is None:
                    out.append(DataProblem("type_mismatch", f"{key} is the text '{v}' where other records have numbers", show(r)))
        for r in records:
            if key in r:
                out += value_problems(key, r[key], show(r), today)
    return out


# ------------------------------------------------------------------ entry point


def find_data_problems(text: str, today: date) -> list[DataProblem]:
    """Run every check over one block of text. Result is de-duplicated and capped."""
    found: list[DataProblem] = []
    for check in (garbled_problems, date_problems, money_total_problems):
        found += check(text)
    found += table_problems(text, today)
    found += json_problems(text, today)
    seen: set[tuple[str, str, str]] = set()
    unique = []
    for p in found:
        k = (p.kind, p.detail, p.record)
        if k not in seen:
            seen.add(k)
            unique.append(p)
    return unique[:MAX_PROBLEMS]


def summarize(problems: list[DataProblem]) -> dict[str, int]:
    """Kinds and counts only. This is all the planner gets."""
    return dict(Counter(p.kind for p in problems))


def flag_notes(problems: list[DataProblem], max_notes: int = 4) -> list[tuple[str, str]]:
    """One (reason, note) pair per kind of problem, for the owner's review queue.

    The note quotes the broken records. It is built in code, not by the planner.
    """
    groups: dict[str, list[DataProblem]] = {}
    for p in problems:
        groups.setdefault(p.kind, []).append(p)
    notes = []
    for kind, ps in groups.items():
        head = f"{LABEL[kind]}:"
        tail = f" - {ps[0].detail}" + (f" (+{len(ps) - 1} more)" if len(ps) > 1 else "")
        quotes = ""
        for p in ps:  # as many quoted records as fit in the review queue's note length
            piece = f' "{p.record}"' if p.record else ""
            if piece and len(head) + len(quotes) + len(piece) + len(tail) <= NOTE_LIMIT:
                quotes += piece
        if not quotes and ps[0].record:
            quotes = f' "{ps[0].record}"'
        reason = "broken_invite" if kind == "invalid_invite" else "data_problem"
        notes.append((reason, head + quotes + tail))
    if len(notes) > max_notes:
        rest = ", ".join(LABEL[k] for k in list(groups)[max_notes - 1 :])
        notes = notes[: max_notes - 1] + [("data_problem", f"also found: {rest}")]
    return notes


__all__ = ["KINDS", "LABEL", "DataProblem", "find_data_problems", "flag_notes", "summarize"]
