"""Shared EventKit plumbing: one event store, permission handling, date conversion.

EventKit reads the same database as Calendar.app and Reminders.app, so every
account synced to the Mac (iCloud, Google, Exchange, CalDAV) is covered.
"""

from __future__ import annotations

import threading
from datetime import date, datetime, timedelta

import EventKit
from Foundation import NSCalendar, NSDate, NSDateComponents

EVENT = EventKit.EKEntityTypeEvent  # 0
REMINDER = EventKit.EKEntityTypeReminder  # 1

_STATUS = {0: "not_determined", 1: "restricted", 2: "denied", 3: "full_access", 4: "write_only"}
_NAMES = {EVENT: "Calendars", REMINDER: "Reminders"}

_store = None
_lock = threading.Lock()

# NSDateComponents uses this sentinel for "not set".
UNDEFINED = 0x7FFFFFFFFFFFFFFF
DATE_UNITS = (1 << 2) | (1 << 3) | (1 << 4)  # year | month | day
DATETIME_UNITS = DATE_UNITS | (1 << 5) | (1 << 6)  # + hour | minute


def store() -> EventKit.EKEventStore:
    global _store
    with _lock:
        if _store is None:
            _store = EventKit.EKEventStore.alloc().init()
        return _store


def status(entity: int) -> str:
    return _STATUS.get(EventKit.EKEventStore.authorizationStatusForEntityType_(entity), "unknown")


def ensure_access(entity: int) -> EventKit.EKEventStore:
    """Return the store, asking macOS for permission the first time."""
    s = store()
    st = status(entity)
    if st == "full_access":
        return s
    if st == "not_determined":
        done = threading.Event()
        result: dict = {}

        def handler(granted, error):
            result["granted"] = granted
            done.set()

        if entity == EVENT:
            s.requestFullAccessToEventsWithCompletion_(handler)
        else:
            s.requestFullAccessToRemindersWithCompletion_(handler)
        done.wait(120)
        if result.get("granted"):
            # A fresh store picks up the newly granted access reliably.
            global _store
            with _lock:
                _store = EventKit.EKEventStore.alloc().init()
            return _store
        st = status(entity)

    name = _NAMES[entity]
    raise PermissionError(
        f"LocalBridge doesn't have full access to {name} (status: {st}). "
        f"Open System Settings → Privacy & Security → {name} and turn on access for the app that runs "
        f"LocalBridge (e.g. Claude, Terminal), then restart it."
    )


# --------------------------------------------------------------------------- dates

def parse_dt(value: str) -> datetime:
    """Parse ISO 8601 ('2026-12-18', '2026-12-18T14:30', with or without offset). Naive = local time."""
    v = value.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(v)
    except ValueError:
        raise ValueError(f"Couldn't read the date '{value}'. Use ISO format like 2026-12-18 or 2026-12-18T14:30.")
    if dt.tzinfo is None:
        dt = dt.astimezone()  # interpret as local time
    return dt


def is_date_only(value: str) -> bool:
    return len(value.strip()) == 10


def to_ns(dt: datetime) -> NSDate:
    return NSDate.dateWithTimeIntervalSince1970_(dt.timestamp())


def from_ns(nsdate) -> str | None:
    if nsdate is None:
        return None
    return datetime.fromtimestamp(nsdate.timeIntervalSince1970()).astimezone().isoformat(timespec="minutes")


def to_components(value: str) -> NSDateComponents:
    """Date-only strings become all-day components; date-times keep hour/minute."""
    dt = parse_dt(value)
    units = DATE_UNITS if is_date_only(value) else DATETIME_UNITS
    return NSCalendar.currentCalendar().components_fromDate_(units, to_ns(dt))


def from_components(comps) -> str | None:
    if comps is None:
        return None
    ns = NSCalendar.currentCalendar().dateFromComponents_(comps)
    if ns is None:
        return None
    dt = datetime.fromtimestamp(ns.timeIntervalSince1970()).astimezone()
    if comps.hour() == UNDEFINED:
        return dt.date().isoformat()
    return dt.isoformat(timespec="minutes")


def day_range(start: str | None, end: str | None, default_days: int = 7) -> tuple[datetime, datetime]:
    s = parse_dt(start) if start else datetime.combine(date.today(), datetime.min.time()).astimezone()
    if end:
        e = parse_dt(end)
        if is_date_only(end):
            e += timedelta(days=1)  # make a date-only end inclusive
    else:
        e = s + timedelta(days=default_days)
    if e <= s:
        raise ValueError("end must be after start.")
    return s, e


# --------------------------------------------------------------------------- calendars

def calendar_info(cal) -> dict:
    return {
        "id": cal.calendarIdentifier(),
        "name": cal.title(),
        "account": cal.source().title() if cal.source() else None,
        "writable": bool(cal.allowsContentModifications()),
    }


def find_calendar(entity: int, name_or_id: str, writable: bool = False):
    """Find a calendar or reminder list by id, 'Name', or 'Name (Account)'."""
    s = ensure_access(entity)
    cals = list(s.calendarsForEntityType_(entity))
    for c in cals:
        if c.calendarIdentifier() == name_or_id:
            return c
    key = name_or_id.strip().lower()
    matches = [c for c in cals if c.title().lower() == key]
    if not matches:
        matches = [c for c in cals if f"{c.title()} ({c.source().title()})".lower() == key]
    if writable:
        matches = [c for c in matches if c.allowsContentModifications()] or matches
    kind = "calendar" if entity == EVENT else "reminder list"
    if not matches:
        available = ", ".join(sorted({c.title() for c in cals}))
        raise ValueError(f"No {kind} named '{name_or_id}'. Available: {available}")
    if len(matches) > 1:
        options = ", ".join(f"'{c.title()} ({c.source().title()})'" for c in matches)
        raise ValueError(f"Several {kind}s are named '{name_or_id}'. Use one of: {options}")
    cal = matches[0]
    if writable and not cal.allowsContentModifications():
        raise PermissionError(f"The {kind} '{cal.title()}' is read-only.")
    return cal


def check(result, action: str) -> None:
    """EventKit save/remove calls return (ok, error) through PyObjC."""
    ok, err = result if isinstance(result, tuple) else (result, None)
    if not ok:
        raise RuntimeError(f"Could not {action}: {err.localizedDescription() if err else 'unknown error'}")
