"""Calendar tools (Apple Calendar via EventKit: iCloud, Google, Exchange, CalDAV)."""

from __future__ import annotations

from datetime import timedelta

import EventKit
from ..registry import DESTRUCTIVE, READ_ONLY, WRITE, tool
from ..security import confirm

from . import eventkit as ek

FREQ = {
    "daily": EventKit.EKRecurrenceFrequencyDaily,
    "weekly": EventKit.EKRecurrenceFrequencyWeekly,
    "monthly": EventKit.EKRecurrenceFrequencyMonthly,
    "yearly": EventKit.EKRecurrenceFrequencyYearly,
}


def event_info(ev, include_notes: bool = True) -> dict:
    info = {
        "id": ev.eventIdentifier(),
        "title": ev.title(),
        "start": ek.from_ns(ev.startDate()),
        "end": ek.from_ns(ev.endDate()),
        "all_day": bool(ev.isAllDay()),
        "calendar": ev.calendar().title() if ev.calendar() else None,
    }
    if ev.location():
        info["location"] = ev.location()
    if ev.URL():
        info["url"] = str(ev.URL().absoluteString())
    if ev.hasRecurrenceRules():
        info["recurring"] = True
    if ev.attendees():
        info["attendees"] = [
            a.name() or str(a.URL().resourceSpecifier()) for a in ev.attendees()
        ]
    if include_notes and ev.notes():
        notes = ev.notes()
        info["notes"] = notes if len(notes) <= 2000 else notes[:2000] + "…"
    return info


def find_event(event_id: str, occurrence_start: str | None):
    """Look up an event; for recurring events, occurrence_start picks one instance."""
    s = ek.ensure_access(ek.EVENT)
    ev = s.eventWithIdentifier_(event_id)
    if ev is None:
        raise ValueError(f"No event with id '{event_id}'. Use get_events to find the id.")
    if occurrence_start and ev.hasRecurrenceRules():
        target = ek.parse_dt(occurrence_start)
        pred = s.predicateForEventsWithStartDate_endDate_calendars_(
            ek.to_ns(target - timedelta(days=1)), ek.to_ns(target + timedelta(days=1)), [ev.calendar()]
        )
        for cand in s.eventsMatchingPredicate_(pred) or []:
            if cand.eventIdentifier() == event_id and abs(cand.startDate().timeIntervalSince1970() - target.timestamp()) < 60:
                return cand
        raise ValueError(f"That event has no occurrence starting at {occurrence_start}.")
    return ev


def set_alarms(ev, alert_minutes: list[int] | None) -> None:
    if alert_minutes is None:
        return
    for alarm in list(ev.alarms() or []):
        ev.removeAlarm_(alarm)
    for m in alert_minutes:
        ev.addAlarm_(EventKit.EKAlarm.alarmWithRelativeOffset_(-60 * int(m)))


@tool("read", READ_ONLY)
def list_calendars() -> list[dict]:
    """List all calendars on this Mac (iCloud, Google, Exchange, etc.), with their account and whether they can be edited."""
    s = ek.ensure_access(ek.EVENT)
    default = s.defaultCalendarForNewEvents()
    out = []
    for c in s.calendarsForEntityType_(ek.EVENT):
        info = ek.calendar_info(c)
        info["default"] = default is not None and c.calendarIdentifier() == default.calendarIdentifier()
        out.append(info)
    return out

@tool("read", READ_ONLY)
def get_events(
    start: str | None = None,
    end: str | None = None,
    calendars: list[str] | None = None,
    query: str | None = None,
    include_notes: bool = False,
    limit: int = 100,
) -> dict:
    """Get calendar events between start and end (ISO dates like 2026-12-18 or 2026-12-18T09:00, local time).
    Defaults to the next 7 days from today. A date-only end is inclusive. Optionally filter by calendar
    names and by a text query matched against title, location and notes."""
    s = ek.ensure_access(ek.EVENT)
    st, en = ek.day_range(start, end)
    cals = [ek.find_calendar(ek.EVENT, c) for c in calendars] if calendars else None

    events = []
    # EventKit caps predicates at 4 years; walk in 1-year windows for long ranges.
    cursor = st
    while cursor < en:
        chunk_end = min(cursor + timedelta(days=365), en)
        pred = s.predicateForEventsWithStartDate_endDate_calendars_(ek.to_ns(cursor), ek.to_ns(chunk_end), cals)
        events.extend(s.eventsMatchingPredicate_(pred) or [])
        cursor = chunk_end

    if query:
        q = query.lower()
        events = [e for e in events if any(q in (t or "").lower() for t in (e.title(), e.location(), e.notes()))]

    seen, unique = set(), []
    for e in sorted(events, key=lambda e: e.startDate().timeIntervalSince1970()):
        key = (e.eventIdentifier(), e.startDate().timeIntervalSince1970())
        if key not in seen:
            seen.add(key)
            unique.append(e)

    return {
        "range": {"start": st.isoformat(timespec="minutes"), "end": en.isoformat(timespec="minutes")},
        "count": len(unique),
        "events": [event_info(e, include_notes) for e in unique[:limit]],
        "truncated": len(unique) > limit,
    }

@tool("write", WRITE)
def create_event(
    title: str,
    start: str,
    end: str | None = None,
    calendar: str | None = None,
    location: str | None = None,
    notes: str | None = None,
    url: str | None = None,
    all_day: bool = False,
    alert_minutes: list[int] | None = None,
    repeat: str | None = None,
    repeat_interval: int = 1,
    repeat_until: str | None = None,
) -> dict:
    """Create a calendar event. Times are ISO 8601 in local time (e.g. 2026-12-18T14:00). end defaults to
    1 hour after start (or the same day for all-day events). alert_minutes like [10, 60] adds reminders
    before the event. repeat is one of daily/weekly/monthly/yearly; repeat_interval=2 means every other one."""
    s = ek.ensure_access(ek.EVENT)
    cal = ek.find_calendar(ek.EVENT, calendar, writable=True) if calendar else s.defaultCalendarForNewEvents()
    if cal is None:
        raise ValueError("No default calendar is set; pass calendar=... (see list_calendars).")

    all_day = all_day or ek.is_date_only(start)
    st = ek.parse_dt(start)
    en = ek.parse_dt(end) if end else (st if all_day else st + timedelta(hours=1))
    if en < st:
        raise ValueError("end must not be before start.")

    ev = EventKit.EKEvent.eventWithEventStore_(s)
    ev.setTitle_(title)
    ev.setCalendar_(cal)
    ev.setStartDate_(ek.to_ns(st))
    ev.setEndDate_(ek.to_ns(en))
    ev.setAllDay_(all_day)
    if location:
        ev.setLocation_(location)
    if notes:
        ev.setNotes_(notes)
    if url:
        from Foundation import NSURL

        ev.setURL_(NSURL.URLWithString_(url))
    set_alarms(ev, alert_minutes)
    if repeat:
        if repeat not in FREQ:
            raise ValueError(f"repeat must be one of {', '.join(FREQ)}.")
        until = None
        if repeat_until:
            end_dt = ek.parse_dt(repeat_until)
            if ek.is_date_only(repeat_until):
                end_dt += timedelta(days=1, seconds=-1)  # "until the 21st" includes the 21st
            until = EventKit.EKRecurrenceEnd.recurrenceEndWithEndDate_(ek.to_ns(end_dt))
        rule = EventKit.EKRecurrenceRule.alloc().initRecurrenceWithFrequency_interval_end_(FREQ[repeat], repeat_interval, until)
        ev.addRecurrenceRule_(rule)

    ek.check(s.saveEvent_span_commit_error_(ev, EventKit.EKSpanThisEvent, True, None), "create the event")
    return {"created": event_info(ev)}

@tool("write", DESTRUCTIVE)
def update_event(
    event_id: str,
    occurrence_start: str | None = None,
    apply_to_future: bool = False,
    title: str | None = None,
    start: str | None = None,
    end: str | None = None,
    calendar: str | None = None,
    location: str | None = None,
    notes: str | None = None,
    all_day: bool | None = None,
    alert_minutes: list[int] | None = None,
    confirm_code: str | None = None,
) -> dict:
    """Change an existing event. Only the fields you pass are changed. For a recurring event, pass
    occurrence_start (the instance's start from get_events) to change one occurrence, and
    apply_to_future=true to also change all later ones (this needs user approval).
    Moving start keeps the duration unless end is given."""
    s = ek.ensure_access(ek.EVENT)
    ev = find_event(event_id, occurrence_start)
    if apply_to_future:
        args = dict(event_id=event_id, occurrence_start=occurrence_start, title=title, start=start, end=end,
                    calendar=calendar, location=location, notes=notes, all_day=all_day, alert_minutes=alert_minutes)
        pending = confirm("update_event", args, confirm_code,
                          {"event": event_info(ev, include_notes=False), "applies_to": "this and all future occurrences",
                           "changes": {k: v for k, v in args.items() if v is not None and k not in ("event_id", "occurrence_start")}})
        if pending:
            return pending
    if title is not None:
        ev.setTitle_(title)
    if start is not None:
        st = ek.parse_dt(start)
        duration = ev.endDate().timeIntervalSince1970() - ev.startDate().timeIntervalSince1970()
        ev.setStartDate_(ek.to_ns(st))
        if end is None:
            ev.setEndDate_(ek.to_ns(st + timedelta(seconds=duration)))
    if end is not None:
        ev.setEndDate_(ek.to_ns(ek.parse_dt(end)))
    if calendar is not None:
        ev.setCalendar_(ek.find_calendar(ek.EVENT, calendar, writable=True))
    if location is not None:
        ev.setLocation_(location)
    if notes is not None:
        ev.setNotes_(notes)
    if all_day is not None:
        ev.setAllDay_(all_day)
    set_alarms(ev, alert_minutes)

    span = EventKit.EKSpanFutureEvents if apply_to_future else EventKit.EKSpanThisEvent
    ek.check(s.saveEvent_span_commit_error_(ev, span, True, None), "update the event")
    return {"updated": event_info(ev)}


@tool("write", DESTRUCTIVE)
def delete_event(event_id: str, occurrence_start: str | None = None, delete_future: bool = False,
                 confirm_code: str | None = None) -> dict:
    """Delete an event. For a recurring event, pass occurrence_start to delete one occurrence, and
    delete_future=true to delete that occurrence and all later ones. Requires user approval."""
    s = ek.ensure_access(ek.EVENT)
    ev = find_event(event_id, occurrence_start)
    info = event_info(ev, include_notes=False)
    pending = confirm("delete_event", dict(event_id=event_id, occurrence_start=occurrence_start, delete_future=delete_future),
                      confirm_code, {"delete": info, "future_occurrences_too": delete_future})
    if pending:
        return pending
    span = EventKit.EKSpanFutureEvents if delete_future else EventKit.EKSpanThisEvent
    ek.check(s.removeEvent_span_commit_error_(ev, span, True, None), "delete the event")
    return {"deleted": info, "future_occurrences_deleted": delete_future}
