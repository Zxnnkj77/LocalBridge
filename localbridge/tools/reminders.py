"""Reminders tools (Apple Reminders via EventKit)."""

from __future__ import annotations

import threading

import EventKit
from ..registry import DESTRUCTIVE, READ_ONLY, WRITE, tool
from ..security import confirm

from . import eventkit as ek

PRIORITY_IN = {"none": 0, "high": 1, "medium": 5, "low": 9}


def priority_name(p: int) -> str:
    if p == 0:
        return "none"
    return "high" if p <= 4 else "medium" if p == 5 else "low"


def reminder_info(r) -> dict:
    info = {
        "id": r.calendarItemIdentifier(),
        "title": r.title(),
        "list": r.calendar().title() if r.calendar() else None,
        "completed": bool(r.isCompleted()),
    }
    due = ek.from_components(r.dueDateComponents())
    if due:
        info["due"] = due
    if r.priority():
        info["priority"] = priority_name(r.priority())
    if r.notes():
        info["notes"] = r.notes()
    if r.isCompleted() and r.completionDate():
        info["completed_at"] = ek.from_ns(r.completionDate())
    if r.URL():
        info["url"] = str(r.URL().absoluteString())
    return info


def fetch(s, predicate) -> list:
    done = threading.Event()
    box: dict = {}

    def handler(reminders):
        box["items"] = list(reminders or [])
        done.set()

    s.fetchRemindersMatchingPredicate_completion_(predicate, handler)
    if not done.wait(30):
        raise TimeoutError("Reminders took too long to respond.")
    return box["items"]


def find_reminder(reminder_id: str):
    s = ek.ensure_access(ek.REMINDER)
    r = s.calendarItemWithIdentifier_(reminder_id)
    if r is None or not isinstance(r, EventKit.EKReminder):
        raise ValueError(f"No reminder with id '{reminder_id}'. Use get_reminders to find the id.")
    return s, r


def set_due(r, due: str | None, alert: bool) -> None:
    for alarm in list(r.alarms() or []):
        r.removeAlarm_(alarm)
    if not due:
        r.setDueDateComponents_(None)
        return
    r.setDueDateComponents_(ek.to_components(due))
    if alert and not ek.is_date_only(due):
        r.addAlarm_(EventKit.EKAlarm.alarmWithAbsoluteDate_(ek.to_ns(ek.parse_dt(due))))


@tool("read", READ_ONLY)
def list_reminder_lists() -> list[dict]:
    """List all Reminders lists, with how many incomplete reminders each has."""
    s = ek.ensure_access(ek.REMINDER)
    default = s.defaultCalendarForNewReminders()
    cals = list(s.calendarsForEntityType_(ek.REMINDER))
    pending = fetch(s, s.predicateForIncompleteRemindersWithDueDateStarting_ending_calendars_(None, None, cals))
    counts: dict[str, int] = {}
    for r in pending:
        counts[r.calendar().calendarIdentifier()] = counts.get(r.calendar().calendarIdentifier(), 0) + 1
    out = []
    for c in cals:
        info = ek.calendar_info(c)
        info["incomplete"] = counts.get(c.calendarIdentifier(), 0)
        info["default"] = default is not None and c.calendarIdentifier() == default.calendarIdentifier()
        out.append(info)
    return out

@tool("read", READ_ONLY)
def get_reminders(
    lists: list[str] | None = None,
    status: str = "incomplete",
    due_before: str | None = None,
    due_after: str | None = None,
    query: str | None = None,
    limit: int = 100,
) -> dict:
    """Get reminders. status is 'incomplete' (default), 'completed' or 'all'. Filter by list names, by due
    date range (ISO dates, local time; due_before is inclusive for a date-only value), or by text in the
    title or notes. Incomplete reminders are sorted by due date, undated ones last."""
    if status not in {"incomplete", "completed", "all"}:
        raise ValueError("status must be 'incomplete', 'completed' or 'all'.")
    s = ek.ensure_access(ek.REMINDER)
    cals = [ek.find_calendar(ek.REMINDER, n) for n in lists] if lists else None

    if status == "incomplete":
        pred = s.predicateForIncompleteRemindersWithDueDateStarting_ending_calendars_(None, None, cals)
    elif status == "completed":
        pred = s.predicateForCompletedRemindersWithCompletionDateStarting_ending_calendars_(None, None, cals)
    else:
        pred = s.predicateForRemindersInCalendars_(cals)
    items = fetch(s, pred)

    if due_before or due_after:
        lo, hi = ek.day_range(due_after or "1970-01-01", due_before or "2999-12-30")
        kept = []
        for r in items:
            comps = r.dueDateComponents()
            if comps is None:
                continue
            ts = ek.NSCalendar.currentCalendar().dateFromComponents_(comps).timeIntervalSince1970()
            if lo.timestamp() <= ts < hi.timestamp():
                kept.append(r)
        items = kept
    if query:
        q = query.lower()
        items = [r for r in items if q in (r.title() or "").lower() or q in (r.notes() or "").lower()]

    infos = [reminder_info(r) for r in items]
    if status == "completed":
        infos.sort(key=lambda i: i.get("completed_at") or "", reverse=True)
    else:
        infos.sort(key=lambda i: (i.get("due") is None, i.get("due") or ""))
    return {"count": len(infos), "reminders": infos[:limit], "truncated": len(infos) > limit}

@tool("write", WRITE)
def create_reminder(
    title: str,
    list: str | None = None,
    due: str | None = None,
    notes: str | None = None,
    priority: str = "none",
    alert: bool = True,
    url: str | None = None,
) -> dict:
    """Create a reminder. due is an ISO date (2026-12-18, an all-day reminder) or date-time
    (2026-12-18T09:00, local time; a notification fires then unless alert=false). priority is
    none/low/medium/high. list defaults to the user's default Reminders list."""
    s = ek.ensure_access(ek.REMINDER)
    cal = ek.find_calendar(ek.REMINDER, list, writable=True) if list else s.defaultCalendarForNewReminders()
    if cal is None:
        raise ValueError("No default Reminders list is set; pass list=... (see list_reminder_lists).")
    if priority not in PRIORITY_IN:
        raise ValueError("priority must be none, low, medium or high.")

    r = EventKit.EKReminder.reminderWithEventStore_(s)
    r.setTitle_(title)
    r.setCalendar_(cal)
    r.setPriority_(PRIORITY_IN[priority])
    if notes:
        r.setNotes_(notes)
    if url:
        from Foundation import NSURL

        r.setURL_(NSURL.URLWithString_(url))
    set_due(r, due, alert)
    ek.check(s.saveReminder_commit_error_(r, True, None), "create the reminder")
    return {"created": reminder_info(r)}

@tool("write", WRITE)
def update_reminder(
    reminder_id: str,
    title: str | None = None,
    completed: bool | None = None,
    due: str | None = None,
    clear_due: bool = False,
    notes: str | None = None,
    priority: str | None = None,
    list: str | None = None,
) -> dict:
    """Change a reminder: mark it done (completed=true) or not done, rename it, reschedule it (due),
    remove its due date (clear_due=true), edit notes or priority, or move it to another list."""
    s, r = find_reminder(reminder_id)
    if title is not None:
        r.setTitle_(title)
    if completed is not None:
        r.setCompleted_(completed)
    if clear_due:
        set_due(r, None, False)
    elif due is not None:
        set_due(r, due, True)
    if notes is not None:
        r.setNotes_(notes)
    if priority is not None:
        if priority not in PRIORITY_IN:
            raise ValueError("priority must be none, low, medium or high.")
        r.setPriority_(PRIORITY_IN[priority])
    if list is not None:
        r.setCalendar_(ek.find_calendar(ek.REMINDER, list, writable=True))
    ek.check(s.saveReminder_commit_error_(r, True, None), "update the reminder")
    return {"updated": reminder_info(r)}

@tool("write", DESTRUCTIVE)
def delete_reminder(reminder_id: str, confirm_code: str | None = None) -> dict:
    """Permanently delete a reminder. To just mark it done, use update_reminder with completed=true.
    Requires user approval."""
    s, r = find_reminder(reminder_id)
    info = reminder_info(r)
    pending = confirm("delete_reminder", {"reminder_id": reminder_id}, confirm_code, {"delete": info})
    if pending:
        return pending
    ek.check(s.removeReminder_commit_error_(r, True, None), "delete the reminder")
    return {"deleted": info}
