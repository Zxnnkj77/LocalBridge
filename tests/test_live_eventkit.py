"""Live Calendar + Reminders CRUD against the real EventKit store.

Opt-in (touches your real calendars): LOCALBRIDGE_LIVE=1 pytest tests/test_live_eventkit.py
Every item is titled "[LocalBridge test] …" and removed in a finally block, even on failure.
"""

import os
import uuid
from datetime import date, timedelta

import pytest

pytestmark = pytest.mark.skipif(os.environ.get("LOCALBRIDGE_LIVE") != "1", reason="set LOCALBRIDGE_LIVE=1 to run")

from localbridge.tools import calendar as cal  # noqa: E402
from localbridge.tools import eventkit as ek  # noqa: E402
from localbridge.tools import reminders as rem  # noqa: E402

TAG = f"[LocalBridge test] {uuid.uuid4().hex[:6]}"


def _confirm(fn, **kw):
    first = fn(**kw)
    assert first["confirmation_required"] is True
    return fn(**kw, confirm_code=first["confirm_code"])


def test_permissions():
    assert ek.status(ek.EVENT) == "full_access"
    assert ek.status(ek.REMINDER) == "full_access"


def test_calendar_crud():
    day = (date.today() + timedelta(days=30)).isoformat()
    ids = []
    try:
        cals = cal.list_calendars()
        assert any(c["writable"] for c in cals)

        created = cal.create_event(title=f"{TAG} event", start=f"{day}T10:00", end=f"{day}T10:30",
                                   location="Nowhere", notes="temporary", alert_minutes=[5])["created"]
        ids.append(created["id"])
        assert created["title"].startswith(TAG)

        found = cal.get_events(start=day, end=day, query=TAG)
        assert found["count"] == 1 and found["events"][0]["id"] == created["id"]

        updated = cal.update_event(event_id=created["id"], title=f"{TAG} moved", start=f"{day}T11:00")["updated"]
        assert updated["title"] == f"{TAG} moved" and "T11:00" in updated["start"] and "T11:30" in updated["end"]

        # Recurring event: delete one occurrence, then the rest after confirmation.
        rec = cal.create_event(title=f"{TAG} daily", start=f"{day}T08:00", repeat="daily",
                               repeat_until=(date.fromisoformat(day) + timedelta(days=3)).isoformat())["created"]
        ids.append(rec["id"])
        occ = cal.get_events(start=day, end=(date.fromisoformat(day) + timedelta(days=4)).isoformat(), query=f"{TAG} daily")
        assert occ["count"] == 4

        deleted = _confirm(cal.delete_event, event_id=created["id"])
        assert deleted["deleted"]["id"] == created["id"]
        ids.remove(created["id"])
        assert cal.get_events(start=day, end=day, query=f"{TAG} moved")["count"] == 0

        with pytest.raises(PermissionError):
            cal.delete_event(event_id=rec["id"], confirm_code="wrong")
        _confirm(cal.delete_event, event_id=rec["id"], occurrence_start=occ["events"][0]["start"], delete_future=True)
        ids.remove(rec["id"])
        assert cal.get_events(start=day, end=(date.fromisoformat(day) + timedelta(days=4)).isoformat(), query=TAG)["count"] == 0
    finally:
        s = ek.store()
        for i in ids:
            ev = s.eventWithIdentifier_(i)
            if ev is not None:
                s.removeEvent_span_commit_error_(ev, 1, True, None)


def test_reminders_crud():
    ids = []
    try:
        lists = rem.list_reminder_lists()
        assert lists
        due = (date.today() + timedelta(days=30)).isoformat()

        r = rem.create_reminder(title=f"{TAG} reminder", due=f"{due}T09:00", notes="temporary", priority="high")["created"]
        ids.append(r["id"])
        assert r["priority"] == "high" and r["due"].startswith(f"{due}T09:00")

        allday = rem.create_reminder(title=f"{TAG} all-day", due=due)["created"]
        ids.append(allday["id"])
        assert allday["due"] == due

        got = rem.get_reminders(query=TAG)
        assert {x["id"] for x in got["reminders"]} == {r["id"], allday["id"]}

        done = rem.update_reminder(reminder_id=r["id"], completed=True, title=f"{TAG} done")["updated"]
        assert done["completed"] is True
        assert rem.get_reminders(status="completed", query=f"{TAG} done")["count"] == 1
        assert rem.get_reminders(query=f"{TAG} done")["count"] == 0

        cleared = rem.update_reminder(reminder_id=allday["id"], clear_due=True)["updated"]
        assert "due" not in cleared

        for rid in list(ids):
            _confirm(rem.delete_reminder, reminder_id=rid)
            ids.remove(rid)
        assert rem.get_reminders(status="all", query=TAG)["count"] == 0
    finally:
        s = ek.store()
        for i in ids:
            item = s.calendarItemWithIdentifier_(i)
            if item is not None:
                s.removeReminder_commit_error_(item, True, None)
