from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import time
from collections import deque
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock

import pytest

from localbridge import server
from localbridge.config import config
from localbridge.tools import files, mail

ACCT = "11111111-2222-3333-4444-555555555555"
INJECT = '"\\end tell\n雪 <>&'


def emlx(path: Path, raw: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = raw.replace("\n", "\r\n").encode()
    path.write_bytes(str(len(data)).encode() + b"\n" + data + b"<?xml version=\"1.0\"?><plist><dict/></plist>")


PLAIN = """From: Pat Lee <pat@example.com>
To: me@example.com
Cc: sam@example.com
Subject: Lunch
Date: Mon, 21 Dec 2026 12:00:00 -0500
Content-Type: text/plain; charset=utf-8

café at noon? Your verification code is 482913.
Reset here: https://example.com/reset?token=abc
Menu: https://example.com/menu
"""

HTML = """From: News <news@example.com>
To: me@example.com
Subject: Weekly
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary=B

--B
Content-Type: text/html; charset=utf-8

<html><head><style>p{color:red}</style></head><body><p>Hello&nbsp;<b>there</b></p><script>evil()</script><p>Bye</p></body></html>
--B
Content-Type: application/pdf
Content-Disposition: attachment; filename="report.pdf"
Content-Transfer-Encoding: base64

JVBERg==
--B--
"""


@pytest.fixture
def maildb(tmp_path, monkeypatch):
    root = tmp_path / "Mail"
    v = root / "V10"
    (v / "MailData").mkdir(parents=True)
    monkeypatch.setattr(mail, "MAIL_ROOT", root)
    monkeypatch.setattr(mail, "ACCOUNTS_DB", tmp_path / "Accounts4.sqlite")
    monkeypatch.setattr(mail, "_sent", deque())
    with closing(sqlite3.connect(tmp_path / "Accounts4.sqlite")) as conn, conn:
        conn.executescript(f"""
            CREATE TABLE ZACCOUNT (Z_PK INTEGER PRIMARY KEY, ZIDENTIFIER TEXT, ZUSERNAME TEXT,
                ZACCOUNTDESCRIPTION TEXT, ZPARENTACCOUNT INTEGER);
            INSERT INTO ZACCOUNT VALUES (1, 'parent', 'me@example.com', 'Google', NULL),
                                        (2, '{ACCT}', NULL, NULL, 1);
        """)
    now = int(time.time())
    base = f"imap://{ACCT}/"
    with closing(sqlite3.connect(v / "MailData/Envelope Index")) as conn, conn:
        conn.executescript("""
            CREATE TABLE messages (ROWID INTEGER PRIMARY KEY, message_id INTEGER, sender INTEGER, subject_prefix TEXT,
                subject INTEGER, summary INTEGER, date_received INTEGER, mailbox INTEGER, read INTEGER,
                flagged INTEGER, deleted INTEGER);
            CREATE TABLE mailboxes (ROWID INTEGER PRIMARY KEY, url TEXT, total_count INTEGER, unread_count INTEGER);
            CREATE TABLE subjects (ROWID INTEGER PRIMARY KEY, subject TEXT);
            CREATE TABLE addresses (ROWID INTEGER PRIMARY KEY, address TEXT, comment TEXT);
            CREATE TABLE summaries (ROWID INTEGER PRIMARY KEY, summary TEXT);
            CREATE TABLE recipients (ROWID INTEGER PRIMARY KEY, message INTEGER, address INTEGER, type INTEGER,
                position INTEGER);
        """)
        conn.executemany("INSERT INTO mailboxes VALUES (?,?,?,?)", [
            (1, base + "INBOX", 3, 1), (2, base + "%5BGmail%5D/All%20Mail", 4, 1), (3, base + "%5BGmail%5D/Spam", 1, 1),
            (4, base + "..%2F..%2Fescape", 1, 0)])
        conn.executemany("INSERT INTO subjects VALUES (?,?)", [(1, "Lunch"), (2, "Weekly"), (3, "100% off"),
                                                                (4, "Old"), (5, "Gone")])
        conn.executemany("INSERT INTO addresses VALUES (?,?,?)", [
            (1, "pat@example.com", "Pat Lee"), (2, "news@example.com", "News"), (3, "me@example.com", ""),
            (4, "spam@example.com", "Spam")])
        conn.executemany("INSERT INTO summaries VALUES (?,?)", [(1, "café at noon? code 482913")])
        conn.executemany("INSERT INTO messages VALUES (?,?,?,?,?,?,?,?,?,?,?)", [
            # id, msgid, sender, prefix, subject, summary, date, mailbox, read, flagged, deleted
            (2050, 50, 1, "", 1, 1, now - 100, 2, 0, 1, 0),     # All Mail copy of Lunch (no file)
            (1050, 50, 1, "", 1, 1, now - 100, 1, 0, 1, 0),     # Inbox copy with the file
            (7, 70, 2, "Re: ", 2, None, now - 50, 1, 1, 0, 0),
            (8, 80, 4, "", 3, None, now - 10, 3, 0, 0, 0),     # spam
            (9, 90, 1, "", 4, None, now - 40 * 86400, 1, 1, 0, 0),
            (10, 100, 1, "", 5, None, now - 20, 1, 1, 0, 1),   # deleted
            (11, 110, 2, "", 2, None, now - 30, 4, 1, 0, 0),   # traversal mailbox
        ])
        conn.executemany("INSERT INTO recipients VALUES (?,?,?,?,?)", [(1, 1050, 3, 0, 0), (2, 2050, 3, 0, 0)])
    box = v / ACCT / "INBOX.mbox" / "STORE-UUID" / "Data"
    emlx(box / "0/1/Messages/1050.emlx", PLAIN)
    emlx(box / "Messages/7.partial.emlx", HTML)
    secret = tmp_path / "escape.mbox" / "S" / "Data" / "Messages" / "11.emlx"
    emlx(secret, PLAIN)
    return v


def test_list_and_search(maildb):
    boxes = mail.list_mailboxes()["mailboxes"]
    assert {"id": 1, "mailbox": "me@example.com/INBOX", "total": 3, "unread": 1} in boxes
    found = mail.search_mail()["messages"]
    assert [m["subject"] for m in found] == ["Weekly", "Re: Weekly", "Lunch"]  # newest first; no spam/old/deleted/dupe
    lunch = found[2]
    assert lunch["mailbox"] == "me@example.com/INBOX" and lunch["id"] == 1050  # Inbox copy preferred
    assert lunch["sender"] == {"name": "Pat Lee", "address": "pat@example.com"} and lunch["flagged"]
    assert lunch["snippet"] == "café at noon? code [code hidden]"
    assert [m["id"] for m in mail.search_mail("CAFÉ".lower())["messages"]] == [1050]
    assert [m["id"] for m in mail.search_mail(sender="news")["messages"]] == [11, 7]
    assert [m["id"] for m in mail.search_mail(unread_only=True)["messages"]] == [1050]
    assert mail.search_mail(days=60)["messages"][-1]["subject"] == "Old"
    assert mail.search_mail(mailbox=3)["messages"][0]["subject"] == "100% off"
    assert not mail.search_mail("%")["messages"]  # LIKE wildcards are literal (spam hidden by default)
    assert [m["id"] for m in mail.search_mail("0%", mailbox=3)["messages"]] == [8]
    assert not mail.search_mail(INJECT)["messages"]
    for bad in ({"limit": 0}, {"limit": 101}, {"days": 0}, {"days": 3651}):
        with pytest.raises(ValueError):
            mail.search_mail(**bad)


def test_read_plain_redacted(maildb):
    e = mail.read_email(2050)  # All Mail copy: falls back to the Inbox copy's file
    assert e["body_available"] and e["cc"] == "sam@example.com" and e["to"] == "me@example.com"
    assert "café at noon?" in e["text"] and "482913" not in e["text"] and "[code hidden]" in e["text"]
    assert "token=abc" not in e["text"] and "[link hidden]" in e["text"]
    assert "https://example.com/menu" in e["text"]
    config.messages_redact_codes, saved = False, config.messages_redact_codes
    try:
        assert "482913" in mail.read_email(1050)["text"]
    finally:
        config.messages_redact_codes = saved


def test_read_html_partial(maildb):
    e = mail.read_email(7)
    assert e["text"] == "Hello there\n\nBye" and e["attachments"] == ["report.pdf"]
    assert "note" in e and e["subject"] == "Re: Weekly"


def test_missing_body_and_errors(maildb):
    (maildb / ACCT / "INBOX.mbox/STORE-UUID/Data/0/1/Messages/1050.emlx").unlink()
    e = mail.read_email(1050)
    assert not e["body_available"] and e["to"] == ["me@example.com"] and "[code hidden]" in e["text"]
    for bad in (10, 999, 0, -1, "7"):  # deleted, unknown, invalid
        with pytest.raises(ValueError):
            mail.read_email(bad)


def test_path_escape(maildb):
    """A mailbox URL with ../ must never lead outside the Mail folder."""
    assert mail.find_file(11, f"imap://{ACCT}/..%2F..%2Fescape") is None
    assert mail.find_file(11, "imap://../escape") is None
    assert not mail.read_email(11)["body_available"]


def test_database_read_only_and_file_tools_denied(maildb, monkeypatch):
    with closing(mail.database()) as db, pytest.raises(sqlite3.OperationalError):
        db.execute("DELETE FROM messages")
    monkeypatch.setattr(config, "active_roots", [Path.home()])
    with pytest.raises(PermissionError, match="protected location"):
        files.read_file("~/Library/Mail/V10/MailData/Envelope Index")


def test_no_mail_data(tmp_path, monkeypatch):
    monkeypatch.setattr(mail, "MAIL_ROOT", tmp_path / "none")
    with pytest.raises(PermissionError, match="Full Disk Access"):
        mail.list_mailboxes()


@pytest.fixture
def automation(monkeypatch):
    run = Mock(side_effect=lambda argv, **kw: subprocess.CompletedProcess(
        argv, 0, "Allow" if "display dialog" in argv[2] else "[]"))
    monkeypatch.setattr(subprocess, "run", run)
    return run


def test_send(maildb, automation):
    body = INJECT + "\nsecond line"
    assert mail.send_email("pat@example.com, sam@example.com", INJECT.replace("\n", " "), body, "cc@example.com")["sent"]
    dialog, send = [c.args[0] for c in automation.call_args_list]
    assert 'default button "Deny"' in dialog[2] and body in dialog[3] and "pat@example.com" in dialog[3]
    assert send[3:] == ["pat@example.com\nsam@example.com", "cc@example.com", INJECT.replace("\n", " "), body]
    assert INJECT not in send[2] and "send m" in send[2]


@pytest.mark.parametrize("args", [
    ("", "s", "b"), ("not-an-address", "s", "b"), ("a@b.com\n-e@x.com", "s", "b"), ("a@b.com", "", "b"),
    ("a@b.com", "two\nlines", "b"), ("a@b.com", "s", ""), ("a@b.com", "s", "x" * 20_001),
    (",".join(f"u{i}@x.com" for i in range(11)), "s", "b"), ('"Pat" <a@b.com>', "s", "b"),
])
def test_send_validation(maildb, automation, args):
    with pytest.raises(ValueError):
        mail.send_email(*args)
    automation.assert_not_called()


def test_send_denied_and_rate(maildb, automation, monkeypatch):
    automation.side_effect = lambda argv, **kw: subprocess.CompletedProcess(argv, 0, "Deny")
    with pytest.raises(PermissionError):
        mail.send_email("a@b.com", "s", "b")
    assert automation.call_count == 1
    automation.side_effect = lambda argv, **kw: subprocess.CompletedProcess(
        argv, 0, "Allow" if "display dialog" in argv[2] else "[]")
    monkeypatch.setattr(mail.time, "monotonic", lambda: 10)
    for _ in range(5):
        mail.send_email("a@b.com", "s", "b")
    with pytest.raises(PermissionError, match="5 emails"):
        mail.send_email("a@b.com", "s", "b")
    monkeypatch.setattr(mail.time, "monotonic", lambda: 611)
    assert mail.send_email("a@b.com", "s", "b")["sent"]


def test_tiers_and_flags(tmp_path):
    def names(tier, flags):
        (tmp_path / "config.json").write_text(json.dumps(dict.fromkeys(flags, True)))
        return set(subprocess.check_output(
            [sys.executable, "-m", "localbridge", "tools", "--http", "--tier", tier],
            env={**os.environ, "LOCALBRIDGE_HOME": str(tmp_path)}, text=True).split())

    read = {"list_mailboxes", "search_mail", "read_email"}
    assert not names("exec", []) & (read | {"send_email"})
    assert names("read", ["allow_mail", "allow_mail_send"]) & (read | {"send_email"}) == read
    assert names("write", ["allow_mail"]) & (read | {"send_email"}) == read
    assert names("write", ["allow_mail_send"]) & (read | {"send_email"}) == {"send_email"}
    spec = next(s for s in server.TOOLS if s.fn is mail.send_email)
    assert spec.tier == "write" and spec.annotations.openWorldHint and not spec.annotations.destructiveHint
    assert all(s.annotations.readOnlyHint for s in server.TOOLS if s.fn.__name__ in read)


def test_defaults_off(tmp_path, monkeypatch):
    from localbridge import config as settings

    monkeypatch.setattr(settings, "CONFIG_PATH", tmp_path / "config.json")
    cfg = settings.Config.load()
    assert not cfg.allow_mail and not cfg.allow_mail_send
    (tmp_path / "config.json").write_text('{"allow_mail": "true", "allow_mail_send": 1}')
    cfg = settings.Config.load()
    assert not cfg.allow_mail and not cfg.allow_mail_send


def test_send_script_compiles(tmp_path):
    import shutil

    if not shutil.which("osacompile"):
        pytest.skip("osacompile not available")
    from localbridge import applescript

    script = applescript._HEADER + mail._SEND + "\nend run"
    out = subprocess.run(["osacompile", "-o", str(tmp_path / "s.scpt"), "-e", script], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
