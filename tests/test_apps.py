from __future__ import annotations

import html
import json
import os
import sqlite3
import subprocess
import sys
import time
from collections import deque
from contextlib import closing
from pathlib import Path
from unittest.mock import MagicMock, Mock

import pytest

from localbridge import applescript, server
from localbridge.config import config
from localbridge.tools import files, messages as msg, music, notes

INJECT = '"\\end tell\n雪 <>&'
NOTE = "x-coredata://12345678-abcd-1234-abcd-123456789ABC/ICNote/p23"
TRACK = "ABCD12345678ABCD"
PHONE = "+15551234567"
FLAGS = ["allow_messages", "allow_messages_send", "allow_notes", "allow_music"]


@pytest.fixture
def automation(monkeypatch):
    run = Mock(return_value=subprocess.CompletedProcess([], 0, "[]"))
    monkeypatch.setattr(subprocess, "run", run)
    return run


@pytest.fixture
def db(tmp_path, monkeypatch, automation):
    path = tmp_path / "chat.db"
    monkeypatch.setattr(msg, "DB", path)
    monkeypatch.setattr(msg, "_sent", deque())
    cn = MagicMock()
    monkeypatch.setitem(sys.modules, "Contacts", cn)
    cn.CNContactStore.authorizationStatusForEntityType_.return_value = cn.CNAuthorizationStatusAuthorized
    person = MagicMock()
    person.givenName.return_value = "Pat"
    person.familyName.return_value = "Lee"
    number = Mock()
    number.value.return_value.stringValue.return_value = "(555) 123-4567"
    person.phoneNumbers.return_value = [number]
    person.emailAddresses.return_value = []
    store = cn.CNContactStore.alloc().init()
    store.enumerateContactsWithFetchRequest_error_usingBlock_.side_effect = (
        lambda request, error, callback: (not callback(person, None), None))
    payload = "café 雪".encode()
    blob = (b"\x04\x0bstreamtyped\x81\xe8\x03\x84\x01@\x84\x84\x84\x12NSAttributedString"
            b"\x00\x84\x84\x08NSObject\x00\x85\x92\x84\x84\x84\x08NSString\x01\x94\x84\x01+"
            + bytes([len(payload)]) + payload + b"\x86\x84\x02iI")
    now = msg._ns(time.time() - 60)
    with closing(sqlite3.connect(path)) as conn, conn:
        conn.executescript("""
            CREATE TABLE message (date INTEGER, handle_id INTEGER, is_from_me INTEGER,
                is_read INTEGER, text TEXT, attributedBody BLOB);
            CREATE TABLE handle (id TEXT);
            CREATE TABLE chat (display_name TEXT);
            CREATE TABLE chat_message_join (chat_id INTEGER, message_id INTEGER);
            CREATE TABLE chat_handle_join (chat_id INTEGER, handle_id INTEGER);
            CREATE TABLE attachment (filename TEXT, transfer_name TEXT);
            CREATE TABLE message_attachment_join (message_id INTEGER, attachment_id INTEGER);
            INSERT INTO chat VALUES (NULL), ('Group');
            INSERT INTO chat_handle_join VALUES (1,1),(2,1),(2,2);
            INSERT INTO chat_message_join VALUES (1,1),(1,2),(1,3);
            INSERT INTO attachment VALUES ('~/private/photo.png',NULL);
            INSERT INTO message_attachment_join VALUES (1,1);
        """)
        conn.executemany("INSERT INTO handle VALUES (?)", [(PHONE,), ("group-only",)])
        conn.executemany("INSERT INTO message VALUES (?,?,?,?,?,?)", [
            (now, 1, 0, 1, None, blob),
            (now + 10**9, 0, 1, 1, INJECT, None),
            (now + 2*10**9, 1, 0, 0, "验证码 123456", None)])
    return path


def test_read_messages(db, automation):
    chat, = msg.list_chats()["chats"]
    assert chat["unread_count"] == 1 and chat["participants"] == [{"name": "Pat Lee", "handle": PHONE}]
    first, second, last = msg.read_chat(1)["messages"]
    assert first["sender"] == "Pat Lee" and first["text"] == "café 雪"
    assert first["attachments"] == ["photo.png"] and second["is_from_me"]
    assert last["text"] == "验证码 [code hidden]"
    assert msg.read_chat(1, 1, last["time"])["messages"] == [second]
    assert msg.search_messages("CAFÉ", "Pat Lee")["messages"] == [first]
    assert msg.search_messages(INJECT, PHONE)["messages"] == [second]
    assert not msg.search_messages("123456")["messages"]
    sys.modules["Contacts"].CNContactStore.authorizationStatusForEntityType_.return_value = -1
    assert msg.read_chat(1)["messages"][0]["sender"] == PHONE
    automation.assert_not_called()


def test_immutable_and_denied(db, monkeypatch):
    with closing(msg.database()) as conn, pytest.raises(sqlite3.OperationalError, match="readonly"):
        conn.execute("DELETE FROM message")
    monkeypatch.setattr(config, "active_roots", [Path.home()])
    with pytest.raises(PermissionError, match="protected location"):
        files.read_file("~/Library/Messages/chat.db")


def test_decode():
    prefix = b"\x04\x0bstreamtypedNSString\x01+\x81\x00\x01"
    assert msg.decode_body(prefix + b"x"*256) == "x"*256
    for bad in (None, b"bad", prefix, prefix + b"\xff"*256):
        assert msg.decode_body(bad) == "[unreadable]"


@pytest.mark.parametrize("word", ["验证码", "OTP", "verification", "passcode", "código", "認証", "код", "رمز"])
def test_redact(word, monkeypatch):
    assert msg.redact(f"1234 {word} 12345678", PHONE) == f"[code hidden] {word} [code hidden]"
    assert msg.redact("Your 456789", "12345") == "Your [code hidden]"
    assert msg.redact("Year 2026", PHONE) == "Year 2026"
    monkeypatch.setattr(config, "messages_redact_codes", False)
    assert msg.redact("OTP 1234", PHONE) == "OTP 1234"


def test_send(db, automation, monkeypatch):
    monkeypatch.setattr(config, "approval_mode", "code")
    monkeypatch.setattr(msg, "contacts", lambda: {INJECT: "Pat"})
    automation.side_effect = [subprocess.CompletedProcess([], 0, out) for out in ("Allow\n", "[]")]
    text = INJECT.ljust(999, "x") + "!"
    assert msg.send_message(INJECT, text)["sent"]
    dialog, send = [c.args[0] for c in automation.call_args_list]
    assert 'default button "Deny"' in dialog[2]
    assert text in dialog[3] and "Pat" in dialog[3] and INJECT in dialog[3]
    assert send[3:] == [INJECT, text]
    assert INJECT not in dialog[2] + send[2]


@pytest.mark.parametrize("outcome", ["Deny", subprocess.TimeoutExpired("osascript", 60),
                                     subprocess.CalledProcessError(1, "osascript"), FileNotFoundError()])
def test_denied(db, automation, outcome):
    automation.side_effect = [subprocess.CompletedProcess([], 0, outcome) if isinstance(outcome, str) else outcome]
    with pytest.raises(PermissionError):
        msg.send_message(PHONE, "hi")
    assert automation.call_count == 1 and "display dialog" in automation.call_args.args[0][2]


def test_send_validation(db, automation, monkeypatch):
    for recipient, body in [("unknown", "hi"), ("group-only", "hi"), ("Group", "hi"), (PHONE, "a"*1001)]:
        with pytest.raises(ValueError):
            msg.send_message(recipient, body)
    # Same person, two handles, no direct chat with either: still ambiguous, nothing sent.
    monkeypatch.setattr(msg, "contacts", lambda: {"+15550001111": "Pat", "+15550002222": "Pat"})
    with pytest.raises(ValueError, match="use one of"):
        msg.send_message("Pat", "hi")
    automation.assert_not_called()


def test_rate(db, automation, monkeypatch):
    monkeypatch.setattr(msg.time, "monotonic", lambda: 10)
    automation.side_effect = lambda argv, **kw: subprocess.CompletedProcess(
        argv, 0, "Allow" if "display dialog" in argv[2] else "[]")
    for _ in range(5):
        msg.send_message("Pat Lee", "hello")
    with pytest.raises(PermissionError, match="5 sends"):
        msg.send_message(PHONE, "hello")
    assert sum("send msgText" in c.args[0][2] for c in automation.call_args_list) == 5
    monkeypatch.setattr(msg.time, "monotonic", lambda: 610)
    assert msg.send_message(PHONE, "hello")["sent"]


def test_notes(automation):
    automation.side_effect = [subprocess.CompletedProcess([], 0, json.dumps(data)) for data in (
        [["Inbox", "Local", 2]], [[NOTE, "Test", "Inbox", "today", "x"*300]],
        ["Test", "a & b"], [NOTE], [NOTE], [], [])]
    assert notes.list_note_folders()["folders"] == [{"name": "Inbox", "account": "Local", "count": 2}]
    assert notes.search_notes(INJECT, INJECT)["notes"][0]["snippet"] == "x"*200
    assert notes.read_note(NOTE)["text"] == "a & b"
    assert notes.create_note(INJECT, INJECT, INJECT)["id"] == NOTE
    assert notes.append_to_note(NOTE, INJECT)["id"] == NOTE
    with pytest.raises(PermissionError, match="locked"):
        notes.read_note(NOTE)
    with pytest.raises(PermissionError, match="locked"):
        notes.append_to_note(NOTE, "x")
    with pytest.raises(ValueError):
        notes.read_note(NOTE + INJECT)
    calls = [c.args[0] for c in automation.call_args_list]
    assert all(INJECT not in c[2] for c in calls)
    assert calls[1][3:5] == [INJECT, INJECT] and calls[3][4] == INJECT
    assert html.escape(INJECT) in calls[3][3] and "plaintext of n" in calls[2][2]
    assert calls[4][4] == "<p>&quot;\\end tell</p><p>雪 &lt;&gt;&amp;</p>"
    assert calls[3][3].endswith(calls[4][4])


def test_music(automation):
    automation.return_value.stdout = '["playing",47,"a","b","c",12,90]'
    assert music.now_playing() == dict(state="playing", volume=47, track="a", artist="b", album="c",
                                      position=12, duration=90)
    automation.return_value.stdout = json.dumps([["Favorites", TRACK]])
    assert music.list_playlists()["playlists"][0]["name"] == "Favorites"
    automation.return_value.stdout = json.dumps([[TRACK, "a", "b", "c"]])
    assert music.search_library(INJECT)["tracks"][0]["id"] == TRACK
    assert automation.call_args.args[0][3] == INJECT
    automation.return_value.stdout = "[]"
    for cmd in ("play", "pause", "next", "previous", "set_volume"):
        assert music.music_control(cmd, 100)["action"] == cmd
    assert music.play(TRACK)["playing"] and music.play(playlist=INJECT)["playing"]
    assert automation.call_args.args[0][-1] == INJECT
    assert all(INJECT not in c.args[0][2] for c in automation.call_args_list)
    for args in [("set_volume", -1), ("set_volume", 101), (INJECT, None)]:
        with pytest.raises(ValueError):
            music.music_control(*args)
    with pytest.raises(ValueError):
        music.play(INJECT)


def test_probes(db, automation, monkeypatch, capsys):
    for flag in FLAGS:
        monkeypatch.setattr(config, flag, True)
    automation.side_effect = [subprocess.CalledProcessError(1, [], stderr=s)
                              for s in ("-1743", "Not authorized", "-1743")]
    server._app_checks()
    output = capsys.readouterr().out
    assert "database readable" in output
    for app in ("Messages", "Notes", "Music"):
        assert f"Allow {app} for" in output
    assert output.count("Automation") == 3
    monkeypatch.setattr(msg, "DB", db.parent / "missing")
    automation.side_effect = None
    server._app_checks()
    assert "Full Disk Access" in capsys.readouterr().out
    assert not msg.DB.exists()


def test_bounds(automation):
    automation.return_value.stdout = "x" * (applescript.MAX_OUTPUT + 1)
    with pytest.raises(ValueError, match="too large"):
        music.now_playing()
    for fn in (music.list_playlists, msg.list_chats):
        with pytest.raises(ValueError):
            fn(101)


def test_http_tiers(tmp_path):
    def names(tier, flags):
        (tmp_path / "config.json").write_text(json.dumps(dict.fromkeys(flags, True)))
        return set(subprocess.check_output(
            [sys.executable, "-m", "localbridge", "tools", "--http", "--tier", tier],
            env={**os.environ, "LOCALBRIDGE_HOME": str(tmp_path)}, text=True).splitlines()[1:])

    read = {"list_chats", "read_chat", "search_messages", "list_note_folders", "search_notes",
            "read_note", "now_playing", "list_playlists", "search_library"}
    write = {"send_message", "create_note", "append_to_note", "music_control", "play"}
    off = names("write", [])
    assert not off & {"  " + n for n in read | write}
    assert names("read", FLAGS) - off == {"  " + n for n in read}
    assert names("write", FLAGS) - off == {"  " + n for n in read | write}
    assert names("write", ["allow_messages_send"]) - off == {"  send_message"}
    spec = next(s for s in server.TOOLS if s.fn is msg.send_message)
    assert spec.annotations.openWorldHint and not spec.annotations.destructiveHint


def test_known_name_approval_and_audit(db, automation, monkeypatch):
    import asyncio
    from localbridge.config import AUDIT_PATH

    monkeypatch.setattr(config, "allow_messages_send", True)
    monkeypatch.setattr(config, "transport", "stdio")
    monkeypatch.setattr(config, "active_roots", [])
    mcp = server.build_server("write", "http")
    automation.side_effect = [subprocess.CompletedProcess([], 0, "Allow"),
                              subprocess.CompletedProcess([], 0, "[]")]
    asyncio.run(mcp.call_tool("send_message", {"to": "Pat Lee", "text": "private message"}))
    dialog, send = [c.args[0] for c in automation.call_args_list]
    assert "Pat Lee" in dialog[3] and PHONE in dialog[3] and send[3] == PHONE
    record = json.loads(AUDIT_PATH.read_text().splitlines()[-1])
    assert record["tool"] == "send_message" and record["args"] == {} and record["ok"]


def test_default_privacy_and_explicit_opt_out(tmp_path, monkeypatch):
    from localbridge import config as settings

    path = tmp_path / "config.json"
    monkeypatch.setattr(settings, "CONFIG_PATH", path)
    defaults = settings.Config.load()
    assert defaults.messages_redact_codes and not any(getattr(defaults, flag) for flag in FLAGS)
    path.write_text('{"messages":{"redact_codes":false},"allow_messages_send":"false"}')
    cfg = settings.Config.load()
    assert not cfg.messages_redact_codes and not cfg.allow_messages_send


def test_contacts_only(db, monkeypatch, automation):
    monkeypatch.setattr(msg, "DB", db.parent / "missing")
    assert msg._recipient("Pat Lee") == ("Pat Lee", "(555) 123-4567")
    with pytest.raises(ValueError):
        msg.send_message("+15559876543", "hi")
    automation.assert_not_called()


@pytest.mark.parametrize("text", ["Your code is 123 456", "WhatsApp code 123-456", "验证码：884 219",
                                  "Use 4821 to sign in", "Your PIN 9921", "G-482913 is your verification code"])
def test_redact_split_and_more_keywords(text):
    assert "[code hidden]" in msg.redact(text, PHONE)
    assert not any(ch.isdigit() for ch in msg.redact(text, PHONE).replace("G-", ""))


@pytest.mark.parametrize("text", ["Meet at 5pm on 12/25", "Call me at 555-123-4567 later", "Room 1204 tomorrow"])
def test_redact_leaves_ordinary_numbers(text):
    assert msg.redact(text, PHONE) == text


def test_database_is_wal_aware_and_read_only(tmp_path, monkeypatch):
    path = tmp_path / "chat.db"
    w = sqlite3.connect(path)
    w.execute("PRAGMA journal_mode=WAL")
    w.execute("CREATE TABLE message(text)")
    w.execute("INSERT INTO message VALUES ('fresh')")
    w.commit()  # stays in chat.db-wal while this writer is open (no checkpoint)
    monkeypatch.setattr(msg, "DB", path)
    with closing(msg.database()) as conn:
        assert [tuple(r) for r in conn.execute("SELECT text FROM message")] == [("fresh",)]
        with pytest.raises(sqlite3.OperationalError):
            conn.execute("DELETE FROM message")
    w.close()


def test_same_person_multiple_handles(monkeypatch):
    monkeypatch.setattr(msg, "contacts", lambda: {"+1 (555) 000-1111": "Mom", "mom@example.com": "Mom"})
    monkeypatch.setattr(msg, "DB", Path("/nonexistent/chat.db"))
    assert msg._recipient("Mom") == ("Mom", "+1 (555) 000-1111")
    monkeypatch.setattr(msg, "contacts", lambda: {"+1 (555) 000-1111": "Mom", "+1 (555) 000-2222": "Mom"})
    with pytest.raises(ValueError, match="use one of"):
        msg._recipient("Mom")


def test_every_applescript_compiles(tmp_path, monkeypatch):
    """Record each AppleScript program the tools would run, then compile it for real (no app is controlled)."""
    import shutil

    if not shutil.which("osacompile"):
        pytest.skip("osacompile not available")
    from localbridge.tools import music, notes

    scripts = []
    real_run = subprocess.run

    def record(argv, **kw):
        if argv[0] == "/usr/bin/osascript":
            scripts.append(argv[2])
            return subprocess.CompletedProcess(argv, 0, "[]", "")
        return real_run(argv, **kw)

    monkeypatch.setattr(subprocess, "run", record)
    nid = "x-coredata://00000000-0000-0000-0000-000000000000/ICNote/p1"
    calls = [lambda: notes.list_note_folders(), lambda: notes.search_notes("x"), lambda: notes.read_note(nid),
             lambda: notes.create_note("t", "b"), lambda: notes.append_to_note(nid, "x"),
             lambda: music.now_playing(), lambda: music.list_playlists(), lambda: music.search_library("x"),
             lambda: music.music_control("pause"), lambda: music.play(playlist="p"),
             lambda: applescript.rows("Messages", msg._SEND, "a", "b")]
    for c in calls:
        try:
            c()
        except Exception:
            pass  # fake "[]" replies may not parse; we only need the recorded script
    assert len(scripts) >= len(calls)
    for i, script in enumerate(scripts):
        out = real_run(["osacompile", "-o", str(tmp_path / f"s{i}.scpt"), "-e", script], capture_output=True, text=True)
        assert out.returncode == 0, f"script {i} failed to compile: {out.stderr}\n{script[:400]}"
