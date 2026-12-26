"""Read a snapshot of Messages. Outbound messages have independent authorization."""
from __future__ import annotations

import re
import sqlite3
import threading
import time
from collections import deque
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .. import applescript, security
from ..config import config
from ..registry import READ_ONLY, WRITE, tool

DB = Path.home() / "Library/Messages/chat.db"
EPOCH = 978307200
_KEYWORD = re.compile(r"code|verif|otp|pin\b|passcode|password|one[- ]time|2fa|log ?in|sign[- ]?in|security|"
                      r"验证码|驗證碼|校验码|動態密碼|認証|código|codigo|contraseña|пароль|код|인증|رمز", re.I)
_CODE = re.compile(r"(?<!\d)(?<!\d-)(?:\d{3,4}[- ]\d{3,4}|\d{4,8})(?!\d)(?!-\d)")


def database() -> sqlite3.Connection:
    try:
        db = sqlite3.connect(DB.as_uri() + "?mode=ro", uri=True)  # ro, not immutable: immutable skips the WAL
        db.execute("PRAGMA query_only = ON")
        db.execute("SELECT 1 FROM message LIMIT 1")
    except sqlite3.Error:
        raise PermissionError(
            f"Check chat.db and allow {applescript.PROCESS} in System Settings → Privacy & Security → Full Disk Access"
        ) from None
    db.row_factory = sqlite3.Row
    return db


def decode_body(blob: bytes | None) -> str:
    """Read the first NSString's length-prefixed UTF-8 payload without unarchiving objects."""
    if isinstance(blob, bytes) and blob.startswith(b"\x04\x0bstreamtyped"):
        try:
            start = blob.index(b"\x01+", blob.index(b"NSString")) + 2
            length = blob[start]
            start += 1
            if length in (0x81, 0x82):
                width = 2 if length == 0x81 else 4
                length = int.from_bytes(blob[start:start + width], "little")
                start += width
            elif 0x80 <= length <= 0x91:
                return "[unreadable]"
            if 0 < length <= len(blob) - start:
                return blob[start:start + length].decode()
        except (ValueError, IndexError):
            pass
    return "[unreadable]"


def normalize(handle: str) -> str:
    if re.fullmatch(r"\+?[\d ().-]+", handle):
        digits = re.sub(r"\D", "", handle)
        return digits[1:] if len(digits) == 11 and digits.startswith("1") else digits
    return handle.casefold()


def contacts() -> dict[str, str]:
    try:
        import Contacts as cn

        if cn.CNContactStore.authorizationStatusForEntityType_(cn.CNEntityTypeContacts) != cn.CNAuthorizationStatusAuthorized:
            return {}
        keys = [cn.CNContactGivenNameKey, cn.CNContactFamilyNameKey,
                cn.CNContactPhoneNumbersKey, cn.CNContactEmailAddressesKey]
        request = cn.CNContactFetchRequest.alloc().initWithKeysToFetch_(keys)
        names = {}

        def collect(person, stop):
            name = f"{person.givenName()} {person.familyName()}".strip()
            handles = [p.value().stringValue() for p in person.phoneNumbers()]
            handles.extend(e.value() for e in person.emailAddresses())
            for handle in handles:
                names[str(handle)] = name or str(handle)
            return False

        ok, _ = cn.CNContactStore.alloc().init().enumerateContactsWithFetchRequest_error_usingBlock_(
            request, None, collect)
        return names if ok else {}
    except Exception:
        # Contacts is optional, including when macOS revokes access during enumeration.
        return {}


def redact(text: str, sender: str) -> str:
    if not config.messages_redact_codes:
        return text
    short = bool(re.fullmatch(r"\d{3,6}", normalize(sender)))

    def hide(match: re.Match) -> str:
        nearby = text[max(0, match.start() - 48):match.end() + 48]
        return "[code hidden]" if short or _KEYWORD.search(nearby) else match.group()

    return _CODE.sub(hide, text)


def _date(ns: int) -> str:
    seconds, fraction = divmod(ns, 1_000_000_000)
    return datetime.fromtimestamp(EPOCH + seconds, timezone.utc).replace(
        microsecond=fraction // 1000).astimezone().isoformat()


def _ns(seconds: float) -> int:
    return round((seconds - EPOCH) * 1e9)


_PARTICIPANTS = """SELECT h.id FROM chat_handle_join j JOIN handle h ON h.rowid=j.handle_id
                   WHERE j.chat_id=?"""


@tool("read", READ_ONLY)
def list_chats(limit: int = 30) -> dict:
    """List 1–100 recent Messages chats with IDs, dates, unread counts and up to 50 participants each."""
    applescript.limit_count(limit)
    names = {normalize(h): n for h, n in contacts().items()}
    chats = []
    with closing(database()) as db:
        for row in db.execute("""
            SELECT c.rowid, c.display_name, max(m.date), sum(m.is_read=0 AND m.is_from_me=0)
            FROM chat c JOIN chat_message_join j ON j.chat_id=c.rowid
            JOIN message m ON m.rowid=j.message_id GROUP BY c.rowid ORDER BY max(m.date) DESC LIMIT ?
        """, (limit,)):
            people = [{"handle": h[:256], "name": names.get(normalize(h), h)[:256]}
                      for h, in db.execute(_PARTICIPANTS + " LIMIT 50", (row[0],))]
            chats.append(dict(id=row[0], display_name=(row[1] or "")[:256], participants=people,
                              last_message_date=_date(row[2]), unread_count=row[3]))
    return {"chats": chats}


def _messages(limit: int, since: int = 0, chat: int | None = None, before: str | None = None,
              query: str = "", contact: str | None = None) -> dict:
    applescript.limit_count(limit)
    until = 2**63 - 1
    if before:
        delta = datetime.fromisoformat(before).astimezone(timezone.utc) - datetime.fromtimestamp(EPOCH, timezone.utc)
        until = min(until, (delta // timedelta(microseconds=1)) * 1000)
    names = {normalize(h): n for h, n in contacts().items()}
    query = query.casefold()
    results = []
    with closing(database()) as db:
        matching = None
        if contact:
            matching = {cid for cid, h in db.execute(
                "SELECT chat_id,id FROM chat_handle_join JOIN handle ON handle.rowid=handle_id")
                if normalize(h) == normalize(contact) or names.get(normalize(h), "").casefold() == contact.casefold()}
        for row in db.execute("""
            SELECT m.rowid, j.chat_id, m.date, m.is_from_me, h.id, m.text, m.attributedBody
            FROM message m JOIN chat_message_join j ON m.rowid=j.message_id
            LEFT JOIN handle h ON h.rowid=m.handle_id
            WHERE m.date>=? AND m.date<? AND (? IS NULL OR j.chat_id=?)
            ORDER BY m.date DESC, m.rowid DESC
        """, (since, until, chat, chat)):
            mid, cid, date, mine, handle, body, blob = row
            if matching is not None and cid not in matching:
                continue
            sender = "me" if mine else handle or "unknown"
            text = redact(body or decode_body(blob), sender)
            if query and query not in text.casefold():
                continue
            files = [name.rsplit("/", 1)[-1][:255] for name, in db.execute("""
                SELECT coalesce(nullif(a.transfer_name,''),a.filename,'') FROM attachment a
                JOIN message_attachment_join j ON a.rowid=j.attachment_id WHERE j.message_id=? LIMIT 20
            """, (mid,)) if name]
            results.append(dict(chat_id=cid, sender=names.get(normalize(sender), sender)[:256],
                                is_from_me=bool(mine), time=_date(date), text=text[:4000], attachments=files))
            if len(results) == limit:
                break
    return {"messages": results[::-1]}


@tool("read", READ_ONLY)
def read_chat(chat: int, limit: int = 50, before: str | None = None) -> dict:
    """Read 1–100 messages by chat ID before an optional ISO date/time, oldest first. Max 4000 chars and 20 attachment names each."""
    return _messages(limit, chat=chat, before=before)


@tool("read", READ_ONLY)
def search_messages(query: str, contact: str | None = None, days: int = 30, limit: int = 50) -> dict:
    """Search redacted text in the past 1–3650 days, optionally by participant name or handle. Latest 1–100 matches, 4000 chars each."""
    if not query.strip() or not 1 <= days <= 3650:
        raise ValueError("Provide search text and 1–3650 days")
    return _messages(limit, since=_ns(time.time() - days * 86400), query=query, contact=contact)


def _recipient(to: str) -> tuple[str, str]:
    known = contacts()
    names = {normalize(h): n for h, n in known.items()}
    direct: set[str] = set()
    try:
        with closing(database()) as db:
            for handle, name in db.execute("""
                SELECT h.id,c.display_name FROM chat c JOIN chat_handle_join j ON j.chat_id=c.rowid
                JOIN handle h ON h.rowid=j.handle_id GROUP BY c.rowid HAVING count(*)=1
            """):
                known[handle] = names.get(normalize(handle), name or handle)
                direct.add(normalize(handle))
    except PermissionError:
        if not known:
            raise
    matches = {}
    target = normalize(to)
    for handle, name in known.items():
        key = normalize(handle)
        if key and (key == target or name.casefold() == to.casefold()):
            matches[key] = (name, handle)
    if len({name.casefold() for name, _ in matches.values()}) == 1 and len(matches) > 1:
        # Same person, several handles (e.g. mobile + email): prefer handles with an existing direct chat.
        with_chat = {k: v for k, v in matches.items() if k in direct}
        phones = {k: v for k, v in matches.items() if k.isdigit()}
        for subset in (with_chat, phones):
            if len(subset) == 1:
                matches = subset
                break
    if len(matches) != 1:
        options = ", ".join(sorted(h for _, h in matches.values())[:5])
        raise ValueError("Recipient must match exactly one known direct chat or contact handle"
                         + (f"; use one of: {options}" if options else ""))
    return next(iter(matches.values()))


_SEND = '''
    set {destination, msgText} to argv
    tell application "/System/Applications/Messages.app"
        set svc to first account whose service type is iMessage
        set recipientPerson to participant destination of svc
        send msgText to recipientPerson
    end tell
    return "[]"
'''
_sent: deque[float] = deque()
_lock = threading.Lock()


@tool("write", WRITE.model_copy(update={"openWorldHint": True}))
def send_message(to: str, text: str) -> dict:
    """Send up to 1000 text characters via iMessage to one known name or handle after Mac approval. Max 5 per 10 minutes."""
    if not text.strip() or len(text) > 1000 or not to.strip():
        raise ValueError("Provide a recipient and 1–1000 characters")
    name, handle = _recipient(to)
    preview = {"name": name, "handle": handle, "text": text}
    pending = security.confirm("send_message", preview, None, preview, force_dialog=True)
    if isinstance(pending, dict):
        return pending
    with _lock:
        now = time.monotonic()
        while _sent and now - _sent[0] >= 600:
            _sent.popleft()
        if len(_sent) >= 5:
            raise PermissionError("Limit of 5 sends per 10 minutes reached")
        _sent.append(now)
    applescript.rows("Messages", _SEND, handle, text)
    return {"sent": True}
