"""Notes automation using native HTML-to-plaintext conversion."""
from __future__ import annotations

import html
import re

from ..applescript import limit_count, rows
from ..registry import READ_ONLY, WRITE, tool

_ID = re.compile(r"x-coredata://[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}/ICNote/p[0-9]{1,19}")


def _validate(note_id: str) -> str:
    if not _ID.fullmatch(note_id):
        raise ValueError("Expected a Notes x-coredata://…/ICNote/p… ID")
    return note_id


@tool("read", READ_ONLY)
def list_note_folders() -> dict:
    """List up to 100 Notes folders with account names and note counts."""
    data = rows("Notes", '''
    set foundRows to {}
    tell application "/System/Applications/Notes.app"
        repeat with acct in accounts
            repeat with f in folders of acct
                set end of foundRows to {name of f, name of acct, count of notes of f}
                if (count of foundRows) ≥ 100 then exit repeat
            end repeat
            if (count of foundRows) ≥ 100 then exit repeat
        end repeat
    end tell
    return my encodeJSON(foundRows)
    ''')
    return {"folders": [dict(name=n, account=a, count=c) for n, a, c in data[:100]]}


@tool("read", READ_ONLY)
def search_notes(query: str, folder: str | None = None, limit: int = 30) -> dict:
    """Search unlocked Notes by text or title, optionally in a named folder. Returns 1–100 results with IDs and 200-character snippets."""
    if not query.strip():
        raise ValueError("Provide search text")
    data = rows("Notes", '''
    set {needle, folderName, maxRows} to argv
    set foundRows to {}
    tell application "/System/Applications/Notes.app"
        -- Let Notes filter first; then skip any note whose details can't be read (deleted, shared, odd containers).
        set candidates to (every note whose name contains needle or plaintext contains needle)
        repeat with n in candidates
            try
                if not (password protected of n) then
                    set noteFolder to container of n
                    set fn to name of noteFolder
                    if folderName is "" or fn is folderName then
                        set excerpt to plaintext of n
                        if length of excerpt > 200 then set excerpt to text 1 thru 200 of excerpt
                        set end of foundRows to {id of n, name of n, fn, (modification date of n as text), excerpt}
                        if (count of foundRows) ≥ (maxRows as integer) then exit repeat
                    end if
                end if
            end try
        end repeat
    end tell
    return my encodeJSON(foundRows)
    ''', query, folder or "", str(limit_count(limit)))
    return {"notes": [dict(id=_validate(i), title=t, folder=f, modified=d, snippet=s[:200])
                      for i, t, f, d, s in data[:limit]]}


_LOOKUP = '''
    set noteKey to item 1 of argv
    tell application "/System/Applications/Notes.app"
        set n to note id noteKey
        if password protected of n then return "[]"
'''


@tool("read", READ_ONLY)
def read_note(note_id: str) -> dict:
    """Read an unlocked note by x-coredata ID using Notes' plain text conversion. Max 100,000 characters."""
    data = rows("Notes", _LOOKUP + '''
        set plainBody to plaintext of n
        if length of plainBody > 100000 then set plainBody to text 1 thru 100000 of plainBody
        set resultRow to {name of n, plainBody}
    end tell
    return my encodeJSON(resultRow)
    ''', _validate(note_id))
    if not data:
        raise PermissionError("Cannot read a locked note")
    return {"title": data[0], "text": data[1][:100_000]}


def _paragraphs(text: str) -> str:
    if len(text) > 20_000:
        raise ValueError("Maximum 20,000 characters")
    return "".join(f"<p>{html.escape(line) or '<br>'}</p>" for line in text.splitlines())


@tool("write", WRITE)
def create_note(title: str, body: str, folder: str | None = None) -> dict:
    """Create a plain text note in a uniquely named folder or the default folder. Title 1–256 chars, body up to 20,000."""
    if not title.strip() or len(title) > 256:
        raise ValueError("Provide a title of 1–256 characters")
    markup = f"<h1>{html.escape(title)}</h1>" + _paragraphs(body)
    data = rows("Notes", '''
    set {markup, folderName} to argv
    tell application "/System/Applications/Notes.app"
        if folderName is "" then
            set dest to default folder of default account
        else
            set candidates to every folder whose name is folderName
            if (count of candidates) is not 1 then return "[]"
            set dest to item 1 of candidates
        end if
        set n to make new note at dest with properties {body:markup}
        set noteKey to id of n
    end tell
    return my encodeJSON({noteKey})
    ''', markup, folder or "")
    if not data:
        raise ValueError("Folder name must match exactly one folder")
    return {"id": _validate(data[0])}


@tool("write", WRITE)
def append_to_note(note_id: str, text: str) -> dict:
    """Append 1–20,000 plain text characters as paragraphs to an unlocked note by x-coredata ID."""
    if not text.strip():
        raise ValueError("Provide text to append")
    data = rows("Notes", _LOOKUP + '''
        if (count of attachments of n) > 0 then return my encodeJSON({"attachments"})
        set body of n to (body of n) & (item 2 of argv)
    end tell
    return my encodeJSON({noteKey})
    ''', _validate(note_id), _paragraphs(text))
    if not data:
        raise PermissionError("Cannot append to a locked note")
    if data == ["attachments"]:
        raise PermissionError("This note has images or attachments; appending could drop them. Create a new note instead.")
    return {"id": note_id}
