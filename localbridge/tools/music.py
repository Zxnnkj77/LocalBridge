"""Music automation. Search and selection are confined to the user's library."""
from __future__ import annotations

import re

from ..applescript import limit_count, rows
from ..registry import READ_ONLY, WRITE, tool


@tool("read", READ_ONLY)
def now_playing() -> dict:
    """Report Music library playback, position and duration in seconds and volume (0–100). No catalog lookup."""
    state, volume, *track = rows("Music", '''
    tell application "/System/Applications/Music.app"
        set infoRow to {player state as text, sound volume}
        if player state is not stopped then
            set t to current track
            set infoRow to infoRow & {name of t, artist of t, album of t, player position, duration of t}
        end if
    end tell
    return my encodeJSON(infoRow)
    ''')
    return dict(state=state, volume=volume, **dict(zip(("track", "artist", "album", "position", "duration"), track)))


@tool("read", READ_ONLY)
def list_playlists(limit: int = 100) -> dict:
    """List 1–100 Music library playlists with persistent IDs. No catalog lookup."""
    data = rows("Music", '''
    set foundRows to {}
    tell application "/System/Applications/Music.app"
        repeat with p in user playlists
            set end of foundRows to {name of p, persistent ID of p}
            if (count of foundRows) ≥ (item 1 of argv as integer) then exit repeat
        end repeat
    end tell
    return my encodeJSON(foundRows)
    ''', str(limit_count(limit)))
    return {"playlists": [dict(name=n, id=i) for n, i in data[:limit]]}


@tool("read", READ_ONLY)
def search_library(query: str, limit: int = 25) -> dict:
    """Search Music library only by track, artist or album. Returns 1–100 tracks with persistent IDs, no catalog search."""
    if not query.strip():
        raise ValueError("Provide search text")
    data = rows("Music", '''
    set needle to item 1 of argv
    set foundRows to {}
    tell application "/System/Applications/Music.app"
        set matchesList to search library playlist 1 for needle
        repeat with t in matchesList
            if name of t contains needle or artist of t contains needle or album of t contains needle then
                set end of foundRows to {persistent ID of t, name of t, artist of t, album of t}
                if (count of foundRows) ≥ (item 2 of argv as integer) then exit repeat
            end if
        end repeat
    end tell
    return my encodeJSON(foundRows)
    ''', query, str(limit_count(limit)))
    return {"tracks": [dict(id=i, name=n, artist=a, album=b) for i, n, a, b in data[:limit]]}


@tool("write", WRITE)
def music_control(action: str, value: int | None = None) -> dict:
    """Control Music library playback with play, pause, next, previous or set_volume (integer value 0–100). No catalog search."""
    if action not in ("play", "pause", "next", "previous", "set_volume"):
        raise ValueError("Invalid Music action")
    if action == "set_volume" and (type(value) is not int or not 0 <= value <= 100):
        raise ValueError("Volume must be an integer from 0 to 100")
    rows("Music", '''
    set cmd to item 1 of argv
    tell application "/System/Applications/Music.app"
        if cmd is "play" then play
        if cmd is "pause" then pause
        if cmd is "next" then next track
        if cmd is "previous" then previous track
        if cmd is "set_volume" then set sound volume to (item 2 of argv as integer)
    end tell
    return "[]"
    ''', action, str(value or 0))
    return {"action": action}


@tool("write", WRITE)
def play(track_id: str | None = None, playlist: str | None = None) -> dict:
    """Play one Music library track by 16-digit hex persistent ID or one exact playlist name. No catalog search."""
    if (track_id is None) == (playlist is None):
        raise ValueError("Specify either track_id or playlist")
    if track_id is not None and not re.fullmatch("[0-9a-fA-F]{16}", track_id):
        raise ValueError("Invalid persistent ID")
    if playlist is not None and not playlist.strip():
        raise ValueError("Provide a playlist name")
    rows("Music", '''
    set {trackKey, listName} to argv
    tell application "/System/Applications/Music.app"
        if trackKey is not "" then
            play (first track of library playlist 1 whose persistent ID is trackKey)
        else
            considering case
                set candidates to every user playlist whose name is listName
                if (count of candidates) is not 1 then error "Expected one playlist"
                set chosen to item 1 of candidates
                if name of chosen is not listName then error "Expected an exact playlist name"
                play chosen
            end considering
        end if
    end tell
    return "[]"
    ''', (track_id or "").upper(), playlist or "")
    return {"playing": True}
