"""Fixed AppleScript programs with positional data and bounded JSON replies."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

MAX_OUTPUT = 512_000
# macOS grants privacy permissions to the app that launched us (the terminal app when started by hand).
_TERMINALS = {"ghostty": "Ghostty", "Apple_Terminal": "Terminal", "iTerm.app": "iTerm", "WarpTerminal": "Warp",
              "vscode": "Visual Studio Code"}
PROCESS = _TERMINALS.get(os.environ.get("TERM_PROGRAM", ""), os.environ.get("TERM_PROGRAM") or Path(sys.executable).name)

_HEADER = '''
use framework "Foundation"
use scripting additions

on encodeJSON(valuesList)
    set payload to current application's NSJSONSerialization's dataWithJSONObject:valuesList options:0 |error|:(missing value)
    return (current application's NSString's alloc()'s initWithData:payload encoding:4) as text
end encodeJSON

on run argv
    repeat with i from 1 to count of argv
        if item i of argv starts with " " then set item i of argv to text 2 thru -1 of item i of argv
    end repeat
'''


def run(app: str, script: str, *args: str, timeout: int = 20) -> str:
    # Escape option-like arguments reversibly, including literal leading spaces.
    argv = [" " + a if a.startswith(("-", " ")) else a for a in args]
    if any("\0" in a for a in argv) or sum(len(a.encode()) for a in argv) > 160_000:
        raise ValueError("Invalid or oversized AppleScript argument")
    try:
        result = subprocess.run(
            ["/usr/bin/osascript", "-e", script, *argv],
            capture_output=True, timeout=timeout, text=True,
        )
        result.check_returncode()
    except subprocess.CalledProcessError as exc:
        error = (exc.stderr or "").lower()
        if "-1743" in error or "not authorized" in error:
            raise PermissionError(
                f"Allow {app} for {PROCESS} in System Settings → Privacy & Security → Automation"
            ) from None
        raise ValueError(f"{app} could not complete the request") from None
    except (OSError, subprocess.TimeoutExpired):
        raise ValueError(f"{app} unavailable or timed out") from None
    if len(result.stdout.encode()) > MAX_OUTPUT:
        raise ValueError("App response too large. Narrow the request.")
    return result.stdout.rstrip("\n")


def rows(app: str, program: str, *args: str) -> list:
    return json.loads(run(app, _HEADER + program + "\nend run", *args))


def limit_count(limit: int) -> int:
    if not 1 <= limit <= 100:
        raise ValueError("limit must be 1–100")
    return limit
