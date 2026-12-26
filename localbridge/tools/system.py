"""Basic tools: connectivity check and local context."""

from __future__ import annotations

import platform
from datetime import datetime, timezone
from pathlib import Path

from .. import __version__
from ..config import config
from ..registry import READ_ONLY, tool


@tool("ping", READ_ONLY)
def ping() -> dict:
    """Test connectivity to the LocalBridge MCP server."""
    return {"status": "connected", "system": platform.system(), "timestamp": datetime.now(timezone.utc).isoformat()}


@tool("read", READ_ONLY)
def get_current_context() -> dict:
    """Current local date, time, weekday and timezone on the user's Mac, plus the folders and projects LocalBridge may use."""
    now = datetime.now().astimezone()
    return {
        "now": now.isoformat(timespec="seconds"),
        "weekday": now.strftime("%A"),
        "timezone": now.tzname(),
        "home": str(Path.home()),
        "macos": platform.mac_ver()[0],
        "localbridge": __version__,
        "allowed_folders": [str(r) for r in config.active_roots],
        "projects": {k: str(v) for k, v in config.projects.items()},
    }
