"""Tool registry with permission tiers.

Every tool declares the lowest tier that may use it. A server built for a tier only
registers tools at or below it, so a tool outside the tier does not exist for that
client: it is never listed and cannot be called (server-side authorization).

Tiers:  ping < read < write < exec
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from mcp.types import ToolAnnotations

from .config import TIERS, config


@dataclass
class ToolSpec:
    fn: Callable
    tier: str
    annotations: ToolAnnotations
    local_only: bool  # never exposed over HTTP, whatever the tier


TOOLS: list[ToolSpec] = []

READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, openWorldHint=False)
WRITE = ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=False)
DESTRUCTIVE = ToolAnnotations(readOnlyHint=False, destructiveHint=True, openWorldHint=False)


def tool(tier: str, annotations: ToolAnnotations, local_only: bool = False):
    assert tier in TIERS, tier

    def deco(fn: Callable) -> Callable:
        TOOLS.append(ToolSpec(fn, tier, annotations, local_only))
        return fn

    return deco


MODULE_FLAGS = {
    f"localbridge.tools.{app}": f"allow_{app}"
    for app in ("calendar", "reminders", "messages", "notes", "music", "mail", "web")
}


def allowed(spec: ToolSpec, tier: str, mode: str) -> bool:
    if spec.fn.__name__ in config.disabled_tools:
        return False
    flag = MODULE_FLAGS.get(spec.fn.__module__)
    if spec.fn.__name__ == "send_message":
        flag = "allow_messages_send"
    if spec.fn.__name__ == "send_email":
        flag = "allow_mail_send"
    if flag and not getattr(config, flag):
        return False
    if spec.local_only and mode == "http":
        return False
    return TIERS.index(spec.tier) <= TIERS.index(tier)
