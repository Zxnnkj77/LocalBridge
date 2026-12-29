"""User configuration for LocalBridge.

Config lives at ~/.localbridge/config.json (override the folder with LOCALBRIDGE_HOME).
Every key is optional; missing keys fall back to the defaults below.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

STATE_DIR = Path(os.environ.get("LOCALBRIDGE_HOME", "~/.localbridge")).expanduser()
CONFIG_PATH = STATE_DIR / "config.json"
TOKEN_PATH = STATE_DIR / "http_token"
AUDIT_PATH = STATE_DIR / "audit.log"

# Applicant-tracking platforms the web tools may use out of the box (subdomains included).
DEFAULT_WEB_SITES = ["greenhouse.io", "lever.co", "ashbyhq.com", "myworkdayjobs.com", "myworkdaysite.com",
                     "workday.com", "smartrecruiters.com"]
_SITE = re.compile(r"(?=.{1,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}")

# Locations (relative to home) that are never readable or writable, even inside an allowed folder.
DEFAULT_DENIED = [
    ".ssh", ".gnupg", ".aws", ".azure", ".kube", ".docker", ".config/gh", ".config/gcloud",
    ".config/tunnel-client", ".netrc", ".npmrc", ".pypirc", ".git-credentials", ".codex",
    ".claude", ".zsh_history", ".bash_history", ".python_history",
    "Library/Keychains", "Library/Cookies", "Library/Safari", "Library/Messages", "Library/Mail",
    "Library/Application Support/Google/Chrome", "Library/Application Support/Firefox",
    "Library/Application Support/com.apple.TCC", "Library/LaunchAgents",
]

# File names that are never readable or writable anywhere (matched case-insensitively).
DENIED_NAMES = [
    ".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "*.keychain", "*.keychain-db",
    "id_rsa*", "id_ed25519*", "id_ecdsa*", "id_dsa*", ".netrc", ".pgpass", ".htpasswd",
    "credentials", "credentials.json", "*.kdbx", "*.ovpn",
]

# Paths that may be read but never written (shell startup files run code later).
WRITE_PROTECTED_NAMES = [".zshrc", ".zprofile", ".zshenv", ".bashrc", ".bash_profile", ".profile", ".login"]
WRITE_PROTECTED_DIRS = [".git", ".venv", "venv", ".localbridge"]

TIERS = ["ping", "read", "write", "exec"]

DEFAULT_HTTP_ROOTS = ["~/Documents", "~/Desktop", "~/Downloads"]


def _path(p: str) -> Path:
    q = Path(p).expanduser()
    return (q if q.is_absolute() else Path.home() / q).resolve()


@dataclass
class Config:
    # File access for local (stdio) clients such as Claude Desktop.
    allowed_roots: list[Path] = field(default_factory=lambda: [Path.home()])
    # File access for remote (HTTP / tunnel) clients such as ChatGPT. Must be explicit and narrow.
    http_allowed_roots: list[Path] = field(default_factory=lambda: [_path(p) for p in DEFAULT_HTTP_ROOTS])
    http_tier: str = "ping"
    http_port: int = 18765
    stdio_tier: str = "exec"
    projects: dict[str, Path] = field(default_factory=dict)
    denied_paths: list[Path] = field(default_factory=list)
    disabled_tools: list[str] = field(default_factory=list)
    http_allow_home: bool = False
    approval_mode: str | None = None
    approval_timeout: int = 60
    transport: str = "stdio"
    allow_write: bool = True
    allow_calendar: bool = True
    allow_reminders: bool = True
    allow_messages: bool = False
    allow_messages_send: bool = False
    allow_notes: bool = False
    allow_mail: bool = False
    allow_mail_send: bool = False
    allow_web: bool = False
    web_allowed_sites: list[str] = field(default_factory=lambda: list(DEFAULT_WEB_SITES))
    web_allow_any_site: bool = False
    web_upload_folder: Path = field(default_factory=lambda: _path("~/Documents/Job"))
    web_max_submits_per_day: int = 30
    web_headless: bool = False
    web_draft_save_sites: list[str] = field(default_factory=list)
    web_max_draft_saves_per_day: int = 200
    web_auto_certify_eligibility_sites: list[str] = field(default_factory=list)
    web_max_certifications_per_day: int = 50
    web_browser: str = "chromium"          # "chromium" (bundled with Playwright) or "chrome" (installed Google Chrome)
    web_window_mode: str = "single"        # "single": one window, a tab per application; "per_session": old behavior
    web_tab_groups: bool = True            # native colored tab groups (bundled Chromium only)
    web_draft_backup: bool = True          # back up answers on this Mac so restarts don't lose them
    web_auto_restore: bool = True          # put backed-up answers back into empty fields when a page opens
    web_draft_backup_days: int = 30
    web_auto_allow_platforms: bool = False  # web_request_site adds job-platform subdomains without a dialog
    web_save_on_all_sites: bool = True     # plain "Save" / "Save changes" (not Next/Continue) on any allowed site
    web_attachment_actions: bool = True    # Remove / Replace / Add a resume or file attachment without a dialog
    allow_music: bool = False
    messages_redact_codes: bool = True
    max_read_chars: int = 100_000
    python_timeout: int = 60
    python_allow_network: bool = False
    latex_allow_network: bool = True

    # Set at startup: which roots apply to this process (stdio or HTTP).
    active_roots: list[Path] = field(default_factory=list)

    @classmethod
    def load(cls) -> "Config":
        data: dict = json.loads(CONFIG_PATH.read_text()) if CONFIG_PATH.exists() else {}
        http = data.get("http", {})
        py = data.get("python", {})
        latex = data.get("latex", {})
        messages = data.get("messages", {})
        if not isinstance(messages, dict):
            raise ValueError("messages must be an object")
        web = data.get("web", {})
        if not isinstance(web, dict):
            raise ValueError("web must be an object")
        sites = web.get("allowed_sites", DEFAULT_WEB_SITES)
        if not isinstance(sites, list) or not all(isinstance(x, str) and _SITE.fullmatch(x.lower()) for x in sites):
            raise ValueError('web.allowed_sites must be a list of domain names like "greenhouse.io"')
        drafts = web.get("draft_save_sites", [])
        if not isinstance(drafts, list) or not all(isinstance(x, str) and _SITE.fullmatch(x.lower()) for x in drafts):
            raise ValueError('web.draft_save_sites must be a list of domain names like "wdts.orau.gov"')
        draft_cap = web.get("max_draft_saves_per_day", 200)
        if type(draft_cap) is not int or not 0 <= draft_cap <= 2000:
            raise ValueError("web.max_draft_saves_per_day must be an integer 0–2000")
        certify = web.get("auto_certify_eligibility_sites", [])
        if not isinstance(certify, list) or not all(isinstance(x, str) and _SITE.fullmatch(x.lower()) for x in certify):
            raise ValueError('web.auto_certify_eligibility_sites must be a list of domain names like "etap.nsf.gov"')
        certify_cap = web.get("max_certifications_per_day", 50)
        if type(certify_cap) is not int or not 0 <= certify_cap <= 500:
            raise ValueError("web.max_certifications_per_day must be an integer 0–500")
        browser = web.get("browser", "chromium")
        if browser not in ("chromium", "chrome"):
            raise ValueError('web.browser must be "chromium" or "chrome"')
        window_mode = web.get("window_mode", "single")
        if window_mode not in ("single", "per_session"):
            raise ValueError('web.window_mode must be "single" or "per_session"')
        backup_days = web.get("draft_backup_days", 30)
        if type(backup_days) is not int or not 1 <= backup_days <= 365:
            raise ValueError("web.draft_backup_days must be an integer 1–365")
        submits = web.get("max_submits_per_day", 30)
        if type(submits) is not int or not 0 <= submits <= 500:
            raise ValueError("web.max_submits_per_day must be an integer 0–500")
        disabled = data.get("disabled_tools", [])
        if not isinstance(disabled, list) or not all(isinstance(name, str) for name in disabled):
            raise ValueError("disabled_tools must be a list of tool names")
        approval = data.get("approval", {})
        if not isinstance(approval, dict) or approval.get("mode", "dialog") not in ("dialog", "code"):
            raise ValueError("approval.mode must be dialog or code")
        timeout = approval.get("timeout_seconds", 60)
        if type(timeout) is not int or timeout <= 0:
            raise ValueError("approval.timeout_seconds must be a positive integer")
        cfg = cls(
            disabled_tools=disabled,
            http_allow_home=bool(http.get("allow_home", False)),
            approval_mode=approval.get("mode"),
            approval_timeout=timeout,
            allowed_roots=[_path(p) for p in data.get("allowed_roots", ["~"])],
            http_allowed_roots=[_path(p) for p in http.get("allowed_roots", DEFAULT_HTTP_ROOTS)],
            http_tier=http.get("tier", "ping"),
            http_port=int(http.get("port", 18765)),
            stdio_tier=data.get("stdio_tier", "exec"),
            projects={name: _path(p) for name, p in data.get("projects", {}).items()},
            denied_paths=[_path(p) for p in DEFAULT_DENIED + data.get("denied_paths", [])] + [STATE_DIR.resolve()],
            allow_write=data.get("allow_write", True),
            allow_calendar=data.get("allow_calendar", True),
            allow_reminders=data.get("allow_reminders", True),
            allow_messages=data.get("allow_messages") is True,
            allow_messages_send=data.get("allow_messages_send") is True,
            allow_notes=data.get("allow_notes") is True,
            allow_mail=data.get("allow_mail") is True,
            allow_mail_send=data.get("allow_mail_send") is True,
            allow_web=data.get("allow_web") is True,
            web_allowed_sites=[x.lower() for x in sites],
            web_allow_any_site=web.get("allow_any_site") is True,
            web_upload_folder=_path(web.get("upload_folder", "~/Documents/Job")),
            web_max_submits_per_day=submits,
            web_headless=web.get("headless") is True,
            web_draft_save_sites=[x.lower() for x in drafts],
            web_max_draft_saves_per_day=draft_cap,
            web_auto_certify_eligibility_sites=[x.lower() for x in certify],
            web_max_certifications_per_day=certify_cap,
            web_browser=browser,
            web_window_mode=window_mode,
            web_tab_groups=web.get("tab_groups") is not False,
            web_draft_backup=web.get("draft_backup") is not False,
            web_auto_restore=web.get("auto_restore") is not False,
            web_draft_backup_days=backup_days,
            web_auto_allow_platforms=web.get("auto_allow_platforms") is True,
            web_save_on_all_sites=web.get("save_on_all_sites") is not False,
            web_attachment_actions=web.get("attachment_actions") is not False,
            allow_music=data.get("allow_music") is True,
            messages_redact_codes=messages.get("redact_codes") is not False,
            max_read_chars=int(data.get("max_read_chars", 100_000)),
            python_timeout=int(py.get("timeout", 60)),
            python_allow_network=bool(py.get("allow_network", False)),
            latex_allow_network=bool(latex.get("allow_network", True)),
        )
        for t in (cfg.http_tier, cfg.stdio_tier):
            if t not in TIERS:
                raise ValueError(f"Unknown tier '{t}' in {CONFIG_PATH}; use one of {TIERS}.")
        cfg.active_roots = list(cfg.allowed_roots)
        return cfg

    def activate(self, mode: str) -> None:
        """Select the folder allowlist for this process. Project folders are always included."""
        self.transport = mode
        roots = self.http_allowed_roots if mode == "http" else self.allowed_roots
        self.active_roots = list(dict.fromkeys([*roots, *self.projects.values()]))


SAMPLE_CONFIG = {
    "allowed_roots": ["~"],
    "http": {"tier": "read", "port": 18765, "allowed_roots": DEFAULT_HTTP_ROOTS},
    "projects": {},
    "denied_paths": [],
    "disabled_tools": [],
    "approval": {"timeout_seconds": 60},
    "allow_write": True,
    "allow_calendar": True,
    "allow_reminders": True,
    "allow_messages": False,
    "allow_messages_send": False,
    "allow_notes": False,
    "allow_mail": False,
    "allow_mail_send": False,
    "allow_web": False,
    "web": {"allowed_sites": DEFAULT_WEB_SITES, "allow_any_site": False, "upload_folder": "~/Documents/Job",
            "max_submits_per_day": 30},
    "allow_music": False,
    "messages": {"redact_codes": True},
    "python": {"timeout": 60, "allow_network": False},
    "latex": {"allow_network": True},
}

config = Config.load()
