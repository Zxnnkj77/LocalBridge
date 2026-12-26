"""Security primitives: path sandboxing, HTTP tokens, confirmation codes, OS sandbox profiles, audit log."""

from __future__ import annotations

import fnmatch
import hashlib
import hmac
import json
import os
import secrets
import shutil
import stat
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

from . import applescript
from .config import AUDIT_PATH, STATE_DIR, TOKEN_PATH, DENIED_NAMES, WRITE_PROTECTED_DIRS, WRITE_PROTECTED_NAMES, config


# --------------------------------------------------------------------------- paths

# The LocalBridge checkout itself (code, scripts, venv). Remote clients may never modify it, or they could
# remove these protections before the next restart.
SOURCE_ROOT = Path(__file__).resolve().parent.parent

def _inside(p: Path, root: Path) -> bool:
    return p == root or root in p.parents


def resolve(path: str, must_exist: bool = True, write: bool = False) -> Path:
    """Expand and fully resolve a path (following every symlink), then enforce the sandbox.

    Because symlinks are resolved before the allowlist check, a link inside an allowed
    folder that points outside it is rejected.
    """
    if "\x00" in path:
        raise PermissionError("Invalid path.")
    p = Path(path).expanduser()
    if not p.is_absolute():
        p = Path.home() / p
    p = p.resolve()

    if not any(_inside(p, root) for root in config.active_roots):
        roots = ", ".join(str(r) for r in config.active_roots) or "none"
        raise PermissionError(f"{p} is outside the allowed folders ({roots}).")
    for denied in config.denied_paths:
        if _inside(p, denied):
            raise PermissionError(f"{p} is in a protected location and cannot be accessed.")
    for part in p.parts:
        low = part.lower()
        if any(fnmatch.fnmatch(low, pat) for pat in DENIED_NAMES):
            raise PermissionError(f"{p} looks like a credential or secret file and cannot be accessed.")
    if write:
        if p.name in WRITE_PROTECTED_NAMES:
            raise PermissionError(f"{p.name} is a shell startup file and cannot be modified.")
        if any(part in WRITE_PROTECTED_DIRS for part in p.parts):
            raise PermissionError(f"{p} is inside a protected folder (.git, virtualenv) and cannot be modified.")
        if not config.allow_write:
            raise PermissionError("Write access is disabled (allow_write: false).")
        if config.transport == "http":
            if _inside(p, SOURCE_ROOT):
                raise PermissionError("LocalBridge's own code and scripts can't be modified by remote clients.")
            home = Path.home().resolve()
            if _inside(p, home) and p != home:
                rel = p.relative_to(home).parts
                if rel[0] == "Library" or any(part.startswith(".") for part in rel):
                    raise PermissionError(
                        f"{p} is a hidden or Library path. Remote clients can read but not modify settings, "
                        "dotfiles or app data, because changes there can make the Mac run code later.")
    if must_exist and not p.exists():
        raise FileNotFoundError(f"No such file or folder: {p}")
    return p


def is_allowed(p: Path) -> bool:
    try:
        resolve(str(p))
        return True
    except (PermissionError, FileNotFoundError, OSError):
        return False


def project_path(project: str, rel: str = ".", must_exist: bool = True, write: bool = False) -> tuple[Path, Path]:
    """Resolve a path inside a configured project. Returns (project_root, path)."""
    root = config.projects.get(project)
    if root is None:
        names = ", ".join(config.projects) or "none configured"
        raise ValueError(f"Unknown project '{project}'. Configured projects: {names}.")
    if rel.startswith("-"):
        raise ValueError("Paths may not start with '-'.")
    p = resolve(str(root / rel), must_exist=must_exist, write=write)
    if not _inside(p, root):
        raise PermissionError(f"{p} is outside project '{project}'.")
    return root, p


# --------------------------------------------------------------------------- HTTP token

def ensure_state_dir() -> None:
    STATE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(STATE_DIR, 0o700)


def create_token(rotate: bool = False) -> Path:
    ensure_state_dir()
    if TOKEN_PATH.exists() and not rotate:
        return TOKEN_PATH
    fd = os.open(TOKEN_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(secrets.token_urlsafe(32))  # no trailing newline: tunnel-client sends the file verbatim
    os.chmod(TOKEN_PATH, 0o600)
    return TOKEN_PATH


def load_token() -> str | None:
    if not TOKEN_PATH.exists():
        return None
    return TOKEN_PATH.read_text().strip() or None


def token_matches(presented: str | None, expected: str) -> bool:
    if not presented:
        return False
    return hmac.compare_digest(presented.strip().encode(), expected.encode())


# --------------------------------------------------------------------------- confirmations

_CONFIRM_TTL = 300
_pending: dict[str, tuple[str, str, float]] = {}
_pending_lock = threading.Lock()


def _digest(tool: str, args: dict) -> str:
    return hashlib.sha256(json.dumps([tool, args], sort_keys=True, default=str).encode()).hexdigest()


_DIALOG = """
on run argv
    set waitSeconds to (item 2 of argv) as integer
    set answer to display dialog (item 1 of argv) with title "LocalBridge approval" buttons {"Deny", "Allow"} default button "Deny" cancel button "Deny" giving up after waitSeconds
    if gave up of answer then return "Deny"
    return button returned of answer
end run
"""


def confirm(tool: str, args: dict, confirm_code: str | None, preview: dict, *, force_dialog: bool = False) -> dict | None:
    """Require local approval or a single-use code bound to the exact action."""
    mode = config.approval_mode or ("dialog" if config.transport == "http" else "code")
    if force_dialog or mode == "dialog":
        lines = [tool]
        for key, value in preview.items():
            text = str(value) if force_dialog else str(value).replace("\r", r"\r").replace("\n", r"\n")
            if not force_dialog and len(text) > 300:
                text = text[:145] + " … " + text[-145:]
            lines.append(f"{key}: {text}")
        try:
            approved = applescript.run(
                "LocalBridge", _DIALOG, "\n".join(lines), str(config.approval_timeout),
                timeout=config.approval_timeout,
            ) == "Allow"
        except (OSError, subprocess.SubprocessError, ValueError, OverflowError):
            approved = False
        audit(config.transport, tool, {}, approved, "dialog: allowed" if approved else "dialog: denied")
        if not approved:
            raise PermissionError("User denied (or did not respond)")
        return None

    now = time.time()
    with _pending_lock:
        for k in [k for k, (_, _, exp) in _pending.items() if exp < now]:
            del _pending[k]
        if not confirm_code:
            code = secrets.token_hex(4)
            _pending[code] = (tool, _digest(tool, args), now + _CONFIRM_TTL)
            return {
                "confirmation_required": True,
                "action": tool,
                "preview": preview,
                "confirm_code": code,
                "instructions": "Show this preview to the user and get their explicit approval. Then call the "
                "same tool again with exactly the same arguments plus confirm_code. The code expires in 5 minutes.",
            }
        entry = _pending.pop(confirm_code, None)
    if entry is None:
        raise PermissionError("Confirmation code is invalid, already used, or expired. Call again without confirm_code.")
    t, digest, _ = entry
    if t != tool or digest != _digest(tool, args):
        raise PermissionError("Confirmation code does not match this action's arguments. Request a new preview.")
    return None


# --------------------------------------------------------------------------- macOS sandbox

SANDBOX_EXEC = "/usr/bin/sandbox-exec"


def _q(p: Path | str) -> str:
    s = str(p)
    if '"' in s or "\\" in s:
        raise ValueError(f"Unsupported character in path: {s}")
    return f'"{s}"'


def sandbox_profile(
    *,
    read_dirs: list[Path],
    write_dirs: list[Path],
    no_write_dirs: list[Path],
    exec_paths: list[Path],
    network: bool,
) -> str:
    """Build a Seatbelt profile: no reads in $HOME except read_dirs, writes only in write_dirs,
    only exec_paths may be executed, no network unless allowed, no launching apps or AppleEvents."""
    home = Path.home().resolve()
    lines = [
        "(version 1)",
        "(allow default)",
        # Nothing may launch apps, open documents/URLs, or script other apps.
        "(deny lsopen)",
        "(deny appleevent-send)",
        "(deny signal (target others))",
        "(deny process-exec)",
        f"(allow process-exec {' '.join(f'(literal {_q(p)})' for p in exec_paths)})",
        "(deny file-write*)",
        f"(allow file-write* (literal \"/dev/null\") (literal \"/dev/dtracehelper\") {' '.join(f'(subpath {_q(p)})' for p in write_dirs)})",
    ]
    if no_write_dirs:
        lines.append(f"(deny file-write* {' '.join(f'(subpath {_q(p)})' for p in no_write_dirs)})")
    lines += [
        f"(deny file-read* (subpath {_q(home)}))",
        f"(allow file-read* (literal {_q(home)}) {' '.join(f'(subpath {_q(p)})' for p in read_dirs)})",
        # Secrets stay unreadable even if a read_dir contains them.
        f"(deny file-read* (subpath {_q(STATE_DIR.resolve())}))",
        "(allow file-read-metadata)",
    ]
    if not network:
        lines += ["(deny network*)", "(allow network* (local unix))", "(deny mach-lookup (global-name \"com.apple.dnssd.service\"))"]
    return "\n".join(lines)


def run_sandboxed(cmd: list[str], profile: str, cwd: Path, env: dict, timeout: int, max_output: int = 50_000) -> dict:
    if not Path(SANDBOX_EXEC).exists():
        raise RuntimeError("macOS sandbox-exec is not available; refusing to run unsandboxed.")
    start = time.time()
    proc = subprocess.Popen(
        [SANDBOX_EXEC, "-p", profile, *cmd],
        cwd=cwd, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=True, text=True, errors="replace",
    )
    timed_out = False
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        os.killpg(proc.pid, 9)
        out, err = proc.communicate()

    def cap(s: str) -> str:
        return s if len(s) <= max_output else s[:max_output] + f"\n… [truncated {len(s) - max_output} chars]"

    return {
        "exit_code": proc.returncode,
        "timed_out": timed_out,
        "duration_s": round(time.time() - start, 2),
        "stdout": cap(out),
        "stderr": cap(err),
    }


def tool_path(name: str) -> Path | None:
    found = shutil.which(name, path="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin")
    return Path(found).resolve() if found else None


# --------------------------------------------------------------------------- audit log

_SECRET_KEYS = {"content", "confirm_code"}


def audit(mode: str, tool: str, args: dict, ok: bool, detail: str = "") -> None:
    try:
        ensure_state_dir()
        safe = {k: (f"<{len(str(v))} chars>" if k in _SECRET_KEYS else (str(v)[:200])) for k, v in (args or {}).items()}
        line = json.dumps({"ts": datetime.now().isoformat(timespec="seconds"), "mode": mode, "tool": tool,
                           "args": safe, "ok": ok, "detail": detail[:300]})
        fd = os.open(AUDIT_PATH, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "a") as f:
            f.write(line + "\n")
    except OSError:
        pass


def file_mode(p: Path) -> int:
    return stat.S_IMODE(p.stat().st_mode)


def python_exe() -> Path:
    return Path(os.path.realpath(sys.executable))
