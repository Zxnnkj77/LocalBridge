"""Local file system tools, sandboxed to the active allowlist (see security.resolve)."""

from __future__ import annotations

import mimetypes
import os
import shutil
import subprocess
from datetime import datetime
from pathlib import Path

from mcp.server.fastmcp import Image

from ..config import config
from ..registry import DESTRUCTIVE, READ_ONLY, WRITE, tool
from ..security import confirm, is_allowed, resolve

IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp"}
MAX_IMAGE_BYTES = 5 * 1024 * 1024
JUNK_DIRS = {"Library", "node_modules", "__pycache__", "venv", "site-packages", "build", "dist", "target", "DerivedData"}
# Opening these would run code (apps, scripts, installers, Automator), so open_file refuses them.
EXECUTABLE_EXTS = {
    ".app", ".command", ".sh", ".zsh", ".bash", ".tool", ".terminal", ".workflow", ".action", ".pkg", ".mpkg",
    ".dmg", ".scpt", ".scptd", ".applescript", ".jar", ".py", ".rb", ".pl", ".js", ".webloc", ".inetloc",
    ".fileloc", ".shortcut", ".prefpane", ".saver", ".kext", ".plugin", ".bundle", ".mobileconfig",
}


def human_size(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def stat_entry(p: Path) -> dict:
    st = p.stat()
    return {
        "name": p.name,
        "path": str(p),
        "type": "folder" if p.is_dir() else "file",
        "size": human_size(st.st_size) if p.is_file() else None,
        "modified": datetime.fromtimestamp(st.st_mtime).isoformat(timespec="seconds"),
    }


def mdfind(args: list[str], limit: int) -> list[Path]:
    """Run a Spotlight query and keep only results the sandbox allows."""
    try:
        out = subprocess.run(["mdfind", *args], capture_output=True, text=True, timeout=20).stdout
    except (OSError, subprocess.TimeoutExpired):
        return []
    results = []
    for line in out.splitlines():
        p = Path(line)
        if is_allowed(p):
            results.append(p)
            if len(results) >= limit:
                break
    return results


def extract_text(p: Path) -> str:
    ext = p.suffix.lower()
    if ext == ".pdf":
        from pypdf import PdfReader

        reader = PdfReader(str(p))
        return "\n\n".join(f"--- page {i + 1} ---\n{page.extract_text() or ''}" for i, page in enumerate(reader.pages))
    if ext == ".docx":
        import docx

        return "\n".join(par.text for par in docx.Document(str(p)).paragraphs)
    if ext in {".rtf", ".doc", ".odt", ".pages", ".webarchive", ".html", ".htm"}:
        res = subprocess.run(["textutil", "-convert", "txt", "-stdout", str(p)], capture_output=True, text=True, timeout=30)
        if res.returncode == 0:
            return res.stdout
    raw = p.read_bytes()
    if b"\x00" in raw[:8192]:
        mime = mimetypes.guess_type(p.name)[0] or "unknown"
        raise ValueError(f"{p.name} is a binary file ({mime}) and can't be read as text.")
    return raw.decode("utf-8", errors="replace")


def search_roots(folder: str) -> list[Path]:
    """'~' means every allowed folder when the home folder itself isn't allowed (narrow HTTP allowlists)."""
    if folder in ("~", "") and Path.home().resolve() not in config.active_roots:
        return [r for r in config.active_roots if r.exists()]
    return [resolve(folder)]


@tool("read", READ_ONLY)
def list_directory(path: str = "~", show_hidden: bool = False, limit: int = 200) -> dict:
    """List the contents of a folder on the user's Mac. Folders are listed first. Use '~' for the home folder."""
    d = resolve(path)
    if not d.is_dir():
        raise NotADirectoryError(f"{d} is not a folder.")
    entries = []
    for child in d.iterdir():
        if not show_hidden and child.name.startswith("."):
            continue
        try:
            entries.append(stat_entry(child))
        except OSError:
            continue
    entries.sort(key=lambda e: (e["type"] != "folder", e["name"].lower()))
    return {"path": str(d), "total": len(entries), "entries": entries[:limit], "truncated": len(entries) > limit}


@tool("read", READ_ONLY)
def read_file(path: str, start_line: int = 1, max_lines: int | None = None):
    """Read a file. Handles plain text and code, PDF, Word (.docx/.doc), RTF, Pages, HTML, and images
    (returned as images). Text comes back in "text"; long text is truncated, so pass start_line (or
    next_start_line from the reply) to read further."""
    p = resolve(path)
    if p.is_dir():
        raise IsADirectoryError(f"{p} is a folder; use list_directory.")
    if p.suffix.lower() in IMAGE_EXTS:
        if p.stat().st_size > MAX_IMAGE_BYTES:
            raise ValueError(f"Image is {human_size(p.stat().st_size)}; the limit is {human_size(MAX_IMAGE_BYTES)}.")
        return Image(path=str(p))

    lines = extract_text(p).splitlines()
    start = max(start_line, 1) - 1
    end = len(lines) if max_lines is None else start + max_lines
    chunk, used, last = [], 0, start
    for i in range(start, min(end, len(lines))):
        used += len(lines[i]) + 1
        if used > config.max_read_chars:
            break
        chunk.append(lines[i])
        last = i + 1
    # The text goes under "text", not "content": a top-level "content" key in the JSON reply was shown to
    # ChatGPT (via the Secure MCP Tunnel) as {} even though the server sent it (2026-12-26).
    result = {"path": str(p), "total_lines": len(lines), "start_line": start + 1, "text": "\n".join(chunk)}
    if last < len(lines):
        result["next_start_line"] = last + 1
    return result


@tool("read", READ_ONLY)
def search_files(query: str, folder: str = "~", search_content: bool = False, limit: int = 50) -> dict:
    """Find files using Spotlight. By default matches file names; set search_content=true to search
    inside documents (PDFs, Word files, notes, code and more). Only allowed folders are searched."""
    roots = search_roots(folder)
    hits: list[Path] = []
    for d in roots:
        args = ["-onlyin", str(d)] + ([query] if search_content else ["-name", query])
        hits += mdfind(args, limit - len(hits))
        if not search_content and not hits:
            q = query.lower()
            scanned = 0
            for root, dirs, files in os.walk(d):  # does not follow symlinked folders
                dirs[:] = [x for x in dirs if not x.startswith(".") and x not in JUNK_DIRS]
                for name in dirs + files:
                    scanned += 1
                    if q in name.lower() and is_allowed(Path(root) / name):
                        hits.append(Path(root) / name)
                if len(hits) >= limit or scanned > 200_000:
                    break
        if len(hits) >= limit:
            break
    results = []
    for p in hits[:limit]:
        try:
            results.append(stat_entry(p))
        except OSError:
            continue
    return {"query": query, "count": len(results), "results": results}


@tool("read", READ_ONLY)
def recent_files(days: int = 7, folder: str = "~", limit: int = 30) -> dict:
    """List documents modified in the last N days, newest first (via Spotlight)."""
    roots = search_roots(folder)
    entries = []
    for d in roots:
        query = f"kMDItemFSContentChangeDate >= $time.today(-{int(days)}) && kMDItemContentTypeTree != public.folder"
        for p in mdfind(["-onlyin", str(d), query], 2000):
            if any(part.startswith(".") or part in JUNK_DIRS or part.endswith(".egg-info") for part in p.parts):
                continue
            try:
                entries.append(stat_entry(p))
            except OSError:
                continue
    entries.sort(key=lambda e: e["modified"], reverse=True)
    return {"days": days, "count": len(entries[:limit]), "results": entries[:limit]}


@tool("read", READ_ONLY)
def get_file_info(path: str) -> dict:
    """Get details about a file or folder: size, dates, type, and Spotlight metadata such as where it was downloaded from."""
    p = resolve(path)
    st = p.stat()
    info = stat_entry(p)
    info.update(
        created=datetime.fromtimestamp(st.st_birthtime).isoformat(timespec="seconds"),
        size_bytes=st.st_size,
        mime_type=mimetypes.guess_type(p.name)[0],
    )
    if p.is_dir():
        info["item_count"] = sum(1 for _ in p.iterdir())
    try:
        md = subprocess.run(
            ["mdls", "-name", "kMDItemWhereFroms", "-name", "kMDItemKind", "-name", "kMDItemLastUsedDate", str(p)],
            capture_output=True, text=True, timeout=5,
        ).stdout.strip()
        if md:
            info["spotlight"] = md
    except (OSError, subprocess.TimeoutExpired):
        pass
    return info


@tool("write", DESTRUCTIVE)
def write_file(path: str, content: str, overwrite: bool = False, append: bool = False, confirm_code: str | None = None) -> dict:
    """Create a text file, or append to one (append=true). Replacing an existing file needs overwrite=true
    and user approval."""
    p = resolve(path, must_exist=False, write=True)
    if p.exists() and p.is_dir():
        raise IsADirectoryError(f"{p} is a folder.")
    if p.exists() and not (overwrite or append):
        raise FileExistsError(f"{p} already exists. Pass append=true to add to it, or overwrite=true to replace it.")
    replacing = p.exists() and overwrite and not append
    if replacing:
        args = {"path": str(p), "content": content, "overwrite": overwrite, "append": append}
        pending = confirm("write_file", args, confirm_code,
                          {"replace": str(p), "current_size": human_size(p.stat().st_size), "new_size": human_size(len(content.encode()))})
        if pending:
            return pending
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("a" if append else "w" if replacing else "x", encoding="utf-8") as f:
        f.write(content)
    return {"path": str(p), "bytes_written": len(content.encode()), "mode": "append" if append else "write"}


@tool("write", WRITE)
def create_folder(path: str) -> dict:
    """Create a folder (and any missing parent folders)."""
    p = resolve(path, must_exist=False, write=True)
    p.mkdir(parents=True, exist_ok=True)
    return {"path": str(p), "created": True}


def _transfer(kind: str, source: str, destination: str, overwrite: bool, confirm_code: str | None) -> dict:
    src = resolve(source, write=(kind == "move"))
    dst = resolve(destination, must_exist=False, write=True)
    if dst.is_dir():
        dst = resolve(str(dst / src.name), must_exist=False, write=True)
    if dst.exists():
        if not overwrite:
            raise FileExistsError(f"{dst} already exists. Pass overwrite=true to replace it.")
        args = {"source": str(src), "destination": str(dst), "overwrite": True}
        preview = {"replace": str(dst), "with": str(src), "current_size": human_size(dst.stat().st_size),
                   "new_size": human_size(src.stat().st_size)}
        pending = confirm(f"{kind}_file", args, confirm_code, preview)
        if pending:
            return pending
    dst.parent.mkdir(parents=True, exist_ok=True)
    if kind == "move":
        shutil.move(str(src), str(dst))
    elif src.is_dir():
        shutil.copytree(src, dst, dirs_exist_ok=overwrite, symlinks=True)
    else:
        shutil.copy2(src, dst, follow_symlinks=False)
    return {"from": str(src), "to": str(dst)}


@tool("write", DESTRUCTIVE)
def move_file(source: str, destination: str, overwrite: bool = False, confirm_code: str | None = None) -> dict:
    """Move or rename a file or folder. If destination is an existing folder, the item is moved into it.
    Replacing an existing item needs overwrite=true and user approval."""
    return _transfer("move", source, destination, overwrite, confirm_code)


@tool("write", DESTRUCTIVE)
def copy_file(source: str, destination: str, overwrite: bool = False, confirm_code: str | None = None) -> dict:
    """Copy a file or folder. If destination is an existing folder, the copy is placed inside it.
    Replacing an existing item needs overwrite=true and user approval."""
    return _transfer("copy", source, destination, overwrite, confirm_code)


@tool("write", DESTRUCTIVE)
def trash_file(path: str, confirm_code: str | None = None) -> dict:
    """Move a file or folder to the macOS Trash (recoverable; never a permanent delete). Requires user approval."""
    p = resolve(path, write=True)
    preview = {"trash": str(p), "type": "folder" if p.is_dir() else "file"}
    if p.is_dir():
        preview["items_inside"] = sum(1 for _ in p.rglob("*"))
    else:
        preview["size"] = human_size(p.stat().st_size)
    pending = confirm("trash_file", {"path": str(p)}, confirm_code, preview)
    if pending:
        return pending
    from Foundation import NSURL, NSFileManager

    ok, trashed_url, err = NSFileManager.defaultManager().trashItemAtURL_resultingItemURL_error_(
        NSURL.fileURLWithPath_(str(p)), None, None
    )
    if not ok:
        raise OSError(f"Could not move {p} to the Trash: {err.localizedDescription() if err else 'unknown error'}")
    return {"trashed": str(p), "now_at": trashed_url.path() if trashed_url else None}


@tool("write", WRITE, local_only=True)
def open_file(path: str, reveal_in_finder: bool = False) -> dict:
    """Open a document or folder in its default Mac app, or reveal it in Finder. Apps, scripts and
    installers are refused. Local clients only."""
    p = resolve(path)
    if not reveal_in_finder:
        if p.suffix.lower() in EXECUTABLE_EXTS or (p.is_file() and os.access(p, os.X_OK)):
            raise PermissionError(f"{p.name} is an app, script or installer; LocalBridge won't open it. Use reveal_in_finder=true.")
    subprocess.run(["open", "-R", str(p)] if reveal_in_finder else ["open", str(p)], check=True, timeout=10)
    return {"opened": str(p), "revealed": reveal_in_finder}
