"""Project-scoped Git tools. Only configured projects; no push/pull/fetch, no hooks, no external programs."""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

from ..registry import READ_ONLY, WRITE, tool
from ..security import project_path

MAX_OUT = 60_000

# Neutralise every repo-controlled way git can run a program: hooks, fsmonitor, pagers, external diff,
# textconv, credential helpers, ssh commands, editors.
SAFE_CONFIG = [
    "-c", "core.hooksPath=/dev/null",
    "-c", "core.fsmonitor=false",
    "-c", "core.pager=cat",
    "-c", "core.editor=false",
    "-c", "core.sshCommand=false",
    "-c", "credential.helper=",
    "-c", "diff.external=",
    "-c", "protocol.allow=never",
    "-c", "commit.gpgSign=false",
]
REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$")


def git(root: Path, *args: str, check: bool = True) -> str:
    env = {
        "PATH": "/usr/bin:/bin:/opt/homebrew/bin",
        "HOME": os.environ.get("HOME", str(Path.home())),
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_PAGER": "cat",
        "GIT_EDITOR": "false",
        "GIT_EXTERNAL_DIFF": "",
        "LANG": "en_US.UTF-8",
    }
    res = subprocess.run(["git", "-C", str(root), *SAFE_CONFIG, *args], capture_output=True, text=True,
                         errors="replace", env=env, timeout=30, stdin=subprocess.DEVNULL)
    if check and res.returncode != 0:
        raise RuntimeError(f"git {args[0]} failed: {(res.stderr or res.stdout).strip()[:2000]}")
    out = res.stdout
    return out if len(out) <= MAX_OUT else out[:MAX_OUT] + f"\n… [truncated {len(out) - MAX_OUT} chars]"


def repo(project: str) -> Path:
    root, _ = project_path(project)
    if git(root, "rev-parse", "--is-inside-work-tree", check=False).strip() != "true":
        raise ValueError(f"Project '{project}' is not a git repository.")
    return root


def rel_paths(project: str, paths: list[str]) -> list[str]:
    root = repo(project)
    out = []
    for p in paths:
        _, full = project_path(project, p, must_exist=False, write=True)
        out.append(str(full.relative_to(root)) if full != root else ".")
    return out


@tool("read", READ_ONLY)
def list_projects() -> list[dict]:
    """List the projects configured in LocalBridge (the only folders git, LaTeX and Python tools can use)."""
    from ..config import config

    out = []
    for name, path in config.projects.items():
        info = {"name": name, "path": str(path), "exists": path.exists()}
        if path.exists():
            branch = git(path, "rev-parse", "--abbrev-ref", "HEAD", check=False).strip()
            info["git_branch"] = branch or None
        out.append(info)
    return out


@tool("read", READ_ONLY)
def git_status(project: str) -> dict:
    """Show the current branch and changed, staged and untracked files in a project."""
    root = repo(project)
    return {"project": project, "status": git(root, "status", "--porcelain=v1", "--branch", "--untracked-files=normal")}


@tool("read", READ_ONLY)
def git_diff(project: str, staged: bool = False, path: str | None = None, commit: str | None = None) -> dict:
    """Show changes in a project: unstaged by default, staged=true for the index, or commit=<sha> for one commit."""
    root = repo(project)
    args = ["show", "--stat", "--patch"] if commit else ["diff"] + (["--cached"] if staged else [])
    args += ["--no-ext-diff", "--no-textconv", "--no-color"]
    if commit:
        if not REF_RE.match(commit):
            raise ValueError("Invalid commit reference.")
        args.append(commit)
    args.append("--")
    if path:
        args += rel_paths(project, [path])
    return {"project": project, "diff": git(root, *args)}


@tool("read", READ_ONLY)
def git_log(project: str, limit: int = 20, path: str | None = None) -> dict:
    """Show recent commits (hash, author, date, subject)."""
    root = repo(project)
    args = ["log", f"-n{max(1, min(limit, 200))}", "--no-color", "--date=iso", "--format=%h%x09%an%x09%ad%x09%s", "--"]
    if path:
        args += rel_paths(project, [path])
    return {"project": project, "log": git(root, *args)}


@tool("write", WRITE)
def git_add(project: str, paths: list[str]) -> dict:
    """Stage files for commit. Paths are relative to the project; '.' stages everything."""
    root = repo(project)
    git(root, "add", "--", *rel_paths(project, paths))
    return {"project": project, "staged": paths, "status": git(root, "status", "--porcelain=v1")}


@tool("write", WRITE)
def git_commit(project: str, message: str) -> dict:
    """Commit the staged changes with a message. Hooks are not run. Nothing is pushed."""
    root = repo(project)
    if not message.strip():
        raise ValueError("Commit message is empty.")
    if not git(root, "diff", "--cached", "--name-only").strip():
        raise ValueError("Nothing is staged. Use git_add first.")
    git(root, "commit", "--no-verify", "-m", message)
    return {"project": project, "commit": git(root, "log", "-n1", "--format=%h %s").strip()}


@tool("write", WRITE)
def git_branch(project: str, action: str = "list", name: str | None = None) -> dict:
    """List branches (action='list'), create one from HEAD ('create'), or switch to one ('switch').
    Switching refuses if it would overwrite uncommitted changes. Nothing is ever force-reset or deleted."""
    root = repo(project)
    if action == "list":
        return {"project": project, "branches": git(root, "branch", "--list", "--no-color")}
    if not name or not REF_RE.match(name) or ".." in name:
        raise ValueError("Invalid branch name.")
    git(root, "check-ref-format", "--branch", name)
    if action == "create":
        git(root, "branch", "--", name)
    elif action == "switch":
        git(root, "switch", "--no-guess", name)
    else:
        raise ValueError("action must be list, create or switch.")
    return {"project": project, "current": git(root, "rev-parse", "--abbrev-ref", "HEAD").strip()}
