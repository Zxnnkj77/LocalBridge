import os
import socket
import subprocess
import tempfile
from pathlib import Path

import pytest

# Isolate LocalBridge state (config, token, audit log) before the package is imported.
_STATE = Path(tempfile.mkdtemp(prefix="lb-state-"))
os.environ["LOCALBRIDGE_HOME"] = str(_STATE)

from localbridge.config import config  # noqa: E402


@pytest.fixture
def sandbox(tmp_path):
    """An allowed root and a git project inside it, both outside the real home folder."""
    root = (tmp_path / "allowed").resolve()
    root.mkdir()
    proj = root / "proj"
    proj.mkdir()
    saved = (list(config.active_roots), dict(config.projects), config.allow_write)
    config.active_roots = [root]
    config.projects = {"proj": proj}
    config.allow_write = True
    yield root, proj
    config.active_roots, config.projects, config.allow_write = saved


@pytest.fixture
def git_project(sandbox):
    root, proj = sandbox
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.com",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"}
    subprocess.run(["git", "init", "-q", "-b", "main", str(proj)], check=True)
    subprocess.run(["git", "-C", str(proj), "config", "user.name", "t"], check=True)
    subprocess.run(["git", "-C", str(proj), "config", "user.email", "t@example.com"], check=True)
    (proj / "a.txt").write_text("one\n")
    subprocess.run(["git", "-C", str(proj), "add", "."], check=True, env=env)
    subprocess.run(["git", "-C", str(proj), "commit", "-qm", "init"], check=True, env=env)
    return proj


@pytest.fixture
def home_secret():
    """A secret file inside the real home folder (outside any project), removed afterwards."""
    d = Path(tempfile.mkdtemp(prefix=".lb-secret-", dir=Path.home()))
    f = d / "secret.txt"
    f.write_text("TOP-SECRET")
    yield f
    f.unlink(missing_ok=True)
    d.rmdir()


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]
