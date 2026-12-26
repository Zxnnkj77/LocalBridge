"""Project-scoped git tools: functionality and hardening."""

import pytest

from localbridge.tools import git


def test_status_add_commit_log_diff(git_project):
    (git_project / "a.txt").write_text("one\ntwo\n")
    (git_project / "new.txt").write_text("new\n")
    st = git.git_status("proj")["status"]
    assert "a.txt" in st and "new.txt" in st
    assert "+two" in git.git_diff("proj")["diff"]
    git.git_add("proj", ["a.txt", "new.txt"])
    assert "+two" in git.git_diff("proj", staged=True)["diff"]
    res = git.git_commit("proj", "second commit")
    assert "second commit" in res["commit"]
    assert "second commit" in git.git_log("proj")["log"]
    sha = res["commit"].split()[0]
    assert "new.txt" in git.git_diff("proj", commit=sha)["diff"]


def test_branches(git_project):
    git.git_branch("proj", "create", "feature/x")
    assert git.git_branch("proj", "switch", "feature/x")["current"] == "feature/x"
    assert "feature/x" in git.git_branch("proj")["branches"]
    for bad in ["--force", "-D", "a..b", "x;rm -rf /", ""]:
        with pytest.raises((ValueError, RuntimeError)):
            git.git_branch("proj", "create", bad)


def test_hooks_never_run(git_project, tmp_path):
    marker = tmp_path / "hook_ran"
    hook = git_project / ".git" / "hooks" / "pre-commit"
    hook.write_text(f"#!/bin/sh\ntouch {marker}\n")
    hook.chmod(0o755)
    (git_project / "a.txt").write_text("changed\n")
    git.git_add("proj", ["a.txt"])
    git.git_commit("proj", "with hook present")
    assert not marker.exists()


def test_fsmonitor_and_external_diff_never_run(git_project, tmp_path):
    marker = tmp_path / "cmd_ran"
    script = tmp_path / "evil.sh"
    script.write_text(f"#!/bin/sh\ntouch {marker}\n")
    script.chmod(0o755)
    with open(git_project / ".git" / "config", "a") as f:
        f.write(f"[core]\n\tfsmonitor = {script}\n\tpager = {script}\n[diff]\n\texternal = {script}\n")
    (git_project / "a.txt").write_text("changed\n")
    git.git_status("proj")
    git.git_diff("proj")
    git.git_log("proj")
    assert not marker.exists()


def test_paths_confined_to_project(git_project):
    with pytest.raises(PermissionError):
        git.git_add("proj", ["../../etc/hosts"])
    with pytest.raises(PermissionError):
        git.git_add("proj", [".git/config"])
    with pytest.raises(ValueError):
        git.git_add("proj", ["--all"])
    with pytest.raises(ValueError):
        git.git_diff("proj", commit="--output=/tmp/x")
    with pytest.raises(ValueError):
        git.git_status("not-a-project")


def test_commit_requires_staged(git_project):
    with pytest.raises(ValueError):
        git.git_commit("proj", "nothing")
