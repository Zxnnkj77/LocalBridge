"""Path allowlist, denylist, symlink escapes, write protection, confirmations and file tools."""

import os
from pathlib import Path

import pytest

from localbridge.config import config
from localbridge.security import confirm, project_path, resolve
from localbridge.tools import files


def test_inside_allowed(sandbox):
    root, _ = sandbox
    (root / "ok.txt").write_text("hi")
    assert resolve(str(root / "ok.txt")) == root / "ok.txt"


@pytest.mark.parametrize("path", ["/etc/hosts", "/private/etc/passwd", "~/.zshrc", "/"])
def test_outside_allowed_rejected(sandbox, path):
    with pytest.raises(PermissionError):
        resolve(path)


def test_dotdot_traversal_rejected(sandbox):
    root, _ = sandbox
    with pytest.raises(PermissionError):
        resolve(str(root / ".." / ".." / "etc" / "hosts"))


def test_symlink_file_escape_rejected(sandbox, tmp_path):
    root, _ = sandbox
    outside = tmp_path / "outside.txt"
    outside.write_text("secret")
    (root / "link.txt").symlink_to(outside)
    with pytest.raises(PermissionError):
        files.read_file(str(root / "link.txt"))


def test_symlink_dir_escape_rejected(sandbox, tmp_path):
    root, _ = sandbox
    (tmp_path / "outdir").mkdir()
    (tmp_path / "outdir" / "x.txt").write_text("secret")
    (root / "linkdir").symlink_to(tmp_path / "outdir")
    with pytest.raises(PermissionError):
        files.read_file(str(root / "linkdir" / "x.txt"))
    with pytest.raises(PermissionError):
        files.write_file(str(root / "linkdir" / "new.txt"), "x")


@pytest.mark.parametrize("name", [".env", ".env.local", "server.pem", "tls.key", "id_rsa", "id_ed25519.pub", "credentials.json", "vault.kdbx"])
def test_secret_names_blocked_even_inside_root(sandbox, name):
    root, _ = sandbox
    (root / name).write_text("secret")
    with pytest.raises(PermissionError):
        files.read_file(str(root / name))


def test_denied_home_paths_even_when_home_allowed(sandbox):
    config.active_roots = [Path.home().resolve()]
    for p in ["~/.ssh/id_rsa", "~/.aws/credentials", "~/Library/Keychains", "~/.zsh_history", "~/.config/tunnel-client/x"]:
        with pytest.raises(PermissionError):
            resolve(p, must_exist=False)


def test_state_dir_and_token_blocked(sandbox):
    from localbridge.config import STATE_DIR, TOKEN_PATH

    config.active_roots = [STATE_DIR.parent.resolve()]
    with pytest.raises(PermissionError):
        resolve(str(TOKEN_PATH), must_exist=False)


@pytest.mark.parametrize("rel", [".git/config", ".git/hooks/pre-commit", ".venv/bin/activate", ".zshrc"])
def test_write_protected(sandbox, rel):
    _, proj = sandbox
    with pytest.raises(PermissionError):
        files.write_file(str(proj / rel), "evil")


def test_null_byte_rejected(sandbox):
    root, _ = sandbox
    with pytest.raises(PermissionError):
        resolve(str(root) + "/a\x00b")


def test_project_path_rules(sandbox):
    with pytest.raises(ValueError):
        project_path("nope")
    with pytest.raises(ValueError):
        project_path("proj", "-rf")
    with pytest.raises(PermissionError):
        project_path("proj", "../../../etc/hosts")


def test_write_disabled(sandbox):
    root, _ = sandbox
    config.allow_write = False
    with pytest.raises(PermissionError):
        files.write_file(str(root / "n.txt"), "x")


# --------------------------------------------------------------------------- functional

def test_file_tools_roundtrip(sandbox):
    root, _ = sandbox
    f = root / "notes" / "a.txt"
    files.write_file(str(f), "line1\nline2")
    with pytest.raises(FileExistsError):
        files.write_file(str(f), "x")
    files.write_file(str(f), "\nline3", append=True)
    assert files.read_file(str(f))["text"] == "line1\nline2\nline3"
    assert files.read_file(str(f), start_line=2, max_lines=1)["text"] == "line2"
    files.copy_file(str(f), str(root / "b.txt"))
    files.move_file(str(root / "b.txt"), str(root / "sub" / "c.txt"))
    names = {e["name"] for e in files.list_directory(str(root))["entries"]}
    assert names >= {"notes", "sub", "proj"}
    assert files.get_file_info(str(root / "sub" / "c.txt"))["size_bytes"] == len("line1\nline2\nline3")
    files.create_folder(str(root / "x" / "y"))
    assert (root / "x" / "y").is_dir()


def test_search_fallback_finds_file(sandbox):
    root, _ = sandbox
    (root / "unique_needle_file.txt").write_text("x")
    res = files.search_files("unique_needle_file", folder=str(root))
    assert any(r["name"] == "unique_needle_file.txt" for r in res["results"])


def test_binary_rejected(sandbox):
    root, _ = sandbox
    (root / "b.bin").write_bytes(b"\x00\x01\x02")
    with pytest.raises(ValueError):
        files.read_file(str(root / "b.bin"))


# --------------------------------------------------------------------------- confirmations

def test_overwrite_requires_confirmation(sandbox):
    root, _ = sandbox
    f = root / "c.txt"
    f.write_text("old")
    first = files.write_file(str(f), "new", overwrite=True)
    assert first["confirmation_required"] and f.read_text() == "old"
    with pytest.raises(PermissionError):  # code bound to arguments
        files.write_file(str(f), "DIFFERENT", overwrite=True, confirm_code=first["confirm_code"])
    second = files.write_file(str(f), "new", overwrite=True)
    files.write_file(str(f), "new", overwrite=True, confirm_code=second["confirm_code"])
    assert f.read_text() == "new"
    with pytest.raises(PermissionError):  # single use
        files.write_file(str(f), "new", overwrite=True, confirm_code=second["confirm_code"])


def test_trash_requires_confirmation(sandbox):
    root, _ = sandbox
    f = root / "trash_me.txt"
    f.write_text("x")
    first = files.trash_file(str(f))
    assert first["confirmation_required"] and f.exists()
    with pytest.raises(PermissionError):
        files.trash_file(str(f), confirm_code="deadbeef")
    res = files.trash_file(str(f), confirm_code=first["confirm_code"])
    assert not f.exists()
    trashed = Path(res["now_at"])
    if trashed.exists():
        trashed.unlink()


def test_move_overwrite_requires_confirmation(sandbox):
    root, _ = sandbox
    (root / "s.txt").write_text("src")
    (root / "d.txt").write_text("dst")
    first = files.move_file(str(root / "s.txt"), str(root / "d.txt"), overwrite=True)
    assert first["confirmation_required"] and (root / "d.txt").read_text() == "dst"
    files.move_file(str(root / "s.txt"), str(root / "d.txt"), overwrite=True, confirm_code=first["confirm_code"])
    assert (root / "d.txt").read_text() == "src"


def test_confirmation_expires(monkeypatch):
    import localbridge.security as sec

    first = confirm("t", {"a": 1}, None, {})
    real = sec.time.time
    monkeypatch.setattr(sec.time, "time", lambda: real() + 301)
    with pytest.raises(PermissionError):
        confirm("t", {"a": 1}, first["confirm_code"], {})


def test_open_file_refuses_executables(sandbox):
    root, _ = sandbox
    for name in ["evil.command", "evil.app", "evil.sh"]:
        (root / name).write_text("echo hi")
        with pytest.raises(PermissionError):
            files.open_file(str(root / name))
    exe = root / "noext"
    exe.write_text("#!/bin/sh\necho hi")
    os.chmod(exe, 0o755)
    with pytest.raises(PermissionError):
        files.open_file(str(exe))


@pytest.mark.parametrize("outcome", ["Allow", "Deny", "timeout", "failure", "missing", "unexpected"])
def test_dialog(sandbox, monkeypatch, outcome):
    import json
    import subprocess
    from unittest.mock import patch

    from localbridge.config import AUDIT_PATH, config

    monkeypatch.setattr(config, "transport", "http")
    name = r'quote"\end tell.txt'
    path = sandbox[0] / name
    path.write_text("keep")
    with patch("localbridge.security.subprocess.run") as run:
        run.return_value = subprocess.CompletedProcess([], 0, outcome + "\n")
        run.side_effect = {"timeout": subprocess.TimeoutExpired("osascript", 60),
                           "failure": subprocess.CalledProcessError(1, "osascript"),
                           "missing": FileNotFoundError()}.get(outcome)
        if outcome == "Allow":
            files.write_file(str(path), "changed", overwrite=True)
            assert path.read_text() == "changed"
        else:
            with pytest.raises(PermissionError, match=r"User denied \(or did not respond\)"):
                files.write_file(str(path), "changed", overwrite=True, confirm_code="fake")
            assert path.read_text() == "keep"
        command, flag, script, message, seconds = run.call_args.args[0]
        assert command == "/usr/bin/osascript" and flag == "-e" and seconds == "60"
        assert name not in script and name in message and "write_file" in message
        assert "changed" not in message and 'default button "Deny"' in script and "giving up after" in script
        assert run.call_args.kwargs["timeout"] == 60
    decision = json.loads(AUDIT_PATH.read_text().splitlines()[-1])
    assert decision["ok"] == (outcome == "Allow") and decision["detail"].startswith("dialog:")


# --------------------------------------------------------------------------- whole-home remote access

@pytest.fixture
def home_wide(sandbox):
    saved = config.transport
    config.active_roots = [Path.home().resolve()]
    config.transport = "http"
    yield Path.home().resolve()
    config.transport = saved


@pytest.mark.parametrize("rel", [".gitconfig", ".config/fish/config.fish", "Library/Scripts/x.scpt",
                                 "Library/Application Support/Code/User/settings.json", "proj/.vscode/tasks.json"])
def test_http_cannot_write_hidden_or_library(home_wide, rel):
    with pytest.raises(PermissionError):
        resolve(str(home_wide / rel), must_exist=False, write=True)


def test_http_can_still_read_hidden(home_wide):
    assert resolve(str(home_wide / ".gitconfig"), must_exist=False) == home_wide / ".gitconfig"


def test_http_home_wide_secrets_still_blocked(home_wide):
    for rel in [".ssh/id_rsa", "Library/Keychains/login.keychain-db", ".zsh_history"]:
        with pytest.raises(PermissionError):
            resolve(str(home_wide / rel), must_exist=False)


def test_http_can_write_normal_home_files(home_wide):
    import tempfile

    d = Path(tempfile.mkdtemp(prefix="lb-homewide-", dir=home_wide))
    try:
        files.write_file(str(d / "notes.txt"), "hello")
        assert (d / "notes.txt").read_text() == "hello"
    finally:
        (d / "notes.txt").unlink(missing_ok=True)
        d.rmdir()


def test_stdio_may_write_dotfiles_in_allowed_root(sandbox):
    root, _ = sandbox
    config.transport = "stdio"
    files.write_file(str(root / ".gitignore"), "x")
    assert (root / ".gitignore").exists()


def test_http_cannot_modify_localbridge_itself(home_wide):
    from localbridge.security import SOURCE_ROOT

    for rel in ["localbridge/security.py", "scripts/start-tunnel.sh", "new_file.py"]:
        with pytest.raises(PermissionError):
            resolve(str(SOURCE_ROOT / rel), must_exist=False, write=True)
    assert resolve(str(SOURCE_ROOT / "README.md"))  # reading is fine


def _call_over_mcp(name: str, arguments: dict):
    """Run a tool through the real MCP server, the way HTTP clients see it (FastMCP serialization)."""
    import asyncio

    from localbridge import server
    from localbridge.config import config

    saved = (list(config.active_roots), config.transport)
    mcp = server.build_server("read", "http")  # activate() swaps in the HTTP roots; keep the sandbox's
    config.active_roots = saved[0]
    try:
        return asyncio.run(mcp.call_tool(name, arguments))
    finally:
        config.active_roots, config.transport = saved


def test_read_file_mcp_reply_shape(sandbox):
    """Regression: a top-level "content" key in the reply reached ChatGPT as {} through the tunnel."""
    import json

    root, _ = sandbox
    f = root / "pyproject.toml"
    f.write_text("[project]\nname = 'x'\n" + "line\n" * 5)
    blocks = _call_over_mcp("read_file", {"path": str(f), "max_lines": 2})
    blocks = blocks[0] if isinstance(blocks, tuple) else blocks
    assert len(blocks) == 1 and blocks[0].type == "text"
    reply = json.loads(blocks[0].text)
    assert reply == {"path": str(f.resolve()), "total_lines": 7, "start_line": 1,
                     "text": "[project]\nname = 'x'", "next_start_line": 3}
    assert "content" not in reply


def test_no_tool_reply_uses_reserved_mcp_keys(sandbox):
    """Text replies from the common read tools never use MCP's own result field names at the top level."""
    import json

    root, _ = sandbox
    (root / "a.txt").write_text("hello")
    for name, args in [("read_file", {"path": str(root / "a.txt")}), ("list_directory", {"path": str(root)}),
                       ("get_file_info", {"path": str(root / "a.txt")})]:
        blocks = _call_over_mcp(name, args)
        blocks = blocks[0] if isinstance(blocks, tuple) else blocks
        reply = json.loads(blocks[0].text)
        assert not {"content", "structuredContent", "isError"} & reply.keys(), name


def test_read_file_image_still_an_image(sandbox):
    import base64

    root, _ = sandbox
    png = root / "dot.png"
    png.write_bytes(base64.b64decode(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8/5+hHgAHggJ/PchI7wAAAABJRU5ErkJggg=="))
    blocks = _call_over_mcp("read_file", {"path": str(png)})
    blocks = blocks[0] if isinstance(blocks, tuple) else blocks
    assert blocks[0].type == "image" and blocks[0].mimeType == "image/png"
