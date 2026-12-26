"""End-to-end HTTP tests: real server process, real MCP streamable-HTTP client."""

import asyncio
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import httpx
import pytest
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

from conftest import free_port

ROOT = Path(__file__).resolve().parent.parent

READ_TOOLS = {"ping", "get_current_context", "list_directory", "read_file", "search_files", "recent_files",
              "get_file_info", "list_projects", "git_status", "git_diff", "git_log", "list_calendars",
              "get_events", "list_reminder_lists", "get_reminders"}
WRITE_TOOLS = {"write_file", "create_folder", "move_file", "copy_file", "trash_file", "git_add", "git_commit",
               "git_branch", "compile_latex", "create_event", "update_event", "delete_event", "create_reminder",
               "update_reminder", "delete_reminder"}
EXEC_TOOLS = {"run_python_script"}


def make_state(tmp_path: Path, roots: list[str], tier: str, token: bool = True, **options) -> Path:
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    proj = tmp_path / "proj"
    proj.mkdir(exist_ok=True)
    for r in roots:
        Path(r).mkdir(parents=True, exist_ok=True)
    cfg = {"http": {"tier": tier, "allowed_roots": roots}, "projects": {"proj": str(proj)}}
    cfg.update(options)
    (state / "config.json").write_text(json.dumps(cfg))
    os.chmod(state / "config.json", 0o600)
    if token:
        subprocess.run([sys.executable, "-m", "localbridge", "token"], env={**os.environ, "LOCALBRIDGE_HOME": str(state)},
                       check=True, capture_output=True)
    return state


class Server:
    def __init__(self, state: Path, *extra: str):
        self.port = free_port()
        self.state = state
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "localbridge", "serve", "--http", "--port", str(self.port), *extra],
            env={**os.environ, "LOCALBRIDGE_HOME": str(state)}, cwd=ROOT,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        self.url = f"http://127.0.0.1:{self.port}/mcp"
        deadline = time.time() + 60
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(self.proc.stdout.read())
            try:
                httpx.get(self.url, timeout=1)
                return
            except httpx.TransportError:
                time.sleep(0.2)
        raise RuntimeError("server did not start")

    @property
    def token(self) -> str:
        return (self.state / "http_token").read_text()

    def stop(self):
        self.proc.terminate()
        self.proc.wait(10)


async def list_and_call(url, headers, call=None):
    async with streamablehttp_client(url, headers=headers) as (r, w, _):
        async with ClientSession(r, w) as s:
            await s.initialize()
            names = {t.name for t in (await s.list_tools()).tools}
            result = await s.call_tool(*call) if call else None
            return names, result


INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}
HDRS = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}


@pytest.fixture
def exec_server(tmp_path):
    state = make_state(tmp_path, [str(tmp_path / "docs")], "exec", approval={"mode": "code"})
    srv = Server(state)
    yield srv
    srv.stop()


def test_rejects_missing_and_wrong_token(exec_server):
    assert httpx.post(exec_server.url, json=INIT, headers=HDRS).status_code == 401
    assert httpx.post(exec_server.url, json=INIT, headers={**HDRS, "X-LocalBridge-Token": "wrong"}).status_code == 401
    assert httpx.post(exec_server.url, json=INIT, headers={**HDRS, "Authorization": "Bearer wrong"}).status_code == 401
    ok = httpx.post(exec_server.url, json=INIT, headers={**HDRS, "X-LocalBridge-Token": exec_server.token})
    assert ok.status_code == 200
    ok = httpx.post(exec_server.url, json=INIT, headers={**HDRS, "Authorization": f"Bearer {exec_server.token}"})
    assert ok.status_code == 200


def test_rejects_browser_origin_and_rebinding(exec_server):
    h = {**HDRS, "X-LocalBridge-Token": exec_server.token}
    assert httpx.post(exec_server.url, json=INIT, headers={**h, "Origin": "https://evil.example"}).status_code == 403
    assert httpx.post(exec_server.url, json=INIT, headers={**h, "Origin": "http://localhost:3000"}).status_code == 403
    bad_host = httpx.post(exec_server.url, json=INIT, headers={**h, "Host": "evil.example:18765"})
    assert bad_host.status_code in (403, 421)


def test_oauth_discovery_returns_404(exec_server):
    r = httpx.get(f"http://127.0.0.1:{exec_server.port}/.well-known/oauth-protected-resource")
    assert r.status_code == 404


def test_listens_on_loopback_only(exec_server):
    out = subprocess.run(["lsof", "-nP", f"-iTCP:{exec_server.port}", "-sTCP:LISTEN"], capture_output=True, text=True).stdout
    assert "127.0.0.1:" in out and "*:" not in out


def test_exec_tier_tool_list(exec_server):
    names, _ = asyncio.run(list_and_call(exec_server.url, {"X-LocalBridge-Token": exec_server.token}))
    assert names == READ_TOOLS | WRITE_TOOLS | EXEC_TOOLS
    assert "open_file" not in names


def test_http_allowlist_enforced(exec_server):
    names, res = asyncio.run(list_and_call(exec_server.url, {"X-LocalBridge-Token": exec_server.token},
                                           ("read_file", {"path": "/etc/hosts"})))
    assert res.isError and "outside the allowed folders" in res.content[0].text
    _, res = asyncio.run(list_and_call(exec_server.url, {"X-LocalBridge-Token": exec_server.token},
                                       ("list_directory", {"path": "~"})))
    assert res.isError


def test_destructive_needs_confirmation_over_http(exec_server, tmp_path):
    f = tmp_path / "docs" / "x.txt"
    f.write_text("keep")
    _, res = asyncio.run(list_and_call(exec_server.url, {"X-LocalBridge-Token": exec_server.token},
                                       ("trash_file", {"path": str(f)})))
    assert not res.isError and "confirm_code" in res.content[0].text and f.exists()


def test_audit_log_written(exec_server):
    asyncio.run(list_and_call(exec_server.url, {"X-LocalBridge-Token": exec_server.token}, ("ping", {})))
    log = (exec_server.state / "audit.log").read_text()
    assert '"tool": "ping"' in log and '"mode": "http"' in log
    assert os.stat(exec_server.state / "audit.log").st_mode & 0o077 == 0


def test_read_tier_has_no_write_tools(tmp_path):
    srv = Server(make_state(tmp_path, [str(tmp_path / "docs")], "read"))
    try:
        names, res = asyncio.run(list_and_call(srv.url, {"X-LocalBridge-Token": srv.token},
                                               ("write_file", {"path": str(tmp_path / "docs" / "n.txt"), "content": "x"})))
        assert names == READ_TOOLS
        assert res.isError and not (tmp_path / "docs" / "n.txt").exists()
    finally:
        srv.stop()


def test_ping_only_mode_without_auth(tmp_path):
    srv = Server(make_state(tmp_path, [str(tmp_path / "docs")], "ping", token=False), "--tier", "ping", "--no-auth")
    try:
        names, res = asyncio.run(list_and_call(srv.url, {}, ("ping", {})))
        assert names == {"ping"} and not res.isError
        _, res = asyncio.run(list_and_call(srv.url, {}, ("read_file", {"path": "/etc/hosts"})))
        assert res.isError
    finally:
        srv.stop()


def _start_fails(tmp_path, roots, *extra) -> str:
    state = make_state(tmp_path, roots, "read")
    p = subprocess.run([sys.executable, "-m", "localbridge", "serve", "--http", "--port", str(free_port()), *extra],
                       env={**os.environ, "LOCALBRIDGE_HOME": str(state)}, capture_output=True, text=True, timeout=60)
    assert p.returncode != 0
    return p.stdout + p.stderr


def test_refuses_home_wide_allowlist(tmp_path):
    out = _start_fails(tmp_path, [str(Path.home())])
    assert "Security checks failed" in out


def test_refuses_no_auth_above_ping(tmp_path):
    out = _start_fails(tmp_path, [str(tmp_path / "docs")], "--tier", "read", "--no-auth")
    assert "--no-auth is only allowed" in out


def test_refuses_without_token(tmp_path):
    state = make_state(tmp_path, [str(tmp_path / "docs")], "read", token=False)
    p = subprocess.run([sys.executable, "-m", "localbridge", "serve", "--http", "--port", str(free_port())],
                       env={**os.environ, "LOCALBRIDGE_HOME": str(state)}, capture_output=True, text=True, timeout=60)
    assert p.returncode != 0


def test_refuses_world_readable_token(tmp_path):
    state = make_state(tmp_path, [str(tmp_path / "docs")], "read")
    os.chmod(state / "http_token", 0o644)
    p = subprocess.run([sys.executable, "-m", "localbridge", "serve", "--http", "--port", str(free_port())],
                       env={**os.environ, "LOCALBRIDGE_HOME": str(state)}, capture_output=True, text=True, timeout=60)
    assert p.returncode != 0 and "token file private" in p.stdout


DISABLED = ["git_add", "git_commit", "git_branch", "compile_latex", "run_python_script"]
EXPECTED = (READ_TOOLS - {"list_calendars", "get_events", "list_reminder_lists", "get_reminders"}) | {
    "write_file", "create_folder", "move_file", "copy_file", "trash_file",
}


def test_write_tools_http(tmp_path):
    state = make_state(tmp_path, [str(tmp_path / "docs")], "write", projects={}, disabled_tools=DISABLED,
                       allow_calendar=False, allow_reminders=False)
    srv = Server(state)
    try:
        names, res = asyncio.run(list_and_call(srv.url, {"X-LocalBridge-Token": srv.token}, ("git_add", {})))
        assert names == EXPECTED and res.isError
        listing = subprocess.check_output([sys.executable, "-m", "localbridge", "tools", "--http"],
                                          env={**os.environ, "LOCALBRIDGE_HOME": str(state)}, text=True)
        assert set(listing.splitlines()[1:]) == {"  " + name for name in EXPECTED}
    finally:
        srv.stop()


def test_doctor_typo(tmp_path):
    state = make_state(tmp_path, [str(tmp_path / "docs")], "write", disabled_tools=["git_ad"])
    result = subprocess.run([sys.executable, "-m", "localbridge", "doctor"],
                            env={**os.environ, "LOCALBRIDGE_HOME": str(state)}, capture_output=True, text=True)
    assert result.returncode == 1 and "(git_ad)" in result.stdout and "Effective HTTP tools" in result.stdout


def test_registration_and_annotations(monkeypatch):
    from localbridge.config import config
    from localbridge.server import build_server

    monkeypatch.setattr(config, "transport", "stdio")
    monkeypatch.setattr(config, "active_roots", [])
    server = build_server("exec", "http")
    destructive = {t.name for t in asyncio.run(server.list_tools()) if t.annotations.destructiveHint}
    assert destructive == {"write_file", "move_file", "copy_file", "trash_file", "delete_event",
                           "delete_reminder", "update_event"}
    monkeypatch.setattr(config, "disabled_tools", DISABLED)
    monkeypatch.setattr(config, "allow_calendar", False)
    monkeypatch.setattr(config, "allow_reminders", False)
    server = build_server("exec", "http")
    assert {t.name for t in asyncio.run(server.list_tools())} == EXPECTED
    with pytest.raises(Exception, match="Unknown tool"):
        asyncio.run(server.call_tool("git_add", {}))


def test_home_allowed_only_with_explicit_opt_in(tmp_path):
    state = make_state(tmp_path, [str(Path.home())], "write")
    env = {**os.environ, "LOCALBRIDGE_HOME": str(state)}
    p = subprocess.run([sys.executable, "-m", "localbridge", "doctor", "--tier", "write"], env=env, capture_output=True, text=True)
    assert p.returncode != 0 and "allow_home" in p.stdout
    cfg = json.loads((state / "config.json").read_text())
    cfg["http"]["allow_home"] = True
    (state / "config.json").write_text(json.dumps(cfg))
    p = subprocess.run([sys.executable, "-m", "localbridge", "doctor", "--tier", "write"], env=env, capture_output=True, text=True)
    assert p.returncode == 0, p.stdout


def test_root_never_allowed_even_with_opt_in(tmp_path):
    state = make_state(tmp_path, ["/"], "write")
    cfg = json.loads((state / "config.json").read_text())
    cfg["http"]["allow_home"] = True
    (state / "config.json").write_text(json.dumps(cfg))
    p = subprocess.run([sys.executable, "-m", "localbridge", "doctor", "--tier", "write"],
                       env={**os.environ, "LOCALBRIDGE_HOME": str(state)}, capture_output=True, text=True)
    assert p.returncode != 0


def test_localbridge_cannot_be_a_project(tmp_path):
    state = make_state(tmp_path, [str(tmp_path / "docs")], "exec")
    cfg = json.loads((state / "config.json").read_text())
    cfg["projects"] = {"self": str(ROOT)}
    (state / "config.json").write_text(json.dumps(cfg))
    p = subprocess.run([sys.executable, "-m", "localbridge", "doctor", "--tier", "exec"],
                       env={**os.environ, "LOCALBRIDGE_HOME": str(state)}, capture_output=True, text=True, timeout=60)
    assert p.returncode != 0 and "is not LocalBridge itself" in p.stdout
