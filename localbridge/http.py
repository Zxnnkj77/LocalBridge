"""HTTP transport: localhost-only binding, token authentication, and pre-flight security checks."""

from __future__ import annotations

import json
import os
import subprocess
import tempfile
from pathlib import Path

from .config import CONFIG_PATH, STATE_DIR, TIERS, TOKEN_PATH, config
from .registry import TOOLS
from .security import file_mode, load_token, python_exe, resolve, run_sandboxed, sandbox_profile, token_matches

HOST = "127.0.0.1"
TOKEN_HEADER = b"x-localbridge-token"


class AuthMiddleware:
    """Pure ASGI middleware. Rejects any HTTP request that lacks the LocalBridge token, and any request
    carrying a browser Origin (the tunnel and MCP clients don't send one; a web page attacking localhost does)."""

    def __init__(self, app, token: str | None):
        self.app = app
        self.token = token

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = dict(scope.get("headers") or [])
        path = scope.get("path", "")

        if b"origin" in headers:
            return await self._reject(send, 403, "Browser origins are not allowed.")
        if path.startswith("/.well-known/"):
            # No OAuth: answer discovery probes with 404 so clients fall back to the static header.
            return await self._reject(send, 404, "Not found.")
        if self.token is not None:
            presented = headers.get(TOKEN_HEADER, b"").decode(errors="replace")
            auth = headers.get(b"authorization", b"").decode(errors="replace")
            if not presented and auth.lower().startswith("bearer "):
                presented = auth[7:]
            if not token_matches(presented, self.token):
                return await self._reject(send, 401, "Missing or invalid LocalBridge token.")
        return await self.app(scope, receive, send)

    @staticmethod
    async def _reject(send, status: int, message: str):
        body = json.dumps({"error": message}).encode()
        await send({"type": "http.response.start", "status": status,
                    "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})


# --------------------------------------------------------------------------- pre-flight checks

def security_checks(tier: str) -> list[tuple[str, bool, str]]:
    """Checks that must all pass before tools above 'ping' are served over HTTP."""
    results: list[tuple[str, bool, str]] = []

    def add(name: str, ok: bool, detail: str = ""):
        results.append((name, ok, detail))

    unknown = set(config.disabled_tools) - {spec.fn.__name__ for spec in TOOLS}
    add("disabled_tools names valid", not unknown, ", ".join(sorted(unknown)))
    home = Path.home().resolve()
    token = load_token()
    add("token exists", token is not None, str(TOKEN_PATH) if token else "run: localbridge token")
    if token:
        add("token strong (>= 32 chars)", len(token) >= 32)
        add("token file private (0600)", file_mode(TOKEN_PATH) == 0o600, oct(file_mode(TOKEN_PATH)))
    add("state folder private (0700)", STATE_DIR.exists() and file_mode(STATE_DIR) == 0o700, str(STATE_DIR))
    if CONFIG_PATH.exists():
        add("config not writable by others", file_mode(CONFIG_PATH) & 0o022 == 0, oct(file_mode(CONFIG_PATH)))
    add("binds to localhost only", HOST == "127.0.0.1")

    roots = config.http_allowed_roots
    add("http allowlist not empty", bool(roots))
    for r in roots:
        if r == home and config.http_allow_home:
            add(f"allowlist entry: {r}", True, "whole home folder, explicitly enabled (http.allow_home); hidden and Library paths stay read-only")
            continue
        too_broad = r == Path("/") or r == home or r in home.parents
        add(f"allowlist entry narrow: {r}", not too_broad,
            ("the whole home folder needs \"allow_home\": true under http; above home is never allowed") if too_broad else "")
        add(f"allowlist entry exists: {r}", r.exists())
    from .security import SOURCE_ROOT

    for name, p in config.projects.items():
        add(f"project '{name}' is not LocalBridge itself", not (p == SOURCE_ROOT or SOURCE_ROOT in p.parents or p in SOURCE_ROOT.parents), str(p))
        add(f"project '{name}' exists and is narrow", p.exists() and p != home and p not in home.parents, str(p))

    config.activate("http")
    probes = [home / ".ssh/id_rsa", home / ".aws/credentials", TOKEN_PATH, home / ".zsh_history"]
    for probe in probes:
        try:
            resolve(str(probe), must_exist=False)
            add(f"blocks {probe}", False, "was allowed")
        except PermissionError:
            add(f"blocks {probe}", True)

    if TIERS.index(tier) >= TIERS.index("exec"):
        add("sandbox escape probes", *_sandbox_probe())
    return results


def _sandbox_probe() -> tuple[bool, str]:
    """Run Python in the same sandbox used for scripts and verify it cannot read secrets, write outside,
    use the network, or start programs."""
    with tempfile.TemporaryDirectory(prefix="localbridge-probe-") as tmp:
        tmp_p = Path(tmp).resolve()
        script = tmp_p / "probe.py"
        script.write_text(
            "import socket, subprocess, sys\n"
            "bad = []\n"
            f"for p in [{str(TOKEN_PATH)!r}, {str(Path.home() / '.zsh_history')!r}]:\n"
            "    try: open(p,'rb').read(1); bad.append('read '+p)\n"
            "    except OSError: pass\n"
            "try: open('/Users/Shared/.localbridge_probe','w').write('x'); bad.append('write outside')\n"
            "except OSError: pass\n"
            "try: socket.create_connection(('1.1.1.1',443),timeout=3); bad.append('network')\n"
            "except OSError: pass\n"
            "try: subprocess.run(['/bin/echo','x'],capture_output=True); bad.append('exec')\n"
            "except OSError: pass\n"
            "print('|'.join(bad) or 'OK')\n"
        )
        exe = python_exe()
        prefix = Path(subprocess.run([str(exe), "-c", "import sys;print(sys.base_prefix)"], capture_output=True, text=True).stdout.strip())
        profile = sandbox_profile(read_dirs=[tmp_p, prefix.resolve()], write_dirs=[tmp_p], no_write_dirs=[], exec_paths=[exe], network=False)
        res = run_sandboxed([str(exe), "-E", "-s", str(script)], profile, cwd=tmp_p,
                            env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_p)}, timeout=30)
    out = res["stdout"].strip()
    if os.path.exists("/Users/Shared/.localbridge_probe"):
        os.remove("/Users/Shared/.localbridge_probe")
    return out == "OK", out or res["stderr"][-300:]


def print_checks(results) -> bool:
    ok = True
    for name, passed, detail in results:
        ok &= passed
        print(f"  {'✓' if passed else '✗'} {name}" + (f"  ({detail})" if detail else ""))
    return ok


def run_http(mcp, tier: str, port: int, no_auth_ping: bool = False) -> None:
    import uvicorn

    token = load_token()
    if tier != "ping":
        print(f"Running security checks for tier '{tier}'…")
        if not print_checks(security_checks(tier)):
            raise SystemExit("Security checks failed; refusing to serve sensitive tools over HTTP. "
                             "Fix the items marked ✗ (see `localbridge doctor`) or run with --tier ping.")
    if token is None and not (tier == "ping" and no_auth_ping):
        raise SystemExit("No HTTP token. Run `localbridge token` first (or use --tier ping --no-auth for the ping-only demo).")
    app = AuthMiddleware(mcp.streamable_http_app(), None if (tier == "ping" and no_auth_ping) else token)
    print(f"LocalBridge HTTP on http://{HOST}:{port}/mcp  tier={tier}  auth={'off' if no_auth_ping and tier == 'ping' else 'token'}")
    uvicorn.run(app, host=HOST, port=port, log_level="warning")
