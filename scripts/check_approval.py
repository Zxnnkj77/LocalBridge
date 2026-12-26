"""Interactive live check of the approval dialog against the running HTTP server.

Usage: LOCALBRIDGE_HOME=<state dir of the running server> .venv/bin/python scripts/check_approval.py
Creates approval-check/ inside the first http.allowed_roots folder, asks you to click Deny then Allow, and cleans up.
"""

import asyncio
import secrets
from pathlib import Path

from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

from localbridge.config import config
from localbridge.security import load_token

ROOT = config.http_allowed_roots[0]
FOLDER = ROOT / "approval-check"
FILE = FOLDER / "keep-me.txt"
OUTSIDE = Path.home() / f"lb-denied-{secrets.token_hex(6)}.txt"


def step(msg: str) -> None:
    input(f"\n>>> {msg}\n    Press Enter, then watch for the LocalBridge dialog… ")


async def main() -> None:
    url = f"http://127.0.0.1:{config.http_port}/mcp"
    async with streamablehttp_client(url, timeout=90, headers={"X-LocalBridge-Token": load_token()}) as (r, w, _):
        async with ClientSession(r, w) as s:
            await s.initialize()

            async def call(name, **args):
                res = await s.call_tool(name, args)
                return res.isError, res.content[0].text

            FOLDER.mkdir(exist_ok=False)
            results = {}
            try:
                err, _ = await call("write_file", path=str(FILE), content="approval check")
                assert not err and FILE.exists()

                step("Click DENY in the next dialog.")
                err, text = await call("trash_file", path=str(FILE))
                results["deny blocks trash"] = err and "denied" in text and FILE.exists()

                step("Click ALLOW in the next dialog.")
                err, text = await call("trash_file", path=str(FILE))
                results["allow trashes"] = (not err) and not FILE.exists()

                err, text = await call("write_file", path=str(OUTSIDE), content="x")
                results["write outside folder denied"] = err and "outside the allowed folders" in text and not OUTSIDE.exists()

                names = {t.name for t in (await s.list_tools()).tools}
                results["git writes / python / latex hidden"] = not names & {
                    "git_add", "git_commit", "git_branch", "compile_latex", "run_python_script"}
            finally:
                FILE.unlink(missing_ok=True)
                FOLDER.rmdir()

    print()
    for k, ok in results.items():
        print(f"  {'✓' if ok else '✗'} {k}")
    print("\nAll passed." if all(results.values()) else "\nSome checks failed.")
    if not results.get("deny blocks trash"):
        print("(If you clicked Allow on the Deny step, just run this again.)")


asyncio.run(main())
