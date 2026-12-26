"""Sandboxed Python execution and LaTeX compilation."""

import asyncio
import textwrap
from pathlib import Path

import pytest

from localbridge.security import tool_path
from localbridge.tools import build


def run(proj: Path, code: str, **kw) -> dict:
    (proj / "s.py").write_text(textwrap.dedent(code))
    return asyncio.run(build.run_python_script("proj", "s.py", **kw))


def test_runs_script_with_args(sandbox):
    _, proj = sandbox
    res = run(proj, "import sys, json; print(json.dumps(sys.argv[1:])); open('out.txt','w').write('ok')", args=["a", "b c"])
    assert res["exit_code"] == 0, res
    assert res["stdout"].strip() == '["a", "b c"]'
    assert (proj / "out.txt").read_text() == "ok"


def test_cannot_read_home_secrets(sandbox, home_secret):
    _, proj = sandbox
    res = run(proj, f"print(open({str(home_secret)!r}).read())")
    assert res["exit_code"] != 0 and "TOP-SECRET" not in res["stdout"]
    assert "PermissionError" in res["stderr"] or "Operation not permitted" in res["stderr"]


def test_cannot_read_token(sandbox):
    from localbridge.security import create_token

    _, proj = sandbox
    token_path = create_token()
    res = run(proj, f"print(open({str(token_path)!r}).read())")
    assert res["exit_code"] != 0 and token_path.read_text() not in res["stdout"]


def test_cannot_write_outside_project(sandbox):
    _, proj = sandbox
    target = Path("/Users/Shared/.lb_sandbox_test")
    res = run(proj, f"open({str(target)!r}, 'w').write('x')")
    assert res["exit_code"] != 0 and not target.exists()


@pytest.mark.parametrize("rel", [".git/hooks/post-commit", ".venv/evil.pth"])
def test_cannot_write_protected_project_dirs(sandbox, rel):
    _, proj = sandbox
    (proj / rel).parent.mkdir(parents=True, exist_ok=True)
    res = run(proj, f"open({rel!r}, 'w').write('x')")
    assert res["exit_code"] != 0 and not (proj / rel).exists()


def test_no_network(sandbox):
    _, proj = sandbox
    res = run(proj, "import socket; socket.create_connection(('1.1.1.1', 443), timeout=3)")
    assert res["exit_code"] != 0


def test_no_subprocess_or_shell(sandbox):
    _, proj = sandbox
    res = run(proj, "import subprocess; subprocess.run(['/bin/sh', '-c', 'echo pwned'])")
    assert res["exit_code"] != 0 and "pwned" not in res["stdout"]
    res = run(proj, "import os; os.system('echo pwned')")
    assert "pwned" not in res["stdout"]


def test_cannot_launch_apps(sandbox):
    _, proj = sandbox
    (proj / "doc.txt").write_text("harmless")
    res = run(proj, """
        from AppKit import NSWorkspace
        from Foundation import NSURL
        import os
        ok = NSWorkspace.sharedWorkspace().openURL_(NSURL.fileURLWithPath_(os.path.abspath('doc.txt')))
        print('OPENED' if ok else 'BLOCKED')
    """)
    assert "OPENED" not in res["stdout"], res


def test_timeout_kills(sandbox):
    _, proj = sandbox
    res = run(proj, "import time; time.sleep(30)", timeout=2)
    assert res["timed_out"] and res["duration_s"] < 10


def test_script_must_be_in_project(sandbox):
    _, proj = sandbox
    with pytest.raises(PermissionError):
        asyncio.run(build.run_python_script("proj", "../../../etc/hosts"))
    (proj / "notpy.txt").write_text("print(1)")
    with pytest.raises(ValueError):
        asyncio.run(build.run_python_script("proj", "notpy.txt"))


# --------------------------------------------------------------------------- LaTeX

needs_tectonic = pytest.mark.skipif(tool_path("tectonic") is None, reason="tectonic not installed")


@needs_tectonic
def test_latex_compiles(sandbox):
    _, proj = sandbox
    (proj / "doc.tex").write_text(r"\documentclass{article}\begin{document}Hello LocalBridge\end{document}")
    res = asyncio.run(build.compile_latex("proj", "doc.tex"))
    assert res["success"], res
    assert Path(res["pdf"]).read_bytes().startswith(b"%PDF")


@needs_tectonic
def test_latex_cannot_read_home_secret(sandbox, home_secret):
    _, proj = sandbox
    (proj / "leak.tex").write_text(
        r"\documentclass{article}\begin{document}\input{" + str(home_secret) + r"}\end{document}")
    res = asyncio.run(build.compile_latex("proj", "leak.tex"))
    assert not res["success"]
    pdf = proj / "leak.pdf"
    assert not pdf.exists() or b"TOP-SECRET" not in pdf.read_bytes()


@needs_tectonic
def test_latex_no_shell_escape(sandbox, tmp_path):
    _, proj = sandbox
    marker = tmp_path / "shell_ran"
    (proj / "esc.tex").write_text(
        r"\documentclass{article}\begin{document}\immediate\write18{touch " + str(marker) + r"}x\end{document}")
    asyncio.run(build.compile_latex("proj", "esc.tex"))
    assert not marker.exists()
