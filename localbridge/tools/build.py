"""Sandboxed LaTeX compilation and Python script execution inside configured projects.

Both run under macOS Seatbelt (sandbox-exec): no reads in the home folder outside the project and the
toolchain, writes only inside the project (never .git or virtualenvs) and a private temp folder,
no launching apps, no other executables, and (for Python, by default) no network.
"""

from __future__ import annotations

import asyncio
import os
import re
import sys
import tempfile
from pathlib import Path

from ..config import config
from ..registry import WRITE, tool
from ..security import project_path, python_exe, run_sandboxed, sandbox_profile, tool_path

PROTECTED = (".git", ".venv", "venv", ".localbridge")


def _no_write(root: Path) -> list[Path]:
    return [root / d for d in PROTECTED]


# --------------------------------------------------------------------------- LaTeX

def _latex(project: str, tex_file: str, timeout: int) -> dict:
    root, tex = project_path(project, tex_file)
    if tex.suffix.lower() != ".tex" or not tex.is_file():
        raise ValueError("tex_file must be an existing .tex file in the project.")
    tectonic = tool_path("tectonic")
    if tectonic is None:
        raise RuntimeError("tectonic is not installed (brew install tectonic).")
    cache = Path.home() / "Library/Caches/Tectonic"
    cache.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="localbridge-tex-") as tmp:
        tmp = Path(tmp).resolve()
        profile = sandbox_profile(
            read_dirs=[root, cache.resolve()],
            write_dirs=[tex.parent, cache.resolve(), tmp],
            no_write_dirs=_no_write(root),
            exec_paths=[tectonic],
            network=config.latex_allow_network,
        )
        env = {"PATH": "/usr/bin:/bin", "HOME": str(Path.home()), "TMPDIR": str(tmp), "LANG": "en_US.UTF-8"}
        # Shell escape (\write18) is off unless -Z shell-escape is given; we never pass it.
        res = run_sandboxed([str(tectonic), "-X", "compile", "--keep-logs", "--outdir", str(tex.parent), tex.name],
                            profile, cwd=tex.parent, env=env, timeout=timeout)
    pdf = tex.with_suffix(".pdf")
    errors = [l for l in (res["stderr"] + res["stdout"]).splitlines() if l.startswith(("error", "!")) or ": error" in l]
    return {
        "success": res["exit_code"] == 0 and pdf.exists(),
        "pdf": str(pdf) if pdf.exists() else None,
        "errors": errors[:40],
        "timed_out": res["timed_out"],
        "duration_s": res["duration_s"],
        "log_tail": "\n".join((res["stderr"] or res["stdout"]).splitlines()[-40:]),
    }


@tool("write", WRITE)
async def compile_latex(project: str, tex_file: str, timeout: int = 120) -> dict:
    """Compile a .tex file in a configured project to PDF with Tectonic, in a sandbox (no shell escape,
    no access outside the project). Returns the PDF path and any errors."""
    return await asyncio.to_thread(_latex, project, tex_file, max(10, min(timeout, 300)))


# --------------------------------------------------------------------------- Python

def _python(project: str, script: str, args: list[str], timeout: int) -> dict:
    root, path = project_path(project, script)
    if path.suffix != ".py" or not path.is_file():
        raise ValueError("script must be an existing .py file in the project.")
    if any(part in PROTECTED for part in path.relative_to(root).parts):
        raise PermissionError("Scripts inside .git or virtualenv folders can't be run.")
    for a in args:
        if "\x00" in a:
            raise ValueError("Invalid argument.")

    venv_python = root / ".venv/bin/python"
    if venv_python.exists():
        interp = venv_python
        prefixes = {root / ".venv"}
    else:
        interp = Path(sys.executable)
        prefixes = {Path(sys.prefix)}
    real = Path(os.path.realpath(interp))
    import subprocess

    base = subprocess.run([str(interp), "-c", "import sys;print(sys.base_prefix)"], capture_output=True, text=True,
                          timeout=10).stdout.strip()
    prefixes |= {Path(base).resolve(), real.parent.parent}

    with tempfile.TemporaryDirectory(prefix="localbridge-py-") as tmp:
        tmp = Path(tmp).resolve()
        profile = sandbox_profile(
            read_dirs=[root, tmp, *[p.resolve() for p in prefixes]],
            write_dirs=[root, tmp],
            no_write_dirs=_no_write(root),
            exec_paths=[interp.absolute(), real],
            network=config.python_allow_network,
        )
        env = {"PATH": "/usr/bin:/bin", "HOME": str(tmp), "TMPDIR": str(tmp), "LANG": "en_US.UTF-8",
               "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUNBUFFERED": "1", "MPLBACKEND": "Agg"}
        # -E ignores PYTHON* env vars, -s skips user site-packages.
        res = run_sandboxed([str(interp.absolute()), "-E", "-s", str(path), *args], profile, cwd=path.parent, env=env, timeout=timeout)
    res.update(project=project, script=str(path.relative_to(root)), interpreter=str(interp),
               network=config.python_allow_network)
    return res


@tool("exec", WRITE)
async def run_python_script(project: str, script: str, args: list[str] | None = None, timeout: int | None = None) -> dict:
    """Run a .py file from a configured project in a sandbox: it can read and write only inside the
    project (not .git or virtualenvs), has no network access, cannot start other programs or apps,
    and is killed after the timeout (default 60 s, max 300 s). Uses the project's .venv if present.
    Returns exit code, stdout and stderr."""
    t = max(1, min(timeout or config.python_timeout, 300))
    return await asyncio.to_thread(_python, project, script, list(args or []), t)
