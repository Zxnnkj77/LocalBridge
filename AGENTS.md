# LocalBridge: notes for coding agents

LocalBridge is a free, open-source MCP server that gives AI assistants access to a Mac: files, Calendar,
Reminders, Git, LaTeX and sandboxed Python. ChatGPT reaches it through OpenAI's Secure MCP Tunnel over HTTP;
Claude Desktop and Claude Code use stdio. Read README.md first.

## Layout
- `localbridge/server.py`: CLI (`serve`, `doctor`, `tools`, `token`, `init`, `permissions`) and server build.
- `localbridge/registry.py`: `@tool(tier, annotations, local_only=False)`. Tiers: ping < read < write < exec.
- `localbridge/security.py`: `resolve()` path sandbox, `project_path()`, `confirm()`, `sandbox_profile()` / `run_sandboxed()`, audit log.
- `localbridge/http.py`: token middleware, pre-flight `security_checks()`, `run_http()`.
- `localbridge/config.py`: config at `$LOCALBRIDGE_HOME/config.json` (default `~/.localbridge`).
- `localbridge/tools/*.py`: tools. Each module registers on import; add new modules to `load_tool_modules()` in server.py.
- `tests/`: pytest. `conftest.py` isolates state via LOCALBRIDGE_HOME; the `sandbox` and `git_project` fixtures give temp roots.

## Security invariants (never break these)
1. Every filesystem path from a tool argument goes through `security.resolve()` (pass `write=True` for writes)
   or `security.project_path()`. Never `open()` or `Path()` a raw argument.
2. Destructive or irreversible actions call `security.confirm()` and return its preview when it returns a dict.
3. New tools pick the lowest correct tier and correct annotations (READ_ONLY / WRITE / DESTRUCTIVE).
   Anything that launches apps or opens URLs is `local_only=True`. The one approved exception is
   `tools/web.py` (owner's decision, 2026-12): a separate Playwright profile, site allowlist, local-network
   block, no AI-supplied JavaScript, no password typing, upload-folder only, a Mac dialog on every form
   submission and a daily cap. Keep all of those if you change it. The only clicks that skip the dialog are
   draft saves on `web.draft_save_sites` (and plain Save / Save changes on any allowed site with
   `web.save_on_all_sites`), file-attachment actions (`attachment_allowed`: a file named on the button or right next
   to it, nothing about the application/account/profile/referrals/recommendations/submitting/payment) with
   `web.attachment_actions`, and eligibility attestations on `web.auto_certify_eligibility_sites`, all only when they
   pass every check in `classify_click`; uncertain means "final". Clicks are real pointer clicks (`_click_element`):
   never `force=True` and never a synthetic event past an element that covers the target; custom-dropdown options
   that read like actions are left to `web_click`. Also keep: CAPTCHAs are user-only
   (CAPTCHA frames excluded from `_frames`, `_no_captcha` on fill/click), no remote-debugging port (Playwright's
   pipe only), the tab-group extension limited to `tabs` + `tabGroups` with no content scripts or host access,
   `submitted` true only for a confirmed submission, and draft backups that skip `sensitive_field` values,
   restore only into empty fields and stay 0600 under `$LOCALBRIDGE_HOME/web/drafts`.
   `web_request_site` is the only tool that writes config.json: it appends one validated domain to
   `web.allowed_sites` after a forced Mac dialog (or, only with `web.auto_allow_platforms`, for an employer subdomain
   of `JOB_PLATFORMS`), refuses local addresses and `SHARED_HOSTS`, and is rate-limited. Never let an AI or agent
   approve these requests.
4. No unrestricted shell. Any subprocess uses a fixed argv (never `shell=True`) built from validated input, with
   arguments that can't start with `-`. Running user-supplied code is only allowed via `run_sandboxed()`.
5. Never weaken: HTTP binding to 127.0.0.1, the token middleware, Origin/Host checks, `DEFAULT_DENIED` /
   `DENIED_NAMES`, or the doctor checks. Don't log secrets or file contents.
6. Never read, print or commit `~/.localbridge*/http_token`, Keychain items, or API keys.

## Conventions
- Python 3.11, `from __future__ import annotations`, type hints. Tool docstrings are what the model sees:
  say what the tool does, the argument formats (ISO dates, `~` paths), and limits.
- Return small JSON-able dicts. Cap large outputs. Raise `ValueError` / `PermissionError` with a helpful message.
- macOS APIs: prefer PyObjC frameworks (EventKit-style) over AppleScript when they exist; use AppleScript via
  `osascript` only with fixed scripts and arguments passed as `argv`, never string-interpolated.

## Verify before you finish
```bash
.venv/bin/python -m pytest -q                       # must be fully green
.venv/bin/localbridge tools --http --tier read      # check tier placement of new tools
LOCALBRIDGE_HOME=/tmp/lb-doctor-check .venv/bin/localbridge doctor --tier read   # in a throwaway state dir
```
Add tests for every new tool: functionality plus at least one security test (path escape, tier placement,
confirmation, or injection). Don't touch the running servers (ports 18765/18766) or files in `~/.localbridge*`.
End with a short summary: files changed, new tools with tiers, test results, anything left undone.
