# LocalBridge

A free, open-source [MCP](https://modelcontextprotocol.io) server that gives AI assistants controlled access to
your Mac: **files, Calendar, Reminders, Notes, Messages, Mail, Music, Git, LaTeX, sandboxed Python and a
job-application browser**. It runs locally. ChatGPT reaches it through OpenAI's Secure MCP Tunnel; Claude Desktop,
Claude Code and Cursor use stdio.

> **Status: early (0.1).** macOS only. Developed and tested on macOS 26 with Python 3.11. Read
> [Security limitations](#security-limitations) before exposing it to a cloud AI.

## Features

| Area | What the AI can do | Default |
|---|---|---|
| Files | List, read (text, code, PDF, Word, RTF, Pages, HTML, images), Spotlight search, write, move, copy, trash | on, inside allowed folders |
| Calendar, Reminders | Read, create, update, delete (EventKit) | on |
| Git | status, diff, log, add, commit, branch in configured projects (no push/pull) | on, projects only |
| LaTeX, Python | Compile with Tectonic; run Python scripts, both under `sandbox-exec` | on (`write` / `exec` tier) |
| Notes | List folders, search, read, create, append (AppleScript) | **off** |
| Messages | List chats, read, search; sending is a separate switch | **off** |
| Mail | List mailboxes, search, read; sending is a separate switch | **off** |
| Music | Now playing, playlists, search, playback control | **off** |
| Web | Fill job applications in LocalBridge's own browser window, with approval for every submission | **off** |

## Tools and tiers

Every tool has a tier. A server only registers tools at or below its tier, so a client cannot see or call
anything above it. App tools also need their switch (see [Configuration](#configuration)).

| Tier | Tools |
|---|---|
| `ping` | `ping` |
| `read` | `get_current_context`, `list_directory`, `read_file`, `search_files`, `recent_files`, `get_file_info`, `list_calendars`, `get_events`, `list_reminder_lists`, `get_reminders`, `list_projects`, `git_status`, `git_diff`, `git_log`; with switches: `list_note_folders`, `search_notes`, `read_note`, `list_chats`, `read_chat`, `search_messages`, `list_mailboxes`, `search_mail`, `read_email`, `now_playing`, `list_playlists`, `search_library`, `web_read`, `web_screenshot`, `web_tabs`, `web_check_submission`, `web_sessions`, `list_applications` |
| `write` | `write_file`, `create_folder`, `move_file`, `copy_file`, `trash_file`, `create_event`, `update_event`, `delete_event`, `create_reminder`, `update_reminder`, `delete_reminder`, `git_add`, `git_commit`, `git_branch`, `compile_latex`; with switches: `create_note`, `append_to_note`, `send_message`, `send_email`, `music_control`, `play`, `web_open`, `web_fill`, `web_upload`, `web_click`, `web_show`, `web_close`, `web_group`, `web_resize`, `web_zoom`, `web_scroll`, `web_reopen`, `web_restore`, `web_request_site` |
| `exec` | `run_python_script` |
| local only | `open_file` (never exposed over HTTP) |

`localbridge tools --http --tier read` prints exactly what a configuration exposes.

## Install

Requires macOS 14+ and Python 3.10+. Optional: `brew install tectonic` for LaTeX.

```bash
git clone https://github.com/Zxnnkj77/LocalBridge.git ~/LocalBridge
cd ~/LocalBridge
python3 -m venv .venv && .venv/bin/pip install -e .
.venv/bin/localbridge init          # creates ~/.localbridge/config.json and a private HTTP token
.venv/bin/localbridge permissions   # asks macOS for Calendar and Reminders access
.venv/bin/localbridge doctor        # security checks for the configured HTTP tier
```

For the web tools: `.venv/bin/pip install -e '.[web]' && .venv/bin/python -m playwright install chromium`.

State (config, token, audit log, browser profiles) lives in `~/.localbridge`. Set `LOCALBRIDGE_HOME` to use
another folder, e.g. one per client.

## Configuration

`~/.localbridge/config.json` (every key is optional):

```json
{
  "allowed_roots": ["~"],
  "http": { "tier": "read", "port": 18765, "allowed_roots": ["~/Documents", "~/Desktop", "~/Downloads"] },
  "projects": { "my-paper": "~/Documents/my-paper" },
  "disabled_tools": [],
  "approval": { "mode": "dialog", "timeout_seconds": 60 },
  "python": { "timeout": 60, "allow_network": false },
  "latex": { "allow_network": true }
}
```

App tools that touch personal data are **off by default**. Turn on only the ones you want, then restart the
server and refresh the tool list in your AI client:

```jsonc
{
  "allow_notes": true,           // Notes read + write tools
  "allow_messages": true,        // read Messages (needs Full Disk Access)
  "allow_messages_send": false,  // send_message: approval dialog, max 5 per 10 minutes
  "allow_mail": true,            // read Mail (needs Full Disk Access)
  "allow_mail_send": false,      // send_email: approval dialog, max 5 per 10 minutes
  "allow_music": false,
  "allow_web": true,             // job-application browser (see below)
  "web": {
    "allowed_sites": ["greenhouse.io", "lever.co", "ashbyhq.com", "myworkdayjobs.com", "workday.com"],
    "allow_any_site": false,
    "upload_folder": "~/Documents/Job",
    "max_submits_per_day": 30,
    "draft_save_sites": [],      // sites where Save / Next buttons may save drafts without a dialog
    "max_draft_saves_per_day": 200,
    "auto_certify_eligibility_sites": [],  // sites where eligibility attestations (citizenship/age) are clicked for you
    "max_certifications_per_day": 50,
    "browser": "chromium",       // or "chrome" for your installed Google Chrome (separate profile, no native groups)
    "window_mode": "single",     // one window with a tab per application; "per_session" = a window per session
    "tab_groups": true,          // colored native tab groups (bundled Chromium)
    "draft_backup": true,        // back up answers on this Mac so a restart doesn't lose them
    "auto_restore": true,        // put backed-up answers back into empty fields when the page opens again
    "draft_backup_days": 30,
    "auto_allow_platforms": false, // web_request_site adds employer subdomains of known job platforms without a dialog
    "save_on_all_sites": true,   // plain Save / Save changes (not Next/Continue) save without a dialog on any allowed site
    "attachment_actions": true   // Remove / Replace / Add a resume or file attachment without a dialog
  },
  "messages": { "redact_codes": true }  // hide one-time codes and sign-in links in Messages and Mail
}
```

(JSON itself doesn't allow comments; they're explanations only.)

### macOS permissions

macOS grants these to the app that starts the server (usually your terminal), and only to processes started
after you grant them, so restart the server afterwards.

| Feature | Permission (System Settings → Privacy & Security) |
|---|---|
| Calendar, Reminders | Calendars, Reminders (`localbridge permissions` asks) |
| Messages, Mail | Full Disk Access (they read `~/Library/Messages/chat.db` and `~/Library/Mail` read-only) |
| Names in Messages | Contacts (optional; otherwise you see phone numbers) |
| Notes, Music, sending Messages/Mail | Automation for that app (macOS asks on first use) |

### Web tools (job applications)

LocalBridge opens **its own browser window** (Playwright's bundled Chromium, or your installed Google Chrome with
`"browser": "chrome"`), never your everyday browser profile. Every application is a **tab in that one window**;
logins you make there are saved (under `$LOCALBRIDGE_HOME/web/profiles`). You sign in and handle CAPTCHAs and 2FA
yourself in the window. The AI uses:

| Tool | What it does |
|---|---|
| `web_open` | open a URL in a session's tab, a new tab (`new_tab`) or a given `tab_id`, optionally into a group |
| `web_read`, `web_screenshot` | fields with refs, page text, and `page_state` (CAPTCHA showing / cut off, confirmation) |
| `web_fill`, `web_upload`, `web_click` | fill (custom dropdowns too), attach from the upload folder (with upload status), click (approval for final steps) |
| `web_tabs`, `web_group`, `web_show`, `web_close` | list tabs, file them into groups, bring one to the front, close |
| `web_resize`, `web_zoom`, `web_scroll` | make a page (e.g. a CAPTCHA) fit: window size or maximize, page zoom 0.3–2, scrolling |
| `web_check_submission`, `list_applications` | what happened to approved submissions |
| `web_reopen`, `web_restore` | bring tabs and backed-up answers back after a restart |
| `web_request_site` | ask you to allow a new site: automatic checks, then one click in a Mac dialog |
| `web_sessions` | session labels, upload folder, browser, recently blocked requests |

Every web tool takes an optional `tab_id`; without it, a `session`'s most recently used tab is used, so older
prompts that only pass `session` keep working.

- **Tab groups:** Ready for Review (green), Action Required (yellow), In Progress (blue), Shortlist (purple) and
  Submitted (gray). In the bundled Chromium they're real colored tab groups, created by a tiny built-in extension
  that can only manage tabs (permissions `tabs` and `tabGroups`, no access to page content). Google Chrome no longer
  loads extensions from the command line, so there LocalBridge keeps the groups itself and `web_tabs` shows them.
  A confirmed submission moves its tab to Submitted; one blocked by a CAPTCHA moves to Action Required.
- **The page always fits the window.** Earlier versions fixed the page at 1280×900 whatever the window size, which
  cut off CAPTCHAs on the right and bottom, and resizing or zooming didn't help. Now the page follows the window,
  and `web_resize` / `web_zoom` / `web_scroll` help when something still doesn't fit.
- **Submission status.** After an approved final click LocalBridge watches the page and reports
  `submission_status`: `confirmed` (the site confirms it), `blocked` (`blocked_by`: `captcha`, `page_errors` or
  `server`), `attempted` (sent, not yet confirmed) or `unknown`. `submitted` is true only when confirmed. After you
  complete a CAPTCHA, `web_check_submission` checks again without clicking; `list_applications` shows the latest
  status.
- **Draft recovery.** Answers on allowlisted pages (what the AI fills and what you type) and attachments from the
  upload folder are backed up to `$LOCALBRIDGE_HOME/web/drafts` (files 0600). Passwords, payment details and
  identity numbers (SSN, passport, license, bank, date of birth, one-time codes, CAPTCHA tokens, and values shaped
  like SSNs or card numbers) are never written. When a page opens again, backed-up answers go back **only into
  empty fields**; attachments too, unless the page already lists that file. `web_reopen` reopens the tabs (with their
  groups) that were open when the browser or server stopped. A confirmed submission deletes its page's backup;
  backups older than `draft_backup_days` are ignored.
- **Upgrading from one window per session:** the first time the single window opens, logins (cookies) from the
  old `web/sessions/<name>` profiles are copied into it, once each; the old folders are kept (never deleted), and
  `"window_mode": "per_session"` brings back the old behavior. Switching to Chrome copies them the same way.
- **CAPTCHAs are only ever completed by you.** CAPTCHA frames are left out of everything the AI reads, and fields or
  buttons that belong to a CAPTCHA (e.g. `h-captcha-response`, "I'm not a robot") can't be filled or clicked.
- Playwright talks to the browser over a private pipe: no remote-debugging port is opened.
- Only sites in `web.allowed_sites` (subdomains included) can be opened or read. `allow_any_site` lifts that.
- **Adding a site takes one click.** When an application needs a new site, the AI calls `web_request_site` with the
  domain and a reason. LocalBridge checks it (public address, https, where the front page redirects) and shows a Mac
  dialog with the checks, the redirects that the approval wouldn't cover, and the AI's reason marked as written by
  the AI. Allow adds it to `config.json` and it works immediately. Local addresses, whole country domains and shared
  hosting where anyone can make pages (`github.io`, `amazonaws.com`, `vercel.app`, …) are refused before any dialog;
  requests are capped at 10 an hour and logged to `web/site_requests.jsonl`. With `"auto_allow_platforms": true`,
  an employer's subdomain on a known job platform (Oracle Recruiting `*.fa.*.oraclecloud.com`, Taleo, iCIMS,
  Workable, SuccessFactors, Jobvite, `tal.net`, BambooHR, Workday, Greenhouse, Lever, Ashby, SmartRecruiters, …) is
  added without a dialog; the platforms themselves never are. Edits you make to `web.allowed_sites` by hand also take
  effect without a restart (other settings still need one).
  An AI reviewer approving another AI's request was considered and rejected: a page that can trick one AI into
  asking can trick the reviewer the same way, so the decision stays with you.
- This Mac and private/local network addresses are blocked for every request, whatever the allowlist.
- No tool runs AI-written JavaScript; password fields can't be filled; uploads only from `web.upload_folder`.
- Final or irreversible steps (submitting, sending or requesting recommendations, certify, sign, pay, delete…) first
  show a dialog on the Mac with the site and every filled field (Deny is the default). They're logged to
  `web/applications.jsonl` and capped per day.
- **Draft saves** skip the dialog only on sites you list in `web.draft_save_sites`, and only when every check passes:
  https page, a Save / Save and continue / Next / Back label, no final-step words in the button's label, id or name,
  the form posted to the same site at an address without final-step words, and a page that isn't a review, submit,
  recommendation, certification or payment page. Anything else asks you. Each save is logged to
  `web/drafts.jsonl`, capped per day, and the reply says whether it was saved (from the save request's status and
  any error message on the page). With `"save_on_all_sites": true` (the default), plain **Save / Save changes /
  Save draft** buttons (no Next or Continue) pass the same checks on any allowed site, not only listed ones.
- **File attachments** (`"attachment_actions": true`, the default): "Remove resume", a "Remove" right next to
  `resume.pdf`, "Replace file", or "Add" / "Upload" in an upload dialog skip the dialog, because the file stays in your
  upload folder and can be attached again. A bare Remove/Delete with no file named next to it, and anything that
  mentions the application, account, profile, a referral or recommendation, submitting or payment, still asks you.
  Each one is logged to `web/attachments.jsonl` (100 a day).
- **Custom dropdowns** (Workday prompts, React Select, typeahead boxes) show in `web_read` as `dropdown: "choose"`;
  `web_fill` takes the option's visible text, opens the list, clicks the option and reads back what it shows. An
  option that reads like an action (delete, submit…) and `dropdown: "menu"` action menus are only ever clicked with
  `web_click`, which classifies them like any other click.
- **Clicks are real pointer clicks.** If a cookie banner, pop-up or sticky bar covers the element, `web_click` tries
  other scroll positions and waits briefly for loading overlays, then stops and says what covers it (with that
  pop-up's button refs). It never forces a click through anything on top. Disabled buttons are reported as such.
- **Upload status.** `web_upload` watches the page for up to 10 s and reports `upload_status`: `selected` (only in
  the file field; `next` names the Add / Upload button still to click), `uploading`, `converting`, `added` (the page
  lists the file) or `failed` (with the page's error). It never claims the application is saved (`saved: false`):
  that's the site's Save button.
- **Website errors vs LocalBridge errors.** `web_open`, `web_read` and `web_click` add `site_error` (source
  `website`, the HTTP status, the page's message, failed requests) with recovery advice when the site itself failed,
  e.g. a job list that errors on page 3. Errors from LocalBridge's own browser control start with "LocalBridge".
  After a click, `page_changed` says whether anything happened (useful for "Next page"); clicks wait for the
  requests they start, so lists loaded by script are there for the next `web_read`.
- **Eligibility certifications** (e.g. "I certify that I am a U.S. citizen or permanent resident and at least 18")
  that some sites require before creating an application skip the dialog only on sites in
  `web.auto_certify_eligibility_sites`, only when the button or its dialog/form mentions eligibility, and never
  when anything around it mentions submitting, review, recommendations, signatures, payment or the accuracy of the
  application. These attest facts on your behalf: only enable it if they're true for you. Each one is logged to
  `web/certifications.jsonl` and capped per day.
- Automating some sites (e.g. LinkedIn) may break their terms; that's why they aren't in the default list.

## Connecting an AI client

### ChatGPT (Secure MCP Tunnel)

Terminal 1, the server:

```bash
cd ~/LocalBridge && .venv/bin/localbridge serve --http
```

Terminal 2, the tunnel. It injects the token from the file, so the token never reaches ChatGPT:

```bash
export CONTROL_PLANE_API_KEY=...            # your runtime key; type it, never commit it
export CONTROL_PLANE_TUNNEL_ID=tunnel_...
export MCP_SERVER_URL=http://127.0.0.1:18765/mcp
export MCP_OAUTH_DISCOVERY=disabled
export MCP_EXTRA_HEADERS="X-LocalBridge-Token: file:$HOME/.localbridge/http_token"
tunnel-client run --log.level=info
```

`scripts/start-tunnel.sh` does the same in the background and keeps the runtime key in the macOS Keychain.
To expose less, run `localbridge serve --http --tier read`. `--no-auth` is only allowed with `--tier ping`.

### Claude Desktop / Claude Code (stdio)

```bash
claude mcp add localbridge -- ~/LocalBridge/.venv/bin/python -m localbridge
```

## Security model

- **HTTP binds to 127.0.0.1 only.** Every request needs the token from `~/.localbridge/http_token`, sent as
  `X-LocalBridge-Token` or `Authorization: Bearer`. The token file is private (0600). Requests with a browser
  `Origin` or a foreign `Host` are rejected, which blocks DNS rebinding and malicious web pages.
- **Pre-flight checks.** Tiers above `ping` won't start over HTTP unless `localbridge doctor` passes: the token
  exists, is strong and private; the folder allowlist is narrow (your whole home folder only with
  `"http": {"allow_home": true}`, and then hidden and Library paths stay read-only); LocalBridge's own source isn't
  a project; secrets are blocked; for `exec`, live probes confirm the sandbox holds.
- **Folder allowlists.** Remote clients get `http.allowed_roots` plus configured projects; local clients get
  `allowed_roots`. Symlinks are resolved before checking, so links can't escape. Remote clients can't modify
  LocalBridge's own code.
- **Always blocked:** `~/.ssh`, `~/.aws`, `~/.gnupg`, Keychains, browser profiles, Mail and Messages data (except
  through their own read-only tools), shell history, tunnel-client config, and `~/.localbridge`; secret-looking
  files anywhere (`.env*`, `*.pem`, `*.key`, `id_rsa*`, `credentials*`, `*.kdbx`); writes to `.git/`, virtualenvs and
  shell startup files.
- **Confirmations.** Trash, overwrite, deleting events or reminders, editing all future occurrences, sending a
  message or email and submitting a web form need approval. Over HTTP that's a Mac dialog with Deny selected; only
  Allow within 60 seconds proceeds. Stdio defaults to a preview plus a one-time code bound to the exact arguments
  (5 minutes, single use); sending and web submissions always use the Mac dialog. `"approval": {"mode": "dialog"}`
  requires the Mac dialog for everything on both transports.
- **Git** runs only in configured projects, with hooks, fsmonitor, pagers, external diff/textconv, credential
  helpers and ssh disabled. No push, pull or fetch; nothing is force-reset or deleted.
- **Python and LaTeX** run under `sandbox-exec`: no reads in your home folder outside the project and toolchain,
  writes only inside the project, no other programs, apps, URLs or AppleEvents, no network for Python by default,
  LaTeX shell-escape never enabled, Python killed at its timeout.
- **No unrestricted shell.** Every subprocess uses a fixed argv; AppleScript programs are fixed and receive data
  only as arguments.
- **Audit log.** Every tool call is appended to `~/.localbridge/audit.log` (0600). File contents are redacted;
  arguments of Notes, Messages, Mail, Music and web tools aren't logged at all.

## Security limitations

Read these before connecting a cloud AI.

- **What the AI reads leaves your Mac.** Anything a tool returns is sent to the AI provider (OpenAI, Anthropic, …)
  and handled under their terms. LocalBridge limits *what* can be read, not where it goes afterwards.
- **Prompt injection is mitigated, not solved.** Emails, messages, notes and web pages are written by other people
  and can try to steer the AI. Tiers, switches, allowlists, redaction and approval dialogs reduce the damage, but
  a manipulated AI can still misuse anything you have enabled, within those limits. Enable the least you need.
- **Approval dialogs only help if you read them.** They show the full action; Deny is the default.
- **Web forms can leak data without a submit.** Some application sites autosave drafts as you type, so filled
  values may reach the site even if you deny the final submission. Telling draft saves from final steps is
  heuristic (labels, ids, form destination, page); an unusual site could hide a final step behind a Save button.
  Only list sites you trust in `draft_save_sites`, and set `save_on_all_sites` / `attachment_actions` to false if
  you'd rather approve every plain Save or file removal yourself.
- **Redaction is heuristic.** One-time-code and sign-in-link hiding catches common formats, not all.
- **Same-user malware is out of scope.** Anything running as your macOS user can read the token file, the
  saved browser logins and the draft backups, just as it could read your own browser profile.
- **`sandbox-exec` is deprecated by Apple.** It still works on current macOS and the doctor probes it, but Apple
  could change it.
- **Not audited.** This is a personal project that hasn't had an independent security review.

## Known issues

- **Refresh after changes.** AI clients cache tool lists. After changing switches or upgrading, restart the server
  and refresh the connector (in ChatGPT, sometimes disconnect and reconnect).
- **Tunnel log warnings.** OpenAI's tunnel sends a `server/discover` request that LocalBridge doesn't implement;
  the resulting 400 warnings in the tunnel log are harmless.
- **Reply field names.** Through the ChatGPT tunnel, a tool reply with a top-level `content` key arrived as `{}`.
  `read_file` therefore returns its text in `text`.
- **Mail** searches subjects, senders and previews, not full bodies. Bodies Mail hasn't downloaded come back as
  headers plus preview. Gmail messages may show the "All Mail" mailbox.
- **Messages** shows phone numbers instead of names without Contacts access; sending by name needs it too.
- **Web**: careers pages hosted on a company's own domain need that domain in `allowed_sites`. CAPTCHAs, 2FA
  and logins are always manual. In the single window all applications share one login profile, so two accounts on
  the very same site can't be signed in at once (use `"window_mode": "per_session"` for that). Login import copies
  cookies, not other site storage: a site that keeps its login elsewhere may ask you to sign in once more.
  Restoring answers matches fields by name and label; a site that changes its form may need a manual check
  (`web_read` shows what's filled). There's no tool to delete a saved login yet: remove its folder under
  `$LOCALBRIDGE_HOME/web/profiles` (or `web/sessions`).

## Development

```bash
.venv/bin/python -m pytest -q                                              # functional + security suite
LOCALBRIDGE_LIVE=1 .venv/bin/python -m pytest tests/test_live_eventkit.py  # real Calendar/Reminders CRUD (cleans up)
```

The web tests start a real headless Chromium against a local test page (skipped if Playwright isn't installed).
`AGENTS.md` lists the security invariants every change must keep.

## License

[MIT](LICENSE)
