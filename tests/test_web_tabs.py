"""Tabs and tab groups, window size / zoom / scroll, CAPTCHA handling, submission status, draft recovery and
browser choice for the web tools. Uses a real headless browser against a local test server."""
from __future__ import annotations

import json
import shutil
import stat
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from localbridge.config import config
from localbridge.tools import web

APPLY = """<!doctype html><title>Apply - Acme</title><h1>Research Intern</h1>
<form id=f action="/submit" method="post" onsubmit="return go(event)">
<label for=n>Full name</label><input id=n name=name>
<label for=e>Email</label><input id=e name=email>
<label for=ssn>Social Security Number</label><input id=ssn name=ssn>
<label for=dob>Date of birth</label><input id=dob name=dob>
<label for=code>Promo</label><input id=code name=promo>
<label for=pw>Password</label><input id=pw name=pw type=password>
<label for=why>Why us?</label><textarea id=why name=why></textarea>
<label for=c>Country</label><select id=c name=country><option value="">--</option><option>Canada</option>
<option>United States</option></select>
<label><input type=checkbox name=relocate> Willing to relocate</label>
<label><input type=radio name=term value=summer> Summer</label><label><input type=radio name=term value=fall> Fall</label>
<label for=r>Resume</label><input id=r name=resume type=file>
<a href="/apply?step=2" target="_blank">Job details</a>
<button type=submit>Submit application</button>
</form>
<script>
function go(e) {
  const mode = new URLSearchParams(location.search).get('mode') || 'ok';
  if (mode === 'ok') return true;
  e.preventDefault();
  if (mode === 'captcha') {
    const f = document.createElement('iframe');
    f.src = '/hcaptcha/challenge'; f.title = 'Main content of the hCaptcha challenge';
    f.style = 'position:fixed;left:30px;top:30px;width:400px;height:520px;border:0';
    document.body.appendChild(f);
  } else if (mode === 'errors') {
    const d = document.createElement('div'); d.className = 'error'; d.textContent = 'Email is required';
    document.body.appendChild(d);
  } else if (mode === 'server') {
    fetch('/reject', {method: 'POST', body: 'x'});
  } else if (mode === 'sent') {
    fetch('/accepted', {method: 'POST', body: 'x'});
  }
  return false;
}
</script>"""

CAPTCHA_PAGE = """<!doctype html><title>Apply - Captcha Co</title><h1>Apply</h1>
<label for=n>Full name</label><input id=n name=name>
<textarea name="h-captcha-response" id="h-captcha-response" style="width:200px;height:40px"></textarea>
<div class="g-recaptcha" role="button" tabindex=0 style="width:300px;height:78px;background:#eee">I'm not a robot</div>
<iframe src="/hcaptcha/checkbox" title="Widget containing checkbox for hCaptcha security challenge"
        style="width:300px;height:78px"></iframe>
<iframe id=big src="/hcaptcha/challenge" title="hCaptcha challenge"
        style="position:absolute;left:900px;top:500px;width:400px;height:560px;border:0"></iframe>"""

INNER = "<!doctype html><title>hcaptcha</title><input id=answer aria-label='answer'><button>Verify</button>"


class _App(BaseHTTPRequestHandler):
    posts: list[str] = []

    def do_GET(self):
        path = self.path.split("?")[0]
        body = {"/apply": APPLY, "/captcha": CAPTCHA_PAGE}.get(path, INNER if path.startswith("/hcaptcha") else APPLY)
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body.encode())

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        _App.posts.append(self.path)
        code = 500 if self.path == "/reject" else 204 if self.path == "/accepted" else 200
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        if code == 200:
            self.wfile.write(b"<title>Thank you</title><p>Thank you for applying! Your application was received.</p>")

    def log_message(self, *a):
        pass


@pytest.fixture(scope="module")
def app_url():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _App)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_port}"
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture
def lb(app_url, tmp_path, monkeypatch):
    pytest.importorskip("playwright")
    job = tmp_path / "Job"
    job.mkdir()
    (job / "resume.pdf").write_bytes(b"%PDF-1.4 test")
    for k, v in {"web_headless": True, "web_allow_any_site": True, "web_upload_folder": job,
                 "active_roots": [tmp_path], "web_max_submits_per_day": 10, "approval_mode": "dialog",
                 "web_window_mode": "single", "web_browser": "chromium", "web_tab_groups": True,
                 "web_draft_backup": True, "web_auto_restore": True}.items():
        monkeypatch.setattr(config, k, v)
    monkeypatch.setattr(web, "ALLOW_LOCAL", True)
    monkeypatch.setattr(web, "WEB_DIR", tmp_path / "web")
    monkeypatch.setattr(web, "SUBMIT_WAIT", 1.5)
    _App.posts.clear()
    dialogs, answer = [], ["Allow"]
    real = subprocess.run

    def fake_run(argv, **kw):  # only the approval dialog is faked
        if argv and argv[0] == "/usr/bin/osascript":
            dialogs.append(argv)
            return subprocess.CompletedProcess(argv, 0, answer[0], "")
        return real(argv, **kw)

    monkeypatch.setattr(subprocess, "run", fake_run)
    yield SimpleNamespace(url=app_url, job=job, dialogs=dialogs, answer=answer, dir=tmp_path / "web")
    for b in list(web._browsers.values()):
        web._worker.call(_kill, b)


def _kill(b):
    """Quit a browser the way a crash or restart would: tabs stay recoverable."""
    b.closing = True
    try:
        b.context.close()
    except Exception:  # noqa: BLE001
        pass
    web._browsers.pop(b.key, None)
    for t in [t for t in web._tabs.values() if t.browser is b]:
        web._tabs.pop(t.id, None)


def _ext_state():
    def run():
        b = web._browsers["workspace"]
        return b.ext().evaluate(web._EXT_STATE_JS)
    return web._worker.call(run)


def _refs(page):
    return {(e.get("label") or e.get("text")): e["ref"] for e in page["elements"]}


def _as_user(tab_id, script):
    """Test-only: act in the page as the user would (the AI can never run scripts)."""
    return web._worker.call(lambda: web._tabs[tab_id].page.evaluate(script))


# ------------------------------------------------------------------ pure policy

def test_groups_and_tab_ids():
    assert web.check_group("progress") == "progress" and web.check_group("Ready for Review") == "ready"
    assert web.check_group("none") is None and web.check_group("") is None
    assert [web.GROUPS[k] for k in ("ready", "action", "progress", "shortlist", "submitted")] == [
        ("Ready for Review", "green"), ("Action Required", "yellow"), ("In Progress", "blue"),
        ("Shortlist", "purple"), ("Submitted", "grey")]
    with pytest.raises(ValueError):
        web.check_group("urgent")
    assert web.check_tab("t12") == "t12" and web.check_tab("") == ""
    for bad in ("12", "t", "t1;rm", "../t1"):
        with pytest.raises(ValueError):
            web.check_tab(bad)


@pytest.mark.parametrize("item,sensitive", [
    ({"type": "password", "value": "x"}, True),
    ({"label": "Social Security Number", "value": "x"}, True),
    ({"name": "ssn", "value": "x"}, True),
    ({"label": "Date of birth", "value": "2004-01-01"}, True),
    ({"label": "Passport number", "value": "X"}, True),
    ({"label": "Card number", "value": "x"}, True),
    ({"auto": "cc-number", "value": "x"}, True),
    ({"auto": "one-time-code", "value": "x"}, True),
    ({"label": "Verification code", "value": "x"}, True),
    ({"label": "Promo", "value": "123-45-6789"}, True),
    ({"label": "Notes", "value": "4111 1111 1111 1111"}, True),
    ({"label": "Full name", "value": "Jane Doe"}, False),
    ({"label": "Phone", "value": "(401) 555-0100"}, False),
    ({"label": "GPA", "value": "3.9"}, False),
    ({"label": "Why us?", "value": "I love research."}, False),
])
def test_sensitive_fields_never_backed_up(item, sensitive):
    assert web.sensitive_field({"type": "", **item}) is sensitive


def test_safe_url_drops_tokens():
    assert web.safe_url("https://x.com/apply?gh_jid=123#top") == "https://x.com/apply?gh_jid=123"
    assert web.safe_url("https://x.com/cb?token=abc&code=1") == "https://x.com/cb"


def test_config_options(tmp_path, monkeypatch):
    from localbridge import config as settings

    path = tmp_path / "config.json"
    monkeypatch.setattr(settings, "CONFIG_PATH", path)
    cfg = settings.Config.load()
    assert (cfg.web_browser, cfg.web_window_mode, cfg.web_tab_groups, cfg.web_draft_backup, cfg.web_auto_restore) == (
        "chromium", "single", True, True, True)
    path.write_text('{"web": {"browser": "chrome", "window_mode": "per_session", "tab_groups": false, '
                    '"draft_backup": false, "auto_restore": false, "draft_backup_days": 7}}')
    cfg = settings.Config.load()
    assert (cfg.web_browser, cfg.web_window_mode, cfg.web_tab_groups, cfg.web_draft_backup, cfg.web_auto_restore,
            cfg.web_draft_backup_days) == ("chrome", "per_session", False, False, False, 7)
    for bad in ('{"web": {"browser": "firefox"}}', '{"web": {"window_mode": "many"}}',
                '{"web": {"draft_backup_days": 0}}'):
        path.write_text(bad)
        with pytest.raises(ValueError):
            settings.Config.load()


def test_no_debugging_port_and_minimal_extension(monkeypatch):
    for kind in ("chromium", "chrome"):
        args = web.launch_args(kind)
        assert not any("remote-debugging" in a for a in args)
    manifest = json.loads((web.EXTENSION_DIR / "manifest.json").read_text())
    assert sorted(manifest["permissions"]) == ["tabGroups", "tabs"]
    assert not {"host_permissions", "content_scripts", "externally_connectable"} & manifest.keys()
    monkeypatch.setattr(config, "web_tab_groups", False)
    assert not any("extension" in a for a in web.launch_args("chromium"))


# ------------------------------------------------------------------ one window, tabs, groups

def test_live_one_window_many_tabs_with_native_groups(lb):
    a = web.web_open(f"{lb.url}/apply?job=1", "acme", group="progress")
    b = web.web_open(f"{lb.url}/apply?job=2", "beta", group="shortlist")
    c = web.web_open(f"{lb.url}/apply?job=3", "acme", new_tab=True, group="ready")
    assert len({a["tab_id"], b["tab_id"], c["tab_id"]}) == 3
    assert a["native_group"] and a["group"] == "In Progress" and c["group"] == "Ready for Review"
    assert len(web._browsers) == 1
    state = _ext_state()
    assert state["windows"] == [3]  # one window, three tabs
    assert {(g["title"], g["color"]) for g in state["groups"]} == {
        ("In Progress", "blue"), ("Shortlist", "purple"), ("Ready for Review", "green")}

    # Old calls without tab_id use the session's most recent tab; tab_id picks one explicitly.
    assert web.web_read("acme", include_text=False)["tab_id"] == c["tab_id"]
    assert "job=1" in web.web_read(tab_id=a["tab_id"], include_text=False)["url"]
    assert "job=2" in web.web_read("beta", include_text=False)["url"]

    moved = web.web_group(b["tab_id"], "Submitted")
    assert moved["group"] == "Submitted" and moved["native_group"]
    assert ("Submitted", "grey") in {(g["title"], g["color"]) for g in _ext_state()["groups"]}
    web.web_group(b["tab_id"], "none")
    listed = web.web_tabs()
    assert listed["native_tab_groups"] and listed["window_mode"] == "single"
    assert {t["tab_id"]: t["group"] for t in listed["open"]} == {
        a["tab_id"]: "In Progress", b["tab_id"]: None, c["tab_id"]: "Ready for Review"}
    assert web.web_show(tab_id=a["tab_id"])["tab_id"] == a["tab_id"]

    web.web_close(tab_id=c["tab_id"])
    assert web.web_read("acme", include_text=False)["tab_id"] == a["tab_id"]
    with pytest.raises(ValueError, match="No open tab"):
        web.web_read(tab_id=c["tab_id"])
    assert web.web_sessions()["sessions"] == [{"session": "acme", "open": True}, {"session": "beta", "open": True}]


def test_live_popup_joins_its_session_and_group(lb):
    a = web.web_open(f"{lb.url}/apply", "acme", group="action")
    web.web_click(_refs(web.web_read("acme"))["Job details"], "acme")
    tabs = web.web_tabs()["open"]
    assert len(tabs) == 2
    popup = next(t for t in tabs if t["tab_id"] != a["tab_id"])
    assert popup["session"] == "acme" and popup["group"] == "Action Required" and "step=2" in popup["url"]
    assert web.web_read("acme", include_text=False)["tab_id"] == popup["tab_id"]  # like the old window switching
    assert _ext_state()["windows"] == [2]


def test_live_per_session_mode_still_available(lb, monkeypatch):
    monkeypatch.setattr(config, "web_window_mode", "per_session")
    web.web_open(f"{lb.url}/apply", "one")
    web.web_open(f"{lb.url}/apply", "two")
    assert set(web._browsers) == {"one", "two"}
    assert (lb.dir / "sessions" / "one").is_dir() and (lb.dir / "sessions" / "two").is_dir()
    web.web_close("one")
    assert set(web._browsers) == {"two"}


def test_live_old_logins_are_imported_into_the_single_window(lb, monkeypatch):
    monkeypatch.setattr(config, "web_window_mode", "per_session")
    web.web_open(f"{lb.url}/apply", "suli")

    def add_cookie():
        web._browsers["suli"].context.add_cookies([{"name": "login", "value": "kept", "domain": "example.org",
                                                    "path": "/", "expires": time.time() + 86400}])
    web._worker.call(add_cookie)
    web.web_close("suli")
    monkeypatch.setattr(config, "web_window_mode", "single")
    web.web_open(f"{lb.url}/apply", "suli")
    cookies = web._worker.call(lambda: web._browsers["workspace"].context.cookies("https://example.org/"))
    assert [(c["name"], c["value"]) for c in cookies] == [("login", "kept")]
    assert (lb.dir / "sessions" / "suli").is_dir()  # the old profile is kept
    marker = json.loads((lb.dir / "profiles" / "workspace-chromium.imported.json").read_text())
    assert marker["sessions/suli"]["cookies"] == 1


# ------------------------------------------------------------------ window size, zoom, scroll, CAPTCHA

def test_live_page_follows_window_size_and_captcha_fit_tools(lb):
    t = web.web_open(f"{lb.url}/captcha", "cap")["tab_id"]
    small = web.web_resize(900, 650, tab_id=t)
    assert abs(small["viewport"][0] - 900) < 40  # no fixed viewport: the page is the window's size
    state = web.web_read(tab_id=t, include_text=False)
    assert state["page_state"]["captcha_visible"] and state["page_state"]["captcha_clipped"]
    assert "only the user" in state["captcha_hint"] and "web_resize" in state["captcha_hint"]
    big = web.web_resize(1600, 1200, tab_id=t)
    assert big["viewport"][0] > 1500 and big["captcha_fits"]
    web.web_resize(900, 650, tab_id=t)
    zoomed = web.web_zoom(0.5, tab_id=t)
    assert zoomed["zoom"] == 0.5 and zoomed["captcha_fits"]
    web.web_open(f"{lb.url}/captcha", tab_id=t)  # zoom is re-applied after navigation
    assert web.web_tabs()["open"][0]["zoom"] == 0.5
    assert not web.web_read(tab_id=t, include_text=False)["page_state"]["captcha_clipped"]
    web.web_zoom(1, tab_id=t)
    down = web.web_scroll("down", 300, tab_id=t)
    assert down["scroll"]["y"] > 0
    assert web.web_scroll("top", tab_id=t)["scroll"]["y"] == 0
    assert web.web_resize(state="maximized", tab_id=t)["window"]


def test_live_captcha_is_never_read_filled_or_clicked(lb):
    t = web.web_open(f"{lb.url}/captcha", "cap")["tab_id"]
    page = web.web_read(tab_id=t)
    assert not any(e.get("frame") for e in page["elements"])  # nothing from inside the CAPTCHA frames
    assert all(e.get("label") != "answer" and e.get("text") != "Verify" for e in page["elements"])
    r = {e.get("label") or e.get("text"): e["ref"] for e in page["elements"]}
    with pytest.raises(PermissionError, match="CAPTCHA"):
        web.web_fill({r["h-captcha-response"]: "fake-token"}, tab_id=t)
    with pytest.raises(PermissionError, match="CAPTCHA"):
        web.web_click(r["I'm not a robot"], tab_id=t)
    assert web.web_fill({r["Full name"]: "Jane"}, tab_id=t)["checks"][r["Full name"]]["verified"]
    assert not lb.dialogs


# ------------------------------------------------------------------ submission status

def _submit(lb, mode):
    t = web.web_open(f"{lb.url}/apply?mode={mode}", "acme", new_tab=True)["tab_id"]
    r = _refs(web.web_read(tab_id=t))
    web.web_fill({r["Full name"]: "Jane Doe"}, tab_id=t)
    return t, web.web_click(_refs(web.web_read(tab_id=t))["Submit application"], tab_id=t)


def test_live_captcha_blocks_submission_then_user_completes_it(lb):
    t, out = _submit(lb, "captcha")
    assert len(lb.dialogs) == 1  # approval still asked first
    assert out["submission_status"] == "blocked" and out["blocked_by"] == "captcha" and out["submitted"] is False
    assert out["group"] == "Action Required" and "Don't click submit again" in out["next"]
    assert "/submit" not in _App.posts
    apps = web.list_applications()["applications"]
    assert apps[0]["submission_status"] == "blocked" and apps[0]["id"] == out["application_id"]
    assert web.web_check_submission(tab_id=t)["submission_status"] == "blocked"

    _as_user(t, "() => { document.querySelector('iframe').remove(); document.getElementById('f').submit(); }")
    time.sleep(1)
    done = web.web_check_submission(tab_id=t)
    assert done["submission_status"] == "confirmed" and done["application_id"] == out["application_id"]
    assert web.list_applications()["applications"][0]["submission_status"] == "confirmed"
    assert web.list_applications()["today"] == 1
    assert next(x for x in web.web_tabs()["open"] if x["tab_id"] == t)["group"] == "Submitted"


@pytest.mark.parametrize("mode,status,by", [
    ("ok", "confirmed", None), ("errors", "blocked", "page_errors"), ("server", "blocked", "server"),
    ("sent", "attempted", None), ("nothing", "unknown", None)])
def test_live_submission_statuses(lb, mode, status, by):
    _, out = _submit(lb, mode)
    assert out["submission_status"] == status and out.get("blocked_by") == by
    assert out["submitted"] is (status == "confirmed")
    assert web.list_applications()["applications"][0]["submission_status"] == status


def test_live_denied_submission_has_no_status(lb):
    lb.answer[0] = "Deny"
    with pytest.raises(PermissionError):
        _submit(lb, "ok")
    assert web.list_applications()["applications"] == [] and "/submit" not in _App.posts


# ------------------------------------------------------------------ draft recovery

def test_live_answers_survive_a_browser_restart(lb):
    t = web.web_open(f"{lb.url}/apply", "acme", group="progress")["tab_id"]
    r = _refs(web.web_read(tab_id=t))
    out = web.web_fill({r["Full name"]: "Jane Doe", r["Email"]: "jane@example.com", r["Social Security Number"]:
                        "123-45-6789", r["Date of birth"]: "2004-01-01", r["Promo"]: "123456789",
                        r["Why us?"]: "Line one\nLine two", r["Country"]: "United States",
                        r["Willing to relocate"]: "true", r["Fall"]: "true"}, tab_id=t)
    assert out["backed_up_fields"] >= 6
    web.web_upload(r["Resume"], str(lb.job / "resume.pdf"), tab_id=t)
    _as_user(t, "() => { document.getElementById('pw').value = 'hunter2'; }")
    web.web_read(tab_id=t)  # reading backs up what the user typed too

    files = list((lb.dir / "drafts").glob("*.json"))
    assert len(files) == 1 and stat.S_IMODE(files[0].stat().st_mode) == 0o600
    for folder in (lb.dir, lb.dir / "drafts", lb.dir / "profiles", lb.dir / "profiles" / "workspace-chromium"):
        assert stat.S_IMODE(folder.stat().st_mode) == 0o700, folder
    saved = files[0].read_text()
    for secret in ("123-45-6789", "2004-01-01", "123456789", "hunter2"):
        assert secret not in saved
    assert "Jane Doe" in saved and "resume.pdf" in saved

    for b in list(web._browsers.values()):  # the browser goes away (crash, restart, quit)
        web._worker.call(_kill, b)
    listed = web.web_tabs()
    assert listed["open"] == [] and [x["tab_id"] for x in listed["recoverable"]] == [t]
    assert listed["draft_backups"][0]["files"] == 1

    back = web.web_reopen()["reopened"][0]
    assert back["tab_id"] == t and back["group"] == "In Progress"
    assert back["restored"]["fields"] >= 6 and back["restored"]["files"] == 1
    values = {e.get("label"): e for e in web.web_read(tab_id=t, include_text=False)["elements"]}
    assert values["Full name"]["value"] == "Jane Doe" and values["Why us?"]["value"] == "Line one\nLine two"
    assert values["Country"]["value"] == "United States" and values["Willing to relocate"]["checked"]
    assert values["Fall"]["checked"] and not values["Summer"]["checked"]
    assert values["Social Security Number"]["value"] == "" and values["Date of birth"]["value"] == ""
    assert _as_user(t, "() => document.getElementById('r').files[0].name") == "resume.pdf"
    assert not lb.dialogs


def test_live_restore_never_overwrites_and_confirmed_submission_clears_backup(lb):
    t = web.web_open(f"{lb.url}/apply", "acme")["tab_id"]
    r = _refs(web.web_read(tab_id=t))
    web.web_fill({r["Full name"]: "Jane Doe", r["Email"]: "jane@example.com"}, tab_id=t)
    web.web_open(f"{lb.url}/apply", tab_id=t)  # reload: answers come back automatically
    r = _refs(web.web_read(tab_id=t, include_text=False))
    web.web_fill({r["Full name"]: "Janet Roe"}, tab_id=t)
    _as_user(t, "() => { document.getElementById('e').value = ''; }")
    out = web.web_restore(tab_id=t)["restored"]
    assert out["fields"] == 1 and out["kept_existing"] >= 1
    values = {e.get("label"): e["value"] for e in web.web_read(tab_id=t, include_text=False)["elements"]
              if "value" in e}
    assert values["Full name"] == "Janet Roe" and values["Email"] == "jane@example.com"

    web.web_click(_refs(web.web_read(tab_id=t))["Submit application"], tab_id=t)
    assert not list((lb.dir / "drafts").glob("*.json"))  # confirmed: nothing left to recover


def test_live_backup_can_be_turned_off(lb, monkeypatch):
    monkeypatch.setattr(config, "web_draft_backup", False)
    t = web.web_open(f"{lb.url}/apply", "acme")["tab_id"]
    r = _refs(web.web_read(tab_id=t))
    web.web_fill({r["Full name"]: "Jane Doe"}, tab_id=t)
    assert not (lb.dir / "drafts").exists()


# ------------------------------------------------------------------ browser choice

@pytest.mark.skipif(not shutil.which("google-chrome") and not __import__("os").path.exists(
    "/Applications/Google Chrome.app"), reason="Google Chrome isn't installed")
def test_live_installed_chrome(lb, monkeypatch):
    monkeypatch.setattr(config, "web_browser", "chrome")
    t = web.web_open(f"{lb.url}/apply", "acme", group="progress")
    assert t["native_group"] is False and t["group"] == "In Progress"  # Chrome can't load the group extension
    assert web.web_tabs()["browser"] == "chrome" and web.web_tabs()["open"][0]["group"] == "In Progress"
    assert (lb.dir / "profiles" / "workspace-chrome").is_dir()
    r = _refs(web.web_read(tab_id=t["tab_id"]))
    assert web.web_fill({r["Full name"]: "Jane"}, tab_id=t["tab_id"])["checks"][r["Full name"]]["verified"]


# ------------------------------------------------------------------ asking the user to allow a site

@pytest.fixture
def requests_(tmp_path, monkeypatch):
    from localbridge import config as settings

    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"allow_web": True, "approval": {"mode": "dialog"},
                               "web": {"allowed_sites": ["greenhouse.io"], "upload_folder": "~/Job"}}, indent=2))
    cfg.chmod(0o600)
    monkeypatch.setattr(settings, "CONFIG_PATH", cfg)
    monkeypatch.setattr(web, "_config_seen", [web._config_stamp()])
    monkeypatch.setattr(web, "WEB_DIR", tmp_path / "web")
    for k, v in {"web_allowed_sites": ["greenhouse.io"], "web_allow_any_site": False,
                 "web_auto_allow_platforms": False, "approval_mode": "dialog"}.items():
        monkeypatch.setattr(config, k, v)
    checked: list[str] = []

    def fake_checks(domain):  # no network in tests
        checked.append(domain)
        return {"public_dns": domain != "nowhere.example", "redirects": ["login.example.net"], "https": True,
                "status": 200, "title": "Careers"}

    monkeypatch.setattr(web, "site_checks", fake_checks)
    dialogs, answer = [], ["Allow"]

    def fake_run(argv, **kw):
        if argv and argv[0] == "/usr/bin/osascript":
            dialogs.append(argv)
            return subprocess.CompletedProcess(argv, 0, answer[0], "")
        raise AssertionError(f"unexpected subprocess {argv[:2]}")

    monkeypatch.setattr(subprocess, "run", fake_run)
    return SimpleNamespace(cfg=cfg, dialogs=dialogs, answer=answer, checked=checked)


def test_normalize_and_refuse_domains():
    assert web.normalize_domain("https://WWW.Jobs.Acme.com/careers?x=1") == "jobs.acme.com"
    assert web.normalize_domain("acme.tal.net") == "acme.tal.net"
    for bad in ("", "localhost", "acme", "http://", "a b.com", "javascript:alert(1)"):
        with pytest.raises(ValueError):
            web.normalize_domain(bad)
    assert web.site_refusal("evil.github.io") and web.site_refusal("x.s3.amazonaws.com")
    assert web.site_refusal("printer.local") and web.site_refusal("co.uk")
    assert web.site_refusal("acme.tal.net") is None and web.site_refusal("acme.com") is None
    assert web.job_platform("acme.fa.oraclecloud.com") and web.job_platform("acme.fa.us2.oraclecloud.com")
    assert web.job_platform("acme.tal.net") == "tal.net"
    assert web.job_platform("tal.net") is None and web.job_platform("oraclecloud.com") is None
    assert web.job_platform("bucket.objectstorage.oraclecloud.com") is None and web.job_platform("acme.com") is None


def test_request_site_approved_works_without_restart(requests_):
    with pytest.raises(PermissionError, match="web_request_site"):
        web.check_url("https://careers.acme.com/apply")
    out = web.web_request_site("https://careers.acme.com/apply/123", "Acme 2027 intern application")
    assert out["added"] and out["how"] == "approved by the user" and "login.example.net" in out["note"]
    assert web.check_url("https://jobs.careers.acme.com/x")  # subdomains too, immediately
    data = json.loads(requests_.cfg.read_text())
    assert data["web"]["allowed_sites"] == ["greenhouse.io", "careers.acme.com"]
    assert data["web"]["upload_folder"] == "~/Job" and data["approval"] == {"mode": "dialog"}  # rest kept
    assert stat.S_IMODE(requests_.cfg.stat().st_mode) == 0o600
    shown = requests_.dialogs[0][-2]
    assert "careers.acme.com" in shown and "written by the AI" in shown and "Acme 2027 intern" in shown
    assert "not covered: login.example.net" in shown
    again = web.web_request_site("careers.acme.com", "again")
    assert again["already_allowed"] and len(requests_.dialogs) == 1


def test_request_site_denied_changes_nothing(requests_):
    before = requests_.cfg.read_text()
    requests_.answer[0] = "Deny"
    with pytest.raises(PermissionError):
        web.web_request_site("evil-careers.com", "please")
    assert requests_.cfg.read_text() == before and "evil-careers.com" not in config.web_allowed_sites
    log = (web.WEB_DIR / "site_requests.jsonl").read_text()
    assert '"result": "denied"' in log


def test_request_site_refusals_never_reach_the_dialog(requests_):
    for domain, match in (("evil.github.io", "shared hosting"), ("printer.local", "local"),
                          ("nowhere.example", "public internet")):
        with pytest.raises((PermissionError, ValueError), match=match):
            web.web_request_site(domain, "x")
    with pytest.raises(ValueError, match="reason"):
        web.web_request_site("acme.com", "  ")
    assert not requests_.dialogs and json.loads(requests_.cfg.read_text())["web"]["allowed_sites"] == ["greenhouse.io"]


def test_job_platforms_only_skip_the_dialog_when_turned_on(requests_, monkeypatch):
    web.web_request_site("acme.tal.net", "Acme internship application")
    assert len(requests_.dialogs) == 1  # off by default: still asks
    monkeypatch.setattr(config, "web_auto_allow_platforms", True)
    out = web.web_request_site("acme.fa.oraclecloud.com", "Acme internship application")
    assert out["added"] and "job platform" in out["how"] and len(requests_.dialogs) == 1
    web.web_request_site("random-shop.com", "x")  # not a platform: dialog
    assert len(requests_.dialogs) == 2
    requests_.answer[0] = "Deny"  # oraclecloud.com outside Oracle Recruiting isn't a platform: asks, user denies
    with pytest.raises(PermissionError):
        web.web_request_site("objectstorage.oraclecloud.com", "x")
    assert len(requests_.dialogs) == 3 and "objectstorage.oraclecloud.com" not in config.web_allowed_sites


def test_request_site_hourly_cap(requests_, monkeypatch):
    monkeypatch.setattr(web, "MAX_SITE_REQUESTS_PER_HOUR", 2)
    web.web_request_site("a-careers.com", "x")
    web.web_request_site("b-careers.com", "x")
    with pytest.raises(PermissionError, match="per hour"):
        web.web_request_site("c-careers.com", "x")
    assert len(requests_.dialogs) == 2


def test_manual_config_edits_apply_without_restart(requests_):
    data = json.loads(requests_.cfg.read_text())
    data["web"]["allowed_sites"].append("apply.workable.com")
    requests_.cfg.write_text(json.dumps(data))
    assert web.check_url("https://apply.workable.com/acme/j/123")
    requests_.cfg.write_text("{ broken json")  # a half-finished edit keeps the current list
    assert web.check_url("https://apply.workable.com/acme/j/123")
