"""Browser regressions for form widgets, upload status, click classification, and pagination.
The fixtures run in headless Chromium against a local test server.
"""
from __future__ import annotations

import json
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from localbridge.config import config
from localbridge.tools import web

DROPDOWNS = """<!doctype html><meta charset=utf-8><title>My Information - Workday</title><h1>My Information</h1>
<form id=f onsubmit="return false">
<label id=pdl>Phone Device Type</label>
<button type=button id=pd aria-haspopup=listbox aria-expanded=false aria-labelledby=pdl>Select One</button>
<input type=hidden name=device id=device>
<label for=city>City</label>
<input id=city role=combobox aria-autocomplete=list aria-controls=citylist aria-expanded=false>
<ul id=citylist role=listbox hidden></ul>
<button type=button id=actions aria-haspopup=menu aria-expanded=false>Actions</button>
<div id=menu role=menu hidden><div role=menuitem tabindex=0 id=del onclick="window.deleted=true">Delete application</div>
<div role=menuitem tabindex=0>Print</div></div>
<label id=sl>Source</label>
<button type=button id=src aria-haspopup=listbox aria-expanded=false aria-labelledby=sl>Select One</button>
</form>
<script>
window.deleted = false;
function listbox(button, options, delay) {
  button.addEventListener('click', () => {
    const open = document.getElementById(button.id + '-list');
    if (open) { open.remove(); button.setAttribute('aria-expanded', 'false'); return; }
    setTimeout(() => {  // rendered at the end of <body>, like Workday's popups
      const ul = document.createElement('ul'); ul.id = button.id + '-list'; ul.setAttribute('role', 'listbox');
      for (const o of options) {
        const li = document.createElement('li'); li.setAttribute('role', 'option'); li.textContent = o;
        li.addEventListener('click', () => { button.textContent = o; ul.remove();
          button.setAttribute('aria-expanded', 'false'); if (button.id === 'pd') device.value = o; });
        ul.appendChild(li);
      }
      document.body.appendChild(ul); button.setAttribute('aria-controls', ul.id);
      button.setAttribute('aria-expanded', 'true');
    }, delay);
  });
}
listbox(document.getElementById('pd'), ['Mobile', 'Telephone', 'Landline', 'Mobile Work'], 300);
listbox(document.getElementById('src'), ['LinkedIn', 'Delete my data'], 0);
const cities = ['Seattle, WA', 'Boston, MA', 'Portland, OR', 'Portland, ME'];
city.addEventListener('input', () => {
  citylist.innerHTML = '';
  for (const c of cities.filter(c => c.toLowerCase().startsWith(city.value.toLowerCase()))) {
    const li = document.createElement('li'); li.setAttribute('role', 'option'); li.textContent = c;
    li.addEventListener('mousedown', e => { e.preventDefault(); city.value = c; citylist.hidden = true; });
    citylist.appendChild(li);
  }
  citylist.hidden = !citylist.children.length; city.setAttribute('aria-expanded', String(!citylist.hidden));
});
actions.addEventListener('click', () => { menu.hidden = !menu.hidden; actions.setAttribute('aria-expanded', String(!menu.hidden)); });
</script>"""

COVERED = """<!doctype html><meta charset=utf-8><title>Example Careers</title><h1>Jobs</h1>
<style>body{margin:0} .spacer{height:1400px} #bar{position:sticky;top:0;height:90px;background:#fff;z-index:5}</style>
<div id=bar>Example Careers header</div>
<div class=spacer></div>
<button id=go onclick="window.clicks=(window.clicks||0)+1; this.textContent='Clicked'">Apply to this job</button>
<button id=off disabled>Continue</button>
<div class=spacer></div>
<div id=cookie role=dialog aria-modal=true style="position:fixed;inset:0;background:rgba(0,0,0,.4);z-index:10">
  <div style="background:#fff;margin:200px auto;width:400px;padding:20px">We use cookies to improve your experience.
  <button onclick="document.getElementById('cookie').remove()">Allow all cookies</button> <button onclick="document.getElementById('cookie').remove()">Decline optional cookies</button>
  </div></div>
<script>window.clicks = 0;</script>"""

OVERLAY = """<!doctype html><meta charset=utf-8><title>Loading</title><button id=go onclick="window.clicks=(window.clicks||0)+1">Search jobs</button>
<div id=ov style="position:fixed;inset:0;background:rgba(255,255,255,.8)"></div>
<script>window.clicks = 0; setTimeout(() => ov.remove(), 900);</script>"""

UPLOADS = """<!doctype html><meta charset=utf-8><title>Application Documents</title><h1>Documents</h1>
<div id=listing>Attached documents: <span id=docs>none</span></div>
<button type=button onclick="dlg.hidden=false">Add Document</button>
<div id=dlg role=dialog aria-modal=true hidden>
  <h2>Upload a document</h2>
  <label for=f>Choose file</label><input type=file id=f>
  <button type=button id=add onclick="docs.textContent=[...f.files].map(x=>x.name).join(', '); dlg.hidden=true">Add</button>
  <button type=button onclick="dlg.hidden=true">Cancel</button>
</div>
<hr>
<label for=auto>Resume (uploads by itself)</label><input type=file id=auto>
<div id=autostatus></div>
<label for=conv>Transcript</label><input type=file id=conv>
<div id=convstatus></div>
<label for=big>Writing sample</label><input type=file id=big>
<div id=bigstatus></div>
<script>
auto.addEventListener('change', () => {
  autostatus.innerHTML = '<div role=progressbar style="width:100px;height:8px;background:#36c">Uploading 40%</div>';
  setTimeout(() => { autostatus.textContent = 'Uploaded: ' + auto.files[0].name; }, 1200);
});
conv.addEventListener('change', () => { convstatus.textContent = 'Converting your document to PDF…'; });
big.addEventListener('change', () => { bigstatus.innerHTML = '<div class=error>Upload failed: file too large</div>'; });
</script>"""

PROFILE = """<!doctype html><meta charset=utf-8><title>Example Careers</title><h1>Your profile</h1>
<section><h2>Resume</h2><div class=row><span>old_resume.pdf</span>
<button type=button id=rm onclick="this.parentElement.remove(); window.removed=(window.removed||0)+1">Remove</button></div>
<button type=button id=rr aria-label="Remove resume" onclick="window.removed=(window.removed||0)+1">×</button></section>
<section><h2>Education</h2><div class=row><span>Example University, B.A. History</span>
<button type=button id=edu onclick="window.removed=(window.removed||0)+1">Remove</button></div></section>
<section><h2>Applications</h2><div class=row><span>Software Engineer Intern</span>
<button type=button id=wd onclick="window.removed=(window.removed||0)+1">Delete application</button></div></section>
<script>window.removed = 0;</script>"""

DRAFT_FORM = """<!doctype html><meta charset=utf-8><title>Example Application</title><h1>Page 2</h1>
<form method=post action="/draft/save"><label for=p>Project title</label><input id=p name=project>
<button type=submit>Save Changes</button></form>"""

JOBS = """<!doctype html><meta charset=utf-8><title>Example Jobs</title><h1>151 jobs</h1>
<ul id=list></ul><button type=button id=next>Next page</button>
<script>
let page = 1;
function show(items) { list.innerHTML = items.map(t => '<li><a href="/job/' + t.id + '">' + t.title + '</a></li>').join(''); }
show([{id: 1, title: 'Job 1'}, {id: 2, title: 'Job 2'}]);
next.addEventListener('click', async () => {
  page++;
  const r = await fetch('/api/jobs?page=' + page);
  if (!r.ok) { const d = document.createElement('div'); d.setAttribute('role', 'alert');
    d.textContent = 'Something went wrong. Please try again later.'; document.body.appendChild(d); return; }
  show(await r.json());
});
</script>"""


class _Site(BaseHTTPRequestHandler):
    posts: list[str] = []

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/api/jobs":
            page = int(self.path.split("page=")[1])
            if page >= 3:
                return self._send(500, "application/json", b'{"error": "boom"}')
            import time
            time.sleep(0.8)  # slower than a click's first look at the page
            items = [{"id": 10 * page + i, "title": f"Job {10 * page + i}"} for i in range(2)]
            return self._send(200, "application/json", json.dumps(items).encode())
        if path == "/down":
            return self._send(503, "text/html", b"<title>Unavailable</title><h1>Service Unavailable</h1>")
        body = {"/dropdowns": DROPDOWNS, "/covered": COVERED, "/overlay": OVERLAY, "/uploads": UPLOADS,
                "/profile": PROFILE, "/draft": DRAFT_FORM, "/jobs": JOBS}.get(path, "<title>x</title>ok")
        self._send(200, "text/html", body.encode())

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        _Site.posts.append(self.path)
        self._send(200, "text/html", b"<title>Example Application</title><h1>Page 2</h1><div class=alert-success>Saved</div>")

    def _send(self, code, kind, body):
        self.send_response(code)
        self.send_header("Content-Type", kind)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture(scope="module")
def site_url():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Site)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_port}"
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture
def lb(site_url, tmp_path, monkeypatch):
    pytest.importorskip("playwright")
    job = tmp_path / "Job"
    job.mkdir()
    for name in ("resume.pdf", "transcript.pdf", "sample.pdf"):
        (job / name).write_bytes(b"%PDF-1.4 test")
    for k, v in {"web_headless": True, "web_allow_any_site": True, "web_upload_folder": job,
                 "active_roots": [tmp_path], "web_max_submits_per_day": 10, "approval_mode": "dialog",
                 "web_window_mode": "single", "web_browser": "chromium", "web_tab_groups": False,
                 "web_draft_backup": False, "web_draft_save_sites": [], "web_save_on_all_sites": True,
                 "web_attachment_actions": True}.items():
        monkeypatch.setattr(config, k, v)
    monkeypatch.setattr(web, "ALLOW_LOCAL", True)
    monkeypatch.setattr(web, "WEB_DIR", tmp_path / "web")
    monkeypatch.setattr(web, "SUBMIT_WAIT", 1.0)
    _Site.posts.clear()
    dialogs, answer = [], ["Deny"]
    real = subprocess.run

    def fake_run(argv, **kw):  # only the approval dialog is faked
        if argv and argv[0] == "/usr/bin/osascript":
            dialogs.append(argv)
            return subprocess.CompletedProcess(argv, 0, answer[0], "")
        return real(argv, **kw)

    monkeypatch.setattr(subprocess, "run", fake_run)
    yield SimpleNamespace(url=site_url, job=job, dialogs=dialogs, answer=answer, dir=tmp_path / "web")
    for b in list(web._browsers.values()):
        web._worker.call(_kill, b)


def _kill(b):
    b.closing = True
    try:
        b.context.close()
    except Exception:  # noqa: BLE001
        pass
    web._browsers.pop(b.key, None)
    for t in [t for t in web._tabs.values() if t.browser is b]:
        web._tabs.pop(t.id, None)


def _open(lb, path):
    return web.web_open(lb.url + path, "w")


def _el(page, key):
    """Find an element in a web_read reply by label or text."""
    for e in page["elements"]:
        if key in (e.get("label"), e.get("text")):
            return e
    raise AssertionError(f"{key!r} not in {[(e.get('label'), e.get('text')) for e in page['elements']]}")


def _js(tab_id, script):
    """Test-only: read the page the way the test author can (the AI can never run scripts)."""
    return web._worker.call(lambda: web._tabs[tab_id].page.evaluate(script))


# ------------------------------------------------------------------------------------------ 1. custom dropdowns

def test_workday_dropdown_is_listed_and_filled_by_option_text(lb):
    tab = _open(lb, "/dropdowns")["tab_id"]
    page = web.web_read("w")
    device = _el(page, "Phone Device Type")
    assert device["dropdown"] == "choose" and device["value"] == "Select One" and "dropdown_hint" in page
    assert _el(page, "Actions")["dropdown"] == "menu"
    out = web.web_fill({device["ref"]: "mobile"}, "w")  # case doesn't matter; exact beats "Mobile Work"
    check = out["checks"][device["ref"]]
    assert check == {"verified": True, "selected": "Mobile", "shows": "Mobile", "method": "dropdown"}
    assert _js(tab, "device.value") == "Mobile" and "warning" not in out


def test_dropdown_options_get_refs_once_open(lb):
    _open(lb, "/dropdowns")
    web.web_click(_el(web.web_read("w"), "Phone Device Type")["ref"], "w")
    page = web.web_read("w")
    tel = _el(page, "Telephone")
    assert tel["role"] == "option"
    with pytest.raises(ValueError, match="one option of an open list"):
        web.web_fill({tel["ref"]: "true"}, "w")
    assert web.web_click(tel["ref"], "w")["action"] == "plain"
    assert _el(web.web_read("w"), "Phone Device Type")["value"] == "Telephone"


def test_dropdown_no_match_or_ambiguous_lists_the_options(lb):
    tab = _open(lb, "/dropdowns")["tab_id"]
    device = _el(web.web_read("w"), "Phone Device Type")["ref"]
    with pytest.raises(ValueError, match="Options: Mobile; Telephone; Landline; Mobile Work"):
        web.web_fill({device: "Pager"}, "w")
    assert _js(tab, "document.getElementById('pd-list') === null")  # closed again
    with pytest.raises(ValueError, match="several options"):
        web.web_fill({_el(web.web_read("w"), "Phone Device Type")["ref"]: "Mob"}, "w")


def test_typeahead_combobox_picks_the_suggestion(lb):
    tab = _open(lb, "/dropdowns")["tab_id"]
    city = _el(web.web_read("w"), "City")
    assert city["dropdown"] == "choose"
    check = web.web_fill({city["ref"]: "Seat"}, "w")["checks"][city["ref"]]
    assert check["selected"] == "Seattle, WA" and check["verified"]
    assert _js(tab, "city.value") == "Seattle, WA"


def test_action_menus_and_action_options_are_never_chosen_by_fill(lb):
    tab = _open(lb, "/dropdowns")["tab_id"]
    page = web.web_read("w")
    with pytest.raises(ValueError, match="menu of actions"):
        web.web_fill({_el(page, "Actions")["ref"]: "Delete application"}, "w")
    with pytest.raises(PermissionError, match="looks like an action"):
        web.web_fill({_el(page, "Source")["ref"]: "Delete my data"}, "w")
    # opened by a click, the menu item is classified like any click: deleting needs the user's approval
    web.web_click(_el(web.web_read("w"), "Actions")["ref"], "w")
    item = _el(web.web_read("w"), "Delete application")
    assert item["role"] == "menuitem"
    with pytest.raises(PermissionError):
        web.web_click(item["ref"], "w")
    assert lb.dialogs and _js(tab, "window.deleted") is False


# ------------------------------------------------------------------------------------------- 2. covered clicks

def test_covered_button_reports_the_cover_and_its_buttons(lb):
    tab = _open(lb, "/covered")["tab_id"]
    page = web.web_read("w")
    with pytest.raises(RuntimeError) as err:
        web.web_click(_el(page, "Apply to this job")["ref"], "w")
    msg = str(err.value)
    allow = _el(page, "Allow all cookies")["ref"]
    assert "covered by a dialog" in msg and "We use cookies" in msg and f"{allow} (Allow all cookies)" in msg
    assert "doesn't force" in msg and _js(tab, "window.clicks") == 0  # nothing went through the cover
    web.web_click(allow, "w")
    out = web.web_click(_el(web.web_read("w"), "Apply to this job")["ref"], "w")
    assert out["clicked"] and _js(tab, "window.clicks") == 1  # past the sticky header, once the dialog is gone


def test_disabled_button_says_so(lb):
    _open(lb, "/covered")
    page = web.web_read("w")
    web.web_click(_el(page, "Decline optional cookies")["ref"], "w")
    with pytest.raises(RuntimeError, match="disabled"):
        web.web_click(_el(web.web_read("w"), "Continue")["ref"], "w")


def test_click_waits_for_a_loading_overlay(lb):
    tab = _open(lb, "/overlay")["tab_id"]
    web.web_click(_el(web.web_read("w"), "Search jobs")["ref"], "w")
    assert _js(tab, "window.clicks") == 1


# ------------------------------------------------------------------------------------------- 3. upload status

def test_upload_in_a_dialog_is_selected_until_add_is_clicked(lb):
    tab = _open(lb, "/uploads")["tab_id"]
    web.web_click(_el(web.web_read("w"), "Add Document")["ref"], "w")
    page = web.web_read("w")
    add = _el(page, "Add")["ref"]
    out = web.web_upload(_el(page, "Choose file")["ref"], str(lb.job / "resume.pdf"), "w")
    assert out["upload_status"] == "selected" and out["uploaded"] is False and out["saved"] is False
    assert f"ref {add}" in out["next"] and out["evidence"]["in_field"]
    clicked = web.web_click(add, "w")
    assert clicked["action"] in ("plain", "attachment") and not lb.dialogs  # adding a file isn't a final step
    assert _js(tab, "docs.textContent") == "resume.pdf"


def test_upload_progress_then_added(lb):
    _open(lb, "/uploads")
    out = web.web_upload(_el(web.web_read("w"), "Resume (uploads by itself)")["ref"], str(lb.job / "resume.pdf"), "w")
    assert out["upload_status"] == "added" and out["uploaded"] and out["evidence"]["name_on_page"]


def test_upload_converting_and_failed(lb, monkeypatch):
    monkeypatch.setattr(web, "UPLOAD_WAIT", 2.0)
    _open(lb, "/uploads")
    page = web.web_read("w")
    conv = web.web_upload(_el(page, "Transcript")["ref"], str(lb.job / "transcript.pdf"), "w")
    assert conv["upload_status"] == "converting" and "still converting" in conv["next"]
    bad = web.web_upload(_el(page, "Writing sample")["ref"], str(lb.job / "sample.pdf"), "w")
    assert bad["upload_status"] == "failed" and "too large" in bad["evidence"]["page_errors"][0]


# ------------------------------------------------------------------------------------ 4. click classification

def test_removing_an_old_resume_needs_no_dialog_but_other_removals_do(lb):
    tab = _open(lb, "/profile")["tab_id"]
    page = web.web_read("w")
    remove_buttons = [e for e in page["elements"] if e.get("text") == "Remove"]
    out = web.web_click(remove_buttons[0]["ref"], "w")  # the one next to old_resume.pdf
    assert out["action"] == "attachment" and not lb.dialogs and _js(tab, "window.removed") == 1
    assert json.loads((lb.dir / "attachments.jsonl").read_text().splitlines()[-1])["button"] == "Remove"
    page = web.web_read("w")
    assert web.web_click(_el(page, "×")["ref"], "w")["action"] == "attachment"  # aria-label "Remove resume"
    page = web.web_read("w")
    with pytest.raises(PermissionError):  # "Remove" next to an education entry: not a file
        web.web_click([e for e in page["elements"] if e.get("text") == "Remove"][0]["ref"], "w")
    with pytest.raises(PermissionError):
        web.web_click(_el(page, "Delete application")["ref"], "w")
    assert len(lb.dialogs) == 2 and _js(tab, "window.removed") == 2


def test_attachment_actions_can_be_turned_off(lb, monkeypatch):
    monkeypatch.setattr(config, "web_attachment_actions", False)
    _open(lb, "/profile")
    with pytest.raises(PermissionError):
        web.web_click(_el(web.web_read("w"), "×")["ref"], "w")
    assert lb.dialogs


def test_save_changes_on_an_unlisted_site_is_a_draft_save(lb):
    _open(lb, "/draft")
    page = web.web_read("w")
    web.web_fill({_el(page, "Project title")["ref"]: "Example project"}, "w")
    out = web.web_click(_el(page, "Save Changes")["ref"], "w")
    assert out["action"] == "draft" and out["draft_saved"] is True and not lb.dialogs
    assert _Site.posts == ["/draft/save"]


@pytest.mark.parametrize("label,kind", [
    ("Remove", "final"), ("Remove resume", "attachment"), ("Replace file", "attachment"),
    ("Remove recommender", "final"), ("Delete account", "final"), ("Withdraw application", "final"),
    ("Upload", "attachment"), ("Add", "attachment"), ("Submit", "final"), ("Remove resume and submit", "final")])
def test_attachment_policy(lb, label, kind):
    """Submit-type buttons (the ones that would otherwise need the dialog)."""
    info = {"tag": "button", "type": "submit", "role": "", "text": label, "aria": "", "tip": "", "id": "", "name": "",
            "href": "", "in_form": True, "action": "https://careers.example.org/profile/files",
            "page_url": "https://careers.example.org/profile",
            "doc_title": "Profile", "heading": "Profile", "near": "", "dialog_text": "", "files_near": True}
    assert web.classify_click(info)[0] == kind


def test_bare_remove_in_a_confirm_dialog(lb):
    base = {"tag": "button", "type": "submit", "role": "", "text": "Remove", "aria": "", "tip": "", "id": "",
            "name": "", "href": "", "in_form": True, "action": "", "page_url": "https://careers.example.org/profile",
            "doc_title": "Profile", "heading": "Profile", "near": "Remove Cancel", "files_near": False}
    ok = {**base, "dialog_text": "Remove this resume? You can upload a new one. Remove Cancel"}
    assert web.classify_click(ok)[0] == "attachment"
    for text in ("Remove this application and all its documents? Remove Cancel",
                 "Remove this referral? Remove Cancel", "Remove this entry? Remove Cancel"):
        assert web.classify_click({**base, "dialog_text": text})[0] == "final", text


# ------------------------------------------------------------------------------- 5. pagination and site errors

def test_next_page_waits_for_the_list_and_reports_website_errors(lb):
    _open(lb, "/jobs")
    out = web.web_click(_el(web.web_read("w"), "Next page")["ref"], "w")
    assert out["page_changed"] and "site_error" not in out
    page = web.web_read("w")
    assert _el(page, "Job 20") and "site_error" not in page  # the slow page-2 list has arrived
    out = web.web_click(_el(page, "Next page")["ref"], "w")
    err = out["site_error"]
    assert err["source"] == "website" and any(f.startswith("500 GET /api/jobs") for f in err["failed_requests"])
    assert "Something went wrong" in err["messages"][0] and "not from LocalBridge" in out["recovery"]
    assert web.web_read("w")["site_error"]["source"] == "website"


def test_website_error_pages_and_localbridge_errors_are_told_apart(lb):
    out = _open(lb, "/down")
    assert out["site_error"]["status"] == 503 and out["site_error"]["source"] == "website"
    with pytest.raises(ValueError, match="Call web_read"):
        web.web_click("999", "w")  # LocalBridge's own: a stale ref


def test_playwright_errors_are_labelled_as_localbridge():
    class TimeoutError(Exception):  # noqa: A001 - stands in for playwright's
        pass
    TimeoutError.__module__ = "playwright._impl._errors"
    err = web._explain(TimeoutError("Timeout 4000ms exceeded.\n=== logs ===\nwaiting"))
    assert isinstance(err, RuntimeError) and str(err).startswith("LocalBridge: the browser step timed out")
    assert "logs" not in str(err)
    plain = ValueError("x")
    assert web._explain(plain) is plain
