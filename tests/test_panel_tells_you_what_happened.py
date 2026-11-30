"""The panel must never do work silently, and never overstate what it checked.

All four defects were REPRODUCED in a real browser (Claude in Chrome) against the shipped panel on
2026-08-13/14, not inferred:

* clicking a row's `verify` redirected to `/?t=…` with no fragment, so the page jumped to the top;
* the result banner renders BELOW the fold, so a verify that CONVICTED a server ("1 tool(s) with
  findings on vault-rag", styled red) was shown on a page that looked unchanged — the product
  found something and the operator could not see it;
* the banner printed only `message` — a naked "done", no subject, no time — while `label` and `at`
  were already stored on the action and simply never rendered;
* nothing expired it: the founder's real `last-action.json` held a result from three days earlier,
  still presented as the state of the machine.

And the one the audit called P0: the Activity headline printed `summary["calls"]` (every call
RECORDED) under the label "calls checked" — 860 "checked" where the CLI said 41 checked and 832
DECLINED. The honest numbers were already in the same dict.
"""
from __future__ import annotations

import pathlib


def test_the_activity_headline_never_calls_a_declined_call_checked():
    from mcpgawk.panel import _activity_headline

    out = _activity_headline({"calls": 873, "checked": 41, "deferred": 832})
    assert "873</b> seen" in out, out
    assert "41</b> checked" in out, out
    assert "832</b> NOT checked" in out, "the declined calls are not stated"
    assert "873</b> calls checked" not in out, "the ~20x overstatement is back"
    assert "warn" in out, "a declined call must be styled as a warning, not as normal"


def test_a_log_without_the_distinction_says_so_rather_than_guessing():
    from mcpgawk.panel import _activity_headline

    out = _activity_headline({"calls": 5, "checked": None, "deferred": 0})
    assert "not " in out and "recorded" in out, out
    assert "checked against" not in out, "it invented a checked count it does not have"


def test_a_completed_banner_carries_its_subject_and_its_time():
    """"done" is not feedback. WHAT finished, and WHEN."""
    from mcpgawk.panel import _action_banner, _now

    html = _action_banner({"running": False, "label": "verify · vault-rag",
                           "message": "1 tool(s) with findings", "rows": [], "at": _now()})
    assert "verify · vault-rag" in html, html
    assert "just now" in html or "min ago" in html, "no timestamp rendered"


def test_a_stale_result_is_not_presented_as_the_current_state():
    from mcpgawk.panel import _action_banner

    old = {"running": False, "label": "login · kite", "message": "done",
           "at": "2026-08-10T13:47:36Z"}
    assert _action_banner(old) == "", "a three-day-old result still rendered as current"


def test_an_undated_result_is_labelled_not_destroyed():
    """The first version of the expiry hid ANY undated banner — and an existing test caught it
    swallowing a real "rescanned" outcome. Losing a verdict is worse than showing an ambiguous
    one; the fix is to say the time is unrecorded, not to hide the result."""
    from mcpgawk.panel import _action_banner

    html = _action_banner({"running": False, "label": "scan", "message": "rescanned", "rows": []})
    assert "rescanned" in html, "an undated result was destroyed"
    assert "unrecorded" in html, "it must SAY the time is unknown"


def test_a_running_action_is_never_treated_as_stale():
    """A fleet verify legitimately runs for minutes; expiring its banner would recreate the exact
    'appears frozen while work happens invisibly' complaint."""
    from mcpgawk.panel import _action_banner

    html = _action_banner({"running": True, "label": "verify · fleet",
                           "message": "", "rows": [], "at": "2026-08-10T13:47:36Z"})
    assert "Running verify · fleet" in html, html


def test_the_post_action_redirect_anchors_at_the_result():
    """Reproduced in a browser: without a fragment the click threw the operator to the top of the
    page and the outcome rendered below the fold. Pinned on the source because the redirect is
    issued deep in the request handler."""
    from pathlib import Path

    src = Path(__file__).parent.parent / "src" / "mcpgawk" / "panel.py"
    text = src.read_text(encoding="utf-8")
    # Both POST redirects go through the one _back URL, which carries the anchor AND the tab
    # the human acted from (tab state dies with a page load — founder, 2026-08-15).
    # done=1 rides the same redirect since the once-only result popup (24 Aug); anchor + tab kept.
    # The URL is built by _post_back since /next (2026-09-05): drive it rather than grep it.
    from mcpgawk import panel
    assert panel._post_back("T", "n3", "") == "/?t=T&tab=n3&done=1#action", \
        "the redirect lost its anchor or its tab"
    assert 'send_header("Location", _back)' in text and "_back = _post_back(" in text
    assert text.count('send_header("Location", _back)') >= 2, \
        "a post-action redirect stopped using the anchored, tab-carrying URL"
    assert 'id="action"' in text, "the anchor target does not exist in the page"


def test_a_blocked_call_is_remembered_beyond_the_display_window():
    """Whether the guard blocked a call to a server asked a 40-row display window, so a server it
    stopped 100 calls ago silently lost the fact while the banner still announced it. Reproduced
    on the founder's fleet 2026-08-14: "Blocked → 0 of 17" beside 10 rendered deny chips. The
    fact is read from the whole log (`denied_servers`). It is no longer a TIER (X5, 2026-11-27):
    the tier is the server's state now, from the hold source."""
    from mcpgawk.panel import _classify, had_blocked_call

    d = {"denied_servers": {"resend"}, "recent_calls": [], "findings": [], "pending": []}
    assert had_blocked_call("resend", d) and not had_blocked_call("other", d)
    assert _classify("resend", "mcp:resend", d) != "blocked", "a past blocked call is not a hold"


def test_the_verify_step_never_counts_more_servers_than_exist():
    """"25 of 11 server(s) watched running" — a numerator above its own denominator, on the step
    representing behavioural verification. `verified_runs` is keyed by every name ever recorded
    (aliases, removed servers); `entries` is what discovery sees now."""
    from mcpgawk.panel import journey_steps

    d = {"entries": {"a": {}, "b": {}},
         "verified_runs": {"a": {"toolsChecked": 3}, "gone": {"toolsChecked": 9},
                           "alias": {"toolsChecked": 1}},
         "store": {"servers": {}}, "pending": [], "findings": [], "recent_calls": [],
         "hooks": {}, "adapters": {}, "unscannable": [], "observed": {}}
    fact = next(s["fact"] for s in journey_steps(d) if s["key"] == "verify")
    assert fact.startswith("1 of 2 "), fact


def test_the_blocked_banner_names_where_those_servers_are():
    """The alarm said "blocked right now" and the servers carry the Changed tier — so the user
    filtered by Blocked and found nothing. The alarm must name its own subject's location."""
    from mcpgawk.panel import next_best_action

    text, tier = next_best_action({"pending": ["mcp:resend"], "findings": [], "hooks": {},
                                   "adapters": {}, "entries": {}, "store": {"servers": {}}})
    assert tier == "bad"
    assert "Changed" in text, text


def test_a_server_with_no_oauth_is_refused_fast_not_hung(tmp_path, monkeypatch):
    """The founder's actual complaint: "Running login · kite… " forever. Measured 2026-08-14 —
    `kite` answers `initialize` 200 with no auth challenge and 404s both OAuth discovery documents.
    Its sign-in is IN-BAND (one of its own tools returns a broker link), so there was never a
    browser flow to run; the panel started one anyway and sat for 330 seconds before blaming the
    sign-in. The button must now answer in seconds, with the reason."""
    from mcpgawk import panel

    monkeypatch.setattr(panel, "_oauth_unsupported_reason",
                        lambda url: "it answers without asking us to authenticate")
    # No in-band login tool either — the refusal path under test is the server that has NEITHER
    # flow. kite-class servers (in-band login tool) are covered by the test below.
    from mcpgawk import remote_login as _rl
    monkeypatch.setattr(_rl, "inband_login", lambda url=None, **kw: None)
    # The in-band path is now the CLI's own `scan --sign-in` as a child (2026-09-04); a server
    # with no login tool makes that child say so and exit. Faked — a test must NEVER launch the
    # real fleet (one did, on 2026-09-04, and opened two real kite sessions).
    monkeypatch.setattr(panel, "_run_signin_cli",
                        lambda name: _fake_signin_child(tmp_path, "mcpgawk scan --sign-in: kite "
                                                        "does not sign in through a login tool "
                                                        "of its own — scanning it the ordinary "
                                                        "way.\n", exited=True))

    def must_not_run(*a, **k):                       # noqa: ANN002, ANN003
        raise AssertionError("a login subprocess was started for a server with no OAuth")

    monkeypatch.setattr(panel, "_run_login_cli", must_not_run)
    # `run_login` imports these INSIDE the function, so patch the modules themselves.
    from mcpgawk import discover, remote_login
    monkeypatch.setattr(discover, "discover_servers",
                        lambda *a, **k: {"kite": {"url": "https://mcp.kite.trade/mcp"}})
    monkeypatch.setattr(remote_login, "login_url",
                        lambda entry, name="", path=None: "https://mcp.kite.trade/mcp")
    res = panel.run_login("kite")
    assert res["ok"] is False
    assert "does not offer a browser sign-in" in res["message"], res["message"]


def test_a_bare_403_is_not_mistaken_for_an_auth_challenge():
    """kite answers curl 200 and urllib 403 (a Cloudflare bot block). Reading that 403 as "it
    challenged us" is what kept the dead button on screen — the RFC signal is WWW-Authenticate."""
    import urllib.error

    from mcpgawk import panel

    class _Blocked(urllib.error.HTTPError):
        def __init__(self):
            super().__init__("u", 403, "Forbidden", {}, None)   # no WWW-Authenticate

    def fake_urlopen(req, timeout=0):                # noqa: ANN001, ARG001
        raise _Blocked()

    import urllib.request
    real = urllib.request.urlopen
    urllib.request.urlopen = fake_urlopen
    try:
        reason = panel._oauth_unsupported_reason("https://mcp.kite.trade/mcp")
    finally:
        urllib.request.urlopen = real
    assert reason, "a bare 403 was treated as an OAuth challenge"


class _FakeSigninChild:
    """Stands in for the `scan --sign-in` child: a log that already holds the given text, a pipe
    that records what the panel writes, and an exit the test controls."""
    def __init__(self, exited: bool) -> None:
        import io

        class _Pipe(io.StringIO):
            """Keeps its value after close(), which the panel calls once it has written."""
            def close(self) -> None:
                self.closed_value = self.getvalue()
                super().close()
            def written(self) -> str:
                return getattr(self, "closed_value", None) if self.closed else self.getvalue()
        self.stdin = _Pipe()
        self._exited = exited
        self.returncode = 1 if exited else None
        self.killed = False
    def poll(self):
        return self.returncode
    def wait(self, timeout=None):
        self.returncode = 1
        return 1
    def kill(self):
        self.killed = True
        self.returncode = -9


def _fake_signin_child(tmp_path, log_text: str, exited: bool):
    log = tmp_path / "signin.log"
    log.write_text(log_text, encoding="utf-8")
    return _FakeSigninChild(exited), str(log)


def test_a_server_with_an_inband_login_tool_gets_a_real_link_and_a_done_button(tmp_path, monkeypatch):
    """[FOUNDER] 2026-08-14: "every time kite connects me to the webpage and i need to provide
    access" — and Revolut X does the same. These servers sign in through their OWN login tool,
    which returns the authorisation URL. The panel makes that call — through the CLI's own
    `scan --sign-in` child since 2026-09-04 — puts the link on the banner, and HOLDS the child for
    the "I have signed in" click, because the link-only version let the session close having
    measured nothing ([FOUNDER] 2026-09-04: "when i signed in to kite successfully still it shows
    the login to kite tile")."""
    from mcpgawk import discover, panel, remote_login

    monkeypatch.setattr(panel, "_oauth_unsupported_reason", lambda url: "no oauth")
    link = "https://mcp.kite.trade/authorize?session_id=abc"
    monkeypatch.setattr(panel, "_run_signin_cli",
                        lambda name: _fake_signin_child(
                            tmp_path, f"kite says:\nWARNING: markets.\nOpen this and sign in. It "
                                      f"is bound to the session kept open for the sign-in:\n\n  {link}\n"
                                      f"  If it doesn't open, paste this into a browser:\n    {link}\n",
                            exited=False))
    monkeypatch.setattr(panel, "_open_login_in_browser", lambda url: None)
    monkeypatch.setattr(discover, "discover_servers",
                        lambda *a, **k: {"kite": {"url": "https://mcp.kite.trade/mcp"}})
    monkeypatch.setattr(remote_login, "login_url",
                        lambda entry, name="", path=None: "https://mcp.kite.trade/mcp")
    panel._ACTION.update(running=False, label="login · kite", message="", rows=[],
                         notice="", login_url="", signin_pending="", at=panel._now())
    with panel._SIGNIN_LOCK:
        panel._SIGNIN_CHILD.clear()
    res = panel.run_login("kite")
    assert res["ok"] is True
    assert "sign-in link is ready" in res["message"], res["message"]
    assert "I have signed in" in res["message"], "the user must be told the click is the next step"
    assert panel._ACTION.get("signin_pending") == "kite"
    assert panel._SIGNIN_CHILD.get("name") == "kite", "the child must be HELD for the click"
    state = {**dict(panel._ACTION), "running": False, "label": "login · kite",
             "message": res["message"], "at": panel._now()}
    banner = panel._action_banner(state, token="tok") if "token" in \
        panel._action_banner.__code__.co_varnames else panel._action_banner(state)
    assert link in banner, "the authorisation link must be ON the banner, not in a log"
    if "token" in panel._action_banner.__code__.co_varnames:
        assert 'value="login-done"' in banner, "the done button must be on the banner"

    # The click: one newline to the child, then the child's own words come back.
    child = panel._SIGNIN_CHILD["proc"]
    log = pathlib.Path(panel._SIGNIN_CHILD["log_path"])
    log.write_text(log.read_text(encoding="utf-8") +
                   "  signed in — You are already logged in as X\n"
                   "  measured kite through the signed-in session: 22 tools\n", encoding="utf-8")
    done = panel.run_login_done("kite")
    assert child.stdin.written() == "\n", "the click must be the child's Enter, nothing else"
    assert done["ok"] is True, done
    assert "22 tools" in done["message"] and "logged in as X" in done["message"]
    assert not panel._SIGNIN_CHILD, "the held child is released once measured"


def test_done_with_nothing_held_says_so(monkeypatch):
    from mcpgawk import panel
    with panel._SIGNIN_LOCK:
        panel._SIGNIN_CHILD.clear()
    res = panel.run_login_done("kite")
    assert res["ok"] is False and "no sign-in is waiting" in res["message"]


def test_a_sign_in_the_server_did_not_accept_is_reported_in_its_words(tmp_path, monkeypatch):
    from mcpgawk import panel
    proc, log = _fake_signin_child(
        tmp_path, "mcpgawk scan --sign-in: kite does not consider this session signed in "
                  "(Please log in first) — scanning it the ordinary way instead.\n", exited=False)
    with panel._SIGNIN_LOCK:
        panel._SIGNIN_CHILD.clear()
        panel._SIGNIN_CHILD.update(name="kite", proc=proc, log_path=log,
                                   url="https://mcp.kite.trade/mcp", started=panel._now())
    res = panel.run_login_done("kite")
    assert res["ok"] is False and "does not consider this session signed in" in res["message"]


def test_a_sign_in_session_that_ended_is_reported_in_the_clis_words(tmp_path, monkeypatch):
    """The CLI prints remote_login's own HeldSessionEnded message (cli.py, scan --sign-in) and the
    panel finds that line by the phrase the message names the session with. Built from the real
    exception, so a reword of one side cannot leave the other matching nothing."""
    from mcpgawk import panel, remote_login
    words = remote_login.SESSION_KEPT_OPEN
    try:
        raise remote_login.HeldSessionEnded(f"{words} ended while it was being used: closed")
    except remote_login.HeldSessionEnded as e:
        line = f"mcpgawk scan --sign-in: kite: {e} — scanning it the ordinary way instead.\n"
    proc, log = _fake_signin_child(tmp_path, line, exited=False)
    with panel._SIGNIN_LOCK:
        panel._SIGNIN_CHILD.clear()
        panel._SIGNIN_CHILD.update(name="kite", proc=proc, log_path=log,
                                   url="https://mcp.kite.trade/mcp", started=panel._now())
    res = panel.run_login_done("kite")
    assert res["ok"] is False and words in res["message"], res
    assert "held" not in res["message"], res



def test_guided_setup_runs_the_servers_own_steps(monkeypatch):
    """Reciting "run the generate_keypair tool" at a user with no way to run it is a dead end
    ([FOUNDER] 2026-08-14: "it is not working"). The click now RUNS the server's keygen tool; the
    public key lands on the banner beside a form that finishes the job with the pasted API key —
    which travels POST -> tool call and is never stored."""
    from mcpgawk import discover, dxt, panel, remote_login

    entry = {"command": "node", "args": ["x.js"], "_manifest_dir": "/tmp"}
    monkeypatch.setattr(discover, "discover_servers", lambda *a, **k: {"Revolut X": entry})
    monkeypatch.setattr(dxt, "resolve_for_launch", lambda e: dict(e))
    monkeypatch.setattr(remote_login, "login_url", lambda e, name="", path=None: "")
    monkeypatch.setattr(remote_login, "inband_setup",
                        lambda c, a, e, step, value=None, timeout=40.0:
                        ("pubkey", "-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----"))
    panel._ACTION.update(running=False, label="login · Revolut X", message="", rows=[],
                         notice="", login_url="", setup_text="", setup_key="", at=panel._now())
    res = panel.run_login("Revolut X")
    assert res["ok"] is True and "keypair ready" in res["message"], res

    tokened = panel._action_banner({**dict(panel._ACTION), "running": False,
                                    "label": "login · Revolut X", "message": res["message"],
                                    "at": panel._now()}, token="secret-tok")
    assert "BEGIN PUBLIC KEY" in tokened, "the public key must be ON the banner to copy"
    assert "data-copy=" in tokened, "the Copy-key button is missing"
    assert 'name="act" value="login-configure"' in tokened, "the finish form is missing"
    assert 'type="password"' in tokened, "the API key input must not echo"

    bare = panel._action_banner({**dict(panel._ACTION), "running": False,
                                 "label": "login · Revolut X", "message": res["message"],
                                 "at": panel._now()})
    assert "login-configure" not in bare, "a tokenless viewer must not get the action form"


def test_setup_flow_renders_for_a_human():
    """The server's setup text is a prompt aimed at an AI client. The panel renders it for a
    PERSON: the key in its own copyable block, machine-directed steps dropped, the user's own
    steps kept verbatim — and if nothing parses, the raw text still renders (losing information
    is worse than losing polish)."""
    from mcpgawk import panel

    text = ("Display the public key below to the user.\n"
            "-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----\n"
            "1. Copy the public key and paste it back here.\n"
            "2. Go to Settings -> API Keys on the website & register it.\n"
            "3. Run 'configure_api_key' with the resulting key.\n")
    html = panel._setup_flow_html(text)
    assert "data-copy=" in html and "BEGIN PUBLIC KEY" in html
    assert "Go to Settings -&gt; API Keys" in html, "the user-directed step must survive, escaped"
    assert "configure_api_key" not in html, "machine-directed steps must be dropped"
    assert "Copy the public key and paste it back here" not in html, \
        "steps the UI replaces must be dropped"
    assert "Paste the API key" in html, "the paste-form must be introduced as the last step"

    unparseable = "Contact support to enable API access & retry."
    fallback = panel._setup_flow_html(unparseable)
    assert "Contact support to enable API access &amp; retry." in fallback, \
        "unparseable text must render raw (escaped), never vanish"


def test_configure_reports_the_servers_own_verdict(monkeypatch):
    from mcpgawk import discover, dxt, panel, remote_login

    entry = {"command": "node", "args": ["x.js"]}
    monkeypatch.setattr(discover, "discover_servers", lambda *a, **k: {"Revolut X": entry})
    monkeypatch.setattr(dxt, "resolve_for_launch", lambda e: dict(e))
    calls = []

    def fake_setup(c, a, e, step, value=None, timeout=40.0):
        calls.append((step, value))
        return ("status", "Configured! Authentication is working.")

    monkeypatch.setattr(remote_login, "inband_setup", fake_setup)
    res = panel.run_login_configure("Revolut X", "rk-live-PASTED")
    assert calls == [("configure", "rk-live-PASTED")], "the pasted key must reach the tool"
    assert res["ok"] is True
    assert not panel._ACTION.get("setup_text"), "the spent flow must clear its state"


def test_a_scaffolding_tool_is_never_mistaken_for_a_sign_in_surface(monkeypatch):
    """browserstack, live (founder, 2026-08-14): bare "setup" matched
    `setupBrowserStackAutomateTests`, the panel called it with {}, and the raw argument-validation
    dump rendered as "sign-in steps". Two contracts, pinned separately: generic words are not
    auth shapes, and an ERROR result is never a sign-in surface."""
    from mcpgawk import panel

    entry = {"command": "npx", "args": ["browserstack-mcp"], "env": {"BROWSERSTACK_ACCESS_KEY": "x"}}

    class _FakeStore:
        @staticmethod
        def load():
            return {"servers": {"mcp:bs": {
                "aliases": ["browserstack"],
                "approved": {"tools": {"setupBrowserStackAutomateTests": "h1",
                                       "runTestsOnBrowserStack": "h2"}}}}}

    monkeypatch.setattr(panel, "history", _FakeStore, raising=False)
    from mcpgawk import history as real_history
    monkeypatch.setattr(real_history, "load", _FakeStore.load)
    assert panel._login_button_applicable(entry, "browserstack") is False, \
        "a test scaffolder put a sign-in button on an env-key server again"


def test_an_error_result_falls_through_to_the_honest_refusal():
    """The error-shape guard in remote_login: 'MCP error -32602: …' is a wrong-tool symptom, not
    guidance for the user."""
    from mcpgawk.remote_login import _INBAND_STATUS_NAMES

    assert "setup" not in _INBAND_STATUS_NAMES, "the greedy matcher is back"
    assert all("auth" in n or "login" in n for n in _INBAND_STATUS_NAMES), \
        "every status name must carry auth semantics"


def test_sign_in_button_carries_the_fleet_name_never_None(monkeypatch):
    """figma — a remote server with no store entry — rendered a sign-in button whose hidden key
    was the literal string 'None' (its absent store key), a dead button that failed with
    "no server named 'None'" when the founder clicked it (driven live 2026-08-14). run_login
    addresses by fleet NAME, so the form must carry the name.

    The fixture host moved off mcp.figma.com on 2026-09-08: Figma is now a known vendor wall and
    gets NO sign-in button at all, which is its own contract in
    tests/test_signed_in_is_visible.py. The invariant pinned here — a button that exists carries
    the fleet name, never a stringified None — is unchanged, and needs a server that qualifies.
    """
    from mcpgawk import panel, remote_login

    monkeypatch.setattr(remote_login, "login_url",
                        lambda entry, name="", path=None: "https://x.example/authorize")
    monkeypatch.setattr(remote_login, "stored_access_token", lambda url: None)
    html = panel.render(
        {"entries": {"nova": {"url": "https://mcp.nova.example/mcp"}},
         "store": {"servers": {}}, "pending": [], "findings": [], "recent_calls": [],
         "hooks": {}, "adapters": {}, "unscannable": [], "observed": {}},
        token="tok", action=None)
    assert 'value="None"' not in html, "a Python None leaked into a form key"
    import re as _re
    login_forms = [f for f in _re.findall(r"<form(?:(?!</form>).)*?</form>", html, _re.S)
                   if 'value="login"' in f]
    assert login_forms, "the qualifying remote server got no sign-in button"
    assert any('name="key" value="nova"' in f for f in login_forms), \
        "the sign-in form must carry the fleet name run_login resolves"


def test_a_stale_monitor_row_is_history_not_coverage():
    """Founder's tab audit 2026-08-15: 8 local servers last checked 13 days earlier rendered as
    green "checked" under "11 watched · RUNNING". Locals are excluded from polling by default
    (polling one spawns it with its config's credentials) — a row the daemon is not re-checking
    must say so, and the headline must not count it as watched."""
    from datetime import datetime, timedelta, timezone

    import pytest

    # This exercises the monitor pane with monitoring INSTALLED, which panel._monitor_pane only
    # reaches when the paid engine is present (it returns early otherwise) — and there it imports
    # gawk_platform.monitor.status. Skip in the free/public copy, which has no paid engine; the
    # canonical/paid run covers it.
    pytest.importorskip("gawk_platform.monitor.status")

    from mcpgawk.panel import _monitor_pane

    now = datetime.now(timezone.utc)
    fresh = (now - timedelta(minutes=30)).isoformat()
    old = (now - timedelta(days=13)).isoformat()
    pane = _monitor_pane({
        "installed": True, "running": True, "since": "2026-08-14T16:34:59",
        "db_present": True,
        "servers": [
            {"server_id": "brandfetch", "last_ok": True, "has_baseline": True,
             "open_alerts": 1, "last_check": fresh},
            {"server_id": "kite", "last_ok": True, "has_baseline": True,
             "open_alerts": 0, "last_check": old},
        ]})
    assert "stale — not being re-checked" in pane, "a 13-day-old check rendered as coverage"
    assert "1 server(s) watched live" in pane, pane[:400]
    assert "1 stale" in pane
    assert "--include-local" in pane, "the way to actually poll locals must be named"
    # The fresh row keeps its honest green.
    assert '<span class="chip ok">checked</span>' in pane


def test_schema_only_drift_never_renders_as_blocked(changed_server):
    """The hook denies by tool-name projection, so a schema-only change leaves every call
    passing — the Decisions chip said "Blocked" anyway (browserstack, live 2026-08-15).
    Claiming enforcement that is not happening is the worst lie a security product renders.
    Since F1 (29 Nov 2026) the chip is hold.py's answer over the store on disk, in the founder's
    words: two servers approved by a person, then one schema-only change and one added tool."""
    from mcpgawk import panel

    changed_server.add("schema-only", "optional-param")
    changed_server.add("tools-added", "tool-added")
    html = panel.render(
        {"entries": {}, "store": changed_server.load(), "store_path": changed_server.path,
         "pending": ["mcp:schema-only", "mcp:tools-added"],
         "findings": [], "recent_calls": [], "hooks": {}, "adapters": {},
         "hook_health": {"claude-code": "ok"},
         "unscannable": [], "observed": {}},
        token="tok", action=None)
    import re as _re
    rows = {m.group(1): m.group(0) for m in
            _re.finditer(r"<tr><td class=\"nm\">([\w-]+)(?:<br>|</td>)(?:(?!</tr>).)*</tr>", html,
                         _re.S)}
    assert "Changed, still passing" in rows.get("schema-only", ""), \
        "schema-only drift claimed enforcement"
    assert "Held" not in rows.get("schema-only", "") and "tool blocked" not in rows["schema-only"]
    assert "Changed: 1 tool blocked, the rest still pass" in rows.get("tools-added", ""), \
        "a genuinely blocked drift lost its chip"
    assert "export_all: not in the approved baseline" in rows["tools-added"]


def test_gateway_setup_writes_configs_but_never_a_secret_and_never_twice(monkeypatch, tmp_path):
    """[FOUNDER] 2026-08-15: "provide the option to configure the gateway". The affordance does
    the work — backends from the live fleet, env values as ${VAR} placeholders, principals file
    0600 — and hands over one command. It never starts a process (credential custody is the
    human's act, the approve invariant) and never overwrites what it generated."""
    from mcpgawk import panel

    monkeypatch.setattr(panel, "behaviour_profile_path", lambda: tmp_path / "behaviour.json")
    from mcpgawk import discover
    monkeypatch.setattr(discover, "discover_servers", lambda *a, **k: {
        "browserstack": {"command": "node", "args": ["bs.js"],
                         "env": {"BROWSERSTACK_ACCESS_KEY": "real-secret-value",
                                 "BROWSERSTACK_CONFIG_DIR": "/Users/x/.config/bs"}},
        "figma": {"url": "https://mcp.figma.com/mcp"},
        "pencil": {},                                    # nothing to launch or reach — folds
    })
    res = panel.run_gateway_setup()
    assert res["ok"], res
    cfg = (tmp_path / "gateway" / "gateway.yaml").read_text()
    pr = (tmp_path / "gateway" / "principals.json").read_text()
    assert "real-secret-value" not in cfg + pr, "a fleet secret reached the generated config"
    assert "${BROWSERSTACK_ACCESS_KEY}" in cfg, "env must become a placeholder, not vanish"
    # A non-secret env value is written literally — demanding an export for a config path made
    # the gateway refuse to start on values Desktop itself launches with (2026-08-15).
    assert '"/Users/x/.config/bs"' in cfg, "a non-secret env value must be written literally"
    assert "${BROWSERSTACK_CONFIG_DIR}" not in cfg
    assert "https://mcp.figma.com/mcp" in cfg
    assert "pencil" in cfg and "NOT included" in cfg, "un-backable servers must fold with names"
    assert "listen: 127.0.0.1:8080" in cfg, "the generated gateway must bind loopback"
    from test_owner_only_is_a_posix_promise import assert_owner_only
    assert_owner_only(tmp_path / "gateway" / "principals.json")
    assert "enforce serve" in res["message"], "the one command must be handed over"

    again = panel.run_gateway_setup()
    assert again["ok"] and "already generated" in again["message"], \
        "a re-click must not overwrite the operator's edited configs"


def test_gateway_setup_never_writes_a_url_embedded_credential(monkeypatch, tmp_path):
    """Caught on the feature's FIRST live run (2026-08-15): brandfetch's fleet URL embeds
    ?apiKey=… and the generator wrote it verbatim — the same credentials-in-URLs class as the
    monitor-alert leak. A credential-bearing URL folds with a reason; the secret never reaches
    the file."""
    from mcpgawk import discover, panel

    monkeypatch.setattr(panel, "behaviour_profile_path", lambda: tmp_path / "behaviour.json")
    monkeypatch.setattr(discover, "discover_servers", lambda *a, **k: {
        "brandfetch": {"url": "https://mcp.brandfetch.io/mcp?clientId=abc&apiKey=SECRETVALUE"},
        "figma": {"url": "https://mcp.figma.com/mcp"},
    })
    res = panel.run_gateway_setup()
    assert res["ok"], res
    cfg = (tmp_path / "gateway" / "gateway.yaml").read_text()
    assert "SECRETVALUE" not in cfg, "a URL-embedded credential reached the generated config"
    assert "brandfetch" in cfg and "embeds a credential" in cfg, \
        "the folded server must be named with the reason"
    assert "https://mcp.figma.com/mcp" in cfg, "a clean URL backend must still be included"


def test_gateway_setup_resolves_dxt_placeholders_or_folds(monkeypatch, tmp_path):
    """Caught on the founder's first real start attempt (2026-08-15): Revolut X's raw entry
    carries ${__dirname} (a Desktop-extension placeholder, not an env var) and the gateway's
    loader rightly refused to start. The generator resolves the entry the way the scan path
    does; anything still carrying a placeholder folds with a reason."""
    from mcpgawk import discover, dxt, panel

    monkeypatch.setattr(panel, "behaviour_profile_path", lambda: tmp_path / "behaviour.json")
    monkeypatch.setattr(discover, "discover_servers", lambda *a, **k: {
        "Revolut X": {"command": "node", "args": ["${__dirname}/server.js"],
                      "_manifest_dir": "/x"},
        "stubborn": {"command": "node", "args": ["${mystery}/s.js"]},
    })
    monkeypatch.setattr(dxt, "resolve_for_launch", lambda e: (
        {"command": "node", "args": ["/resolved/path/server.js"]}
        if "${__dirname}/server.js" in (e.get("args") or []) else e))
    res = panel.run_gateway_setup()
    assert res["ok"], res
    cfg = (tmp_path / "gateway" / "gateway.yaml").read_text()
    assert "/resolved/path/server.js" in cfg, "the dxt-resolved launch must be written"
    assert "${__dirname}" not in cfg, "a dxt placeholder reached the generated config"
    assert "stubborn" in cfg and "unresolved placeholders" in cfg, \
        "an unresolvable entry must fold with its reason"


def test_gateway_start_reports_the_childs_own_last_words_or_that_it_is_up(monkeypatch, tmp_path):
    """[FOUNDER] 2026-08-15: the tokened click IS the consent — one press generates (if
    needed) and starts the gateway detached, same model as monitor-start. Fail-closed stays:
    a child that dies in its first second has its OWN words put on the banner."""
    import subprocess

    from mcpgawk import discover, panel

    monkeypatch.setattr(panel, "behaviour_profile_path", lambda: tmp_path / "behaviour.json")
    monkeypatch.setattr(panel, "gateway_status", lambda *a, **k: {"live": {}})
    monkeypatch.setattr(discover, "discover_servers", lambda *a, **k: {
        "figma": {"url": "https://mcp.figma.com/mcp"}})

    class DeadChild:
        pid = 4242
        returncode = 2
        def poll(self):
            return 2
    def dead_popen(cmd, stdout=None, stderr=None, start_new_session=False):
        stdout.write(b"mcpgawk enforce: --gateway-config: X is not set in the environment\n")
        stdout.flush()
        return DeadChild()
    monkeypatch.setattr(subprocess, "Popen", dead_popen)
    res = panel.run_gateway_start()
    assert not res["ok"]
    assert "not set in the environment" in res["message"], \
        "the child's own last words must reach the banner"

    class LiveChild:
        pid = 4243
        def poll(self):
            return None
    monkeypatch.setattr(subprocess, "Popen",
                        lambda *a, **k: LiveChild())
    res = panel.run_gateway_start()
    assert res["ok"] and "4243" in res["message"] and "RUNNING" in res["message"]

    # And never a second gateway on top of a live one.
    monkeypatch.setattr(panel, "gateway_status",
                        lambda *a, **k: {"live": {"listen": "http://127.0.0.1:8080/mcp"}})
    res = panel.run_gateway_start()
    assert not res["ok"] and "already running" in res["message"]


def test_a_signin_server_fronted_by_a_live_gateway_is_verified_through_it(monkeypatch, tmp_path):
    """[FOUNDER] 2026-08-15, generalised: a session-bound sign-in server the live gateway already
    fronts must be verified THROUGH the gateway (no colliding second spawn; the in-band sign-in
    authenticates the gateway's own persistent session). The config the engine receives points
    at the gateway URL with the backend prefix — never a local command."""
    import json as _json

    from mcpgawk import discover, dxt, panel, remote_login, verify as _verify

    monkeypatch.setattr(panel, "behaviour_profile_path", lambda: tmp_path / "behaviour.json")
    (tmp_path / "gateway").mkdir()
    (tmp_path / "gateway" / "gateway.yaml").write_text(
        "backends:\n  kite:\n    command: npx\n    args: [\"mcp-remote\", \"https://mcp.kite.trade/mcp\"]\n")
    monkeypatch.setattr(panel, "gateway_status",
                        lambda *a, **k: {"live": {"listen": "127.0.0.1:8080"}})
    monkeypatch.setattr(discover, "discover_servers", lambda *a, **k: {
        "kite": {"command": "npx", "args": ["mcp-remote", "https://mcp.kite.trade/mcp"]}})
    monkeypatch.setattr(dxt, "resolve_for_launch", lambda e: dict(e))
    # kite qualifies for sign-in (its store record carries a login tool).
    monkeypatch.setattr(remote_login, "login_url", lambda e, name="", path=None: "")
    monkeypatch.setattr(panel, "_login_button_applicable", lambda entry, name="": True)
    monkeypatch.setattr(_verify, "unavailable_reason", lambda: None)

    captured = {}

    def fake_engine(argv, timeout=None):
        cfg_path = argv[0]
        captured["cfg"] = _json.loads(open(cfg_path).read())
        return 2, "kite: incomplete"
    monkeypatch.setattr(_verify, "run_captured", fake_engine)

    panel.run_verify_fleet("kite")
    spec = captured["cfg"]["mcpServers"]["kite"]
    assert "command" not in spec, "a gateway-fronted sign-in server was spawned locally again"
    assert spec.get("backendPrefix") == "kite"
    assert spec["url"].startswith("http://127.0.0.1:8080") and spec["url"].endswith("/mcp")


def test_without_a_live_gateway_a_signin_server_is_still_verified_locally(monkeypatch, tmp_path):
    """The routing is opportunistic: no gateway, or the gateway does not front this server, and
    verify spawns its own copy exactly as before — the direct in-band dance still applies."""
    import json as _json

    from mcpgawk import discover, dxt, panel, remote_login, verify as _verify

    monkeypatch.setattr(panel, "behaviour_profile_path", lambda: tmp_path / "behaviour.json")
    monkeypatch.setattr(panel, "gateway_status", lambda *a, **k: {"live": None})
    monkeypatch.setattr(discover, "discover_servers", lambda *a, **k: {
        "kite": {"command": "npx", "args": ["mcp-remote", "https://mcp.kite.trade/mcp"]}})
    monkeypatch.setattr(dxt, "resolve_for_launch", lambda e: dict(e))
    monkeypatch.setattr(remote_login, "login_url", lambda e, name="", path=None: "")
    monkeypatch.setattr(panel, "_login_button_applicable", lambda entry, name="": True)
    monkeypatch.setattr(_verify, "unavailable_reason", lambda: None)

    captured = {}
    monkeypatch.setattr(_verify, "run_captured",
                        lambda argv, timeout=None: (captured.update(
                            cfg=_json.loads(open(argv[0]).read())) or (2, "x")))
    panel.run_verify_fleet("kite")
    spec = captured["cfg"]["mcpServers"]["kite"]
    assert spec.get("command") == "npx", "a local sign-in server lost its own-spawn path"
    assert "backendPrefix" not in spec


def test_the_session_log_is_one_dated_stream_newest_first(monkeypatch, tmp_path):
    """[FOUNDER] 2026-08-15: "where are the session logs getting updated and shown" — the
    record existed in runs.db, monitor.db and verify-runs/ and NO surface streamed it. The log
    merges all three, newest first, with absolute timestamps (a relative time would re-render
    every second and the /events diff would never settle)."""
    import types

    from mcpgawk import panel, runlog

    run = types.SimpleNamespace(kind="verify", target="kite", status="ok",
                                started_at="2026-08-15T06:58:49Z", summary="")
    monkeypatch.setattr(runlog, "list_runs", lambda **kw: [run])
    # The stream skips the run registry when no db exists (a never-run machine is not an error);
    # this machine has recorded runs, so the registry file is present.
    registry = tmp_path / "runs.db"
    registry.write_bytes(b"")
    monkeypatch.setattr(runlog, "default_path", lambda: registry)
    monkeypatch.setattr(panel, "monitor_status", lambda home=None: {
        "running": True, "since": "2026-08-15T07:22:00Z",
        "alerts": [{"server": "resend", "kind": "drift", "detail": "x",
                    "raised_at": "2026-08-15T07:30:00Z", "state": "pending"}],
        "servers": [{"server_id": "browserstack", "last_check": "2026-08-15T07:25:00Z",
                     "last_ok": True}]})
    rd = tmp_path / "verify-runs"
    (rd / "2026-08-15T06-58-49Z").mkdir(parents=True)
    monkeypatch.setattr(panel, "verify_runs_dir", lambda: rd)

    lines = panel.session_log_lines()
    texts = [ln["text"] for ln in lines]
    assert any("verify kite" in t for t in texts), "a recorded run is missing from the stream"
    assert any("alert · resend" in t for t in texts), "a raised alert is missing"
    assert any("monitor checked browserstack" in t for t in texts), "a sweep row is missing"
    assert any("evidence archived" in t for t in texts), "an archived run dir is missing"
    whens = [ln["when"] for ln in lines if ln["when"]]
    assert whens == sorted(whens, reverse=True), "the stream must be newest first"
    html = panel._session_log_html(lines)
    assert "slrow" in html and panel._local_stamp("2026-08-15T07:30:00Z") in html, \
        "rendered in this machine's local clock, dated (walk 2026-09-05)"


def test_the_page_seeds_the_session_log_so_live_is_never_blank(monkeypatch):
    """A sweep is on a 300s cycle; an empty pane that only fills on the first live event reads
    as broken for five minutes — the exact complaint the surface answers. The page must carry
    the same fragment the /events stream later replaces."""
    from mcpgawk import panel

    monkeypatch.setattr(panel, "session_log_lines",
                        lambda limit=30: [{"when": "2026-08-15T07:00:00Z",
                                           "text": "verify kite · ok", "level": "ok"}])
    html = panel.render(
        {"entries": {}, "store": {"servers": {}}, "pending": [], "findings": [],
         "recent_calls": [], "hooks": {}, "adapters": {}, "unscannable": [], "observed": {}},
        token="", action=None)
    assert 'id="slog"' in html, "the session log pane is missing from the page"
    assert "verify kite · ok" in html, "the seeded rows never reached the page"


def test_a_scrolling_table_is_reachable_by_wheel_keyboard_and_screen_reader(monkeypatch):
    """[FOUNDER] 2026-08-15, twice: "the horizontal scroll is not even there in findings" /
    "it is not scrollable". overflow:auto alone is invisible on macOS (no scrollbar until a
    horizontal gesture a plain mouse cannot make) — so every scroll region must paint its
    scrollbar, take keyboard focus, and name itself to a screen reader."""
    from mcpgawk import panel

    monkeypatch.setattr(panel, "session_log_lines", lambda limit=30: [])
    html = panel.render(
        {"entries": {}, "store": {"servers": {}}, "pending": [], "findings": [],
         "recent_calls": [], "hooks": {}, "adapters": {}, "unscannable": [], "observed": {}},
        token="", action=None)
    import re as _re
    regions = _re.findall(r'<div class="tscroll"[^>]*>', html)
    assert regions, "the scroll regions vanished from the page"
    for r in regions:
        assert 'tabindex="0"' in r, f"keyboard-unreachable scroll region: {r}"
        assert 'role="region"' in r and "aria-label" in r, f"unnamed scroll region: {r}"
    assert "::-webkit-scrollbar" in html and "scrollbar-width:thin" in html, \
        "the scrollbar must be painted, not left to a hidden-until-gesture default"
    assert "markScrollables" in panel._PANEL_JS, "the there-is-more fade lost its updater"


def test_a_run_whose_recorder_died_says_interrupted_not_running(monkeypatch):
    """Found live 2026-08-15: a panel restart killed an in-flight fleet verify and the
    Evidence row (and session log line) would have claimed "running" forever — the recording
    process was gone. A running status is only believed while its recorder's pid is alive on
    this host."""
    import socket
    import types

    from mcpgawk import panel, runlog

    dead = types.SimpleNamespace(kind="verify", target="fleet", status="running",
                                 started_at="2026-08-15T07:45:21Z", summary="",
                                 host=socket.gethostname(), pid=99999999)
    monkeypatch.setattr(runlog, "list_runs", lambda **kw: [dead])
    monkeypatch.setattr(runlog, "default_path", lambda: __file__)  # any existing file
    monkeypatch.setattr(panel, "monitor_status", lambda home=None: {})
    monkeypatch.setattr(panel, "verify_runs_dir", lambda: panel.Path("/nonexistent"))

    lines = panel.session_log_lines()
    assert any("verify fleet-wide · interrupted" in ln["text"] for ln in lines), lines

    html = panel.render(
        {"entries": {}, "store": {"servers": {}}, "pending": [], "findings": [],
         "recent_calls": [], "hooks": {}, "adapters": {}, "unscannable": [], "observed": {},
         "runs": [dead]},
        token="", action=None)
    assert "interrupted — the process that ran it is gone" in html
    assert ">running<" not in html, "a dead recorder's row must not render as running"


def test_a_stale_install_announces_how_far_behind_its_checkout_it_is(tmp_path):
    """[FOUNDER] 2026-08-15: a full release-gate walk drove an install 12 hours behind the
    checkout — palette, redirects and scroll fixes all existed, none were on the walked page,
    and nothing said so. The panel now reads the uv receipt beside its own install, compares
    source mtimes, and puts the gap ON the page. No receipt (a checkout run, a customer
    install) or a current install renders nothing."""
    import os
    import time

    from mcpgawk.panel import _staleness_note

    # Fake install: tool_root/uv-receipt.toml + tool_root/site/mcpgawk/panel.py
    checkout = tmp_path / "checkout"
    (checkout / "src" / "mcpgawk").mkdir(parents=True)
    tool_root = tmp_path / "tool"
    installed = tool_root / "site" / "mcpgawk"
    installed.mkdir(parents=True)
    (tool_root / "uv-receipt.toml").write_text(
        f'[tool]\nrequirements = [{{ name = "mcpgawk", directory = "{checkout}" }}]\n')
    inst_py = installed / "panel.py"
    inst_py.write_text("# installed")
    src_py = checkout / "src" / "mcpgawk" / "panel.py"
    src_py.write_text("# newer source")

    old = time.time() - 3 * 3600
    os.utime(inst_py, (old, old))
    note = _staleness_note(module_file=inst_py)
    import re as _re
    assert _re.search(r"[23]h \d+m behind its source", note), note
    assert "uv tool install --force --reinstall --no-cache" in note

    # Same mtimes → current → silence; and no receipt at all → silence.
    os.utime(inst_py, None)
    os.utime(src_py, (old, old))
    assert _staleness_note(module_file=inst_py) == ""
    assert _staleness_note(module_file=src_py) == ""


def test_an_incomplete_run_never_wears_the_clean_colour(monkeypatch):
    """[FOUNDER] pixel audit 2026-08-15: the Evidence chip for an INCOMPLETE verify rendered
    in the ok green — 'incomplete' was missing from both status→tone maps and fell through to
    the clean tone. A run that proved nothing must read as warn, in the table and the log."""
    import types

    from mcpgawk import panel

    run = types.SimpleNamespace(kind="verify", target="kite", status="incomplete",
                                started_at="2026-08-15T10:27:35Z", summary="", host="", pid=0)
    html = panel.render(
        {"entries": {}, "store": {"servers": {}}, "pending": [], "findings": [],
         "recent_calls": [], "hooks": {}, "adapters": {}, "unscannable": [], "observed": {},
         "runs": [run]},
        token="", action=None)
    import re as _re
    chip = _re.search(r'<span class="chip (\w+)">incomplete</span>', html)
    assert chip and chip.group(1) == "warn", (html and chip and chip.group(0)) or "chip missing"


def test_the_signin_child_is_the_cli_sign_in_flow_with_a_piped_person(monkeypatch, tmp_path):
    """The exact child: `scan --only <name> --sign-in --yes`, stdin PIPED, and the env var that
    tells the CLI a person is behind the pipe. Pinned the way test_panel_login_argv pins the OAuth
    child: the wrong argv shipped green once because every test patched the launcher out."""
    import subprocess
    from mcpgawk import panel
    seen: dict = {}

    class _P:
        stdin = None
        def poll(self): return None
    def _popen(argv, **kw):
        seen["argv"], seen["kw"] = list(argv), kw
        return _P()
    monkeypatch.undo()                 # drop the conftest guard's patch: this test WANTS the launcher
    monkeypatch.setattr(subprocess, "Popen", _popen)
    proc, log = panel._run_signin_cli("kite")
    assert seen["argv"][1:] == ["-m", "mcpgawk", "scan", "--only", "kite", "--sign-in", "--yes"], seen["argv"]
    assert seen["kw"]["stdin"] is subprocess.PIPE, "the click has to reach the child as its Enter"
    assert seen["kw"]["env"]["MCPGAWK_SIGNIN_WAIT"] == "stdin"
    assert seen["kw"]["stderr"] is subprocess.STDOUT, "the CLI talks on stderr; the log must hear it"
    assert pathlib.Path(log).name.startswith("mcpgawk-signin-")


def test_a_pending_sign_in_keeps_the_record_open_and_never_stale(tmp_path, monkeypatch):
    """The person leaves for the browser and comes back to a self-refreshed page: the button must
    still be there, not folded into the collapsed record, and the banner must not be aged out
    while the held child is alive."""
    from mcpgawk import panel
    proc, log = _fake_signin_child(tmp_path, "", exited=False)
    with panel._SIGNIN_LOCK:
        panel._SIGNIN_CHILD.clear()
        panel._SIGNIN_CHILD.update(name="kite", proc=proc, log_path=log, url="u", started=panel._now())
    state = {"running": False, "label": "login · kite", "message": "kite sign-in link is ready",
             "rows": [], "notice": "", "login_url": "https://k/authorize?s=1",
             "signin_pending": "kite", "at": "2000-01-01T00:00:00Z"}   # ancient: would be stale
    assert panel._banner_is_stale(state) is False
    html = panel._action_banner(state, token="tok", fresh=False)
    assert 'value="login-done"' in html
    assert "<details" in html and "<details open" in html, "the record must be OPEN on a later load"
    proc.returncode = 0                       # child gone: ordinary staleness applies again
    assert panel._banner_is_stale(state) is True
    with panel._SIGNIN_LOCK:
        panel._SIGNIN_CHILD.clear()


def test_a_second_click_stops_the_first_held_child(tmp_path, monkeypatch):
    from mcpgawk import discover, panel, remote_login
    monkeypatch.setattr(panel, "_oauth_unsupported_reason", lambda url: "no oauth")
    monkeypatch.setattr(panel, "_open_login_in_browser", lambda url: None)
    monkeypatch.setattr(discover, "discover_servers", lambda *a, **k: {"kite": {"url": "https://k/mcp"}})
    monkeypatch.setattr(remote_login, "login_url", lambda entry, name="", path=None: "https://k/mcp")
    first, _ = _fake_signin_child(tmp_path, "", exited=False)
    first.terminate = lambda: setattr(first, "returncode", -15)
    first.wait = lambda timeout=None: first.returncode      # the fake's default wait() forges an exit of 1
    with panel._SIGNIN_LOCK:
        panel._SIGNIN_CHILD.clear()
        panel._SIGNIN_CHILD.update(name="kite", proc=first, log_path="x", url="https://k/mcp", started=panel._now())
    link = "https://k/authorize?s=2"
    log2 = tmp_path / "second.log"
    log2.write_text(f"  If it doesn't open, paste this into a browser:\n    {link}\n", encoding="utf-8")
    second = _FakeSigninChild(exited=False)
    monkeypatch.setattr(panel, "_run_signin_cli", lambda name: (second, str(log2)))
    panel._ACTION.update(running=False, label="login · kite", message="", rows=[], notice="",
                         login_url="", signin_pending="", at=panel._now())
    res = panel.run_login("kite")
    assert res["ok"] is True
    assert first.returncode == -15, "the first held child must be stopped, not orphaned"
    assert panel._SIGNIN_CHILD["proc"] is second
    with panel._SIGNIN_LOCK:
        panel._SIGNIN_CHILD.clear()


def test_alerts_survive_a_build_with_no_paid_engine(tmp_path, monkeypatch):
    """A missing OPTIONAL import must cost only what it can no longer classify.

    Found by the PUBLIC suite, 2026-09-09, not this one: `from gawk_platform.monitor.status import
    never_succeeded` sat above the alert loop inside a single `try`, so on a build without the paid
    engine the ImportError was swallowed and the WHOLE alert stream disappeared from the session
    log. A missing write that reads as "nothing to report" — the same shape as the swallowed
    `resources/list`, and invisible in this repo because the paid engine is always importable here.
    """
    import sys

    from mcpgawk import panel

    monkeypatch.setitem(sys.modules, "gawk_platform.monitor.status", None)  # import raises
    monkeypatch.setattr(panel, "monitor_status", lambda home=None: {
        "running": False, "alerts": [
            {"server": "resend", "kind": "drift", "detail": "x",
             "raised_at": "2026-08-15T07:30:00Z", "state": "pending"}],
        "servers": [{"server_id": "kite", "last_check": "2026-08-15T07:25:00Z", "last_ok": True}]})
    monkeypatch.setattr(panel, "verify_runs_dir", lambda: tmp_path / "none")

    texts = " ".join(ln["text"] for ln in panel.session_log_lines())
    assert "alert · resend · drift" in texts, \
        "the alert stream must not vanish because an optional import failed"
    assert "kite" in texts, "the per-server line still renders, minus the classification"
