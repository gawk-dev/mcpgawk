"""Six things the Chrome walk of 30 Dec 2026 found the panel saying wrongly
(docs/panel-walk-2026-12-30.md, P1 to P6), each read off the rendered page or its own function."""
from __future__ import annotations

import json
import os
import re
import shutil
import time
from pathlib import Path

import pytest

from mcpgawk import history, not_checked, panel, spool, status
from test_guard_locked_signatures import _lock, _signer
from test_guard_locked_signatures import anchor_dir, person, store  # noqa: F401  (fixtures)
from test_panel_next import _d, _store

BLOCKED = "2026-11-01T10:00:00+00:00"
BEFORE = "2099-01-01T00:00:00+00:00"          # a block later than any approval made in a test


def _next(monkeypatch, servers, entries, skip=""):
    monkeypatch.setattr(panel, "signin_asks", lambda e: [])
    return panel.render_next(_d(servers, entries), token="T", skip=skip)


# ── P1 a scan approves nothing ───────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("name,command", [("notes", "mcpgawk approve notes"),
                                          ("two words", "mcpgawk approve &#x27;two words&#x27;"),
                                          ("-odd", "mcpgawk approve -- -odd")])
def test_a_first_scan_is_not_called_an_approval(monkeypatch, name, command):
    page = _next(monkeypatch, {}, {name: {"command": "x", "_clients": ["codex"]}})
    assert "has never been measured" in page
    assert "approves that surface" not in page
    assert "A scan does not approve the server." in page
    assert f"<code>{command}</code>" in page.replace("&#39;", "&#x27;"), page


# ── P2 the gate is the approval code, not the token ──────────────────────────────────────────────
def test_decisions_names_the_real_gate():
    src = Path(panel.__file__).read_text(encoding="utf-8")
    assert "agent that opened this page cannot supply" not in src
    assert "An agent cannot see it there" not in src
    page = re.sub(r"\s+", " ", panel.render(_d(_store()), token="T"))
    assert "it asks for the approval code" in page


# ── P3 the listed servers add up to the count ────────────────────────────────────────────────────
def _numbers(lines):
    return sum(int(re.match(r"[\d,]+", ln).group().replace(",", "")) for ln in lines)


@pytest.mark.parametrize("servers,last", [(3, None), (4, "1 to 1 other server"),
                                          (6, "6 to 3 other servers")])
def test_a_cut_list_says_what_it_left_out(servers, last):
    by = {f"s{n}": {"": n} for n in range(servers, 0, -1)}
    lines = not_checked.server_lines(by, top=3)
    assert _numbers(lines) == sum(range(1, servers + 1))
    assert (lines[-1] == last) if last else ("other server" not in " ".join(lines))


# ── P4 a block whose server was approved since says so ───────────────────────────────────────────
def test_a_name_allowed_since_the_block_is_said(store, anchor_dir, person):  # noqa: F811
    _lock(store)
    history.approve_name_only("memory", _signer(store), store)
    s = history.load(store)
    assert panel.approved_since(s, "memory", BLOCKED).startswith("You allowed memory by name on ")
    assert panel.approved_since(s, "memory", BEFORE) == "", "blocked after it: nothing was done since"
    assert panel.approved_since(s, "other", BLOCKED) == ""
    assert panel.approved_since(s, "memory", "not a time") == ""


def test_a_name_whose_signature_is_not_in_force_is_not_said(store, anchor_dir, person):  # noqa: F811
    history.approve_name_only("memory", None, store)          # before the lock: unsigned
    _lock(store)
    assert panel.approved_since(history.load(store), "memory", BLOCKED) == ""


def test_an_approved_server_is_said_and_a_first_sighting_is_not(store, anchor_dir, person):  # noqa: F811
    _lock(store)
    assert panel.approved_since(history.load(store), "srv", BLOCKED) == ""
    history.approve("mcp:srv", store, signer=_signer(store))
    assert panel.approved_since(history.load(store), "srv", BLOCKED).startswith("You approved srv on ")


def test_an_approval_with_no_valid_signature_is_not_said(store, anchor_dir, person):  # noqa: F811
    history.approve("mcp:srv", store)                         # before the lock: unsigned
    assert panel.approved_since(history.load(store), "srv", BLOCKED).startswith("You approved srv on ")
    _lock(store)
    assert panel.approved_since(history.load(store), "srv", BLOCKED) == "", "the guard blocks it"


def test_the_row_shows_it_and_the_heading_no_longer_asks():
    row = {"server": "memory", "tool": "list", "agent": "claude-code", "when": BLOCKED,
           "decision": "deny", "why": "", "why_recorded": False}
    assert "Since then" not in panel._blocked_call_detail(row)
    out = panel._blocked_call_detail(row, "You allowed <b> by name.")
    assert "Since then" in out and "&lt;b&gt;" in out
    d = _d(_store())
    d["recent_calls"] = d["session_calls"] = []
    page = panel.render(d, token="T")
    assert "Blocked calls, with the full reason" in page and "Needs your attention" not in page


def test_the_activity_page_says_what_was_done_since(store, anchor_dir, person, tmp_path, monkeypatch):  # noqa: F811
    log = str(tmp_path / "calls.jsonl")
    monkeypatch.setenv(spool.SPOOL_ENV, log)
    spool.record_decision(server="memory", tool="list", decision="deny", adapter="claude-code",
                          basis="declared", session="s", path=log, reason="[x] blocked")
    # The page reads the log itself: date the block an hour ago, so the approval is later than it.
    row = json.loads(Path(log).read_text())
    ago = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 3600))
    Path(log).write_text(json.dumps({**row, "ts": ago}) + "\n")
    calls = spool.read(limit=5)
    assert [c["ts"] for c in calls] == [ago]
    _lock(store)

    def page():
        d = {**_d(_store()), "store": history.load(store), "recent_calls": calls,
             "session_calls": calls}
        return panel.render(d, token="T")

    assert "Since then" not in page()
    history.approve_name_only("memory", _signer(store), store)
    said = page()
    section = said[said.index("Blocked calls, with the full reason"):said.index("The full record")]
    assert "Since then" in section and "You allowed memory by name on " in section


def test_status_lists_five_servers_and_counts_the_rest():
    by = {f"s{n}": {"": n} for n in range(7, 0, -1)}
    out = status.render(
        hook_health={}, guard_path=None, agents={}, baseline_total=0, pending=[],
        behaviour_tools=None, enforce_available=False, last_activity=None, activity={
            "calls": 28, "checked": 0, "deferred": 28, "sessions": 1, "servers": 7, "denied": 0,
            "window_deferred": 28, "window_days": 7, "not_checked": {"window_by_server": by}})
    assert "3 to 2 other servers" in out


# ── P5 the code's date is its newest module's ────────────────────────────────────────────────────
def test_the_code_date_is_the_newest_modules(tmp_path, monkeypatch):
    shutil.copy(panel.__file__, tmp_path / "panel.py")
    (tmp_path / "guard_hook.py").write_text("")
    os.utime(tmp_path / "panel.py", (1_700_000_000, 1_700_000_000))
    os.utime(tmp_path / "guard_hook.py", (1_760_000_000, 1_760_000_000))
    monkeypatch.setattr(panel, "__file__", str(tmp_path / "panel.py"))
    assert panel._build_identity()[0] == time.strftime("%d %b %H:%M", time.localtime(1_760_000_000))


# ── P6 "Not now" moves the position, not the total ───────────────────────────────────────────────
def test_not_now_moves_the_position_and_keeps_the_total(monkeypatch):
    servers = {**_store("a", "2026-09-04T09:00:00Z"), **_store("b", "2026-09-05T01:00:00Z"),
               **_store("c", "2026-09-06T01:00:00Z")}
    monkeypatch.setattr(panel, "signin_asks", lambda e: [])
    d, seen, skip = _d(servers), [], []
    live = [i for i in panel.next_queue(d) if not i.get("terminal")]
    for it in live:
        page = panel.render_next(d, token="T", skip=",".join(skip))
        seen.append(re.search(r"(\d+) OF (\d+) ·", page).groups())
        skip.append(panel.next_token(it))
    assert len(live) >= 3
    assert seen == [(str(n + 1), str(len(live))) for n in range(len(live))]
