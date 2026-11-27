"""A removed hook is noticed, put back and SAID on the runs a person already makes: `mcpgawk status`
and every refresh of the panel (hook_watch slices 4 and 5, FOUNDER 2026-11-20). No new background
process: that is a separate decision.

"Removed, not by you" is said as its own fact, with the consequence (calls in the gap were not
checked) and the command that stops the put-back. It stays visible for a day after the repair,
because a page that refreshes would otherwise show it for one tick.
"""
from __future__ import annotations

import dataclasses
import sys
import time

import pytest

from mcpgawk import agents, guard, hook_watch, panel, status


@pytest.fixture
def fleet(tmp_path, monkeypatch):
    monkeypatch.setenv(hook_watch.STORE_ENV, str(tmp_path / "protected-agents.json"))
    made = {}
    for key, sub in (("claude-code", ".claude/settings.json"), ("cursor", ".cursor/hooks.json")):
        cfg = tmp_path / "home" / sub
        cfg.parent.mkdir(parents=True)
        made[key] = dataclasses.replace(agents.ADAPTERS[key], config=cfg)
    monkeypatch.setattr(agents, "ADAPTERS", made)
    return made


def _protect(adapter):
    guard.install_for(adapter, python=sys.executable)
    hook_watch.record_protected(adapter)


def test_watch_all_puts_back_what_is_missing_and_reports_only_that(fleet):
    _protect(fleet["cursor"])
    assert hook_watch.watch_all() == []                      # everything fine: nothing to say
    guard.uninstall_for(fleet["cursor"])
    got = hook_watch.watch_all()
    assert [g["key"] for g in got] == ["cursor"] and got[0]["changed"]
    assert "not by you" in got[0]["message"] and "were not checked" in got[0]["message"]
    assert guard.hook_health_for(fleet["cursor"]) == "ok"


def test_a_repair_stays_reported_for_a_day_then_goes_quiet(fleet):
    _protect(fleet["cursor"])
    guard.uninstall_for(fleet["cursor"])
    hook_watch.watch_all()
    later = hook_watch.watch_all()
    assert len(later) == 1 and not later[0]["changed"] and "put back" in later[0]["message"]
    assert hook_watch.watch_all(now=time.time() + 25 * 3600) == []


def test_watch_all_seeds_hooks_that_predate_the_record(fleet):
    guard.install_for(fleet["claude-code"], python=sys.executable)
    hook_watch.watch_all()
    guard.uninstall_for(fleet["claude-code"])
    assert hook_watch.watch_all()[0]["changed"]


def test_watch_all_never_raises(fleet, monkeypatch):
    monkeypatch.setattr(hook_watch, "repair", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
    _protect(fleet["cursor"])
    guard.uninstall_for(fleet["cursor"])
    got = hook_watch.watch_all()
    assert got and not got[0]["changed"] and "could not be checked" in got[0]["message"]


def test_status_says_it(fleet, monkeypatch):
    _protect(fleet["cursor"])
    guard.uninstall_for(fleet["cursor"])
    out = status.collect_and_render()
    assert "Cursor: the guard hook had been removed, not by you" in out, out[-600:]


def test_the_panel_says_it_on_next_and_on_the_dashboard():
    d = {"entries": {"a": {"command": "x", "_clients": ["cursor"]}}, "store": {"servers": {}},
         "pending": [], "activity": {"calls": 0, "checked": 0, "deferred": 0}, "recent_calls": [],
         "session_calls": [], "hooks": {}, "adapters": {}, "no_hook": {}, "runs": [], "observed": {},
         "errors": {},
         "hook_watch": [{"key": "cursor", "label": "Cursor", "changed": True,
                         "message": "Cursor: the guard hook had been removed, not by you; <b>x</b>"}]}
    for html in (panel.render(d), panel.render_next(d)):
        assert "the guard hook had been removed, not by you" in html
        assert "<b>x</b>" not in html and "&lt;b&gt;x&lt;/b&gt;" in html


def test_the_panel_collects_it(fleet):
    import inspect
    assert 'data["hook_watch"] = hook_watch.watch_all()' in inspect.getsource(panel.collect)
