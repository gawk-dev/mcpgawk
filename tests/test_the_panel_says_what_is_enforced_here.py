"""One computed sentence says what is actually enforced on this machine (panel idea 3, FOUNDER
2026-11-20 "build all the panel ideas").

A changed tool is held only where TWO things are true: the agent making the call has the guard hook,
and the server has a baseline to compare against. The panel said each fact on a different tab. A
hook alone is not protection: on the founder's machine the hook ran while most calls were let
through unchecked for want of a baseline (2026-08-18). So the sentence is built from the numbers,
states both, and never reassures beyond them. It appears on /next and on Activity.
"""
from __future__ import annotations

import pytest

from mcpgawk import panel


def _facts(hooked: int, agents: int, baselined: int, servers: int, not_checked: int = 0) -> dict:
    return {"agents": agents, "hooked": hooked, "servers": servers, "baselined": baselined,
            "not_checked": not_checked}


def test_everything_in_place_says_held_and_gives_the_numbers():
    s = panel.regime_sentence(_facts(2, 2, 5, 5))
    assert "held until you decide" in s and "2 of 2 agents" in s and "5 of 5 servers" in s


@pytest.mark.parametrize("facts, must, must_not", [
    (_facts(1, 3, 5, 5), ["1 of 3 agents", "reported, not held"], []),
    (_facts(2, 2, 2, 5), ["2 of 5 servers", "reported, not held"], []),
    (_facts(0, 2, 5, 5), ["No agent here has the guard hook now", "nothing is held"], ["held until you decide"]),
    (_facts(2, 2, 0, 5), ["No server here has a baseline", "nothing is held"], ["held until you decide"]),
    (_facts(0, 0, 0, 0), ["No agent with MCP servers was found"], ["held until you decide"]),
])
def test_a_gap_is_said_and_never_reads_as_protection(facts, must, must_not):
    s = panel.regime_sentence(facts)
    for phrase in must:
        assert phrase in s, (phrase, s)
    for phrase in must_not:
        assert phrase not in s, (phrase, s)


def test_calls_let_through_unchecked_are_named_even_when_everything_is_in_place():
    s = panel.regime_sentence(_facts(2, 2, 5, 5, not_checked=41))
    assert "41 call(s) in this log were not checked" in s, s


def test_the_facts_come_from_the_same_data_the_tabs_use():
    d = {"entries": {"a": {"command": "x", "_clients": ["claude-code"]},
                     "b": {"command": "y", "_clients": ["claude-code", "cursor"]}},
         "store": {"servers": {}}, "pending": [], "activity": {"calls": 9, "checked": 2, "deferred": 7},
         "recent_calls": [], "session_calls": [], "hooks": {"claude-code": True},
         "adapters": {"claude-code": {}, "cursor": {}}, "no_hook": {}, "runs": [], "observed": {},
         "errors": {}}
    f = panel.regime_facts(d)
    assert f["agents"] == 2 and f["hooked"] == 1 and f["servers"] == 2 and f["baselined"] == 0
    assert f["not_checked"] == 7


def test_it_is_on_activity_and_on_next(tmp_path, monkeypatch):
    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    monkeypatch.setenv("MCPGAWK_SPOOL", str(tmp_path / "calls.jsonl"))
    d = {"entries": {"a": {"command": "x", "_clients": ["claude-code"]}},
         "store": {"servers": {}}, "pending": [], "activity": {"calls": 0, "checked": 0, "deferred": 0},
         "recent_calls": [], "session_calls": [], "hooks": {}, "adapters": {"claude-code": {}},
         "no_hook": {}, "runs": [], "observed": {}, "errors": {}}
    want = panel._esc(panel.regime_sentence(panel.regime_facts(d)))
    assert want in panel.render(d)
    assert want in panel.render_next(d)
