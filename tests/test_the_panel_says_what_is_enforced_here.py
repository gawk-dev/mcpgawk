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


STANDING = "A tool that is not in the approved baseline is blocked"


def test_everything_in_place_says_the_standing_line_and_gives_the_numbers():
    """The founder's standing line (29 Nov 2026), not "held": the hook blocks per tool (F1), and
    each changed server says its own state on its own row."""
    s = panel.regime_sentence(_facts(2, 2, 5, 5))
    assert s.startswith(STANDING + ". The guard hook is on 2 of 2 agents") and "held" not in s
    # Not "5 of 5 servers have a baseline": that noun with a count is the number AT a baseline
    # (W16, 2026-11-27; tests/test_the_baseline_count_is_one_number.py).
    assert "5 of 5 configured servers have a record to compare a call against" in s
    assert "have a baseline" not in s


@pytest.mark.parametrize("facts, must, must_not", [
    (_facts(1, 3, 5, 5), ["1 of 3 agents", STANDING + " only where both are true",
                          "reported, and no call is blocked"], ["held"]),
    (_facts(2, 2, 2, 5), ["2 of 5 configured servers have a record",
                          STANDING + " only where both are true",
                          "reported, and no call is blocked"], ["have a baseline", "held"]),
    (_facts(0, 2, 5, 5), ["No agent here has the guard hook now", "so no call is blocked"],
     [STANDING, "held"]),
    (_facts(2, 2, 0, 5), ["No configured server here has a record to compare a call against",
                          "no changed tool is blocked"], [STANDING, "has a baseline", "held"]),
    (_facts(0, 0, 0, 0), ["No agent with MCP servers was found"], [STANDING, "held"]),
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
