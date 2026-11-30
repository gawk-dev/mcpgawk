"""A call to a claude.ai account connector is never answered with "run `mcpgawk scan`"
(Windows laptop, 2026-11-22, round 2 step 3).

Claude Code names claude.ai connectors `claude_ai_<Name>` (`mcp__claude_ai_Google_Calendar__list_events`,
measured on the laptop and on this Mac). They run in the person's Anthropic account: scan lists
them as NOT-SCANNABLE. Telling the person, or the agent, to scan them is advice that can never work.
"""
from __future__ import annotations

from mcpgawk import guard_hook, status


def test_the_hook_says_a_connector_cannot_be_checked_not_scan_it():
    line = guard_hook._confidence_line("claude_ai_Google_Calendar", "list_events", None, None,
                                       None, None, False, None)
    assert "mcpgawk scan" not in line
    assert "claude.ai connector" in line and "cannot" in line


def test_an_ordinary_unapproved_server_still_points_at_scan():
    line = guard_hook._confidence_line("github", "create_issue", None, None, None, None, False, None)
    assert "mcpgawk scan" in line


def _render(activity):
    return status.render(hook_health={"claude-code": "ok"}, guard_path=None, agents={"claude-code": 0},
                         baseline_total=0, pending=[], behaviour_tools=None, enforce_available=False,
                         last_activity=None, activity=activity)


def _activity(by):
    n = sum(by.values())
    return {"calls": n, "sessions": 1, "servers": len(by), "checked": 0, "deferred": n,
            "window_deferred": n, "window_days": 7, "window_deferred_by_server": by}


def test_status_does_not_send_connector_calls_to_scan():
    out = _render(_activity({"claude_ai_Google_Calendar": 3, "claude_ai_Gmail": 1}))
    assert "Run `mcpgawk scan`" not in out
    assert "claude_ai_Google_Calendar (3)" in out


def test_status_gives_unchecked_calls_no_remedy_of_its_own():
    """Status advised a scan for unchecked calls it guessed a scan could cover. Since W6 (0.1.95)
    it says the cause the hook recorded on the rows and advises nothing from a server's name."""
    out = _render(_activity({"claude_ai_Gmail": 1, "github": 4}))
    assert "Run `mcpgawk scan`" not in out
    assert "5 call(s) NOT checked" in out and "github (4)" in out


def test_each_server_is_listed_with_the_cause_its_rows_recorded():
    """Laptop, 2026-11-22, round 4: ccd_turn (31), x (20), claude_ai_Google_Calendar (1) all sat
    under "Run `mcpgawk scan`". Each is listed with the cause the hook recorded on its rows."""
    from mcpgawk import not_checked
    activity = _activity({"ccd_turn": 31, "x": 20, "claude_ai_Google_Calendar": 1})
    rows = ([{"decision": "defer", "server": "ccd_turn", "basis": "agent-builtin", "ts": "9"}] * 31
            + [{"decision": "defer", "server": "x", "ts": "9"}] * 20
            + [{"decision": "defer", "server": "claude_ai_Google_Calendar", "ts": "9",
                "reason_code": not_checked.NAME_ONLY}])
    activity["not_checked"] = not_checked.summary(rows)
    out = _render(activity)
    assert "Run `mcpgawk scan`" not in out
    assert ("31 to ccd_turn: Claude Desktop's own built-in tool, not an MCP server you configured"
            in out), out
    assert "20 to x: the log records no cause" in out
    assert ("1 to claude_ai_Google_Calendar: you allowed the server by name only, so its tools "
            "are not checked") in out


def test_no_scan_advice_when_only_built_ins_and_connectors_went_unchecked():
    out = _render(_activity({"ccd_turn": 31, "claude_ai_Gmail": 2}))
    assert "Run `mcpgawk scan`" not in out
