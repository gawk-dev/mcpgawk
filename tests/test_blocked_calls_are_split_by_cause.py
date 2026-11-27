"""The Activity summary says WHY calls were blocked, and the parts add up (panel idea 4, FOUNDER
2026-11-20 "build all the panel ideas").

"N denied" said nothing about cause: a tool that changed after approval and a server with no
baseline under a strict guard are different facts, and only the first is the product catching a
change. Each blocked call the chart counts lands in exactly one bucket; a row whose cause the log did not record is its own bucket, never folded into another.
"""
from __future__ import annotations

import re

import pytest

from mcpgawk import decision, panel, spool


def _seed(target: str, tool: str, code: str | None, reason: str | None = "r") -> None:
    spool.record_decision(server="notes", tool=tool, decision="deny", adapter="claude-code",
                          basis="declared", session="s", path=target, reason=reason, reason_code=code)


@pytest.fixture
def html(tmp_path, monkeypatch):
    target = str(tmp_path / "calls.jsonl")
    monkeypatch.setenv(spool.SPOOL_ENV, target)
    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    _seed(target, "a", decision.REASON_TOOL_CHANGED)
    _seed(target, "b", decision.REASON_TOOL_ADDED)
    _seed(target, "c", decision.REASON_NO_BASELINE_STRICT)
    _seed(target, "d", decision.REASON_TOXIC_FLOW)
    _seed(target, "e", None, reason=None)                 # an old row: nothing recorded
    _seed(target, "e", None, reason=None)                 # a repeat is still a blocked call
    calls = spool.read(limit=50)
    d = {"entries": {"notes": {"command": "x"}}, "store": {"servers": {}}, "pending": [],
         "activity": {"calls": 6, "checked": 6, "deferred": 0}, "recent_calls": calls,
         "session_calls": calls, "hooks": {}, "adapters": {}, "no_hook": {}, "runs": [],
         "observed": {}, "errors": {}}
    return panel.render(d)


def test_the_summary_names_each_cause_and_the_parts_sum_to_the_count(html):
    m = re.search(r"(\d+) blocked: (.*?)</span>", html, re.S)
    assert m, "no cause sentence beside the blocked count"
    total, rest = int(m.group(1)), re.sub(r"<[^>]+>", "", m.group(2))
    parts = [int(n) for n in re.findall(r"(\d+) (?:because|with)", rest)]
    assert total == 6 and sum(parts) == total, (total, parts, rest)
    assert "2 because a tool changed or appeared since its baseline" in rest, rest
    assert "1 because the server had no baseline and the guard is strict" in rest, rest
    assert "1 because of what the call did or carried" in rest, rest
    assert "2 with no cause recorded" in rest, rest


def test_the_buckets_come_from_one_function_and_unknown_is_its_own_bucket():
    rows = [{"code": decision.REASON_TOOL_CHANGED}, {"code": "something-new"}, {"code": None}, {}]
    assert panel.denial_causes(rows) == {"locked": 0, "changed": 1, "no_baseline": 0, "call": 0,
                                         "unrecorded": 3}


def test_nothing_blocked_says_nothing_about_causes(tmp_path, monkeypatch):
    target = str(tmp_path / "calls.jsonl")
    monkeypatch.setenv(spool.SPOOL_ENV, target)
    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    spool.record_decision(server="notes", tool="t", decision="allow", adapter="x", path=target)
    calls = spool.read(limit=5)
    d = {"entries": {"notes": {"command": "x"}}, "store": {"servers": {}}, "pending": [],
         "activity": {"calls": 1, "checked": 1, "deferred": 0}, "recent_calls": calls,
         "session_calls": calls, "hooks": {}, "adapters": {}, "no_hook": {}, "runs": [],
         "observed": {}, "errors": {}}
    out = panel.render(d)
    assert "0 blocked" in out and "because" not in out[out.index("0 blocked"):out.index("0 blocked") + 120]


def test_the_blocked_count_is_the_charts_count_including_servers_outside_the_fleet(tmp_path, monkeypatch):
    """Browser walk 2026-11-20: the header read "2 blocked" beside a chart reading "Blocked (3)",
    because the header counted collapsed rows for fleet servers only. One window, one count: every
    blocked call the chart counts, each in one cause."""
    target = str(tmp_path / "calls.jsonl")
    monkeypatch.setenv(spool.SPOOL_ENV, target)
    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    _seed(target, "a", decision.REASON_TOOL_CHANGED)
    _seed(target, "a", decision.REASON_TOOL_CHANGED)          # a repeat is still a blocked call
    spool.record_decision(server="not-in-fleet", tool="x", decision="deny", adapter="claude-code",
                          basis="declared", session="s", path=target, reason="r",
                          reason_code=decision.REASON_NO_BASELINE_STRICT)
    calls = spool.read(limit=50)
    d = {"entries": {"notes": {"command": "x"}}, "store": {"servers": {}}, "pending": [],
         "activity": {"calls": 3, "checked": 3, "deferred": 0}, "recent_calls": calls,
         "session_calls": calls, "hooks": {}, "adapters": {}, "no_hook": {}, "runs": [],
         "observed": {}, "errors": {}}
    out = panel.render(d)
    assert "Blocked (3)" in out, "the chart's own count moved; this test compares against it"
    m = re.search(r"(\d+) blocked: (.*?)</span>", out, re.S)
    assert m and int(m.group(1)) == 3, m and m.group(0)
    assert sum(int(n) for n in re.findall(r"(\d+) (?:because|with)", m.group(2))) == 3


def test_blocked_calls_older_than_the_rows_read_are_said_not_guessed():
    s = panel._blocked_count_sentence([{"code": decision.REASON_TOOL_CHANGED}], total=4)
    assert s == ("4 blocked: 1 because a tool changed or appeared since its baseline · "
                 "3 older than the rows this page reads"), s
