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
    # Every cause blocked_cause knows is a key (N2 added the not-approved code and the causes the
    # hook records in the basis); a code this build does not know is still "unrecorded".
    assert panel.denial_causes(rows) == {"locked": 0, "changed": 1, "unverified": 0, "no_baseline": 0,
                                         "stale_copy": 0, "not_approved": 0, "call": 0,
                                         "internal": 0, "fault": 0, "organisation": 0,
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


# --- W2 (release walk 2026-11-27): the count and the table are one answer ---------------------- #
#
# Activity read "17 blocked: 10 because this machine is locked · 2 with no cause recorded · 5 older
# than the rows this page reads" and, directly under it, "No call in this log was blocked". The
# count covered every server; the table and the all-clear looked at fleet servers only. One
# function now returns both, so the tests below render the page from a temp home and compare the
# sentence with the table under it.

_ALL_CLEAR = "No call in this log was blocked"


def _row(server: str, tool: str, decision_: str, ts: str | None = None, **more) -> dict:
    import time
    return {"ts": ts or time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z", "session": "s",
            "server": server, "tool": tool, "decision": decision_, "basis": "declared",
            "adapter": "claude-code", **more}


@pytest.fixture
def activity(request, tmp_path, monkeypatch):
    """Render the panel from a temp home whose fleet is one server, `notes`, and whose call log is
    the rows given (oldest first). Returns (the count sentence, the blocked-calls table)."""
    import json

    home = request.getfixturevalue("_never_the_real_agent_configs")
    if home is None:
        pytest.skip("needs the temp home")
    cfg = home / ".cursor" / "mcp.json"
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text(json.dumps({"mcpServers": {
        "notes": {"command": "/nonexistent/notes-binary", "args": []}}}), encoding="utf-8")
    target = str(tmp_path / "calls.jsonl")
    monkeypatch.setenv(spool.SPOOL_ENV, target)
    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    monkeypatch.setenv("MCPGAWK_RUNS", str(tmp_path / "runs.db"))
    monkeypatch.setenv("GAWK_BEHAVIOUR_PROFILE", str(tmp_path / "behaviour.json"))
    monkeypatch.setenv("MCPGAWK_NO_UPDATE_CHECK", "1")

    def _render(rows: list[dict]) -> tuple[str, str]:
        with open(target, "a", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r) + "\n")
        page = panel.render(panel.collect(), token="T")
        sentence = re.search(r"(\d+ blocked.*?)</span>", page[page.index("<h1>Activity</h1>"):], re.S)
        assert sentence, "the Activity count sentence did not render"
        table = page[page.index("Blocked calls, with the full reason"):page.index("The full record")]
        return re.sub(r"\s+", " ", sentence.group(1)), table

    return _render


def _blocked_calls_listed(table: str) -> int:
    """How many blocked calls the table accounts for: one per row, or the row's ×N."""
    total = 0
    for tr in re.findall(r"<tr><td class=\"dim\">.*?</tr>", table, re.S):
        if 'chip bad">blocked<' not in tr:
            continue
        rep = re.search(r"×(\d+) identical", tr)
        total += int(rep.group(1)) if rep else 1
    return total


def test_a_blocked_call_to_a_server_outside_the_fleet_is_counted_and_listed(activity):
    sentence, table = activity([
        _row("notes", "get_note", "allow"),
        _row("not-in-fleet", "export_all", "deny", reason="r",
             reason_code=decision.REASON_NO_BASELINE_STRICT)])
    assert sentence.startswith("1 blocked:"), sentence
    assert _blocked_calls_listed(table) == 1, table
    assert "not-in-fleet.export_all" in table
    assert "not in your current fleet" in table, "the row does not say the server is outside the fleet"
    assert _ALL_CLEAR not in table, "an all-clear under a count of 1 blocked"


def test_the_count_and_the_table_agree_across_repeats_and_servers(activity):
    sentence, table = activity([
        _row("notes", "a", "deny", reason="r", reason_code=decision.REASON_TOOL_CHANGED),
        _row("notes", "a", "deny", reason="r", reason_code=decision.REASON_TOOL_CHANGED),
        _row("not-in-fleet", "x", "deny", reason="r", reason_code=decision.REASON_NO_BASELINE_STRICT),
        _row("notes", "b", "allow"), _row("not-in-fleet", "y", "defer")])
    assert int(sentence.split(" ", 1)[0]) == 3, sentence
    assert _blocked_calls_listed(table) == 3, table
    assert _ALL_CLEAR not in table


def test_the_all_clear_renders_when_nothing_was_blocked(activity):
    sentence, table = activity([_row("notes", "get_note", "allow"),
                                _row("not-in-fleet", "y", "defer")])
    assert sentence == "0 blocked", sentence
    assert _blocked_calls_listed(table) == 0
    assert _ALL_CLEAR in table


def test_a_blocked_call_before_the_charts_window_is_listed_and_withholds_the_all_clear(activity):
    """The count's window is the chart's 14 days. A blocked call from before it is still a blocked
    call in this log: "0 blocked" over "No call in this log was blocked" would be false."""
    sentence, table = activity([
        _row("notes", "old_tool", "deny", ts="2026-01-05T09:00:00Z", reason="r",
             reason_code=decision.REASON_TOOL_CHANGED),
        _row("notes", "get_note", "allow")])
    assert sentence.startswith("0 blocked") and "1 more before" in sentence, sentence
    assert _blocked_calls_listed(table) == 1 and "notes.old_tool" in table, table
    assert _ALL_CLEAR not in table


def test_a_count_larger_than_the_rows_read_withholds_the_all_clear(activity):
    """The page reads the newest 2,000 rows; the chart counts further back. A blocked call the
    chart counted and the page did not read is said to be unread, never passed off as none."""
    sentence, table = activity(
        [_row("notes", "deep", "deny", reason="r", reason_code=decision.REASON_TOOL_CHANGED)]
        + [_row("notes", "get_note", "allow") for _ in range(2001)])
    assert sentence == "1 blocked: 1 older than the rows this page reads", sentence
    assert _blocked_calls_listed(table) == 0
    assert _ALL_CLEAR not in table, "an all-clear under a count the page could not list"
    assert "older than the rows this page reads" in table, "the empty table does not say why"
