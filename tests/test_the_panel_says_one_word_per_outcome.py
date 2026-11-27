"""The panel uses one plain word per outcome, the same on every screen (panel idea 5, FOUNDER
2026-11-20 "build all the panel ideas").

The call log records the verdict as `deny` / `defer` / `allow`. The panel printed those raw values in
its chips while its headings said "blocked" and its prose said "held", and a `defer` (the guard
DECLINED to check and let the call through) wore the same quiet chip as an `allow`. The oldest rule
here is that "we did not check this" must never read as "this was fine".

Display only: the log, the CSV/JSONL exports and every comparison keep the recorded values.
"""
from __future__ import annotations

import re

import pytest

from mcpgawk import panel, spool


@pytest.fixture
def html(tmp_path, monkeypatch):
    target = str(tmp_path / "calls.jsonl")
    monkeypatch.setenv(spool.SPOOL_ENV, target)
    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    for decision, tool in (("deny", "export_all"), ("defer", "search"), ("allow", "get_note")):
        spool.record_decision(server="notes", tool=tool, decision=decision, adapter="claude-code",
                              basis="declared", session="s1", path=target,
                              reason="it has CHANGED since you approved it" if decision == "deny" else None)
    calls = spool.read(limit=50)
    d = {"entries": {"notes": {"command": "x"}}, "store": {"servers": {}}, "pending": [],
         "activity": {"calls": 3, "checked": 2, "deferred": 1}, "recent_calls": calls,
         "session_calls": calls, "hooks": {}, "adapters": {}, "no_hook": {}, "runs": [],
         "observed": {}, "errors": {}}
    return panel.render(d)


def test_each_outcome_has_its_word_and_its_weight(html):
    assert re.search(r'<span class="chip bad">blocked</span>', html), "a denied call is not shown as blocked"
    assert re.search(r'<span class="chip warn">not checked</span>', html), (
        "a call the guard declined to check must read as a warning, never like an allowed one")
    assert re.search(r'<span class="chip dim">allowed</span>', html)


def test_no_raw_log_value_is_printed_as_an_outcome(html):
    raw = [html[max(0, m.start() - 140):m.end() + 10] for m in re.finditer(r">\s*(deny|defer|allow)\s*<", html)]
    assert not raw, f"raw log values shown to a person: {raw[:3]}"


def test_the_words_come_from_one_place():
    assert panel.outcome_word("deny") == ("blocked", "bad")
    assert panel.outcome_word("defer") == ("not checked", "warn")
    assert panel.outcome_word("allow") == ("allowed", "dim")
    assert panel.outcome_word("something-new") == ("something-new", "dim")   # unknown: shown as recorded
    assert panel.outcome_word(None) == ("—", "dim")
    # the gateway's audit log has its own values; same words for a person
    assert panel.outcome_word("block") == ("blocked", "bad")
    assert panel.outcome_word("redact") == ("redacted", "warn")


def test_no_table_cell_prints_a_recorded_decision_directly():
    """The gateway's audit tables printed the raw value and only showed it when gateway data was
    present, which the seeded page above does not have (found when another test left some behind)."""
    import inspect
    src = inspect.getsource(panel)
    direct = re.findall(r"<td>\{_esc\(str\([a-z]+\.get\(\"decision\"\)[^}]*\}</td>", src)
    assert not direct, direct


def test_the_exports_keep_the_recorded_values(tmp_path, monkeypatch):
    target = str(tmp_path / "calls.jsonl")
    monkeypatch.setenv(spool.SPOOL_ENV, target)
    spool.record_decision(server="s", tool="t", decision="defer", adapter="cursor", path=target)
    assert '"decision": "defer"' in open(target).read() or '"decision":"defer"' in open(target).read()
