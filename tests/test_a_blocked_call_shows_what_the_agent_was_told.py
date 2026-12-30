"""A blocked call shows what the agent was told, what it means, and the call as one sentence (panel
ideas 1 and 6, FOUNDER 2026-11-20 "build all the panel ideas").

The Activity tab showed one "why (verbatim)" cell. It did not say whose text that was, and for a log
row with no stored text it showed a reason computed NOW as if it had been said then. Now:
  * "Told the agent" is used ONLY for text the log recorded, shown with the `[mcpgawk guard]`
    prefix the agent actually received;
  * a row with no recorded text says the log kept none, and shows no denial worked out now
    (was "What the guard would say now"; N2, 2026-11-30);
  * "What it means" is the product's own line for the person (decision.human_line), never
    hand-written here. Only Claude Code showed that line to the person at the time, so it is
    labelled as meaning, not as something they saw;
  * the call reads as one sentence: which agent called which tool, and when. The adapter is an
    agent, so the sentence never says "who".
"""
from __future__ import annotations

import pytest

from mcpgawk import decision, panel, spool

SAID = decision.deny_reason("notes", "export_all")


@pytest.fixture
def seeded(tmp_path, monkeypatch):
    target = str(tmp_path / "calls.jsonl")
    monkeypatch.setenv(spool.SPOOL_ENV, target)
    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    spool.record_decision(server="notes", tool="export_all", decision="deny", adapter="claude-code",
                          basis="declared", session="s1", path=target, reason=SAID,
                          reason_code=decision.reason_code(SAID))
    spool.record_decision(server="notes", tool="old_row", decision="deny", adapter="cursor",
                          basis="declared", session="s2", path=target)          # no text recorded
    spool.record_decision(server="notes", tool="markup", decision="deny", adapter="codex",
                          basis="declared", session="s3", path=target,
                          reason="<script>alert(1)</script> &amp; has CHANGED since you approved it")
    calls = spool.read(limit=50)
    d = {"entries": {"notes": {"command": "x"}}, "store": {"servers": {}}, "pending": [],
         "activity": {"calls": 3, "checked": 3, "deferred": 0}, "recent_calls": calls,
         "session_calls": calls, "hooks": {}, "adapters": {}, "no_hook": {}, "runs": [],
         "observed": {}, "errors": {}}
    return panel.render(d)


def _block(html: str, tool: str) -> str:
    """The expanded row for one tool in the 'Blocked calls' table."""
    start = html.index("Blocked calls, with the full reason")
    end = html.index("The full record")
    section = html[start:end]
    i = section.index(f"notes.{tool}")
    return section[i:section.index("</tr>", i)]


def test_recorded_text_is_labelled_as_told_to_the_agent_with_the_prefix_it_carried(seeded):
    row = _block(seeded, "export_all")
    assert "Told the agent" in row
    assert panel._esc("[mcpgawk guard] " + SAID.splitlines()[0]) in row, row[:600]
    assert "What the guard would say now" not in row


def test_a_row_with_no_recorded_text_never_claims_it_was_said(seeded):
    row = _block(seeded, "old_row")
    assert "Told the agent" not in row, "a reason computed now was labelled as told to the agent"
    # It says the log kept no text, and shows no denial worked out now in its place (N2: one
    # reconstructed text named a tool that appeared as the cause of every such row).
    assert "the log kept no text for this call" in row, row
    assert "SECURITY BLOCK" not in row and "would say now" not in row, row


def test_what_it_means_is_the_products_own_line(seeded):
    row = _block(seeded, "export_all")
    meaning = decision.human_line("notes", "export_all", decision.reason_code(SAID), reason=SAID)
    # A command in it renders as code, never as literal backticks (W17, N2).
    assert "What it means" in row and panel._code_ticks(meaning) in row, row[:900]


def test_the_call_reads_as_one_sentence_naming_the_agent_not_a_person(seeded):
    row = _block(seeded, "export_all")
    assert "claude-code called notes.export_all" in row
    assert "who" not in row.lower().split("told the agent")[0]


def test_text_from_the_log_is_escaped_in_the_page(seeded):
    assert "<script>alert(1)</script>" not in seeded
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in _block(seeded, "markup")


def test_rows_say_whether_their_text_was_recorded_and_which_kind_of_block(seeded):
    rows = {r["tool"]: r for r in panel.activity_rows()}
    assert rows["export_all"]["why_recorded"] is True
    assert rows["export_all"]["code"] == decision.reason_code(SAID)
    assert rows["old_row"]["why_recorded"] is False
