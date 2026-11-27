"""The real-home tripwire names its writer instead of always guessing a stale artefact (2026-11-22).

See tests/real_home_tripwire.py for why. The rule under test: rows appended to calls.jsonl that
all carry a real Claude Code session id are the agent's own MCP calls and do not fail the run;
every other diff still fails.
"""
from __future__ import annotations

import json
from pathlib import Path

import real_home_tripwire as tw

LIVE = "95838ae4-9600-4e0e-b11c-7597824ef452"


def _home(tmp_path: Path) -> tuple[Path, Path]:
    state = tmp_path / ".mcpgawk"
    state.mkdir()
    (tmp_path / ".claude" / "projects" / "-some-project").mkdir(parents=True)
    (tmp_path / ".claude" / "projects" / "-some-project" / f"{LIVE}.jsonl").write_text("{}\n")
    return state, state / "calls.jsonl"


def _row(session: str) -> str:
    return json.dumps({"ts": "2026-11-22T05:55:25Z", "session": session,
                       "server": "claude-in-chrome", "tool": "navigate", "decision": "allow"}) + "\n"


def _run(state: Path, change) -> tuple[list[str], list[str]]:
    before = tw.snapshot((state,))
    change()
    return tw.explain(before, tw.snapshot((state,)), tw.agent_session_ids(state.parent))


def test_the_agents_own_calls_are_named_and_do_not_fail(tmp_path):
    state, calls = _home(tmp_path)
    calls.write_text(_row(LIVE))

    def change():
        with calls.open("a") as fh:
            fh.write(_row(LIVE) + _row(LIVE))
    failures, attributed = _run(state, change)
    assert failures == []
    assert len(attributed) == 1 and "2 row(s)" in attributed[0] and LIVE in attributed[0]


def test_a_row_from_a_test_session_still_fails(tmp_path):
    """A stale artefact run by a test writes under the test's own session id, never a real one."""
    state, calls = _home(tmp_path)
    calls.write_text(_row(LIVE))

    def change():
        with calls.open("a") as fh:
            fh.write(_row(LIVE) + _row("t"))
    failures, attributed = _run(state, change)
    assert len(failures) == 1 and failures[0].startswith("REWRITTEN") and attributed == []


def test_a_replaced_call_log_still_fails(tmp_path):
    """Same content under a new inode is a rewrite, not an append."""
    state, calls = _home(tmp_path)
    calls.write_text(_row(LIVE))

    def change():
        tmp = state / "calls.tmp"
        tmp.write_text(_row(LIVE) + _row(LIVE))
        tmp.replace(calls)
    failures, _ = _run(state, change)
    assert failures and failures[0].startswith("REWRITTEN")


def test_an_unparsable_appended_row_still_fails(tmp_path):
    state, calls = _home(tmp_path)
    calls.write_text(_row(LIVE))

    def change():
        with calls.open("a") as fh:
            fh.write("not json\n")
    failures, _ = _run(state, change)
    assert failures


def test_any_other_file_still_fails(tmp_path):
    state, _ = _home(tmp_path)
    (state / "history.json").write_text("{}")

    def change():
        (state / "history.json").write_text('{"x": 1}')
        (state / "new.json").write_text("{}")
    failures, _ = _run(state, change)
    assert any(f.startswith("REWRITTEN") and "history.json" in f for f in failures)
    assert any(f.startswith("CREATED") and "new.json" in f for f in failures)


def test_the_message_names_live_processes_before_guessing_an_artefact():
    named = tw.message(["REWRITTEN x"], [], ["123 python -m mcpgawk panel"])
    assert "123 python -m mcpgawk panel" in named and "STALE SHIPPED ARTEFACT" not in named
    unnamed = tw.message(["REWRITTEN x"], [], [])
    assert "STALE SHIPPED ARTEFACT" in unnamed
