"""A call blocked because the guard's copy of the approvals was out of date (strict mode) keeps
its own cause.

The hook's STRICT_STALE row carried `no-baseline-strict`: the code is the decision core's reading
of the row's text, and that text shares "the guard is in strict mode" with the strict no-baseline
one. So Activity counted such a call "because the server had no baseline and the guard is
strict", and the line under it said the server "has no baseline on this machine", when the server
had an approved baseline and only the guard's COPY of it was out of date (ledger, N fixes, 30 Nov
2026).

The hook now writes its own code on that row: row data only, the verdict is the same. An OLD row
keeps the code it recorded and reads as it always did. Telling it apart now would mean reading its
text again and overruling what the hook recorded, which is a guess.
"""
from __future__ import annotations

import html
import json
import time

import pytest

from mcpgawk import blocked_cause, decision, guard_hook, history, not_checked, panel, spool

from test_a_blocked_call_keeps_the_cause_the_hook_recorded import _meaning, _sentence
from test_hook_verdict_matrix import _denied, _event, _run, machine  # noqa: F401 - a fixture

#: PROPOSED WORDS (not founder decisions): the count sentence and the not-checked sentence.
STALE_WORDS = "because the guard's copy of your approvals was out of date and the guard is strict"
NO_BASELINE_WORDS = "because the server had no baseline and the guard is strict"
#: guard_hook.STRICT_STALE as the hook has written it since review G4 (2026-11-12), a literal.
STALE_TEXT = ("the guard is in strict mode, and its copy of your approvals is out of date (the "
              "baseline store changed without it), so mcpgawk cannot tell whether notes is "
              "approved. In strict mode the call is blocked. Run `mcpgawk scan` in your own "
              "terminal to rebuild the copy; that approves nothing.")


# ── the hook writes the code (the real hook, as a process) ──────────────────────────────────────

def test_the_hook_records_a_stale_copy_under_its_own_code(machine):  # noqa: F811
    m = machine("personal")                                 # srv approved by a person
    history.set_guard_strict(True, path=str(m.store))
    with open(m.store, "a", encoding="utf-8") as f:         # the store changes; its copy does not
        f.write("\n")
    proc, _ = _run(m, "claude", _event("claude", "srv", "read"))
    assert _denied("claude", proc.stdout), proc.stderr       # blocked, as it always was
    rows = [r for r in m.rows() if r.get("server") == "srv"]
    assert [r.get("reason_code") for r in rows] == ["stale-copy-strict"], rows
    assert rows[0]["reason"] == guard_hook.STRICT_STALE.format(server="srv")
    assert blocked_cause.cause(rows[0]) == blocked_cause.STALE_COPY


def test_a_strict_call_with_no_baseline_keeps_its_own_code(machine):  # noqa: F811
    m = machine("personal")
    history.set_guard_strict(True, path=str(m.store))      # a FRESH copy
    proc, _ = _run(m, "claude", _event("claude", "newsrv", "read"))
    assert _denied("claude", proc.stdout), proc.stderr
    rows = [r for r in m.rows() if r.get("server") == "newsrv"]
    assert [r.get("reason_code") for r in rows] == [decision.REASON_NO_BASELINE_STRICT], rows


# ── every surface reads it (Activity, rendered) ─────────────────────────────────────────────────

def _row(tool: str, reason: str, code: str) -> dict:
    return {"ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z", "session": "s",
            "server": "notes", "tool": tool, "decision": "deny", "basis": "declared",
            "adapter": "claude-code", "reason": reason, "reason_code": code}


ROWS = [
    _row("stale_now", STALE_TEXT, "stale-copy-strict"),       # what the hook writes now
    _row("stale_before", STALE_TEXT, "no-baseline-strict"),   # what it wrote before: kept as is
    _row("strict_none", decision.strict_no_baseline_reason("notes", "strict_none"),
         decision.REASON_NO_BASELINE_STRICT),
]


@pytest.fixture
def page(request, tmp_path, monkeypatch):
    """The panel, rendered from a temp home whose fleet is `notes` and whose log is ROWS."""
    home = request.getfixturevalue("_never_the_real_agent_configs")
    if home is None:
        pytest.skip("needs the temp home")
    cfg = home / ".cursor" / "mcp.json"
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text(json.dumps({"mcpServers": {
        "notes": {"command": "/nonexistent/notes-binary", "args": []}}}), encoding="utf-8")
    target = tmp_path / "calls.jsonl"
    target.write_text("".join(json.dumps(r) + "\n" for r in ROWS), encoding="utf-8")
    monkeypatch.setenv(spool.SPOOL_ENV, str(target))
    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    monkeypatch.setenv("MCPGAWK_RUNS", str(tmp_path / "runs.db"))
    monkeypatch.setenv("GAWK_BEHAVIOUR_PROFILE", str(tmp_path / "behaviour.json"))
    monkeypatch.setenv("MCPGAWK_NO_UPDATE_CHECK", "1")
    return panel.render(panel.collect(), token="T")


def test_activity_counts_a_stale_copy_as_its_own_cause(page):
    s = html.unescape(_sentence(page))
    assert s.startswith("3 blocked: "), s
    assert f"1 {STALE_WORDS}" in s, s
    assert f"2 {NO_BASELINE_WORDS}" in s, s          # the old row keeps the code it recorded


def test_a_stale_copy_means_what_the_hook_told_the_person(page):
    got = _meaning(page, "stale_now")
    want = guard_hook.STRICT_STALE_HUMAN.format(server="notes", tool="stale_now")
    assert panel._esc(want.split(" Run `")[0]) in got, got
    assert "<code>mcpgawk scan</code>" in got and "`" not in got, got
    assert "no baseline" not in got and "did not cover" not in got, got


def test_an_old_row_reads_as_it_recorded_never_a_guess(page):
    got = _meaning(page, "stale_before")
    assert "it has no baseline on this machine and the guard is strict" in got, got


# ── one code, every copy of it ──────────────────────────────────────────────────────────────────

def test_the_code_and_the_persons_line_are_the_hooks_own():
    assert guard_hook.STRICT_STALE_CODE == "stale-copy-strict"
    assert blocked_cause._OF_CODE[guard_hook.STRICT_STALE_CODE] == blocked_cause.STALE_COPY
    assert not_checked.STALE_COPY_STRICT == guard_hook.STRICT_STALE_CODE
    assert blocked_cause._STALE_HUMAN == guard_hook.STRICT_STALE_HUMAN
    assert dict(blocked_cause.WORDS)[blocked_cause.STALE_COPY] == STALE_WORDS


def test_not_checked_has_its_own_sentence_for_the_code():
    """No row the hook writes today reaches this: the hook BLOCKS on a stale copy in every mode.
    The sentence is here so a writer that ever records the code on a call it let through is read
    by the one function, never as "no cause"."""
    assert not_checked.words(not_checked.STALE_COPY_STRICT) == \
        "the guard's copy of your approvals was out of date"
