"""A blocked call keeps the cause the hook RECORDED on it, whichever release wrote the row (re-walk
N2, 30 Nov 2026: a regression of W2).

Activity told a locked machine's block apart by matching the row's text against the hook's
CURRENT words. 3b681c82 reworded them ("refuses every call" became "blocks every call"), so the
nine locked rows the older hook wrote read "with no cause recorded", and the line under each, and
under three internal errors, said "its baseline did not cover this call. Review it with `mcpgawk
decide`", with the backticks printed.

The old rows below are built from the hook's REAL historic strings, copied here from
`git log -p src/mcpgawk/guard_hook.py` (50f723d6, 736a64e6), never from the hook's constants:
a test built from the current constants moves with them, which is how the regression passed.
"""
from __future__ import annotations

import json
import re
import time

import pytest

from mcpgawk import blocked_cause, decision, guard_hook, panel, spool

#: guard_hook.LOCKED_REFUSAL as 50f723d6 (2026-11-06) wrote it, until 3b681c82 (2026-11-29).
OLD_LOCKED = ("this machine is locked, and notes has no approval signed with the approval "
              "passphrase that this machine can verify, so mcpgawk refuses every call to it "
              "until the person at this machine reviews and approves it.")
#: guard_hook.LOCKED_UNREADABLE as 736a64e6 (2026-11-10) wrote it, until 3b681c82; the cause is
#: one of the two `_unreadable_cause` has always given.
STALE = "the guard's copy of your approvals is out of date (the store changed without it)"
OLD_UNREADABLE = ("this machine is locked, and mcpgawk cannot read a current approval record for "
                  f"notes: {STALE}. It refuses every call to notes until that copy is rebuilt "
                  "from the signed approvals.")
#: guard_hook.LOCKED_REFUSAL as 3b681c82 (2026-11-29) words it today, as a literal: a row built
#: from the live constant would move with the next reword.
NEW_LOCKED = ("this machine is locked, and notes has no approval signed with the approval "
              "passphrase that this machine can verify, so mcpgawk blocks every call to it "
              "until the person at this machine reviews and approves it.")
#: Texts the decision core and the hook wrote before 3b681c82 for causes the row would also carry
#: as a code; these rows carry none, so the cause is read from the text alone.
OLD_CHANGED = ("SECURITY BLOCK (mcpgawk). 'old_changed' on MCP server 'notes' has CHANGED since you "
               "approved it — same name, different content (approved h1, 2026-10-01: h2).")
OLD_STRICT = ("SECURITY BLOCK (mcpgawk). 'notes' has no baseline on this machine and the guard is "
              "in strict mode, so the call to 'old_strict' was refused: nothing the user approved "
              "says what this server is.")
FIRST_SIGHTING = " (its baseline is only what a scan first saw; nobody approved it)"
OLD_UNAPPROVED = ("SECURITY BLOCK (mcpgawk). MCP server 'notes' has not been approved on this "
                  f"machine{FIRST_SIGHTING}, so the call to 'old_unapproved' is held until the "
                  "person at the keyboard approves it.")
#: guard_hook._fail's text on a locked machine (6276ca6b, 2026-11-22, unchanged since).
INTERNAL = ("mcpgawk is blocking notes.{tool}: it hit an internal error (KeyError: 'tools'), and "
            "this machine is set to check every MCP call, so nothing runs unchecked.")
CHANGED_TEXT = ("SECURITY BLOCK (mcpgawk). The definition of tool 'edit_note' on MCP server 'notes' "
                "has CHANGED since you approved it.")


def _row(tool: str, reason: str | None, basis: str = "declared", code: str | None = None) -> dict:
    row = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z", "session": "s",
           "server": "notes", "tool": tool, "decision": "deny", "basis": basis,
           "adapter": "claude-code", "reason": reason}
    if code:
        row["reason_code"] = code
    return row


#: The walk's shape: locked rows from before and after the reword, internal errors on a locked
#: machine, a row with no text, and two rows whose code the hook did record.
ROWS = [
    _row("old_locked_1", OLD_LOCKED),
    _row("old_locked_2", OLD_LOCKED),
    _row("old_unreadable", OLD_UNREADABLE),
    _row("new_locked", NEW_LOCKED),
    _row("crash_1", INTERNAL.format(tool="crash_1"), basis="internal-error"),
    _row("crash_2", INTERNAL.format(tool="crash_2"), basis="internal-error"),
    _row("crash_3", INTERNAL.format(tool="crash_3"), basis="internal-error"),
    _row("silent", None),
    _row("edit_note", CHANGED_TEXT, code=decision.REASON_TOOL_CHANGED),
    _row("unapproved", guard_hook.NOT_APPROVED.format(server="notes", tool="unapproved", why=""),
         code=decision.REASON_NOT_APPROVED),
    _row("old_changed", OLD_CHANGED),
    _row("old_strict", OLD_STRICT),
    _row("old_unapproved", OLD_UNAPPROVED),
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


def _sentence(page: str) -> str:
    m = re.search(r"(\d+ blocked.*?)</span>", page[page.index("<h1>Activity</h1>"):], re.S)
    assert m, "the Activity count sentence did not render"
    return re.sub(r"\s+", " ", m.group(1))


def _meaning(page: str, tool: str) -> str:
    """The 'What it means' line under one blocked call, as markup."""
    section = page[page.index("Blocked calls, with the full reason"):page.index("The full record")]
    i = section.index(f"notes.{tool}")
    row = section[i:section.index("</tr>", i)]
    m = re.search(r'<div class="whymeans">(.*?)</div>', row, re.S)
    assert m, f"no 'What it means' line under notes.{tool}"
    return m.group(1)


def test_every_locked_block_is_counted_as_locked_whichever_release_worded_it(page):
    s = _sentence(page)
    assert s.startswith(f"{len(ROWS)} blocked: "), s
    assert "4 because this machine is locked and the server has no signed approval it can read" \
        in s, s
    assert ("3 because the guard hook hit an internal error, and this machine lets no call "
            "through unchecked") in s, s
    assert "2 because a tool changed or appeared since its baseline" in s, s
    assert "1 because the server had no baseline and the guard is strict" in s, s
    assert "2 because the server has not been approved on this machine" in s, s
    assert "1 with no cause recorded" in s, s
    parts = [int(n) for n in re.findall(r"(\d+) (?:because|with)", s.split(": ", 1)[1])]
    assert sum(parts) == len(ROWS), s


@pytest.mark.parametrize("tool", ["old_locked_1", "old_locked_2", "new_locked"])
def test_an_old_locked_block_means_what_the_hook_says_of_a_locked_machine(page, tool):
    want = guard_hook.LOCKED_HUMAN.format(server="notes", tool=tool)
    assert panel._esc(want) in _meaning(page, tool)


def test_an_old_unreadable_block_keeps_its_cause_and_renders_the_command_as_code(page):
    got = _meaning(page, "old_unreadable")
    assert panel._esc(STALE) in got, got
    assert "<code>mcpgawk scan</code>" in got and "`" not in got, got


@pytest.mark.parametrize("tool", ["crash_1", "crash_2", "crash_3"])
def test_an_internal_error_is_never_said_as_a_baseline_that_did_not_cover_the_call(page, tool):
    got = _meaning(page, tool)
    assert "internal error" in got, got
    assert "did not cover" not in got and "Review it with" not in got, got


def test_a_row_with_no_cause_says_the_log_records_none_and_guesses_nothing(page):
    got = _meaning(page, "silent")
    assert "the log records no cause" in got, got
    assert "did not cover" not in got and "Review it with" not in got, got


def test_a_server_not_approved_is_said_in_the_hooks_words_with_the_reason_it_recorded(page):
    got = _meaning(page, "unapproved")
    assert "notes has not been approved on this machine." in got, got
    old = _meaning(page, "old_unapproved")
    assert panel._esc(f"notes has not been approved on this machine{FIRST_SIGHTING}.") in old, old
    for m in (got, old):
        assert "did not cover" not in m, m


def test_a_row_that_kept_no_text_never_shows_a_denial_worked_out_now(page):
    section = page[page.index("Blocked calls, with the full reason"):page.index("The full record")]
    i = section.index("notes.silent")
    row = section[i:section.index("</tr>", i)]
    assert "SECURITY BLOCK" not in row and "would say now" not in row, row
    assert "the log kept no text for this call" in row, row


def test_a_command_in_what_it_means_is_code_never_backticks(page):
    got = _meaning(page, "edit_note")
    assert "<code>mcpgawk decide</code>" in got, got
    section = page[page.index("Blocked calls, with the full reason"):page.index("The full record")]
    for m in re.findall(r'<div class="whymeans">(.*?)</div>', section, re.S):
        assert "`" not in m, m


# ── the one function, held to the hook it reads ─────────────────────────────────────────────────
def test_the_newest_text_of_each_cause_is_the_hooks_own_constant():
    """A reword of the hook that is not added to blocked_cause is red here, not a silent "no
    cause recorded" on the founder's machine."""
    assert blocked_cause._LOCKED_TEXTS[-1] == guard_hook.LOCKED_REFUSAL
    assert blocked_cause._UNREADABLE_TEXTS[-1] == guard_hook.LOCKED_UNREADABLE
    assert blocked_cause._LOCKED_HUMAN == guard_hook.LOCKED_HUMAN
    assert blocked_cause._UNREADABLE_HUMAN == guard_hook.LOCKED_UNREADABLE_HUMAN


def test_every_historic_text_is_still_read():
    assert blocked_cause.cause({"server": "notes", "reason": OLD_LOCKED}) == blocked_cause.LOCKED
    assert blocked_cause.cause({"server": "notes", "reason": OLD_UNREADABLE}) == blocked_cause.LOCKED
    # Another server's text is not this row's: the match is for the row's own server.
    assert blocked_cause.cause({"server": "other", "reason": OLD_LOCKED}) == blocked_cause.UNRECORDED


def test_the_codes_and_bases_are_the_ones_the_hook_and_the_core_write():
    codes = {getattr(decision, n) for n in dir(decision) if n.startswith("REASON_")}
    # The decision core's codes, and the one the hook writes itself on a stale copy in strict
    # mode (tests/test_a_stale_copy_is_its_own_cause.py).
    assert set(blocked_cause._OF_CODE) == codes | {guard_hook.STRICT_STALE_CODE}
    assert set(blocked_cause._OF_BASIS) == ({"internal-error", "organisation"}
                                            | set(guard_hook._FAULT_BASIS.values()))


def test_a_code_this_build_does_not_know_is_unrecorded_never_folded():
    row = {"server": "notes", "reason": OLD_LOCKED, "reason_code": "something-new"}
    assert blocked_cause.cause(row) == blocked_cause.UNRECORDED
    assert blocked_cause.cause({"basis": "internal-error"}) == blocked_cause.INTERNAL
    # The recorded basis outranks a reading of the text (the brief's order: code, basis, text).
    crash = {"basis": "internal-error", "reason": "KeyError: 'x' has CHANGED since 2026-10-01"}
    assert blocked_cause.cause(crash, decision.reason_code) == blocked_cause.INTERNAL
    assert blocked_cause.code(crash, decision.reason_code) == ""
    # Text the panel worked out later is no record: only `why_recorded` text is matched.
    assert blocked_cause.cause({"server": "notes", "why": OLD_LOCKED,
                                "why_recorded": False}) == blocked_cause.UNRECORDED
