"""A refusal made because this machine is LOCKED is its own cause on the panel, with its own meaning
(found by the browser walk of the panel ideas, 2026-11-20).

The founder's machine has the approval lock on. There the real guard refuses with "this machine is
locked, and <server> has no approval signed..." and records no reason code, so the cause split filed
every such block under "no cause recorded" and "What it means" said the approved baseline did not
cover the call. Both were wrong on the one machine that runs this product every day.
"""
from __future__ import annotations

from mcpgawk import guard_hook, panel

LOCKED = guard_hook.LOCKED_REFUSAL.format(server="notes")
UNREADABLE = guard_hook.LOCKED_UNREADABLE.format(server="notes", cause="its copy of your approvals is stale")


def _row(why: str, recorded: bool = True) -> dict:
    return {"server": "notes", "tool": "read_notes", "agent": "claude-code", "when": "",
            "decision": "deny", "why": why, "why_recorded": recorded, "code": None}


def test_locked_refusals_are_counted_as_locked_not_as_unrecorded():
    got = panel.denial_causes([_row(LOCKED), _row(UNREADABLE), _row("something else"), _row(LOCKED, recorded=False)])
    assert got["locked"] == 2 and got["unrecorded"] == 2, got


def test_the_sentence_names_the_lock_and_still_sums():
    s = panel._blocked_count_sentence([_row(LOCKED), _row(LOCKED), _row("x")])
    assert s == ("3 blocked: 2 because this machine is locked and the server has no signed approval "
                 "it can read · 1 with no cause recorded"), s


def test_what_it_means_is_the_hooks_own_line_for_a_locked_machine():
    out = panel._blocked_call_detail(_row(LOCKED))
    assert panel._esc(guard_hook.LOCKED_HUMAN.format(server="notes", tool="read_notes")) in out, out
    assert "did not cover this call" not in out


def test_the_unreadable_variant_keeps_its_cause_and_sends_the_person_to_scan():
    out = panel._blocked_call_detail(_row(UNREADABLE))
    want = guard_hook.LOCKED_UNREADABLE_HUMAN.format(server="notes", tool="read_notes",
                                                     cause="its copy of your approvals is stale")
    # The command renders as code, never as literal backticks (W17; N2 found them back here).
    assert panel._code_ticks(want) in out and "`" not in out, out


def test_the_regime_sentence_says_when_the_machine_is_locked():
    f = {"agents": 1, "hooked": 1, "servers": 2, "baselined": 2, "not_checked": 0, "locked": True}
    s = panel.regime_sentence(f)
    # A call is "blocked", never "refused" (FOUNDER, 27 Nov 2026; X4).
    assert ("This machine is locked: every call to a server with no signed approval is "
            "blocked.") in s, s
    assert "refused" not in s, s
    assert "machine is locked" not in panel.regime_sentence({**f, "locked": False})
