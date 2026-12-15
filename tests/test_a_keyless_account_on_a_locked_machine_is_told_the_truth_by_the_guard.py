"""A locked machine, seen by the guard hook from an account that holds no approval key (measured
5 Dec 2026, macOS).

The lock is machine-wide: a root-owned anchor holding one public key. The key that SIGNS approvals
is one account's file (`approval-key.json` beside that account's store). In a second account the
hook blocked every call and told the person "Review it, then approve it in your own terminal".
That account has no key and no passphrase: `mcpgawk approve` can only refuse there
(approval_lock.NO_KEY_HERE). The hook now says the same truth, names no remedy and no command, and
keeps today's words wherever the key is present or its presence cannot be known.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from mcpgawk import approval_lock as al
from mcpgawk import blocked_cause, decision, guard_hook, panel
from test_guard_locked_signatures import _both_texts, _decide, _denied, _lock
from test_guard_locked_signatures import anchor_dir, person, store  # noqa: F401  (fixtures)
from test_the_guard_blocks_a_changed_served_skill import AT0, AT1, _record, _skill
from test_the_guard_blocks_a_changed_served_skill import _store as _skill_store

#: The guard's tag and the lead line every deny opens with (A6, demo fix batch 15 Dec 2026).
PREFIX = "[mcpgawk guard] mcpgawk blocked this MCP call.\n"
#: guard_hook.LOCKED_REFUSAL_NO_KEY as first written (5 Dec 2026): an old row must still be read.
FIRST_NO_KEY_REASON = ("this machine is locked, and notes has no approval signed with the approval "
                 "passphrase that this machine can verify, so mcpgawk blocks every call to it. "
                 "This account has no approval key: the lock was set from another account on "
                 "this machine, and only that account has the key that signs approvals, so "
                 "nothing can be approved from this account. Only the person at this machine can "
                 "take this further.")
#: Today's no-key words (FOUNDER 6 Dec 2026), as literals: a row built from the hook's constant
#: would follow a reword and prove nothing.
NO_KEY_REASON = ("this machine is locked, and notes has no approval signed with the approval "
                 "passphrase that this machine can verify, so mcpgawk blocks every call to it. "
                 "This account has no approval key, so nothing can be approved from this account. "
                 "Only the person at this machine can take this further.")
NO_KEY_HUMAN = ("mcpgawk blocked notes.read_notes — this machine is locked and this account has "
                "no approval key, so nothing can be approved from this account.")
#: Today's words (3b681c82, 2026-11-29 on), as literals, for the byte-for-byte checks.
KEYED_REASON = ("this machine is locked, and {server} has no approval signed with the approval "
                "passphrase that this machine can verify, so mcpgawk blocks every call to it "
                "until the person at this machine reviews and approves it.")
KEYED_HUMAN = ("mcpgawk blocked {server}.{tool} — this machine is locked and {server} has no "
               "approval signed with your passphrase. Review it, then approve it in your own "
               "terminal.")


def _second_account(store):  # noqa: F811
    """Lock the scratch machine, then take the key away: the anchor yes, the key no."""
    _lock(store)
    os.remove(al.key_path(store))


def _says_no_remedy(text: str) -> None:
    # The stop lines forbid, they offer nothing to run (wording pass W10).
    text = text.replace(guard_hook.AGENT_STOP, "")
    for banned in ("approve it", "your passphrase", "your own terminal", "`", "--"):
        assert banned not in text, (banned, text)
    # The only words after the product's name are what it did: never a command to run.
    assert set(re.findall(r"mcpgawk (\w+)", text)) <= {"blocked", "blocks"}, text


# ── a. locked, and this account has no key ────────────────────────────────────────────────────────
def test_a_keyless_account_is_told_it_holds_no_key_and_is_given_no_remedy(store, anchor_dir, person):  # noqa: F811
    _second_account(store)
    out = _decide(store)
    assert _denied(out)
    reason, human = _both_texts(out)
    # every agent-facing deny carries the stop lines, then the person's sentence (wording pass W10)
    assert reason == PREFIX + guard_hook.stopped(guard_hook.LOCKED_REFUSAL_NO_KEY.format(server="srv"), human)
    assert human == guard_hook.LOCKED_HUMAN_NO_KEY.format(server="srv", tool="read")
    for text in (reason[len(PREFIX):], human):
        assert "this account has no approval key" in text.lower(), text
        # FOUNDER 6 Dec 2026: no claim about where the lock was set (a deleted key reads the same).
        assert "another account" not in text, text
        assert "nothing can be approved from this account" in text, text
        _says_no_remedy(text)
    # The agent is still told a person must act, and is offered no way round.
    assert "Only the person at this machine" in reason, reason
    assert "blocks every call" in reason, reason


def test_the_new_words_are_the_literals_this_file_froze():
    assert guard_hook.LOCKED_REFUSAL_NO_KEY.format(server="notes") == NO_KEY_REASON
    assert guard_hook.LOCKED_HUMAN_NO_KEY.format(server="notes", tool="read_notes") == NO_KEY_HUMAN
    # No path in either: a home path names the account and would break the exact match below.
    assert "{path}" not in guard_hook.LOCKED_REFUSAL_NO_KEY + guard_hook.LOCKED_HUMAN_NO_KEY


# ── b. locked, and this account holds the key: today's words, byte for byte ──────────────────────
def test_with_the_key_present_the_words_are_exactly_todays(store, anchor_dir, person):  # noqa: F811
    _lock(store)
    assert al.key_path(store).exists()
    out = _decide(store)
    assert _denied(out)
    reason, human = _both_texts(out)
    assert reason == PREFIX + guard_hook.stopped(KEYED_REASON.format(server="srv"), human)
    assert human == KEYED_HUMAN.format(server="srv", tool="read")
    assert guard_hook.LOCKED_REFUSAL == KEYED_REASON and guard_hook.LOCKED_HUMAN == KEYED_HUMAN


# ── c. the hook cannot tell: today's words, never "no key" ───────────────────────────────────────
@pytest.mark.parametrize("error", [PermissionError(13, "Permission denied"),
                                   NotADirectoryError(20, "Not a directory"),
                                   OSError(5, "Input/output error"), ValueError("embedded null")])
def test_a_key_file_that_cannot_be_looked_at_is_not_called_absent(store, anchor_dir, person,  # noqa: F811
                                                                  monkeypatch, error):
    _second_account(store)
    real, asked = os.stat, []

    def stat(path, *a, **k):
        if str(path).endswith(al.KEY_FILE):
            asked.append(str(path))
            raise error
        return real(path, *a, **k)

    monkeypatch.setattr(guard_hook.os, "stat", stat)
    reason, human = _both_texts(_decide(store))
    assert asked == [str(al.key_path(store))], asked     # one look, at this account's own key path
    assert reason == PREFIX + guard_hook.stopped(KEYED_REASON.format(server="srv"), human)
    assert human == KEYED_HUMAN.format(server="srv", tool="read")


def test_without_the_lock_code_the_hook_does_not_claim_no_key(store, monkeypatch):  # noqa: F811
    assert not al.key_path(store).exists()
    assert guard_hook._no_key_here(store) is True
    monkeypatch.setattr(guard_hook, "_lock_module", lambda: None)
    assert guard_hook._no_key_here(store) is False


def test_the_hook_as_it_really_runs_finds_the_key_path_without_the_package(tmp_path):
    """The installed hook runs by file path, where approval_lock.key_path raises (it imports the
    package). The hook builds the same path from KEY_FILE itself; this drives it that way."""
    hook = Path(guard_hook.__file__)
    home = tmp_path / "home" / ".mcpgawk"
    home.mkdir(parents=True)
    store_path = home / "history.json"
    code = ("import importlib.util, sys\n"
            "from pathlib import Path\n"
            f"spec = importlib.util.spec_from_file_location('gh', {str(hook)!r})\n"
            "m = importlib.util.module_from_spec(spec); sys.modules['gh'] = m\n"
            "spec.loader.exec_module(m)\n"
            f"store = Path({str(store_path)!r})\n"
            "absent = m._no_key_here(store)\n"
            "(store.parent / m._lock_module().KEY_FILE).write_text('{}')\n"
            "present = m._no_key_here(store)\n"
            "assert 'mcpgawk' not in sys.modules\n"
            "print(absent, present, m._locked_texts(store) == (m.LOCKED_REFUSAL, m.LOCKED_HUMAN))\n")
    r = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
    assert r.stdout.split() == ["True", "False", "True"], r.stdout
    assert (home / al.KEY_FILE) == al.key_path(str(store_path))      # the approve side's own path


# ── d. the skill-file site says the same ─────────────────────────────────────────────────────────
def _locked_skill_store(tmp_path, monkeypatch):
    path = _skill_store(tmp_path, _record([_skill()], AT0), _record([_skill()], AT1))
    monkeypatch.setenv("GAWK_BEHAVIOUR", str(tmp_path / "absent-behaviour.json"))
    monkeypatch.setattr(guard_hook, "_lock_state", lambda: b"k" * 32)
    monkeypatch.setattr(guard_hook, "_lookup", lambda *a, **k: (None, None, True, []))
    return path


def _skill_calls(path):
    load = guard_hook._served_skill("claude", {}, "Skill", {"skill": "probe:review"}, path)
    read = guard_hook._served_skill("claude", {}, "ReadMcpResourceTool",
                                    {"server": "probe", "uri": "skill://acme/review/notes.md"}, path)
    return (("skill:review", load), ("skill:skill://acme/review/notes.md", read))


def test_a_skill_blocked_in_a_keyless_account_says_the_same(tmp_path, monkeypatch):
    path = _locked_skill_store(tmp_path, monkeypatch)
    assert not (tmp_path / al.KEY_FILE).exists()
    for tool, verdict in _skill_calls(path):
        assert verdict is not None
        reason, human = _both_texts(verdict.output)
        assert reason == PREFIX + guard_hook.stopped(guard_hook.LOCKED_REFUSAL_NO_KEY.format(server="probe"), human)
        assert human == guard_hook.LOCKED_HUMAN_NO_KEY.format(server="probe", tool=tool)
        _says_no_remedy(reason[len(PREFIX):])
        _says_no_remedy(human)
        # The row the hook records is read back as a locked machine's block, with the no-key line.
        assert verdict.row["reason"] == guard_hook.LOCKED_REFUSAL_NO_KEY.format(server="probe")
        assert blocked_cause.cause(verdict.row, decision.reason_code) == blocked_cause.LOCKED
        assert blocked_cause.meaning(verdict.row, decision.reason_code) == human


def test_a_skill_blocked_where_the_key_is_present_keeps_todays_words(tmp_path, monkeypatch):
    path = _locked_skill_store(tmp_path, monkeypatch)
    (tmp_path / al.KEY_FILE).write_text("{}")
    for tool, verdict in _skill_calls(path):
        assert verdict is not None
        reason, human = _both_texts(verdict.output)
        assert reason == PREFIX + guard_hook.stopped(KEYED_REASON.format(server="probe"), human)
        assert human == KEYED_HUMAN.format(server="probe", tool=tool)
        assert blocked_cause.meaning(verdict.row) == human


# ── e. the recorded row keeps its cause and its own line ─────────────────────────────────────────
def _log_row(reason: str) -> dict:
    return {"server": "notes", "tool": "read_notes", "decision": "deny", "basis": "declared",
            "reason": reason}


def _panel_row(why: str) -> dict:
    return {"server": "notes", "tool": "read_notes", "agent": "claude-code", "when": "",
            "decision": "deny", "why": why, "why_recorded": True, "code": None}


def test_blocked_cause_holds_the_hooks_own_no_key_words():
    assert blocked_cause._LOCKED_NO_KEY_TEXTS[-1] == guard_hook.LOCKED_REFUSAL_NO_KEY
    assert blocked_cause._LOCKED_NO_KEY_HUMAN == guard_hook.LOCKED_HUMAN_NO_KEY
    # The decision core gives the text no code, so nothing files the row under another cause.
    assert decision.reason_code(NO_KEY_REASON) is None


@pytest.mark.parametrize("read_text", [None, decision.reason_code])
def test_a_recorded_no_key_row_is_a_locked_block_with_the_no_key_line(read_text):
    row = _log_row(NO_KEY_REASON)
    assert blocked_cause.cause(row, read_text) == blocked_cause.LOCKED
    assert blocked_cause.meaning(row, read_text) == NO_KEY_HUMAN
    # Another server's text is not this row's.
    other = {**row, "server": "other"}
    assert blocked_cause.cause(other, read_text) == blocked_cause.UNRECORDED


def test_an_old_row_still_gets_the_old_line():
    row = _log_row(KEYED_REASON.format(server="notes"))
    assert blocked_cause.cause(row) == blocked_cause.LOCKED
    assert blocked_cause.meaning(row) == KEYED_HUMAN.format(server="notes", tool="read_notes")


def test_the_panel_counts_a_no_key_block_in_the_locked_bucket_and_shows_its_line():
    rows = [_panel_row(NO_KEY_REASON), _panel_row(KEYED_REASON.format(server="notes")), _panel_row("x")]
    got = panel.denial_causes(rows)
    assert got["locked"] == 2 and got["unrecorded"] == 1, got
    assert panel._blocked_count_sentence(rows) == (
        "3 blocked: 2 because this machine is locked and the server has no signed approval it can "
        "read · 1 with no cause recorded")
    out = panel._blocked_call_detail(_panel_row(NO_KEY_REASON))
    assert panel._esc(NO_KEY_HUMAN) in out, out
    assert "approve it in your own" not in out and "mcpgawk scan" not in out, out


# ── f. not locked: nothing changes ───────────────────────────────────────────────────────────────
def test_an_unlocked_machine_reads_the_same_with_or_without_a_key_file(store, anchor_dir, person,  # noqa: F811
                                                                      monkeypatch):
    def looked(path, *a, **k):
        assert not str(path).endswith(al.KEY_FILE), "an unlocked machine looked for the key"
        return real(path, *a, **k)

    real = os.stat
    monkeypatch.setattr(guard_hook.os, "stat", looked)
    without = _decide(store)
    al.key_path(store).write_text("{}")
    with_key = _decide(store)
    assert without == with_key
    text = repr(without)
    assert "this machine is locked" not in text and "no approval key" not in text, text


def test_a_row_written_with_the_first_no_key_words_is_still_read_as_locked_no_key():
    """5 Dec rows carry the first wording; they keep their cause and get today's line."""
    row = _log_row(FIRST_NO_KEY_REASON)
    assert blocked_cause.cause(row, None) == blocked_cause.LOCKED
    assert blocked_cause.meaning(row, None) == NO_KEY_HUMAN
