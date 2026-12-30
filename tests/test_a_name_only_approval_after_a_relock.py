"""A name-only approval after the lock is reset (measured 5 Dec 2026, the founder's Mac).

He had allowed `claude-in-chrome` by name only on a locked machine, then reset the lock
(`approvals unlock`, then `approvals lock` with a new passphrase: a new key and a new anchor). The
re-lock offered to sign his ordinary approvals and said nothing about the name-only one. The guard
hook then blocked the name (its signature was made with the old key), while `approve --list` and
`approvals status` still showed it as allowed by name only. He had to guess the command.

Now: every CLI listing verifies a name-only signature on a locked machine and says which ones are
not in force; `approvals lock` lists them and offers to sign them with the new key in the same
question as the ordinary approvals. Driven through the real commands, the privileged step patched.
"""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from mcpgawk import approval_lock as al
from mcpgawk import approval_unlock, cli, guard_hook, history, status
from test_guard_locked_signatures import anchor_dir, person, store  # noqa: F401  (fixtures)

OLD, NEW = "the first passphrase, long", "a second passphrase, longer"
NAME = "claude-in-chrome"
#: Today's words for a name-only approval that IS in force, as literals.
LIST_IN_FORCE = ("1 server(s) allowed by name only — mcpgawk has never seen their tools, so none "
                 "of their calls are checked:")
STATUS_IN_FORCE = f"1 server(s) allowed by name only, their tools NOT checked: {NAME}."
#: The new words (PROPOSED, not a founder decision), as literals.
LIST_NOT_IN_FORCE = ("1 server(s) listed as allowed by name only are NOT in force on this locked "
                     "machine: the record of each has no signature this lock's key verifies, as "
                     "happens when it was allowed before this lock (with a different key, or "
                     "with none). Every call to them is blocked:")
LIST_AGAIN = "To allow one again, allow it the same way you allowed it:"
LIST_AGAIN_AGENT = ("To allow one again, allow it the same way you allowed it, in your own "
                    "terminal.")
STATUS_NOT_IN_FORCE = ("1 server(s) listed as allowed by name only are NOT in force on this "
                       "locked machine (no signature this lock's key verifies), so every call "
                       f"to them is blocked: {NAME}. `mcpgawk approve --list` says how to allow "
                       "them again.")
OFFER = ("1 server(s) you allowed by name only before the lock. Until they are signed, every "
         "call to them is blocked (signed or not, their tools are not checked):")
SIGNED = "✓ signed 1 name-only approval."


@pytest.fixture
def machine(store, anchor_dir, person, monkeypatch):  # noqa: F811
    """The scratch machine, with the two admin steps (sudo) done as the test user and a guard hook
    counted as installed everywhere (the words for "blocked" are gated on that)."""
    monkeypatch.setenv("MCPGAWK_HISTORY", store)
    monkeypatch.setattr(history, "default_path", lambda: store)
    monkeypatch.setattr(al, "SCRYPT_N", 2 ** 10)       # scrypt at full strength is slow by design
    monkeypatch.setattr(al, "install_anchor",
                        lambda pub: (al.write_anchor_unprivileged_for_tests(pub), al.read_anchor())[1])
    monkeypatch.setattr(approval_unlock, "remove_anchor",
                        lambda: (os.remove(al.anchor_path()), al.read_anchor())[1])
    monkeypatch.setattr(status, "hold_cover_here", lambda: "all")
    return store


def _run(monkeypatch, capsys, argv, typed=(), no_to=()):
    """One command: its exit code, everything it printed, and each question it asked. `typed` are
    the passphrases in order; a question containing any of `no_to` is answered "n"."""
    typed, asked = iter(typed), []

    def ask(prompt):
        asked.append(prompt)
        return "n" if any(s in prompt for s in no_to) else "y"

    monkeypatch.setattr(al, "read_passphrase", lambda prompt: next(typed))
    monkeypatch.setattr(al, "ask", ask)
    capsys.readouterr()
    rc = cli._dispatch(list(argv))
    said = capsys.readouterr()
    assert next(typed, None) is None, "a passphrase the test supplied was never asked for"
    return rc, said.out + said.err, asked


def _hook(store, name=NAME):  # noqa: F811
    out, note = guard_hook.decide({"tool_name": f"mcp__{name}__tabs", "tool_input": {}},
                                  Path(store))
    denied = out is not None and out["hookSpecificOutput"]["permissionDecision"] == "deny"
    return denied, note, out


def _status_by_name(store) -> int:  # noqa: F811
    """How many name-only servers `mcpgawk status` says pass: its own facts, and the row it
    prints from them (status.hook_words), which must say the same."""
    facts = status.runtime_facts(history.load(store), [], store_path=store)
    assert facts["facts_error"] is None, facts
    row = status.hook_words("claude-code", servers=1, connectors=0, facts=facts)
    passing = f"{facts['name_only_total']} server(s) allowed by name pass, their tools not checked"
    assert (passing in row) if facts["name_only_total"] else ("allowed by name" not in row), row
    return facts["name_only_total"]


def _lock_then_allow(machine, monkeypatch, capsys):
    assert _run(monkeypatch, capsys, ["approvals", "lock"], [OLD, OLD])[0] == 0
    assert _run(monkeypatch, capsys, ["approve", NAME, "--name-only"], [OLD])[0] == 0
    denied, note, _ = _hook(machine)
    assert not denied and note == guard_hook.NAME_ONLY_NOTE.format(server=NAME)


def _relock(machine, monkeypatch, capsys, *, sign: bool):
    """`approvals unlock`, then `approvals lock` with a NEW passphrase. Returns the re-lock's
    output and the questions it asked."""
    assert _run(monkeypatch, capsys, ["approvals", "unlock"], [OLD])[0] == 0
    assert al.read_anchor().status != "trusted"
    old_sig = history.load(machine)["name_only"][NAME]["sig"]
    rc, out, asked = _run(monkeypatch, capsys, ["approvals", "lock"],
                          [NEW, NEW] + ([NEW] if sign else []),
                          no_to=() if sign else ("Sign these",))
    assert rc == 0, out
    assert al.read_anchor().status == "trusted"
    return out, asked, old_sig


# ── the measured case ────────────────────────────────────────────────────────────────────────────
def test_declined_at_the_relock_every_listing_agrees_with_the_hook(machine, monkeypatch, capsys):
    _lock_then_allow(machine, monkeypatch, capsys)
    out, asked, old_sig = _relock(machine, monkeypatch, capsys, sign=False)
    # The re-lock named it and asked, before anything was signed.
    assert OFFER in out and f"    {NAME}" in out, out
    assert [q for q in asked if "Sign these" in q] == ["Sign these approvals now, as they stand? [y/N] "]
    assert history.load(machine)["name_only"][NAME]["sig"] == old_sig     # "no" signed nothing
    assert SIGNED not in out

    denied, _note, hook_out = _hook(machine)
    assert denied, hook_out                                    # the hook blocks it
    # and names no command to an agent: the person's own field may (systemMessage; the agent does
    # not read it), the agent's may not.
    assert "--name-only" not in str(hook_out["hookSpecificOutput"])

    _rc, listing, _ = _run(monkeypatch, capsys, ["approve", "--list"])
    assert LIST_NOT_IN_FORCE in listing, listing
    assert LIST_AGAIN in listing and f"    mcpgawk approve {NAME} --name-only" in listing, listing
    assert LIST_IN_FORCE not in listing, listing               # never shown as allowed

    _rc, said, _ = _run(monkeypatch, capsys, ["approvals", "status"])
    assert STATUS_NOT_IN_FORCE in said, said
    assert STATUS_IN_FORCE not in said, said

    assert _status_by_name(machine) == 0                       # status counts what the hook passes


def test_accepted_at_the_relock_the_hook_allows_the_name_again(machine, monkeypatch, capsys):
    _lock_then_allow(machine, monkeypatch, capsys)
    before = history.load(machine)["name_only"][NAME]
    out, asked, old_sig = _relock(machine, monkeypatch, capsys, sign=True)
    # Shown, with the count and the name, BEFORE the one question.
    assert OFFER in out and out.index(OFFER) < out.index(f"    {NAME}") < out.index(SIGNED), out
    assert len([q for q in asked if "Sign these" in q]) == 1, asked
    after = history.load(machine)["name_only"][NAME]
    assert after["sig"] != old_sig
    assert {k: v for k, v in after.items() if k != "sig"} == \
        {k: v for k, v in before.items() if k != "sig"}        # nothing else moved

    denied, note, hook_out = _hook(machine)
    assert not denied, hook_out
    assert note == guard_hook.NAME_ONLY_NOTE.format(server=NAME)

    _rc, listing, _ = _run(monkeypatch, capsys, ["approve", "--list"])
    assert LIST_IN_FORCE in listing and "NOT in force" not in listing, listing
    _rc, said, _ = _run(monkeypatch, capsys, ["approvals", "status"])
    assert STATUS_IN_FORCE in said and "NOT in force" not in said, said
    assert _status_by_name(machine) == 1


def test_signing_at_the_relock_needs_a_person(machine, monkeypatch, capsys):
    """The same gate as every approval: an agent session cannot sign a name-only approval."""
    _lock_then_allow(machine, monkeypatch, capsys)
    _run(monkeypatch, capsys, ["approvals", "unlock"], [OLD])
    doc, pub = al.create_key(NEW)
    al.write_key(doc, al.key_path(machine))
    al.write_anchor_unprivileged_for_tests(pub)
    signer = al.unlock(NEW, machine)
    monkeypatch.setenv(history.AGENT_ENV_MARKERS[0], "1")
    with pytest.raises(history.ApprovalBlocked):
        history.sign_name_only([NAME], signer, machine)
    assert _hook(machine)[0]


# ── the first lock of a personal machine ─────────────────────────────────────────────────────────
def test_a_first_lock_offers_a_name_allowed_while_unlocked(machine, monkeypatch, capsys):
    """Allowed by name on a personal machine (unsigned), then locked for the first time: the hook
    blocks the name from that moment, so the lock offers it too."""
    assert _run(monkeypatch, capsys, ["approve", NAME, "--name-only"])[0] == 0
    assert not _hook(machine)[0]
    rc, out, asked = _run(monkeypatch, capsys, ["approvals", "lock"], [OLD, OLD, OLD])
    assert rc == 0 and OFFER in out and SIGNED in out, out
    assert len([q for q in asked if "Sign these" in q]) == 1
    denied, note, hook_out = _hook(machine)
    assert not denied and note == guard_hook.NAME_ONLY_NOTE.format(server=NAME), hook_out


# ── what must not change ─────────────────────────────────────────────────────────────────────────
def test_an_unlocked_machine_lists_a_name_only_approval_as_before(machine, monkeypatch, capsys):
    assert _run(monkeypatch, capsys, ["approve", NAME, "--name-only"])[0] == 0
    assert "sig" not in history.load(machine)["name_only"][NAME]
    _rc, listing, _ = _run(monkeypatch, capsys, ["approve", "--list"])
    assert LIST_IN_FORCE in listing and "NOT in force" not in listing, listing
    assert not _hook(machine)[0]
    assert _status_by_name(machine) == 1


def test_a_name_only_approval_that_verifies_is_listed_as_before(machine, monkeypatch, capsys):
    _lock_then_allow(machine, monkeypatch, capsys)
    _rc, listing, _ = _run(monkeypatch, capsys, ["approve", "--list"])
    assert LIST_IN_FORCE in listing and f"    {NAME}  (allowed " in listing, listing
    assert "NOT in force" not in listing and "--name-only" not in listing, listing
    _rc, said, _ = _run(monkeypatch, capsys, ["approvals", "status"])
    assert STATUS_IN_FORCE in said and "NOT in force" not in said, said
    assert _status_by_name(machine) == 1


def test_a_lock_with_nothing_allowed_by_name_asks_nothing_new(machine, monkeypatch, capsys):
    rc, out, asked = _run(monkeypatch, capsys, ["approvals", "lock"], [OLD, OLD])
    assert rc == 0 and "by name only" not in out and asked == [], (out, asked)


# ── the listings, for the two readers who cannot run the command ─────────────────────────────────
def test_run_by_an_agent_the_listing_names_no_name_only_command(machine, monkeypatch, capsys):
    _lock_then_allow(machine, monkeypatch, capsys)
    _relock(machine, monkeypatch, capsys, sign=False)
    monkeypatch.setenv(history.AGENT_ENV_MARKERS[0], "1")
    _rc, listing, _ = _run(monkeypatch, capsys, ["approve", "--list"])
    assert LIST_NOT_IN_FORCE in listing and f"    {NAME}" in listing, listing
    assert "--name-only" not in listing, listing
    assert LIST_AGAIN_AGENT in listing, listing


def test_in_an_account_with_no_key_the_listing_offers_no_way_to_allow_it(machine, monkeypatch,
                                                                         capsys):
    _lock_then_allow(machine, monkeypatch, capsys)
    _relock(machine, monkeypatch, capsys, sign=False)
    os.remove(al.key_path(machine))
    _rc, listing, _ = _run(monkeypatch, capsys, ["approve", "--list"])
    assert LIST_NOT_IN_FORCE in listing and f"    {NAME}" in listing, listing
    assert "--name-only" not in listing and LIST_AGAIN not in listing, listing
    assert "nothing can be approved from this account" in listing, listing
    _rc, said, _ = _run(monkeypatch, capsys, ["approvals", "status"])
    assert "NOT in force" in said and "says how to allow" not in said, said
