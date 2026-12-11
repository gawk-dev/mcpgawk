"""`mcpgawk status`, `approve --list` and `approvals status` on a locked machine, in an account that
has no approval key (the guard's side: test_a_keyless_account_on_a_locked_machine_is_told_the_
truth_by_the_guard.py, 6 Dec 2026).

status said every call "is blocked until you approve one in your own terminal". In that account
`approve` can only refuse (approval_lock.NO_KEY_HERE), and the guard already says "this account
has no approval key ... nothing can be approved from this account". These screens now say the same
fact, with no command and no remedy. Only "the key file does not exist" counts: any other answer
keeps today's words.
"""
from __future__ import annotations

import os

import pytest

from mcpgawk import approval_lock as al
from mcpgawk import cli, guard_hook, history, status
from test_guard_locked_signatures import PASS, _lock
from test_guard_locked_signatures import anchor_dir, person, store  # noqa: F401  (fixtures)
from test_hook_verdict_matrix import _KEY, _signer, skip_unless_this_mode_exists_here
from test_status_says_what_the_hook_does import CONNECTOR, _call, _machine, _row

#: Today's row (as literals), kept wherever the key is present or its presence cannot be known.
KEYED_ROW = ("hook running; this machine is locked and no server has an approval signed with your "
             "passphrase, so every call to an MCP server is blocked (Claude Desktop's own tools "
             "are not) until you approve one in your own terminal")
#: The new rows (PROPOSED, not a founder decision), as literals.
NO_KEY_ROW = ("hook running; this machine is locked and no server has an approval signed with the "
              "approval passphrase, so every call to an MCP server is blocked (Claude Desktop's "
              "own tools are not); this account has no approval key, so nothing can be approved "
              "from this account")
NO_KEY_CONNECTOR_ROW = ("hook running; this machine is locked, so a call to any MCP server or "
                        "claude.ai connector that has no approval signed with the approval "
                        "passphrase is blocked (Claude Desktop's own tools are not); this account "
                        "has no approval key, so nothing can be approved from this account")
#: The connectors-only row on a locked machine whose account holds the key (Mac mini 2026-12-10).
KEYED_CONNECTOR_ROW = ("hook running; this machine is locked, so a call to any MCP server or "
                       "claude.ai connector that has no approval signed with the approval "
                       "passphrase is blocked (Claude Desktop's own tools are not) until the "
                       "person at this machine reviews it and approves it in their own terminal")
NO_KEY_WORDS = "this account has no approval key, so nothing can be approved from this account"


def _locked_nothing_signed(tmp_path, monkeypatch):
    """Approved while unlocked, then locked: no signature, so the hook refuses the server."""
    skip_unless_this_mode_exists_here("locked")
    m = _machine(tmp_path, monkeypatch, "personal")
    _signer(m.store)
    al.write_anchor_unprivileged_for_tests(_KEY["pub"])
    return m


def _no_remedy(text: str) -> None:
    for banned in ("approve one", "approve it", "your passphrase", "your own terminal", "`", "--"):
        assert banned not in text, (banned, text)


# ── status ───────────────────────────────────────────────────────────────────────────────────────
def test_status_tells_a_keyless_account_nothing_can_be_approved_from_it(tmp_path, monkeypatch):
    m = _locked_nothing_signed(tmp_path, monkeypatch)
    os.remove(al.key_path(str(m.store)))               # the second account: anchor yes, key no
    held, said = _call(m, "srv")
    row = _row(m)
    assert held and "has no approval key" in said, said           # what the guard says here
    assert row.endswith(NO_KEY_ROW), row
    assert "has no approval key" in row and "nothing can be approved from this account" in row
    _no_remedy(row.split("hook running; ")[1])


def test_status_with_the_key_present_says_exactly_todays_words(tmp_path, monkeypatch):
    m = _locked_nothing_signed(tmp_path, monkeypatch)
    assert al.key_path(str(m.store)).exists()
    assert _row(m).endswith(KEYED_ROW), _row(m)


@pytest.mark.parametrize("error", [PermissionError(13, "Permission denied"),
                                   NotADirectoryError(20, "Not a directory"),
                                   OSError(5, "Input/output error"), ValueError("embedded null")])
def test_a_key_file_status_cannot_look_at_is_not_called_absent(tmp_path, monkeypatch, error):
    m = _locked_nothing_signed(tmp_path, monkeypatch)
    os.remove(al.key_path(str(m.store)))
    real = os.stat

    def stat(path, *a, **k):
        if str(path).endswith(al.KEY_FILE):
            raise error
        return real(path, *a, **k)

    monkeypatch.setattr(al.os, "stat", stat)
    assert al.no_key_here(str(m.store)) is False
    assert _row(m).endswith(KEYED_ROW), _row(m)


def test_the_screens_and_the_guard_use_one_rule_for_no_key(store, anchor_dir, person):  # noqa: F811
    """approval_lock.no_key_here (the screens) and guard_hook._no_key_here (the hook) agree, and
    an unlocked machine is never called keyless."""
    assert not al.key_path(store).exists()
    assert al.no_key_here(store) is False              # not locked: nothing to say
    _lock(store)
    assert al.no_key_here(store) is False and guard_hook._no_key_here(store) is False
    os.remove(al.key_path(store))
    assert al.no_key_here(store) is True and guard_hook._no_key_here(store) is True


def test_status_connectors_only_in_a_keyless_account(tmp_path, monkeypatch):
    """The connector row told the person to allow the connector by name in their own terminal."""
    m = _locked_nothing_signed(tmp_path, monkeypatch)
    history.save({"servers": {}}, str(m.store))
    assert _row(m, servers=0, connectors=1).endswith(KEYED_CONNECTOR_ROW)
    os.remove(al.key_path(str(m.store)))
    held, said = _call(m, CONNECTOR)
    row = _row(m, servers=0, connectors=1)
    assert held, said
    assert row.endswith(NO_KEY_CONNECTOR_ROW), row
    _no_remedy(row.split("hook running; ")[1])


@pytest.mark.parametrize("server", ["claude-artifacts", CONNECTOR])
def test_locked_connectors_only_row_matches_the_block_a_local_server_meets(tmp_path, monkeypatch,
                                                                          server):
    """MEASURED 2026-12-10 (0.1.102, second macOS account, managed hook, machine locked): status
    said "a call to a claude.ai connector is blocked until you allow that connector by name"
    while the guard refused claude-artifacts, a LOCAL server, with LOCKED_REFUSAL. Locked, every
    name meets that one rule; the row says that rule, and never the unlocked connector rule."""
    m = _locked_nothing_signed(tmp_path, monkeypatch)
    history.save({"servers": {}}, str(m.store))
    assert al.key_path(str(m.store)).exists()
    held, said = _call(m, server)
    row = _row(m, servers=0, connectors=1)
    assert held, said
    assert guard_hook.LOCKED_REFUSAL.format(server=server) in said, said
    assert row.endswith(KEYED_CONNECTOR_ROW), row
    for phrase in ("approval signed with the approval passphrase",
                   "until the person at this machine reviews"):
        assert phrase in row and phrase in said, phrase
    assert "allow that connector by name" not in row and "not checked" not in row, row


def test_an_unlocked_machine_is_untouched(tmp_path, monkeypatch):
    m = _machine(tmp_path, monkeypatch, "personal")
    history.save({"servers": {}}, str(m.store))
    if al.key_path(str(m.store)).exists():
        os.remove(al.key_path(str(m.store)))
    row = _row(m)
    assert "has no approval key" not in row and "no MCP server" not in row, row
    assert "until you run `mcpgawk` in your own terminal" in row, row


def test_the_words_never_say_what_only_a_server_state_may():
    for text in (NO_KEY_ROW, NO_KEY_CONNECTOR_ROW, al.NO_KEY_WORDS):
        assert not {"held", "holding", "holds"} & set(text.lower().replace(",", " ").split()), text
    assert al.NO_KEY_WORDS == NO_KEY_WORDS


# ── approve --list and approvals status ──────────────────────────────────────────────────────────
def _cli(store, monkeypatch, capsys, *argv):  # noqa: F811
    monkeypatch.setenv("MCPGAWK_HISTORY", store)
    monkeypatch.setattr(history, "default_path", lambda: store)
    monkeypatch.setattr(status, "hold_cover_here", lambda: "all")
    monkeypatch.setattr(al, "read_passphrase", lambda prompt: PASS)
    capsys.readouterr()
    rc = cli._dispatch(list(argv))
    said = capsys.readouterr()
    return rc, said.out + said.err


def _approved_then_locked(store):  # noqa: F811
    history.approve("mcp:srv", store)                  # unlocked: unsigned
    _lock(store)
    assert history.needs_signature(history.load(store)) == ["mcp:srv"]


def test_approve_list_in_a_keyless_account_names_no_command(store, anchor_dir, person,  # noqa: F811
                                                            monkeypatch, capsys):
    _approved_then_locked(store)
    _rc, keyed = _cli(store, monkeypatch, capsys, "approve", "--list")
    assert "Approve each with your passphrase once you have reviewed it:" in keyed, keyed
    assert "    mcpgawk approve mcp:srv" in keyed, keyed
    os.remove(al.key_path(store))
    rc, said = _cli(store, monkeypatch, capsys, "approve", "--list")
    assert rc == 0
    assert ("1 server(s) hold a baseline this machine cannot verify — no valid approval "
            "signature. This account has no approval key, so nothing can be approved from this "
            "account:") in said, said
    assert "srv  (mcp:srv)" in said, said
    assert "mcpgawk approve" not in said and "your passphrase" not in said, said


def test_approve_list_in_a_keyless_account_names_no_command_for_a_changed_server(
        store, anchor_dir, person, monkeypatch, capsys):  # noqa: F811
    """A changed server and one that appeared after the fleet approval: listed, with no command
    that could only refuse."""
    _approved_then_locked(store)
    s = history.load(store)
    moved = dict(s["servers"]["mcp:srv"]["history"][-1], pin="p2", tools={"read": "bbbbbbbbbbbb"},
                 items={"tool.read": "bbbbbbbbbbbb"})
    s["servers"]["mcp:srv"]["history"].append(moved)
    history.save(s, store)
    assert history.pending(history.load(store)) == ["mcp:srv"]
    _rc, keyed = _cli(store, monkeypatch, capsys, "approve", "--list")
    assert "1 server(s) changed since their baseline:" in keyed, keyed
    assert "Then accept it:" in keyed and "    mcpgawk approve mcp:srv" in keyed, keyed
    os.remove(al.key_path(store))
    rc, said = _cli(store, monkeypatch, capsys, "approve", "--list")
    assert rc == 0
    assert "1 server(s) changed since their baseline:" in said and "(mcp:srv)" in said, said
    assert said.rstrip().endswith("This account has no approval key, so nothing can be approved "
                                  "from this account."), said
    assert "mcpgawk approve" not in said and "accept it" not in said, said


def test_approvals_status_in_a_keyless_account_says_so(store, anchor_dir, person,  # noqa: F811
                                                       monkeypatch, capsys):
    _approved_then_locked(store)
    _rc, keyed = _cli(store, monkeypatch, capsys, "approvals", "status")
    assert keyed.startswith("LOCKED — approvals on this machine need your passphrase (anchor: "), keyed
    os.remove(al.key_path(store))
    rc, said = _cli(store, monkeypatch, capsys, "approvals", "status")
    assert rc == 0
    first = said.splitlines()[0]
    assert first.startswith("LOCKED — this machine is locked (anchor: "), said
    assert first.endswith("), and " + NO_KEY_WORDS + "."), said
    assert "your passphrase" not in said, said
