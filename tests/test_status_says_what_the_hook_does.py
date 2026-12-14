"""`mcpgawk status` says what the installed hook DOES with a call, in each state it describes.

Measured on the 0.1.95 candidate (2026-11-26, a throwaway container, the real hook reading the
account's own home): one configured server, nothing approved. The hook denied the call ("has not
been approved on this machine ... held") while status said "calls are seen and logged, not
checked". Connectors only: the same contradiction. With a verify profile and nothing approved,
status said "every MCP call checked against your baseline" when there was no baseline at all.

Each case builds the state through the canonical writers, runs the REAL hook on a call (the
verdict-matrix harness, as every hook-verdict test does), and renders status's row from the same
state through status's own facts (`runtime_facts`, `on_words`). The row may not promise what the
hook does not do, and where it names the person's next step, the hook's own message says it too.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from mcpgawk import approval_lock as al
from mcpgawk import history, hold, status
from mcpgawk.protect import at_approved_baseline

from test_hook_verdict_matrix import (_KEY, FORMATS, WIN, Machine, _denied, _event, _plant_unvouched,
                                      _run, _sighting, _signer, skip_unless_this_mode_exists_here)

CONNECTOR = "claude_ai_Gmail"


def _machine(tmp_path, monkeypatch, mode: str) -> Machine:
    """The harness's machine, with THIS process pointed at the same store the hook subprocess
    reads (Machine.env sets MCPGAWK_HISTORY for the hook): status and the hook see one machine."""
    skip_unless_this_mode_exists_here(mode)
    m = Machine(tmp_path / mode, mode, monkeypatch)
    monkeypatch.setenv("MCPGAWK_HISTORY", str(m.store))
    return m


def _status(m: Machine, *, servers: int = 1, connectors: int = 0,
            store_path: "str | None" = None) -> str:
    """status's text for this machine's state, through status's own facts (as `collect` reads
    them), with the pending servers it would list."""
    shown = Path(store_path) if store_path else m.store   # the store THIS SCREEN shows
    store = (json.loads(shown.read_text(encoding="utf-8")) if shown.is_file()
             else {"servers": {}})                        # as history.load_checked reads a new one
    pending_keys = history.pending(store)
    covered = at_approved_baseline(store, pending_keys)
    return status.render(hook_health={"claude-code": "ok"}, guard_path=None,
                         agents={"claude-code": servers},
                         connectors={"claude-code": connectors} if connectors else {},
                         baseline_total=len(covered), pending=list(pending_keys),
                         pending_keys=list(pending_keys), behaviour_tools=None,
                         # as `collect` reads it: the one answer, from the hook's copy of THIS store
                         pending_hold=hold.for_keys(store, pending_keys, path=str(shown)),
                         enforce_available=False, last_activity=None,
                         **status.runtime_facts(store, covered,
                                                store_path=store_path or str(m.store)))


def _row(m: Machine, **kw) -> str:
    """status's Claude Code row."""
    return next(ln for ln in _status(m, **kw).splitlines() if "Claude Code" in ln)


def _call(m: Machine, server: str, tool: str = "read", fmt: str = "claude") -> tuple[bool, str]:
    """(held, everything the hook said) for one real call, in agent format `fmt`."""
    proc, _ = _run(m, fmt, _event(fmt, server, tool))
    said = proc.stdout.decode("utf-8", "replace") + proc.stderr.decode("utf-8", "replace")
    return _denied(fmt, proc.stdout), said


def _nothing_approved(m: Machine) -> None:
    """A fresh machine: no scan has recorded anything, nobody approved anything."""
    history.save({"servers": {}}, str(m.store))


def _sighted_not_approved(m: Machine) -> None:
    """What a scan leaves: a first sighting, which no person approved."""
    history.save({"servers": {"mcp:srv": {"aliases": ["srv"], "history": [_sighting()]}}},
                 str(m.store))


# ── personal ────────────────────────────────────────────────────────────────────────────────────

def test_personal_nothing_approved_the_hook_holds_and_status_says_so(tmp_path, monkeypatch):
    m = _machine(tmp_path, monkeypatch, "personal")
    _nothing_approved(m)
    held, said = _call(m, "srv")
    row = _row(m)
    assert held, said
    assert "every call to an MCP server is blocked" in row and "not checked" not in row
    # The step the row names is the hook's own step for this case (NOT_APPROVED_PERSON["unseen"]).
    step = "run `mcpgawk` in your own terminal to scan your servers and approve them"
    assert step in row and step in said.lower()


def test_personal_first_sighting_only_is_held_and_status_says_so(tmp_path, monkeypatch):
    m = _machine(tmp_path, monkeypatch, "personal")
    _sighted_not_approved(m)
    held, said = _call(m, "srv")
    assert held, said
    assert "every call to an MCP server is blocked" in _row(m)


def test_personal_connectors_only_are_held_until_allowed_by_name(tmp_path, monkeypatch):
    m = _machine(tmp_path, monkeypatch, "personal")
    _nothing_approved(m)
    held, said = _call(m, CONNECTOR)
    row = _row(m, servers=0, connectors=1)
    assert held, said
    assert "claude.ai connector is blocked until you allow that connector by name" in row
    assert "by name" in said and "in your own terminal" in said
    # Any other name the hook has no record of is held too, with the hook's own "unseen" step.
    other_held, other_said = _call(m, "claude-artifacts")
    step = "run `mcpgawk` in your own terminal to scan your servers and approve them"
    assert other_held, other_said
    assert step in row and step in other_said.lower(), (row, other_said)


def test_personal_allowed_by_name_passes_and_status_says_unchecked(tmp_path, monkeypatch):
    m = _machine(tmp_path, monkeypatch, "personal")
    _nothing_approved(m)
    history.approve_name_only(CONNECTOR, None, path=str(m.store))
    passed_held, said = _call(m, CONNECTOR)
    srv_held, _ = _call(m, "srv")
    row = _row(m)
    assert not passed_held, said
    assert srv_held
    assert "every call to an MCP server is blocked" in row
    assert "1 server(s) allowed by name pass, their tools not checked" in row


def test_personal_approved_server_passes_and_status_says_checked(tmp_path, monkeypatch):
    m = _machine(tmp_path, monkeypatch, "personal")       # srv approved by a person
    held, said = _call(m, "srv")
    assert not held, said
    assert "checked against your baseline" in _row(m)


# ── locked ──────────────────────────────────────────────────────────────────────────────────────

def test_locked_signed_approval_passes_and_status_says_checked(tmp_path, monkeypatch):
    m = _machine(tmp_path, monkeypatch, "locked")         # srv approved WITH the passphrase
    held, said = _call(m, "srv")
    assert not held, said
    assert "checked against your baseline" in _row(m)


def test_locked_after_an_unsigned_approval_the_hook_refuses_and_status_says_so(tmp_path,
                                                                                monkeypatch):
    """Approved, then locked: the approval carries no signature, so the hook refuses the server.
    status used to count it as "checked against your baseline"."""
    skip_unless_this_mode_exists_here("locked")
    m = _machine(tmp_path, monkeypatch, "personal")       # srv approved, unsigned
    _signer(m.store)
    al.write_anchor_unprivileged_for_tests(_KEY["pub"])   # now lock the machine
    held, said = _call(m, "srv")
    row = _row(m)
    assert held, said
    assert "checked against your baseline" not in row
    assert "no server has an approval signed with your passphrase" in row
    assert "signed with" in said


def test_locked_allowed_by_name_with_the_passphrase_passes(tmp_path, monkeypatch):
    m = _machine(tmp_path, monkeypatch, "locked")
    history.approve_name_only(CONNECTOR, _signer(m.store), path=str(m.store))
    held, said = _call(m, CONNECTOR)
    assert not held, said
    assert "1 server(s) allowed by name pass, their tools not checked" in _row(m)


# ── organisation ────────────────────────────────────────────────────────────────────────────────

def test_organisation_the_signed_list_decides_and_status_says_who_approves(tmp_path, monkeypatch):
    m = _machine(tmp_path, monkeypatch, "organisation")   # the signed list approves srv only
    listed_held, said_listed = _call(m, "srv")
    other_held, said_other = _call(m, "fresh")
    row = _row(m)
    assert not listed_held, said_listed
    assert other_held, said_other
    assert "your organisation's signed list" in row and "your security team" in row
    assert "your security team" in said_other
    assert "checked against your baseline" not in row


@pytest.mark.parametrize("words", ["seen and logged", "calls are seen"])
def test_no_state_here_renders_the_old_contradiction(tmp_path, monkeypatch, words):
    m = _machine(tmp_path, monkeypatch, "personal")
    for setup in (_nothing_approved, _sighted_not_approved):
        setup(m)
        assert words not in _row(m)
        assert words not in _row(m, servers=0, connectors=2)


# ── every agent format: the same decision, a different wire shape ────────────────────────────────

@pytest.mark.parametrize("fmt", FORMATS)
def test_every_format_holds_what_status_says_is_held(tmp_path, monkeypatch, fmt):
    m = _machine(tmp_path, monkeypatch, "personal")
    _nothing_approved(m)
    assert "every call to an MCP server is blocked" in _row(m)
    held, said = _call(m, "srv", fmt=fmt)
    assert held, said
    connector_held, said = _call(m, CONNECTOR, fmt=fmt)
    assert connector_held, said


@pytest.mark.parametrize("fmt", FORMATS)
def test_every_format_passes_what_status_says_passes(tmp_path, monkeypatch, fmt):
    m = _machine(tmp_path, monkeypatch, "personal")       # srv approved by a person
    history.approve_name_only(CONNECTOR, None, path=str(m.store))
    row = _row(m)
    assert "checked against your baseline" in row and "1 server(s) allowed by name pass" in row
    for server in ("srv", CONNECTOR):
        held, said = _call(m, server, fmt=fmt)
        assert not held, (server, said)


# ── Claude Desktop's own tools pass, and a "held" row says so ───────────────────────────────────

def test_claude_desktops_own_tools_pass_and_the_held_row_excepts_them(tmp_path, monkeypatch):
    m = _machine(tmp_path, monkeypatch, "personal")
    _nothing_approved(m)
    held, said = _call(m, "ccd_turn")
    row = _row(m)
    assert not held, said                                # guard_hook.AGENT_BUILTIN_SERVERS
    assert "every call to an MCP server is blocked (Claude Desktop's own tools are not)" in row


# ── changed since approval, and baselines no person stands behind ───────────────────────────────

def test_a_changed_server_is_held_and_status_lists_it_as_held(tmp_path, monkeypatch):
    m = _machine(tmp_path, monkeypatch, "personal")       # srv approved
    m.later_sighting(_sighting(read="bbbbbbbbbbbb"))      # its tool changed under it
    held, said = _call(m, "srv")
    text = _status(m)
    assert held, said
    # Its only tool changed, so no tool is left to pass: the founder's first state (29 Nov 2026).
    assert "1 server(s) changed since their baseline: 1 held." in text
    assert "srv: Held: every call is blocked until you approve it" in text
    assert "A tool that is not in the approved baseline is blocked." in text


@pytest.mark.parametrize("situation", ["V1c-unknown-origin", "V1d-unattended-origin"])
def test_a_baseline_no_person_stands_behind_is_held_and_status_says_so(tmp_path, monkeypatch,
                                                                      situation):
    m = _machine(tmp_path, monkeypatch, "personal")
    _nothing_approved(m)
    _plant_unvouched(m.store, situation)
    held, said = _call(m, "legacy")
    assert held, said
    assert "no server is approved yet, so every call to an MCP server is blocked" in _row(m)


# ── the hook's copy of the approvals ─────────────────────────────────────────────────────────────

def test_a_stale_copy_holds_everything_and_status_names_the_cause(tmp_path, monkeypatch):
    m = _machine(tmp_path, monkeypatch, "personal")       # srv approved
    with open(m.store, "a", encoding="utf-8") as f:      # the store changes; its copy does not
        f.write("\n")
    held, said = _call(m, "srv")
    row = _row(m)
    assert held, said
    assert "copy of your approvals is out of date" in row and "every call to an MCP server is blocked" in row
    assert "`mcpgawk scan`" in row and "mcpgawk scan" in said
    assert "checked against your baseline" not in row


def test_a_missing_copy_holds_everything_and_status_names_the_cause(tmp_path, monkeypatch):
    m = _machine(tmp_path, monkeypatch, "personal")
    m.projection.unlink()
    held, said = _call(m, "srv")
    row = _row(m)
    assert held, said
    assert "copy of your approvals is missing or unreadable" in row
    assert "checked against your baseline" not in row


# ── strict mode tightens nothing the row promises ───────────────────────────────────────────────

def test_strict_mode_agrees_with_the_row(tmp_path, monkeypatch):
    m = _machine(tmp_path, monkeypatch, "personal")       # srv approved
    history.set_guard_strict(True, path=str(m.store))
    history.approve_name_only(CONNECTOR, None, path=str(m.store))
    row = _row(m)
    assert "checked against your baseline" in row and "1 server(s) allowed by name pass" in row
    for server, want_held in (("srv", False), (CONNECTOR, False), ("fresh", True)):
        held, said = _call(m, server)
        assert held is want_held, (server, said)


# ── MCPGAWK_STATE_HOME: the row describes the store the hook reads ──────────────────────────────

def test_with_the_state_home_moved_the_row_describes_the_hooks_own_store(tmp_path, monkeypatch):
    m = _machine(tmp_path, monkeypatch, "personal")       # the person's own store: srv approved
    from mcpgawk import guard_hook
    moved = tmp_path / "moved"
    monkeypatch.delenv("MCPGAWK_HISTORY", raising=False)
    monkeypatch.setenv("MCPGAWK_STATE_HOME", str(moved))
    monkeypatch.setattr(guard_hook, "DEFAULT_HISTORY", m.store)   # the account's own home
    shown = history.default_path()
    assert str(moved) in str(shown), shown             # the screen shows the moved, empty store
    held, said = _call(m, "srv")                          # the hook reads the person's store
    row = _row(m, store_path=str(shown))
    assert not held, said
    assert "checked against your baseline" in row


# ── machines whose mode cannot be told, and an organisation anchor that cannot be trusted ───────

def test_an_untrusted_lock_anchor_holds_everything_and_status_says_so(tmp_path, monkeypatch):
    m = _machine(tmp_path, monkeypatch, "locked")
    os.chmod(m.anchor_dir / al.ANCHOR_FILE, 0o664)        # group-writable: not a lock anyone trusts
    held, said = _call(m, "srv")
    row = _row(m)
    assert held, said
    assert "it cannot tell how this machine is set up" in row and "every MCP call is blocked" in row


@pytest.mark.skipif(WIN, reason="a mode-000 folder is still searchable on Windows")
def test_an_unsearchable_anchor_folder_holds_everything_and_status_says_so(tmp_path, monkeypatch):
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        pytest.skip("root can search a mode-000 folder")
    m = _machine(tmp_path, monkeypatch, "personal")
    os.chmod(m.anchor_dir, 0o000)
    try:
        held, said = _call(m, "srv")
        row = _row(m)
    finally:
        os.chmod(m.anchor_dir, 0o755)
    assert held, said
    assert "it cannot tell how this machine is set up" in row


def test_a_corrupt_organisation_anchor_holds_everything_and_status_says_so(tmp_path, monkeypatch):
    m = _machine(tmp_path, monkeypatch, "organisation")
    from mcpgawk import org_trust
    (m.anchor_dir / org_trust.ORG_ANCHOR_FILE).write_text("{ corrupt")
    for server in ("srv", "fresh"):
        held, said = _call(m, server)
        assert held, (server, said)
    row = _row(m)
    assert "organisation anchor cannot be trusted" in row
    assert "every call to an MCP server is blocked until your administrator repairs it" in row


def test_locked_with_a_stale_copy_refuses_and_status_names_the_same_step(tmp_path, monkeypatch):
    m = _machine(tmp_path, monkeypatch, "locked")         # srv approved with the passphrase
    with open(m.store, "a", encoding="utf-8") as f:
        f.write("\n")
    held, said = _call(m, "srv")
    row = _row(m)
    assert held, said
    assert "copy of your approvals is out of date" in row
    # LOCKED_UNREADABLE_HUMAN and the row send the person to the same step.
    assert "mcpgawk scan` in your own terminal to rebuild it" in said
    assert "`mcpgawk scan` in your own terminal to rebuild it" in row
