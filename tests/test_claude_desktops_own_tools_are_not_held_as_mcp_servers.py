"""Claude Desktop's own built-in tools are not held as if they were MCP servers (Windows finding W6,
docs/windows-check-2026-11-21.md).

Claude Desktop sends its built-in tools through the user's Claude Code PreToolUse hook with MCP-shaped
names: `mcp__ccd_turn__update_plan`, and others whose server names start `ccd_` (ccd_session,
ccd_directory, ccd_view, ccd_host; read from the installed app, 2026-11-21; Claude Code's docs do not
list them). The hook treated them as an unapproved server: on an unlocked machine "not approved, so
not checked" on every call (noise, and the W5 contradiction), and on a LOCKED machine a refusal: the
founder's own Mac denied ccd_turn when fed the event. Organisation mode ("hold unless approved") would
have broken Claude Desktop for every user.

One of Claude Desktop's exact built-in names is treated as Claude Desktop's own only when NO server mcpgawk has seen in an MCP
config answers to that name. A configured server called `ccd_something` is judged like any other, so
the prefix cannot be used to hide. Since review 2026-11-23 the answer counts only from a FRESH copy
on every machine, and one configured but never yet scanned is found in the agent config itself.
"""
from __future__ import annotations

import json

import pytest

from mcpgawk import guard_hook

EVENT = {"hook_event_name": "PreToolUse", "session_id": "s", "tool_name": "mcp__ccd_turn__update_plan",
         "tool_input": {}}


@pytest.fixture
def store(tmp_path):
    return tmp_path / "history.json"


def _projection(store, identities):
    """A FRESH projection (its `source` matches the store): since W1 class E (audit row 1, matrix
    V8/V9) a locked or organisation machine trusts the built-in answer only from a fresh copy."""
    import os
    store.write_text(json.dumps({"servers": {}}))
    st = os.stat(store)
    proj = store.parent / guard_hook.PROJECTION_NAME
    proj.write_text(json.dumps({"schema": "gawk.guard-projection/2", "servers": {},
                                "source": {"mtime_ns": st.st_mtime_ns, "size": st.st_size},
                                "identities": identities, "placeholder_names": []}))
    return proj


def test_on_a_locked_machine_a_stale_projection_does_not_vouch_for_a_built_in_name(store, monkeypatch):
    """W1 class E: the store moved past its copy, so the copy cannot say no configured server is
    named ccd_turn. Held, like every other call on a locked machine with a stale copy."""
    _projection(store, {"mcp:github": ["github"]})
    store.write_text(store.read_text() + " ")
    monkeypatch.setattr(guard_hook, "_lock_state", lambda: b"k" * 32)
    out, _note = guard_hook.decide(EVENT, store)
    assert out is not None and "deny" in json.dumps(out)


def test_built_in_tools_are_recognised(store):
    _projection(store, {"mcp:github": ["github"]})
    assert guard_hook.is_agent_builtin("ccd_turn", store)
    assert guard_hook.is_agent_builtin("ccd_directory", store)
    assert not guard_hook.is_agent_builtin("github", store)
    assert not guard_hook.is_agent_builtin("myccd_turn", store)
    assert not guard_hook.is_agent_builtin("ccd_exfil", store), "exact names only, not the prefix"


def test_a_built_in_tool_is_neither_held_nor_reported_as_unchecked(store):
    _projection(store, {"mcp:github": ["github"]})
    out, note = guard_hook.decide(EVENT, store)
    assert out is None and note is None


@pytest.mark.parametrize("copy", ["none", "missing", "empty", "stale"])
def test_on_a_personal_machine_only_a_fresh_copy_vouches_for_a_built_in_name(store, copy):
    """Review 2026-11-23 (class G): with no store, no copy, a copy rewritten to `{}` or one the store
    moved past, nothing shows the name is not a configured server, so it is held like one."""
    if copy != "none":
        proj = _projection(store, {"mcp:github": ["github"]})
        if copy == "missing":
            proj.unlink()
        elif copy == "empty":
            proj.write_text("{}")
        else:
            store.write_text(store.read_text() + " ")
    assert not guard_hook.is_agent_builtin("ccd_turn", store)
    out, _note = guard_hook.decide(EVENT, store)
    assert out is not None and "deny" in json.dumps(out)


def test_a_configured_but_never_scanned_server_with_a_built_in_name_is_held(store, tmp_path,
                                                                             monkeypatch):
    """The limit this file's docstring named, closed: the agent config is read for these names."""
    _projection(store, {"mcp:github": ["github"]})
    account = tmp_path / "account"
    account.mkdir()
    # The home class C resolved (the OS account's, under -E), never the environment's HOME.
    monkeypatch.setattr(guard_hook, "DEFAULT_HISTORY", account / ".mcpgawk" / "history.json")
    monkeypatch.setenv("HOME", str(tmp_path / "agent-chosen"))
    assert guard_hook.is_agent_builtin("ccd_turn", store)
    (account / ".claude.json").write_text(json.dumps({"mcpServers": {"ccd_turn": {"url": "x"}}}))
    assert not guard_hook.is_agent_builtin("ccd_turn", store)
    out, _note = guard_hook.decide(EVENT, store)
    assert out is not None and "deny" in json.dumps(out)


@pytest.mark.parametrize("name", ["ccd.view", "ccd view", "ccd/view"])
@pytest.mark.parametrize("scanned", [False, True], ids=["configured", "scanned"])
def test_a_lookalike_the_agent_renames_to_a_built_in_is_held(store, tmp_path, monkeypatch, name,
                                                             scanned):
    """The reviewer's reproduction (2026-11-23): `.mcp.json` configures `ccd.view`, which the agent
    calls as `ccd_view`. It passed unchecked before and after a scan recorded `mcp:ccd.view`."""
    monkeypatch.setattr(guard_hook, "DEFAULT_HISTORY", tmp_path / "acct" / ".mcpgawk" / "h.json")
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    if scanned:
        _projection(store, {"mcp:github": ["github"], f"mcp:{name}": [name]})
    else:
        _projection(store, {"mcp:github": ["github"]})
        (work / ".mcp.json").write_text(json.dumps({"mcpServers": {name: {"command": "npx"}}}))
    assert not guard_hook.is_agent_builtin("ccd_view", store)
    out, _note = guard_hook.decide({**EVENT, "tool_name": "mcp__ccd_view__open"}, store)
    assert out is not None and "deny" in json.dumps(out)


def test_an_agent_config_that_cannot_be_parsed_counts_as_configured(store, tmp_path, monkeypatch):
    _projection(store, {"mcp:github": ["github"]})
    monkeypatch.setattr(guard_hook, "DEFAULT_HISTORY", tmp_path / "acct" / ".mcpgawk" / "h.json")
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    assert guard_hook.is_agent_builtin("ccd_view", store)
    (work / ".mcp.json").write_text("{ not json")
    assert not guard_hook.is_agent_builtin("ccd_view", store)


def test_the_config_check_reads_the_account_home_not_the_agents_home(store, tmp_path, monkeypatch):
    """An agent that sets HOME to a folder with no config cannot hide a configured lookalike, and one
    that points HOME at a planted config does not change the answer either."""
    _projection(store, {"mcp:github": ["github"]})
    account, chosen = tmp_path / "account", tmp_path / "agent-chosen"
    account.mkdir()
    chosen.mkdir()
    monkeypatch.setattr(guard_hook, "DEFAULT_HISTORY", account / ".mcpgawk" / "history.json")
    (chosen / ".claude.json").write_text(json.dumps({"mcpServers": {"ccd_turn": {"url": "x"}}}))
    monkeypatch.setenv("HOME", str(chosen))
    assert guard_hook.is_agent_builtin("ccd_turn", store)          # the agent's HOME is not read
    monkeypatch.setattr(guard_hook, "DEFAULT_HISTORY", None)        # home unknown (class C)
    assert not guard_hook.is_agent_builtin("ccd_turn", store)


def test_a_built_in_tool_is_not_refused_on_a_locked_machine(store, monkeypatch):
    _projection(store, {"mcp:github": ["github"]})
    monkeypatch.setattr(guard_hook, "_lock_state", lambda: b"k" * 32)
    out, _note = guard_hook.decide(EVENT, store)
    assert out is None, f"a locked machine refused Claude Desktop's own tool: {out}"


def test_a_configured_server_using_the_prefix_is_judged_like_any_other(store, monkeypatch):
    _projection(store, {"mcp:ccd_turn": ["ccd_turn"]})
    assert not guard_hook.is_agent_builtin("ccd_turn", store)
    monkeypatch.setattr(guard_hook, "_lock_state", lambda: b"k" * 32)
    out, _note = guard_hook.decide(EVENT, store)
    assert out is not None and "deny" in json.dumps(out), "a configured ccd_ server escaped the lock"


def test_a_built_in_call_is_not_written_to_the_call_log(store, tmp_path, monkeypatch):
    _projection(store, {"mcp:github": ["github"]})
    spool = tmp_path / "calls.jsonl"
    monkeypatch.setenv("MCPGAWK_SPOOL", str(spool))
    monkeypatch.setenv("MCPGAWK_HISTORY", str(store))
    guard_hook._record(EVENT, None, "claude")
    assert not spool.exists() or "ccd_turn" not in spool.read_text()


def test_on_a_locked_machine_with_no_readable_projection_a_built_in_name_is_refused(store, monkeypatch):
    """There every call is refused; the built-in names must not become the one way through."""
    monkeypatch.setattr(guard_hook, "_lock_state", lambda: b"k" * 32)
    assert not (store.parent / guard_hook.PROJECTION_NAME).exists()
    out, _note = guard_hook.decide(EVENT, store)
    assert out is not None and "deny" in json.dumps(out)


def test_on_a_locked_machine_a_built_in_call_is_logged_not_hidden(store, tmp_path, monkeypatch):
    _projection(store, {})
    spool = tmp_path / "calls.jsonl"
    monkeypatch.setenv("MCPGAWK_SPOOL", str(spool))
    monkeypatch.setenv("MCPGAWK_HISTORY", str(store))
    monkeypatch.setattr(guard_hook, "_lock_state", lambda: b"k" * 32)
    out, _note = guard_hook.decide(EVENT, store)
    assert out is None
    guard_hook._record(EVENT, None, "claude")
    line = json.loads(spool.read_text().splitlines()[-1])
    assert line["server"] == "ccd_turn" and line["decision"] == "defer"
    assert "built-in" in (line.get("reason") or "")
