"""Where the organisation's managed hook covers Claude Code (plan S6), the PRINTED surfaces say so.

`guard install` added nothing there, so "Claude Code picks this up without a restart" described a
change that did not happen; and `status` named the user-level settings file as Claude Code's hook
when the hook that covers it is the managed drop-in.
"""
from __future__ import annotations

import dataclasses
import json
from pathlib import Path

import pytest

from mcpgawk import agents, cli, guard, managed_policy, org_managed, status

_REAL = agents.ADAPTERS["claude-code"]
RESTART = "Claude Code picks this up without a restart."


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """Managed folder and user-level settings in tmp; HOME in tmp; no real agent config touched."""
    root = tmp_path / "ClaudeCode"
    monkeypatch.setattr(managed_policy, "_system_dirs", lambda: [root])
    monkeypatch.setattr(managed_policy, "_mdm_plists", lambda: [])
    monkeypatch.setattr(managed_policy, "_remote_cache", lambda: tmp_path / "no-remote.json")
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))        # what Path.home() reads on Windows
    user = home / ".claude" / "settings.json"
    monkeypatch.setattr(guard, "CLAUDE_USER_SETTINGS", user)
    # Every agent's config in tmp, so neither install nor status reads or rewrites a real one.
    fake = {k: dataclasses.replace(a, config=tmp_path / "agents" / k / a.config.name)
            for k, a in agents.ADAPTERS.items()}
    fake["claude-code"] = dataclasses.replace(_REAL, config=user)
    monkeypatch.setattr(agents, "ADAPTERS", fake)
    return root, user


def _place(root: Path) -> Path:
    drop = root / "managed-settings.d"
    drop.mkdir(parents=True)
    path = drop / org_managed.FILE_NAME
    path.write_text(json.dumps(org_managed.document()), encoding="utf-8")
    return path


def _install(capsys) -> str:
    assert cli.main(["guard", "install"]) == 0
    return capsys.readouterr().out


def test_install_covered_by_the_managed_hook_promises_no_pickup(machine, capsys):
    root, user = machine
    _place(root)
    out = _install(capsys)
    assert guard.MANAGED_COVERS in out, out
    assert RESTART not in out, out
    assert not user.exists(), "a user-level hook was written beside the managed one"


def test_install_without_a_managed_hook_still_says_it_is_picked_up(machine, capsys):
    _root, user = machine
    out = _install(capsys)
    assert guard.MANAGED_COVERS not in out, out
    assert RESTART in out, out
    assert guard.MARKER in user.read_text(encoding="utf-8")


def _status(capsys, *flags) -> str:
    assert cli.main(["status", *flags]) == 0
    return capsys.readouterr().out


@pytest.fixture
def one_server(machine):
    """One Claude Code server, so status has a Claude Code row to read."""
    home = machine[1].parent.parent
    (home / ".claude.json").write_text(json.dumps(
        {"mcpServers": {"srv": {"command": "definitely-not-launched-mcp"}}}), encoding="utf-8")
    return machine


def test_status_names_the_managed_hook_not_the_user_settings(one_server, capsys):
    root, user = one_server
    placed = _place(root)
    text = _status(capsys)
    lines = " ".join(text.split())
    assert f"Claude Code hook: {status.MANAGED_HOOK_WORDS}, {placed}" in lines, text
    assert str(user) not in text, text
    claude_row = next(r for r in json.loads(_status(capsys, "--json"))["agents"]
                      if r["client"] == "claude-code")
    assert claude_row["hook"] == "ok", claude_row
    assert claude_row["hook_file"] == str(placed) and claude_row["hook_from"] == "managed", claude_row


def test_status_still_names_the_user_settings_without_a_managed_hook(one_server, capsys):
    _root, user = one_server
    _install(capsys)
    text = _status(capsys)
    assert f"Claude Code hook: {user}" in " ".join(text.split()), text
    assert status.MANAGED_HOOK_WORDS not in text, text
    claude_row = next(r for r in json.loads(_status(capsys, "--json"))["agents"]
                      if r["client"] == "claude-code")
    assert claude_row["hook_file"] == str(user) and claude_row["hook_from"] == "user", claude_row
