"""Bare `mcpgawk` gives Claude Code its hook even when Claude Code has never been run.

MEASURED 2026-12-23 on a bare container (Claude Code 2.1.357 installed, never started): Claude
Code creates ~/.claude on its first run, so the front door's "is this agent here" test (does the
configuration folder exist) said no, installed nothing and printed one quiet line. A person who
installs both on the same day and types `mcpgawk` first had no protection.

The rule now lives in one place, agents.installed_here: the folder exists, OR the agent's own
command is on the PATH. Claude Code is the only agent that carries a command name.
"""
from __future__ import annotations

import dataclasses
import inspect
import sys

import pytest

from mcpgawk import agents, cli, guard, hook_watch


@pytest.fixture
def claude(tmp_path, monkeypatch):
    """Claude Code's adapter pointed at a home where it has never run: no .claude folder."""
    monkeypatch.setenv(hook_watch.STORE_ENV, str(tmp_path / "protected-agents.json"))
    cfg = tmp_path / "home" / ".claude" / "settings.json"
    adapter = dataclasses.replace(agents.ADAPTERS["claude-code"], config=cfg)
    monkeypatch.setattr(agents, "ADAPTERS", {"claude-code": adapter})
    monkeypatch.setattr(guard, "CLAUDE_USER_SETTINGS", cfg)
    monkeypatch.setattr(guard, "managed_hook_covers_claude", lambda: False)
    monkeypatch.setattr(guard, "managed_hook_unrunnable", lambda fmt: False)
    return adapter


def _on_path(monkeypatch, *names):
    monkeypatch.setattr(agents, "_on_path", lambda command: command in names)


def test_never_run_and_not_installed_is_not_on_this_machine(claude, monkeypatch):
    _on_path(monkeypatch)
    assert not agents.installed_here(claude)


def test_never_run_but_on_the_path_is_on_this_machine(claude, monkeypatch):
    _on_path(monkeypatch, "claude")
    assert agents.installed_here(claude)


def test_the_folder_alone_is_still_enough(claude, monkeypatch):
    _on_path(monkeypatch)
    claude.config.parent.mkdir(parents=True)
    assert agents.installed_here(claude)


def test_only_claude_code_is_found_by_its_command():
    assert {k for k, a in agents.ADAPTERS.items() if a.binary} == {"claude-code"}
    assert agents.ADAPTERS["claude-code"].binary == "claude"


def test_an_agent_without_a_command_name_needs_its_folder(tmp_path, monkeypatch):
    cursor = dataclasses.replace(agents.ADAPTERS["cursor"], config=tmp_path / ".cursor" / "hooks.json")
    monkeypatch.setattr(agents, "_on_path", lambda command: True)
    assert not agents.installed_here(cursor)


def test_the_hook_is_written_and_recorded_when_the_folder_did_not_exist(claude, monkeypatch):
    _on_path(monkeypatch, "claude")
    assert not claude.config.parent.exists()
    line = hook_watch.install_and_record(claude)
    assert "Claude Code: installed" in line
    assert guard.is_installed_for(claude)
    assert hook_watch.state_for(claude) == "ok"


def test_the_front_door_asks_the_one_rule():
    """The front door must not carry its own copy of the test (it did, and that copy was the bug)."""
    src = inspect.getsource(cli)
    door = src[src.index("Runtime checking on. `guard.install` is idempotent"):]
    door = door[:door.index("No agent with a hook point found")]
    assert "agent_mod.installed_here(adapter)" in door
    assert "config.parent.is_dir()" not in door


def test_the_suite_answers_for_the_machine(claude):
    """Without a test saying otherwise, no agent command is on the PATH: the developer's own
    Claude Code must not decide a test (tests/public_conftest.py)."""
    assert not agents.installed_here(claude)
