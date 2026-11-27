"""The record of protected agents is written by the person's own paths and by nothing else
(hook_watch slice 3, FOUNDER 2026-11-20).

  * bare `mcpgawk`, the panel's Protect and `mcpgawk guard install` record "protected";
  * `mcpgawk guard uninstall` removes the hook from EVERY agent (it removed Claude Code's only) and
    records "removed on purpose", so the put-back message that names it tells the truth;
  * `--agent KEY` limits it to one agent;
  * an agent session still cannot uninstall, and a refused uninstall records nothing.
"""
from __future__ import annotations

import dataclasses
import sys

import pytest

from mcpgawk import agents, guard, history, hook_watch


@pytest.fixture
def fleet(tmp_path, monkeypatch):
    monkeypatch.setenv(hook_watch.STORE_ENV, str(tmp_path / "protected-agents.json"))
    made = {}
    for key, sub in (("claude-code", ".claude/settings.json"), ("cursor", ".cursor/hooks.json")):
        cfg = tmp_path / "home" / sub
        cfg.parent.mkdir(parents=True)
        made[key] = dataclasses.replace(agents.ADAPTERS[key], config=cfg)
    monkeypatch.setattr(agents, "ADAPTERS", made)
    monkeypatch.setattr(guard, "CLAUDE_USER_SETTINGS", made["claude-code"].config)
    return made


def _protect_all(fleet):
    for a in fleet.values():
        guard.install_for(a, python=sys.executable)
        hook_watch.record_protected(a)


def test_guard_install_records_claude_code_as_protected(fleet):
    assert guard.main(["install"]) == 0
    assert hook_watch.state_for(fleet["claude-code"]) == "ok"
    assert hook_watch.state_for(fleet["cursor"]) == "never"


def test_guard_install_with_a_custom_settings_path_records_nothing(fleet, tmp_path):
    assert guard.main(["install", "--settings", str(tmp_path / "elsewhere.json")]) == 0
    assert hook_watch.state_for(fleet["claude-code"]) == "never"


def test_guard_uninstall_removes_every_agents_hook_and_records_it_as_on_purpose(fleet, capsys):
    _protect_all(fleet)
    assert guard.main(["uninstall"]) == 0
    for a in fleet.values():
        assert guard.configured_commands(a) == [], a.key
        assert hook_watch.state_for(a) == "removed-on-purpose", a.key
        assert not hook_watch.repair(a).changed
    assert "Cursor" in capsys.readouterr().out


def test_guard_uninstall_for_one_agent_leaves_the_others(fleet):
    _protect_all(fleet)
    assert guard.main(["uninstall", "--agent", "cursor"]) == 0
    assert hook_watch.state_for(fleet["cursor"]) == "removed-on-purpose"
    assert hook_watch.state_for(fleet["claude-code"]) == "ok"
    assert guard.configured_commands(fleet["claude-code"])


def test_an_unknown_agent_is_refused(fleet, capsys):
    assert guard.main(["uninstall", "--agent", "nope"]) == 2
    assert "nope" in capsys.readouterr().err


def test_a_refused_uninstall_removes_and_records_nothing(fleet, monkeypatch):
    _protect_all(fleet)
    monkeypatch.delenv("MCPGAWK_APPROVE_NONINTERACTIVE", raising=False)
    monkeypatch.setenv(history.AGENT_ENV_MARKERS[0], "1")
    assert guard.main(["uninstall"]) == 4
    for a in fleet.values():
        assert hook_watch.state_for(a) == "ok", a.key


def test_the_panel_and_the_front_door_record_through_one_helper(fleet):
    out = hook_watch.install_and_record(fleet["cursor"])
    assert "Cursor" in out and hook_watch.state_for(fleet["cursor"]) == "ok"
    import inspect

    from mcpgawk import cli, panel
    assert "install_and_record(adapter)" in inspect.getsource(cli)
    assert "install_and_record(adapter)" in inspect.getsource(panel)
    assert "_guard.install_for(adapter)" not in inspect.getsource(panel)


def test_the_real_command_line_takes_agent(fleet):
    """Driving the shipped entry point found it (2026-11-20): `mcpgawk guard uninstall --agent
    cursor` was rejected by the top-level parser while guard.main accepted it. The path a customer
    takes is `mcpgawk ...`, so it is tested through that."""
    from mcpgawk.cli import main as cli_main
    _protect_all(fleet)
    assert cli_main(["guard", "uninstall", "--agent", "cursor"]) == 0
    assert hook_watch.state_for(fleet["cursor"]) == "removed-on-purpose"
    assert hook_watch.state_for(fleet["claude-code"]) == "ok"


def test_the_real_command_line_uninstall_covers_every_agent(fleet):
    from mcpgawk.cli import main as cli_main
    _protect_all(fleet)
    assert cli_main(["guard", "uninstall"]) == 0
    assert all(hook_watch.state_for(a) == "removed-on-purpose" for a in fleet.values())
