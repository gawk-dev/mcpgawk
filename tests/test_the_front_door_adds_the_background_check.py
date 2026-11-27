"""Bare `mcpgawk` adds the 15-minute background check along with the hooks (FOUNDER 2026-11-20 "yes
auto install"): a hook that is put back only if the person knew a second command protects few.

  * It is said before it happens: the consent screen lists it under "What I will change" and
    names the command that removes it.
  * It is added once: a working job is left alone and said nothing about; a broken one is fixed.
  * Never from an agent session: there it prints the command for the person to run.
  * `MCPGAWK_NO_HOOK_JOB=1` switches it off (the test suite sets it, so no test run can add a
    real job to the machine it runs on).
  * `mcpgawk guard uninstall` (every agent) removes the job too, so the screen's undo line is true.
"""
from __future__ import annotations

import dataclasses
import os
import sys

import pytest

from mcpgawk import agents, guard, history, hook_job, hook_watch, protect


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setattr(hook_job, "_home", lambda: h)
    monkeypatch.setattr(hook_job, "_platform", lambda: "darwin")
    if not hasattr(os, "getuid"):      # Windows playing macOS: launchctl's gui/<uid> needs a number
        monkeypatch.setattr(os, "getuid", lambda: 501, raising=False)
    calls: list[list[str]] = []
    monkeypatch.setattr(hook_job, "_run", lambda cmd: calls.append(list(cmd)) or 0)
    monkeypatch.delenv(hook_job.OFF_ENV, raising=False)
    return h, calls


def test_the_suite_itself_runs_with_the_job_switched_off():
    assert os.environ.get(hook_job.OFF_ENV) == "1", "a test run could add a real job to this machine"


def test_it_is_added_once_and_then_left_alone(home):
    h, calls = home
    first = hook_job.ensure()
    assert hook_job.status() == "installed" and first and "every 15 minutes" in first
    n = len(calls)
    assert hook_job.ensure() is None and len(calls) == n


def test_a_broken_job_is_fixed(home, monkeypatch):
    monkeypatch.setattr(hook_job, "_interpreter", lambda: "/nonexistent/python")
    hook_job.install()
    assert hook_job.status() == "broken"
    monkeypatch.setattr(hook_job, "_interpreter", lambda: sys.executable)
    assert hook_job.ensure() and hook_job.status() == "installed"


def test_an_agent_session_gets_the_command_not_the_job(home, monkeypatch):
    monkeypatch.delenv("MCPGAWK_APPROVE_NONINTERACTIVE", raising=False)
    monkeypatch.setenv(history.AGENT_ENV_MARKERS[0], "1")
    line = hook_job.ensure()
    assert hook_job.status() == "absent"
    assert line and "mcpgawk guard watch --install" in line


def test_the_switch_turns_it_off(home, monkeypatch):
    monkeypatch.setenv(hook_job.OFF_ENV, "1")
    assert hook_job.ensure() is None and hook_job.status() == "absent"


def test_an_unsupported_platform_says_how_to_run_it_yourself(home, monkeypatch):
    """Windows is supported since "go with a" (FOUNDER 2026-11-27). A platform with no scheduler
    this module knows adds nothing and says so (row 6: said, never silent). Until 2026-11-27 this
    test used win32, and passed only because its fake answered the Task Scheduler query."""
    monkeypatch.setattr(hook_job, "_platform", lambda: "freebsd14")
    said = hook_job.ensure()
    assert said and "run `mcpgawk guard watch` from your own scheduler" in said


def test_the_consent_screen_says_it_and_how_to_remove_it():
    text = protect.consent_prompt(2, ["Cursor"])
    changes = text.split("What I will change:")[1].split("[1]")[0]
    from mcpgawk import hook_job
    # Promised only where it will be added. On Windows ("go with a") that depends on the window:
    # an administrator window, or no pythonw.exe, is told why instead.
    if hook_job.setup_words_short() is None:
        assert "every 15 minutes" in changes and "puts the hook back" in changes
    else:
        assert "NOT added" in changes and "puts the hook back" not in changes
    assert "mcpgawk guard uninstall" in changes


def test_the_front_door_calls_it_and_nothing_else_does():
    import pathlib
    src = pathlib.Path(guard.__file__).parent
    users = sorted(p.name for p in src.glob("*.py") if "hook_job.ensure(" in p.read_text(encoding="utf-8"))
    assert users == ["cli.py"], users


def test_uninstalling_every_agent_removes_the_job_too(home, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv(hook_watch.STORE_ENV, str(tmp_path / "protected-agents.json"))
    cfg = tmp_path / "home" / ".cursor" / "hooks.json"
    cfg.parent.mkdir(parents=True)
    a = dataclasses.replace(agents.ADAPTERS["cursor"], config=cfg)
    monkeypatch.setattr(agents, "ADAPTERS", {"cursor": a})
    guard.install_for(a, python=sys.executable)
    hook_watch.record_protected(a)
    hook_job.install()
    assert guard.main(["uninstall", "--agent", "cursor"]) == 0
    assert hook_job.status() == "installed", "removing one agent's hook must leave the check for the others"
    assert guard.main(["uninstall"]) == 0
    assert hook_job.status() == "absent"
    assert "background check removed" in capsys.readouterr().out
