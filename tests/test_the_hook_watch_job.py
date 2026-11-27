"""A small job in the user's own account puts a removed hook back every 15 minutes (FOUNDER
2026-11-20 "yes": the put-back otherwise happens only while `mcpgawk status` or the panel runs).

  * `mcpgawk guard watch` is one pass: it puts back what is missing and says what it did.
  * `mcpgawk guard watch --install` writes ONE file in the user's account (a macOS LaunchAgent, or
    a systemd user service + timer on Linux) and starts it. No sudo, nothing outside the home.
  * `mcpgawk guard watch --remove` stops it and removes exactly the files it wrote; an agent
    session cannot remove it.
  * The job runs the SAME interpreter that installed it, by absolute path, every 900 seconds.
  * Nothing is installed by any other command: it is standing configuration, so a person asks.

No test loads a real job: the launcher is injected and the home is a scratch folder.
"""
from __future__ import annotations

import dataclasses
import os
import plistlib
import sys

import pytest

from mcpgawk import agents, guard, history, hook_job, hook_watch


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setattr(hook_job, "_home", lambda: h)
    monkeypatch.setenv(hook_watch.STORE_ENV, str(tmp_path / "protected-agents.json"))
    if not hasattr(os, "getuid"):      # Windows playing macOS: launchctl's gui/<uid> needs a number
        monkeypatch.setattr(os, "getuid", lambda: 501, raising=False)
    calls: list[list[str]] = []
    monkeypatch.setattr(hook_job, "_run", lambda cmd: calls.append(list(cmd)) or 0)
    return h, calls


@pytest.mark.parametrize("platform", ["darwin", "linux"])
def test_install_writes_only_inside_the_home_and_starts_it(home, monkeypatch, platform):
    h, calls = home
    monkeypatch.setattr(hook_job, "_platform", lambda: platform)
    assert hook_job.status() == "absent"
    lines = hook_job.install()
    files = hook_job.files()
    assert files and all(str(f).startswith(str(h)) and f.is_file() for f in files), files
    assert hook_job.status() == "installed"
    assert calls and not any("sudo" in c for cmd in calls for c in cmd), calls
    assert any("every 15 minutes" in ln for ln in lines)


def test_the_macos_job_runs_this_interpreter_every_900_seconds(home, monkeypatch):
    h, calls = home
    monkeypatch.setattr(hook_job, "_platform", lambda: "darwin")
    hook_job.install()
    doc = plistlib.loads(hook_job.files()[0].read_bytes())
    assert doc["ProgramArguments"] == [sys.executable, "-m", "mcpgawk", "guard", "watch"]
    assert doc["StartInterval"] == 900 and doc["Label"] == hook_job.LABEL
    assert calls[-1][:2] == ["launchctl", "bootstrap"]


def test_the_linux_job_is_a_user_timer(home, monkeypatch):
    h, calls = home
    monkeypatch.setattr(hook_job, "_platform", lambda: "linux")
    hook_job.install()
    service, timer = hook_job.files()
    assert f'ExecStart="{sys.executable}" -m mcpgawk guard watch' in service.read_text()
    assert "OnUnitActiveSec=900" in timer.read_text()
    assert ["systemctl", "--user", "enable", "--now", timer.name] in calls


def test_remove_stops_it_and_removes_exactly_its_files(home, monkeypatch):
    h, calls = home
    monkeypatch.setattr(hook_job, "_platform", lambda: "darwin")
    hook_job.install()
    other = hook_job.files()[0].parent / "com.someone.else.plist"
    other.write_text("not ours")
    hook_job.remove()
    assert hook_job.status() == "absent" and other.is_file()
    assert any(cmd[:2] == ["launchctl", "bootout"] for cmd in calls)


def test_a_job_whose_interpreter_is_gone_reads_broken(home, monkeypatch):
    monkeypatch.setattr(hook_job, "_platform", lambda: "darwin")
    monkeypatch.setattr(hook_job, "_interpreter", lambda: "/nonexistent/venv/bin/python")
    hook_job.install()
    assert hook_job.status() == "broken"


def test_an_unsupported_platform_installs_nothing(home, monkeypatch):
    """Windows is supported since "go with a" (FOUNDER 2026-11-27); a platform with no scheduler
    this module knows still installs nothing."""
    h, calls = home
    monkeypatch.setattr(hook_job, "_platform", lambda: "freebsd14")
    with pytest.raises(hook_job.Unsupported):
        hook_job.install()
    assert not calls and not any(h.rglob("*"))


def test_guard_watch_is_one_pass_that_puts_back_and_says(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv(hook_watch.STORE_ENV, str(tmp_path / "protected-agents.json"))
    cfg = tmp_path / "home" / ".cursor" / "hooks.json"
    cfg.parent.mkdir(parents=True)
    a = dataclasses.replace(agents.ADAPTERS["cursor"], config=cfg)
    monkeypatch.setattr(agents, "ADAPTERS", {"cursor": a})
    guard.install_for(a, python=sys.executable)
    hook_watch.record_protected(a)
    guard.uninstall_for(a)
    from mcpgawk.cli import main as cli_main
    assert cli_main(["guard", "watch"]) == 0
    assert "put back" in capsys.readouterr().out and guard.hook_health_for(a) == "ok"
    assert cli_main(["guard", "watch"]) == 0


def test_the_command_line_installs_and_an_agent_session_cannot_remove(home, monkeypatch, capsys):
    h, calls = home
    monkeypatch.setattr(hook_job, "_platform", lambda: "darwin")
    from mcpgawk.cli import main as cli_main
    assert cli_main(["guard", "watch", "--install"]) == 0
    assert hook_job.status() == "installed"
    monkeypatch.delenv("MCPGAWK_APPROVE_NONINTERACTIVE", raising=False)
    monkeypatch.setenv(history.AGENT_ENV_MARKERS[0], "1")
    assert cli_main(["guard", "watch", "--remove"]) == 4
    assert hook_job.status() == "installed"
    monkeypatch.delenv(history.AGENT_ENV_MARKERS[0])
    monkeypatch.setenv("MCPGAWK_APPROVE_NONINTERACTIVE", "1")
    assert cli_main(["guard", "watch", "--remove"]) == 0
    assert hook_job.status() == "absent"


def test_no_other_command_installs_the_job():
    import pathlib
    src = pathlib.Path(guard.__file__).parent
    users = [p.name for p in src.glob("*.py") if "hook_job.install(" in p.read_text(encoding="utf-8")]
    assert users == ["guard.py"], users


def test_the_job_flags_are_refused_on_other_guard_actions(capsys):
    assert guard.main(["install", "--install"]) == 2
    assert "go with watch" in capsys.readouterr().err


def test_status_points_at_the_job_when_it_had_to_put_a_hook_back(tmp_path, monkeypatch):
    from mcpgawk import status
    monkeypatch.setenv(hook_watch.STORE_ENV, str(tmp_path / "protected-agents.json"))
    monkeypatch.setattr(hook_job, "_home", lambda: tmp_path / "home")
    cfg = tmp_path / "home" / ".cursor" / "hooks.json"
    cfg.parent.mkdir(parents=True)
    a = dataclasses.replace(agents.ADAPTERS["cursor"], config=cfg)
    monkeypatch.setattr(agents, "ADAPTERS", {"cursor": a})
    guard.install_for(a, python=sys.executable)
    hook_watch.record_protected(a)
    guard.uninstall_for(a)
    out = status.collect_and_render()
    # Every platform now names `--install` ("go with a", FOUNDER 2026-11-27: on Windows mcpgawk adds
    # the task itself), and Windows names the window to run it in.
    assert "mcpgawk guard watch --install" in out, out[-500:]
    if hook_job._platform().startswith("win"):
        assert "an ordinary window (not Run as administrator)" in out, out[-500:]
        assert "schtasks /create" not in out, out[-500:]
