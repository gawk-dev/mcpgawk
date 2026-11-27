"""A verify that runs out of time stops cleanly on Windows (W44, laptop 2026-11-22, round 4).

The front door gives verify 60 s. On the laptop it ran longer; the clean-up called os.killpg and
os.getpgid, which Windows does not have, so AttributeError escaped, the run log stayed "running…"
for ever, and the engine's children kept printing after the front door had moved on. On Windows the
whole process tree is stopped with `taskkill /T /F`; the timeout is reported as INCOMPLETE (4).
"""
from __future__ import annotations

import subprocess

from mcpgawk import verify


class _Proc:
    pid = 4242

    def __init__(self):
        self.killed = False

    def wait(self, timeout=None):
        if not self.killed:
            raise subprocess.TimeoutExpired("node", timeout)
        return -9

    def kill(self):
        self.killed = True


def _setup(monkeypatch, proc, ran):
    monkeypatch.setattr(verify, "unavailable_reason", lambda: None)
    monkeypatch.setattr(verify, "find_node", lambda: "node")
    monkeypatch.setattr(verify, "resolve_cli_js", lambda: "cli.js")
    monkeypatch.setattr(verify.subprocess, "Popen", lambda *a, **k: proc)

    def fake_run(cmd, **kw):
        ran.append(cmd)
        proc.killed = True
        return subprocess.CompletedProcess(cmd, 0)
    monkeypatch.setattr(verify.subprocess, "run", fake_run)


def test_a_timeout_on_windows_stops_the_tree_and_reports_incomplete(monkeypatch):
    proc, ran = _Proc(), []
    _setup(monkeypatch, proc, ran)
    monkeypatch.delattr(verify.os, "killpg", raising=False)
    monkeypatch.delattr(verify.os, "getpgid", raising=False)
    monkeypatch.setattr(verify.sys, "platform", "win32")
    rc = verify.run(["cfg.json"], timeout=0.01)
    assert rc == 4
    assert ran and ran[0][:3] == ["taskkill", "/T", "/F"] and "4242" in ran[0]


def test_if_taskkill_fails_the_engine_itself_is_still_killed(monkeypatch):
    proc, ran = _Proc(), []
    _setup(monkeypatch, proc, ran)
    monkeypatch.delattr(verify.os, "killpg", raising=False)
    monkeypatch.setattr(verify.sys, "platform", "win32")

    def broken(cmd, **kw):
        raise OSError("no taskkill")
    monkeypatch.setattr(verify.subprocess, "run", broken)
    assert verify.run(["cfg.json"], timeout=0.01) == 4
    assert proc.killed


def test_a_crash_in_the_front_doors_verify_step_closes_its_run(tmp_path, monkeypatch, capsys):
    """W45: the AttributeError escaped after the run was started and it stayed "running…"."""
    from mcpgawk import cli, discover, protect, runlog
    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("MCPGAWK_RUNS", str(tmp_path / "runs.db"))   # its own run log (2026-11-23)
    monkeypatch.delenv("MCPGAWK_NO_VERIFY", raising=False)
    monkeypatch.setattr(verify, "unavailable_reason", lambda: None)
    monkeypatch.setattr(discover, "discover_servers",
                        lambda *a, **k: {"time": {"command": "uvx", "args": ["mcp-server-time"],
                                                  "_clients": ["claude-code"]}})

    def boom(argv, timeout=None):
        raise AttributeError("module 'os' has no attribute 'killpg'")
    monkeypatch.setattr(verify, "run", boom)
    cli._front_door_verify(protect.LAUNCH_ALL)
    assert "errored (AttributeError)" in capsys.readouterr().out
    last = runlog.list_runs(limit=1)[0]
    assert last.kind == "verify" and last.status == runlog.ERROR, last.status
