"""Messages a Windows user reads name Windows tools, not macOS/Linux ones (laptop, 2026-11-22).

W29: `mcpgawk approvals --help` said the key is placed "(one sudo step)"; Windows has no sudo, and
locking is not available there yet. W33: `guard watch --install` on Windows said only "run `mcpgawk
guard watch` from your own scheduler"; until mcpgawk sets up the Windows job itself, it names Task
Scheduler and gives a line to paste.
"""
from __future__ import annotations

import pytest

from mcpgawk import cli, hook_job


def test_the_approvals_help_does_not_promise_sudo_on_windows(capsys):
    with pytest.raises(SystemExit):
        cli.main(["approvals", "--help"])
    out = " ".join(capsys.readouterr().out.split())
    assert "one sudo step" not in out
    assert "Windows" in out


def test_windows_background_job_refusal_names_the_windows_window(monkeypatch, tmp_path):
    """From an administrator window mcpgawk does not add the task ("go with a"), and says so in
    Windows terms: the ordinary window, not Run as administrator."""
    py = tmp_path / "Scripts" / "python.exe"
    py.parent.mkdir()
    py.write_bytes(b"")
    (py.parent / "pythonw.exe").write_bytes(b"")
    monkeypatch.setattr(hook_job, "_platform", lambda: "win32")
    monkeypatch.setattr(hook_job.sys, "executable", str(py))
    monkeypatch.setattr(hook_job, "_is_elevated", lambda: True)
    monkeypatch.setattr(hook_job, "_run", lambda cmd: 1)             # no task exists
    with pytest.raises(hook_job.Unsupported) as exc:
        hook_job.install()
    msg = str(exc.value)
    assert "runs as administrator" in msg and "not Run as administrator" in msg
    assert "mcpgawk guard watch --install" in msg


def test_other_unsupported_platforms_keep_the_generic_line(monkeypatch):
    monkeypatch.setattr(hook_job, "_platform", lambda: "freebsd14")
    with pytest.raises(hook_job.Unsupported) as exc:
        hook_job._kind()
    assert "your own scheduler" in str(exc.value) and "schtasks" not in str(exc.value)


def test_the_task_runs_pythonw_so_no_console_window_flashes(monkeypatch, tmp_path):
    """W48, laptop 2026-11-22: mcpgawk.exe is a console program; a task running it every 15 minutes
    flashes a window. The tool environment's pythonw.exe runs it without one."""
    py = tmp_path / "Scripts" / "python.exe"
    py.parent.mkdir()
    py.write_bytes(b"")
    (py.parent / "pythonw.exe").write_bytes(b"")
    monkeypatch.setattr(hook_job, "_platform", lambda: "win32")
    monkeypatch.setattr(hook_job.sys, "executable", str(py))
    target = hook_job._windows_target(hook_job._windows_python())
    # -I: the hardened launcher's isolation (the task has no Start-in folder; round 11, 2026-11-27).
    assert target.endswith("pythonw.exe -I -m mcpgawk guard watch") and "mcpgawk.exe" not in target
