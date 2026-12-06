"""An agent cannot take out the wrapper that watches its servers.

Wrapped, a tool that changes is caught on the first call. Unwrapped, it is caught at the next
scan. `mcpgawk wrap --uninstall` (one server, or --all) had no human gate, while
`mcpgawk guard uninstall` has one: it now refuses on the same evidence, with the same exit code,
and changes no byte. Installing stays open to anyone (it only adds observation), and so does a
dry run of the uninstall (it writes nothing).
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from mcpgawk import configedit, history, wrap
from mcpgawk.cli import main as cli_main

ENTRY = {"command": "python3", "args": ["/x/notes.py"], "env": {"K": "v"}}


@pytest.fixture
def cfg(tmp_path, monkeypatch) -> Path:
    p = tmp_path / ".cursor" / "mcp.json"
    p.parent.mkdir()
    p.write_text(json.dumps({"mcpServers": {"notes": ENTRY}}, indent=2))
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    assert cli_main(["wrap", "--install", "--all"]) == 0
    assert configedit.is_wrapped(json.loads(p.read_text())["mcpServers"]["notes"])
    return p


def _agent(monkeypatch, marker=history.AGENT_ENV_MARKERS[0]):
    monkeypatch.setenv(marker, "1")


@pytest.mark.parametrize("argv", [["--uninstall", "--all"], ["--uninstall", "notes"],
                                  ["--uninstall", "notes", "--client", "cursor"]])
@pytest.mark.parametrize("marker", history.AGENT_ENV_MARKERS)
def test_an_agent_session_cannot_unwrap(cfg, monkeypatch, capsys, argv, marker):
    before = cfg.read_bytes()
    _agent(monkeypatch, marker)
    rc = cli_main(["wrap", *argv])
    assert rc == 4, f"wrap {argv} ran inside an agent session (rc={rc})"
    assert cfg.read_bytes() == before, "the wrapper was removed"
    err = capsys.readouterr().err
    assert "mcpgawk wrap: refusing to uninstall" in err and "agent session" in err


def test_the_functions_refuse_too_not_only_the_command(cfg, tmp_path, monkeypatch, capsys):
    before = cfg.read_bytes()
    _agent(monkeypatch)
    assert wrap.install("notes", undo=True, home=str(tmp_path), log=lambda *_: None) == 4
    assert wrap.install_all(undo=True, home=str(tmp_path), log=lambda *_: None).code == 4
    assert cfg.read_bytes() == before


def test_the_refusal_is_the_one_guard_uninstall_gives(cfg, tmp_path, monkeypatch, capsys):
    """Same gate, same exit code, same shape of words."""
    settings = tmp_path / "settings.json"
    settings.write_text("{}")
    assert cli_main(["guard", "install", "--settings", str(settings)]) == 0
    _agent(monkeypatch)
    capsys.readouterr()
    guard_rc = cli_main(["guard", "uninstall", "--settings", str(settings)])
    guard_err = capsys.readouterr().err
    wrap_rc = cli_main(["wrap", "--uninstall", "--all"])
    wrap_err = capsys.readouterr().err
    assert wrap_rc == guard_rc == 4
    assert guard_err.startswith("mcpgawk guard: refusing to uninstall — ")
    assert wrap_err.startswith("mcpgawk wrap: refusing to uninstall — ")
    assert "Run this yourself in your own terminal." in wrap_err


def test_with_no_terminal_and_no_person_it_refuses(cfg, monkeypatch, capsys):
    before = cfg.read_bytes()
    monkeypatch.delenv(history.APPROVE_OVERRIDE_ENV, raising=False)
    monkeypatch.setattr(history, "_stdin_is_tty", lambda: False)
    assert cli_main(["wrap", "--uninstall", "--all"]) == 4
    assert cfg.read_bytes() == before
    assert "no interactive terminal" in capsys.readouterr().err


def test_a_person_can_unwrap(cfg):
    assert cli_main(["wrap", "--uninstall", "--all"]) == 0
    assert json.loads(cfg.read_text())["mcpServers"]["notes"] == ENTRY


def test_a_person_can_unwrap_one_server(cfg):
    assert cli_main(["wrap", "--uninstall", "notes"]) == 0
    assert json.loads(cfg.read_text())["mcpServers"]["notes"] == ENTRY


def test_an_agent_session_may_still_install_and_dry_run_the_uninstall(cfg, monkeypatch, capsys):
    assert cli_main(["wrap", "--uninstall", "--all"]) == 0          # the person takes it out
    _agent(monkeypatch)
    assert cli_main(["wrap", "--install", "--all"]) == 0, "installing only adds observation"
    wrapped = cfg.read_bytes()
    assert configedit.is_wrapped(json.loads(wrapped)["mcpServers"]["notes"])
    capsys.readouterr()
    assert cli_main(["wrap", "--uninstall", "--all", "--dry-run"]) == 0
    assert cli_main(["wrap", "--uninstall", "notes", "--dry-run"]) == 0
    io_ = capsys.readouterr()
    assert cfg.read_bytes() == wrapped and "refusing" not in io_.err
    assert "would launch directly again" in io_.out
