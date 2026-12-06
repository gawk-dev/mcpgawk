"""The first run offers to run the local servers through mcpgawk, as its own question.

Turning the hook on does not edit a server entry. Wrapping does, so it is asked separately, only
of a person at a terminal, and never assumed. A "no", and a run where nobody can be asked, change
nothing and say what is true without it. `mcpgawk guard install` never edits a server entry
either: it names the command.

The two strings are PROPOSED wording (protect.WRAP_QUESTION, protect.WRAP_NOT_ON_LINE), so the
tests read them from the module and pin only where they appear.
"""
from __future__ import annotations

import builtins
import dataclasses
import io
import json
from pathlib import Path

import pytest

from mcpgawk import agents, cli, configedit, discover, guard, hook_watch, protect, terminal

LOCAL = {
    "alpha": {"command": "python3", "args": ["/x/alpha.py"], "env": {"TOKEN": "t-1"}},
    "beta": {"command": "npx", "args": ["-y", "beta-mcp"]},
}
REMOTE = {"faraway": {"url": "https://example.test/mcp"}}


@pytest.fixture
def home(tmp_path, monkeypatch) -> Path:
    root = tmp_path / "home"
    monkeypatch.setattr(protect, "CONSENT_PATH", tmp_path / "state" / "consent.json")
    for rel in (".cursor/mcp.json", ".claude.json"):
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps({"mcpServers": {**LOCAL, **REMOTE}}, indent=2))
    monkeypatch.setattr(Path, "home", staticmethod(lambda: root))
    return root


def _files(home) -> dict[str, str]:
    return {rel: (home / rel).read_text() for rel in (".cursor/mcp.json", ".claude.json")}


def _wrapped(home) -> list[bool]:
    return [configedit.is_wrapped(json.loads((home / rel).read_text())["mcpServers"][n])
            for rel in (".cursor/mcp.json", ".claude.json") for n in LOCAL]


def _at_a_terminal(monkeypatch, reply: str) -> list[str]:
    asked: list[str] = []
    monkeypatch.setattr(terminal, "stdin_is_terminal", lambda: True)

    def _input(*a):
        asked.append("asked")
        return reply
    monkeypatch.setattr(builtins, "input", _input)
    return asked


def _offer(home):
    cli._offer_wrap()


@pytest.mark.parametrize("reply", ["", "y", "YES"])
def test_yes_runs_every_local_server_through_mcpgawk(home, monkeypatch, capsys, reply):
    asked = _at_a_terminal(monkeypatch, reply)
    _offer(home)
    io_ = capsys.readouterr()
    assert asked == ["asked"] and protect.WRAP_QUESTION in io_.err
    assert all(_wrapped(home))
    assert "2 servers now launch through mcpgawk: alpha, beta." in io_.out
    assert "Undo: mcpgawk wrap --uninstall --all" in io_.out
    assert protect.WRAP_NOT_ON_LINE not in io_.out


@pytest.mark.parametrize("reply", ["n", "no", "maybe", "2"])
def test_no_changes_nothing_and_says_what_is_true_without_it(home, monkeypatch, capsys, reply):
    before = _files(home)
    asked = _at_a_terminal(monkeypatch, reply)
    _offer(home)
    io_ = capsys.readouterr()
    assert asked == ["asked"], "it was a question"
    assert _files(home) == before, "a reply that is not yes is not agreement"
    assert io_.out.count(protect.WRAP_NOT_ON_LINE) == 1
    assert "now launch" not in io_.out


def test_with_no_terminal_nothing_is_asked_and_nothing_changes(home, monkeypatch, capsys):
    before = _files(home)
    monkeypatch.setattr(terminal, "stdin_is_terminal", lambda: False)

    def _never(*a):
        raise AssertionError("asked with nobody there to answer")
    monkeypatch.setattr(builtins, "input", _never)
    _offer(home)
    io_ = capsys.readouterr()
    assert _files(home) == before
    assert protect.WRAP_QUESTION not in io_.err + io_.out
    assert io_.out.strip() == protect.WRAP_NOT_ON_LINE, "one line, and only that"


def test_a_closed_stdin_is_not_a_yes(home, monkeypatch, capsys):
    before = _files(home)
    monkeypatch.setattr(terminal, "stdin_is_terminal", lambda: True)

    def _eof(*a):
        raise EOFError
    monkeypatch.setattr(builtins, "input", _eof)
    _offer(home)
    assert _files(home) == before
    assert protect.WRAP_NOT_ON_LINE in capsys.readouterr().out


def test_it_is_not_asked_when_every_local_server_is_already_wrapped(home, monkeypatch, capsys):
    _at_a_terminal(monkeypatch, "y")
    _offer(home)
    capsys.readouterr()
    asked = _at_a_terminal(monkeypatch, "y")
    _offer(home)
    io_ = capsys.readouterr()
    assert asked == [] and io_.out == "" and io_.err == ""


def test_a_machine_whose_only_local_server_cannot_be_edited_is_offered_nothing(tmp_path,
                                                                              monkeypatch, capsys):
    """The command could do nothing for it, so neither the question nor `guard install` names it."""
    root = tmp_path / "home"
    (root / ".codex").mkdir(parents=True)
    (root / ".codex" / "config.toml").write_text(
        '[mcp_servers.gamma]\ncommand = "python3"\nargs = ["/x/gamma.py"]\n')
    monkeypatch.setattr(Path, "home", staticmethod(lambda: root))
    asked = _at_a_terminal(monkeypatch, "y")
    cli._offer_wrap()
    io_ = capsys.readouterr()
    assert asked == [] and io_.out == "" and io_.err == ""
    monkeypatch.setattr(guard, "CLAUDE_USER_SETTINGS", root / ".claude" / "settings.json")
    assert guard._wrap_hint() is None


def test_the_question_is_asked_on_stderr_and_enter_is_yes():
    err = io.StringIO()
    assert protect.ask_wrap(stdin_isatty=True, ask=lambda: "", err=err) is True
    assert protect.WRAP_QUESTION in err.getvalue()
    assert protect.ask_wrap(stdin_isatty=True, ask=lambda: "n", err=io.StringIO()) is False
    assert protect.ask_wrap(stdin_isatty=False, ask=lambda: "y", err=io.StringIO()) is None


def test_the_wording_is_the_proposed_wording():
    assert protect.WRAP_QUESTION == (
        "Also run your local MCP servers through mcpgawk, so a tool that changes is caught on "
        "the first call? This edits the server entries in your agent config files (a backup of "
        "each file is kept; `mcpgawk wrap --uninstall --all` undoes it). [Y/n]")
    assert protect.WRAP_NOT_ON_LINE == (
        "Without this, mcpgawk compares each call with what it last saw, so a tool that changes "
        "is caught at your next `mcpgawk scan`.")


def test_the_bare_run_makes_the_offer_after_its_report(home, monkeypatch, capsys):
    """Through `_protect` itself: the offer is part of the first run, after the report."""
    monkeypatch.setattr(protect, "load_consent", lambda: protect.REMOTE_ONLY)
    monkeypatch.setattr(discover, "discover_servers", lambda *a, **k: dict(LOCAL))
    monkeypatch.setattr(agents, "ADAPTERS", {})
    monkeypatch.setattr(cli, "_dispatch", lambda *a, **k: 0)
    monkeypatch.setattr(cli, "_store_or_say_why", lambda: ({}, None))
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: False)
    monkeypatch.setattr(protect, "protection_report", lambda *a, **k: "THE REPORT")
    monkeypatch.setattr(terminal, "stdin_is_terminal", lambda: False)
    before = _files(home)
    cli._protect()
    out = capsys.readouterr().out
    assert "THE REPORT" in out and protect.WRAP_NOT_ON_LINE in out
    assert out.index("THE REPORT") < out.index(protect.WRAP_NOT_ON_LINE)
    assert _files(home) == before


# --------------------------------------------------------------------------- guard install

@pytest.fixture
def claude(home, tmp_path, monkeypatch):
    monkeypatch.setenv(hook_watch.STORE_ENV, str(tmp_path / "protected-agents.json"))
    cfg = home / ".claude" / "settings.json"
    cfg.parent.mkdir(parents=True)
    monkeypatch.setattr(agents, "ADAPTERS", {"claude-code": dataclasses.replace(
        agents.ADAPTERS["claude-code"], config=cfg)})
    monkeypatch.setattr(guard, "CLAUDE_USER_SETTINGS", cfg)
    return cfg


def test_guard_install_names_the_command_and_edits_no_server_entry(home, claude, capsys):
    before = _files(home)
    assert guard.main(["install"]) == 0
    out = capsys.readouterr().out
    assert _files(home) == before, "guard install never edits a server entry"
    lines = [ln for ln in out.splitlines() if "mcpgawk wrap --install --all" in ln]
    assert len(lines) == 1, out
    assert lines[0].startswith("  2 local servers are not run through mcpgawk.")
    assert lines[0].endswith(protect.WRAP_NOT_ON_LINE)
    assert "Claude Code picks this up without a restart." in out, "what it said before, kept"


def test_guard_install_says_nothing_more_when_every_local_server_is_wrapped(home, claude, capsys,
                                                                           monkeypatch):
    from mcpgawk import wrap
    assert wrap.install_all(home=str(home), log=lambda *_: None).code == 0
    assert guard.main(["install"]) == 0
    out = capsys.readouterr().out
    assert "mcpgawk wrap" not in out and protect.WRAP_NOT_ON_LINE not in out


def test_guard_install_with_its_own_settings_path_reads_no_config(home, claude, tmp_path, capsys,
                                                                  monkeypatch):
    monkeypatch.setattr(guard, "_wrap_hint",
                        lambda: (_ for _ in ()).throw(AssertionError("read the configs")))
    assert guard.main(["install", "--settings", str(tmp_path / "elsewhere.json")]) == 0
    assert "mcpgawk wrap" not in capsys.readouterr().out


# --------------------------------------------------------------------------- a "no" is remembered

def _consent(tmp_path) -> Path:
    return tmp_path / "state" / "consent.json"


def test_a_no_is_recorded_with_its_date_beside_the_first_run_answer(home, tmp_path, monkeypatch,
                                                                    capsys):
    protect.save_consent(protect.LAUNCH_ALL)
    _at_a_terminal(monkeypatch, "n")
    _offer(home)
    from datetime import date
    assert json.loads(_consent(tmp_path).read_text()) == {
        "version": protect.CONSENT_VERSION, "scan_local": protect.LAUNCH_ALL,
        protect.WRAP_DECLINED_KEY: date.today().isoformat()}
    assert protect.load_consent() == protect.LAUNCH_ALL, "the first answer still reads"
    protect.save_consent(protect.REMOTE_ONLY)
    assert protect.wrap_declined() == date.today().isoformat(), "saving the first answer keeps it"


def test_after_a_no_the_next_run_asks_nothing_and_says_one_line(home, monkeypatch, capsys):
    before = _files(home)
    _at_a_terminal(monkeypatch, "n")
    _offer(home)
    capsys.readouterr()
    asked = _at_a_terminal(monkeypatch, "y")          # a yes is waiting; it must not be read
    _offer(home)
    io_ = capsys.readouterr()
    assert asked == [] and io_.err == ""
    assert io_.out.strip() == protect.WRAP_NOT_ON_LINE
    assert _files(home) == before


def test_no_terminal_is_not_a_no(home, monkeypatch, capsys):
    monkeypatch.setattr(terminal, "stdin_is_terminal", lambda: False)
    _offer(home)
    assert protect.wrap_declined() is None
    asked = _at_a_terminal(monkeypatch, "n")
    _offer(home)
    assert asked == ["asked"], "the person was never asked, so they are asked now"


def test_the_persons_own_install_all_works_after_a_no_and_clears_it(home, tmp_path, monkeypatch,
                                                                    capsys):
    protect.save_consent(protect.LAUNCH_ALL)
    _at_a_terminal(monkeypatch, "n")
    _offer(home)
    assert protect.wrap_declined()
    assert cli.main(["wrap", "--install", "--all", "--dry-run"]) == 0
    assert protect.wrap_declined(), "a dry run decides nothing"
    assert cli.main(["wrap", "--install", "--all"]) == 0
    assert all(_wrapped(home))
    assert protect.wrap_declined() is None
    assert json.loads(_consent(tmp_path).read_text()) == {
        "version": protect.CONSENT_VERSION, "scan_local": protect.LAUNCH_ALL}


@pytest.mark.parametrize("text", [
    "{not json", "[]", '"2026-12-05"', '{"version": 1, "wrap_declined": true}',
    '{"version": 1, "wrap_declined": "yesterday"}', '{"version": 99, "wrap_declined": "2026-12-05"}',
    '{"version": 1, "wrap_declined": {"at": "2026-12-05"}}', "",
])
def test_a_record_that_cannot_be_trusted_means_ask_again_never_a_crash(home, tmp_path, monkeypatch,
                                                                       capsys, text):
    _consent(tmp_path).parent.mkdir(parents=True, exist_ok=True)
    _consent(tmp_path).write_text(text)
    assert protect.wrap_declined() is None
    asked = _at_a_terminal(monkeypatch, "n")
    _offer(home)
    assert asked == ["asked"]
    assert protect.wrap_declined(), "and this answer is recorded over the broken record"
    protect.clear_wrap_declined()
    assert protect.wrap_declined() is None
