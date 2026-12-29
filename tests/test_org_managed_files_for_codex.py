"""`mcpgawk org managed-files --print --agent codex`: the requirements.toml lines that make the guard
hook the organisation's in OpenAI Codex CLI (plan S6, FOUNDER "yes" 7 Dec 2026), and what status and
install make of them once placed.

Sources are quoted in org_managed.py (Codex section) and managed_policy.py (Codex reader).
"""
from __future__ import annotations

import dataclasses
import json
import sys
from pathlib import Path

import pytest

try:
    import tomllib
except ModuleNotFoundError:                         # Python 3.10
    import tomli as tomllib  # type: ignore[no-redef]

from mcpgawk import agents, cli, guard, managed_policy, org_managed, status


def _printed(capsys, *argv):
    code = cli.main(["org", "managed-files", *argv])
    out = capsys.readouterr()
    return code, out.out, out.err


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """HOME, every agent's config, Claude Code's managed folder and Codex's requirements.toml in
    tmp: nothing real is read or written."""
    root = tmp_path / "ClaudeCode"
    monkeypatch.setattr(managed_policy, "_system_dirs", lambda: [root])
    monkeypatch.setattr(managed_policy, "_mdm_plists", lambda: [])
    monkeypatch.setattr(managed_policy, "_remote_cache", lambda: tmp_path / "no-remote.json")
    req = tmp_path / "etc-codex" / "requirements.toml"
    monkeypatch.setattr(managed_policy, "_codex_requirements_files", lambda: [req])
    # This suite runs from a venv under a 0700 home: the every-account refusal (2026-12-10) has
    # its own tests (test_a_machine_wide_hook_runs_in_every_account.py).
    monkeypatch.setattr(org_managed, "every_account_problem", lambda *_a: None)
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".codex").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))        # what Path.home() reads on Windows
    monkeypatch.setattr(guard, "CLAUDE_USER_SETTINGS", home / ".claude" / "settings.json")
    fake = {k: dataclasses.replace(a, config=tmp_path / "agents" / k / a.config.name)
            for k, a in agents.ADAPTERS.items()}
    fake["claude-code"] = dataclasses.replace(fake["claude-code"],
                                              config=home / ".claude" / "settings.json")
    fake["codex"] = dataclasses.replace(fake["codex"], config=home / ".codex" / "hooks.json")
    monkeypatch.setattr(agents, "ADAPTERS", fake)
    return req, fake["codex"]


# ------------------------------------------------------------------------------ the printed lines #

def test_codex_print_is_requirements_toml_carrying_the_guards_own_entry(machine, capsys):
    code, out, err = _printed(capsys, "--print", "--agent", "codex")
    assert code == 0
    doc = tomllib.loads(out)                             # stdout is the TOML and only the TOML
    assert doc["features"] == {"hooks": True}, doc       # pinned on: a local "hooks off" loses
    (group,) = doc["hooks"]["PreToolUse"]
    assert group["matcher"] == guard.MCP_MATCHER
    (entry,) = group["hooks"]
    assert entry == {"type": "command", "timeout": guard.HOOK_TIMEOUT_S, "onFailure": "block",
                     "command": guard.build_command("codex", sys.executable,
                                                    str(guard.hook_script_path()), "organisation")}
    assert guard.MARKER in entry["command"]
    # allow_managed_hooks_only is the administrator's choice: shown, never set.
    assert "allow_managed_hooks_only" not in doc
    assert "# allow_managed_hooks_only = true" in out
    for words in ("/etc/codex/requirements.toml", r"%ProgramData%\OpenAI\Codex\requirements.toml",
                  "requirements_toml_base64", "admin rights", "do not overwrite",
                  "allow_managed_hooks_only", "Codex 0.173.0 or later blocks", "Codex only",
                  "If an account cannot run them"):
        assert words in err, (words, err)


def test_default_agent_prints_the_claude_code_file_unchanged(machine, capsys):
    code, plain, _ = _printed(capsys, "--print")
    code2, named, _ = _printed(capsys, "--print", "--agent", "claude-code")
    assert code == code2 == 0 and plain == named == org_managed.text()
    assert "hooks" in json.loads(plain)


@pytest.mark.parametrize("platform, program_data, want", [
    ("darwin", None, "/etc/codex/requirements.toml"),
    ("linux", None, "/etc/codex/requirements.toml"),
    ("win32", r"D:\PD", r"D:\PD\OpenAI\Codex\requirements.toml"),
])
def test_the_file_status_reads_is_the_file_the_notes_name(monkeypatch, capsys, platform,
                                                          program_data, want):
    """Unpatched reader: where status looks for Codex's managed hook on each platform, and that the
    printed notes name that same file (the managed-configuration page's locations)."""
    # The real reader, from a fresh copy of the module: the suite seals the loaded one, and the
    # conftest that keeps the original is named differently in the public repo.
    import importlib.util
    spec = importlib.util.find_spec("mcpgawk.managed_policy")
    fresh = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fresh)
    monkeypatch.setattr(managed_policy, "_codex_requirements_files", fresh._codex_requirements_files)
    monkeypatch.setattr(sys, "platform", platform)
    monkeypatch.setattr(org_managed, "every_account_problem", lambda *_a: None)
    if program_data:
        monkeypatch.setenv("ProgramData", program_data)
    assert [str(p) for p in managed_policy._codex_requirements_files()] == [str(Path(want))]
    _code, _out, err = _printed(capsys, "--print", "--agent", "codex")
    assert "/etc/codex/requirements.toml (macOS and Linux)" in err, err
    assert r"%ProgramData%\OpenAI\Codex\requirements.toml (Windows)" in err, err


def test_a_path_with_a_quote_still_parses_to_the_same_command(tmp_path):
    script = str(tmp_path / "o'brien" / "guard_hook.py")
    doc = tomllib.loads(org_managed.codex_text(python="/usr/bin/python3", script=script))
    (entry,) = doc["hooks"]["PreToolUse"][0]["hooks"]
    assert entry["command"] == guard.build_command("codex", "/usr/bin/python3", script,
                                                   "organisation")


# ------------------------------------------------------- once placed: status and install say so #

def _place(req: Path, text: str | None = None) -> Path:
    req.parent.mkdir(parents=True, exist_ok=True)
    req.write_text(org_managed.codex_text() if text is None else text, encoding="utf-8")
    return req


@pytest.fixture
def one_codex_server(machine):
    """One Codex MCP server, so status has a Codex row to read."""
    home = Path(machine[1].config).parent.parent
    (home / ".codex" / "config.toml").write_text(
        '[mcp_servers.srv]\ncommand = "definitely-not-launched-mcp"\n', encoding="utf-8")
    return machine


def _status(capsys, *flags) -> str:
    assert cli.main(["status", *flags]) == 0
    return capsys.readouterr().out


def _codex_row(capsys) -> dict:
    return next(r for r in json.loads(_status(capsys, "--json"))["agents"]
                if r["client"] == "codex")


def test_a_placed_runnable_codex_hook_covers_codex_and_status_names_it(one_codex_server, capsys):
    req, codex = one_codex_server
    assert guard.hook_health_for(codex) == "absent"
    _place(req)
    assert guard.hook_health_for(codex) == "ok"
    text = " ".join(_status(capsys).split())
    assert f"Codex hook: {status.MANAGED_HOOK_WORDS}, {req}" in text, text
    assert str(codex.config) not in text, text
    row = _codex_row(capsys)
    assert row["hook"] == "ok" and row["hook_file"] == str(req) and row["hook_from"] == "managed", row


def test_without_the_hooks_pin_a_placed_codex_hook_is_not_cover(one_codex_server, capsys):
    """Without `[features].hooks = true` a user who turned hooks off locally runs none."""
    req, codex = one_codex_server
    _place(req, org_managed.codex_text().replace("[features]\nhooks = true\n", ""))
    assert guard.hook_health_for(codex) != "ok"
    assert status.MANAGED_HOOK_WORDS not in _status(capsys)
    assert _codex_row(capsys)["hook_from"] != "managed"


def test_a_placed_codex_hook_that_cannot_run_is_not_cover(machine, tmp_path):
    req, codex = machine
    _place(req, org_managed.codex_text(script=str(tmp_path / "gone" / "guard_hook.py")))
    assert guard.hook_health_for(codex) != "ok"


def test_install_adds_no_user_level_codex_hook_where_the_managed_one_covers(machine):
    """What bare `mcpgawk` and the panel's Protect print for Codex (hook_watch.install_and_record):
    Codex runs a command registered in two sources twice (learn.chatgpt.com/docs/hooks)."""
    from mcpgawk import hook_watch
    req, codex = machine
    _place(req)
    said = hook_watch.install_and_record(codex)
    assert guard.MANAGED_COVERS_CODEX in said, said
    assert not codex.config.exists(), "a user-level Codex hook was written beside the managed one"


def test_install_still_writes_a_codex_hook_where_none_is_managed(machine):
    from mcpgawk import hook_watch
    _req, codex = machine
    said = hook_watch.install_and_record(codex)
    assert guard.MANAGED_COVERS_CODEX not in said, said
    assert guard.MARKER in codex.config.read_text(encoding="utf-8")


def _bare_run(tmp_path, monkeypatch, capsys) -> str:
    """Bare `mcpgawk` (cli.main([])), with only discovery, the scan and the 15-minute job stubbed:
    no server is launched and no job is added. Stores in tmp."""
    import mcpgawk.discover as discover
    import mcpgawk.protect as protect
    from mcpgawk import hook_job
    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    monkeypatch.setenv("MCPGAWK_SPOOL", str(tmp_path / "calls.jsonl"))
    monkeypatch.setenv("MCPGAWK_NO_UPDATE_CHECK", "1")
    monkeypatch.setattr(protect, "load_consent", lambda *a, **k: protect.REMOTE_ONLY)
    monkeypatch.setattr(discover, "discover_servers", lambda *a, **k: {})
    monkeypatch.setattr(cli, "_tracked_scan", lambda *a, **k: 0)
    monkeypatch.setattr(hook_job, "ensure", lambda: None)
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: False, raising=False)
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False, raising=False)
    cli.main([])
    return " ".join(capsys.readouterr().out.split())


def test_the_bare_run_says_the_managed_codex_hook_covers_and_adds_none(machine, tmp_path,
                                                                        monkeypatch, capsys):
    req, codex = machine
    _place(req)
    out = _bare_run(tmp_path, monkeypatch, capsys)
    assert guard.MANAGED_COVERS_CODEX in out, out
    assert not codex.config.exists(), "a user-level Codex hook was written beside the managed one"


def test_the_bare_run_still_adds_a_codex_hook_where_none_is_managed(machine, tmp_path,
                                                                     monkeypatch, capsys):
    _req, codex = machine
    out = _bare_run(tmp_path, monkeypatch, capsys)
    assert guard.MANAGED_COVERS_CODEX not in out, out
    assert guard.MARKER in codex.config.read_text(encoding="utf-8")


def test_m2_codex_gains_no_setting_and_says_no_minimum_version_setting_is_known(machine, capsys):
    """Phase 1, item 1d (docs/spec-plane-phase1-2026-12-24.md, case M2, words S27): nothing is
    invented for Codex; the notes say so."""
    code, out, err = _printed(capsys, "--print", "--agent", "codex")
    assert code == 0
    doc = tomllib.loads(out)
    assert sorted(doc) == ["features", "hooks"], "no new TOML key"
    assert ("mcpgawk knows of no Codex setting that requires a minimum Codex version; keep Codex at "
            "0.173.0 or later with your device management.") in err
    assert "An older Codex ignores onFailure: a hook that times out lets the call run." in err
