"""`mcpgawk org managed-files --print` and what status makes of the file once placed (plan S6).

FOUNDER 7 Dec 2026 ("2 a"): the organisation hook's words, "Every MCP call is blocked until an
approver signs a new one", are made true by the hook being the organisation's (a Claude Code
managed-settings drop-in a user cannot turn off), not by softening them. Until now org mode installed
no hook (managed_policy.py only read), and status saw only the user-level file, so a placed managed
hook would have read OFF.
"""
from __future__ import annotations

import dataclasses
import json
import sys
from pathlib import Path

import pytest

from mcpgawk import cli, guard, managed_policy, org_managed
from mcpgawk.agents import ADAPTERS

_REAL = ADAPTERS["claude-code"]
CLAUDE = _REAL      # replaced per test by a copy whose user settings file is in tmp


@pytest.fixture
def system_dir(tmp_path, monkeypatch):
    """Claude Code's managed folder, moved into tmp; the user-level settings point at an empty file."""
    root = tmp_path / "ClaudeCode"
    monkeypatch.setattr(managed_policy, "_system_dirs", lambda: [root])
    monkeypatch.setattr(managed_policy, "_mdm_plists", lambda: [])
    monkeypatch.setattr(managed_policy, "_remote_cache", lambda: tmp_path / "no-remote.json")
    # This suite runs from a venv under a 0700 home: the every-account refusal (2026-12-10) has
    # its own tests (test_a_machine_wide_hook_runs_in_every_account.py).
    monkeypatch.setattr(org_managed, "every_account_problem", lambda *_a: None)
    global CLAUDE
    CLAUDE = dataclasses.replace(_REAL, config=tmp_path / "user-settings.json")
    return root


def _printed(capsys, *argv):
    code = cli.main(["org", "managed-files", *argv])
    out = capsys.readouterr()
    return code, out.out, out.err


def test_print_gives_the_guards_own_entry_in_organisation_mode(system_dir, capsys):
    code, out, err = _printed(capsys, "--print")
    assert code == 0
    doc = json.loads(out)                                  # stdout is the file and only the file
    (group,) = doc["hooks"]["PreToolUse"]
    assert group["matcher"] == guard.CLAUDE_MATCHER
    (entry,) = group["hooks"]
    assert entry["type"] == "command" and entry["onFailure"] == "block"
    assert entry["timeout"] == guard.HOOK_TIMEOUT_S
    command = guard._entry_command(entry)
    assert command and guard.MARKER in command
    # Built in ORGANISATION mode whatever this machine is: a missing interpreter blocks too.
    assert command == guard.build_command("claude", sys.executable, str(guard.hook_script_path()),
                                          "organisation") or "|| exit 2" in command
    assert str(system_dir / "managed-settings.d" / "50-mcpgawk-guard.json") in err, err
    assert "a user's own settings cannot turn it off" in err, err
    assert "Claude Code only" in err and "If an account cannot run them" in err, err


def test_without_print_nothing_is_written_or_printed(system_dir, capsys):
    code, out, err = _printed(capsys)
    assert code == 2 and out == "" and "add --print" in err
    assert not system_dir.exists()


def _place(system_dir: Path, doc: dict) -> None:
    drop = system_dir / "managed-settings.d"
    drop.mkdir(parents=True)
    (drop / org_managed.FILE_NAME).write_text(json.dumps(doc), encoding="utf-8")


def test_a_placed_runnable_managed_hook_covers_claude_code(system_dir):
    assert guard.hook_health_for(CLAUDE) == "absent"       # no user-level hook either
    _place(system_dir, org_managed.document())
    assert managed_policy.our_hook_commands(), "the placed hook is not read"
    assert guard.hook_health_for(CLAUDE) == "ok"


def test_a_managed_hook_that_cannot_run_is_not_cover(system_dir, tmp_path):
    _place(system_dir, org_managed.document(script=str(tmp_path / "gone" / "guard_hook.py")))
    assert guard.hook_health_for(CLAUDE) != "ok"


def test_a_managed_hook_beside_another_drop_in_is_still_read(system_dir):
    """Claude Code combines hook lists across files; a later drop-in with its own hooks must not
    hide ours (managed_policy._files_merged keeps single values only)."""
    _place(system_dir, org_managed.document())
    (system_dir / "managed-settings.d" / "90-other.json").write_text(
        json.dumps({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [
            {"type": "command", "command": "/bin/true"}]}]}}), encoding="utf-8")
    assert guard.hook_health_for(CLAUDE) == "ok"


def test_install_adds_no_user_level_hook_where_the_managed_one_covers_claude(system_dir):
    """MEASURED 2026-12-07: a user-level hook beside the managed one ran the guard twice per call."""
    _place(system_dir, org_managed.document())
    said = guard.install_for(CLAUDE)
    assert guard.MANAGED_COVERS in said, said
    assert not CLAUDE.config.exists(), "a user-level hook was written beside the managed one"


def test_install_still_writes_where_no_managed_hook_covers(system_dir):
    said = guard.install_for(CLAUDE)
    assert guard.MANAGED_COVERS not in said, said
    assert guard.MARKER in CLAUDE.config.read_text(encoding="utf-8")


# ── phase 1, item 1d (docs/spec-plane-phase1-2026-12-24.md): Claude Code's own minimum version ─────
# Decision D8 after the vendor re-read of 24 Dec 2026 (code.claude.com/docs/en/managed-settings.md,
# "the later file's value replaces the earlier one" for a single value): our drop-in could LOWER a
# higher minimum the organisation set in managed-settings.json or an earlier drop-in, so the key is
# printed as an instruction and never written into the file.
def test_m1_the_minimum_version_is_an_instruction_and_never_a_key_in_the_file(system_dir, capsys):
    code, out, err = _printed(capsys, "--print")
    assert code == 0
    doc = json.loads(out)
    assert list(doc) == ["hooks"], "one top-level key: nothing here can lower a minimum set elsewhere"
    assert "requiredMinimumVersion" not in out
    (group,) = doc["hooks"]["PreToolUse"]                   # the hook group is unchanged
    assert group["matcher"] == guard.CLAUDE_MATCHER and len(group["hooks"]) == 1
    assert org_managed.CLAUDE_ONFAILURE_MIN == "2.1.295"
    assert "If the hook cannot run, Claude Code 2.1.295 or later blocks the call." in err
    assert org_managed.CLAUDE_MIN_VERSION_WORDS.format(min=org_managed.CLAUDE_ONFAILURE_MIN) in err
    assert '"requiredMinimumVersion": "2.1.295"' in err, "the exact key and value, as the vendor names it"
    # Review fix 5: the setting itself needs Claude Code 2.1.163 (vendor page, read 24 Dec 2026), so
    # the words must not imply it reaches every laptop.
    assert "A Claude Code older than 2.1.163 ignores this setting." in err
    assert "This file also sets" not in err, "the file sets nothing: the spec's S25 tail would be false"


def test_m6_the_readers_of_a_placed_file_ignore_any_other_top_level_key(system_dir):
    """An administrator who adds the minimum to the placed file by hand breaks nothing we read."""
    doc = org_managed.document()
    _place(system_dir, {"requiredMinimumVersion": "2.1.300", **doc})
    (entry,) = doc["hooks"]["PreToolUse"][0]["hooks"]
    assert guard._entry_command(entry) in managed_policy.our_hook_commands()
    assert guard.managed_hook_covers_claude()
