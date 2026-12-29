"""Claude Code ranks its managed sources (server-managed settings; a device-management policy; the
managed settings files) and by default uses only the highest-ranked one that carries a policy
setting. `mcpgawk org managed-files` prints a managed FILE, the lowest rank, so on a fleet with a
higher source the file and its hook are ignored. From the vendor's page as read 25 Dec 2026; not
measured on a managed machine. `--check` and the printed notes must say so.
"""
from __future__ import annotations

import json
import plistlib

import pytest

from mcpgawk import managed_policy, org_check, org_managed

STANDING = (
    "Claude Code uses this file only when it has no higher-ranked managed source: server-managed "
    "settings, or a device-management policy, that carries a policy setting. With one of those, "
    "Claude Code ignores this file and the hook in it, unless your administrator has set that "
    "source to combine sources. To see which source is in use, run /status in Claude Code and "
    "read \"Setting sources\". mcpgawk does not check for server-managed settings. "
    "This is from Claude Code's own documentation as read on 25 Dec 2026; mcpgawk has not "
    "measured it on a managed machine.")

#: Phase 3, item A (26 Dec 2026): said last, unless a policy on the machine already carries the hook.
POINTER = (
    "  To deliver the hook through a higher-ranked source instead, print it in that source's form: "
    "mcpgawk org managed-files --print --form profile (a macOS device-management profile), "
    "--form registry (the Windows policy key) or --form server (server-managed settings).")


@pytest.fixture(autouse=True)
def _every_account_can_run_it(monkeypatch):
    """Where this checkout and its Python live says nothing about these tests. On Windows an
    install inside a user's profile is refused (28 Dec 2026), as one under a closed home is on a
    Mac; the every-account question is replaced here, as in the other managed-files tests."""
    from mcpgawk import org_managed
    monkeypatch.setattr(org_managed, "every_account_problem", lambda *_a: None)


@pytest.fixture
def placed(tmp_path, monkeypatch):
    """The drop-in placed in a managed folder in tmp, with no other managed source."""
    root = tmp_path / "ClaudeCode"
    monkeypatch.setattr(managed_policy, "_system_dirs", lambda: [root])
    monkeypatch.setattr(managed_policy, "_mdm_plists", lambda: [])
    monkeypatch.setattr(managed_policy, "_windows_registry", lambda: [])
    monkeypatch.setattr(managed_policy, "_remote_cache", lambda: tmp_path / "no-remote.json")
    drop = root / "managed-settings.d"
    drop.mkdir(parents=True)
    f = drop / org_managed.FILE_NAME
    f.write_text(json.dumps(org_managed.document(script=str(tmp_path / "guard_hook.py"))),
                 encoding="utf-8")
    return f


def _said_after_the_file_line(monkeypatch) -> list[str]:
    """What `--check` prints for Claude Code up to the point it would run the hook."""
    said: list[str] = []
    monkeypatch.setattr(org_check, "_placed",
                        lambda agent: (org_check_where[0], "cmd", "stopped here by the test"))
    assert org_check.check("claude-code", say=said.append) == 3
    return said


org_check_where: list[str] = [""]


def test_check_says_each_time_that_a_higher_source_makes_claude_code_ignore_the_file(
        placed, monkeypatch):
    org_check_where[0] = str(placed)
    said = _said_after_the_file_line(monkeypatch)
    assert said[:3] == ["mcpgawk org managed-files --check (Claude Code)", f"  file: {placed}",
                        f"  {STANDING}"]
    assert not any("device-management policy for Claude Code is present" in s for s in said)


def test_check_names_a_device_management_policy_it_can_see(placed, tmp_path, monkeypatch):
    plist = tmp_path / "Managed Preferences" / "com.anthropic.claudecode.plist"
    plist.parent.mkdir()
    plist.write_bytes(plistlib.dumps({"allowManagedHooksOnly": True}))
    monkeypatch.setattr(managed_policy, "_mdm_plists", lambda: [plist])
    org_check_where[0] = str(placed)
    said = _said_after_the_file_line(monkeypatch)
    assert said[2] == f"  {STANDING}"
    assert said[3] == (f"  ! a device-management policy for Claude Code is present on this machine "
                       f"({plist}). If it carries a policy setting, Claude Code ignores this file "
                       f"and the hook in it. Check with /status in Claude Code.")


def test_a_policy_set_to_combine_sources_is_not_called_ignored(placed, tmp_path, monkeypatch):
    plist = tmp_path / "com.anthropic.claudecode.plist"
    plist.write_bytes(plistlib.dumps({"managedSourcesBehavior": "merge"}))
    monkeypatch.setattr(managed_policy, "_mdm_plists", lambda: [plist])
    assert org_check.higher_source_lines(str(placed)) == [
        f"  {STANDING}",
        f"  a device-management policy for Claude Code is present on this machine ({plist}) and is "
        f"set to combine sources. If it is your highest-ranked source, Claude Code 2.1.242 or "
        f"later reads this file as well. Check with /status in Claude Code.",
        POINTER]


def test_another_spelling_of_the_combine_value_gets_the_general_sentence(placed, tmp_path,
                                                                         monkeypatch):
    """Only the documented value is read as combining: how Claude Code treats another letter case
    is not known."""
    plist = tmp_path / "com.anthropic.claudecode.plist"
    plist.write_bytes(plistlib.dumps({"managedSourcesBehavior": "Merge"}))
    monkeypatch.setattr(managed_policy, "_mdm_plists", lambda: [plist])
    (_standing, line, _pointer) = org_check.higher_source_lines(str(placed))
    assert line.startswith("  ! a device-management policy for Claude Code is present")
    assert "If it carries a policy setting" in line


def test_a_policy_that_carries_our_hook_itself_is_said_so(placed, tmp_path, monkeypatch):
    plist = tmp_path / "com.anthropic.claudecode.plist"
    plist.write_bytes(plistlib.dumps(org_managed.document(script=str(tmp_path / "guard_hook.py"))))
    monkeypatch.setattr(managed_policy, "_mdm_plists", lambda: [plist])
    assert org_check.higher_source_lines(str(placed))[1:] == [
        f"  a device-management policy for Claude Code is present on this machine ({plist}) and "
        f"carries mcpgawk's guard hook itself. Check with /status in Claude Code."]


def test_the_windows_policy_key_is_named_as_the_registry_names_it(placed, monkeypatch):
    monkeypatch.setattr(managed_policy, "_windows_registry", lambda: [{"disableAllHooks": False}])
    (_standing, line, _pointer) = org_check.higher_source_lines(str(placed))
    assert line == ("  ! a device-management policy for Claude Code is present on this machine "
                    "(HKLM\\SOFTWARE\\Policies\\ClaudeCode). If it carries a policy setting, "
                    "Claude Code ignores this file and the hook in it. Check with /status in "
                    "Claude Code.")


def test_an_empty_or_unreadable_policy_is_not_reported(placed, tmp_path, monkeypatch):
    empty = tmp_path / "empty.plist"
    empty.write_bytes(plistlib.dumps({}))
    broken = tmp_path / "broken.plist"
    broken.write_bytes(b"not a plist")
    monkeypatch.setattr(managed_policy, "_mdm_plists", lambda: [broken, empty])
    assert org_check.higher_source_lines(str(placed)) == [f"  {STANDING}", POINTER]


def test_a_hook_carried_by_the_higher_source_itself_gets_no_caveat():
    assert org_check.higher_source_lines("device management profile") == []
    assert org_check.higher_source_lines("remote settings") == []


def test_codex_is_not_told_about_claude_codes_sources(monkeypatch):
    said: list[str] = []
    monkeypatch.setattr(org_check, "_placed", lambda agent: ("/etc/codex/requirements.toml", "cmd",
                                                             "stopped here by the test"))
    org_check.check("codex", say=said.append)
    assert not any("Claude Code" in s for s in said[1:])


def test_the_printed_notes_qualify_the_claim_that_the_hook_runs_on_every_call(placed):
    lines = org_managed.notes(placed).split("\n")
    claim = next(i for i, s in enumerate(lines) if "runs mcpgawk's guard hook on every MCP call" in s)
    assert lines[claim + 1] == STANDING


def test_mcpgawk_never_prints_the_setting_that_combines_sources(placed, tmp_path, monkeypatch):
    plist = tmp_path / "p.plist"
    plist.write_bytes(plistlib.dumps({"managedSourcesBehavior": "merge"}))
    monkeypatch.setattr(managed_policy, "_mdm_plists", lambda: [plist])
    everything = "\n".join(org_check.higher_source_lines(str(placed))) + org_managed.notes(placed) \
        + org_managed.text(script=str(tmp_path / "guard_hook.py"))
    assert "managedSourcesBehavior" not in everything
