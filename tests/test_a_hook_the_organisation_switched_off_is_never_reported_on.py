"""A Claude Code hook that the organisation's managed settings stop from running is never reported as
on (defect found 2026-11-21 while fitting mcpgawk to the enterprise control plane; Claude Code's
settings reference, read directly that day).

With `allowManagedHooksOnly` set by an admin source, Claude Code runs only managed hooks and hooks
of plugins the managed settings force-enable; user, project and local hooks do not run. Ours is a
user-level hook in ~/.claude/settings.json. Before this, `mcpgawk status` said ON, the panel said
covered, and the put-back kept restoring a hook that never ran. `disableAllHooks` in managed
settings does the same to every hook.

How Claude Code reads its admin sources (settings docs): remote settings (cached at
~/.claude/remote-settings.json), then MDM (macOS managed preferences domain com.anthropic.claudecode,
Windows HKLM), then the managed settings files (managed-settings.json then managed-settings.d/*.json
in order). By default the FIRST source that carries a policy key is used and the rest ignored;
with `managedSourcesBehavior: "merge"` in that source, a lock such as `allowManagedHooksOnly`
takes the strictest value from any source.

Not a false alarm either: we count as running when a managed `hooks` block carries ours, or when our
plugin is installed AS THE ORGANISATION'S (Claude Code plugins/mods/admin): enabledPlugins plus the
marketplace declared plus the id in prependPlugins/appendPlugins, or an admin directory marketplace.
Force-enabling alone is not enough, because the plugin's guard is a mod.
"""
from __future__ import annotations

import dataclasses
import json
import plistlib
import sys

import pytest

from mcpgawk import agents, guard, hook_watch, managed_policy, status


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """A scratch machine: user settings, a system directory, a managed-preferences plist and a
    remote-settings cache, all at paths this test owns."""
    sysdir = tmp_path / "sys" / "ClaudeCode"
    sysdir.mkdir(parents=True)
    plist = tmp_path / "ManagedPrefs" / "com.anthropic.claudecode.plist"
    plist.parent.mkdir(parents=True)
    remote = tmp_path / "home" / ".claude" / "remote-settings.json"
    remote.parent.mkdir(parents=True)
    monkeypatch.setattr(managed_policy, "_system_dirs", lambda: [sysdir])
    monkeypatch.setattr(managed_policy, "_mdm_plists", lambda: [plist])
    monkeypatch.setattr(managed_policy, "_remote_cache", lambda: remote)
    monkeypatch.setattr(managed_policy, "_windows_registry", lambda: [])
    cfg = tmp_path / "home" / ".claude" / "settings.json"
    original_cursor = agents.ADAPTERS["cursor"]
    adapter = dataclasses.replace(agents.ADAPTERS["claude-code"], config=cfg)
    monkeypatch.setattr(agents, "ADAPTERS", {"claude-code": adapter})
    monkeypatch.setenv(hook_watch.STORE_ENV, str(tmp_path / "protected.json"))
    guard.install_for(adapter, python=sys.executable)
    assert guard.hook_health_for(adapter) == "ok"
    return {"sys": sysdir, "plist": plist, "remote": remote, "adapter": adapter,
            "cursor": original_cursor}


def _file(m, doc, name="managed-settings.json"):
    (m["sys"] / name).write_text(json.dumps(doc))


def test_no_managed_settings_leaves_the_hook_on(machine):
    assert guard.hook_health_for(machine["adapter"]) == "ok"
    assert guard.hook_problem_for(machine["adapter"]) is None


@pytest.mark.parametrize("where", ["file", "dropin", "plist", "remote"])
def test_managed_hooks_only_from_any_source_means_our_user_hook_does_not_run(machine, where):
    doc = {"allowManagedHooksOnly": True}
    if where == "file":
        _file(machine, doc)
    elif where == "dropin":
        (machine["sys"] / "managed-settings.d").mkdir()
        (machine["sys"] / "managed-settings.d" / "20-security.json").write_text(json.dumps(doc))
    elif where == "plist":
        machine["plist"].write_bytes(plistlib.dumps(doc))
    else:
        machine["remote"].write_text(json.dumps(doc))
    a = machine["adapter"]
    assert guard.hook_health_for(a) == "broken"
    said = guard.hook_problem_for(a)
    assert said and "allowManagedHooksOnly" in said and "as the organisation's" in said


def test_disable_all_hooks_in_managed_settings_is_the_same(machine):
    _file(machine, {"disableAllHooks": True})
    assert guard.hook_health_for(machine["adapter"]) == "broken"
    assert "disableAllHooks" in guard.hook_problem_for(machine["adapter"])


def test_force_enabling_our_plugin_alone_does_not_count(machine):
    """Claude Code (plugins/mods/admin, read 2026-11-21): our plugin's guard is a MOD, and a mod in a
    force-enabled plugin loads under allowManagedHooksOnly only when it COUNTS AS THE ORGANISATION'S.
    enabledPlugins on its own is not enough; the first version of this check said it was."""
    _file(machine, {"allowManagedHooksOnly": True,
                    "enabledPlugins": {"mcpgawk@gawk-dev": True, "other@acme-tools": True}})
    assert guard.hook_health_for(machine["adapter"]) == "broken"


def test_our_plugin_counts_when_installed_as_the_organisations_from_a_remote_marketplace(machine):
    _file(machine, {"allowManagedHooksOnly": True,
                    "extraKnownMarketplaces": {"gawk-dev": {"source": {"source": "github",
                                                                       "repo": "gawk-dev/mcpgawk"}}},
                    "enabledPlugins": {"mcpgawk@gawk-dev": True},
                    "prependPlugins": ["mcpgawk@gawk-dev", "sec-default@builtin"]})
    assert guard.hook_health_for(machine["adapter"]) == "ok"
    assert guard.hook_problem_for(machine["adapter"]) is None


def test_listed_in_prepend_but_marketplace_not_declared_does_not_count(machine):
    _file(machine, {"allowManagedHooksOnly": True, "enabledPlugins": {"mcpgawk@gawk-dev": True},
                    "prependPlugins": ["mcpgawk@gawk-dev"]})
    assert guard.hook_health_for(machine["adapter"]) == "broken"


def test_our_plugin_counts_from_an_admin_directory_marketplace(machine):
    _file(machine, {"allowManagedHooksOnly": True,
                    "extraKnownMarketplaces": {"acme-tools": {"source": {"source": "directory",
                                                                         "path": "/opt/acme/claude-plugins"}}},
                    "enabledPlugins": {"mcpgawk@acme-tools": True}})
    assert guard.hook_health_for(machine["adapter"]) == "ok"


def test_a_relative_directory_path_does_not_count(machine):
    _file(machine, {"allowManagedHooksOnly": True,
                    "extraKnownMarketplaces": {"acme-tools": {"source": {"source": "directory",
                                                                         "path": "plugins"}}},
                    "enabledPlugins": {"mcpgawk@acme-tools": True}})
    assert guard.hook_health_for(machine["adapter"]) == "broken"


def test_a_plugin_with_our_name_set_false_does_not_count(machine):
    _file(machine, {"allowManagedHooksOnly": True,
                    "extraKnownMarketplaces": {"acme-tools": {"source": {"source": "directory",
                                                                         "path": "/opt/acme"}}},
                    "enabledPlugins": {"mcpgawk@acme-tools": False}})
    assert guard.hook_health_for(machine["adapter"]) == "broken"


def test_the_message_says_how_to_install_it_as_the_organisations(machine):
    _file(machine, {"allowManagedHooksOnly": True})
    said = guard.hook_problem_for(machine["adapter"])
    assert "prependPlugins" in said and "extraKnownMarketplaces" in said


def test_a_managed_hooks_block_carrying_ours_counts_as_running(machine):
    ours = guard.configured_commands(machine["adapter"])[0]
    _file(machine, {"allowManagedHooksOnly": True,
                    "hooks": {"PreToolUse": [{"matcher": "mcp__.*",
                                              "hooks": [{"type": "command", "command": ours}]}]}})
    assert guard.hook_health_for(machine["adapter"]) == "ok"


def test_first_source_wins_by_default(machine):
    # remote settings carry a policy key, so the managed file below is ignored entirely
    machine["remote"].write_text(json.dumps({"model": "opus"}))
    _file(machine, {"allowManagedHooksOnly": True})
    assert guard.hook_health_for(machine["adapter"]) == "ok"


def test_with_merge_a_lock_from_a_lower_source_applies(machine):
    machine["remote"].write_text(json.dumps({"model": "opus", "managedSourcesBehavior": "merge"}))
    _file(machine, {"allowManagedHooksOnly": True})
    assert guard.hook_health_for(machine["adapter"]) == "broken"


def test_an_unreadable_source_is_never_taken_as_a_lock(machine):
    _file(machine, {"allowManagedHooksOnly": True})
    (machine["sys"] / "managed-settings.json").write_text("{ not json")
    assert guard.hook_health_for(machine["adapter"]) == "ok"


def test_status_says_why_and_never_says_on(machine):
    _file(machine, {"allowManagedHooksOnly": True})
    out = status.render(**{**status.collect(), "hook_health": {"claude-code": "broken"},
                           "hook_problems": {"claude-code": guard.hook_problem_for(machine["adapter"])},
                           "agents": {"claude-code": 2}})
    line = next(ln for ln in out.splitlines() if "Claude Code" in ln and "BROKEN" in ln)
    assert "managed settings" in line and "guard install" not in line, line


def test_the_put_back_does_not_fight_the_organisation(machine):
    a = machine["adapter"]
    hook_watch.record_protected(a)
    _file(machine, {"allowManagedHooksOnly": True})
    assert hook_watch.state_for(a) == "blocked-by-policy"
    out = hook_watch.repair(a)
    assert not out.changed
    said = hook_watch.watch_all()
    assert said and "managed settings" in said[0]["message"] and not said[0]["changed"]


def test_other_agents_are_unaffected(machine, tmp_path):
    _file(machine, {"allowManagedHooksOnly": True})
    cfg = tmp_path / "home" / ".cursor" / "hooks.json"
    cfg.parent.mkdir(parents=True)
    cursor = dataclasses.replace(machine["cursor"], config=cfg)
    guard.install_for(cursor, python=sys.executable)
    assert guard.hook_health_for(cursor) == "ok" and guard.hook_problem_for(cursor) is None


def test_the_suite_never_reads_this_machines_managed_settings():
    from mcpgawk import managed_policy
    assert managed_policy._system_dirs() == [] and managed_policy._mdm_plists() == []
    assert managed_policy.sources() == []


def test_a_declared_remote_marketplace_without_prepend_or_append_does_not_count(machine):
    _file(machine, {"allowManagedHooksOnly": True,
                    "extraKnownMarketplaces": {"gawk-dev": {"source": {"source": "github",
                                                                       "repo": "gawk-dev/mcpgawk"}}},
                    "enabledPlugins": {"mcpgawk@gawk-dev": True}})
    assert guard.hook_health_for(machine["adapter"]) == "broken"


# ── disableAllHooks outside managed settings (found 2026-11-21) ──────────────────────────────────
# Claude Code's settings reference: disableAllHooks has scope "Any file"; "Only managed settings can
# disable managed hooks." So a `true` in the user's own settings, or in a project's
# .claude/settings.json / settings.local.json, turns OUR user-level hook off. An agent can write that
# line. Precedence among the non-managed files is local > project > user.

def _user_settings(m, extra):
    cfg = m["adapter"].config
    doc = json.loads(cfg.read_text())
    doc.update(extra)
    cfg.write_text(json.dumps(doc))


def test_disable_all_hooks_in_the_users_own_settings_turns_ours_off(machine):
    _user_settings(machine, {"disableAllHooks": True})
    assert guard.hook_health_for(machine["adapter"]) == "broken"
    said = guard.hook_problem_for(machine["adapter"])
    assert "disableAllHooks" in said and "your own Claude Code settings" in said


def test_disable_all_hooks_false_in_user_settings_is_fine(machine):
    _user_settings(machine, {"disableAllHooks": False})
    assert guard.hook_health_for(machine["adapter"]) == "ok"


def test_a_project_setting_in_this_folder_turns_ours_off_here(machine, tmp_path, monkeypatch):
    proj = tmp_path / "proj"
    (proj / ".claude").mkdir(parents=True)
    (proj / ".claude" / "settings.json").write_text(json.dumps({"disableAllHooks": True}))
    monkeypatch.chdir(proj)
    assert guard.hook_health_for(machine["adapter"]) == "broken"
    assert "this project" in guard.hook_problem_for(machine["adapter"])


def test_local_settings_win_over_project_and_user(machine, tmp_path, monkeypatch):
    proj = tmp_path / "proj2"
    (proj / ".claude").mkdir(parents=True)
    (proj / ".claude" / "settings.json").write_text(json.dumps({"disableAllHooks": True}))
    (proj / ".claude" / "settings.local.json").write_text(json.dumps({"disableAllHooks": False}))
    monkeypatch.chdir(proj)
    assert guard.hook_health_for(machine["adapter"]) == "ok"
    _user_settings(machine, {"disableAllHooks": True})
    assert guard.hook_health_for(machine["adapter"]) == "ok", "local false beats user true"


def test_the_put_back_cannot_fix_it_and_says_so(machine):
    a = machine["adapter"]
    hook_watch.record_protected(a)
    _user_settings(machine, {"disableAllHooks": True})
    assert hook_watch.state_for(a) == "blocked-by-policy"
    said = hook_watch.watch_all()
    assert said and "disableAllHooks" in said[0]["message"]
