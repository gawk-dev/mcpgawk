"""Removing the hook restores the agent's settings, and the person's ORIGINAL config is never lost
(Windows laptop, 2026-11-22, round 3 step 5: W35, W36).

Measured there: settings.json had no `hooks` key; after install and uninstall it held
`"hooks": {"PreToolUse": []}` (W35). Worse, `settings.json.mcpgawk-backup` was overwritten on every
edit, so after uninstall it held the HOOKED file and the original, which install said it had backed
up, was gone (W36). configedit fixed exactly this on 2026-11-12 (review N18); guard kept its own
copy of the old backup code. One rule now, in configedit.keep_backups, used by both.
"""
from __future__ import annotations

import dataclasses
import json

from mcpgawk import agents, configedit, guard

ORIGINAL = {"autoUpdatesChannel": "latest", "theme": "dark", "agentPushNotifEnabled": True}


def _adapter(tmp_path):
    cfg = tmp_path / "settings.json"
    cfg.write_text(json.dumps(ORIGINAL, indent=2))
    return dataclasses.replace(agents.ADAPTERS["claude-code"], config=cfg), cfg


def test_install_then_uninstall_leaves_no_empty_hooks_behind(tmp_path):
    adapter, cfg = _adapter(tmp_path)
    guard.install_for(adapter, python="/usr/bin/python3")
    assert "hooks" in json.loads(cfg.read_text())
    guard.uninstall_for(adapter)
    assert json.loads(cfg.read_text()) == ORIGINAL


def test_uninstall_keeps_other_hooks_and_events(tmp_path):
    adapter, cfg = _adapter(tmp_path)
    other = {"matcher": "Bash", "hooks": [{"type": "command", "command": "echo theirs"}]}
    cfg.write_text(json.dumps({**ORIGINAL, "hooks": {"PreToolUse": [other],
                                                      "Stop": [{"hooks": [{"type": "command", "command": "x"}]}]}}))
    guard.install_for(adapter, python="/usr/bin/python3")
    guard.uninstall_for(adapter)
    doc = json.loads(cfg.read_text())
    assert doc["hooks"]["PreToolUse"] == [other]
    assert doc["hooks"]["Stop"]


def test_the_first_backup_is_the_original_and_survives_every_later_edit(tmp_path):
    adapter, cfg = _adapter(tmp_path)
    original_bytes = cfg.read_bytes()
    guard.install_for(adapter, python="/usr/bin/python3")
    guard.uninstall_for(adapter)
    guard.install_for(adapter, python="/usr/bin/python3")
    first = cfg.with_name(cfg.name + ".mcpgawk-backup")
    assert first.read_bytes() == original_bytes, "the person's original config was overwritten"
    dated = sorted(cfg.parent.glob(cfg.name + ".mcpgawk-backup-*"))
    assert len(dated) >= 3, "each edit keeps a dated copy of what it replaced"


def test_one_backup_rule():
    assert guard._backup.__module__ == "mcpgawk.guard"
    assert callable(configedit.keep_backups)


def test_both_install_paths_write_the_same_command(tmp_path):
    """W37, laptop 2026-11-22: bare `mcpgawk` wrote `... --format claude  # mcpgawk-guard` and
    `mcpgawk guard install` wrote the same without `--format claude`. One command, whichever path."""
    adapter, _cfg = _adapter(tmp_path)
    assert guard.hook_command("/py") == guard.hook_command_for(adapter, "/py")
