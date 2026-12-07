"""`mcpgawk org managed-files --print`: the Claude Code managed-settings drop-in that carries the
guard hook (enterprise plan S6, docs/plan-enterprise-plane-build-2026-11-21.md:61).

FOUNDER 7 Dec 2026 ("2 a"): in organisation mode the hook's own words say every MCP call is blocked
until an approver signs; org mode installed no hook of its own (managed_policy.py only reads), so
that was true only where someone had run `mcpgawk`. The claim is made true by the hook being the
organisation's, not by softening the words.

Claude Code's documented behaviour this relies on (code.claude.com/docs/en/managed-settings.md and
hooks.md, read 7 Dec 2026):
  * managed-settings.d/*.json beside managed-settings.json, read in name order; hook lists from
    every file are combined;
  * a hook in managed settings is not turned off by `disableAllHooks` in user, project or local
    settings, only by `disableAllHooks` in managed settings;
  * `onFailure: "block"` (Claude Code 2.1.295 and later) refuses the call when the hook fails or
    times out; older versions ignore it, so the launcher's `|| exit 2` is the floor (guard._join).

The entry is guard.build_entry's, the same one every writer uses (W37), built in ORGANISATION mode
whatever this machine's mode is today: the file exists to be placed on an organisation machine.
Printing only. Placing it under the system folder needs an administrator, and this module never
writes there.

Limits, said in the printed notes: Claude Code only (other agents' managed hook paths are checked
on each vendor's page first, plan S6); the interpreter and hook script are THIS machine's paths,
so the file suits this machine (the signed installer, S10, makes them the organisation's).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

#: Read after any managed-settings.json and earlier-named drop-ins; a later file wins only on a
#: single value, and the hook list is combined, so the name does not decide whether it runs.
FILE_NAME = "50-mcpgawk-guard.json"


def drop_in_path() -> Path:
    """Where Claude Code reads it on this platform (managed_policy's own system folder)."""
    from . import managed_policy
    return managed_policy._system_dirs()[0] / "managed-settings.d" / FILE_NAME


def document(python: str | None = None, script: str | None = None) -> dict[str, Any]:
    """The drop-in: one PreToolUse group, the guard's matcher and the guard's own entry."""
    from . import guard
    entry = guard.build_entry("claude", python or sys.executable,
                              script or str(guard.hook_script_path()), "organisation",
                              timeout=guard.HOOK_TIMEOUT_S, nested=True)
    return {"hooks": {"PreToolUse": [{"matcher": guard.CLAUDE_MATCHER, "hooks": [entry]}]}}


def text(python: str | None = None, script: str | None = None) -> str:
    return json.dumps(document(python, script), indent=2) + "\n"


def notes(path: Path | None = None) -> str:
    """What the person placing the file needs to know. FOUNDER "go" 7 Dec 2026 (0.1.98 changelog and its new words)."""
    where = path or drop_in_path()
    return "\n".join([
        f"Place this file at {where} (an administrator does this; it needs admin rights).",
        "Claude Code then runs mcpgawk's guard hook on every MCP call on this machine, and a "
        "user's own settings cannot turn it off.",
        "If the hook cannot run, Claude Code 2.1.295 or later blocks the call.",
        "The file names this account's Python and hook script: keep mcpgawk installed where it "
        "is. Another account on this machine cannot run them, so its MCP calls are blocked.",
        "Claude Code only: other agents on this machine are not covered by this file.",
    ])
