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

`--agent codex` prints the OpenAI Codex CLI equivalent: requirements.toml lines (see the Codex
section below for its sources).

Limits, said in the printed notes: one agent per file (other agents' managed hook paths are checked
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


# --------------------------------------------------------------------------- OpenAI Codex CLI #
# FOUNDER "yes" 7 Dec 2026: the same file for Codex. Sources (each read 7 Dec 2026):
#   * learn.chatgpt.com/docs/hooks, "Managed hooks in local Codex": "Define local Codex hooks under
#     `[hooks]` in `requirements.toml`. To enforce managed hooks even for users who disabled hooks
#     locally, pin `[features].hooks = true` in `requirements.toml` alongside `[hooks]`. To ignore
#     user, project, session, and plugin hooks while still allowing administrator managed hooks,
#     set `allow_managed_hooks_only = true`." Its example:
#         [[hooks.PreToolUse]]
#         matcher = "^Bash$"
#         [[hooks.PreToolUse.hooks]]
#         type = "command"
#         command = "python3 /enterprise/hooks/pre_tool_use_policy.py"
#         timeout = 30
#     `timeout` is in seconds; `matcher` is a regex ("mcp__filesystem__.*").
#   * learn.chatgpt.com/docs/changelog, Codex CLI 0.173.0 (2 Dec 2026): "Supported synchronous
#     command and MCP tool hooks can set onFailure to block. A failed PreToolUse check then
#     prevents the tool from running. (#62831)". The hooks PAGE does not document onFailure yet.
#     Its spelling and place come from SOURCE, not docs: github.com/openai/codex PR #62831 (merged
#     2026-11-20, a1afa122) adds `#[serde(default, rename = "onFailure")] on_failure` to the
#     command handler (codex-rs/protocol/src/hooks.rs), values "continue" (default) and "block",
#     and its requirements.toml fixture (app-server/tests/suite/v2/config_rpc.rs) puts
#     `onFailure = "block"` in a `[[hooks.PreToolUse.hooks]]` handler. Before that commit the
#     handler had no deny_unknown_fields, so an older Codex ignores the key (fail-open on timeout).
#
# Not printed: `managed_dir` (optional in ManagedHooksRequirementsToml; the page says commands
# "should use absolute script paths under the configured managed directory", and ours lives in
# this account's install), and `command_windows` (the command is built for THIS platform).
CODEX_ONFAILURE_MIN = "0.173.0"


def codex_entry(python: str | None = None, script: str | None = None) -> dict[str, Any]:
    """The guard's own Codex entry (guard.build_entry, W37), organisation mode, plus onFailure."""
    from . import guard
    entry = guard.build_entry("codex", python or sys.executable,
                              script or str(guard.hook_script_path()), "organisation",
                              timeout=guard.HOOK_TIMEOUT_S, nested=True)
    entry["onFailure"] = "block"
    return entry


def _toml_str(value: str) -> str:
    """A TOML literal string (no escapes, as the Kimi writer uses), or a basic string when the value
    holds a quote or newline a literal cannot carry. JSON's escapes are a subset of TOML's."""
    if "'" not in value and "\n" not in value and "\r" not in value:
        return f"'{value}'"
    return json.dumps(value)


def codex_text(python: str | None = None, script: str | None = None) -> str:
    """The requirements.toml lines that carry the guard. A fragment to MERGE into the machine's one
    requirements.toml, never a file to put beside it (Codex has no drop-in folder)."""
    from . import guard
    entry = codex_entry(python, script)
    lines = [
        "# mcpgawk guard hook for OpenAI Codex CLI. Merge into requirements.toml; see the notes.",
        "# Optional, the administrator's choice (top level, above every [table]):",
        "# allow_managed_hooks_only = true",
        "",
        "[features]",
        "hooks = true",
        "",
        "[[hooks.PreToolUse]]",
        f"matcher = {_toml_str(guard.MCP_MATCHER)}",
        "",
        "[[hooks.PreToolUse.hooks]]",
    ]
    for key in ("type", "command", "timeout", "onFailure"):
        value = entry[key]
        lines.append(f"{key} = {value}" if isinstance(value, int) else
                     f"{key} = {_toml_str(value)}")
    return "\n".join(lines) + "\n"


def codex_notes() -> str:
    """What the administrator placing it needs to know. FOUNDER "go" 7 Dec 2026 (0.1.99): every line
    below."""
    from . import managed_policy
    unix = managed_policy.codex_requirements_path(windows=False)
    windows = managed_policy.codex_requirements_path(windows=True, program_data="%ProgramData%")
    return "\n".join([
        f"Merge these lines into {unix} (macOS and Linux) or {windows} "
        "(Windows); on macOS device management can deliver the whole file instead, base64-encoded, "
        "as com.openai.codex requirements_toml_base64. An administrator does this; it needs admin "
        "rights.",
        "requirements.toml is one file: do not overwrite one that exists. If it already has a "
        "[features] table, put hooks = true in that table instead of adding a second one.",
        "Codex then runs mcpgawk's guard hook on every MCP call on this machine. A managed hook "
        "cannot be turned off from the user's hook list, and hooks = true keeps hooks on for a "
        "user who turned them off locally.",
        "allow_managed_hooks_only is printed as a comment and left to you: set to true it makes "
        "Codex skip every user, project, session and plugin hook on this machine, not only "
        "mcpgawk's, and still run the managed ones.",
        f"If the hook cannot run, Codex {CODEX_ONFAILURE_MIN} or later blocks the call "
        "(onFailure). An older Codex ignores onFailure: a hook that times out lets the call run.",
        "The lines name this account's Python and hook script: keep mcpgawk installed where it "
        "is. Another account on this machine cannot run them, so its MCP calls are blocked.",
        "Codex only: other agents on this machine are not covered by these lines.",
    ])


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
