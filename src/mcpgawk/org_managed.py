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
  * `onFailure: "block"` (Claude Code 2.1.295 and later, CLAUDE_ONFAILURE_MIN) refuses the call when the hook fails or
    times out; older versions ignore it, so the launcher's `|| exit 2` is the floor (guard._join).

WHEN THE FILE IS NOT USED AT ALL (vendor page managed-settings.md as read 25 Dec 2026; NOT measured
on a managed machine). Claude Code ranks its managed sources: 1 server-managed settings; 2 a
device-management policy (macOS managed preferences, Windows HKLM); 3 the managed settings files
(managed-settings.json and managed-settings.d/*.json, merged). By default it uses the highest-ranked
source that delivers at least one policy key and ignores the rest. This drop-in is rank 3. So every
bullet above holds only where files are the source in use, or where the highest-ranked source is
set to combine sources (Claude Code 2.1.242 or later). mcpgawk never writes or prints that setting:
it changes how an organisation's other policies combine, which is the administrator's decision.
The printed notes and `--check` say this (MANAGED_FILE_RANK_WORDS).

The entry is guard.build_entry's, the same one every writer uses (W37), built in ORGANISATION mode
whatever this machine's mode is today: the file exists to be placed on an organisation machine.
Printing only. Placing it under the system folder needs an administrator, and this module never
writes there.

`--agent codex` prints the OpenAI Codex CLI equivalent: requirements.toml lines (see the Codex
section below for its sources).

Limits, said in the printed notes: one agent per file (other agents' managed hook paths are checked
on each vendor's page first, plan S6); the interpreter and hook script are THIS machine's paths,
so the file suits this machine (the signed installer, S10, makes them the organisation's). Since
2026-12-10 it is printed only when every account on this machine can run them (`refusal`).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

#: The first Claude Code whose `onFailure: "block"` makes a failing hook refuse the call (the module
#: docstring's third bullet). Phase 1, item 1d (docs/spec-plane-phase1-2026-12-24.md).
CLAUDE_ONFAILURE_MIN = "2.1.295"

#: Phase 1, item 1d, decision D8. Wording approved 24 Dec 2026 (the founder's "continue", plan D28); NOT the spec's S25 tail.
#: Vendor pages re-read 24 Dec 2026 (code.claude.com/docs/en/managed-settings.md and
#: settings-reference#requiredminimumversion): the managed key is `requiredMinimumVersion`, a string
#: such as "2.1.150"; below it Claude Code exits at startup (the key itself needs 2.1.163 or later, and
#: a value that is not a version is dropped, not enforced); and across managed-settings.json and
#: managed-settings.d "the later file's value replaces the earlier one" for a single value. Nothing
#: takes the highest. So a `50-` drop-in carrying the key could LOWER a higher minimum the
#: organisation set in managed-settings.json or an earlier drop-in, and by D8 the key is printed as
#: an instruction and never written into the file. S25's tail ("This file also sets ...") would be
#: false on this branch, so it is not printed.
CLAUDE_MIN_VERSION_WORDS = (
    "To keep Claude Code at a version where that holds, set \"requiredMinimumVersion\": \"{min}\" in "
    "your organisation's own managed-settings.json. A Claude Code older than 2.1.163 ignores this "
    "setting. This file does not set it: Claude Code lets a "
    "later managed file replace an earlier one's value, so this file could lower a higher minimum "
    "you already set.")

#: Phase 1, item 1d, S27. Wording approved 24 Dec 2026 (the founder's "continue", plan D28).
CODEX_NO_MIN_VERSION_WORDS = (
    "mcpgawk knows of no Codex setting that requires a minimum Codex version; keep Codex at "
    "{min} or later with your device management.")

#: Read after any managed-settings.json and earlier-named drop-ins; a later file wins only on a
#: single value, and the hook list is combined, so the name does not decide whether it runs.
#: Whether managed FILES are read at all is decided elsewhere (the module docstring's ranking).
FILE_NAME = "50-mcpgawk-guard.json"

# Approved 26 Dec 2026 (the founder's "yes")
#: From the vendor's page as read on 25 Dec 2026; not measured on a managed machine.
MANAGED_FILE_RANK_WORDS = (
    "Claude Code uses this file only when it has no higher-ranked managed source: server-managed "
    "settings, or a device-management policy, that carries a policy setting. With one of those, "
    "Claude Code ignores this file and the hook in it, unless your administrator has set that "
    "source to combine sources. To see which source is in use, run /status in Claude Code and "
    "read \"Setting sources\". mcpgawk does not check for server-managed settings. "
    "This is from Claude Code's own documentation as read on 25 Dec 2026; mcpgawk has not "
    "measured it on a managed machine.")


def drop_in_path() -> Path:
    """Where Claude Code looks for it on this platform (managed_policy's own system folder). It
    reads the file only when managed files are the source in use (MANAGED_FILE_RANK_WORDS)."""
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


# ------------------------------------------------------------- every account can run it (2026-12-10) #
# MEASURED 2026-12-10, a Mac mini with two accounts: the file named the admin's own venv Python under
# a drwx------ home. In the second account every MCP call was refused with only
# `/bin/sh: ...python: Permission denied`. A machine-wide file must name an interpreter and script
# every account can run, so --print and --check refuse one that does not. Fail-closed stays: a hook
# that cannot run still blocks. PROPOSED by Claude, NOT founder decisions: the words below.

#: Where the system-wide install goes. uv puts its own Python in the installing user's home unless
#: UV_PYTHON_INSTALL_DIR says otherwise (root's home, /var/root, is closed to other accounts too).
SYSTEM_PREFIX = "/usr/local/share/mcpgawk"
SYSTEM_BIN = "/usr/local/bin"


def system_install_command(uv: str | None = None) -> str:
    """The one command an administrator runs to install mcpgawk where every account can run it."""
    import shutil
    uv = uv or shutil.which("uv") or "uv"
    return ("sudo -H sh -c 'umask 022 && "
            f"UV_TOOL_DIR={SYSTEM_PREFIX}/tools UV_TOOL_BIN_DIR={SYSTEM_BIN} "
            f"UV_PYTHON_INSTALL_DIR={SYSTEM_PREFIX}/python UV_PYTHON_PREFERENCE=only-managed "
            f"UV_CACHE_DIR={SYSTEM_PREFIX}/cache {uv} tool install mcpgawk'")


def fix_lines(agent: str = "claude-code") -> list[str]:
    flag = " --agent codex" if agent == "codex" else ""
    return ["Fix: install mcpgawk where every account can run it, then print the file from that "
            "install:",
            f"  {system_install_command()}",
            f"  {SYSTEM_BIN}/mcpgawk org managed-files --print{flag}"]


def every_account_problem(python: str, script: str) -> str | None:
    """Why another account on this machine could not run a hook naming `python` and `script`;
    None when every account can. Windows: not judged (no mode bits to read)."""
    if sys.platform.startswith("win"):
        return None
    from . import hook_access
    return hook_access.install_problem(python, script)


def refusal(agent: str = "claude-code", python: str | None = None,
            script: str | None = None) -> str | None:
    """What `managed-files --print` says instead of printing a file another account cannot run."""
    from . import guard
    python = python or sys.executable
    script = script or str(guard.hook_script_path())
    why = every_account_problem(python, script)
    if why is None:
        return None
    return "\n".join([
        "mcpgawk org managed-files: refused. The file would name this Python and hook script:",
        f"  {python}",
        f"  {script}",
        f"and another account on this machine cannot run them: {why}.",
        "Placed machine-wide, every MCP call in that account would be blocked with only "
        "\"Permission denied\". Nothing was printed.",
        *fix_lines(agent),
    ])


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
        CODEX_NO_MIN_VERSION_WORDS.format(min=CODEX_ONFAILURE_MIN),
        "The lines name this install's Python and hook script, which every account on this "
        "machine can run: keep mcpgawk installed where it is. If an account cannot run them, its "
        "MCP calls are blocked.",
        "Codex only: other agents on this machine are not covered by these lines.",
    ])


def notes(path: Path | None = None) -> str:
    """What the person placing the file needs to know. FOUNDER "go" 7 Dec 2026 (0.1.98 changelog and its new words)."""
    where = path or drop_in_path()
    return "\n".join([
        f"Place this file at {where} (an administrator does this; it needs admin rights).",
        "Claude Code then runs mcpgawk's guard hook on every MCP call on this machine, and a "
        "user's own settings cannot turn it off.",
        MANAGED_FILE_RANK_WORDS,
        f"If the hook cannot run, Claude Code {CLAUDE_ONFAILURE_MIN} or later blocks the call.",
        CLAUDE_MIN_VERSION_WORDS.format(min=CLAUDE_ONFAILURE_MIN),
        "The file names this install's Python and hook script, which every account on this "
        "machine can run: keep mcpgawk installed where it is. If an account cannot run them, its "
        "MCP calls are blocked.",
        "Claude Code only: other agents on this machine are not covered by this file.",
    ])
