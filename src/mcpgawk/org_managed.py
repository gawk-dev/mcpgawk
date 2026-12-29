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
import os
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


def _whole(path: str) -> str:
    """A path as its real text. Under a C or POSIX locale on Linux, Python reads a path outside
    ASCII one byte at a time and hands back stand-in characters; written into settings, those
    would name a path that does not exist. The bytes are still there, so read them as UTF-8.
    A path that is not UTF-8 either is returned as it came."""
    try:
        path.encode("utf-8")
        return path
    except UnicodeEncodeError:
        pass
    try:
        return os.fsencode(path).decode("utf-8")
    except (UnicodeError, ValueError):
        return path


def document(python: str | None = None, script: str | None = None) -> dict[str, Any]:
    """The drop-in: one PreToolUse group, the guard's matcher and the guard's own entry."""
    from . import guard
    entry = guard.build_entry("claude", _whole(python or sys.executable),
                              _whole(script or str(guard.hook_script_path())), "organisation",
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


# Approved 29 Dec 2026 (the founder's "yes")
#: Windows has no documented machine-wide install of mcpgawk: the one recipe above is POSIX (sudo,
#: /usr/local). So the fix names no command there.
WINDOWS_FIX_LINES = (
    "Fix: install mcpgawk outside any user profile, where every account can run it, then print "
    "the file from that install.",
    "mcpgawk does not yet document a machine-wide install for Windows.",
)
# Approved 29 Dec 2026 (the founder's "yes")
#: What happens in the other account, for Windows. The POSIX sentence quotes the shell's
#: "Permission denied", which was measured on a Mac and not on Windows.
WINDOWS_PLACED_MACHINE_WIDE = ("Placed machine-wide, every MCP call in an account that cannot "
                               "open it would be blocked. Nothing was printed.")
# Approved 29 Dec 2026 (the founder's "yes")
#: The lead of the reason when it comes from where the files are (hook_access.by_place): "normally".
WINDOWS_NORMALLY_CANNOT = "and another account on this machine normally cannot run them: {why}."


def fix_lines(agent: str = "claude-code", form: str = "file") -> list[str]:
    from . import hook_access
    if hook_access._is_windows():
        return list(WINDOWS_FIX_LINES)
    flag = " --agent codex" if agent == "codex" else ""
    if form != "file":
        flag += f" --form {form}"
    return ["Fix: install mcpgawk where every account can run it, then print the file from that "
            "install:",
            f"  {system_install_command()}",
            f"  {SYSTEM_BIN}/mcpgawk org managed-files --print{flag}"]


def every_account_problem(python: str, script: str) -> str | None:
    """Why another account on this machine could not run a hook naming `python` and `script`;
    None when every account can. POSIX: the mode bits for others. Windows: whether either lies
    inside a user's profile (hook_access.windows_profile); the access list is not read."""
    from . import hook_access
    return hook_access.install_problem(python, script)


def _on_windows() -> bool:
    from . import hook_access
    return hook_access._is_windows()


def refusal(agent: str = "claude-code", python: str | None = None,
            script: str | None = None, form: str = "file") -> str | None:
    """What `managed-files --print` says instead of printing a file another account cannot run."""
    from . import guard, hook_access
    python = python or sys.executable
    script = script or str(guard.hook_script_path())
    why = every_account_problem(python, script)        # the file system takes the path as it came
    if why is None:
        return None
    python, script = _whole(python), _whole(script)    # the words show it as its real text
    # Approved 26 Dec 2026 (the founder's "Yes"): the first line for a form other than file
    first = ("mcpgawk org managed-files: refused. The file would name this Python and hook script:"
             if form == "file" else
             f"mcpgawk org managed-files: refused. The {form} form would name this Python and hook "
             "script:")
    return "\n".join([
        first,
        f"  {python}",
        f"  {script}",
        *([WINDOWS_NORMALLY_CANNOT.format(why=why), hook_access.BY_PLACE]
          if hook_access.by_place(why) else
          [f"and another account on this machine cannot run them: {why}."]),
        WINDOWS_PLACED_MACHINE_WIDE if _on_windows() else
        "Placed machine-wide, every MCP call in that account would be blocked with only "
        "\"Permission denied\". Nothing was printed.",
        *fix_lines(agent, form),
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
    entry = guard.build_entry("codex", _whole(python or sys.executable),
                              _whole(script or str(guard.hook_script_path())), "organisation",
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


# ------------------------------------------------ the same hook in the other delivery forms #
# Phase 3, item A (docs/spec-plane-phase3-2026-12-26.md; plan D32, 26 Dec 2026). A fleet whose
# Claude Code has a higher-ranked managed source ignores the drop-in file (the module docstring), so
# the same `document()` is printed in that source's own form. PRINTING ONLY: installing a profile,
# importing a .reg file and changing server-managed settings are the administrator's acts, and
# nothing below opens a file for writing, starts a program or touches the registry.
#
# The setting that makes Claude Code combine sources is never in any payload (decision 3): every
# payload is `document()`, which holds the one key `hooks`, and the notes explain it in words.
#
# WHERE EACH ENCODING COMES FROM (vendor pages read 26 Dec 2026; none measured on a managed machine):
#   * profile-keys: code.claude.com/docs/en/managed-settings.md, "Where each mechanism stores
#     the policy": "macOS configuration profile: the `com.anthropic.claudecode` managed preferences
#     domain. Use the same top-level keys as `managed-settings.json`, with nested settings as
#     dictionaries and lists as plist arrays." managed_policy's own reader (plistlib, then
#     doc.get("hooks")) reads that shape.
#   * profile, the complete .mobileconfig (a `Configuration` profile holding one
#     `com.apple.ManagedClient.preferences` payload whose content is DOMAIN > Forced >
#     mcx_preference_settings): ONLY from the vendor's example,
#     github.com/anthropics/claude-code examples/mdm/macos/com.anthropic.claudecode.mobileconfig
#     (at d2b22528), whose README says "These examples are community-maintained templates which may
#     be unsupported or incorrect." No vendor page states the wrapper. The notes say so.
#   * registry: the same page: "Windows HKLM registry: the JSON as a `REG_SZ` or `REG_EXPAND_SZ`
#     value named `Settings` under `HKLM\SOFTWARE\Policies\ClaudeCode`", and that README: "Writes
#     `HKLM\SOFTWARE\Policies\ClaudeCode\Settings` (REG_SZ, single-line JSON)". REG_SZ is printed, so
#     a % in a path is never expanded. The .reg FILE format itself (the header line, a backslash
#     before each backslash and quote, a ; comment) is Microsoft's and is not from either source;
#     no .reg printed here has been imported on a Windows machine.
#   * server: code.claude.com/docs/en/server-managed-settings.md: "Add your configuration as JSON."
#     and "Hooks use the same format as in `settings.json`." The same page: "Because hooks execute
#     shell commands, users approve them first when Claude Code asks for approval."
FORMS = ("file", "profile", "profile-keys", "registry", "server")

# Approved 26 Dec 2026 (the founder's "Yes")
#: The FIRST paragraph of the notes for profile, profile-keys and registry, and a comment line in
#: the .reg text. The vendor's page (managed-settings.md, read 26 Dec 2026): "When a managed
#: settings file, drop-in file, MDM plist, or HKLM registry value is present but can't be parsed as
#: a JSON object, Claude Code refuses to start and prints an error naming the source, even when
#: another admin source delivers a valid policy." What its page says, never our measurement.
START_WARNING_WORDS = ("Try this on one machine before you send it to a fleet. Claude Code's "
                       "documentation, as read on 26 Dec 2026, says Claude Code refuses to start "
                       "when a profile or policy value for it is present and Claude Code cannot "
                       "read it as a JSON object. mcpgawk has not measured that, or this output, "
                       "on a managed machine.")
# Approved 26 Dec 2026 (the founder's "Yes")
NOT_MEASURED_WORDS = ("This is from Claude Code's own documentation as read on 26 Dec 2026; "
                      "mcpgawk has not measured it on a managed machine.")
# Approved 26 Dec 2026 (the founder's "Yes") (spec A4)
COMBINE_WORDS = ("If you would rather keep the hook in the managed file, your highest-ranked "
                 "source must be set to combine sources. That changes how all your policies "
                 "combine. It is your administrator's decision and mcpgawk does not print that "
                 "setting.")
# Approved 26 Dec 2026 (the founder's "Yes")
FORM_PATHS_WORDS = ("These settings name this install's Python and hook script. Every laptop that "
                    "gets them needs mcpgawk installed at the same paths, where every account can "
                    "run it. If an account cannot run them, its MCP calls are blocked.")
# Approved 26 Dec 2026 (the founder's "Yes")
FORM_ONLY_CLAUDE_WORDS = ("Claude Code only: other agents on a laptop are not covered by these "
                          "settings.")
# Approved 26 Dec 2026 (the founder's "Yes")
PROFILE_NOT_A_MAC_WORDS = ("Note: this machine is not a Mac. mcpgawk built the hook command for "
                           "this machine, not for the Macs a profile goes to. Print it on a Mac "
                           "that has mcpgawk installed as your fleet has it.")
# Approved 26 Dec 2026 (the founder's "Yes")
REGISTRY_NOT_WINDOWS_WORDS = ("Note: this machine does not run Windows. mcpgawk built the hook "
                              "command for this machine, not for the Windows laptops the policy "
                              "goes to. Print it on a Windows machine that has mcpgawk installed "
                              "as your fleet has it.")
# Approved 26 Dec 2026 (the founder's "Yes"). Shown by macOS in the profile's own details.
PROFILE_NAME = "mcpgawk guard hook for Claude Code"
# Approved 26 Dec 2026 (the founder's "Yes")
PROFILE_DESCRIPTION = ("Adds mcpgawk's guard hook to Claude Code's managed settings. mcpgawk org "
                       "managed-files printed this profile. It is not signed.")
#: FIXED, in mcpgawk's own label space (the one its background check already uses), never the
#: vendor's. Fixed so that a profile printed again and pushed again takes the place of the earlier
#: one, and two copies of the hook are not installed side by side (Apple's profile rule as generally
#: described; not measured here). Only the two PayloadUUIDs are new each time.
PROFILE_IDENTIFIER = "dev.gawk.mcpgawk.claudecode-guard"
PROFILE_PAYLOAD_IDENTIFIER = PROFILE_IDENTIFIER + ".settings"
# Approved 26 Dec 2026 (the founder's "Yes")
PROFILE_IDENTIFIER_WORDS = (
    f"The profile's identifier is always {PROFILE_IDENTIFIER}, so a profile you print and push "
    "again should take the place of the earlier one. Only its UUIDs are new each time. mcpgawk "
    "has not measured that on a managed machine.")
# Approved 26 Dec 2026 (the founder's "Yes"). A comment line inside the .reg text.
REG_JSON_ALONE_WORDS = ("The same JSON alone, for Intune or Group Policy (the one line below, "
                        "without the leading semicolon and space):")
# Approved 26 Dec 2026 (the founder's "Yes")
REG_BYTES_WORDS = ("mcpgawk prints this file as plain ASCII text with CRLF line ends and no "
                   "byte-order mark. mcpgawk has not measured an import of it by regedit or by "
                   "reg import.")


def profile_keys_bytes(doc: dict[str, Any]) -> bytes:
    """`--form profile-keys`: the settings as plist XML (UTF-8, as its first line declares), the
    keys to add to the organisation's own payload for the domain. Raises ValueError for a value a
    plist string cannot hold (a control character in a path)."""
    import plistlib
    return plistlib.dumps(doc, fmt=plistlib.FMT_XML, sort_keys=False)


def profile_bytes(doc: dict[str, Any], new_id: Any = None) -> bytes:
    """`--form profile`: ONE document, a complete unsigned configuration profile, so standard
    output saved to a .mobileconfig file is that profile. Fixed identifiers, new UUIDs each time
    (`new_id` is for tests). The wrapper is the vendor example's."""
    import plistlib
    import uuid

    from . import managed_policy
    new_id = new_id or (lambda: str(uuid.uuid4()).upper())
    profile = {
        "PayloadDisplayName": PROFILE_NAME,
        "PayloadDescription": PROFILE_DESCRIPTION,
        "PayloadIdentifier": PROFILE_IDENTIFIER,
        "PayloadScope": "System",
        "PayloadType": "Configuration",
        "PayloadUUID": new_id(),
        "PayloadVersion": 1,
        "PayloadContent": [{
            "PayloadDisplayName": PROFILE_NAME,
            "PayloadIdentifier": PROFILE_PAYLOAD_IDENTIFIER,
            "PayloadType": "com.apple.ManagedClient.preferences",
            "PayloadUUID": new_id(),
            "PayloadVersion": 1,
            "PayloadContent": {
                managed_policy.MDM_DOMAIN: {"Forced": [{"mcx_preference_settings": doc}]}},
        }],
    }
    return plistlib.dumps(profile, fmt=plistlib.FMT_XML, sort_keys=False)


def _one_line_json(doc: dict[str, Any]) -> str:
    """Compact and ASCII only: json's default writes any other character as a \\uXXXX escape, which
    the reader of the JSON turns back. So the text suits any code page."""
    return json.dumps(doc, separators=(",", ":"), ensure_ascii=True)


def _reg_quoted(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def registry_bytes(doc: dict[str, Any]) -> bytes:
    """`--form registry`: a .reg text that sets the policy value to the settings as one JSON string
    (REG_SZ), then the same JSON alone inside a comment, so the whole text is still one .reg file.
    ASCII, CRLF line ends, no byte-order mark. A path with a character outside ASCII is carried as
    JSON's own \\uXXXX escape, so no byte here depends on a code page."""
    from . import managed_policy
    value = _one_line_json(doc)
    return "\r\n".join([
        "Windows Registry Editor Version 5.00",
        "",
        f"; {START_WARNING_WORDS}",
        "",
        f"[HKEY_LOCAL_MACHINE\\{managed_policy.WINDOWS_POLICY_SUBKEY}]",
        f"{_reg_quoted(managed_policy.WINDOWS_POLICY_VALUE)}={_reg_quoted(value)}",
        "",
        f"; {REG_JSON_ALONE_WORDS}",
        f"; {value}",
        "",
    ]).encode("ascii")


def form_bytes(form: str, python: str | None = None, script: str | None = None) -> bytes:
    """The exact bytes `--print --form FORM` sends to standard output for a form other than `file`.
    Every form is built from one `document()`, so every form names the same interpreter and hook
    script. Bytes, not text: a text stream on Windows would turn the .reg file's CRLF into CR CR LF,
    and an ASCII terminal could not take a plist that holds a path outside ASCII."""
    doc = document(python, script)
    if form == "profile":
        return profile_bytes(doc)
    if form == "profile-keys":
        return profile_keys_bytes(doc)
    if form == "registry":
        return registry_bytes(doc)
    if form == "server":
        return (json.dumps(doc, indent=2) + "\n").encode("ascii")
    raise ValueError(f"unknown form: {form}")


def form_notes(form: str) -> str:
    """What the administrator needs to know about a form other than `file` (whose notes are
    `notes()`, unchanged)."""
    from . import managed_policy
    domain = managed_policy.MDM_DOMAIN
    key = "HKLM\\" + managed_policy.WINDOWS_POLICY_SUBKEY
    value = managed_policy.WINDOWS_POLICY_VALUE
    # Approved 26 Dec 2026 (the founder's "Yes")
    from_profile = ("Claude Code then runs mcpgawk's guard hook from the profile, which ranks "
                    f"above managed settings files. {NOT_MEASURED_WORDS}")
    if form == "profile":
        first = [
            START_WARNING_WORDS,
            # Approved 26 Dec 2026 (the founder's "Yes") (spec A1)
            f"This is a complete device-management profile for {domain}, not signed. Use it "
            "only if you have no profile for that domain. If you have one, do not install a "
            "second: add the hooks block to the one you have, from mcpgawk org managed-files "
            "--print --form profile-keys.",
            from_profile,
            PROFILE_IDENTIFIER_WORDS,
            # Approved 26 Dec 2026 (the founder's "Yes")
            "The layout of the profile follows the vendor's published example, which the vendor "
            "says may be unsupported or incorrect. /status in Claude Code should list the "
            "profile under \"Setting sources\".",
        ]
    elif form == "profile-keys":
        first = [
            START_WARNING_WORDS,
            # Approved 26 Dec 2026 (the founder's "Yes") (spec A1)
            f"Add these keys to your device-management profile for {domain}. If you have no such "
            "profile, mcpgawk org managed-files --print --form profile prints a complete one.",
            from_profile,
        ]
    elif form == "registry":
        first = [
            START_WARNING_WORDS,
            # Approved 26 Dec 2026 (the founder's "Yes") (spec A2)
            f"This sets the policy value {value} under {key}. If the value already exists, add "
            "the hooks block to it; this file would replace it.",
            # Approved 26 Dec 2026 (the founder's "Yes")
            "An administrator imports it, or gives the JSON in the last line to Intune or Group "
            "Policy as that value. Claude Code then runs mcpgawk's guard hook from the policy, "
            f"which ranks above managed settings files. {NOT_MEASURED_WORDS}",
            REG_BYTES_WORDS,
        ]
    elif form == "server":
        first = [
            # Approved 26 Dec 2026 (the founder's "Yes") (spec A3)
            "Paste this block into your server-managed settings. If hooks are already set there, "
            "add this entry to that list. mcpgawk cannot see server-managed settings and cannot "
            "check that this is in place.",
            # Approved 26 Dec 2026 (the founder's "Yes")
            "A hook delivered this way waits, in some sessions, for each person's approval "
            f"before it runs, and Claude Code exits if they refuse. {NOT_MEASURED_WORDS}",
        ]
    else:
        raise ValueError(f"no notes for form: {form}")
    if form in ("profile", "profile-keys") and sys.platform != "darwin":
        first.append(PROFILE_NOT_A_MAC_WORDS)
    if form == "registry" and not sys.platform.startswith("win"):
        first.append(REGISTRY_NOT_WINDOWS_WORDS)
    return "\n".join([
        *first,
        COMBINE_WORDS,
        f"If the hook cannot run, Claude Code {CLAUDE_ONFAILURE_MIN} or later blocks the call.",
        FORM_PATHS_WORDS,
        FORM_ONLY_CLAUDE_WORDS,
    ])


def form_refusal(form: str, why: str) -> str:
    """Said instead of printing a form that cannot carry this install's paths."""
    # Approved 26 Dec 2026 (the founder's "Yes")
    return (f"mcpgawk org managed-files: refused. The {form} form cannot carry this install's "
            f"Python or hook script path ({why}). Nothing was printed.")


# Approved 26 Dec 2026 (the founder's "Yes")
#: Codex comes last in the founder's order (plan D32, decision 1), so no Codex form is in item A.
CODEX_HAS_NO_FORM_WORDS = (
    "mcpgawk org managed-files: --form {form} is for Claude Code only. For Codex, mcpgawk prints "
    "the requirements.toml lines: mcpgawk org managed-files --print --agent codex. Nothing was "
    "printed.")
