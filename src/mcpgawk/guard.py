"""`mcpgawk guard` — put the approved baseline in the agent's loop.

The proxy (`mcpgawk enforce`) is the strong control: it sees every call and can block, redact and
audit. But it requires rewiring each server's config to launch through it. The guard is the cheap
one: a single PreToolUse hook, installed once, that checks every MCP tool call your agent makes
against what you approved — no rewiring, no proxy, no per-server change.

**Against the comparable feature in Snyk's agent-scan** (`reference/mcp-scan-hist/guard.py`, read
2026-07-27): theirs is a thin forwarder with no local logic — it base64-encodes the whole hook
payload, POSTs it to `api.snyk.io`, and echoes back whatever the server decides. It needs a minted
push key, it uploads every tool call you make, and its `curl` has NO `--max-time`, so an
unreachable endpoint stalls the tool call until the agent's own timeout fires. Ours decides
locally, in ~10ms, with nothing leaving the machine and nothing to authenticate to.

Two safety properties theirs lacks, both deliberate here:
  * **Atomic writes.** Theirs does a plain `write_text()` on your settings file; a crash or a
    concurrent write leaves it truncated, and a broken settings.json is silently ignored by the
    client — you would lose every OTHER hook and setting you had. We write a temp file in the same
    directory and `os.replace()` it, which is atomic on POSIX and Windows.
  * **Uninstall never deletes a file it did not create.** Theirs removes the whole managed Codex
    `requirements.toml`, taking any admin content with it. We only ever remove our own entries.

SCOPE, stated honestly: Claude Code only, for now. Cursor and Codex use different hook schemas
(`hooks.json` with a flat entry list, and a TOML requirements file respectively). Registering
those without being able to test them would be claiming coverage we have not verified — the
installer names them as unsupported rather than writing a config shape we have never seen work.
"""
from __future__ import annotations

import json
import os
import re
import sys
import tempfile
try:
    import tomllib
except ModuleNotFoundError:                     # Python 3.10: tomllib landed in 3.11
    import tomli as tomllib  # type: ignore[no-redef,import-not-found]  # 3.10 only, unstubbed
from pathlib import Path
from typing import Any

#: Our entries are identified by this marker inside the command string, so uninstall can remove
#: exactly ours and leave every other hook — including another vendor's — untouched.
MARKER = "mcpgawk-guard"

#: Bounded so a wedged hook cannot hold up a tool call. The client fails OPEN on timeout, which is
#: the right default for an availability-critical path — but 10s is already ~1000x the measured
#: 10ms cost, so hitting it means something is genuinely wrong.
HOOK_TIMEOUT_S = 10
#: Agents whose hook `timeout` field is in MILLISECONDS. Gemini CLI: docs/hooks/reference.md
#: "Execution timeout in milliseconds (default: 60000)"; hookRunner.ts kills a hook at the
#: deadline and the tool RUNS. Writing 10 there gave the hook 10 ms, so every Gemini MCP call went
#: through unchecked (found 2026-11-23). Every other agent here reads seconds.
_TIMEOUT_IN_MS = {"gemini"}


def hook_timeout_value(adapter) -> int:
    """The `timeout` this agent must be given for HOOK_TIMEOUT_S seconds, in ITS unit."""
    return HOOK_TIMEOUT_S * 1000 if getattr(adapter, "fmt", "") in _TIMEOUT_IN_MS else HOOK_TIMEOUT_S

#: Only MCP tools. A guard that matched `*` would run on every Bash and Edit call for nothing.
MCP_MATCHER = "mcp__.*"
#: CLAUDE CODE ONLY: MCP tool calls, plus the two tools that bring a skill an MCP server delivers
#: into the session (`Skill`, and `ReadMcpResourceTool` for its files; measured 2026-12-04 on
#: 2.1.336). The hook lets every `Skill` call that is not a served, changed skill straight
#: through. The other agents keep MCP_MATCHER: they have no such tools.
CLAUDE_MATCHER = "mcp__.*|Skill|ReadMcpResourceTool"


def _old_claude_matcher_groups(settings: Any) -> list[dict[str, Any]]:
    """The PreToolUse groups that hold ONLY our entry and still carry the matcher written before
    served skills were covered. A group shared with someone else's hook is left alone: widening
    its matcher would run their hook on calls they never asked for."""
    hooks = settings.get("hooks") if isinstance(settings, dict) else None
    groups = hooks.get("PreToolUse") if isinstance(hooks, dict) else None
    out = []
    for group in groups if isinstance(groups, list) else ():
        entries = group.get("hooks") if isinstance(group, dict) else None
        if (isinstance(entries, list) and entries and group.get("matcher") == MCP_MATCHER
                and all(isinstance(h, dict) and _is_ours(h) for h in entries)):
            out.append(group)
    return out

CLAUDE_USER_SETTINGS = Path.home() / ".claude" / "settings.json"


def hook_script_path() -> Path:
    """The decision module, invoked BY PATH so the package `__init__` (and the MCP SDK behind it)
    is never imported on the hot path — measured 190ms → 10ms per tool call."""
    return (Path(__file__).parent / "guard_hook.py").resolve()


def hook_command(python: str | None = None) -> str:
    """The command string written into settings. Absolute interpreter AND absolute script: the
    hook runs with whatever cwd and PATH the agent happens to have, so neither can be assumed."""
    # The SAME string the per-agent path writes for Claude Code (W37, Windows laptop 2026-11-22):
    # `guard install` and bare `mcpgawk` wrote two different commands for one hook.
    return build_command("claude", python or sys.executable, str(hook_script_path()), install_mode())


# ------------------------------------------------------------------- the installed command (W1 C) #
# The hook command is the one thing the agent runs, and four things went wrong with it (audit
# 2026-11-22 rows 9, 10, 11, 15 and the review of 2026-11-22):
#
#   * STEERED. The interpreter ran without `-E`, so a PYTHONPATH in the agent's environment loaded
#     code into the hook, and MCPGAWK_HISTORY / MCPGAWK_SPOOL / GAWK_BEHAVIOUR / HOME pointed it at
#     a store the agent wrote. Now the interpreter always runs `-E -s` (every PYTHON* variable
#     ignored; no user site found through the agent's HOME, so no agent-written usercustomize or
#     .pth runs at start-up), and under `sys.flags.ignore_environment` the hook drops every
#     MCPGAWK_*/GAWK_* variable, takes HOME from the OS account and adds THAT account's user site
#     itself (guard_hook._not_steered), which a `pip install --user` mcpgawk needs (cryptography).
#     An account home that cannot be read holds every call. The cwd entry `-c` puts first on
#     sys.path is the launcher's first deletion (`-P` would do it, but only from 3.11; we support
#     3.10), and the script is exec'd, not run by path, so its own folder is never on sys.path.
#   * SCRIPT MISSING (row 9). `python missing.py` exits 2, which every agent reads as DENY, so a
#     half-removed install blocked every MCP call on a personal laptop. The interpreter now runs a
#     short launcher (`-c _BOOT`) that opens the script itself; when it is gone it prints the fix
#     and exits with the code the install-time mode chose: 1 on a personal laptop (a hook failure:
#     the call goes through, the agent shows the message), 2 on a locked or organisation machine
#     (a deny everywhere). The launcher holds no quote, `$`, backtick, backslash or `!`, so it is
#     the same text under sh, PowerShell, JSON and Kimi's single-quoted TOML.
#   * INTERPRETER MISSING (row 10) and any other failure to start: only the agent decides, so its
#     fail-closed knob follows the mode (FOUNDER 2026-11-22, Q-E):
#       - Cursor `failClosed` (docs at cursor.com/docs/agent/hooks: "When true, hook failures
#         (crash, timeout, non-zero exit code, no output) block the action"; default false):
#         false on personal, true on locked, organisation and undecidable machines.
#       - Claude Code `onFailure` (docs at code.claude.com/docs/en/hooks: "continue" or "block",
#         "Requires Claude Code v2.1.295 or later", org_managed.CLAUDE_ONFAILURE_MIN): "continue" on personal, written explicitly
#         because on Windows without Git Bash an unset onFailure BLOCKS a failed PreToolUse hook;
#         "block" everywhere else.
#       - Codex: the hooks page (learn.chatgpt.com/docs/hooks, read 2026-11-23 and 2026-12-07)
#         still documents no failure field, but the changelog does: Codex CLI 0.173.0 (2 Dec
#         2026, learn.chatgpt.com/docs/changelog) "Supported synchronous command and MCP tool
#         hooks can set onFailure to block. A failed PreToolUse check then prevents the tool from
#         running. (#62831)". Only the organisation's requirements.toml lines carry it
#         (org_managed.codex_entry); the user-level ~/.codex/hooks.json entry written here does
#         NOT yet (adding it changes what stale_reason calls current for every installed Codex
#         hook: a separate step). Gemini CLI, Windsurf and Kimi have no failure field here.
#   * WINDOWS WITHOUT GIT BASH (row 15, W49). Claude Code runs a shell-form command in PowerShell
#     there, and a command that starts with a quoted path is printed, not run. On Windows the
#     Claude Code hook is written in exec form (`command` = the interpreter, `args` = the rest; no
#     shell) ONLY when the installed Claude Code is 2.1.139 or later: the changelog
#     (code.claude.com/docs/en/changelog, 2.1.139, May 11 2026) is where "Added hook `args:
#     string[]` field (exec form)" first appears. An older client would ignore `args` and run the
#     bare interpreter with the event on stdin, a silent allow, so an older or undetectable Claude
#     Code keeps the shell form. Shell form everywhere else.
#
# The mode is read when the hook is written, so it goes stale when the machine is locked or
# unlocked later: `hook_health_for` reports a hook whose launcher or knob disagrees with the mode
# now as broken, and `mcpgawk guard install` rewrites it.

#: The launcher. argv after `-c`: script, --format, FMT, EXIT_IF_MISSING, MESSAGE_IF_MISSING, and
#: under cmd.exe (where `#` is no comment) also `#` and the marker: so every field is read by its
#: POSITION from the front, and an exit code that is not a digit is 2 (a deny), never a traceback.
#: `del sys.path[0]` first: without -P, `-c` puts the cwd (the agent's project) at the front of
#: sys.path. `io` and `os` are already imported by interpreter start-up, so nothing is looked up
#: on that entry before it goes.
_BOOT = ("import sys;del sys.path[0];import io,os;a=sys.argv;s=a[1];sys.argv=a[1:4];"
         "o=os.path.isfile(s);e=a[4:5]+[a[0]];"
         "o or print(a[5:6] and a[5],file=sys.stderr);"
         "o or sys.exit(int(e[0]) if e[0].isdigit() else 2);__file__=s;"
         "exec(io.open_code(s).read())")

#: What the launcher says when the hook file is gone. Starts with MARKER so an exec-form entry
#: (whose `command` is the bare interpreter) is still recognised as ours.
_MISSING_PASS = (f"{MARKER} cannot run: its hook file is missing, so this MCP call goes through "
                 "UNCHECKED. Fix: run mcpgawk guard install")
_MISSING_BLOCK = (f"{MARKER} cannot run: its hook file is missing, so this MCP call is BLOCKED on "
                  "this locked or managed machine. Fix: run mcpgawk guard install")
#: What the shell says when the interpreter itself cannot be started (exit 126 or 127): missing,
#: or in a folder this account cannot open. Measured 2026-12-10: a machine-wide hook naming another
#: account's Python printed only `/bin/sh: ...: Permission denied`. PROPOSED by Claude, NOT a
#: founder decision. No quote, `$` or backtick: it sits in double quotes in a shell command.
_CANNOT_START = (f"{MARKER} cannot run: this account cannot start the Python its hook names "
                 "(missing, or in a folder this account cannot open), so this MCP call is BLOCKED. "
                 "Fix: if you installed mcpgawk, run mcpgawk guard install; if your organisation "
                 "placed this hook, ask your administrator to install mcpgawk where every account "
                 "can run it (mcpgawk org managed-files --print says how)")


def install_mode() -> str:
    """This machine's mode exactly as the hook decides it: personal, locked, organisation or
    undecidable (guard_hook._machine_mode, W1 class D). Never a second inference."""
    try:
        from . import guard_hook
        return guard_hook._machine_mode()
    except Exception:                              # noqa: BLE001 - cannot tell is undecidable
        return "undecidable"


def _fails_closed(mode: str) -> bool:
    """Only a personal laptop lets a call through when our hook cannot run (FOUNDER 2026-11-22)."""
    return mode != "personal"


def build_argv(fmt: str, interpreter: str, script: str, mode: str) -> list[str]:
    """The hook's argument vector. Pure: no filesystem, no platform, so a Windows path is testable
    on any machine."""
    closed = _fails_closed(mode)
    return [interpreter, "-E", "-s", "-c", _BOOT, script, "--format", fmt,
            "2" if closed else "1", _MISSING_BLOCK if closed else _MISSING_PASS]


def _on_windows() -> bool:
    """One place to ask (patched by tests that play Windows on another platform)."""
    return os.name == "nt"


def _fallback(legacy: bool = False) -> str:
    """The POSIX tail of a fail-closed command. Any failure ends in exit 2; when the shell could not
    start the interpreter at all (126 cannot execute, 127 not found) our words are printed first,
    so the person sees who to ask instead of a bare `Permission denied`. The hook's own exits (0,
    2, and a crash's 1, whose traceback is already on stderr) print nothing more. `legacy`: the
    tail written before 2026-12-10, still read as current (`stale_reason`)."""
    if legacy:
        return " || exit 2"
    return f' || {{ case $? in 126|127) echo "{_CANNOT_START}" >&2;; esac; exit 2; }}'


def _join(argv: list[str], windows: bool | None = None, *, legacy: bool = False) -> str:
    """argv as ONE shell-form command: every free-text element in double quotes. None of them holds
    a double quote, `$` or backtick, so sh, PowerShell and cmd read it alike.

    INTERPRETER MISSING on a locked, organisation or undecidable machine: the `||` tail
    (`_fallback`) turns the shell's 126/127 (and a crash's 1) into the deny every agent reads, and
    leaves 0 and 2 as they are; for 126/127 it prints `_CANNOT_START` first.
    For EVERY agent, Claude Code and Cursor included: their own knob (onFailure / failClosed) stays,
    but a Claude Code older than 2.1.295 (org_managed.CLAUDE_ONFAILURE_MIN) ignores onFailure, so the exit code is the floor. POSIX
    shells only: Windows PowerShell 5.1 has no `||`, so it is not written there."""
    interpreter, e_flag, s_flag, c_flag, boot, script, fmt_flag, fmt, code, msg = argv
    win = _on_windows() if windows is None else windows
    closed_by_exit = code == "2" and not win
    return (f'"{interpreter}" {e_flag} {s_flag} {c_flag} "{boot}" "{script}" {fmt_flag} {fmt} {code} '
            f'"{msg}"{_fallback(legacy) if closed_by_exit else ""}  # {MARKER}')


def build_command(fmt: str, interpreter: str, script: str, mode: str,
                  windows: bool | None = None, *, legacy: bool = False) -> str:
    """The shell-form command string, and the canonical text of an exec-form entry."""
    return _join(build_argv(fmt, interpreter, script, mode), windows, legacy=legacy)


def knobs_for(fmt: str, mode: str) -> dict[str, Any]:
    """The agent's own fail-closed field for this mode; {} for an agent that has none."""
    closed = _fails_closed(mode)
    if fmt == "cursor":
        return {"failClosed": closed}
    if fmt == "claude":
        return {"onFailure": "block" if closed else "continue"}
    return {}


#: The first Claude Code with exec-form hooks (`args`): changelog 2.1.139, May 11 2026.
CLAUDE_ARGS_MIN = (2, 1, 139)


def _version_tuple(text: str | None) -> tuple[int, ...] | None:
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", text or "")
    return tuple(int(x) for x in m.groups()) if m else None


_CLAUDE_VERSION: list = []                         # one lookup per process; [] = not looked up


def _claude_code_version() -> str | None:
    """`claude --version` of the Claude Code on PATH, or None when there is none or it fails.
    Asked only on Windows, only to choose the hook's form; cached for the process."""
    if not _CLAUDE_VERSION:
        out = None
        try:
            import shutil
            import subprocess
            exe = shutil.which("claude")
            if exe:
                out = subprocess.run([exe, "--version"], capture_output=True, text=True,
                                     errors="replace", timeout=10).stdout
        except Exception:                          # noqa: BLE001 - unknown keeps the shell form
            out = None
        _CLAUDE_VERSION.append(out)
    return _CLAUDE_VERSION[0]


def _exec_form(fmt: str, windows: bool | None = None, claude_version: str | None = None) -> bool:
    """Claude Code on Windows, and only a Claude Code known to read `args` (row 15; see the block
    comment above). Anything older or undetectable keeps the shell form it had before."""
    if fmt != "claude" or not (_on_windows() if windows is None else windows):
        return False
    v = _version_tuple(claude_version if claude_version is not None else _claude_code_version())
    return v is not None and v >= CLAUDE_ARGS_MIN


def build_entry(fmt: str, interpreter: str, script: str, mode: str, *, timeout: int,
                nested: bool, windows: bool | None = None,
                exec_form: bool | None = None) -> dict[str, Any]:
    """ONE hook entry, for every writer (W37): `nested` adds the `type` the Claude-style schemas
    carry; the knobs follow the mode. `exec_form` given keeps the form an entry already has (the
    background rewrite never asks `claude --version`: the job's PATH may hold none)."""
    argv = build_argv(fmt, interpreter, script, mode)
    entry: dict[str, Any] = {"type": "command"} if nested else {}
    if _exec_form(fmt, windows) if exec_form is None else exec_form:
        entry.update({"command": argv[0], "args": argv[1:]})
    else:
        entry["command"] = _join(argv, windows)
    entry["timeout"] = timeout
    entry.update(knobs_for(fmt, mode))
    return entry


def _our_entries(node: Any) -> list[dict]:
    """Every one of OUR hook entries anywhere in a loaded config, whatever the nesting."""
    found: list[dict] = []
    if isinstance(node, dict):
        if _entry_command(node) is not None:
            found.append(node)
        for value in node.values():
            found.extend(_our_entries(value))
    elif isinstance(node, list):
        for value in node:
            found.extend(_our_entries(value))
    return found


def _a(word: str) -> str:
    """The article for a mode name: "an organisation machine", "a locked machine"."""
    return f"{'an' if word[:1].lower() in 'aeiou' else 'a'} {word}"


def stale_reason(settings: Any, fmt: str, mode: str | None = None,
                 windows: bool | None = None, *, legacy_ok: bool = True) -> str | None:
    """Why OUR entries in this loaded config are not what `guard install` writes for this machine
    NOW (launcher form, `-E`, the mode's exit code and knob), or None. Same interpreter and script
    as configured: where they point is `_still_runs`'s question, not this one.

    `legacy_ok` (every reader of health): the bare `|| exit 2` tail written before 2026-12-10 is
    still current. It blocks exactly as the new tail does, only without our words when the
    interpreter cannot start, so calling it BROKEN would tell a protected person that nothing is
    blocked. The installers pass False, so the next `mcpgawk` run rewrites it in place."""
    mode = install_mode() if mode is None else mode
    for entry in _our_entries(settings):
        cmd = _entry_command(entry) or ""
        m = _HOOK_CMD.match(cmd)
        if m is None:
            return "has a command mcpgawk does not write"
        if cmd != build_command(fmt, m.group(1), m.group(2), mode, windows) and not (
                legacy_ok and cmd == build_command(fmt, m.group(1), m.group(2), mode, windows,
                                                   legacy=True)):
            return (f"is not the command mcpgawk writes for {_a(mode)} machine (an older form, or "
                    f"written before this machine's mode changed)")
        # The form is judged as WRITTEN (review 2026-11-23): exec form is right for Claude Code on
        # Windows, shell form is right everywhere. Which form to write needs the Claude Code
        # version, and that is asked only at install and repair: never here, because status,
        # hook_health_for and the 15-minute watch all come through this, and the watch job's PATH
        # may hold no `claude` (or another one), which flapped an exec-form hook to BROKEN.
        if "args" in entry and not (fmt == "claude" and (_on_windows() if windows is None
                                                         else windows)):
            return "is in exec form, which only Claude Code on Windows is written in"
        for key, want in knobs_for(fmt, mode).items():
            if entry.get(key) != want:
                return f"has {key} {entry.get(key)!r}, and on {_a(mode)} machine it must be {want!r}"
    return None


def _stale(settings: Any, fmt: str) -> bool:
    """For the installers: a pre-2026-12-10 tail counts as stale, so it is rewritten in place."""
    return stale_reason(settings, fmt, legacy_ok=False) is not None


def _load_settings(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise GuardError(
            f"{path} is not readable JSON ({exc}). Refusing to touch it — fix or move it first, "
            f"because overwriting would destroy whatever settings are in there."
        ) from exc
    return data if isinstance(data, dict) else {}


class GuardError(RuntimeError):
    """A condition the operator must resolve. Never raised for 'already installed'."""


def _atomic_write(path: Path, data: dict[str, Any]) -> None:
    """Temp file in the SAME directory, then os.replace — atomic on POSIX and Windows. A settings
    file truncated by a crash mid-write is silently ignored by the client, which would drop every
    other hook and setting the user had."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".mcpgawk-", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _backup(path: Path) -> Path | None:
    """configedit.keep_backups: the original is kept forever, each edit gets a dated copy (W36)."""
    if not path.is_file():
        return None
    from .configedit import keep_backups
    return keep_backups(path)


def _is_ours(entry: dict) -> bool:
    if MARKER in str(entry.get("command", "")):
        return True
    args = entry.get("args")                       # exec form: the marker rides in the message
    return isinstance(args, list) and any(MARKER in str(a) for a in args)


def _entry_command(entry: dict) -> str | None:
    """OUR entry as one command string: as written for shell form, joined for exec form (the same
    text `build_command` gives, so a recorded command compares across both forms)."""
    cmd = entry.get("command")
    args = entry.get("args")
    if isinstance(cmd, str) and isinstance(args, list):
        if not any(isinstance(a, str) and MARKER in a for a in args):
            return None
        if len(args) == 9 and all(isinstance(a, str) for a in args):
            return _join([cmd, *args])
        return " ".join(f'"{x}"' for x in [cmd, *map(str, args)]) + f"  # {MARKER}"
    return cmd if isinstance(cmd, str) and MARKER in cmd else None


def _our_commands(node: Any) -> list[str]:
    """Every one of OUR command strings anywhere in a loaded config structure, whatever the
    agent's nesting shape — one walker instead of five schema-specific readers."""
    found: list[str] = []
    if isinstance(node, dict):
        cmd = _entry_command(node)
        if cmd is not None:
            found.append(cmd)
        for value in node.values():
            found.extend(_our_commands(value))
    elif isinstance(node, list):
        for value in node:
            found.extend(_our_commands(value))
    return found


#: Interpreter and script of OUR command: the launcher form (`"py" -E -c "..." "script"`) and the
#: form written before 2026-11-23 (`"py" "script"`), which still runs and is reported stale.
_HOOK_CMD = re.compile(r'^"([^"]+)" (?:-[EI] (?:-s )?-c "[^"]*" )?"([^"]+)"')


def _still_runs(command: str) -> bool:
    """True if the hook command's interpreter AND script both still exist on disk. Never raises: a
    path in a folder this account cannot open (another account's home, 2026-12-10) is not there for
    this account, and Path.is_file raises PermissionError for it."""
    m = _HOOK_CMD.match(command)
    if m is None:
        return False
    try:
        return Path(m.group(1)).is_file() and Path(m.group(2)).is_file()
    except OSError:
        return False


def _runs_here(command: str) -> bool:
    """`_still_runs`, and THIS account may run the interpreter and read the script."""
    m = _HOOK_CMD.match(command)
    if m is None or not _still_runs(command):
        return False
    from . import hook_access
    return (hook_access.this_account_problem(m.group(1), executable=True) is None
            and hook_access.this_account_problem(m.group(2), executable=False) is None)


def _pretooluse_groups(settings: dict[str, Any]) -> list[dict[str, Any]]:
    hooks = settings.get("hooks")
    if not isinstance(hooks, dict):
        return []
    groups = hooks.get("PreToolUse")
    return groups if isinstance(groups, list) else []


def is_installed(settings: dict[str, Any]) -> bool:
    return any(
        any(_is_ours(h) for h in (g.get("hooks") or []) if isinstance(h, dict))
        for g in _pretooluse_groups(settings) if isinstance(g, dict)
    )


def install(path: Path | None = None, *, python: str | None = None) -> str:
    """Add our PreToolUse hook, preserving everything already there. Idempotent: re-running
    updates our entry in place rather than appending a second one."""
    target = path or CLAUDE_USER_SETTINGS
    settings = _load_settings(target)
    already = is_installed(settings)
    script: str | None = None
    # As install_for: the organisation's managed hook already covers Claude Code (S6).
    if path is None and not already and managed_hook_covers_claude():
        return f"mcpgawk guard: {MANAGED_COVERS}."
    if path is None and not already and managed_hook_unrunnable("claude"):
        return f"mcpgawk guard: Claude Code: {BLOCKED_HOOK_WORDS}. {BLOCKED_HOOK_FIX}."
    # A WORKING hook is never re-pointed by whoever happened to run this. The scan arms
    # protection on every run, so a run from a throwaway venv (pipx run, CI, a scratch env)
    # used to aim the hook at an interpreter that dies with that venv — protection that looks
    # installed and is broken. Only a deliberate `python=` re-points; a dead hook still heals.
    if already and python is None:
        cmds = _our_commands(settings)
        if cmds and all(_still_runs(c) for c in cmds):
            narrow = _old_claude_matcher_groups(settings)
            if not _stale(settings, "claude") and not narrow:
                return (f"mcpgawk guard already installed in {target} — left where it is."
                        f"\n  (`mcpgawk guard uninstall` first if you want it moved to this "
                        f"environment)")
            # Runs, but its launcher or knob is not this mode's: rewrite it IN PLACE, each entry
            # keeping its own interpreter and script.
            if _stale(settings, "claude"):
                _rewrite_in_place(settings, "claude", HOOK_TIMEOUT_S)
            # ...or it was installed before served skills were covered: the same entry, the
            # wider matcher. Never a second entry.
            for group in narrow:
                group["matcher"] = CLAUDE_MATCHER
            backup = _backup(target)
            _atomic_write(target, settings)
            return (f"mcpgawk guard updated in place in {target}"
                    + (f"\n  previous settings backed up to {backup}" if backup else ""))

    hooks = settings.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise GuardError(f'{target}: "hooks" is not an object — refusing to overwrite it.')
    groups = hooks.get("PreToolUse")
    if not isinstance(groups, list):
        groups = []
    # Drop only OUR entries; everything else — other vendors, the user's own — is carried through.
    cleaned: list[dict[str, Any]] = []
    preserved = 0
    for group in groups:
        if not isinstance(group, dict):
            cleaned.append(group)
            continue
        entries = [h for h in (group.get("hooks") or [])
                   if not (isinstance(h, dict) and _is_ours(h))]
        removed = len(group.get("hooks") or []) - len(entries)
        if entries or not removed:
            preserved += len(entries)
            cleaned.append({**group, "hooks": entries} if removed else group)

    cleaned.append({
        "matcher": CLAUDE_MATCHER,
        "hooks": [build_entry("claude", python or sys.executable,
                              script or str(hook_script_path()), install_mode(),
                              timeout=HOOK_TIMEOUT_S, nested=True)],
    })
    hooks["PreToolUse"] = cleaned

    backup = _backup(target)
    _atomic_write(target, settings)
    verb = "updated" if already else "installed"
    note = f"mcpgawk guard {verb} in {target}"
    if preserved:
        note += f" ({preserved} other PreToolUse hook(s) left untouched)"
    if backup:
        note += f"\n  previous settings backed up to {backup}"
    return note


def uninstall(path: Path | None = None) -> str:
    """Remove ONLY our entries. Never deletes the settings file, never touches another vendor's
    hook, and leaves an empty structure tidy rather than removing keys the user may rely on."""
    target = path or CLAUDE_USER_SETTINGS
    if not target.is_file():
        return f"mcpgawk guard: nothing to remove — {target} does not exist"
    settings = _load_settings(target)
    if not is_installed(settings):
        return f"mcpgawk guard: not installed in {target} — nothing removed"

    hooks = settings.get("hooks", {})
    groups = _pretooluse_groups(settings)
    kept: list[dict[str, Any]] = []
    for group in groups:
        if not isinstance(group, dict):
            kept.append(group)
            continue
        entries = [h for h in (group.get("hooks") or [])
                   if not (isinstance(h, dict) and _is_ours(h))]
        if entries:
            kept.append({**group, "hooks": entries})
        # a group that held only our hook disappears with it
    if kept:
        hooks["PreToolUse"] = kept
    else:
        hooks.pop("PreToolUse", None)
        if not hooks:
            settings.pop("hooks", None)

    backup = _backup(target)
    _atomic_write(target, settings)
    out = f"mcpgawk guard removed from {target}"
    if backup:
        out += f"\n  previous settings backed up to {backup}"
    return out


def status(path: Path | None = None) -> str:
    target = path or CLAUDE_USER_SETTINGS
    try:
        settings = _load_settings(target)
    except GuardError as exc:
        return f"mcpgawk guard: {exc}"
    if not target.is_file():
        return (f"mcpgawk guard: NOT installed (no {target}).\n"
                f"  `mcpgawk guard install` adds a PreToolUse hook that checks every MCP tool "
                f"call against your approved baseline and the behaviour verify observed.")
    if not is_installed(settings):
        others = sum(len(g.get("hooks") or []) for g in _pretooluse_groups(settings)
                     if isinstance(g, dict))
        line = f"mcpgawk guard: NOT installed in {target}"
        if others:
            line += f" ({others} other PreToolUse hook(s) present — install merges, never replaces)"
        return line

    # The health question is about the command the agent will RUN, not about our package layout.
    # Stat-ing `hook_script_path()` answered "is mcpgawk installed here now?", which is true even
    # when the settings file points at an interpreter that died with a deleted venv — so the
    # `← MISSING` branch could never fire for a real breakage (`uv tool install --force`, a moved
    # venv). Read the configured commands and check each one.
    cmds = _our_commands(settings)
    dead = [c for c in cmds if not _still_runs(c)]
    healthy = bool(cmds) and not dead
    lines = [f"mcpgawk guard: {'INSTALLED' if healthy else 'INSTALLED but BROKEN'} in {target}",
             (f"  matcher: {MCP_MATCHER} (MCP tool calls only; skills a server delivers are "
              f"not covered until `mcpgawk guard install` is run again)"
              if _old_claude_matcher_groups(settings) else
              f"  matcher: {CLAUDE_MATCHER} (MCP tool calls, and skills an MCP server delivers)"),
             f"  timeout: {HOOK_TIMEOUT_S}s"]
    for cmd in cmds:
        broken = cmd in dead
        lines.append(f"  command: {cmd}"
                     f"{'  ← CANNOT RUN, every MCP call goes unchecked' if broken else ''}")
    if not cmds:
        # `is_installed` matched on a shape `_our_commands` cannot read: report the disagreement
        # rather than printing a confident INSTALLED with nothing behind it.
        lines.append("  command: none readable in this file — the hook cannot be verified")
    if not healthy:
        lines.append("  fix: `mcpgawk guard install` re-points it at this interpreter")
    elif (why := stale_reason(settings, "claude")):
        lines[0] = f"mcpgawk guard: INSTALLED but BROKEN in {target}"
        lines.append(f"  the hook {why}")
        lines.append("  fix: `mcpgawk guard install` rewrites it in place")
    lines.append("  decision: local — reads your approved baseline and the behavioural profile "
                 "verify recorded.")
    return "\n".join(lines)


def _strict_now() -> bool:
    """Strict mode as persisted in history.json (the same value the hook reads via the
    projection). False when the store cannot be read — status says off rather than guessing on."""
    from . import history
    return history.guard_strict(history.load())


def _record_claude_protected() -> None:
    """`guard install` on the real Claude Code settings is a person protecting that agent."""
    try:
        from . import agents as _agents
        from . import hook_watch
        adapter = _agents.ADAPTERS.get("claude-code")
        if adapter is not None and adapter.config == CLAUDE_USER_SETTINGS:
            hook_watch.record_protected(adapter)
    except Exception:                              # noqa: BLE001 - the install itself succeeded
        pass


def _wrap_hint() -> str | None:
    """One line for `guard install` when the command it names would wrap something, or None.

    `guard install` never edits a server entry: that is `mcpgawk wrap`, and the person's own
    choice. It says what the hook alone does and names the command. The home read is the one the
    Claude Code settings live in, so a redirected install reads the redirected machine."""
    try:
        from . import protect
        from . import wrap as _wrap
        n = len(_wrap.wrappable(home=str(CLAUDE_USER_SETTINGS.parent.parent)))
    except Exception:                              # noqa: BLE001 - the install itself succeeded
        return None
    if not n:
        return None
    return (f"  {n} local server{'' if n == 1 else 's'} {'is' if n == 1 else 'are'} not run "
            f"through mcpgawk. `{_wrap.INSTALL_ALL}` does that. {protect.WRAP_NOT_ON_LINE}")


def _rewrite_hooked_agents() -> list[str]:
    """`mcpgawk guard install` is the fix the hook's own message names, so it must also rewrite
    every OTHER agent that already carries our hook (a stale knob after a mode change, a hook from
    before `-E`, a dead interpreter). An agent without our hook is not touched: adding one is the
    person's choice, made on bare `mcpgawk` or the panel."""
    out: list[str] = []
    try:
        from . import agents as _agents
    except Exception:                              # noqa: BLE001 - the Claude Code install stands
        return out
    for adapter in _agents.ADAPTERS.values():
        if adapter.fmt == "claude" and adapter.config == CLAUDE_USER_SETTINGS:
            continue                                # written just above by install()
        if not is_installed_for(adapter):
            continue
        try:
            out.append(install_for(adapter))
        except (GuardError, OSError) as exc:
            out.append(f"  {adapter.label}: could not rewrite its hook: {exc}")
            continue
        try:
            # A person protected it: the record follows the rewritten command, so a later put-back
            # restores this form and not the one from before.
            from . import hook_watch
            rec = hook_watch._load()["agents"].get(adapter.key)
            if isinstance(rec, dict) and rec.get("state") == "protected":
                hook_watch.record_protected(adapter)
        except Exception:                          # noqa: BLE001 - the rewrite itself succeeded
            pass
    return out


def _watch(args: list[str]) -> int:
    """`mcpgawk guard watch`: one pass that puts back a hook a person installed and something else
    removed. `--install` / `--remove` manage the 15-minute job that runs this pass."""
    from . import hook_job, hook_watch
    if "--install" in args and "--remove" in args:
        print("mcpgawk guard: choose --install or --remove, not both", file=sys.stderr)
        return 2
    try:
        if "--install" in args:
            print("\n".join(hook_job.install()))
            return 0
        if "--remove" in args:
            # Removing the check is weakening the guard: a person, not an agent (as uninstall).
            from . import history
            blocked = history.approval_blocked_reason("Removing the background check")
            if blocked:
                print(f"mcpgawk guard: refusing to remove the background check — {blocked}",
                      file=sys.stderr)
                return 4
            print("\n".join(hook_job.remove()))
            return 0
    except hook_job.Unsupported as exc:
        print(f"mcpgawk guard: {exc}", file=sys.stderr)
        return 2
    # An organisation machine sets its own hook up for the organisation first (FOUNDER 8 Dec 2026),
    # so the pass below does not report as stale a hook it is about to rewrite.
    set_up: list[str] = []
    try:
        from . import org_ticks
        set_up = org_ticks.set_hooks_up_for_organisation()
    except Exception:                              # noqa: BLE001
        pass
    for line in set_up:
        print(f"  {line}")
    said = hook_watch.watch_all()
    for w in said:
        print(f"  {w['message']}")
    # A laptop with a TRUSTED organisation anchor looks again at approved servers whose record is
    # getting old (spec plane phase 2, item B): after the hooks, before the send, so the report
    # carries what was just seen. Without that anchor it reads nothing and scans nothing, as
    # before. Any fault is swallowed: the pass still repaired the hooks and still sends.
    try:
        from . import org_rescan
        org_rescan.run()
    except Exception:                              # noqa: BLE001
        pass
    # A machine that JOINED an organisation reports on the same 15-minute pass (FOUNDER
    # 2026-11-20 "2. yes"). Unjoined machines send nothing; a failure never stops this pass.
    try:
        from . import org_send
        org_send.send()
    except Exception:                              # noqa: BLE001
        pass
    if not said and not set_up:
        print("  guard hooks: nothing to put back.")
    job = hook_job.status()
    if job == "broken":
        print("  ! the background check points at a Python that no longer exists; run "
              "`mcpgawk guard watch --install` to fix it.")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    action = args[0] if args else "status"
    override = None
    if "--settings" in args:
        i = args.index("--settings")
        if i + 1 >= len(args):
            print("mcpgawk guard: --settings needs a path", file=sys.stderr)
            return 2
        override = Path(args[i + 1])
    only_agent = None
    if "--agent" in args:
        i = args.index("--agent")
        if i + 1 >= len(args):
            print("mcpgawk guard: --agent needs an agent name", file=sys.stderr)
            return 2
        only_agent = args[i + 1]
        from . import agents as _agents
        if action != "uninstall":
            print("mcpgawk guard: --agent goes with uninstall", file=sys.stderr)
            return 2
        if only_agent not in _agents.ADAPTERS:
            print(f"mcpgawk guard: no agent named {only_agent!r}; choose from "
                  f"{', '.join(sorted(_agents.ADAPTERS))}", file=sys.stderr)
            return 2
    strict_on, strict_off = "--strict" in args, "--no-strict" in args
    if (strict_on or strict_off) and action != "install":
        print("mcpgawk guard: --strict and --no-strict go with install", file=sys.stderr)
        return 2
    if strict_on and strict_off:
        print("mcpgawk guard: choose --strict or --no-strict, not both", file=sys.stderr)
        return 2

    if action == "watch":
        return _watch(args)
    if "--install" in args or "--remove" in args:
        print("mcpgawk guard: --install and --remove go with watch", file=sys.stderr)
        return 2
    try:
        if action in ("status", "-h", "--help"):
            if action != "status":
                print("usage: mcpgawk guard [status|install|uninstall|watch] [--settings PATH] "
                      "[--strict|--no-strict] [--agent NAME] [--install|--remove]\n\n"
                      "Installs a Claude Code PreToolUse hook that checks every MCP tool call "
                      "against your approved baseline, locally. With --strict the hook also "
                      "blocks calls to any server that has no baseline on this machine.")
                return 0
            print(status(override))
            print(f"  strict: {'on' if _strict_now() else 'off'}")
            return 0
        if action == "install":
            if strict_on or strict_off:
                from . import history
                try:
                    # Before the hook is written: a refused --no-strict must change nothing.
                    history.set_guard_strict(strict_on)
                except history.ApprovalBlocked as exc:
                    print(f"mcpgawk guard: refusing — {exc}", file=sys.stderr)
                    return 4
            said = install(override)
            print(said)
            if override is None:
                _record_claude_protected()
                for line in _rewrite_hooked_agents():
                    print(line)
            print(f"  strict: {'on' if _strict_now() else 'off'}"
                  + (" — a call to a server with no baseline on this machine is blocked."
                     if _strict_now() else ""))
            # Nothing was added where the organisation's managed hook covers Claude Code (S6), so
            # there is nothing for it to pick up.
            if MANAGED_COVERS not in said:
                print("  Claude Code picks this up without a restart.")
            if override is None:
                hint = _wrap_hint()
                if hint:
                    print(hint)
            return 0
        if action == "uninstall":
            # A PERSON, NOT AN AGENT (review G12, 2026-11-12). Removing the guard turns every later
            # call into an unchecked one, and this had no gate while approve, unmute and
            # --no-strict all do: an agent session could run it. Same evidence approve uses. On a
            # locked machine the passphrase is asked for further down (2026-11-20), before
            # anything is removed; `--settings PATH` keeps the older, unsigned single-file path.
            from . import history
            blocked = history.approval_blocked_reason("Removing the guard")
            if blocked:
                print(f"mcpgawk guard: refusing to uninstall — {blocked}", file=sys.stderr)
                return 4
            if override is not None:
                print(uninstall(override))
                return 0
            # EVERY agent, and recorded as the person's own choice (hook_watch, 2026-11-20): this
            # removed Claude Code's hook only, and a hook removed any other way is put back.
            from . import agents as _agents
            from . import approval_lock, hook_watch
            # LOCKED MACHINE: the "removed on purpose" record must be signed, or the agent that
            # removes a hook could also write it (FOUNDER 2026-11-20). Asked AFTER the agent-session
            # refusal above and BEFORE anything is removed; a refusal removes nothing.
            signer, say, refused = approval_lock.signer_for(None)
            for line in say:
                print(f"mcpgawk guard: {line.replace('Nothing was approved.', 'Nothing was removed.')}",
                      file=sys.stderr)
            if refused:
                print("mcpgawk guard: Nothing was removed.", file=sys.stderr)
                return 4
            for adapter in _agents.ADAPTERS.values():
                if only_agent and adapter.key != only_agent:
                    continue
                if not adapter.config.parent.is_dir():
                    continue                        # that agent is not on this machine
                print(uninstall_for(adapter))
                hook_watch.record_removed(adapter, signer=signer)
            print("  mcpgawk will not put these back. Run `mcpgawk` to protect them again.")
            if not only_agent:
                # Every hook is gone on purpose, so the 15-minute check has nothing to do; and
                # the consent screen names this command as the undo for both.
                try:
                    from . import hook_job
                    if hook_job.status() != "absent":
                        print("\n".join(hook_job.remove()))
                except Exception:                  # noqa: BLE001 - the hooks are already removed
                    pass
            return 0
    except GuardError as exc:
        print(f"mcpgawk guard: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"mcpgawk guard: could not write settings: {exc}", file=sys.stderr)
        return 2

    print(f"mcpgawk guard: unknown action {action!r} "
          f"(expected status, install or uninstall)", file=sys.stderr)
    return 2


# ------------------------------------------------------------------------------------------- #
# MULTI-AGENT. `status` reported six agents on this machine as "no hook point" — true of our
# implementation, not of the agents. Cursor and Codex both expose a pre-execution hook; their
# schemas were read from the vendor docs rather than inferred, because writing a guessed shape
# into someone's agent config is how you break their whole toolchain.
# ------------------------------------------------------------------------------------------- #

def hook_command_for(adapter, python: str | None = None, *, mode: str | None = None) -> str:
    """The command written into an agent's config (for Claude Code on Windows, the canonical text
    of its exec-form entry). Carries --format so ONE hook script serves every agent: the decision
    is shared, only the payload and verdict shapes differ."""
    return build_command(adapter.fmt, python or sys.executable, str(hook_script_path()),
                         install_mode() if mode is None else mode)


def _entry_for(adapter, python: str | None, *, nested: bool,
               script: str | None = None) -> dict[str, Any]:
    return build_entry(adapter.fmt, python or sys.executable, script or str(hook_script_path()),
                       install_mode(), timeout=hook_timeout_value(adapter), nested=nested)


def _where_it_points(cmds: list[str]) -> tuple[str | None, str | None]:
    """(interpreter, script) of a working hook, so rewriting its form or knob never re-points it
    at whoever ran the install (the keep rule). (None, None) when there is no single answer."""
    found = {(m.group(1), m.group(2)) for m in map(_HOOK_CMD.match, cmds) if m is not None}
    return next(iter(found)) if len(found) == 1 else (None, None)


def _rewrite_in_place(settings: Any, fmt: str, timeout: int, *, keep_form: bool = False) -> None:
    """Rewrite EACH of our entries (all of which still run) to this mode's launcher, form and knob,
    each keeping its OWN interpreter and script: never re-pointed at whoever ran the install, and
    never collapsed onto one target when two entries point at different places. `keep_form`: each
    entry keeps exec or shell form as written (the background set-up for an organisation)."""
    mode = install_mode()
    for entry in _our_entries(settings):
        m = _HOOK_CMD.match(_entry_command(entry) or "")
        if m is None:
            continue                               # not a command we wrote: left exactly as it is
        old_timeout = entry.get("timeout")
        new = build_entry(fmt, m.group(1), m.group(2), mode, nested="type" in entry,
                          timeout=max(timeout, old_timeout) if isinstance(old_timeout, int)
                          and not isinstance(old_timeout, bool) else timeout,
                          exec_form=("args" in entry) if keep_form else None)
        for key in ("command", "args", "onFailure", "failClosed", "timeout"):
            entry.pop(key, None)
        entry.update(new)


def _cursor_install(adapter, python: str | None, script: str | None = None) -> tuple[dict, int]:
    """Cursor: {"version": 1, "hooks": {"beforeMCPExecution": [ {command, timeout, failClosed} ]}}

    failClosed is written explicitly and FOLLOWS THE MODE (FOUNDER 2026-11-22, Q-E): Cursor allows
    the call when a hook errors unless it is true. That is the personal-laptop rule (the call goes
    through, loudly) and the opposite of the locked and organisation rule (block).
    """
    settings = _load_settings(adapter.config)
    settings["version"] = 1
    hooks = settings.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise GuardError(f'{adapter.config}: "hooks" is not an object — refusing to overwrite it.')
    existing = hooks.get("beforeMCPExecution")
    kept = [h for h in existing if not (isinstance(h, dict) and _is_ours(h))] \
        if isinstance(existing, list) else []
    kept.append(_entry_for(adapter, python, nested=False, script=script))
    hooks["beforeMCPExecution"] = kept
    return settings, len(kept) - 1


def _nested_install(adapter, python: str | None, script: str | None = None,
                    event: str = "PreToolUse") -> tuple[dict, int]:
    """Claude Code and Codex share a schema: hooks -> PreToolUse -> matcher groups -> hooks[].
    Confirmed against both vendors' docs, so one writer serves both. Gemini CLI uses the same
    nesting under its own event name, `BeforeTool` — same writer, different `event`."""
    settings = _load_settings(adapter.config)
    hooks = settings.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise GuardError(f'{adapter.config}: "hooks" is not an object — refusing to overwrite it.')
    groups = hooks.get(event)
    groups = groups if isinstance(groups, list) else []
    cleaned: list = []
    preserved = 0
    for group in groups:
        if not isinstance(group, dict):
            cleaned.append(group)
            continue
        entries = [h for h in (group.get("hooks") or [])
                   if not (isinstance(h, dict) and _is_ours(h))]
        removed = len(group.get("hooks") or []) - len(entries)
        if entries or not removed:
            preserved += len(entries)
            cleaned.append({**group, "hooks": entries} if removed else group)
    cleaned.append({"matcher": MCP_MATCHER,
                    "hooks": [_entry_for(adapter, python, nested=True, script=script)]})
    hooks[event] = cleaned
    return settings, preserved


def _gemini_install(adapter, python: str | None, script: str | None = None) -> tuple[dict, int]:
    """Gemini CLI: the Claude-style nesting under its own event name, `BeforeTool` — inside the
    same settings.json that holds the user's mcpServers, which must survive untouched."""
    return _nested_install(adapter, python, script, event="BeforeTool")


def _windsurf_install(adapter, python: str | None, script: str | None = None) -> tuple[dict, int]:
    """Windsurf (user level): flat entries under hooks.pre_mcp_tool_use — the Cursor shape without
    failClosed (Windsurf's deny channel is the hook's exit code, not a permission field)."""
    settings = _load_settings(adapter.config)
    hooks = settings.setdefault("hooks", {})
    if not isinstance(hooks, dict):
        raise GuardError(f'{adapter.config}: "hooks" is not an object — refusing to overwrite it.')
    existing = hooks.get("pre_mcp_tool_use")
    kept = [h for h in existing if not (isinstance(h, dict) and _is_ours(h))] \
        if isinstance(existing, list) else []
    kept.append(_entry_for(adapter, python, nested=False, script=script))
    hooks["pre_mcp_tool_use"] = kept
    return settings, len(kept) - 1


_WRITERS = {"cursor": _cursor_install, "claude": _nested_install, "codex": _nested_install,
            "gemini": _gemini_install, "windsurf": _windsurf_install}

# ------------------------------------------------------------------ Kimi CLI: the TOML config #
# Kimi's hooks live as [[hooks]] tables inside its MAIN config (~/.kimi/config.toml) — the first
# hook config that is not JSON, and one whose file also holds unrelated user settings. There is no
# stdlib TOML *writer*, and a parse-and-re-emit would rewrite the user's formatting and comments —
# for a file we do not own, that is unacceptable. So the writer is textual: our entries live in one
# fenced, marker-delimited block appended to the file; install replaces/attaches exactly that
# block, uninstall removes exactly that block, and everything outside it is preserved BYTE FOR
# BYTE. Both operations validate the result parses (tomllib) before writing.

_KIMI_BEGIN = f"# >>> {MARKER} >>>"
_KIMI_END = f"# <<< {MARKER} <<<"


def _kimi_block(adapter, python: str | None, script: str | None = None) -> str:
    cmd = build_command(adapter.fmt, python or sys.executable, script or str(hook_script_path()),
                        install_mode())
    assert "'" not in cmd, "TOML literal string cannot carry a single quote"
    return (f"{_KIMI_BEGIN}\n"
            f"# Installed by mcpgawk guard; edits inside these markers are overwritten.\n"
            f"# Blocks a tool call that deviates from your approved baseline (exit 2).\n"
            f"[[hooks]]\n"
            f'event = "PreToolUse"\n'
            f'matcher = "{MCP_MATCHER}"\n'
            f"command = '{cmd}'\n"
            f"timeout = {HOOK_TIMEOUT_S}\n"
            f"{_KIMI_END}\n")


def _kimi_strip(text: str) -> str:
    """Remove our fenced block and NOTHING else — the newline before the fence belongs to the
    user's own last line and must survive, or uninstall would not be byte-identical."""
    return re.sub(rf"{re.escape(_KIMI_BEGIN)}.*?{re.escape(_KIMI_END)}\n?", "", text,
                  flags=re.DOTALL)


def _kimi_read(path: Path) -> str:
    try:
        text = path.read_text(encoding="utf-8") if path.is_file() else ""
    except OSError as exc:
        raise GuardError(f"{path} is not readable: {exc}") from exc
    try:
        tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise GuardError(f"{path} is not readable TOML — refusing to touch it: {exc}") from exc
    return text


def _kimi_write_text(path: Path, text: str) -> None:
    try:
        tomllib.loads(text)                          # never install a config that breaks the agent
    except tomllib.TOMLDecodeError as exc:  # pragma: no cover — our own block is static
        raise GuardError(f"internal error: generated TOML does not parse: {exc}") from exc
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".mcpgawk-", suffix=".toml")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def _kimi_install(adapter, python: str | None, script: str | None = None) -> str:
    already = is_installed_for(adapter)
    text = _kimi_read(adapter.config)
    kept = _kimi_strip(text)
    joint = "" if (not kept or kept.endswith("\n")) else "\n"
    _backup(adapter.config)
    _kimi_write_text(adapter.config, kept + joint + _kimi_block(adapter, python, script))
    return f"  {adapter.label}: {'updated' if already else 'installed'} → {adapter.config}"


def _kimi_uninstall(adapter) -> str:
    if not adapter.config.is_file():
        return f"  {adapter.label}: nothing installed"
    text = _kimi_read(adapter.config)
    stripped = _kimi_strip(text)
    if stripped == text:
        return f"  {adapter.label}: nothing installed"
    _backup(adapter.config)
    _kimi_write_text(adapter.config, stripped)
    return f"  {adapter.label}: removed → {adapter.config}"


def is_installed_for(adapter) -> bool:
    if adapter.fmt == "kimi":
        try:
            return adapter.config.is_file() and MARKER in adapter.config.read_text(encoding="utf-8")
        except OSError:
            return False
    try:
        settings = _load_settings(adapter.config)
    except GuardError:
        return False
    return MARKER in json.dumps(settings)


def configured_commands(adapter) -> list[str]:
    """OUR hook command strings as they are actually written in THIS agent's config.

    The command string is the only thing the agent will ever run. Anything derived from our own
    package layout answers a different question — where we happen to be installed today — and
    answers it `True` for a hook that cannot start.
    """
    try:
        if adapter.fmt == "kimi":
            if not adapter.config.is_file():
                return []
            return [c for c in re.findall(r"command\s*=\s*'([^']*)'",
                                          _kimi_read(adapter.config)) if MARKER in c]
        return _our_commands(_load_settings(adapter.config))
    except (GuardError, OSError):
        return []


def managed_hook_covers_claude() -> bool:
    """True when Claude Code's managed settings carry OUR hook and every such entry can run
    (`mcpgawk org managed-files`, plan S6). Never raises: unreadable is not cover."""
    try:
        from . import managed_policy
        managed = managed_policy.our_hook_commands()
    except Exception:                              # noqa: BLE001
        return False
    return bool(managed) and all(_runs_here(c) for c in managed)


#: What an install says when the organisation's hook already covers Claude Code.
#: FOUNDER "go" 7 Dec 2026 (0.1.98 changelog and its new words).
MANAGED_COVERS = ("Claude Code: your organisation's managed settings already run mcpgawk's guard "
                  "hook, so no user-level hook was added")


def managed_hook_covers_codex() -> bool:
    """True when Codex's system requirements.toml carries OUR hook with `[features].hooks = true`
    and every such entry can run (`mcpgawk org managed-files --agent codex`, plan S6). Never
    raises: unreadable is not cover."""
    try:
        from . import managed_policy
        managed = managed_policy.codex_our_hook_commands()
    except Exception:                              # noqa: BLE001
        return False
    return bool(managed) and all(_runs_here(c) for c in managed)


def managed_hook_covers(fmt: str) -> bool:
    """The organisation's managed hook covers this agent format (Claude Code and Codex only)."""
    if fmt == "claude":
        return managed_hook_covers_claude()
    if fmt == "codex":
        return managed_hook_covers_codex()
    return False


#: A machine-wide (managed) hook of ours is configured for this agent and THIS account cannot run
#: it: the agent runs it, it fails, and fail-closed turns that into a deny. Every matched call is
#: BLOCKED, whatever the user's own hook says. Measured 2026-12-10 (a Mac mini's second account).
#: Not "ok" (nothing is checked), not "broken" (calls are not going through unchecked), not
#: "absent" (a hook is there and acting on every call).
BLOCKED = "blocked"
#: Said wherever BLOCKED is (status, the scan's nudge, an install). PROPOSED by Claude, NOT founder
#: decisions (2026-12-10).
BLOCKED_HOOK_WORDS = ("a machine-wide guard hook is here that this account cannot run, so every "
                      "MCP call is BLOCKED")
BLOCKED_HOOK_FIX = ("Ask whoever manages this machine to install mcpgawk where every account can "
                    "run it, then place the file again (mcpgawk org managed-files --print says how)")


#: The fail-closed exit code in a command we write: `--format FMT 2 "message"` (build_argv).
_CLOSED_ARGV = re.compile(r' --format \S+ 2 "')


def managed_hook_unrunnable(fmt: str) -> tuple[str, str] | None:
    """(where the managed entry sits, why this account cannot run it) for the first of OUR managed
    hook entries for this agent format that this account cannot run; None when every one runs or
    there is none. Never raises. An entry whose command mcpgawk does not write is not judged."""
    from . import hook_access
    try:
        from . import managed_policy
        if fmt == "claude":
            found = [(w, cmds) for w, cmds in managed_policy._our_hooks_by_source() if cmds]
        elif fmt == "codex":
            found = [(w, cmds) for w, cmds, pinned in managed_policy._codex_hooks_by_source()
                     if cmds and pinned]
        else:
            return None
        for where, cmds in found:
            for c in cmds:
                m = _HOOK_CMD.match(c)
                # Only a fail-closed entry (exit code 2 in its argv) turns "cannot run" into a
                # deny; one written for a personal machine lets the call through unchecked.
                if m is None or not _CLOSED_ARGV.search(c):
                    continue
                why = (hook_access.this_account_problem(m.group(1), executable=True)
                       or hook_access.this_account_problem(m.group(2), executable=False))
                if why:
                    return where, why
    except Exception:                              # noqa: BLE001 - cannot tell is not blocked
        return None
    return None


#: What an install says when the organisation's hook already covers Codex.
#: FOUNDER "go" 7 Dec 2026 (0.1.99).
MANAGED_COVERS_CODEX = ("Codex: your organisation's requirements.toml already runs mcpgawk's guard "
                        "hook, so no user-level hook was added")


#: A hook that RUNS and is exactly what `guard install` writes for a personal machine, on an
#: organisation machine: it checks calls, but fails open (plane run 8 Dec 2026). FOUNDER 8 Dec 2026:
#: told apart from "broken" (cannot run) and "absent"; mcpgawk sets it up for the organisation
#: itself (set_up_for_organisation). The status JSON and the support report keep their three
#: values and say "broken" for it; the panel's API `hook_health` carries "stale" as it is.
STALE = "stale"


def _set_up_for_personal(adapter) -> bool:
    """Every one of our entries in this agent's config is exactly what `guard install` writes for a
    personal machine (form as written, launcher, exit code, knob)."""
    try:
        if adapter.fmt == "kimi":
            if not adapter.config.is_file():
                return False
            cfg: Any = [{"command": c} for c in configured_commands(adapter)]
        else:
            cfg = _load_settings(adapter.config)
        return bool(_our_entries(cfg)) and stale_reason(cfg, adapter.fmt, mode="personal") is None
    except Exception:                              # noqa: BLE001 - never invent a state
        return False


def hook_health_for(adapter) -> str:
    """`"absent"`, `"broken"`, `"stale"` or `"ok"` for ONE agent — the single definition of "am I
    protected?". `"stale"` (STALE) is narrow: it runs, it is set up for a personal machine, and
    this is an organisation machine. Every other way of not matching the mode stays `"broken"`.

    Three states, never two. Collapsing `broken` into either neighbour is the defect this exists to
    prevent: reported as `ok`, a hook whose interpreter died with a throwaway venv passes every MCP
    call through unchecked while the UI says every call is checked; reported as `absent`, a real
    installation the user deliberately made looks like something they never did.

    `broken` is reachable in ordinary use — `uv tool install --force`, moving the venv, deleting the
    script — so it is not an attacker-only branch.
    """
    # Claude Code also runs OUR hook from its managed settings (`mcpgawk org managed-files`, plan
    # S6, FOUNDER 7 Dec 2026): a user's settings cannot turn that one off, so a runnable managed
    # entry covers this agent whatever the user-level file says.
    # Codex likewise from its system requirements.toml with hooks pinned on (managed hooks "can't
    # be disabled from the user hook browser", learn.chatgpt.com/docs/hooks, read 7 Dec 2026).
    if managed_hook_covers(adapter.fmt):
        return "ok"
    # ...and a managed entry this account cannot run blocks every call, whatever is below.
    if managed_hook_unrunnable(adapter.fmt):
        return BLOCKED
    cmds = configured_commands(adapter)
    if not cmds:
        return "absent"
    if not all(_still_runs(c) for c in cmds):
        return "broken"
    # Runs, but not as this machine's mode needs (W1 class C): a personal-mode knob on a machine
    # locked since, or a hook written before `-E`. Broken until `mcpgawk guard install` rewrites it,
    # except the one case the founder's words describe (STALE): it runs and checks, and fails open.
    if stale_problem_for(adapter):
        if (install_mode() == "organisation" and hook_problem_for(adapter) is None
                and _set_up_for_personal(adapter)):
            return STALE
        return "broken"
    # Configured and runnable is still not running if the organisation's managed settings tell the
    # agent to ignore it (2026-11-21). Reported as "broken": installed, checks nothing.
    return "broken" if hook_problem_for(adapter) else "ok"


def _short_timeouts(adapter) -> list:
    """OUR hook entries' `timeout` values that are shorter than HOOK_TIMEOUT_S in the agent's unit."""
    want = hook_timeout_value(adapter)
    try:
        data = _load_settings(adapter.config)
    except Exception:                              # noqa: BLE001 - never invent a problem
        return []
    found: list = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            cmd = node.get("command")
            if isinstance(cmd, str) and MARKER in cmd:
                t = node.get("timeout")
                if isinstance(t, (int, float)) and t < want:
                    found.append(t)
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)
    walk(data)
    return found


def stale_problem_for(adapter, *, strict: bool = False) -> str | None:
    """Why this agent's hook, which still runs, is not what this machine's mode needs; or None.
    `strict` (the installers): the pre-2026-12-10 tail counts too (`stale_reason`'s legacy_ok)."""
    try:
        if adapter.fmt == "kimi":
            if not adapter.config.is_file():
                return None
            cfg: Any = [{"command": c} for c in configured_commands(adapter)]
        else:
            cfg = _load_settings(adapter.config)
        why = stale_reason(cfg, adapter.fmt, legacy_ok=not strict)
    except Exception:                              # noqa: BLE001 - never invent a problem
        return None
    return (f"{adapter.label}'s guard hook {why}. `mcpgawk guard install` rewrites it."
            if why else None)


def hook_problem_for(adapter) -> str | None:
    """Why this agent's configured hook does not run although it could, or None: Claude Code's
    managed settings (managed_policy), or a timeout in the wrong unit (Gemini, 2026-11-23)."""
    if getattr(adapter, "fmt", "") in _TIMEOUT_IN_MS and _short_timeouts(adapter):
        return (f"{adapter.label} reads the hook timeout in milliseconds, and this hook's is "
                f"{_short_timeouts(adapter)[0]}: the agent stops it before it can check anything, "
                "so every MCP call goes through unchecked. `mcpgawk guard install` repairs it.")
    if getattr(adapter, "fmt", "") != "claude":
        return None
    try:
        from . import managed_policy
        return (managed_policy.user_hook_blocked()
                or managed_policy._non_managed_disable(Path(adapter.config)))
    except Exception:                              # noqa: BLE001 - never invent a problem
        return None


def install_for(adapter, *, python: str | None = None, keep_form: bool = False) -> str:
    """Install into ONE agent. Same guarantees as the Claude Code path: other vendors' hooks are
    preserved, the previous config is backed up, and the write is atomic — a half-written agent
    config leaves the user unable to start anything."""
    # Same keep rule as `install`: a working hook is never re-pointed by the incidental
    # environment of whoever ran the scan; only a deliberate `python=` moves it, and a hook
    # whose interpreter or script has vanished is still healed.
    script: str | None = None
    # MEASURED 2026-12-07: a user-level hook beside the organisation's managed one made Claude Code
    # run the guard twice per call. Where the managed hook covers Claude Code, none is added (one
    # already there is left as it is: the hook logs a call once either way).
    if adapter.fmt == "claude" and not is_installed_for(adapter) and managed_hook_covers_claude():
        return f"  {MANAGED_COVERS}"
    # Codex the same: it "combines matching hooks across sources. If two files register the same
    # command for an event, Codex can run it twice" (learn.chatgpt.com/docs/hooks, read 7 Dec 2026).
    if adapter.fmt == "codex" and not is_installed_for(adapter) and managed_hook_covers_codex():
        return f"  {MANAGED_COVERS_CODEX}"
    # A managed entry this account cannot run blocks every call whatever is added here, and once
    # the administrator fixes it a user-level hook beside it would run the guard twice (above).
    if not is_installed_for(adapter) and managed_hook_unrunnable(adapter.fmt):
        return f"  {adapter.label}: {BLOCKED_HOOK_WORDS}. {BLOCKED_HOOK_FIX}."
    if is_installed_for(adapter) and python is None:
        if adapter.fmt == "kimi":
            cmds = [c for c in re.findall(r"command\s*=\s*'([^']*)'",
                                          _kimi_read(adapter.config)) if MARKER in c]
        else:
            cmds = _our_commands(_load_settings(adapter.config))
        if cmds and all(_still_runs(c) for c in cmds) and not _short_timeouts(adapter):
            if not stale_problem_for(adapter, strict=True):
                return (f"  {adapter.label}: already protected — hook left where it is "
                        f"({adapter.config})")
            # Runs, but its launcher or knob is not this mode's: rewrite it IN PLACE, each entry
            # keeping its own interpreter and script (Kimi's fenced block holds exactly one).
            if adapter.fmt != "kimi":
                settings = _load_settings(adapter.config)
                _rewrite_in_place(settings, adapter.fmt, hook_timeout_value(adapter),
                                  keep_form=keep_form)
                _backup(adapter.config)
                _atomic_write(adapter.config, settings)
                return f"  {adapter.label}: updated in place → {adapter.config}"
            python, script = _where_it_points(cmds[:1])
    if adapter.fmt == "kimi":
        return _kimi_install(adapter, python, script)
    already = is_installed_for(adapter)
    settings, preserved = _WRITERS[adapter.fmt](adapter, python, script)
    backup = _backup(adapter.config)
    adapter.config.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write(adapter.config, settings)
    note = f"  {adapter.label}: {'updated' if already else 'installed'} → {adapter.config}"
    if preserved:
        note += f" ({preserved} other hook(s) left untouched)"
    if backup:
        note += f"\n      previous config backed up to {backup}"
    return note


def uninstall_for(adapter) -> str:
    """Remove ONLY our entries from one agent."""
    if adapter.fmt == "kimi":
        return _kimi_uninstall(adapter)
    if not adapter.config.is_file():
        return f"  {adapter.label}: nothing installed"
    settings = _load_settings(adapter.config)
    hooks = settings.get("hooks")
    if not isinstance(hooks, dict):
        return f"  {adapter.label}: nothing installed"
    removed = 0
    for event, groups in list(hooks.items()):
        if not isinstance(groups, list):
            continue
        out = []
        for item in groups:
            if isinstance(item, dict) and _is_ours(item):
                removed += 1
                continue
            if isinstance(item, dict) and isinstance(item.get("hooks"), list):
                inner = [h for h in item["hooks"] if not (isinstance(h, dict) and _is_ours(h))]
                removed += len(item["hooks"]) - len(inner)
                if inner:
                    out.append({**item, "hooks": inner})
                continue
            out.append(item)
        # An event list WE emptied goes, and a `hooks` table left empty goes with it: install added
        # them, so a clean uninstall takes them away (W35: the laptop kept "PreToolUse": []). A list
        # that held nothing of ours is left exactly as the person had it.
        if out or len(out) == len(groups):
            hooks[event] = out
        else:
            hooks.pop(event)
    if not removed:
        return f"  {adapter.label}: nothing installed"
    if not hooks:
        settings.pop("hooks", None)
    _backup(adapter.config)
    _atomic_write(adapter.config, settings)
    return f"  {adapter.label}: removed → {adapter.config}"


def set_up_for_organisation() -> list:
    """On an ORGANISATION machine, rewrite mcpgawk's OWN hook entries that still run but were
    written for another mode, through `install_for`'s in-place branch (the one `mcpgawk guard
    install` takes): only our entries, each keeping its interpreter, script and form; never where
    no hook of ours is, never on any other machine. Returns the adapters rewritten; [] when nothing
    needed it (idempotent). FOUNDER 8 Dec 2026 (plane run). Never raises."""
    if install_mode() != "organisation":
        return []
    done: list = []
    try:
        from . import agents as _agents
        adapters = list(_agents.ADAPTERS.values())
    except Exception:                              # noqa: BLE001
        return done
    for adapter in adapters:
        try:
            if not is_installed_for(adapter):
                continue
            cmds = configured_commands(adapter)
            # Exactly the in-place branch: anything else is a full install, which would re-point
            # the hook at whichever Python runs this check.
            if not cmds or not all(_still_runs(c) for c in cmds) or _short_timeouts(adapter):
                continue
            if not stale_problem_for(adapter):
                continue
            install_for(adapter, keep_form=True)
            if stale_problem_for(adapter):
                continue
            done.append(adapter)
            try:
                # A person protected it: the record follows the rewritten command (as guard install).
                from . import hook_watch
                rec = hook_watch._load()["agents"].get(adapter.key)
                if isinstance(rec, dict) and rec.get("state") == "protected":
                    hook_watch.record_protected(adapter)
            except Exception:                      # noqa: BLE001 - the rewrite itself succeeded
                pass
        except Exception:                          # noqa: BLE001 - one agent must not stop the rest
            continue
    return done
