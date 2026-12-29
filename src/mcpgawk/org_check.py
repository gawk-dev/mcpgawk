"""`mcpgawk org managed-files --check`: run the hook command the PLACED managed file carries, once,
and say whether it blocked.

FOUNDER 2026-12-07 chose "1 and 2" from docs/research-codetelemetry-rollout-inspiration-2026-12-07.md
(item 1, "write, then prove"), then option A for how the check stays out of the call log.
FOUNDER "yes" 7 Dec 2026: every printed word below.

How it stays out of the call log (option A). The placed command runs Python with -E, so the hook
ignores every MCPGAWK_* variable and takes its store from the OS account (guard_hook._not_steered):
no scratch folder can be given to it. Instead the check makes up a call id, creates that call's
claim file in the folder the installed hook claims calls in (guard_hook.installed_claim_dir), and
only then runs the command. The hook decides and answers as for any call, finds the call already
claimed, and writes no row (guard_hook._first_for_this_call). The claim file stays; the hook's own
sweep removes claims after an hour (guard_hook.CLAIM_KEEP_S).

What it proves: the command in the file runs and blocks a call to a server nobody can have
approved (its name holds a fresh random part). It does NOT prove the agent loaded the file: the
"hook in a real session" check in `mcpgawk org status` (org_ticks) shows that. For Claude Code the
file may not be loaded at all: a higher-ranked managed source makes it ignore managed files
(org_managed's docstring). `--check` says so each time, and says when a device-management policy
for Claude Code is on this machine (`higher_source_lines`).

Exits, from the CLI's table: 0 the file is there and the hook blocked; 1 the hook ran but did not
block, or did not answer in time; 3 no file, or its hook cannot run (in this account, or, since
2026-12-10, in any other account on this machine).

Stated limit: the command is run by /bin/sh as written (shell form). An exec-form entry (Claude Code
on Windows) is run as its joined text.
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import time
import uuid
from typing import Any

from .managed_policy import WINDOWS_POLICY_SUBKEY

#: The agent stops waiting for the hook after the entry's own timeout (guard.HOOK_TIMEOUT_S).
TIMEOUT_S: float | None = None

NAMES = {"claude-code": ("Claude Code", "claude"), "codex": ("Codex", "codex")}


def _placed(agent: str) -> tuple[str | None, str | None, str | None]:
    """(where, command, why it cannot be run) for the first placed file carrying OUR hook."""
    from . import guard, managed_policy
    try:
        if agent == "codex":
            found = [(w, c, p) for w, c, p in managed_policy._codex_hooks_by_source() if c]
        else:
            found = [(w, c, True) for w, c in managed_policy._our_hooks_by_source() if c]
    except Exception:                              # noqa: BLE001 - unreadable is not placed
        found = []
    if not found:
        return None, None, None
    where, cmds, pinned = found[0]
    if not pinned:
        return where, cmds[0], ("it does not set hooks = true in [features], so a user who turned "
                                "hooks off runs none")
    m = guard._HOOK_CMD.match(cmds[0])
    here = None
    if m is not None:
        from . import hook_access
        here = (hook_access.this_account_problem(m.group(1), executable=True)
                or hook_access.this_account_problem(m.group(2), executable=False))
    if here and not here.endswith(" is missing"):
        return where, cmds[0], f"this account cannot run the hook it names: {here}"
    if not guard._still_runs(cmds[0]) or here:
        return where, cmds[0], "the Python or hook script it names is gone, so the hook cannot run"
    # Every account, not only this one (2026-12-10): the file is machine-wide.
    from . import org_managed
    if m is not None and (why := org_managed.every_account_problem(m.group(1), m.group(2))):
        from . import hook_access
        if hook_access.by_place(why):
            # Approved 29 Dec 2026 (the founder's "yes"). Windows: a rule about where the
            # file is, so nothing here is said as measured.
            return where, cmds[0], ("another account on this machine normally cannot run the hook "
                                    f"it names: {why}. {hook_access.BY_PLACE} In an account that "
                                    "cannot open it, every MCP call is blocked")
        return where, cmds[0], ("another account on this machine cannot run the hook it names: "
                                f"{why}. In that account every MCP call is blocked")
    return where, cmds[0], None


def _cwd() -> str:
    """The folder the check runs from, or the home folder when this account cannot open it
    (`sudo -u other mcpgawk org managed-files --check` from a private home): the probe call needs a
    cwd, not this one."""
    try:
        return os.getcwd()
    except OSError:
        return os.path.expanduser("~")


def _event(fmt: str, server: str, call_id: str) -> dict[str, Any]:
    return {"session_id": call_id, "tool_use_id": call_id, "hook_event_name": "PreToolUse",
            "cwd": _cwd(), "tool_name": f"mcp__{server}__probe", "tool_input": {}}


def _blocked(stdout: str) -> bool:
    """The deny the guard writes for Claude Code and Codex (guard_hook._inline_deny). The exit code
    alone is not enough: `|| exit 2` also fires when the interpreter is missing."""
    try:
        doc = json.loads(stdout)
    except ValueError:
        return False
    out = doc.get("hookSpecificOutput") if isinstance(doc, dict) else None
    return isinstance(out, dict) and out.get("permissionDecision") == "deny"


def _run(command: str, stdin: str, timeout: float) -> tuple[int | None, str, str]:
    """(exit code or None when it did not answer in time, stdout, stderr). Its own process group,
    so a hook that hangs is ended with everything it started."""
    proc = subprocess.Popen(command, shell=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace",
                            start_new_session=(os.name != "nt"))
    try:
        out, err = proc.communicate(stdin, timeout=timeout)
        return proc.returncode, out, err
    except subprocess.TimeoutExpired:
        try:
            if os.name != "nt":
                os.killpg(proc.pid, signal.SIGKILL)
            else:
                proc.kill()
        except OSError:
            pass
        proc.communicate()
        return None, "", ""


#: Plane phase 2, item F (I3, decision D11). Wording by Claude, approved 25 Dec 2026 (the founder's "yes", plan D31): the spec gives the
#: behaviour and no string. Said, never a failure: every install made without an installer
#: package is the developer's own to change, and the check must keep working there.
HOOK_WRITABLE = ("  ! this account can change the hook this file names: {why}. A program running as "
                 "this account could replace the hook. Install mcpgawk where only an administrator "
                 "can write, then print the file from that install.")
HOOK_NOT_WRITABLE = ("  ✓ this account cannot change the Python or the hook script this file names, "
                     "or any folder above them.")


def writable_lines(command: str) -> list[str]:
    """What `--check` says about whether the account running it can rewrite the hook."""
    from . import guard, hook_access
    m = guard._HOOK_CMD.match(command or "")
    if m is None:
        return []
    why = hook_access.install_writable(m.group(1), m.group(2))
    return [HOOK_WRITABLE.format(why=why) if why else HOOK_NOT_WRITABLE]


# Approved 26 Dec 2026 (the founder's "yes")
#: Which of its keys count as policy settings is not read here, so this does not say the file IS
#: ignored: it says a policy is present and what follows if it carries a policy setting.
HIGHER_SOURCE_PRESENT = ("  ! a device-management policy for Claude Code is present on this "
                         "machine ({what}). If it carries a policy setting, Claude Code ignores "
                         "this file and the hook in it. Check with /status in Claude Code.")
# Approved 26 Dec 2026 (the founder's "yes")
HIGHER_SOURCE_COMBINES = ("  a device-management policy for Claude Code is present on this "
                          "machine ({what}) and is set to combine sources. If it is your "
                          "highest-ranked source, Claude Code 2.1.242 or later reads this file as "
                          "well. Check with /status in Claude Code.")
# Approved 26 Dec 2026 (the founder's "yes")
HIGHER_SOURCE_HAS_HOOK = ("  a device-management policy for Claude Code is present on this "
                          "machine ({what}) and carries mcpgawk's guard hook itself. Check with "
                          "/status in Claude Code.")

# Approved 26 Dec 2026 (the founder's "Yes")
#: Phase 3, item A. Said under the standing sentence each time, because server-managed settings
#: cannot be seen from here; left out only when a policy on this machine already carries the hook.
PRINT_FORMS_POINTER = ("  To deliver the hook through a higher-ranked source instead, print it in "
                       "that source's form: mcpgawk org managed-files --print --form profile (a "
                       "macOS device-management profile), --form registry (the Windows policy "
                       "key) or --form server (server-managed settings).")

#: The device-management policy's place in the Windows registry (managed_policy._windows_registry).
WINDOWS_POLICY_KEY = "HKLM\\" + WINDOWS_POLICY_SUBKEY


def _device_policies() -> list[tuple[str, dict[str, Any]]]:
    """(where, document) for each device-management policy for Claude Code that can be read on this
    machine and carries a key. Read-only. Server-managed settings are not looked for, by choice:
    managed_policy reads a saved copy in the user's home, which is not proof of what the server
    delivers now."""
    import plistlib

    from . import managed_policy
    out: list[tuple[str, dict[str, Any]]] = []
    for p in managed_policy._mdm_plists():
        try:
            doc = plistlib.loads(p.read_bytes())
        except Exception:                          # noqa: BLE001 - absent or unreadable
            continue
        if isinstance(doc, dict) and doc:
            out.append((str(p), doc))
            break
    out += [(WINDOWS_POLICY_KEY, doc) for doc in managed_policy._windows_registry() if doc]
    return out


def higher_source_lines(where: str) -> list[str]:
    """What `--check` says, for Claude Code, about whether the placed FILE is used at all. Nothing
    when our hook was found in a device-management policy or in server-managed settings."""
    from . import org_managed
    if not os.path.isabs(where):
        return []                                  # the hook sits in a higher source, not a file
    lines = [f"  {org_managed.MANAGED_FILE_RANK_WORDS}"]
    try:
        found = _device_policies()
    except Exception:                              # noqa: BLE001 - cannot read is "none seen"
        found = []
    from . import guard
    for what, doc in found[:1]:
        try:
            ours = bool(guard._our_entries(doc.get("hooks") or {}))
        except Exception:                          # noqa: BLE001 - unreadable hooks are not ours
            ours = False
        if ours:
            words = HIGHER_SOURCE_HAS_HOOK
        elif doc.get("managedSourcesBehavior") == "merge":
            # Only the documented value, as written: how Claude Code treats another letter case
            # is not known, so any other value gets the general sentence.
            words = HIGHER_SOURCE_COMBINES
        else:
            words = HIGHER_SOURCE_PRESENT
        lines.append(words.format(what=what))
        if ours:
            return lines                           # already delivered through that source
    lines.append(PRINT_FORMS_POINTER)
    return lines


def check(agent: str = "claude-code", say=print) -> int:
    from . import guard, guard_hook, org_managed
    name, fmt = NAMES[agent]
    say(f"mcpgawk org managed-files --check ({name})")
    where, command, why = _placed(agent)
    if where is None:
        say(f"  ✗ no managed file for {name} carries mcpgawk's guard hook.")
        say("    Fix: an administrator places it: mcpgawk org managed-files --print"
            + (" --agent codex" if agent == "codex" else ""))
        return 3
    say(f"  file: {where}")
    if agent == "claude-code":
        for line in higher_source_lines(where):
            say(line)
    if why:
        say(f"  ✗ {why}.")
        if "account" in why:
            for line in org_managed.fix_lines(agent):
                say(f"    {line}")
        return 3
    for line in writable_lines(command):
        say(line)
    call_id = f"mcpgawk-check-{uuid.uuid4().hex}"
    server = f"mcpgawk-check-{call_id[-12:]}"
    # Claimed first, so the hook writes no row for this call (see the module docstring).
    claims = guard_hook.installed_claim_dir()
    os.makedirs(claims, mode=0o700, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(os.path.join(claims, call_id), flags | getattr(os, "O_BINARY", 0), 0o600)
    os.close(fd)
    timeout = TIMEOUT_S if TIMEOUT_S is not None else float(guard.HOOK_TIMEOUT_S)
    start = time.monotonic()
    code, out, err = _run(command, json.dumps(_event(fmt, server, call_id)), timeout)
    ms = int((time.monotonic() - start) * 1000)
    if code is None:
        say(f"  ✗ the hook did not answer within {timeout:g} s, the time {name} waits for it.")
        return 1
    if not _blocked(out):
        said = (out.strip() or err.strip() or "nothing")[:300]
        say(f"  ✗ the hook ran but did not block a call to {server}, a server nobody can have "
            f"approved (exit {code}, {ms} ms). It answered: {said}")
        return 1
    say(f"  ✓ the hook blocked a call to {server}, a server nobody can have approved, in {ms} ms.")
    say(f"  This proves the command in the file runs and blocks. It does not prove {name} loaded "
        f"the file: `mcpgawk org status` shows \"hook in a real session\" once {name} sends a "
        f"real call.")
    say("  No call-log row was written: the call was claimed before the hook ran.")
    return 0
