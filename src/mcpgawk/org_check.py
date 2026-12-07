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
"hook in a real session" check in `mcpgawk org status` (org_ticks) shows that.

Exits, from the CLI's table: 0 the file is there and the hook blocked; 1 the hook ran but did not
block, or did not answer in time; 3 no file, or its hook cannot run.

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
    if not guard._still_runs(cmds[0]):
        return where, cmds[0], "the Python or hook script it names is gone, so the hook cannot run"
    return where, cmds[0], None


def _event(fmt: str, server: str, call_id: str) -> dict[str, Any]:
    return {"session_id": call_id, "tool_use_id": call_id, "hook_event_name": "PreToolUse",
            "cwd": os.getcwd(), "tool_name": f"mcp__{server}__probe", "tool_input": {}}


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
                            stderr=subprocess.PIPE, text=True, encoding="utf-8",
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


def check(agent: str = "claude-code", say=print) -> int:
    from . import guard, guard_hook
    name, fmt = NAMES[agent]
    say(f"mcpgawk org managed-files --check ({name})")
    where, command, why = _placed(agent)
    if where is None:
        say(f"  ✗ no managed file for {name} carries mcpgawk's guard hook.")
        say("    Fix: an administrator places it: mcpgawk org managed-files --print"
            + (" --agent codex" if agent == "codex" else ""))
        return 3
    say(f"  file: {where}")
    if why:
        say(f"  ✗ {why}.")
        return 3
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
