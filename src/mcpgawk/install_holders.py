"""Which running processes hold this install open (Windows).

W17, Windows laptop 2026-12-15 (MEASURED): `uv tool install --force` failed "Access is denied"
because a Claude Code session open since the day before still ran a `mcpgawk wrap` from the tool's
own folder. uv had already removed half of it: mcpgawk no longer imported, the hook failed closed
and every MCP call was blocked until the wrap was stopped and mcpgawk installed again.

The class is wider than wrap: ANY process started from this install (a wrap under an agent session,
the panel, the organisation plane, a monitor) locks it on Windows. Nothing here stops an upgrade;
it lets the upgrade line name what must be closed first, and lets `mcpgawk login` (which reinstalls
in place) refuse before it removes anything.

Everything is best effort: `holders()` returns None for "cannot tell", never a guess.
"""
from __future__ import annotations

import ntpath
import os
import sys
from collections import Counter
from typing import Callable

#: How an agent's process name is said to a person. Anything else is said as its process name.
AGENT_SAID = {"claude": "Claude Code", "codex": "Codex", "gemini": "Gemini CLI",
              "opencode": "opencode", "goose": "Goose", "aider": "Aider", "kimi": "Kimi",
              "cursor-agent": "Cursor"}

#: Process names (no `.exe`) that could be a copy of mcpgawk when their path cannot be read.
UNREADABLE_COULD_BE_OURS = frozenset({"mcpgawk", "python", "pythonw", "python3"})

#: The key for a holder no agent started (the panel, a plane, a terminal left running).
NO_AGENT = ""


def _exe_path_windows(pid: int) -> str | None:
    """Full path of a process's executable, or None where it cannot be read (gone, or not ours)."""
    import ctypes
    from ctypes import wintypes
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)      # type: ignore[attr-defined]
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        k32.QueryFullProcessImageNameW.argtypes = (wintypes.HANDLE, wintypes.DWORD,
                                                   wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD))
        k32.CloseHandle.argtypes = (wintypes.HANDLE,)
        h = k32.OpenProcess(0x1000, False, pid)                   # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return None
        try:
            size = wintypes.DWORD(32768)
            buf = ctypes.create_unicode_buffer(size.value)
            if not k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                return None
            return buf.value or None
        finally:
            k32.CloseHandle(h)
    except Exception:                                # noqa: BLE001 - cannot read is "cannot tell"
        return None


def _inside(path: str | None, prefix: str) -> bool:
    if not path:
        return False
    p, root = ntpath.normcase(ntpath.normpath(path)), ntpath.normcase(ntpath.normpath(prefix))
    return p.startswith(root.rstrip("\\") + "\\")


def _chain(parent: dict[int, int], start: int) -> list[int]:
    """`start` and its ancestors, nearest first; stops at a loop (Windows reuses process ids)."""
    out: list[int] = []
    pid = start
    while pid > 4 and pid not in out:                # 0 = Idle, 4 = System
        out.append(pid)
        pid = parent.get(pid, 0)
    return out


def holders(table: Callable[[], tuple[dict[int, int], dict[int, str]]] | None = None,
            exe_path: Callable[[int], str | None] | None = None,
            prefix: str | None = None, me: int | None = None) -> Counter | None:
    """Running mcpgawk commands started from this install, other than this one, counted by the
    agent that started each ({agent process name or NO_AGENT: how many}). An empty Counter means
    none was found. None means it could not be told: not Windows, not an install with its own
    folder (a `pip install --user` shares the interpreter's folder with everything else), or the
    process list could not be read.

    A command is counted once, at its outermost process inside the install: on Windows an installed
    `mcpgawk.exe` is a small launcher that starts the real interpreter as its child."""
    if table is None or exe_path is None or prefix is None:
        if sys.platform != "win32" or sys.prefix == sys.base_prefix:
            return None
        from . import history
        table = table or history._windows_process_table
        exe_path = exe_path or _exe_path_windows
        prefix = prefix or sys.prefix
    try:
        parent, name = table()
    except Exception:                                # noqa: BLE001 - cannot read is "cannot tell"
        return None
    # This command is itself, plus the launcher(s) directly above it that live in the install.
    # Not every ancestor: a reused process id can point the chain back at a real holder, and
    # leaving that out would say "nothing is running" when something is.
    me = os.getpid() if me is None else me
    mine = {me}
    for pid in _chain(parent, parent.get(me, 0)):
        if not _inside(exe_path(pid), prefix):
            break
        mine.add(pid)
    inside = set()
    for pid in name:
        if pid in mine:
            continue
        path = exe_path(pid)
        if path is None and name[pid].lower() in UNREADABLE_COULD_BE_OURS:
            # An elevated mcpgawk window, or a plane under another account: it may hold the install
            # and its path cannot be read. "Nothing is running" would be a guess.
            return None
        if _inside(path, prefix):
            inside.add(pid)
    from .history import AGENT_PROCESS_NAMES
    found: Counter = Counter()
    for pid in inside:
        if parent.get(pid, 0) in inside:
            continue                                 # the interpreter under its own launcher
        agent = next((name[a].lower() for a in _chain(parent, parent.get(pid, 0))
                      if name.get(a, "").lower() in AGENT_PROCESS_NAMES), NO_AGENT)
        found[agent] += 1
    return found


#: What a holder no agent started may be. The second names a running plane, for a Platform build
#: only (25 Dec 2026: `mcpgawk plane serve` held the install and the line
#: named only the panel). Which command a copy runs is not read, so the words say what it may be.
OTHER_COPY = "the panel, or a window left running"
# Approved 26 Dec 2026 (the founder's "yes")
OTHER_COPY_PLANE = "the panel, a running `mcpgawk plane serve`, or a window left running"


def said(found: Counter, plane: bool = False) -> str:
    """The holders as a person would name them: "Claude Code (running 2 copies of mcpgawk)",
    "1 other copy of mcpgawk (the panel, or a window left running)"."""
    def copies(n: int) -> str:
        return f"{n} cop{'y' if n == 1 else 'ies'} of mcpgawk"
    parts = [f"{AGENT_SAID.get(agent, agent)} (running {copies(n)})"
             for agent, n in sorted(found.items()) if agent != NO_AGENT]
    other = found.get(NO_AGENT, 0)
    if other:
        n, rest = copies(other).split(" ", 1)
        parts.append(f"{n} {'other ' if parts else ''}{rest} "
                     f"({OTHER_COPY_PLANE if plane else OTHER_COPY})")
    return ", ".join(parts)
