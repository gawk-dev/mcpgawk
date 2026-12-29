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
from typing import Callable, NamedTuple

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


def _command_line_windows(pid: int) -> str | None:
    """The command line a process was started with, or None where it cannot be read.

    One call per process: NtQueryInformationProcess, class 60 (ProcessCommandLineInformation,
    Windows 8.1 and later), on the same limited handle `_exe_path_windows` opens. No other program
    is started. NOT MEASURED: written from the documented call on 28 Dec 2026 and never run on
    Windows. Every failure is None, which the caller reads as "cannot say which command"."""
    import ctypes
    from ctypes import wintypes
    try:
        class _Text(ctypes.Structure):
            _fields_ = [("Length", wintypes.USHORT), ("MaximumLength", wintypes.USHORT),
                        ("Buffer", ctypes.c_void_p)]

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)      # type: ignore[attr-defined]
        ntdll = ctypes.WinDLL("ntdll")                            # type: ignore[attr-defined]
        k32.OpenProcess.restype = wintypes.HANDLE
        k32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        k32.CloseHandle.argtypes = (wintypes.HANDLE,)
        ntdll.NtQueryInformationProcess.restype = ctypes.c_long
        ntdll.NtQueryInformationProcess.argtypes = (wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                                    wintypes.ULONG, ctypes.POINTER(wintypes.ULONG))
        h = k32.OpenProcess(0x1000, False, pid)                   # PROCESS_QUERY_LIMITED_INFORMATION
        if not h:
            return None
        try:
            size = ctypes.sizeof(_Text) + 2 * 32768               # the longest command line there is
            buf = ctypes.create_string_buffer(size)
            used = wintypes.ULONG(0)
            if ntdll.NtQueryInformationProcess(h, 60, buf, size, ctypes.byref(used)) != 0:
                return None
            text = _Text.from_buffer(buf)
            start = ctypes.addressof(buf)
            if not text.Buffer or not start <= text.Buffer <= start + size - text.Length:
                return None                                       # not inside what we handed over
            return ctypes.wstring_at(text.Buffer, text.Length // 2) or None
        finally:
            k32.CloseHandle(h)
    except Exception:                                # noqa: BLE001 - cannot read is "cannot tell"
        return None


#: What stands directly before `plane serve` in the command line of a plane: the installed command,
#: its script under the launcher, or `-m mcpgawk`.
_OUR_COMMAND = frozenset({"mcpgawk", "mcpgawk.exe", "mcpgawk-script.py", "mcpgawk-script.pyw",
                          "__main__.py"})


def is_plane_serve(command_line: str | None) -> bool:
    """Whether a command line is `mcpgawk plane serve ...`. `plane` is the first word after the
    command, so a `--data` folder named "plane serve" does not count."""
    words = [w.strip("\"'") for w in (command_line or "").split()]
    for i in range(1, len(words) - 1):
        if (words[i].lower(), words[i + 1].lower()) == ("plane", "serve") \
                and ntpath.basename(words[i - 1]).lower() in _OUR_COMMAND:
            return True
    return False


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


def _outermost(table, exe_path, prefix, me) -> tuple[list[tuple[int, str]], set[int],
                                                     dict[int, int]] | None:
    """Each running mcpgawk command started from this install, other than this one, as
    (its outermost process id inside the install, the agent that started it or NO_AGENT); every
    process id inside the install; and the parent of each process. None: it could not be told."""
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
    out: list[tuple[int, str]] = []
    for pid in sorted(inside):
        if parent.get(pid, 0) in inside:
            continue                                 # the interpreter under its own launcher
        agent = next((name[a].lower() for a in _chain(parent, parent.get(pid, 0))
                      if name.get(a, "").lower() in AGENT_PROCESS_NAMES), NO_AGENT)
        out.append((pid, agent))
    return out, inside, parent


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
    seen = _outermost(table, exe_path, prefix, me)
    if seen is None:
        return None
    return Counter(agent for _pid, agent in seen[0])


class Named(NamedTuple):
    """The holders, with each running `mcpgawk plane serve` told apart from the other copies."""
    found: Counter              #: every copy NOT known to be `plane serve`, as holders() counts
    serving: tuple[int, ...]    #: the process id of each copy known to be `mcpgawk plane serve`


def holders_named(table: Callable[[], tuple[dict[int, int], dict[int, str]]] | None = None,
                  exe_path: Callable[[int], str | None] | None = None,
                  prefix: str | None = None, me: int | None = None,
                  command_line: Callable[[int], str | None] | None = None) -> Named | None:
    """holders(), and which of them is a running `mcpgawk plane serve` (28 Dec 2026: the plane's
    host read "1 copy of mcpgawk (the panel, a running `mcpgawk plane serve`, or a window left
    running)" for the one copy that was the plane).

    Only each copy's own process and the processes it started have their command line read, and
    only on Windows: everywhere else the answer is None before any is asked for. The command line
    is never printed (it holds the `--data` folder), only read for the two words. A copy that is
    not recognised stays in `found`, whether its command line could not be read or was read and
    did not match: a plane started some other way must never be said to be something else."""
    seen = _outermost(table, exe_path, prefix, me)
    if seen is None:
        return None
    copies, _inside_install, parent = seen
    command_line = command_line or _command_line_windows

    def read(pid: int) -> str | None:
        try:
            return command_line(pid)
        except Exception:                            # noqa: BLE001 - cannot read is "cannot tell"
            return None

    found: Counter = Counter()
    serving: list[int] = []
    for pid, agent in copies:
        # The launcher's own line, then the interpreter's under it. That child is often the base
        # interpreter, which lives outside the install, so it is found by its parent alone.
        lines = [read(p) for p in [pid] + sorted(c for c, above in parent.items()
                                                 if above == pid and c != pid)]
        if any(is_plane_serve(line) for line in lines):
            serving.append(pid)
            continue
        found[agent] += 1
    return Named(found, tuple(serving))


#: What a holder no agent started may be. The second names a running plane, for a Platform build
#: only (25 Dec 2026: `mcpgawk plane serve` held the install and the line
#: named only the panel). holders() does not read which command a copy runs, so these words say what it
#: may be; holders_named() reads it where it can (28 Dec 2026).
OTHER_COPY = "the panel, or a window left running"
# Approved 26 Dec 2026 (the founder's "yes")
OTHER_COPY_PLANE = "the panel, a running `mcpgawk plane serve`, or a window left running"
# Approved 29 Dec 2026 (the founder's "yes")
#: A copy whose command line reads `mcpgawk plane serve`, named with its process id.
SERVING_ONE = "a running `mcpgawk plane serve` (process {pid})"
# Approved 29 Dec 2026 (the founder's "yes")
SERVING_MANY = "{n} running `mcpgawk plane serve` (processes {pids})"


def said(found: Counter, plane: bool = False, serving: tuple[int, ...] = ()) -> str:
    """The holders as a person would name them: "Claude Code (running 2 copies of mcpgawk)",
    "1 other copy of mcpgawk (the panel, or a window left running)".

    `serving` comes from holders_named (a Platform build only). A running plane is then named by
    itself with its process id. The other copies no agent started keep the words that include a
    plane: one that was not recognised may still be one."""
    def copies(n: int) -> str:
        return f"{n} cop{'y' if n == 1 else 'ies'} of mcpgawk"
    parts = [f"{AGENT_SAID.get(agent, agent)} (running {copies(n)})"
             for agent, n in sorted(found.items()) if agent != NO_AGENT and n]
    if serving:
        ids = [str(pid) for pid in serving]
        parts.append(SERVING_ONE.format(pid=ids[0]) if len(ids) == 1 else
                     SERVING_MANY.format(n=len(ids),
                                         pids=", ".join(ids[:-1]) + " and " + ids[-1]))
    other = found.get(NO_AGENT, 0)
    if other:
        n, rest = copies(other).split(" ", 1)
        parts.append(f"{n} {'other ' if parts else ''}{rest} "
                     f"({OTHER_COPY_PLANE if plane else OTHER_COPY})")
    return ", ".join(parts)
