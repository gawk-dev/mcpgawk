"""Is standard input a terminal a person can type into? `isatty()` alone cannot say on Windows.

On Windows `isatty()` is true for every character device, and NUL is one. A process started with
`< NUL` (or stdin=DEVNULL), which is how an agent or a script runs a command with nobody there,
therefore read as "a person at a terminal". `mcpgawk approve <server> < NUL` passed the
person-present check and the approval was recorded as a person's (Windows CI run 45597401984,
test_demo; the record said "since you approved it" for an approval no person made).

A real console answers GetConsoleMode on its input handle; NUL, a pipe and a file do not. POSIX
is unchanged: /dev/null is not a tty there.
"""
from __future__ import annotations

import sys


def _is_windows_console(stream: object) -> bool:
    """True when `stream`'s OS handle is a console. A stream with no OS handle (a test's stand-in,
    an embedding host's object) cannot be asked, and its own isatty() answer stands."""
    try:
        fd = stream.fileno()                              # type: ignore[attr-defined]
    except (AttributeError, OSError, ValueError):
        return True
    try:
        import ctypes
        import msvcrt
        handle = msvcrt.get_osfhandle(fd)                 # type: ignore[attr-defined]
        mode = ctypes.c_ulong()
        kernel32 = ctypes.windll.kernel32                 # type: ignore[attr-defined]
        kernel32.GetConsoleMode.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)]
        return bool(kernel32.GetConsoleMode(handle, ctypes.byref(mode)))
    except Exception:                                     # noqa: BLE001 - cannot tell is not a person
        return False


def is_terminal(stream: object) -> bool:
    """`stream.isatty()`, and on Windows also a real console. Never raises."""
    try:
        if stream is None or not stream.isatty():         # type: ignore[attr-defined]
            return False
    except (ValueError, OSError, AttributeError):
        return False
    return _is_windows_console(stream) if sys.platform == "win32" else True


def stdin_is_terminal() -> bool:
    """A person could be typing into this process's standard input."""
    return is_terminal(sys.stdin)
