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

import os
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


# ── a secret handed over on standard input ────────────────────────────────────────────────────────

#: EF BB BF as a Windows stdin decodes it before Python 3.15 made UTF-8 the default (cp1252).
_BOM_AS_CP1252 = "\u00ef\u00bb\u00bf"


def clean_secret(text: str | None) -> str:
    """A key as piped or typed: surrounding whitespace and CR/LF off, and a leading byte-order mark.

    MEASURED 8 Dec 2026 (the first real plane deployment, Windows PowerShell 5.1): `$tok | mcpgawk
    login --stdin` delivers EF BB BF + key + CR LF, even with $OutputEncoding set to BOM-less UTF-8.
    `str.strip()` keeps U+FEFF, so the key failed the `gawk-beta.` prefix test and was sent to the
    licence server as an unknown key. Every key and passphrase reader goes through this."""
    s = (text or "").strip()
    while True:
        for bom in ("\ufeff", _BOM_AS_CP1252):
            if s.startswith(bom):
                s = s[len(bom):].strip()
                break
        else:
            return s


# ── the console on Windows ───────────────────────────────────────────────────────────────────────
#
# On POSIX a person's answer is read from /dev/tty, the controlling terminal. On Windows that path
# is C:\dev\tty: absent, every `org join` refused; and any account may create C:\dev\tty holding
# "y", so a join would confirm itself with no person there (found 8 Dec 2026). On Windows the
# answer is read from the CONSOLE (msvcrt), never from a path and never from standard input.

#: Longest line read from the console; a key or passphrase is far shorter.
CONSOLE_LINE_MAX = 4096


class NoConsole(OSError):
    """No console a person could type into (Windows). An OSError, as a missing /dev/tty is."""


def windows() -> bool:
    return os.name == "nt"


def _msvcrt():
    import msvcrt                                         # Windows only; ImportError elsewhere
    return msvcrt


def _console_attached() -> bool:
    """This process has a console: CONIN$ (the console's input, a device the system resolves, not a
    file anyone can create) answers GetConsoleMode. NOT a question about stdin: `--stdin` makes
    stdin a pipe on purpose, and the person still answers in the console."""
    try:
        import ctypes
        from ctypes import wintypes
        k = ctypes.windll.kernel32                        # type: ignore[attr-defined]
        k.CreateFileW.restype = wintypes.HANDLE
        k.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                  wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        k.GetConsoleMode.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        k.CloseHandle.argtypes = [wintypes.HANDLE]
        generic_rw, share_rw, open_existing = 0xC0000000, 0x3, 3
        handle = k.CreateFileW("CONIN$", generic_rw, share_rw, None, open_existing, 0, None)
        if not handle or handle == ctypes.c_void_p(-1).value:
            return False
        try:
            mode = wintypes.DWORD()
            return bool(k.GetConsoleMode(handle, ctypes.byref(mode)))
        finally:
            k.CloseHandle(handle)
    except Exception:                                     # noqa: BLE001 - cannot tell is not a person
        return False


class Console:
    """The Windows console, shaped like the terminal `approval_lock._open_tty` hands out: write,
    flush, readline, close, and a context manager. `readline(echo=False)` is the hidden read."""

    def __init__(self, msvcrt) -> None:
        self._m = msvcrt

    def write(self, text: str) -> int:
        for ch in text.replace("\r\n", "\n").replace("\n", "\r\n"):
            self._m.putwch(ch)
        return len(text)

    def flush(self) -> None:
        pass

    def readline(self, echo: bool = True) -> str:
        line: list[str] = []
        while len(line) < CONSOLE_LINE_MAX:
            ch = self._m.getwch()
            if ch in ("", "\uffff"):                      # WEOF: there is no console after all
                raise NoConsole("the console gave no input")
            if ch in ("\r", "\n"):
                break
            if ch == "\x03":
                raise KeyboardInterrupt
            if ch in ("\x00", "\xe0"):                    # an arrow or function key: two codes
                self._m.getwch()
                continue
            if ch == "\b":
                if line:
                    line.pop()
                    if echo:
                        self.write("\b \b")
                continue
            line.append(ch)
            if echo:
                self._m.putwch(ch)
        self.write("\n")
        return "".join(line) + "\n"

    def close(self) -> None:
        pass

    def __enter__(self) -> "Console":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


def open_console() -> Console:
    """The Windows console, or NoConsole. Never a filesystem path, never standard input."""
    try:
        m = _msvcrt()
    except ImportError as exc:
        raise NoConsole("msvcrt is not available") from exc
    if not _console_attached():
        raise NoConsole("this process has no console")
    return Console(m)


def open_tty():
    """The controlling terminal, read+write, or an OSError when there is none. NOT
    `open("/dev/tty", "r+")`: text-mode r+ wraps the file in BufferedRandom, which needs a seekable
    file, and a terminal is not, so on a real terminal it raised "not seekable" (measured
    2026-11-06, and again 8 Dec 2026: `org join` never showed its question). Opened the way
    `getpass` opens it.

    On Windows "/dev/tty" is C:\\dev\\tty, a file any account can create (found 8 Dec 2026), and
    os.O_NOCTTY does not exist: there the terminal is the console, never a path. No console raises
    NoConsole, an OSError, as a missing /dev/tty does."""
    if windows():
        return open_console()
    import io
    fd = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY)
    try:
        raw = io.FileIO(fd, "r+")
    except BaseException:
        os.close(fd)
        raise
    return io.TextIOWrapper(raw, encoding="utf-8", line_buffering=True)


def ask_line(prompt: str, opener=None) -> str:
    """A visible answer typed at the terminal only; an OSError when there is no terminal to answer
    in. A piped answer is not a person, so standard input is never read."""
    with (opener or open_tty)() as tty:
        tty.write(prompt)
        tty.flush()
        return tty.readline().strip()
