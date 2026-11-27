"""One command line, split and joined by the rules of the system it runs on (W3, Windows class 2).

`shlex.split` is POSIX shell syntax: on Windows it eats the backslashes of every path
(`C:\\Users\\me\\server.exe` → `C:Usersmeserver.exe`), so `--stdio` commands, install-written
gateway commands and receipts all launched nothing (83 Windows CI failures, run 45374673786).

* POSIX: `shlex.split` / `shlex.join`, unchanged.
* Windows: the Microsoft C runtime's rules (what CommandLineToArgvW and every Python child parse):
  backslashes are literal unless they precede a double quote; `2n` backslashes + `"` = n backslashes
  and a quote that opens or closes; `2n+1` + `"` = n backslashes and a literal quote; `""` inside a
  quoted run is a literal quote. Joined with `subprocess.list2cmdline`, its exact inverse.

`split(join(argv)) == argv` on each system; tests/test_one_command_line_rule.py pins both rule sets on
every OS.
"""
from __future__ import annotations

import shlex
import subprocess
import sys


def _windows() -> bool:
    return sys.platform == "win32"


def split(command: str) -> list[str]:
    """argv from one command line. Raises ValueError for an unclosed quote (POSIX only: the Windows
    rules close a quoted run at the end of the line, as the C runtime does)."""
    return win_split(command) if _windows() else shlex.split(command)


def join(argv: "list[str]") -> str:
    """One command line that `split` turns back into exactly `argv`."""
    return win_join(argv) if _windows() else shlex.join(argv)


def quote(arg: str) -> str:
    """One argument, quoted for this system's command line."""
    return win_join([arg]) if _windows() else shlex.quote(arg)


def win_join(argv: "list[str]") -> str:
    return subprocess.list2cmdline([str(a) for a in argv])


def win_split(s: str) -> list[str]:
    args: list[str] = []
    i, n = 0, len(s)
    while i < n:
        while i < n and s[i] in " \t":
            i += 1
        if i >= n:
            break
        cur: list[str] = []
        quoted = False
        while i < n:
            c = s[i]
            if c == "\\":
                j = i
                while j < n and s[j] == "\\":
                    j += 1
                count = j - i
                if j < n and s[j] == '"':
                    cur.append("\\" * (count // 2))
                    if count % 2:
                        cur.append('"')
                        i = j + 1
                    else:
                        i = j                       # the quote is handled on the next pass
                else:
                    cur.append("\\" * count)
                    i = j
                continue
            if c == '"':
                if quoted and i + 1 < n and s[i + 1] == '"':
                    cur.append('"')                 # "" inside quotes: a literal quote
                    i += 2
                    continue
                quoted = not quoted
                i += 1
                continue
            if c in " \t" and not quoted:
                break
            cur.append(c)
            i += 1
        args.append("".join(cur))
    return args
