"""A process whose standard input is the null device has nobody typing into it, on any platform.

On Windows `isatty()` is true for NUL. `mcpgawk approve <server> < NUL` therefore passed the
person-present check and was recorded as a person's approval (Windows CI run 45597401984: the
demo's hook said "since you approved it" for an approval nobody made). terminal.py also asks
Windows whether the handle is a real console, and every stdin check in the package goes through it.
"""
from __future__ import annotations

import io
import os
import subprocess
import sys
from pathlib import Path

from mcpgawk import history, terminal

SRC = Path(terminal.__file__).resolve().parent


class _Stream(io.StringIO):
    def __init__(self, tty: bool):
        super().__init__()
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


def test_a_child_with_a_null_stdin_reads_as_nobody_there():
    """The real thing on every platform: this is the row that was wrong on Windows."""
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(p for p in sys.path if p))
    code = ("from mcpgawk import terminal, history;"
            "print(terminal.stdin_is_terminal(), history._stdin_is_tty())")
    r = subprocess.run([sys.executable, "-c", code], stdin=subprocess.DEVNULL, env=env,
                       capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert r.returncode == 0, r.stderr
    assert r.stdout.split() == ["False", "False"]


def test_on_windows_a_tty_that_is_not_a_console_is_nobody(monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(sys, "stdin", _Stream(tty=True))
    monkeypatch.setattr(terminal, "_is_windows_console", lambda stream: False)
    assert terminal.stdin_is_terminal() is False
    assert history._stdin_is_tty() is False


def test_on_windows_a_real_console_is_a_terminal(monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(sys, "stdin", _Stream(tty=True))
    monkeypatch.setattr(terminal, "_is_windows_console", lambda stream: True)
    assert terminal.stdin_is_terminal() is True


def test_a_stream_that_says_no_is_never_asked_twice(monkeypatch):
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(terminal, "_is_windows_console",
                        lambda stream: (_ for _ in ()).throw(AssertionError("asked")))
    assert terminal.is_terminal(_Stream(tty=False)) is False
    assert terminal.is_terminal(None) is False


def test_a_handle_that_cannot_be_asked_is_not_a_person():
    """A stream WITH an OS handle whose console check fails for any reason reads as nobody."""
    class Broken(_Stream):
        def fileno(self):
            return 10 ** 6                                # no such descriptor
    if sys.platform == "win32":
        assert terminal._is_windows_console(Broken(tty=True)) is False


def test_every_stdin_check_in_the_package_goes_through_the_one_rule():
    offenders = sorted(p.name for p in SRC.glob("*.py")
                       if p.name != "terminal.py"
                       and any("stdin.isatty()" in line.split("#", 1)[0]
                               for line in p.read_text(encoding="utf-8").splitlines()))
    assert offenders == [], f"these ask isatty() directly, which is true for NUL on Windows: {offenders}"
