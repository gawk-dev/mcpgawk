"""One exclusive, non-blocking file lock that crosses processes, on POSIX and on Windows.

The OAuth refresh lock (oauth_login.lock_refreshes) imported fcntl and, where that was missing,
returned the provider unlocked. fcntl does not exist on Windows, so there the gateway and the
scanner refreshed one stored sign-in at the same moment; with a provider that rotates refresh
tokens the loser is signed out (Windows CI class 15, 2026-11-25).

POSIX: flock on the open file. Windows: a lock on the file's first byte (msvcrt.locking). Both are
released when the descriptor is closed or the process dies, and neither stops another process
from opening the lock file, only from taking the lock.
"""
from __future__ import annotations

import os
import time

try:
    import fcntl as _fcntl
except ImportError:                                       # Windows
    _fcntl = None                                         # type: ignore[assignment]
try:
    import msvcrt as _msvcrt
except ImportError:                                       # POSIX
    _msvcrt = None                                        # type: ignore[assignment]


def available() -> bool:
    """False only on a platform with neither primitive; the caller then goes unlocked."""
    return _fcntl is not None or _msvcrt is not None


def try_lock(fd: int) -> bool:
    """Take the lock now. False when someone else holds it (or no primitive exists)."""
    try:
        if _fcntl is not None:
            _fcntl.flock(fd, _fcntl.LOCK_EX | _fcntl.LOCK_NB)
            return True
        if _msvcrt is not None:
            os.lseek(fd, 0, os.SEEK_SET)
            _msvcrt.locking(fd, _msvcrt.LK_NBLCK, 1)      # type: ignore[attr-defined]
            return True
    except OSError:
        return False
    return False


def lock(fd: int, timeout: float | None = None) -> bool:
    """Wait for the lock; True once it is held. With a timeout, False when it runs out. False at
    once where no primitive exists or the filesystem refuses locks: the caller's write is then
    unserialised, which its own atomic rename has to make safe."""
    if _fcntl is not None and timeout is None:
        try:
            _fcntl.flock(fd, _fcntl.LOCK_EX)
            return True
        except OSError:
            return False
    if not available():
        return False
    deadline = None if timeout is None else time.monotonic() + timeout
    while not try_lock(fd):
        if deadline is not None and time.monotonic() > deadline:
            return False
        time.sleep(0.02)
    return True


def unlock(fd: int) -> None:
    """Give the lock back. Closing the descriptor does the same; errors are not raised."""
    try:
        if _fcntl is not None:
            _fcntl.flock(fd, _fcntl.LOCK_UN)
        elif _msvcrt is not None:
            os.lseek(fd, 0, os.SEEK_SET)
            _msvcrt.locking(fd, _msvcrt.LK_UNLCK, 1)      # type: ignore[attr-defined]
    except OSError:
        pass
