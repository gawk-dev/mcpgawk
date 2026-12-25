"""Can a hook command's interpreter and script be run, by EVERY account or by THIS one?

Measured 2026-12-10 on a Mac mini with two accounts: `mcpgawk org managed-files --print`, run from
an install under the admin's home, wrote that home's Python into a machine-wide managed-settings
file. The home is drwx------, so in the second account every MCP call was refused with a bare
`/bin/sh: ...python: Permission denied`, and `mcpgawk status` there said the hook was not
installed and nothing was blocked.

Two different questions, answered two different ways:
  * every account (`every_account_problem`): the mode bits for OTHERS on the path, each directory
    above it, and every symlink hop and its resolved target. `os.access` would answer for whoever
    runs the check, and the administrator printing the file can always run their own install.
  * this account (`this_account_problem`): `os.access`, which never raises here.

Stated limits: access control lists and group membership are not read (only "other" bits count,
the one grant that reaches every account); for the running interpreter, the standard library and
the venv's own folder are checked too (`install_problem`), not every file in them.
"""
from __future__ import annotations

import os
import stat
import sys

#: Directories at or above this are taken as open to every account (tests point it at their own
#: temporary folder: macOS's /var/folders/.../T is itself 0700). None checks every directory.
TRUSTED_ROOT: str | None = None


def _above_trusted(path: str) -> bool:
    if TRUSTED_ROOT is None:
        return False
    root = os.path.realpath(TRUSTED_ROOT)
    path = os.path.realpath(path)
    return root == path or root.startswith(path.rstrip(os.sep) + os.sep)


def _hops(path: str) -> list[str]:
    """`path`, then every symlink it leads through, each made absolute; ends at the real file."""
    seen: list[str] = []
    cur = os.path.abspath(path)
    while cur not in seen and len(seen) < 40:
        seen.append(cur)
        try:
            if not os.path.islink(cur):
                break
            nxt = os.readlink(cur)
        except OSError:
            break
        cur = os.path.normpath(os.path.join(os.path.dirname(cur), nxt))
    real = os.path.realpath(path)
    if real not in seen:
        seen.append(real)
    return seen


def _closed_dir(directory: str) -> str | None:
    """The first directory from `/` down to `directory` that other accounts cannot pass through."""
    parts: list[str] = []
    d = os.path.abspath(directory)
    while True:
        parts.append(d)
        parent = os.path.dirname(d)
        if parent == d:
            break
        d = parent
    for d in reversed(parts):
        if _above_trusted(d):
            continue
        try:
            mode = os.stat(d).st_mode
        except OSError:
            return d
        if not stat.S_ISDIR(mode) or not mode & stat.S_IXOTH:
            return d
    return None


def every_account_problem(path: str, *, executable: bool) -> str | None:
    """Why some other account on this machine cannot read (and, with `executable`, run) `path`;
    None when every account can. The answer names the path at fault."""
    for hop in _hops(path):
        closed = _closed_dir(os.path.dirname(hop))
        if closed:
            return f"{closed} is closed to other accounts on this machine (it leads to {path})"
    real = os.path.realpath(path)
    try:
        mode = os.stat(real).st_mode
    except OSError:
        return f"{path} does not exist"
    if not mode & stat.S_IROTH:
        return f"{real} cannot be read by other accounts on this machine"
    if executable and not mode & stat.S_IXOTH:
        return f"{real} cannot be run by other accounts on this machine"
    return None


def this_account_problem(path: str, *, executable: bool) -> str | None:
    """Why THIS account cannot read (or run) `path`; None when it can. Never raises."""
    try:
        if not os.path.exists(path):
            # exists() is False for a path in a folder this account cannot open, too.
            parent = os.path.dirname(os.path.abspath(path))
            while parent and not os.access(parent, os.F_OK):
                nxt = os.path.dirname(parent)
                if nxt == parent:
                    break
                parent = nxt
            if parent and not os.access(parent, os.X_OK):
                return f"{path} is in a folder this account cannot open ({parent})"
            return f"{path} is missing"
        if not os.access(path, os.R_OK):
            return f"{path} cannot be read by this account"
        if executable and not os.access(path, os.X_OK):
            return f"{path} cannot be run by this account"
    except (OSError, ValueError) as exc:
        return f"{path} cannot be checked ({type(exc).__name__})"
    return None


_MAX_LINKS = 40


def _folders_on_the_way(path: str) -> list[str]:
    """Every folder whose contents decide which file `path` is: the folders of the path AS NAMED
    (a link in a folder this account writes can be pointed elsewhere, whatever it leads to today:
    review 25 Dec 2026, L6), and, one link at a time, the folders of each place a link on the way
    leads to (a chain of links is only as fixed as the folder holding each one). More links than
    any real install has: OSError, which the caller says as "cannot be checked"."""
    seen: list[str] = []
    todo = [os.path.abspath(path)]
    followed = 0
    while todo:
        full = todo.pop()
        drive, rest = os.path.splitdrive(full)
        parts = [p for p in rest.split(os.sep) if p]
        prefix = drive + os.sep
        for i, part in enumerate(parts):
            if prefix not in seen:
                seen.append(prefix)                 # the folder that holds `part`
            prefix = os.path.join(prefix, part)
            if os.path.islink(prefix):
                followed += 1
                if followed > _MAX_LINKS:
                    raise OSError("too many links")
                target = os.readlink(prefix)
                if not os.path.isabs(target):
                    target = os.path.join(os.path.dirname(prefix), target)
                todo.append(os.path.normpath(os.path.join(target, *parts[i + 1:])))
                break
    return sorted(seen, key=len, reverse=True)      # the nearest folder is the one named


def this_account_can_write(path: str) -> str | None:
    """What THIS account can change so that `path` becomes another file: the file itself, or any
    folder above it (a folder you can write lets you replace what is in it). None when it can
    change nothing. Plane phase 2, item F (I3; review finding 5a): the check used to ask only
    whether OTHER accounts can read and run the hook, never whether the developer can rewrite it.
    POSIX: the access the operating system would give this account. Windows: the owner and the
    access list, read through `win_trust` (not measured on a real Windows machine yet)."""
    try:
        real = os.path.realpath(path)
        if sys.platform.startswith("win"):
            from pathlib import Path as _Path

            from . import win_trust
            found = win_trust.problems(_Path(real))
            return f"{real}: {'; '.join(found)}" if found else None
        if os.access(real, os.W_OK):
            return f"{real} can be changed by this account"
        for d in _folders_on_the_way(path):
            if os.access(d, os.W_OK):
                return f"{d} can be changed by this account (it leads to {path})"
        return None
    except Exception as exc:                        # noqa: BLE001 - cannot tell is said, not hidden
        return f"{path} cannot be checked ({type(exc).__name__})"


def install_writable(python: str, script: str) -> str | None:
    """Why the account running this could change the hook a managed file names (its interpreter or
    its script); None when it can change neither."""
    return this_account_can_write(python) or this_account_can_write(script)


def install_problem(python: str, script: str) -> str | None:
    """Why a hook command naming `python` and `script` cannot run in every account; None when it
    can. For the running interpreter, its standard library and venv are checked as well."""
    why = (every_account_problem(python, executable=True)
           or every_account_problem(script, executable=False))
    if why or os.path.realpath(python) != os.path.realpath(sys.executable):
        return why
    extra = [os.__file__]
    cfg = os.path.join(sys.prefix, "pyvenv.cfg")
    if os.path.exists(cfg):
        extra.append(cfg)
    for p in extra:
        why = every_account_problem(p, executable=False)
        if why:
            return why
    return None
