"""Report on block (demo fix batch B4, 15 Dec 2026).

On an organisation machine, when the guard hook blocks a call because a server or tool changed,
the plane should hear about it now, not at the next 15-minute report. The hook starts `mcpgawk org
send` in a detached process and returns at once:

- at most one start every MIN_GAP_S seconds per machine account (the hook can fire many times a
  second while an agent retries);
- never waits for it and never fails because of it: any error is written to the state file next to
  the history (`report-on-block.json`, field `last_error`) and the verdict stands;
- not started when report sending is switched off (MCPGAWK_NO_ORG_SEND) on a machine with NO trusted
  organisation anchor, as `org send` itself would do nothing then. The installed hook runs `-E` and
  drops every MCPGAWK_* variable before it decides (guard_hook._not_steered), so it reads this one
  first and passes it here (`off`). On a machine with a TRUSTED organisation anchor the switch is
  not honoured (plane phase 2, decision D8): nothing about the plane is steered by an environment
  variable on a managed machine.

Loaded by the hook WITHOUT a package context (guard_hook._load_sibling), so it imports nothing from
mcpgawk: the anchor is read through org_trust, found the way org_trust finds its own siblings.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable

#: The org_guard hold codes that mean "this changed since your organisation approved it".
#: "surface-unverified" is the rug-pull where the surface moved while every fingerprint agrees (O3);
#: it also covers a surface that cannot be checked at all. "not-seen" (never scanned) is not a change.
CHANGE_CODES = frozenset({"changed", "added", "surface-unverified"})
MIN_GAP_S = 60.0
STATE_FILE = "report-on-block.json"
#: The throttle (review of 15 Dec 2026, L3): created with O_EXCL by the one hook that may start a
#: send, holding the start time. A newer one than MIN_GAP_S means too soon; an older one is broken
#: by an atomic rename, so a hook killed while holding it never silences B4 for good.
LOCK_FILE = "report-on-block.lock"
_BINARY = getattr(os, "O_BINARY", 0)          # text mode on Windows without it
OFF_ENV = "MCPGAWK_NO_ORG_SEND"

Spawn = Callable[[list[str]], Any]


def _flags() -> list[str]:
    """The hook interpreter's own isolation flags. The installed hook runs `-E -s`
    (guard.build_argv): an agent's PYTHONPATH and user site must not choose the code the child
    runs. A hook run without them (tests in-process) starts the child the same way."""
    return ((["-E"] if sys.flags.ignore_environment else [])
            + (["-s"] if sys.flags.no_user_site else []))


#: The child: drop the current folder `-c` puts first on sys.path (as the hook launcher does),
#: then load THIS file by path (stdlib only) and run child(), which records how the send ended.
_CHILD = ("import sys\n"
          "getattr(sys.flags, 'safe_path', 0) or sys.path.pop(0)\n"
          "import importlib.util as u\n"
          "s = u.spec_from_file_location('_mcpgawk_report_on_block_child', sys.argv[1])\n"
          "m = u.module_from_spec(s); s.loader.exec_module(m); m.child(sys.argv[2:])\n")


def command(user_site: str | None = None, state_path: str | Path | None = None, *,
            flags: list[str] | None = None) -> list[str]:
    """`mcpgawk org send` run by this interpreter, started as the hook itself was (M1, review of
    15 Dec 2026): the hook's isolation flags, plus the account's user site the hook added for itself
    (guard_hook._not_steered: a `pip install --user` mcpgawk needs it), with this copy of mcpgawk
    first on the path (the hook may run under a Python that does not have mcpgawk installed).
    `state_path`: where the child records how the send ended (last_exit, last_error)."""
    here = os.path.abspath(__file__)
    root = os.path.dirname(os.path.dirname(here))
    return [sys.executable, *(_flags() if flags is None else flags), "-c", _CHILD, here, root,
            str(state_path or ""), user_site or ""]


def child(args: list[str]) -> None:
    """Runs IN the detached child: `org send`, with stdout and stderr kept, and how it ended merged
    into the state file (never touching last_start). Everything that goes wrong is recorded, since
    the child's own stderr goes nowhere."""
    import contextlib
    import io
    root, state = args[0], args[1] if len(args) > 1 else ""
    user_site = args[2] if len(args) > 2 else ""
    out = io.StringIO()
    code: Any = None
    error: str | None = None
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            if user_site:
                import site
                site.addsitedir(user_site)
            sys.path.insert(0, root)
            from mcpgawk.cli import main
            code = main(["org", "send"])
    except SystemExit as exc:
        code = exc.code
    except BaseException as exc:                  # noqa: BLE001 - recorded, never raised
        error = f"{type(exc).__name__}: {str(exc)[:200]}"
    if error is None and code not in (0, None):
        said = [ln.strip() for ln in out.getvalue().splitlines() if ln.strip()]
        error = f"org send exited {code}" + (f": {said[-1][:200]}" if said else "")
    if state:
        path = Path(state)
        doc = _read(path)
        doc["last_exit"] = code if isinstance(code, int) else (1 if error else 0)
        doc["last_end"] = time.time()
        if error:
            doc["last_error"] = error
        else:
            doc.pop("last_error", None)
        _write(path, doc)
    sys.exit(1 if error else 0)


def _spawn(argv: list[str]) -> Any:
    kw: dict[str, Any] = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL,
                          "stderr": subprocess.DEVNULL, "close_fds": True}
    if os.name == "nt":
        kw["creationflags"] = (getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
                               | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200))
    else:
        kw["start_new_session"] = True
    return subprocess.Popen(argv, **kw)  # noqa: S603 - our own interpreter and module


def _read(path: Path) -> dict[str, Any]:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) else {}
    except (OSError, ValueError):
        return {}


def _write(path: Path, doc: dict[str, Any]) -> None:
    try:
        tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
        tmp.write_text(json.dumps(doc), encoding="utf-8")
        os.replace(tmp, path)
    except OSError:
        pass


def _lock_time(lock: Path) -> float | None:
    try:
        return float(lock.read_text(encoding="ascii").strip())
    except (OSError, ValueError):
        try:
            return lock.stat().st_mtime             # written but not yet filled, or garbled
        except OSError:
            return None


def _claim(state_dir: Path, now: float) -> bool:
    """True for exactly one caller per MIN_GAP_S, however many hooks race."""
    lock = Path(state_dir) / LOCK_FILE
    for _ in range(2):
        try:
            fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY | _BINARY, 0o600)
        except FileExistsError:
            held = _lock_time(lock)
            if held is not None and 0 <= now - held < MIN_GAP_S:
                return False
            # Stale (or from a clock that went back): break it. Only one breaker's rename succeeds.
            aside = lock.with_name(f"{LOCK_FILE}.{os.getpid()}.{time.monotonic_ns()}.old")
            try:
                os.rename(lock, aside)
            except OSError:
                return False                         # another hook broke it first
            took = _lock_time(aside)
            if took is not None and 0 <= now - took < MIN_GAP_S:
                # We raced and moved a FRESH claim aside: put it back, the other hook started.
                try:
                    os.link(aside, lock)
                except OSError:
                    pass
                try:
                    os.unlink(aside)
                except OSError:
                    pass
                return False
            try:
                os.unlink(aside)
            except OSError:
                pass
            continue
        try:
            os.write(fd, repr(float(now)).encode("ascii"))
        finally:
            os.close(fd)
        return True
    return False


def _org_trust() -> Any:
    """org_trust: the package's copy when it is loaded (in-process callers and tests share it), else
    the guard hook's copy, else loaded by file path as guard_hook._load_sibling does."""
    import importlib.util
    mod = sys.modules.get("mcpgawk.org_trust") or sys.modules.get("_mcpgawk_org_trust")
    if mod is not None:
        return mod
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "org_trust.py")
    spec = importlib.util.spec_from_file_location("_mcpgawk_org_trust", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        sys.modules.pop(spec.name, None)            # half-loaded is not loaded
        raise
    return module


def managed() -> bool:
    """This machine has a TRUSTED organisation anchor. Anything else, or an anchor that cannot be
    read here, is not managed: the switch is then honoured as before."""
    try:
        return getattr(_org_trust().read_org_anchor(), "status", None) == "trusted"
    except Exception:                             # noqa: BLE001
        return False


def maybe_start(code: str, state_dir: Path, *, now: float | None = None,
                spawn: Spawn | None = None, user_site: str | None = None,
                off: str | None = None) -> str:
    """Start a detached `org send` for a change hold. Never raises. Returns what it did: not-a-change,
    off, too-soon, started or failed (tests read it; the hook ignores it). `off`: the value of
    MCPGAWK_NO_ORG_SEND the hook read before it dropped its MCPGAWK_* variables (None: read it
    here)."""
    try:
        if code not in CHANGE_CODES:
            return "not-a-change"
        if (os.environ.get(OFF_ENV) if off is None else off) and not managed():
            return "off"                          # D8: honoured only with no trusted anchor
        now = time.time() if now is None else now
        path = Path(state_dir) / STATE_FILE
        if not _claim(Path(state_dir), now):
            return "too-soon"
        # The claim is taken before the start, so a start that fails still waits out the gap.
        st = {**_read(path), "last_start": now, "code": code}
        st.pop("last_error", None)
        _write(path, st)
        try:
            (spawn or _spawn)(command(user_site, path))
        except Exception as exc:                  # noqa: BLE001 - never costs the verdict
            _write(path, {**st, "last_error": f"{type(exc).__name__}: {str(exc)[:200]}"})
            return "failed"
        return "started"
    except Exception:                             # noqa: BLE001 - never costs the verdict
        return "failed"
