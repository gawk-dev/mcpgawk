"""TEST SCAFFOLDING ONLY — never shipped, never on a user's PYTHONPATH.

The approval gate refuses when an agent is an ANCESTOR of the process (2026-11-06, run 2 in
docs/design-approve-presence-2026-11-05.md). The suite emulates a CI run: tests/conftest.py clears
the agent env markers, and replaces the in-process ancestry walk with CI's (no agent). A subprocess
child (the shipped CLI, the demo's sandbox commands, the e2e harness) walks the REAL process tree,
which on a developer's machine has the agent that launched pytest in it.

conftest puts this directory on PYTHONPATH and sets MCPGAWK_TEST_ANCESTRY, so every Python child
the suite spawns sees the tree the test chose: "" = CI (no agent above); "zsh,claude" = run from
inside an agent. Unset = this file does nothing, and the product reads no such variable — this is
emulation in the test harness, the same as clearing CLAUDECODE, not a waiver in the product.
"""
import importlib.abc
import importlib.machinery
import os
import sys

_chain = os.environ.get("MCPGAWK_TEST_ANCESTRY")


class _PatchAncestryOnImport(importlib.abc.MetaPathFinder):
    """Patch `mcpgawk.history` WHEN something imports it — never import it from here.

    LAZY ON PURPOSE (measured 2026-11-06): an eager `from mcpgawk import history` at startup loaded
    the installed package before a child's own sys.path edits, and
    test_version_banner_names_the_running_code then read the wrong `mcpgawk`. A child that never
    imports mcpgawk is untouched."""

    def __init__(self, names):
        self.names = names

    def find_spec(self, fullname, path, target=None):
        if fullname != "mcpgawk.history" or path is None:
            return None
        spec = importlib.machinery.PathFinder.find_spec(fullname, path)
        if spec is None or spec.loader is None or not hasattr(spec.loader, "exec_module"):
            return spec
        run, names = spec.loader.exec_module, self.names

        def exec_module(module):
            run(module)
            module._process_ancestry = lambda: list(names)

        spec.loader.exec_module = exec_module
        return spec


if _chain is not None:
    sys.meta_path.insert(0, _PatchAncestryOnImport([n for n in _chain.split(",") if n]))


# ── the approval anchor (2026-11-06) ──────────────────────────────────────────────────────────────
# The anchor lives at a FIXED, root-owned path and follows no environment variable in the product
# (an override would let the hook decide "unlocked" while `approvals status` says LOCKED). Once the
# founder locked this machine, every child the suite spawned read the real anchor and ~40 tests went
# red. MCPGAWK_TEST_ANCHOR_DIR moves it for THIS test harness only: after any copy of
# approval_lock.py executes — imported as mcpgawk.approval_lock, or loaded by path by the guard hook
# as _mcpgawk_approval_lock — its ANCHOR_DIRS point there. Unset = untouched.
_anchor_dir = os.environ.get("MCPGAWK_TEST_ANCHOR_DIR")
# MCPGAWK_TEST_ANCHOR_OWNER=me (2026-11-22, the hook verdict matrix): the test user plays root for the
# moved anchor folder, exactly as the in-process fixtures patch `_root_owned`
# (tests/test_guard_locked_signatures.py anchor_dir). A child hook can then run LOCKED or in
# ORGANISATION mode against a scratch anchor. Its own variable, so the conftest's default
# MCPGAWK_TEST_ANCHOR_DIR (set for every child) never turns it on. Unset = untouched.
_anchor_owner_is_me = os.environ.get("MCPGAWK_TEST_ANCHOR_OWNER") == "me"
_REAL_UID = os.getuid() if hasattr(os, "getuid") else None

# ── the machine's managed settings (2026-12-07) ───────────────────────────────────────────────────
# Claude Code's managed settings (/Library/Application Support/ClaudeCode, /etc/claude-code,
# %ProgramFiles%\ClaudeCode, the managed-preferences plists, HKLM) and Codex's system
# requirements.toml (/etc/codex, %ProgramData%\OpenAI\Codex) are fixed system paths that follow no
# environment variable in the product (an override would let anyone fake organisation cover). Once
# the founder placed a real managed drop-in on this Mac, every child the suite spawned saw the
# organisation's hook: `guard install` added no user-level hook and status named the real file.
# MCPGAWK_TEST_MANAGED_DIR moves them for THIS test harness only: after any copy of
# managed_policy.py executes, it reads <dir>/ClaudeCode and <dir>/codex/requirements.toml, and no
# plist or registry. Unset, it defaults to a sibling of MCPGAWK_TEST_ANCHOR_DIR, so every scratch
# env that carries the anchor seal carries this one too. Both unset = untouched.
_managed_dir = os.environ.get("MCPGAWK_TEST_MANAGED_DIR") or (
    os.path.join(os.path.dirname(_anchor_dir), "no-managed-settings") if _anchor_dir else None)

if _anchor_dir or _managed_dir:
    from importlib.machinery import SourceFileLoader as _SFL
    from pathlib import Path as _Path

    _run_source = _SFL.exec_module
    # MCPGAWK_TEST_SLOW_EXEC=<file name>: loading that module sleeps first, standing in for the hook's
    # OWN slowness (a cold disk cache, a machine waking from sleep) with no agent-writable file
    # involved: the plain budget overrun rows. Unset = untouched.
    _slow_exec = os.environ.get("MCPGAWK_TEST_SLOW_EXEC")

    def _exec_then_move_anchor(self, module):
        if _slow_exec and str(getattr(module, "__file__", "") or "").endswith(os.sep + _slow_exec):
            import time as _t
            _t.sleep(60)
        _run_source(self, module)
        if _managed_dir and str(getattr(module, "__file__", "") or "").endswith(
                os.sep + "managed_policy.py") and hasattr(module, "_system_dirs"):
            _md = _Path(_managed_dir)
            module._system_dirs = lambda: [_md / "ClaudeCode"]
            module._mdm_plists = lambda: []
            module._windows_registry = lambda: []
            module._codex_requirements_files = lambda: [_md / "codex" / "requirements.toml"]
        # B4 (H1, 15 Dec 2026): a hook child in a test never starts the real detached `org send`
        # (it would read this machine's anchors and could reach a live plane). Tests of the real
        # command run it directly.
        if str(getattr(module, "__file__", "") or "").endswith(os.sep + "report_on_block.py") \
                and hasattr(module, "_spawn"):
            module._spawn = lambda argv: None
        # MCPGAWK_TEST_LICENCE_ENDPOINT (29 Dec 2026, scripts/ci/release_e2e.py key-holder): `mcpgawk
        # login` asks a fixed address the product has no setting for. A child is pointed at a
        # stand-in on this machine, and nowhere else. Unset = untouched.
        _licence = os.environ.get("MCPGAWK_TEST_LICENCE_ENDPOINT", "")
        if _licence.startswith("http://127.0.0.1:") and str(
                getattr(module, "__file__", "") or "").endswith(os.sep + "engine_fetch.py"):
            module.ENDPOINT = _licence
        if not _anchor_dir:
            return
        if str(getattr(module, "__file__", "") or "").endswith(os.sep + "approval_lock.py") \
                and isinstance(getattr(module, "ANCHOR_DIRS", None), dict):
            module.ANCHOR_DIRS = {p: _Path(_anchor_dir) for p in module.ANCHOR_DIRS}
            if _anchor_owner_is_me and _REAL_UID is not None:
                module._root_owned = lambda st: st.st_uid == _REAL_UID
        # Windows (W3, 2026-11-26): the organisation folder is <ProgramData>\\mcpgawk, found by
        # win_trust. A test must not write there, so any copy of win_trust.py a child executes
        # (mcpgawk.win_trust, or the hook's _mcpgawk_win_trust) is pointed at the scratch folder.
        # The folder's access list is still read for real: nothing here makes it trusted.
        if str(getattr(module, "__file__", "") or "").endswith(os.sep + "win_trust.py") \
                and hasattr(module, "ANCHOR_DIR"):
            module.ANCHOR_DIR = _Path(_anchor_dir)

    _SFL.exec_module = _exec_then_move_anchor


# ── the real-path tripwire (H1, 15 Dec 2026) ─────────────────────────────────────────────────────
# MCPGAWK_TEST_REAL_PATH_LOG=<file>: any touch of the machine's real mcpgawk trust folders is refused
# and written to <file>; tests/conftest.py fails the test. Loaded by file path, so it also works when
# a test runs this file with runpy under -I. Unset = untouched.
_tripwire_log = os.environ.get("MCPGAWK_TEST_REAL_PATH_LOG")
if _tripwire_log:
    import importlib.util as _ilu
    _tw_spec = _ilu.spec_from_file_location(
        "mcpgawk_real_path_tripwire",
        os.path.join(os.path.dirname(os.path.abspath(__file__)), "mcpgawk_real_path_tripwire.py"))
    _tw = _ilu.module_from_spec(_tw_spec)
    _tw_spec.loader.exec_module(_tw)
    _tw.install(_tw.file_recorder(_tripwire_log))


# ── agent-writable state that misbehaves (the hook verdict matrix, rows S3 and S5) ────────────────
# MCPGAWK_TEST_SLOW_READ=<path>: any os.read of a descriptor opened on exactly <path> sleeps first,
# standing in for a slow disk or a network mount (a regular file whose read blocks), which no
# unprivileged test can build. MCPGAWK_TEST_FAKE_UID=<n>: os.getuid() answers <n>, so every file
# the test user owns reads as owned by someone else. Both unset = untouched.
_slow_path = os.environ.get("MCPGAWK_TEST_SLOW_READ")
if _slow_path:
    import time as _time

    _real_open, _real_read, _slow_fds = os.open, os.read, set()

    def _open(path, flags, mode=0o777, *a, **k):
        fd = _real_open(path, flags, mode, *a, **k)
        if os.fspath(path) == _slow_path:
            _slow_fds.add(fd)
        return fd

    def _read(fd, n):
        if fd in _slow_fds:
            _time.sleep(60)
        return _real_read(fd, n)

    os.open, os.read = _open, _read

    # Path.read_text and open() go through io.open, not os.open: a high-level open of the slow path
    # blocks the same way (before anything is read), so a reader that skips os.open is caught too.
    import builtins as _builtins
    import io as _io

    _real_io_open = _io.open

    def _io_open(file, *a, **k):
        try:
            hit = not isinstance(file, int) and os.fspath(file) == _slow_path
        except TypeError:
            hit = False
        if hit:
            _time.sleep(60)
        return _real_io_open(file, *a, **k)

    _io.open = _builtins.open = _io_open

# MCPGAWK_TEST_SLOW_OPEN=<path>: os.open, os.stat and os.lstat of exactly <path> block before they
# return, standing in for a folder on an unreachable network mount, where the OPEN (or stat) itself
# hangs, not the read. Unset = untouched.
_slow_open = os.environ.get("MCPGAWK_TEST_SLOW_OPEN")
if _slow_open:
    import time as _time_open

    _so_open, _so_stat, _so_lstat = os.open, os.stat, os.lstat

    def _hang_if(path):
        try:
            if not isinstance(path, int) and os.fspath(path) == _slow_open:
                _time_open.sleep(60)
        except TypeError:
            pass

    def _s_open(path, *a, **k):
        _hang_if(path)
        return _so_open(path, *a, **k)

    def _s_stat(path, *a, **k):
        _hang_if(path)
        return _so_stat(path, *a, **k)

    def _s_lstat(path, *a, **k):
        _hang_if(path)
        return _so_lstat(path, *a, **k)

    os.open, os.stat, os.lstat = _s_open, _s_stat, _s_lstat

_fake_uid = os.environ.get("MCPGAWK_TEST_FAKE_UID")
if _fake_uid and hasattr(os, "getuid"):
    os.getuid = lambda: int(_fake_uid)
    os.geteuid = lambda: int(_fake_uid)

# MCPGAWK_TEST_FAKE_OWNER=<path>=<uid>[,<path>=<uid>]: os.stat, os.lstat and os.fstat (of a descriptor
# opened on that path) report <uid> as the file's owner. A file owned by a third user, which no
# unprivileged test can create. Unset = untouched.
_fake_owner = os.environ.get("MCPGAWK_TEST_FAKE_OWNER")
if _fake_owner:
    _owners = dict((k, int(v)) for k, v in (item.rsplit("=", 1) for item in _fake_owner.split(",")))
    _o_open, _o_stat, _o_lstat, _o_fstat, _o_fds = os.open, os.stat, os.lstat, os.fstat, {}

    def _reowned(st, uid):
        fields = list(st)
        fields[4] = uid
        extra = {k: getattr(st, k) for k in ("st_atime_ns", "st_mtime_ns", "st_ctime_ns")}
        return os.stat_result(fields, extra)

    def _f_open(path, flags, mode=0o777, *a, **k):
        fd = _o_open(path, flags, mode, *a, **k)
        p = os.fspath(path)
        if p in _owners:
            _o_fds[fd] = _owners[p]
        return fd

    def _f_stat(path, *a, **k):
        st = _o_stat(path, *a, **k)
        p = path if isinstance(path, int) else os.fspath(path)
        return _reowned(st, _owners[p]) if p in _owners else st

    def _f_lstat(path, *a, **k):
        st = _o_lstat(path, *a, **k)
        p = os.fspath(path)
        return _reowned(st, _owners[p]) if p in _owners else st

    def _f_fstat(fd):
        st = _o_fstat(fd)
        return _reowned(st, _o_fds[fd]) if fd in _o_fds else st

    os.open, os.stat, os.lstat, os.fstat = _f_open, _f_stat, _f_lstat, _f_fstat
