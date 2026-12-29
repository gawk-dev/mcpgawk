"""Test-environment helpers that hold on Windows as well as POSIX, and the tests that pin them.

Windows CI 2026-11-24 (docs/windows-ci-classes-2026-11-24.md) failed ~50 tests because each file
built its own child-process env: HOME without USERPROFILE (Windows reads its home from
USERPROFILE, so the child resolved the developer's real home or none), and SYSTEMROOT dropped (a
Windows Python child cannot start sockets or `random` without it). One helper, used everywhere,
so the rule cannot drift between copies.

This file is a `test_` module, not a `_helpers.py`, on purpose: public tests import it, and
`scripts/public_sync.py` ships only `test_*.py` files named in PUBLIC_TESTS (where this one is).
A `_env.py` sibling would pass every gate here and break collection in the public repo.

Every helper takes `platform=` / `environ=` so the Windows branch is exercised on macOS below.
"""
from __future__ import annotations

import os
import sys
from collections.abc import Mapping
from pathlib import Path

import pytest

#: The restricted PATH most from-scratch child envs use on POSIX. Meaningless on Windows, where the
#: helper carries the runner's PATH instead.
POSIX_PATH = "/usr/bin:/bin"

#: Carried from the parent whenever present: a Windows child needs each of them to start at all
#: (SYSTEMROOT: sockets and `random`; COMSPEC: shell=True; TEMP/TMP: tempfile; PATHEXT: lookup).
#: On POSIX none of them is normally set, so carrying them changes nothing there.
CARRIED = ("SYSTEMROOT", "COMSPEC", "TEMP", "TMP", "PATHEXT")


def _is_windows(platform: str | None) -> bool:
    return (platform or sys.platform) == "win32"


def home_env(home: Path | str, *, platform: str | None = None) -> dict[str, str]:
    """The variables that make `home` THE home for a process: HOME everywhere; on Windows also
    USERPROFILE (what Path.home() reads there) and APPDATA / LOCALAPPDATA under it."""
    home = str(home)
    env = {"HOME": home}
    if _is_windows(platform):
        env["USERPROFILE"] = home
        env["APPDATA"] = str(Path(home) / "AppData" / "Roaming")
        env["LOCALAPPDATA"] = str(Path(home) / "AppData" / "Local")
    return env


def child_env(home: Path | str, *, path: str | None = None, also_on_path: tuple[str, ...] = (),
              platform: str | None = None,
              environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """A from-scratch child-process env rooted at `home`. Callers spread their own keys over it.

    PATH on POSIX: exactly `path`, or none at all when the test chose none, as the hand-built
    dicts this replaces did. On Windows: always the parent's PATH, with `also_on_path` in front
    (directories a POSIX caller already wrote into `path`), because a POSIX PATH literal finds
    nothing there and a child with no PATH cannot load its DLLs."""
    environ = os.environ if environ is None else environ
    env = {k: environ[k] for k in CARRIED if k in environ}
    if _is_windows(platform):
        env["PATH"] = ";".join(p for p in (*also_on_path, environ.get("PATH", "")) if p)
    elif path is not None:
        env["PATH"] = path
    env.update(home_env(home, platform=platform))
    # A scan or a bare `mcpgawk` adds the 15-minute background check. A scratch home does not contain
    # it: on Windows it is a real Task Scheduler task, which then ran in the real profile.
    env["MCPGAWK_NO_HOOK_JOB"] = "1"
    return env


def set_home_in_process(home: Path | str, *, platform: str | None = None) -> dict[str, str | None]:
    """Point THIS process's home at `home` (every variable home_env names). Returns the prior
    values, for restore_env."""
    new = home_env(home, platform=platform)
    prior = {k: os.environ.get(k) for k in new}
    os.environ.update(new)
    return prior


def restore_env(prior: Mapping[str, str | None]) -> None:
    for k, v in prior.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v


#: Why the root-owned-anchor tests skip on Windows (Windows CI class 1, 2026-11-24).
POSIX_ANCHOR_SKIP = "the POSIX root-owned anchor; Windows trust is tests/test_the_windows_org_anchor.py"


def play_root(monkeypatch: pytest.MonkeyPatch, *, platform: str | None = None) -> None:
    """The test user plays root for the POSIX root-owned anchor (approval_lock._root_owned).

    On Windows there is no uid and approval_lock reports the POSIX anchor unsupported. The skip
    is LAZY: the patched predicate skips the test only when it is actually asked about an owner,
    exactly where the old `os.getuid` lambda raised. A test that requests an anchor fixture but
    never reaches the predicate (no anchor, a wrong passphrase, the unsupported-platform message)
    still runs on Windows. pytest's Skipped is a BaseException, and every BaseException handler
    on that path in src re-raises. The Windows organisation anchor is tested on its own."""
    from mcpgawk import approval_lock as al
    if _is_windows(platform):
        def _no_uid_here(st: os.stat_result) -> bool:
            pytest.skip(POSIX_ANCHOR_SKIP)
        monkeypatch.setattr(al, "_root_owned", _no_uid_here)
        return
    monkeypatch.setattr(al, "_root_owned", lambda st: st.st_uid == os.getuid())


#: For a test about a POSIX-only fact of the anchor (mode bits, uid, ANCHOR_DIRS). The Windows facts
#: (owner, access list, links) are tests/test_the_windows_org_anchor.py.
posix_anchor_only = pytest.mark.skipif(sys.platform == "win32", reason=POSIX_ANCHOR_SKIP)

#: Administrators, SYSTEM, Users (well-known SIDs; names differ by Windows language).
_ADMINS, _SYSTEM, _USERS = "*S-1-5-32-544", "*S-1-5-18", "*S-1-5-32-545"


def _icacls(*args: str) -> None:
    import subprocess
    r = subprocess.run(["icacls", *args], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def org_anchor_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *,
                      platform: str | None = None) -> Path:
    """A folder the product reads the ORGANISATION anchor from, for a test (Windows CI class 18b).

    POSIX: the folder approval_lock names, with the test user playing root. Windows: the product
    reads <ProgramData>\\mcpgawk, which a test must not write, so it is pointed at this folder
    through win_trust.ANCHOR_DIR (a module setting, never an environment variable). Both the
    package's win_trust and the copy the guard hook loads by file path are pointed there, because
    the hook does not share the package's module. The folder is made trustworthy by
    write_org_anchor, with the same icacls commands docs/windows-org-anchor.md gives an admin."""
    from mcpgawk import approval_lock as al
    from mcpgawk import guard_hook, win_trust
    d = Path(tmp_path) / "root-owned" / "mcpgawk"
    d.mkdir(parents=True)
    if _is_windows(platform):
        monkeypatch.setattr(win_trust, "ANCHOR_DIR", d)
        hook_copy = guard_hook._load_sibling("win_trust")
        if hook_copy is not None and hook_copy is not win_trust:
            monkeypatch.setattr(hook_copy, "ANCHOR_DIR", d)
        return d
    os.chmod(d, 0o755)
    os.chmod(d.parent, 0o755)
    monkeypatch.setattr(al, "ANCHOR_DIRS", {al._platform(): d})
    play_root(monkeypatch)
    return d


def write_org_anchor(folder: Path, doc: object, mode: int = 0o644, *,
                     platform: str | None = None) -> Path:
    """Write the organisation anchor into `folder` (from org_anchor_folder) as device management
    would. `doc` is a dict (written as JSON) or raw text. `mode` is the POSIX mode; on Windows a
    mode that lets group or others write becomes "Users may modify the file", and any other mode
    becomes the hardened deployment (Administrators own it; only Administrators and SYSTEM write)."""
    import json
    from mcpgawk import org_trust
    p = Path(folder) / org_trust.ORG_ANCHOR_FILE
    p.write_text(doc if isinstance(doc, str) else json.dumps(doc), encoding="utf-8")
    if not _is_windows(platform):
        os.chmod(p, mode)
        return p
    _icacls(str(folder), "/setowner", _ADMINS, "/T", "/C")
    _icacls(str(folder), "/inheritance:r", "/grant:r", f"{_ADMINS}:(OI)(CI)F",
            f"{_SYSTEM}:(OI)(CI)F", f"{_USERS}:(OI)(CI)RX")
    _icacls(str(p), "/inheritance:r", "/grant:r", f"{_ADMINS}:F", f"{_SYSTEM}:F", f"{_USERS}:R")
    if mode & 0o022:
        _icacls(str(p), "/grant", f"{_USERS}:M")
    return p


def installed_script(name: str, bindir: Path | str | None = None) -> Path:
    r"""An entry point installed beside the interpreter running the suite (Windows CI class 5).

    POSIX puts it at <bin>/name. Windows puts it at <venv>\Scripts\name.exe, and a system Python
    keeps python.exe at the top with Scripts\ below it, so `Path(sys.executable).parent / name`
    found nothing there. The first candidate that exists wins; with none, the POSIX path, so a
    test's own "is it installed?" assertion still names where it looked."""
    d = Path(bindir) if bindir is not None else Path(sys.executable).parent
    for c in (d / name, d / f"{name}.exe", d / "Scripts" / f"{name}.exe", d / "Scripts" / name):
        if c.is_file():
            return c
    return d / name


def script_dirs(bindir: Path | str | None = None) -> tuple[str, ...]:
    r"""Where installed_script looks, for a Windows child's PATH: the interpreter's dir and its
    Scripts\ when that exists."""
    d = Path(bindir) if bindir is not None else Path(sys.executable).parent
    return tuple(str(p) for p in (d, d / "Scripts") if p.is_dir())


# ── tests ─────────────────────────────────────────────────────────────────────────────────────────

WIN_PARENT = {"SYSTEMROOT": r"C:\Windows", "COMSPEC": r"C:\Windows\system32\cmd.exe",
              "PATH": r"C:\Python;C:\Windows", "TEMP": r"C:\T", "TMP": r"C:\T",
              "PATHEXT": ".COM;.EXE", "USERPROFILE": r"C:\Users\real", "SECRET": "x"}


def test_on_windows_the_child_has_a_home_and_can_start():
    env = child_env(r"C:\scratch\home", path=POSIX_PATH, platform="win32", environ=WIN_PARENT)
    assert env["HOME"] == env["USERPROFILE"] == r"C:\scratch\home"
    assert Path(env["APPDATA"]).parent.parent == Path(r"C:\scratch\home")
    assert Path(env["LOCALAPPDATA"]).parent.parent == Path(r"C:\scratch\home")
    for k in CARRIED:
        assert env[k] == WIN_PARENT[k], k
    assert env["PATH"] == WIN_PARENT["PATH"], "a POSIX PATH literal finds nothing on Windows"
    assert "SECRET" not in env, "from scratch: nothing else leaks in"


def test_on_posix_the_chosen_path_and_only_home_are_set():
    env = child_env("/s/home", path=POSIX_PATH, platform="darwin", environ={"PATH": "/x", "Y": "1"})
    assert env == {"HOME": "/s/home", "PATH": POSIX_PATH, "MCPGAWK_NO_HOOK_JOB": "1"}


def test_on_posix_no_chosen_path_means_no_path():
    assert "PATH" not in child_env("/h", platform="linux", environ={"PATH": "/usr/bin"})
    assert child_env(r"C:\h", platform="win32", environ={"PATH": r"C:\W"})["PATH"] == r"C:\W"


def test_also_on_path_is_for_windows_only():
    assert child_env("/h", path="/usr/bin:/v/bin", also_on_path=("/v/bin",), platform="linux",
                     environ={"PATH": "/x"})["PATH"] == "/usr/bin:/v/bin"
    assert child_env(r"C:\h", path=POSIX_PATH, also_on_path=(r"C:\v\Scripts",), platform="win32",
                     environ={"PATH": r"C:\Windows"})["PATH"] == r"C:\v\Scripts;C:\Windows"


def test_set_home_in_process_restores_exactly(tmp_path):
    before = {k: os.environ.get(k) for k in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA")}
    prior = set_home_in_process(tmp_path, platform="win32")
    assert Path.home() == tmp_path or sys.platform != "win32"
    assert os.environ["HOME"] == os.environ["USERPROFILE"] == str(tmp_path)
    restore_env(prior)
    assert {k: os.environ.get(k) for k in before} == before


def test_play_root_skips_on_windows_only_when_asked_and_patches_elsewhere(monkeypatch, tmp_path):
    from mcpgawk import approval_lock as al
    mine = tmp_path / "mine"
    mine.write_text("x")
    play_root(monkeypatch, platform="win32")             # setting up never skips
    with pytest.raises(pytest.skip.Exception, match="test_the_windows_org_anchor"):
        al._root_owned(os.lstat(mine))                   # asking about an owner does
    if sys.platform == "win32":
        return
    play_root(monkeypatch)
    assert al._root_owned(os.lstat(mine)) is True


@pytest.mark.parametrize("layout", ["posix", "venv-windows", "system-windows"])
def test_installed_script_finds_the_entry_point_in_every_layout(tmp_path, layout):
    where = {"posix": tmp_path / "mcpgawk", "venv-windows": tmp_path / "mcpgawk.exe",
             "system-windows": tmp_path / "Scripts" / "mcpgawk.exe"}[layout]
    where.parent.mkdir(parents=True, exist_ok=True)
    where.write_text("")
    assert installed_script("mcpgawk", tmp_path) == where


def test_installed_script_names_the_posix_path_when_nothing_is_there(tmp_path):
    assert installed_script("ruff", tmp_path) == tmp_path / "ruff"


@pytest.mark.parametrize("platform", ["win32", "linux", "darwin"])
def test_a_scratch_child_never_adds_a_real_background_job(tmp_path, platform):
    from mcpgawk import hook_job
    assert child_env(tmp_path, platform=platform, environ={}).get(hook_job.OFF_ENV)
