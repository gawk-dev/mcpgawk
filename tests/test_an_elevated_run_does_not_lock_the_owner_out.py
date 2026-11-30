"""On Windows a state folder names the user's own account, so an elevated run cannot lock them out.

Measured on the Windows laptop, 2026-11-26. Current Python releases (3.12.10 and 3.15 measured)
create a mode-0700 folder with an access list of SYSTEM, Administrators and OWNER RIGHTS. A file written there by an elevated
process is owned by the Administrators group, so the user's ordinary session, whose token carries
Administrators as deny-only, cannot read it. One elevated `mcpgawk scan` rewrote history.json and
the guard's projection, and the user's own hook then held every MCP call.

state.secure_dir now adds an explicit, inheritable entry for the user's own SID.
"""
from __future__ import annotations

import subprocess
import sys

import pytest

from mcpgawk import state, win_trust

ME = "S-1-5-21-1111111111-2222222222-3333333333-1001"
FULL, INHERITS = 0x1F01FF, 0x03
PYTHON_313_FOLDER = [(0, INHERITS, FULL, "S-1-5-18"), (0, INHERITS, FULL, "S-1-5-32-544"),
                     (0, INHERITS, FULL, "S-1-3-4")]            # SYSTEM, Administrators, OWNER RIGHTS


@pytest.fixture
def windows(monkeypatch):
    """This machine made to answer as a Windows one; the icacls commands are recorded, not run."""
    ran: list[list[str]] = []
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(win_trust, "_owner_let_in", set())
    monkeypatch.setattr(win_trust, "current_user_sid", lambda: ME)
    monkeypatch.setattr(win_trust, "system_program", lambda name: "C:\\Windows\\System32\\" + name)
    monkeypatch.setattr(subprocess, "run", lambda argv, **kw: ran.append(list(argv)))
    return ran


def test_a_folder_that_does_not_name_the_user_gets_their_own_inheritable_entry(windows, tmp_path,
                                                                              monkeypatch):
    monkeypatch.setattr(win_trust, "read_security", lambda p: (ME, list(PYTHON_313_FOLDER), False))
    state._let_the_owner_in(tmp_path)
    assert windows == [["C:\\Windows\\System32\\icacls.exe", str(tmp_path), "/grant",
                        f"*{ME}:(OI)(CI)F", "/T", "/C", "/Q"]]
    state._let_the_owner_in(tmp_path)
    assert len(windows) == 1, "looked at once per process, not on every save"


@pytest.mark.parametrize("entry", [
    (0, INHERITS, 0x1200A9, ME),          # read and execute only: they could not replace a file
    (0, 0x00, FULL, ME),                  # full, but not inherited by the files below
    (0, INHERITS | 0x08, FULL, ME),       # inherit-only: does not apply to the folder itself
    (1, INHERITS, FULL, ME),              # a DENY entry is not a grant
])
def test_an_entry_that_would_not_keep_them_in_does_not_count(windows, tmp_path, monkeypatch, entry):
    monkeypatch.setattr(win_trust, "read_security",
                        lambda p: (ME, [*PYTHON_313_FOLDER, entry], False))
    state._let_the_owner_in(tmp_path)
    assert len(windows) == 1


def test_a_folder_that_already_names_them_is_left_alone(windows, tmp_path, monkeypatch):
    monkeypatch.setattr(win_trust, "read_security",
                        lambda p: (ME, [*PYTHON_313_FOLDER, (0, INHERITS, FULL, ME)], False))
    state._let_the_owner_in(tmp_path)
    assert windows == []


def test_icacls_is_never_run_by_bare_name(windows, tmp_path, monkeypatch):
    """PATH is the agent's. With no System32 path to hand, nothing is run at all."""
    monkeypatch.setattr(win_trust, "read_security", lambda p: (ME, list(PYTHON_313_FOLDER), False))
    monkeypatch.setattr(win_trust, "system_program", lambda name: None)
    state._let_the_owner_in(tmp_path)
    assert windows == []


def test_nothing_happens_where_there_are_no_access_lists(tmp_path, monkeypatch):
    if sys.platform == "win32":
        pytest.skip("Windows has them")
    monkeypatch.setattr(win_trust, "_owner_let_in", set())
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: pytest.fail("ran a command"))
    state.secure_dir(tmp_path / "s")
    assert win_trust._owner_let_in == set()


# ── the real thing, on Windows ────────────────────────────────────────────────────────────────────
def _names_me(path) -> bool:
    me = win_trust.current_user_sid()
    _owner, aces, _ = win_trust.read_security(str(path))
    return any(sid == me and typ == 0 and (mask & FULL) == FULL for typ, flags, mask, sid in aces or [])


@pytest.mark.skipif(sys.platform != "win32", reason="reads a real Windows access list")
def test_a_real_state_folder_and_a_file_made_in_it_name_this_account(tmp_path, monkeypatch):
    monkeypatch.setattr(win_trust, "_owner_let_in", set())
    me = win_trust.current_user_sid()
    assert me and me.startswith("S-1-5-"), me
    folder = state.secure_dir(tmp_path / "store")
    assert _names_me(folder), "the folder has no entry for this account"
    made = folder / "history.json"
    made.write_text("{}", encoding="utf-8")
    assert _names_me(made), "a file made in the folder did not inherit the entry"


@pytest.mark.skipif(sys.platform != "win32", reason="reads a real Windows access list")
def test_files_already_in_the_folder_are_repaired(tmp_path, monkeypatch):
    """What an elevated run left behind: files made before the folder named the user."""
    import os
    folder = tmp_path / "store"
    os.mkdir(folder, 0o700)                       # Python's own owner-only list, no entry for me
    old = folder / "guard-baseline.json"
    old.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(win_trust, "_owner_let_in", set())
    state.secure_dir(folder)
    assert _names_me(folder) and _names_me(old)


# ── what the locked-out person is told ────────────────────────────────────────────────────────────
def test_a_store_windows_will_not_open_names_the_elevated_run_and_the_fix(tmp_path, monkeypatch):
    """The laptop's scan said "restore from its backup" when no backup existed and the cause was
    an elevated run. Now the cause and the one-step fix are said."""
    import builtins

    from mcpgawk import history
    store = tmp_path / "history.json"
    store.write_text('{"servers": {}}', encoding="utf-8")
    real_open = builtins.open

    def refuse(file, *a, **k):
        if str(file) == str(store):
            raise PermissionError(13, "Permission denied", str(store))
        return real_open(file, *a, **k)

    monkeypatch.setattr(builtins, "open", refuse)
    monkeypatch.setattr(sys, "platform", "win32")
    _, err = history.load_checked(str(store))
    assert err and "Permission denied" in err and history.WINDOWS_ELEVATED_HINT in err
    assert "elevated" in err and "mcpgawk scan" in err

    monkeypatch.setattr(sys, "platform", "darwin")
    _, err = history.load_checked(str(store))
    assert err and "elevated" not in err, "the Windows cause is not said where it cannot be the cause"


def test_the_hint_reads_as_one_sentence_inside_the_callers_brackets():
    """Round 7 on the laptop: "...what you approved On Windows..." and an ending of ".)."."""
    from mcpgawk import history
    hint = history.WINDOWS_ELEVATED_HINT
    assert hint.startswith("; on Windows") and not hint.rstrip().endswith(".")
    assert "gives the file back" not in hint, "the file stays owned by Administrators"


def test_status_does_not_say_calls_are_only_logged_when_the_store_cannot_be_read():
    """The hook was denying; status said "calls are seen and logged, not checked"."""
    from mcpgawk import status
    text = status.render(hook_health={"claude-code": "ok"}, guard_path=None,
                         agents={"claude-code": 1}, baseline_total=0, pending=[],
                         behaviour_tools=None, enforce_available=False, last_activity=None,
                         baseline_error="the store could not be read (Permission denied)")
    assert "seen and logged, not checked" not in text
    # A call is "blocked", never "held" (FOUNDER, 27 Nov 2026).
    flat = " ".join(text.split())
    assert "cannot be read here" in flat, text
    assert "blocks every call to a server it cannot show is approved" in flat, text
    plain = status.render(hook_health={"claude-code": "ok"}, guard_path=None,
                          agents={"claude-code": 1}, baseline_total=0, pending=[],
                          behaviour_tools=None, enforce_available=False, last_activity=None)
    assert "cannot be read" not in plain


# ── the real two sessions of one account, on a Windows machine where this process is elevated ─────
# `runas /trustlevel:0x20000` starts a process as the SAME account with Administrators turned into
# a deny-only group: what an ordinary (not "Run as administrator") window has. Measured on the
# hosted Windows runner 2026-11-26 (workflow windows-probe): a file this elevated process makes in
# a Python owner-only folder is "Access is denied." to that session. That is the laptop's lock-out.
_CHILD = r'''
import subprocess, sys
target, result = sys.argv[1], sys.argv[2]
try:
    text = open(target, encoding="utf-8").read()
    out = "READ " + text
except Exception as exc:
    out = "ERR " + type(exc).__name__
who = subprocess.run(["whoami", "/groups"], capture_output=True, text=True).stdout
kind = [ln.strip() for ln in who.splitlines() if "S-1-5-32-544" in ln or "Mandatory Label" in ln]
open(result + ".session", "w", encoding="utf-8").write("\n".join(kind))
open(result, "w", encoding="utf-8").write(out)
'''


def _security(path) -> str:
    """Owner and access list as Windows prints them, for an assertion message."""
    acl = subprocess.run(["icacls", str(path)], capture_output=True, text=True).stdout.strip()
    owner, _aces, _ = win_trust.read_security(str(path))
    return f"owner {owner}\n{acl}"


def _elevated() -> bool:
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:                                     # noqa: BLE001
        return False


def _in_an_ordinary_session(script, target, result, timeout: float = 90) -> str:
    """Run `script target result` at basic trust level and return what it wrote."""
    import time
    parts = [sys.executable, str(script), str(target), str(result)]
    if any(" " in p or '"' in p for p in parts):
        pytest.skip("runas takes one command string; a path here has a space in it")
    done = subprocess.run(["runas", "/trustlevel:0x20000", " ".join(parts)],
                          capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stdout + done.stderr
    deadline = time.monotonic() + timeout                 # runas does not wait for the child
    while time.monotonic() < deadline:
        try:
            text = open(result, encoding="utf-8").read()
            if text:
                return text
        except OSError:
            pass
        time.sleep(0.25)
    raise AssertionError("the ordinary session wrote no result")


@pytest.mark.skipif(sys.platform != "win32", reason="needs Windows' two kinds of session")
def test_a_file_an_elevated_run_writes_stays_open_to_the_same_users_ordinary_session(
        tmp_path, monkeypatch):
    import os
    if not _elevated():
        pytest.skip("this process is not elevated, so it cannot make an Administrators-owned file")
    monkeypatch.setattr(win_trust, "_owner_let_in", set())

    store = state.secure_dir(tmp_path / "store")          # the product's folder
    script = store / "child.py"
    script.write_text(_CHILD, encoding="utf-8")
    (store / "history.json").write_text('{"servers": {}}', encoding="utf-8")

    bare = tmp_path / "bare"                              # the same folder without the fix
    os.mkdir(bare, 0o700)
    (bare / "history.json").write_text('{"servers": {}}', encoding="utf-8")

    # An elevated process started from cmd, PowerShell or Explorer makes files owned by the
    # Administrators group. One started from Git Bash does not (its runtime sets the token's
    # default owner to the user), and that is how the whole-suite job starts pytest: run
    # 45709318281 showed both files owned by the user, and the control read the file. So the
    # ownership an elevated run leaves is set here, on both files, whatever started this process.
    for made in (store / "history.json", bare / "history.json"):
        took = subprocess.run(["icacls", str(made), "/setowner", "*S-1-5-32-544"],
                              capture_output=True, text=True)
        assert took.returncode == 0, took.stdout + took.stderr

    locked = _in_an_ordinary_session(script, bare / "history.json", store / "bare-result.txt")
    session = (store / "bare-result.txt.session").read_text(encoding="utf-8")
    assert locked == "ERR PermissionError", (
        "the control did not reproduce the lock-out, so this test proves nothing here: " + locked
        + "\nthe ordinary session was:\n" + session
        + "\nthe bare folder: " + _security(bare)
        + "\nits file: " + _security(bare / "history.json")
        + "\nthe folder above: " + _security(tmp_path))
    got = _in_an_ordinary_session(script, store / "history.json", store / "store-result.txt")
    assert got == 'READ {"servers": {}}', got
