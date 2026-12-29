"""W17, Windows laptop 2026-12-15 (MEASURED): `uv tool install --force` failed "Access is denied"
because a Claude Code session still ran a `mcpgawk wrap` from the tool's folder; uv had removed
half of it and every MCP call was blocked. The upgrade line and `mcpgawk login` must name what is
running from the install, and say "cannot tell" in words that still name agent sessions.

The process table here is injected: the ctypes reads are Windows-only and are proven on the laptop.
"""
from __future__ import annotations

from collections import Counter
from unittest import mock

from mcpgawk import engine_fetch, install_holders, staleness

PREFIX = r"C:\Users\n\AppData\Roaming\uv\tools\mcpgawk"
LAUNCHER = PREFIX + r"\Scripts\mcpgawk.exe"
BASE_PY = r"C:\Users\n\AppData\Roaming\uv\python\cpython-3.12\python.exe"


def _run(parent, name, paths, me):
    return install_holders.holders(table=lambda: (parent, name), exe_path=paths.get,
                                   prefix=PREFIX, me=me)


def _laptop():
    """explorer(10) > claude(20) > mcpgawk launcher(30) > python(31)   <- the wrap that held it
       explorer(10) > terminal(40) > mcpgawk launcher(50) > python(51) <- this command"""
    parent = {10: 4, 20: 10, 30: 20, 31: 30, 40: 10, 50: 40, 51: 50}
    name = {10: "explorer", 20: "claude", 30: "mcpgawk", 31: "python", 40: "WindowsTerminal",
            50: "mcpgawk", 51: "python"}
    paths = {30: LAUNCHER, 31: BASE_PY, 50: LAUNCHER, 51: BASE_PY,
             20: r"C:\Users\n\.local\bin\claude.exe"}
    return parent, name, paths


def test_a_wrap_under_an_agent_session_is_found_and_named():
    parent, name, paths = _laptop()
    found = _run(parent, name, paths, me=51)
    assert found == Counter({"claude": 1})
    assert install_holders.said(found) == "Claude Code (running 1 copy of mcpgawk)"


def test_this_command_and_its_own_launcher_are_never_counted():
    parent, name, paths = _laptop()
    for pid in (30, 31):
        parent.pop(pid), name.pop(pid), paths.pop(pid)
    assert _run(parent, name, paths, me=51) == Counter()


def test_a_command_is_counted_once_not_once_per_process():
    """The launcher and an interpreter that also lives inside the install are one command."""
    parent, name, paths = _laptop()
    paths[31] = PREFIX + r"\Scripts\python.exe"
    assert _run(parent, name, paths, me=51) == Counter({"claude": 1})


def test_a_holder_no_agent_started_is_said_as_another_mcpgawk_process():
    parent, name, paths = _laptop()
    parent.update({60: 10, 61: 60})                  # the panel, started from the desktop
    name.update({60: "mcpgawk", 61: "python"})
    paths.update({60: LAUNCHER.upper(), 61: BASE_PY})    # Windows paths compare without case
    found = _run(parent, name, paths, me=51)
    assert found == Counter({"claude": 1, install_holders.NO_AGENT: 1})
    said = install_holders.said(found)
    assert "Claude Code (running 1 copy of mcpgawk)" in said and "1 other copy of mcpgawk (" in said


def test_a_folder_that_only_starts_with_the_same_letters_is_not_this_install():
    parent, name, paths = _laptop()
    paths[30] = PREFIX + r"-old\Scripts\mcpgawk.exe"
    assert _run(parent, name, paths, me=51) == Counter()


def test_a_process_list_that_cannot_be_read_is_cannot_tell_not_none_running():
    def boom():
        raise OSError("no process snapshot")
    assert install_holders.holders(table=boom, exe_path=lambda p: None, prefix=PREFIX, me=1) is None


def test_a_reused_process_id_never_hides_a_real_holder():
    """A parent id can belong to a process that exited and whose id was reused. Here the chain
    above this command loops back through the wrap: the wrap is still counted, and the walk ends."""
    parent, name, paths = _laptop()
    parent[10] = 31
    assert _run(parent, name, paths, me=51) == Counter({"claude": 1})


def test_a_copy_whose_path_cannot_be_read_is_cannot_tell():
    """An elevated mcpgawk window or a plane under another account: it may hold the install."""
    parent, name, paths = _laptop()
    for pid in (30, 31):
        parent.pop(pid), name.pop(pid), paths.pop(pid)
    parent[70], name[70] = 4, "pythonw"              # no path: not ours to read
    assert _run(parent, name, paths, me=51) is None
    name[70] = "svchost"                             # an unreadable stranger changes nothing
    assert _run(parent, name, paths, me=51) == Counter()


def test_off_windows_it_is_cannot_tell():
    assert install_holders.holders() is None         # this suite does not run on Windows


# ---- the upgrade line ------------------------------------------------------------------------

def _line(monkeypatch, found, live=True):
    monkeypatch.setattr(staleness.sys, "platform", "win32")
    monkeypatch.delenv(staleness.ENV_DISABLE, raising=False)
    # A Platform build (a source checkout is one) asks holders_named; the free build asks holders.
    named = None if found is None else install_holders.Named(found, ())
    with mock.patch.object(install_holders, "holders", lambda: found), \
         mock.patch.object(install_holders, "holders_named", lambda: named), \
         mock.patch.object(staleness, "_fetch_within_deadline", lambda fetch: "9.9.9"), \
         mock.patch.object(staleness, "version", lambda n: "0.1.33"):
        return staleness.currency_line(live=live)


def test_the_saved_report_and_the_every_run_line_never_list_what_runs_now(monkeypatch):
    """A report is read later, and the every-run line rides on the hook: both get the standing
    sentence, and neither reads the process list."""
    def never():
        raise AssertionError("the process list was read")
    monkeypatch.setattr(staleness.sys, "platform", "win32")
    monkeypatch.delenv(staleness.ENV_DISABLE, raising=False)
    with mock.patch.object(install_holders, "holders", never), \
         mock.patch.object(staleness, "_latest", lambda fetch: "9.9.9"), \
         mock.patch.object(staleness, "_fetch_within_deadline", lambda fetch: "9.9.9"), \
         mock.patch.object(staleness, "version", lambda n: "0.1.33"):
        assert "close every agent session" in staleness.currency_line()
        assert "close every agent session" in staleness.advisory()


def test_the_upgrade_line_names_the_agent_to_close(monkeypatch):
    line = _line(monkeypatch, Counter({"claude": 2}))
    assert "close these first: Claude Code (running 2 copies of mcpgawk)." in line
    assert "every MCP call blocked" in line


def test_the_upgrade_line_says_when_nothing_is_running(monkeypatch):
    line = _line(monkeypatch, Counter())
    assert "no other copy of mcpgawk is running right now" in line
    assert "close these first" not in line


def test_the_upgrade_line_names_agent_sessions_when_it_cannot_tell(monkeypatch):
    line = _line(monkeypatch, None)
    assert "close every agent session" in line and "the mcpgawk panel" in line


def test_a_detector_that_raises_never_costs_the_line(monkeypatch):
    monkeypatch.setattr(staleness.sys, "platform", "win32")
    monkeypatch.delenv(staleness.ENV_DISABLE, raising=False)

    def boom():
        raise RuntimeError("x")
    with mock.patch.object(install_holders, "holders", boom), \
         mock.patch.object(staleness, "_fetch_within_deadline", lambda fetch: "9.9.9"), \
         mock.patch.object(staleness, "version", lambda n: "0.1.33"):
        assert "close every agent session" in staleness.currency_line(live=True)


# ---- login, which reinstalls in place ---------------------------------------------------------

KEY = "gawk-beta.abc." + "0" * 32


def test_login_stops_before_fetching_while_the_install_is_held(capsys, tmp_path):
    def no_network(*a, **k):
        raise AssertionError("login reached the network while the install was held open")
    (tmp_path / "uv-receipt.toml").write_text("")
    with mock.patch.object(install_holders, "holders", lambda: Counter({"claude": 1})), \
         mock.patch.object(engine_fetch.sys, "prefix", str(tmp_path)), \
         mock.patch.object(engine_fetch, "looks_truncated", lambda k: False), \
         mock.patch.object(engine_fetch, "_post", no_network):
        code = engine_fetch.login_with_fetch(KEY)
    err = capsys.readouterr().err
    assert code == engine_fetch.EXIT_INCOMPLETE
    assert "close these first" in err and "Claude Code (running 1 copy of mcpgawk)" in err
    assert "Nothing changed on this machine." in err


def test_login_goes_ahead_when_nothing_holds_it_or_it_cannot_tell(tmp_path):
    (tmp_path / "uv-receipt.toml").write_text("")
    for found in (Counter(), None):
        with mock.patch.object(install_holders, "holders", lambda: found), \
             mock.patch.object(engine_fetch.sys, "prefix", str(tmp_path)):
            assert engine_fetch._held_open() == ""


def test_login_only_refuses_on_the_install_kind_that_was_measured(tmp_path):
    """Only `uv tool install --force` was measured to fail half-way. A pip or pipx install is not
    refused on a guess."""
    with mock.patch.object(install_holders, "holders", lambda: Counter({"claude": 1})), \
         mock.patch.object(engine_fetch.sys, "prefix", str(tmp_path)):
        assert engine_fetch._held_open() == ""
