"""25 Dec 2026, a Windows laptop that hosts an organisation plane from the Platform wheel.

`mcpgawk --version` said OUT OF DATE and gave the PyPI install command. PyPI holds only the free
build: following the line replaced the Platform build and removed the plane, and it failed half-way
first because `mcpgawk plane serve` was running from the install. Afterwards the free build told the
host that "this laptop reports to the plane at ...".

Each test here asserts the whole line a person reads. Windows itself is not run by this suite: the
process list is injected, as in test_a_windows_upgrade_names_what_holds_the_install.py.
"""
from __future__ import annotations

import os
import sys
from collections import Counter
from unittest import mock

import pytest

from mcpgawk import cli, install_holders, org_send, plane_host, staleness

FREE_LINE = ("OUT OF DATE — 9.9.9 is newer. Upgrade: "
             "uv tool install --force mcpgawk   (or: pip install --upgrade mcpgawk)")
FREE_WINDOWS = (" On Windows, close every agent session (Claude Code, Codex and the like), the "
                "mcpgawk panel and any other window running mcpgawk first. While a copy runs, the "
                "upgrade fails half-way and leaves mcpgawk removed and every MCP call blocked.")
GUIDE = 'docs/plane-self-hosting.md, section "Upgrade"'
PAID_HOW = ("This is the mcpgawk Platform build. PyPI holds only the free build. If this machine "
            "runs a plane, do not upgrade from PyPI: read " + GUIDE + ". Otherwise, with your "
            "licence key: run `uv tool install --force mcpgawk` (or: pip install --upgrade "
            "mcpgawk), then `mcpgawk login` and give your key, which fetches the Platform build "
            "again. Between the two steps this machine has the free build.")
PAID_LINE = "OUT OF DATE: 9.9.9 is newer. " + PAID_HOW


def _host_how(path):
    return (f"This is the mcpgawk Platform build and this machine has a plane's data at {path}. "
            "Do not upgrade from PyPI: PyPI holds the free build, which cannot run the plane. "
            "Stop the plane, install the newer Platform wheel over this one (" + GUIDE + "), then "
            "start it again. To get the wheel, reply to your purchase email.")


HALF_WAY = (" While a copy runs, the upgrade fails half-way and leaves mcpgawk removed and every "
            "MCP call blocked.")


@pytest.fixture(autouse=True)
def _own_record(tmp_path, monkeypatch):
    """Each test has its own record of a plane's folder, and starts with none."""
    monkeypatch.setattr(plane_host, "record_path", lambda: str(tmp_path / "state" / "plane-host.json"))


@pytest.fixture
def free(monkeypatch):
    """The free build as PyPI serves it: the Platform package is not findable."""
    monkeypatch.setitem(sys.modules, "gawk_platform", None)
    monkeypatch.setitem(sys.modules, "gawk_platform.cli", None)
    assert plane_host.paid_build() is False


@pytest.fixture
def paid(monkeypatch):
    monkeypatch.setattr(plane_host, "paid_build", lambda: True)


@pytest.fixture
def plane_data(tmp_path):
    folder = tmp_path / "plane-data"
    folder.mkdir()
    (folder / plane_host.DB_FILE).write_bytes(b"")
    plane_host.note(folder)
    return str(folder)


def _line(monkeypatch, platform="darwin", live=False, found=None):
    monkeypatch.setattr(staleness.sys, "platform", platform)
    monkeypatch.delenv(staleness.ENV_DISABLE, raising=False)
    with mock.patch.object(install_holders, "holders", lambda: found), \
         mock.patch.object(staleness, "_fetch_within_deadline", lambda fetch: "9.9.9"), \
         mock.patch.object(staleness, "_latest", lambda fetch: "9.9.9"), \
         mock.patch.object(staleness, "version", lambda n: "0.1.107"):
        return staleness.currency_line(live=live), staleness.advisory()


# ---- the out-of-date line: free, Platform, Platform on a plane's host ---------------------------

def test_a_free_install_reads_the_line_it_always_read(free, monkeypatch):
    line, every_run = _line(monkeypatch)
    assert line == FREE_LINE
    assert every_run == ("mcpgawk 9.9.9 is out (you have 0.1.107) — a stale scanner misses what "
                         "newer checks catch. Upgrade: uv tool install --force mcpgawk")
    line, every_run = _line(monkeypatch, platform="win32")
    assert line == FREE_LINE + FREE_WINDOWS
    assert every_run.endswith("Upgrade: uv tool install --force mcpgawk" + FREE_WINDOWS)


def test_a_platform_build_with_no_plane_known_is_told_the_two_steps(paid, monkeypatch):
    line, every_run = _line(monkeypatch)
    assert line == PAID_LINE
    assert every_run == "mcpgawk 9.9.9 is out (you have 0.1.107). " + PAID_HOW
    # A host reads "do not" before it reads a command.
    assert line.index("do not upgrade from PyPI") < line.index("uv tool install")


def test_a_platform_build_on_a_planes_host_is_given_no_pypi_command(paid, plane_data,
                                                                    monkeypatch):
    line, every_run = _line(monkeypatch)
    assert line == "OUT OF DATE: 9.9.9 is newer. " + _host_how(plane_data)
    assert every_run == "mcpgawk 9.9.9 is out (you have 0.1.107). " + _host_how(plane_data)
    for said in (line, every_run):
        assert "uv tool install" not in said and "pip install" not in said, said
        assert "mcpgawk login" not in said, said


def test_a_path_is_printed_as_one_plain_line(paid, tmp_path, monkeypatch):
    monkeypatch.setattr(staleness, "_plane_folder", lambda: "/srv/plane\x1b[2J\ndata")
    line, _ = _line(monkeypatch)
    assert "a plane's data at /srv/plane?[2J?data." in line


# ---- `mcpgawk --version` itself -----------------------------------------------------------------

def _version(monkeypatch, capsys):
    monkeypatch.setattr(staleness.sys, "platform", "darwin")
    monkeypatch.delenv(staleness.ENV_DISABLE, raising=False)
    with mock.patch.object(staleness, "_fetch_within_deadline", lambda fetch: "9.9.9"), \
         mock.patch.object(staleness, "version", lambda n: "0.1.107"), \
         mock.patch.object(cli, "_installed_version", lambda: "0.1.107"):
        with pytest.raises(SystemExit) as done:
            cli.main(["--version"])
    assert done.value.code == 0
    return capsys.readouterr().out


def test_version_on_a_free_install(free, monkeypatch, capsys):
    assert _version(monkeypatch, capsys) == f"mcpgawk 0.1.107\n  {FREE_LINE}\n"


def test_version_on_a_platform_build(paid, monkeypatch, capsys):
    assert _version(monkeypatch, capsys) == f"mcpgawk 0.1.107\n  {PAID_LINE}\n"


def test_version_on_a_platform_build_that_hosts_a_plane(paid, plane_data, monkeypatch, capsys):
    assert _version(monkeypatch, capsys) == (
        f"mcpgawk 0.1.107\n  OUT OF DATE: 9.9.9 is newer. {_host_how(plane_data)}\n")


# ---- which build this is ------------------------------------------------------------------------

def test_an_empty_folder_left_behind_is_not_the_platform_build(tmp_path, monkeypatch):
    """A half-removed install can leave `gawk_platform/` with nothing in it. Python finds it (a
    namespace package); it runs nothing."""
    import importlib.machinery
    (tmp_path / "gawk_platform").mkdir()
    spec = importlib.machinery.PathFinder.find_spec("gawk_platform", [str(tmp_path)])
    assert spec is not None and spec.origin is None      # findable, with no file behind it
    monkeypatch.setattr(plane_host.importlib.util, "find_spec", lambda name: spec)
    assert plane_host.paid_build() is False


def test_a_real_package_is_the_platform_build(tmp_path, monkeypatch):
    import importlib.machinery
    (tmp_path / "gawk_platform").mkdir()
    (tmp_path / "gawk_platform" / "__init__.py").write_text("", encoding="utf-8")
    spec = importlib.machinery.PathFinder.find_spec("gawk_platform", [str(tmp_path)])
    monkeypatch.setattr(plane_host.importlib.util, "find_spec", lambda name: spec)
    assert plane_host.paid_build() is True


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_the_record_is_readable_by_its_owner_only(tmp_path):
    plane_host.note(tmp_path)
    assert os.stat(plane_host.record_path()).st_mode & 0o777 == 0o600


# ---- what to close on Windows -------------------------------------------------------------------

PREFIX = r"C:\Users\n\AppData\Roaming\uv\tools\mcpgawk"
LAUNCHER = PREFIX + r"\Scripts\mcpgawk.exe"
BASE_PY = r"C:\Users\n\AppData\Roaming\uv\python\cpython-3.12\python.exe"


def _plane_serve_and_this_command():
    """explorer(10) > terminal(40) > mcpgawk(60) > python(61)   <- `mcpgawk plane serve`
       explorer(10) > terminal(41) > mcpgawk(50) > python(51)   <- this command"""
    parent = {10: 4, 40: 10, 41: 10, 60: 40, 61: 60, 50: 41, 51: 50}
    name = {10: "explorer", 40: "WindowsTerminal", 41: "WindowsTerminal", 60: "mcpgawk",
            61: "python", 50: "mcpgawk", 51: "python"}
    paths = {60: LAUNCHER, 61: BASE_PY, 50: LAUNCHER, 51: BASE_PY}
    return parent, name, paths


def test_a_running_plane_serve_is_found_as_a_copy_no_agent_started():
    parent, name, paths = _plane_serve_and_this_command()
    found = install_holders.holders(table=lambda: (parent, name), exe_path=paths.get,
                                    prefix=PREFIX, me=51)
    assert found == Counter({install_holders.NO_AGENT: 1})
    assert install_holders.said(found) == "1 copy of mcpgawk (the panel, or a window left running)"
    assert install_holders.said(found, plane=True) == (
        "1 copy of mcpgawk (the panel, a running `mcpgawk plane serve`, or a window left running)")


def test_a_plane_under_another_account_is_cannot_tell_never_none_running():
    """A plane a scheduled task starts under another account: its path cannot be read."""
    parent, name, paths = _plane_serve_and_this_command()
    paths.pop(60), paths.pop(61)
    assert install_holders.holders(table=lambda: (parent, name), exe_path=paths.get,
                                   prefix=PREFIX, me=51) is None


def test_on_windows_a_platform_build_names_plane_serve_and_the_task_that_starts_it(paid,
                                                                                   monkeypatch):
    line, _ = _line(monkeypatch, "win32", live=True, found=Counter({install_holders.NO_AGENT: 1}))
    assert line == (
        PAID_LINE + " On Windows, close these first: 1 copy of mcpgawk (the panel, a "
        "running `mcpgawk plane serve`, or a window left running)." + HALF_WAY +
        " A scheduled task or service that starts the plane is not a running copy and is not in "
        "that list: stop it too, or it starts the plane again during the upgrade.")
    task_alone = (" A scheduled task or service that starts the plane is not a running copy: stop "
                  "it too, or it starts the plane during the upgrade.")
    line, _ = _line(monkeypatch, "win32", live=True, found=Counter())
    assert line == (
        PAID_LINE + " On Windows, no other copy of mcpgawk is running right now. Keep "
        "agent sessions (Claude Code, Codex and the like) closed until the upgrade finishes."
        + task_alone)
    cannot_tell = (" On Windows, close every agent session (Claude Code, Codex and the like), the "
                   "mcpgawk panel, a running `mcpgawk plane serve` and any other window running "
                   "mcpgawk first." + HALF_WAY + task_alone)
    line, every_run = _line(monkeypatch, "win32", live=True, found=None)
    assert line == PAID_LINE + cannot_tell
    assert every_run.endswith(cannot_tell)


def test_on_windows_a_free_install_with_no_plane_data_reads_the_same_words_as_before(
        free, monkeypatch):
    line, _ = _line(monkeypatch, "win32", live=True, found=Counter({install_holders.NO_AGENT: 1}))
    assert line == (FREE_LINE + " On Windows, close these first: 1 copy of mcpgawk (the panel, or "
                    "a window left running)." + HALF_WAY)
    line, _ = _line(monkeypatch, "win32", live=True, found=Counter())
    assert line == (FREE_LINE + " On Windows, no other copy of mcpgawk is running right now. Keep "
                    "agent sessions (Claude Code, Codex and the like) closed until the upgrade "
                    "finishes.")


def test_on_windows_a_free_install_beside_a_planes_data_reads_the_free_words(free, plane_data,
                                                                            monkeypatch):
    """The free build runs no plane: it is not told to close one."""
    line, every_run = _line(monkeypatch, "win32", live=True,
                            found=Counter({install_holders.NO_AGENT: 1}))
    assert line == (FREE_LINE + " On Windows, close these first: 1 copy of mcpgawk (the panel, or "
                    "a window left running)." + HALF_WAY)
    assert every_run.endswith("Upgrade: uv tool install --force mcpgawk" + FREE_WINDOWS)


# ---- `mcpgawk plane ...` on the free build ------------------------------------------------------

def _plane(argv, capsys):
    rc = cli.main(argv)
    return rc, capsys.readouterr().err.strip()


def test_the_free_build_on_a_planes_host_says_the_data_is_here_and_how_to_restore(
        free, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(org_send, "plane", lambda: "https://plane.example.com")
    data = tmp_path / "plane-data"
    data.mkdir()
    (data / plane_host.DB_FILE).write_bytes(b"")
    want = (f"mcpgawk plane: not run. This machine has a plane's data at {data}, but the mcpgawk "
            "Platform build that runs the plane is not installed here: this is the free build. If "
            "you have a licence key, run `mcpgawk login` and give it: that fetches the Platform "
            "build and installs it here. If you installed from a Platform wheel and a licence "
            "file, install the wheel again (docs/plane-self-hosting.md, section \"Upgrade\"). Then "
            "run this command again. This command changed nothing in that folder.")
    for argv in (["plane", "serve", "--data", str(data)], ["plane", "serve", f"--data={data}"]):
        rc, err = _plane(argv, capsys)
        assert (rc, err) == (3, want)
    assert "reports to the plane" not in want
    assert os.listdir(data) == [plane_host.DB_FILE]


def test_the_free_build_finds_the_folder_the_plane_recorded_when_none_is_typed(
        free, plane_data, monkeypatch, capsys):
    monkeypatch.setattr(org_send, "plane", lambda: "https://plane.example.com")
    rc, err = _plane(["plane", "machines"], capsys)
    assert rc == 3
    assert err.startswith(f"mcpgawk plane: not run. This machine has a plane's data at {plane_data},")
    assert "reports to the plane" not in err


def test_a_laptop_that_only_reports_to_a_plane_reads_what_it_read_before(free, tmp_path,
                                                                         monkeypatch, capsys):
    monkeypatch.setattr(org_send, "plane", lambda: "https://plane.example.com")
    empty = tmp_path / "not-a-plane"
    empty.mkdir()
    rc, err = _plane(["plane", "serve", "--data", str(empty)], capsys)
    assert (rc, err) == (3, (
        "mcpgawk plane: not run. The plane is not installed on this machine. This laptop reports "
        "to the plane at https://plane.example.com; run plane commands on the machine that hosts "
        "it. To run a plane for your organisation you need mcpgawk Platform: "
        "https://mcp.gawk.dev/pricing.html"))


def test_a_machine_with_no_plane_at_all_reads_what_it_read_before(free, monkeypatch, capsys):
    monkeypatch.setattr(org_send, "plane", lambda: None)
    rc, err = _plane(["plane", "machines"], capsys)
    assert (rc, err) == (3, (
        "mcpgawk plane: not run. The plane is not installed on this machine. It runs on the server "
        "your organisation set up for it; run plane commands there. To run a plane for your "
        "organisation you need mcpgawk Platform: https://mcp.gawk.dev/pricing.html"))


def test_a_record_of_a_folder_that_no_longer_holds_a_plane_counts_for_nothing(tmp_path):
    gone = tmp_path / "gone"
    plane_host.note(gone)
    assert plane_host.data_folder() is None
    assert plane_host.data_folder(["serve", "--data", str(gone)]) is None
