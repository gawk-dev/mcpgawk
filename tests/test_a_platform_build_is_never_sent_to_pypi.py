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
WHEEL = "`uv tool install --force path/to/mcpgawk-<version>-py3-none-any.whl`"
HALF_WAY = (" While a copy runs, the upgrade fails half-way and leaves mcpgawk removed and every "
            "MCP call blocked.")

# 28 Dec 2026: an out-of-date Platform build reads short sentences. `mcpgawk --version` prints one
# to a line; the report and the line on every run join the same ones with a space.
PAID_STEPS = [
    "This is the mcpgawk Platform build. PyPI holds only the free build.",
    "If this machine runs a plane, do not upgrade from PyPI: follow " + GUIDE + ". To get the "
    "newer wheel, ask whoever sent you this wheel.",
    "Otherwise, with your licence key:",
    "1. Run `uv tool install --force mcpgawk` (or: pip install --upgrade mcpgawk).",
    "2. Run `mcpgawk login` and give your key, which fetches the Platform build again.",
    "Between the two steps this machine has the free build.",
]
PAID_HEAD = "OUT OF DATE: 9.9.9 is newer."
PAID_LINE = " ".join([PAID_HEAD] + PAID_STEPS)
EVERY_RUN_HEAD = "mcpgawk 9.9.9 is out (you have 0.1.107)."

STOP = "Stop the plane."
STOP_CANNOT_TELL = ("Stop the plane and close every agent session (Claude Code, Codex and the "
                    "like), the mcpgawk panel and any other window running mcpgawk." + HALF_WAY)


def _host_steps(path, stop=STOP):
    return [
        f"This is the mcpgawk Platform build and this machine has a plane's data at {path}. "
        "Do not upgrade from PyPI: PyPI holds the free build, which cannot run the plane.",
        "1. Get the newer Platform wheel: ask whoever sent you this wheel.",
        "2. Disable any scheduled task or service that starts the plane. One that restarts on "
        "failure starts the plane again during the upgrade.",
        "3. " + stop,
        "4. Install the newer wheel the same way you installed this one, naming the wheel file. "
        "For an install made with `uv tool`: " + WHEEL + ".",
        "5. Run `mcpgawk --version` to check. Then enable the task or service again and start "
        "the plane with the same `--data` folder.",
        "The guide: " + GUIDE + ".",
    ]


def _no_pypi_command(said):
    """The only install command a plane's host reads names a wheel FILE. Never the bare package
    name, which is the PyPI command that removed the plane on 25 Dec 2026."""
    assert "uv tool install --force mcpgawk`" not in said, said
    assert "uv tool install --force mcpgawk " not in said, said
    assert said.count("uv tool install") == said.count(WHEEL) == 1, said
    assert "pip install" not in said and "mcpgawk login" not in said, said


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


def _named(found, serving=()):
    """What holders_named gives for `found`: None when it cannot tell."""
    return None if found is None else install_holders.Named(found, tuple(serving))


def _line(monkeypatch, platform="darwin", live=False, found=None, serving=(),
          several_lines=False):
    monkeypatch.setattr(staleness.sys, "platform", platform)
    monkeypatch.delenv(staleness.ENV_DISABLE, raising=False)
    with mock.patch.object(install_holders, "holders", lambda: found), \
         mock.patch.object(install_holders, "holders_named",
                           lambda: _named(found, serving)), \
         mock.patch.object(staleness, "_fetch_within_deadline", lambda fetch: "9.9.9"), \
         mock.patch.object(staleness, "_latest", lambda fetch: "9.9.9"), \
         mock.patch.object(staleness, "version", lambda n: "0.1.107"):
        return (staleness.currency_line(live=live, several_lines=several_lines),
                staleness.advisory())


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
    assert every_run == " ".join([EVERY_RUN_HEAD] + PAID_STEPS)
    # A host reads "do not" before it reads a command.
    assert line.index("do not upgrade from PyPI") < line.index("uv tool install")
    assert "purchase email" not in line          # a trial user has none


def test_a_platform_build_on_a_planes_host_is_given_no_pypi_command(paid, plane_data,
                                                                    monkeypatch):
    line, every_run = _line(monkeypatch)
    assert line == " ".join([PAID_HEAD] + _host_steps(plane_data))
    assert every_run == " ".join([EVERY_RUN_HEAD] + _host_steps(plane_data))
    for said in (line, every_run):
        _no_pypi_command(said)
        assert "purchase email" not in said
        # The order that worked on the Windows host, 25 and 26 Dec 2026.
        order = [said.index(w) for w in ("Disable any scheduled task", "Stop the plane",
                                         "Install the newer wheel", "to check", "enable the task",
                                         "start the plane")]
        assert order == sorted(order), said


def test_the_wheel_command_is_in_both_messages():
    assert WHEEL in staleness.STEP_INSTALL and WHEEL in cli.PLANE_DATA_HERE_NO_PLATFORM


def test_the_wheel_command_is_the_one_the_guide_gives():
    root = os.path.join(os.path.dirname(__file__), "..")
    if not os.path.isfile(os.path.join(root, "src", "gawk_platform", "__init__.py")):
        pytest.skip("the plane guide is not in the public repository, where this suite also runs")
    guide = open(os.path.join(root, "docs", "plane-self-hosting.md"), encoding="utf-8").read()
    assert WHEEL in " ".join(guide.split())


def test_a_path_is_printed_as_one_plain_line(paid, tmp_path, monkeypatch):
    monkeypatch.setattr(staleness, "_plane_folder", lambda: "/srv/plane\x1b[2J\ndata")
    line, _ = _line(monkeypatch)
    assert "a plane's data at /srv/plane?[2J?data." in line


# ---- one line, or several: every reader of the two functions ------------------------------------
# The readers are `mcpgawk --version` (cli._Version: several lines), the saved report
# (report._environment, report.render_summary: one line) and the line on every run
# (cli._staleness_advisory, stderr: one line). Nothing else calls currency_line or advisory.

def test_only_the_asked_for_form_has_several_lines(paid, plane_data, monkeypatch):
    for platform, live in (("darwin", False), ("win32", False), ("win32", True)):
        one, every_run = _line(monkeypatch, platform, live=live)
        several, _ = _line(monkeypatch, platform, live=live, several_lines=True)
        assert "\n" not in one and "\n" not in every_run
        assert several.split("\n")[0] == PAID_HEAD
        assert several.replace("\n", " ") == one          # the same sentences, never other words


def test_a_free_install_reads_one_line_whichever_form_is_asked_for(free, monkeypatch):
    for platform in ("darwin", "win32"):
        one, _ = _line(monkeypatch, platform)
        several, _ = _line(monkeypatch, platform, several_lines=True)
        assert several == one and "\n" not in one


def test_the_line_on_every_run_is_one_line_on_stderr(paid, plane_data, monkeypatch, capsys):
    monkeypatch.delenv(staleness.ENV_DISABLE, raising=False)
    monkeypatch.setattr(staleness.sys, "platform", "win32")
    with mock.patch.object(staleness, "_latest", lambda fetch: "9.9.9"), \
         mock.patch.object(staleness, "version", lambda n: "0.1.107"):
        cli._staleness_advisory()
    out, err = capsys.readouterr()
    assert out == ""
    assert err == " ".join([EVERY_RUN_HEAD] + _host_steps(plane_data, STOP_CANNOT_TELL)) + "\n"
    assert err.count("\n") == 1


def test_the_saved_report_holds_one_line(paid, plane_data, monkeypatch):
    import json
    from mcpgawk import report
    monkeypatch.delenv(staleness.ENV_DISABLE, raising=False)
    with mock.patch.object(staleness, "_fetch_within_deadline", lambda fetch: "9.9.9"), \
         mock.patch.object(staleness, "version", lambda n: "0.1.107"):
        _section, name, body = report._environment()
    currency = json.loads(body)["currency"]
    assert "\n" not in currency
    assert currency.startswith(PAID_HEAD + " This is the mcpgawk Platform build and this machine "
                               "has a plane's data at ")
    assert currency.endswith("The guide: " + GUIDE + ".")
    # The summary a tester pastes into an email gives each key one row.
    bundle = report.Bundle()
    bundle.files[name] = body
    rows = [r for r in report.render_summary(bundle).split("\n") if "currency" in r]
    assert len(rows) == 1 and rows[0].endswith("The guide: " + GUIDE + ".")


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


def _printed(lines):
    return "mcpgawk 0.1.107\n" + "".join(f"  {said}\n" for said in lines)


def test_version_on_a_platform_build(paid, monkeypatch, capsys):
    assert _version(monkeypatch, capsys) == _printed([PAID_HEAD] + PAID_STEPS)


def test_version_on_a_platform_build_that_hosts_a_plane(paid, plane_data, monkeypatch, capsys):
    out = _version(monkeypatch, capsys)
    assert out == _printed([PAID_HEAD] + _host_steps(plane_data))
    longest = max(len(said) for said in out.split("\n"))
    assert longest - len(plane_data) < 200           # it was one line of about 900 characters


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


TASK = (" A scheduled task or service that starts the plane is not a running copy and is not in "
        "that list: disable it before the upgrade and enable it again afterwards. One that "
        "restarts on failure starts the plane again during the upgrade.")
TASK_ALONE = (" A scheduled task or service that starts the plane is not a running copy: disable "
              "it before the upgrade and enable it again afterwards. One that restarts on failure "
              "starts the plane again during the upgrade.")
NO_AGENT = install_holders.NO_AGENT


def test_on_windows_a_platform_build_names_plane_serve_and_the_task_that_starts_it(paid,
                                                                                   monkeypatch):
    # The copy was not recognised as the plane: the words say what it may be.
    line, _ = _line(monkeypatch, "win32", live=True, found=Counter({NO_AGENT: 1}))
    assert line == (
        PAID_LINE + " On Windows, close these first: 1 copy of mcpgawk (the panel, a "
        "running `mcpgawk plane serve`, or a window left running)." + HALF_WAY + TASK)
    # It could: the plane is named, with its process id.
    line, _ = _line(monkeypatch, "win32", live=True, found=Counter(), serving=(16352,))
    assert line == (PAID_LINE + " On Windows, close these first: a running `mcpgawk plane serve` "
                    "(process 16352)." + HALF_WAY + TASK)
    line, _ = _line(monkeypatch, "win32", live=True, found=Counter())
    assert line == (
        PAID_LINE + " On Windows, no other copy of mcpgawk is running right now. Keep "
        "agent sessions (Claude Code, Codex and the like) closed until the upgrade finishes."
        + TASK_ALONE)
    cannot_tell = (" On Windows, close every agent session (Claude Code, Codex and the like), the "
                   "mcpgawk panel, a running `mcpgawk plane serve` and any other window running "
                   "mcpgawk first." + HALF_WAY + TASK_ALONE)
    line, every_run = _line(monkeypatch, "win32", live=True, found=None)
    assert line == PAID_LINE + cannot_tell
    assert every_run.endswith(cannot_tell)
    for said in (TASK, TASK_ALONE):
        assert "stop it" not in said             # a task that restarts on failure starts it again


# ---- a plane's host on Windows: the plane is named, with its process id -------------------------

def _host_on_windows(monkeypatch, plane_data, **found):
    several, _ = _line(monkeypatch, "win32", live=True, several_lines=True, **found)
    lines = several.split("\n")
    stop = lines[4]
    assert lines == [PAID_HEAD] + _host_steps(plane_data, stop[len("3. "):])
    _no_pypi_command(several)
    return stop


def test_a_planes_host_on_windows_is_told_which_process_is_the_plane(paid, plane_data,
                                                                     monkeypatch):
    assert _host_on_windows(monkeypatch, plane_data, found=Counter(), serving=(16352,)) == (
        "3. Stop the plane and close every other copy of mcpgawk. Found now: a running "
        "`mcpgawk plane serve` (process 16352)." + HALF_WAY)


def test_other_copies_are_listed_apart_from_the_plane(paid, plane_data, monkeypatch):
    stop = _host_on_windows(monkeypatch, plane_data, found=Counter({"claude": 2, NO_AGENT: 1}),
                            serving=(16352,))
    # The other copy keeps the words that include a plane: a second plane, started in a way the
    # command line does not show, must not be said to be something else.
    assert stop == (
        "3. Stop the plane and close every other copy of mcpgawk. Found now: Claude Code "
        "(running 2 copies of mcpgawk), a running `mcpgawk plane serve` (process 16352), 1 other "
        "copy of mcpgawk (the panel, a running `mcpgawk plane serve`, or a window left running)."
        + HALF_WAY)


def test_a_copy_that_is_not_recognised_keeps_the_words_for_what_it_may_be(paid, plane_data,
                                                                          monkeypatch):
    stop = _host_on_windows(monkeypatch, plane_data, found=Counter({NO_AGENT: 1}))
    assert stop == (
        "3. Stop the plane and close every other copy of mcpgawk. Found now: 1 copy of mcpgawk "
        "(the panel, a running `mcpgawk plane serve`, or a window left running)." + HALF_WAY)


def test_a_planes_host_on_windows_with_nothing_running_or_nothing_readable(paid, plane_data,
                                                                           monkeypatch):
    assert _host_on_windows(monkeypatch, plane_data, found=Counter()) == (
        "3. Stop the plane if it is running. No copy of mcpgawk was found running from this "
        "install just now. Keep agent sessions (Claude Code, Codex and the like) closed until the "
        "upgrade finishes.")
    assert _host_on_windows(monkeypatch, plane_data, found=None) == "3. " + STOP_CANNOT_TELL
    # Not asked at a terminal: no process is read at all.
    with mock.patch.object(install_holders, "_outermost", side_effect=AssertionError("read")):
        line, every_run = _line(monkeypatch, "win32", live=False, found=Counter())
    assert "3. " + STOP_CANNOT_TELL in line and "3. " + STOP_CANNOT_TELL in every_run


def test_reading_the_command_lines_can_fail_and_the_line_is_still_printed(paid, plane_data,
                                                                          monkeypatch):
    def boom():
        raise OSError("no")
    monkeypatch.setattr(staleness.sys, "platform", "win32")
    monkeypatch.delenv(staleness.ENV_DISABLE, raising=False)
    def swept_twice():
        raise AssertionError("the process list was read a second time")
    with mock.patch.object(install_holders, "holders_named", lambda: None), \
         mock.patch.object(install_holders, "holders", swept_twice), \
         mock.patch.object(staleness, "_fetch_within_deadline", lambda fetch: "9.9.9"), \
         mock.patch.object(staleness, "version", lambda n: "0.1.107"):
        assert "3. " + STOP_CANNOT_TELL in staleness.currency_line(live=True)
    with mock.patch.object(install_holders, "holders_named", boom), \
         mock.patch.object(install_holders, "holders", lambda: Counter({NO_AGENT: 1})), \
         mock.patch.object(staleness, "_fetch_within_deadline", lambda fetch: "9.9.9"), \
         mock.patch.object(staleness, "version", lambda n: "0.1.107"):
        line = staleness.currency_line(live=True)
        assert "Found now: 1 copy of mcpgawk (the panel, a running `mcpgawk plane serve`, or a " \
               "window left running)." in line
        with mock.patch.object(install_holders, "holders", boom):
            assert "3. " + STOP_CANNOT_TELL in staleness.currency_line(live=True)


def _read(command_lines):
    parent, name, paths = _plane_serve_and_this_command()
    return install_holders.holders_named(table=lambda: (parent, name), exe_path=paths.get,
                                         prefix=PREFIX, me=51, command_line=command_lines)


def test_the_command_line_tells_a_plane_from_another_copy():
    serve = {60: LAUNCHER + r" plane serve --data C:\mcpgawk-plane\data"}
    assert _read(serve.get) == install_holders.Named(Counter(), (60,))
    # uv's launcher can be the unreadable one: the interpreter under it is read too.
    under = {61: f'"{BASE_PY}" "{LAUNCHER}" plane serve --data D:\\p'}
    assert _read(under.get) == install_holders.Named(Counter(), (60,))
    panel = {60: LAUNCHER + " panel", 61: BASE_PY + " " + LAUNCHER + " panel"}
    # Read and not matched, or not read: either way it stays among the copies that may be a plane.
    for other in (panel.get, lambda pid: None):
        named = _read(other)
        assert named == install_holders.Named(Counter({NO_AGENT: 1}), ())
        assert install_holders.said(named.found, plane=True, serving=named.serving) == (
            "1 copy of mcpgawk (the panel, a running `mcpgawk plane serve`, or a window left "
            "running)")

    def boom(pid):
        raise OSError("access denied")
    assert _read(boom) == install_holders.Named(Counter({NO_AGENT: 1}), ())
    # Only a copy and what it started are asked: here the launcher and its interpreter.
    asked = []
    _read(lambda pid: asked.append(pid))
    assert sorted(asked) == [60, 61]


def test_only_the_two_words_after_the_command_count_as_plane_serve():
    yes = [r"C:\t\Scripts\mcpgawk.exe plane serve --data C:\d",
           r'"C:\Users\First Last\t\Scripts\mcpgawk.exe" plane serve',
           r"C:\py\python.exe C:\t\Scripts\mcpgawk-script.py plane serve",
           "python -m mcpgawk plane serve", "MCPGAWK.EXE PLANE SERVE"]
    no = [None, "", "mcpgawk plane machines", "mcpgawk panel", "mcpgawk plane",
          r'mcpgawk wrap --data "C:\plane serve" x', "mcpgawk scan plane serve",
          "notepad plane serve"]
    assert [install_holders.is_plane_serve(c) for c in yes] == [True] * len(yes)
    assert [install_holders.is_plane_serve(c) for c in no] == [False] * len(no)


def test_two_planes_are_both_named_and_the_command_line_is_never_printed():
    assert install_holders.said(Counter(), plane=True, serving=(7, 9)) == (
        "2 running `mcpgawk plane serve` (processes 7 and 9)")
    assert install_holders.said(Counter(), plane=True, serving=(7, 9, 11)) == (
        "3 running `mcpgawk plane serve` (processes 7, 9 and 11)")
    named = _read({60: LAUNCHER + r" plane serve --data C:\secret-folder"}.get)
    assert "secret-folder" not in install_holders.said(named.found, plane=True,
                                                       serving=named.serving)


def test_off_windows_no_process_is_asked_for_anything():
    assert install_holders.holders_named() is None       # this suite does not run on Windows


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
            "Platform build that runs the plane is not installed here: this is the free build. To "
            "put it back:\n"
            "- With a licence key: run `mcpgawk login` and give it. That fetches the Platform "
            "build and installs it here.\n"
            "- With a Platform wheel and a licence file: install the wheel again, naming the "
            "wheel file. For an install made with `uv tool`: " + WHEEL + ". If you no longer "
            "have the wheel, ask whoever sent it to you. The guide: docs/plane-self-hosting.md, "
            "section \"Upgrade\".\n"
            "Then run this command again. This command changed nothing in that folder.")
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
