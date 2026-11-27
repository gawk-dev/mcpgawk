"""The 15-minute job that puts a removed guard hook back while nothing else is running.

`hook_watch` repairs only when `mcpgawk status` or the panel runs. This is the standing half
(FOUNDER 2026-11-20 "yes"): one job in the USER'S OWN account, a macOS LaunchAgent or a systemd user
timer, that runs `mcpgawk guard watch` every 900 seconds. No sudo, nothing outside the home, and it
is installed only by `mcpgawk guard watch --install`: standing configuration is a person's choice.

On Windows it is a Task Scheduler task in the person's own account, added by mcpgawk itself
(FOUNDER 2026-11-27 "go with a", W33): a printed line to paste "in an ordinary window" was typed
twice into an administrator window on the laptop (round 12), and a task added from an elevated
window belongs to Administrators, which the person's own window cannot remove (round 11).
mcpgawk can see its own elevation; it cannot see which window a person pastes into.

It runs the interpreter that installed it, by absolute path. If that interpreter goes (an upgrade
that moves the install), `status()` reads "broken" and the person is told.
"""
from __future__ import annotations

import os
import plistlib
import subprocess
import sys
from pathlib import Path

LABEL = "dev.gawk.mcpgawk.hookwatch"
UNIT = "mcpgawk-hookwatch"
INTERVAL_S = 900


#: Set to any non-empty value to stop bare `mcpgawk` adding the job. The test suite sets it, so
#: no test run can add a real job to the machine it runs on.
OFF_ENV = "MCPGAWK_NO_HOOK_JOB"
#: The Task Scheduler task mcpgawk adds on Windows. `status()` asks Windows for it by this name.
WINDOWS_TASK = "mcpgawk guard watch"


class Unsupported(RuntimeError):
    """This platform has no user-level scheduler this module knows."""


def _home() -> Path:
    return Path.home()


def _platform() -> str:
    return sys.platform


def _interpreter() -> str:
    return sys.executable


def _run(cmd: list[str]) -> int:
    # stdin closed: no scheduler command may sit waiting on a question (schtasks asks "replace?
    # (Y/N)" when a task exists), with its output captured and nobody to see it.
    try:
        return subprocess.run(cmd, capture_output=True, stdin=subprocess.DEVNULL,
                              timeout=30).returncode
    except (OSError, subprocess.SubprocessError):
        return 1


def _run_out(cmd: list[str]) -> tuple[int, str]:
    """`_run` with the command's stdout, and its stderr too when it failed (schtasks writes its
    errors there), decoded leniently. Replaced in tests only."""
    try:
        r = subprocess.run(cmd, capture_output=True, stdin=subprocess.DEVNULL, timeout=30)
        out = r.stdout if r.returncode == 0 else r.stdout + r.stderr
        return r.returncode, out.decode("utf-8", "replace")
    except (OSError, subprocess.SubprocessError):
        return 1, ""


def _is_elevated() -> bool | None:
    """Whether this process runs with FULL elevation from a split token (Run as administrator
    with UAC on): True. False when it runs limited, or with no split token (a standard user, or
    UAC off, where every window is elevated and the person can manage what it adds). None when it
    cannot tell, or off Windows. Read from the process token, never the environment.

    Only True refuses. Refusing every administrator would leave UAC-off machines with no window
    that could add the task."""
    if not sys.platform.startswith("win"):
        return None
    try:
        import ctypes
        from ctypes import wintypes
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD,
                                              ctypes.POINTER(wintypes.HANDLE)]
        advapi32.OpenProcessToken.restype = wintypes.BOOL
        advapi32.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                                 wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        advapi32.GetTokenInformation.restype = wintypes.BOOL
        token = wintypes.HANDLE()
        if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0008,   # TOKEN_QUERY
                                         ctypes.byref(token)):
            return None
        try:
            kind, size = ctypes.c_int(0), wintypes.DWORD(0)
            if not advapi32.GetTokenInformation(token, 18,                # TokenElevationType
                                                ctypes.byref(kind), ctypes.sizeof(kind),
                                                ctypes.byref(size)):
                return None
            # 1 Default (no split token), 2 Full (elevated), 3 Limited (not elevated).
            return {1: False, 2: True, 3: False}.get(kind.value)
        finally:
            kernel32.CloseHandle(token)
    except Exception:                                  # noqa: BLE001 - cannot tell is an answer
        return None


def _kind() -> str:
    p = _platform()
    if p == "darwin":
        return "launchd"
    if p.startswith("linux"):
        return "systemd"
    if p.startswith("win"):
        return "schtasks"
    raise Unsupported(f"no background job on {p}: run `mcpgawk guard watch` from your own scheduler")


def files() -> list[Path]:
    """Exactly the files this module writes, and the only ones it ever removes. None on Windows:
    Task Scheduler keeps the task."""
    kind = _kind()
    if kind == "schtasks":
        return []
    if kind == "launchd":
        return [_home() / "Library" / "LaunchAgents" / f"{LABEL}.plist"]
    d = _home() / ".config" / "systemd" / "user"
    return [d / f"{UNIT}.service", d / f"{UNIT}.timer"]


def _argv() -> list[str]:
    return [_interpreter(), "-m", "mcpgawk", "guard", "watch"]


def install() -> list[str]:
    kind = _kind()
    if kind == "schtasks":
        return _install_windows()
    paths = files()
    paths[0].parent.mkdir(parents=True, exist_ok=True)
    if kind == "launchd":
        doc = {"Label": LABEL, "ProgramArguments": _argv(), "StartInterval": INTERVAL_S,
               "RunAtLoad": True, "ProcessType": "Background",
               "StandardOutPath": "/dev/null", "StandardErrorPath": "/dev/null"}
        paths[0].write_bytes(plistlib.dumps(doc))
        _run(["launchctl", "bootout", f"gui/{os.getuid()}/{LABEL}"])     # replace a loaded copy
        _run(["launchctl", "bootstrap", f"gui/{os.getuid()}", str(paths[0])])
    else:
        argv = _argv()
        paths[0].write_text(
            "[Unit]\nDescription=mcpgawk: put a removed guard hook back\n\n"
            f'[Service]\nType=oneshot\nExecStart="{argv[0]}" {" ".join(argv[1:])}\n',
            encoding="utf-8")
        paths[1].write_text(
            "[Unit]\nDescription=mcpgawk: check the guard hooks every 15 minutes\n\n"
            f"[Timer]\nOnBootSec=120\nOnUnitActiveSec={INTERVAL_S}\n\n"
            "[Install]\nWantedBy=timers.target\n", encoding="utf-8")
        _run(["systemctl", "--user", "daemon-reload"])
        _run(["systemctl", "--user", "enable", "--now", paths[1].name])
    return [f"  background check installed: every 15 minutes, in your own account ({paths[0]})",
            "  it puts back a guard hook you installed that something else removed.",
            "  remove it with `mcpgawk guard watch --remove`."]


def remove() -> list[str]:
    if _platform().startswith("win"):
        # The person added this task with the command `setup_words()` printed, and `guard uninstall`
        # is the undo the consent screen names, so it goes too (row 6's other half, 2026-11-27:
        # `guard watch --remove` answered with the line that CREATES the task, and uninstall left it).
        # "absent", not "not installed": a FAILING task is "broken" and must still be removable
        # (round 12, measured on the laptop: the failing note named `--remove`, which answered
        # "not set up" and deleted nothing).
        if status() == "absent":
            return [f'  background check: not set up (no "{WINDOWS_TASK}" task in Task Scheduler)']
        deleted = _run(["schtasks", "/delete", "/tn", WINDOWS_TASK, "/f"]) == 0
        _forget_last_result()
        if deleted:
            return ["  background check removed (its Task Scheduler task). A removed hook is now put "
                    "back only when you run `mcpgawk status` or have the panel open."]
        # A task created from an administrator window belongs to Administrators, and an ordinary
        # window cannot delete it (round 11).
        return ["  background check: its Task Scheduler task could not be removed from this window. "
                "If it was set up from an administrator window, run this once in one:",
                f'  schtasks /delete /tn "{WINDOWS_TASK}" /f']
    kind = _kind()
    paths = files()
    if not any(p.exists() for p in paths):
        return ["  background check: not installed"]
    if kind == "launchd":
        _run(["launchctl", "bootout", f"gui/{os.getuid()}/{LABEL}"])
    else:
        _run(["systemctl", "--user", "disable", "--now", paths[1].name])
    for p in paths:
        p.unlink(missing_ok=True)
    if kind == "systemd":
        _run(["systemctl", "--user", "daemon-reload"])
    return ["  background check removed. A removed hook is now put back only when you run "
            "`mcpgawk status` or have the panel open."]


def status() -> str:
    """`"absent"`, `"installed"`, or `"broken"` (its interpreter no longer exists)."""
    if _platform().startswith("win"):
        # Ask Task Scheduler for the task mcpgawk adds (or a person added by hand under the same
        # name). Cannot ask = absent, said.
        if _run(["schtasks", "/query", "/tn", WINDOWS_TASK]) != 0:
            return "absent"
        return "broken" if windows_failing_words() else "installed"
    try:
        paths = files()
    except Unsupported:
        return "absent"
    if not paths[0].is_file():
        return "absent"
    try:
        if _kind() == "launchd":
            interp = plistlib.loads(paths[0].read_bytes())["ProgramArguments"][0]
        else:
            line = next(ln for ln in paths[0].read_text(encoding="utf-8").splitlines()
                        if ln.startswith("ExecStart="))
            interp = line.split('"')[1]
    except Exception:                              # noqa: BLE001
        return "broken"
    return "installed" if Path(interp).is_file() else "broken"


def _windows_python() -> Path | None:
    """pythonw.exe from mcpgawk's own environment, which runs with no console: mcpgawk.exe is a
    console program, and a task running it flashes a window every 15 minutes (W48)."""
    quiet = Path(sys.executable).with_name("pythonw.exe")
    return quiet if quiet.is_file() else None


def _windows_target(quiet: Path) -> str:
    """The task's command, `-I` for the hardened launcher's isolation: the task has no Start-in
    folder, so without it C:\\Windows\\System32 is first on the module path (round 11). The same
    command the founder's task runs (round 12). A path with a space is quoted plainly: the
    argument list is turned into a command line with those quotes escaped, the form schtasks
    reads (a stand-in; no spaced path has been measured on a real machine)."""
    exe = str(quiet)
    return (f'"{exe}"' if " " in exe else exe) + " -I -m mcpgawk guard watch"


def _windows_block() -> tuple[str, str] | None:
    """Why mcpgawk will not add the task from this process: (short, full), or None when it will."""
    if _windows_python() is None:
        return ("pythonw.exe is missing beside this Python",
                f"pythonw.exe was not found beside {sys.executable}, so no task was added: a task "
                "running mcpgawk.exe would flash a console window every 15 minutes.")
    elevated = _is_elevated()
    if elevated is True:
        return ("this window runs as administrator",
                "this window runs as administrator, and a task added from it would belong to "
                "Administrators, which your own window cannot remove. Run `mcpgawk guard watch "
                "--install` in an ordinary window (not Run as administrator).")
    if elevated is None:
        return ("mcpgawk cannot tell whether this window runs as administrator",
                "mcpgawk cannot tell whether this window runs as administrator, so no task was "
                "added. Run `mcpgawk guard watch --install` in an ordinary window (not Run as "
                "administrator).")
    return None


def _install_windows() -> list[str]:
    """Add the Task Scheduler task, in the person's own account (no /ru, no /rl), never replacing
    one (no /f; and stdin is closed, so schtasks cannot wait on its replace question)."""
    state = status()
    if state == "broken":
        failing = windows_failing_words()
        if failing:
            return [f"  background check: {failing}"]
    if state != "absent":
        return [f'  background check: already set up (Task Scheduler task "{WINDOWS_TASK}").']
    blocked = _windows_block()
    if blocked:
        raise Unsupported(blocked[1])
    quiet = _windows_python()
    assert quiet is not None                       # _windows_block() said there is one
    rc, out = _run_out(["schtasks", "/create", "/sc", "minute", "/mo", str(INTERVAL_S // 60),
                        "/tn", WINDOWS_TASK, "/tr", _windows_target(quiet)])
    _forget_last_result()
    if rc != 0:
        raise Unsupported("Task Scheduler did not add the task: "
                          + (" ".join(out.split())[:200] or f"exit {rc}"))
    return [f'  background check installed: every 15 minutes, in your own account (Task '
            f'Scheduler task "{WINDOWS_TASK}")',
            "  it puts back a guard hook you installed that something else removed.",
            "  remove it with `mcpgawk guard watch --remove`."]


#: Task Scheduler results that are not a failure: ran fine, has not run yet, is running now.
_WINDOWS_OK_RESULTS = frozenset({0, 0x41303, 0x41301})


#: One `mcpgawk status` asked for the last result up to four times, and each PowerShell start
#: took 643 ms on the laptop (round 12, 2026-11-27: 4.9 s). One answer per process for this long,
#: kept with the runner that produced it; remove() forgets it. schtasks answers first now.
_LAST_RESULT_TTL = 30.0
_last_result_memo: list = []                      # [(monotonic time, runner, value)]


def _forget_last_result() -> None:
    _last_result_memo.clear()


def windows_last_result() -> int | None:
    """The task's last result as a number: from schtasks' CSV row by position, or, when that row
    cannot be trusted, from Get-ScheduledTaskInfo. None when neither can be read: then nothing is
    claimed."""
    import time
    now = time.monotonic()
    if _last_result_memo:
        at, runner, value = _last_result_memo[0]
        if runner is _run_out and now - at < _LAST_RESULT_TTL:
            return value
    value = _last_result_from_schtasks()
    if value is None:                 # a row we cannot trust (another Windows, a new format)
        rc, out = _run_out(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                            f"(Get-ScheduledTaskInfo -TaskName '{WINDOWS_TASK}' -ErrorAction Stop)"
                            f".LastTaskResult"])
        try:
            value = int(out.strip()) if rc == 0 else None
        except ValueError:
            value = None
    _last_result_memo[:] = [(now, _run_out, value)]
    return value


#: Where Last Result sits in `schtasks /query /v /fo CSV /nh`: field 7, counting from 1 (HostName,
#: TaskName, Next Run Time, Status, Logon Mode, Last Run Time, Last Result, ...).
_CSV_TASK_NAME, _CSV_LAST_RESULT = 1, 6


def _last_result_from_schtasks() -> int | None:
    """The last result from schtasks, by POSITION: 35 to 59 ms on the laptop against 643 ms for
    PowerShell (round 12, 2026-11-27). Header names and dates are translated on a non-English
    Windows, so no name is read; the row is trusted only if its task field is this task and its
    Last Result field is a number. Anything else is None, and PowerShell is asked instead."""
    import csv
    import io
    rc, out = _run_out(["schtasks", "/query", "/tn", WINDOWS_TASK, "/v", "/fo", "CSV", "/nh"])
    if rc != 0:
        return None
    try:
        row = next(csv.reader(io.StringIO(out.strip())), None)
    except csv.Error:
        return None
    if not row or len(row) <= _CSV_LAST_RESULT \
            or not row[_CSV_TASK_NAME].strip().endswith(WINDOWS_TASK):
        return None
    try:
        return int(row[_CSV_LAST_RESULT].strip())
    except ValueError:
        return None


def windows_failing_words() -> str | None:
    """Said when the task exists but its last run failed (round 11: the task exited 1 on every run
    and status went quiet because it only asked whether the task existed)."""
    if not _platform().startswith("win"):
        return None
    result = windows_last_result()
    if result is None or result in _WINDOWS_OK_RESULTS:
        return None
    return (f'the Task Scheduler task "{WINDOWS_TASK}" is set up, but its last run failed (result '
            f"{result}), so a removed hook may not be put back. Run `mcpgawk guard watch` in a "
            f"window to see why; `mcpgawk guard watch --remove` removes the task.")


def setup_words() -> str | None:
    """Why mcpgawk will not add the check from here, said in full; None where it will. On a
    platform with no scheduler this module knows, the generic line; on Windows, the reason this
    process may not add the task (an elevated window, no pythonw.exe). The consent screen, bare
    `mcpgawk` and `status` all say it from here (row 6: never promised and then not added)."""
    try:
        kind = _kind()
    except Unsupported as exc:
        return str(exc)
    if kind == "schtasks":
        blocked = _windows_block()
        return blocked[1] if blocked else None
    return None


def setup_words_short() -> str | None:
    """The reason in a few words, for the consent screen's two-column list."""
    try:
        kind = _kind()
    except Unsupported:
        return "no scheduler mcpgawk knows on this platform"
    if kind == "schtasks":
        blocked = _windows_block()
        return blocked[0] if blocked else None
    return None


def ensure() -> str | None:
    """What bare `mcpgawk` calls after it has installed the hooks (FOUNDER 2026-11-20 "yes auto
    install"): add the job once. Returns the lines to print, or None when there is nothing to say
    (already working, or switched off). Where mcpgawk cannot add it (Windows), the command that
    does. Never from an agent session: there it returns the command for the person to run. Never
    raises."""
    try:
        if os.environ.get(OFF_ENV):
            return None
        state = status()
        if state == "installed":
            return None
        failing = windows_failing_words() if state == "broken" else None
        if failing:
            return f"  background check: {failing}"
        manual = setup_words()
        if manual and not _platform().startswith("win"):
            # SAID, NEVER SILENT (row 6): where no scheduler is known, the generic line. Not an
            # approval command; safe for an agent to read.
            return f"  background check: {manual}"
        from . import history
        if history.approval_blocked_reason():
            return ("  background check: not added from an agent session. To have a removed hook "
                    "put back every 15 minutes, run `mcpgawk guard watch --install` yourself.")
        return "\n".join(install())
    except Unsupported as exc:
        # On Windows: an elevated window, no pythonw.exe, or Task Scheduler said no. Said, never
        # silent: the consent screen promised this check.
        return f"  background check NOT added: {exc}"
    except Exception as exc:                       # noqa: BLE001 - the scan result must still print
        return f"  background check NOT added ({type(exc).__name__}: {exc})"
