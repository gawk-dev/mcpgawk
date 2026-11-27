"""No test writes the developer's REAL call log through the guard hook (W7, MEASURED 2026-11-27).

Every public-suite run appended two rows (server "mailer", session "s", a deny and a defer) to the
founder's real ~/.mcpgawk/calls.jsonl, at 10:14:57Z and 10:34:00Z that day, inside two runs. Two
tests in test_the_guard_hook_in_organisation_mode.py drive guard_hook.main() in process, and main()
logs the call beside the store `history_path()` names. With no MCPGAWK_HISTORY that store is
DEFAULT_HISTORY, which the hook fixes from Path.home() when it is IMPORTED (it cannot import the
package), so before any test moved HOME: the real home. The platform suite escaped only because its
session fixture sets MCPGAWK_HISTORY. The public suite's per-test HOME did not move the constant.

The redirect is public_conftest._repoint_import_time_paths, which both suites run. These tests take
the session variables away first, so the platform copy cannot pass on them, and they REFUSE before
driving main(): a broken redirect fails here without writing the real log. The tripwire
(public_conftest._the_real_home_state_must_survive_the_suite) is the net for every other writer.
"""
from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from mcpgawk import guard_hook

#: Session-wide redirects (the platform conftest sets them) that would hide a broken per-test one.
SESSION_REDIRECTS = ("MCPGAWK_HISTORY", "MCPGAWK_SPOOL", "GAWK_BEHAVIOUR")
SERVER, SESSION = "w7-canary", "w7-canary-session"


@pytest.fixture
def no_session_redirect(monkeypatch):
    for var in SESSION_REDIRECTS:
        monkeypatch.delenv(var, raising=False)


def _inside(path: Path, dirs) -> bool:
    p = Path(path).resolve()
    return any(p.is_relative_to(d.resolve()) for d in dirs)


def _hook_paths() -> dict[str, Path]:
    """Where the hook puts each thing, by the rules its own writer uses (guard_hook._write_row)."""
    spool = guard_hook._load_sibling("spool")
    assert spool is not None, "the hook's call-log module did not load"
    store = guard_hook.history_path()
    return {"store": Path(store),
            "call log": Path(spool.spool_path(store_path=str(store))),
            "call log (fallback writer)": Path(guard_hook._spool_target()),
            "profile": Path(guard_hook.behaviour_path())}


def test_the_hooks_store_log_and_profile_are_never_in_the_real_home(no_session_redirect,
                                                                    real_state_dirs):
    leaks = {k: str(p) for k, p in _hook_paths().items() if _inside(p, real_state_dirs)}
    assert not leaks, f"the guard hook would use the developer's real state: {leaks}"


def test_they_follow_this_tests_home(no_session_redirect):
    home = Path.home().resolve()
    off = {k: str(p) for k, p in _hook_paths().items() if not p.resolve().is_relative_to(home)}
    assert not off, f"not under this test's home {home}: {off}"


def test_main_logs_an_internal_error_in_this_tests_home(no_session_redirect, real_state_dirs,
                                                        monkeypatch, capsys):
    """The path that wrote the real rows, end to end: main() in process, `_decide` raising."""
    log = _hook_paths()["call log"]
    # Refuse BEFORE main() runs: with the redirect broken, this IS the developer's real log.
    assert not _inside(log, real_state_dirs), f"refusing to write the real call log {log}"

    def boom(*_a, **_k):
        raise RuntimeError("w7")

    monkeypatch.setattr(guard_hook, "_decide", boom)
    event = {"hook_event_name": "PreToolUse", "session_id": SESSION,
             "tool_name": f"mcp__{SERVER}__send", "tool_input": {}}
    monkeypatch.setattr(guard_hook.sys, "stdin", io.StringIO(json.dumps(event)))
    assert guard_hook.main(["--format", "claude"]) == 0
    capsys.readouterr()
    rows = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert [(r.get("server"), r.get("session"), r.get("basis")) for r in rows] == [
        (SERVER, SESSION, "internal-error")], rows


def test_the_real_home_tripwire_is_armed(request):
    """The net under every redirect. Dropped from the shared conftest, or from the platform
    conftest's import of it, a suite would write the real home again with nothing failing."""
    assert "_the_real_home_state_must_survive_the_suite" in request.fixturenames


#: The W7 test in miniature, for a suite run inside this test. With UNDO set it first puts the
#: hook's store back where it was before the fix (beside the real call log), as the bug did.
_INNER_TEST = '''
import io, json
from mcpgawk import guard_hook

UNDO = {undo}

def test_the_hook_logs_one_internal_error(real_state_dirs, monkeypatch):
    for var in ("MCPGAWK_HISTORY", "MCPGAWK_SPOOL", "GAWK_BEHAVIOUR"):
        monkeypatch.delenv(var, raising=False)
    if UNDO:
        monkeypatch.setattr(guard_hook, "DEFAULT_HISTORY", real_state_dirs[1] / "history.json")
    def boom(*_a, **_k):
        raise RuntimeError("bug")
    monkeypatch.setattr(guard_hook, "_decide", boom)
    event = {{"hook_event_name": "PreToolUse", "session_id": "s",
             "tool_name": "mcp__mailer__send", "tool_input": {{}}}}
    monkeypatch.setattr(guard_hook.sys, "stdin", io.StringIO(json.dumps(event)))
    assert guard_hook.main(["--format", "claude"]) == 0
'''


def _inner_run(tmp_path: Path, real_state_dirs, *, undo: bool):
    """Run _INNER_TEST against the conftest exactly as it ships, with its "real home" a stand-in."""
    import os
    import subprocess
    import sys
    here = Path(__file__).parent
    src = here / "public_conftest.py"
    if not src.exists():                       # in the public repo it has already landed as conftest
        src = here / "conftest.py"
    suite = tmp_path / ("undone" if undo else "as-shipped")
    stand_in = suite / "stand-in-home"
    log = stand_in / ".mcpgawk" / "calls.jsonl"
    # Refuse BEFORE the run: the inner suite will write wherever it believes the real home is.
    assert not _inside(log, real_state_dirs), f"refusing to use the real home as the stand-in: {log}"
    log.parent.mkdir(parents=True)
    log.write_text("")
    (suite / "conftest.py").write_text(src.read_text(encoding="utf-8"), encoding="utf-8")
    (suite / "real_home_tripwire.py").write_text(
        (here / "real_home_tripwire.py").read_text(encoding="utf-8"), encoding="utf-8")
    (suite / "test_inner.py").write_text(_INNER_TEST.format(undo=undo), encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if k != "PYTEST_ADDOPTS"}
    env["HOME"] = env["USERPROFILE"] = str(stand_in)   # the inner conftest reads its real home here
    run = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                          "-p", "no:randomly", f"--basetemp={tmp_path / ('bt-' + suite.name)}",
                          str(suite)], cwd=suite, env=env, capture_output=True, text=True,
                         timeout=180)
    return run, log


def test_as_shipped_the_inner_suite_leaves_its_real_home_alone(tmp_path, real_state_dirs):
    run, log = _inner_run(tmp_path, real_state_dirs, undo=False)
    assert run.returncode == 0, run.stdout + run.stderr
    assert log.read_text() == "", "the hook wrote the stand-in real call log"


def test_the_tripwire_fails_a_run_that_writes_its_real_call_log(tmp_path, real_state_dirs):
    """Put the bug back inside the inner suite: the row lands in its real call log, and the run
    FAILS on the tripwire, naming the file. Before 2026-11-27 the public suite passed this way."""
    run, log = _inner_run(tmp_path, real_state_dirs, undo=True)
    out = run.stdout + run.stderr
    assert '"server":"mailer"' in log.read_text(), "the undone redirect did not reach the call log"
    assert run.returncode != 0, out
    assert "touched the operator's REAL" in out and str(log) in out, out
