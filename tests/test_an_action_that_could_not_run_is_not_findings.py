"""A panel action that could not run is recorded as incomplete, never as "findings" (W41, Windows
laptop 2026-11-22: the panel's fleet verify, with no Node runtime, was recorded "findings" in the
run log and `status` said "Last run: verify — findings"). "Findings" means something was found;
the banner stays red either way (test_a_failed_action_is_not_a_green_banner)."""
from __future__ import annotations

import time

from mcpgawk import panel, runlog


def _settle(timeout: float = 5.0) -> None:
    deadline = time.time() + timeout
    while panel._ACTION.get("running") and time.time() < deadline:
        time.sleep(0.02)
    assert not panel._ACTION.get("running")


def _last_status(tmp_path):
    return runlog.list_runs(limit=1)[0].status


def _drive(tmp_path, monkeypatch, result):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    # Its OWN run log (2026-11-23): `_last_status` reads the newest row, and in the suite's shared
    # log another test's still-running row was newest under load ('running' != 'incomplete').
    monkeypatch.setenv("MCPGAWK_RUNS", str(tmp_path / "runs.db"))
    monkeypatch.setattr(panel, "run_verify_fleet", lambda target=None: result)
    monkeypatch.setattr(panel, "_persist_action", lambda: None)
    panel._run_action_bg("verify")
    _settle()
    return _last_status(tmp_path)


def test_verify_unavailable_is_incomplete(tmp_path, monkeypatch):
    st = _drive(tmp_path, monkeypatch, {"ok": False, "message": "verify unavailable: node is not installed"})
    assert st == runlog.INCOMPLETE
    assert panel._ACTION["level"] == "bad"


def test_a_run_that_found_something_is_still_findings(tmp_path, monkeypatch):
    st = _drive(tmp_path, monkeypatch, {"ok": True, "level": "bad", "message": "1 server changed",
                                        "rows": [{"server": "x", "level": "bad"}]})
    assert st == runlog.FINDINGS


def test_the_run_is_closed_before_the_panel_says_the_action_is_done(tmp_path, monkeypatch):
    """2026-11-23: the panel set running=False, persisted, and only THEN closed the run row, so a
    reader in between (the Evidence table, this file's _last_status under load) saw 'running' for
    a finished action. The row must be closed while the panel still says running."""
    seen = []
    real_finish = runlog.finish_run

    def spy(run_id, status, summary=None, **kw):
        seen.append(bool(panel._ACTION.get("running")))
        return real_finish(run_id, status, summary, **kw)
    monkeypatch.setattr(runlog, "finish_run", spy)
    _drive(tmp_path, monkeypatch, {"ok": True, "message": "all clean", "rows": []})
    assert seen == [True], seen
