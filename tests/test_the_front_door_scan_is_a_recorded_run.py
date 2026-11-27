"""The scan bare `mcpgawk` performs is recorded as a run, like `mcpgawk scan` (W25, Windows
laptop 2026-11-22: `status` said "Last run: scan — ok at 17:06:58" after an interactive front-door
scan at about 18:46, because only a top-level `scan` was recorded)."""
from __future__ import annotations

from mcpgawk import cli, runlog


def test_a_front_door_dispatch_records_a_scan_run(tmp_path, monkeypatch):
    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    # Its OWN run log: in the full suite MCPGAWK_RUNS points at one shared log that already holds
    # more than the 50 rows read below, so a new row did not change the count (2026-11-22).
    monkeypatch.setenv("MCPGAWK_RUNS", str(tmp_path / "runs.db"))
    monkeypatch.setattr(cli, "_dispatch", lambda argv: 0)
    before = len(runlog.list_runs(limit=50))
    assert cli._tracked_scan(["scan", "--track"]) == 0
    rows = runlog.list_runs(limit=50)
    assert len(rows) == before + 1
    assert rows[0].kind == "scan" and rows[0].status == runlog.OK


def test_the_front_door_uses_the_recorded_scan():
    """A pin, not a drive: the front door's one scan dispatch goes through _tracked_scan."""
    import inspect
    src = inspect.getsource(cli._protect)
    assert "_tracked_scan(scan_args)" in src and "rc = _dispatch(scan_args)" not in src
