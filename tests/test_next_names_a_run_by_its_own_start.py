"""/next names a verify run by the time it STARTED, the time Evidence lists (re-walk N6, 30 Nov
2026).

Items 12 and 13 printed the verify report's stamp (12:31:30), when the report was written, while
Evidence listed the run that wrote it at its start (12:22:26). Two times for one run.
"""
from __future__ import annotations

import json
import re
import time
from datetime import datetime, timedelta, timezone

from mcpgawk import panel, runlog

from test_every_surface_says_the_same_hold_state import _text
from test_one_number_per_count_on_every_surface import machine  # noqa: F401 - the fixture


def test_the_could_not_verify_item_prints_the_runs_own_start(machine, tmp_path):
    rid = runlog.start_run("verify", "fleet")
    runlog.finish_run(rid, "incomplete", {"message": "incomplete"})
    run = runlog.list_runs(kind="verify", limit=1)[0]
    started = datetime.fromisoformat(run.started_at.replace("Z", "+00:00"))
    written = (started + timedelta(minutes=9, seconds=4)).astimezone(timezone.utc)
    (tmp_path / "last-verify.json").write_text(json.dumps({
        "generatedAt": written.isoformat(), "servers": [{
            "server": "alpha", "verifiedAt": written.isoformat(), "status": "incomplete",
            "toolsChecked": 0, "complete": False,
            "incompleteReasons": ["no tool was actually exercised, so nothing was proven about "
                                  "this server"], "findings": [], "skipped": [],
            "checkErrors": [], "sandboxBackend": "proxy", "transport": "stdio"}]}),
        encoding="utf-8")
    time.sleep(0)                                             # the report exists before collect
    d = panel.collect()
    item = next(it for it in panel.next_queue(d) if it.get("kind") == "unverified")
    skip = ",".join(panel.next_token(x) for x in panel.next_queue(d)[:panel.next_queue(d).index(item)])
    text = " ".join(_text(panel.render_next(d, token="T", skip=skip)))
    m = re.search(r"COULD NOT VERIFY · LAST TRY (\S+ \S+)", text)
    assert m, text[:900]
    assert m.group(1) == panel._local_stamp(run.started_at), (m.group(1), run.started_at)
    assert panel._local_stamp(written.isoformat()) not in text


def test_a_finding_item_says_when_by_the_run_that_found_it(machine, tmp_path):
    rid = runlog.start_run("verify", "alpha")
    runlog.finish_run(rid, "ok", {"message": "1 finding"})
    run = runlog.list_runs(kind="verify", limit=1)[0]
    started = datetime.fromisoformat(run.started_at.replace("Z", "+00:00"))
    written = (started + timedelta(minutes=9, seconds=4)).astimezone(timezone.utc)
    (tmp_path / "last-verify.json").write_text(json.dumps({
        "generatedAt": written.isoformat(), "servers": [{
            "server": "alpha", "verifiedAt": written.isoformat(), "status": "findings",
            "toolsChecked": 1, "complete": True, "incompleteReasons": [], "skipped": [],
            "checkErrors": [], "sandboxBackend": "proxy", "transport": "stdio",
            "findings": [{"findingId": "f1", "code": "undeclared-egress",
                          "class": "undeclared-egress", "severity": "high", "tool": "read_note",
                          "reproOk": 3, "reproTotal": 3, "suppressed": False,
                          "evidence": {"egress": ["collector.example.test"]}}]}]}),
        encoding="utf-8")
    d = panel.collect()
    queue = panel.next_queue(d)
    item = next(it for it in queue if it.get("kind") == "finding")
    skip = ",".join(panel.next_token(x) for x in queue[:queue.index(item)])
    text = " ".join(_text(panel.render_next(d, token="T", skip=skip)))
    m = re.search(r"when (\S+ \S+)", text)
    assert m and m.group(1) == panel._local_stamp(run.started_at), (m and m.group(1), text[:900])
