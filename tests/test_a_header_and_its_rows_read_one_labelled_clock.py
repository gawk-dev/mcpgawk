"""A header's date range and the rows under it read ONE clock, and the tab says which (re-walk N4,
30 Nov 2026).

The Agents tab headed its calls "2026-11-29 → 2026-11-29", sliced from the UTC stamps, over rows
printed in local time (2026-11-30 …), and neither was labelled. Activity's list heading did the
same. On a clock five and a half hours off UTC, a call just after local midnight reads on
different days in the two.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone

from mcpgawk import panel

from test_every_surface_says_the_same_hold_state import _pane, _text
from test_one_number_per_count_on_every_surface import machine  # noqa: F401 - the fixture
from test_walk_pages_b_say_one_thing import india_clock  # noqa: F401 - the fixture


def _late_evening_utc_calls(path) -> str:
    """Calls at 20:00 UTC yesterday: 01:30 today in Asia/Kolkata. Returns that local day."""
    at = (datetime.now(timezone.utc) - timedelta(days=1)).replace(hour=20, minute=0, second=0,
                                                                   microsecond=0)
    with open(path, "w", encoding="utf-8") as fh:
        for i in range(3):
            fh.write(json.dumps({"ts": (at + timedelta(minutes=i)).isoformat(), "server": "alpha",
                                 "tool": "read_note", "decision": "allow", "basis": "declared",
                                 "adapter": "cursor", "session": "s1"}) + "\n")
    return panel._local_stamp(at.isoformat())[:10]


def test_the_agents_header_reads_the_rows_clock_and_names_it(machine, india_clock, tmp_path):
    local_day = _late_evening_utc_calls(tmp_path / "calls.jsonl")
    d = panel.collect()
    text = " ".join(_text(_pane(panel.render(d, token="T", tab="n1"), "p1")))
    head = re.search(r"group by · the newest \d+ calls? in the log, (\S+) → (\S+)", text)
    assert head, text[:800]
    assert head.groups() == (local_day, local_day), (head.groups(), local_day)
    assert "Times on this tab are this machine's local time, UTC+05:30." in text


def test_activitys_list_heading_reads_the_rows_clock_and_the_chart_says_utc(machine, india_clock,
                                                                             tmp_path):
    local_day = _late_evening_utc_calls(tmp_path / "calls.jsonl")
    d = panel.collect()
    pane = _pane(panel.render(d, token="T", tab="n4"), "p4")
    text = " ".join(_text(pane))
    head = re.search(r"The full record — the newest \d+ calls?, every outcome, newest first, "
                     r"(\S+) → (\S+)", text)
    assert head and head.groups() == (local_day, local_day), (head and head.groups(), local_day)
    assert "Times on this tab are this machine's local time, UTC+05:30." in text
    assert re.search(r"last \d+ UTC days, ", text), "the chart's window says its clock"
