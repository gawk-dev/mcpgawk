"""A page prints its numbers ONE way: thousands separated, as the newer code does (re-walk N9,
30 Nov 2026: "13848 … (13,533)" in one sentence, the count bare beside its own breakdown).

The log here is long enough that every count is over a thousand, so a bare one cannot hide.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone

from mcpgawk import panel, status

from test_every_surface_says_the_same_hold_state import _pane, _text
from test_one_number_per_count_on_every_surface import machine  # noqa: F401 - the fixture

N_CHECKED, N_NAME_ONLY = 1500, 1234


def _log(path) -> None:
    at = datetime.now(timezone.utc) - timedelta(days=2)
    with open(path, "w", encoding="utf-8") as fh:
        for i in range(N_CHECKED + N_NAME_ONLY):
            name_only = i >= N_CHECKED
            fh.write(json.dumps({
                "ts": (at + timedelta(seconds=i)).isoformat(), "server": "alpha",
                "tool": "read_note", "decision": "defer" if name_only else "allow",
                "basis": "allowed-by-name" if name_only else "declared", "adapter": "cursor",
                "session": "s1", **({"reason_code": "allowed-by-name"} if name_only else {})})
                + "\n")


def _bare(text: str) -> list[str]:
    """Every whole number of four digits or more printed without its separator."""
    return [m for m in re.findall(r"(?<![\d,.:-])\d{4,}(?![\d,.:-])", text)
            if not re.fullmatch(r"20\d\d", m)]                       # a year is not a count


def test_agents_and_activity_print_every_count_one_way(machine, tmp_path):
    _log(tmp_path / "calls.jsonl")
    d = panel.collect()
    page = panel.render(d, token="T")
    activity = " ".join(_text(_pane(page, "p4")))
    assert f"{N_NAME_ONLY:,}" in activity, activity[:600]
    # The Agents tab says the machine-wide counts once, through this function, when an agent
    # has the guard hook; it is read here directly so the fixture needs no hook.
    agents = " ".join(_text(_pane(page, "p1"))) + " " + panel.agents_call_words(d)
    assert f"{N_NAME_ONLY:,}" in panel.agents_call_words(d), panel.agents_call_words(d)
    for pane, text in (("Activity", activity), ("Agents", agents)):
        assert not _bare(text), (pane, _bare(text), text[:900])


def test_no_pane_of_the_panel_prints_a_bare_count(machine, tmp_path):
    """Every pane and /next, not only the two the re-walk read (a path is not a count)."""
    _log(tmp_path / "calls.jsonl")
    d = panel.collect()
    page = panel.render(d, token="T")
    for pid in ("p9", "p0", "p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8"):
        if f'id="{pid}"' not in page:
            continue
        text = re.sub(r"/\S+", " ", " ".join(_text(_pane(page, pid))))
        assert not _bare(text), (pid, _bare(text))
    assert not _bare(" ".join(_text(panel.render_next(d, token="T"))))


def test_status_prints_every_count_one_way(machine, tmp_path):
    _log(tmp_path / "calls.jsonl")
    text = status.collect_and_render()
    assert f"{N_NAME_ONLY:,}" in text, text[:900]
    assert not _bare(text), (_bare(text), text[:1200])
