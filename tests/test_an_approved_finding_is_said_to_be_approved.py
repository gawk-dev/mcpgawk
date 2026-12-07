"""A finding in text you already approved says so on the fleet row.

The founder's fleet, 7 Dec 2026: youspot's row read "⚠ 3 injection findings" while its drift block
said "Nothing in what changed matched a known injection pattern". Both were true (the three sit in
text approved a day earlier) and read as a contradiction. Driven through `fleet.render_fleet`, the
text `scan` prints, from drift records as cli.py writes them (keys "tool.<name>").
"""
from __future__ import annotations

from mcpgawk import fleet
from mcpgawk.label import build_label
from mcpgawk.measure import measure
from mcpgawk.probe import ServerSnapshot

TOOLS = [{"name": n, "description": "Lists things.", "inputSchema": {"type": "object"}}
         for n in ("old_one", "old_two", "fresh")]
QUIET = {"pin_changed": True, "added": [], "removed": [], "changed": ["tool.old_one"],
         "token_delta": 0, "prev_at": "2026-12-06T00:00:00+00:00", "baseline_extended": False,
         "baseline_origin": "approve", "texts": {}, "rug_pull": True, "hostile": False,
         "compared": True, "schema_changed": [], "annotation_changed": [], "injected": [],
         "login_changed": None, "transport_changed": None, "protocol_changed": None,
         "protocol_migration": False}


def _finding(tool):
    return {"tool": tool, "kind": "injection:reader-directed", "evidence": "x", "confidence": "high"}


def _row(findings, **drift):
    snap = ServerSnapshot(name="youspot", transport="http", protocol_version="1", tools=list(TOOLS))
    lab = build_label(snap, measure(snap), bounded_signals=findings)
    if drift is not None:
        lab["x-mcpgawk"]["drift"] = {**QUIET, **drift}
    return fleet.render_fleet(fleet.build_rows([lab]))


def test_all_in_approved_text_says_so():
    out = _row([_finding("old_one"), _finding("old_two")])
    assert "⚠ 2 injection findings (already there when you approved it)" in out, out


def test_a_finding_in_an_added_tool_is_not_called_approved():
    out = _row([_finding("old_one"), _finding("fresh")], added=["tool.fresh"])
    assert "⚠ 2 injection findings (1 already there when you approved it)" in out, out


def test_a_finding_in_text_that_gained_it_is_not_called_approved():
    out = _row([_finding("old_one")], injected=["tool.old_one"], hostile=True)
    assert "⚠ 1 injection finding" in out and "already there" not in out, out


def test_no_approval_or_no_comparison_says_only_the_count():
    first_seen = _row([_finding("old_one")], baseline_origin="scan")
    failed = _row([_finding("old_one")], compared=False)
    for out in (first_seen, failed):
        assert "already there" not in out, out
