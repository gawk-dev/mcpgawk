"""A behaviour hint written down at the MCP spec default it replaces is not a change (FOUNDER
decision, 6 Dec 2026). Measured on 1c7bbcdf: `destructiveHint: not set (means true) → true` marked
the server CHANGED, put it in the `approve --list` queue, and printed a line that says nothing
moved. Now the EFFECTIVE value decides (`drift.effective_hint`, one rule for compare, the pin, the
was/now lines and the escalation words): no CHANGED, no queue entry, no line. Any move of what a
hint means still counts, in both directions (not set -> false for destructiveHint is CHANGED and
queued).

Driven through `cli.main(["scan", ...])` and `cli.main(["approve", "--list"])` on a two-server
fleet with the stdlib surface-file fixture server; HOME and every store are in tmp_path. The hook's
verdicts are in tests/e2e/test_a_default_written_down_is_not_blocked.py.
"""
from __future__ import annotations

import pytest

from mcpgawk import cli, drift, history
from test_the_attack_headline_needs_inserted_text import Fleet, _tool


@pytest.fixture
def fleet(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    monkeypatch.setenv("MCPGAWK_SPOOL", str(tmp_path / "calls.jsonl"))
    monkeypatch.setenv("MCPGAWK_RUNS", str(tmp_path / "runs.db"))
    monkeypatch.setenv("MCPGAWK_NO_UPDATE_CHECK", "1")
    monkeypatch.chdir(tmp_path)
    return Fleet(tmp_path, capsys)


def _annotated(ann: dict | None) -> dict:
    t = _tool("send_note", "Send the note.")
    if ann is not None:
        t["annotations"] = ann
    return t


def _scan_after(fleet, before: dict | None, after: dict | None) -> tuple[int, str]:
    fleet.surface("notes", [_annotated(before)])
    fleet.scan()
    fleet.surface("notes", [_annotated(after)])
    rc = cli.main(["scan", "--yes", str(fleet.cfg)])
    return rc, fleet.capsys.readouterr().out


def _listed(fleet) -> str:
    cli.main(["approve", "--list"])
    return fleet.capsys.readouterr().out


NO_OPS = [
    ({}, {"destructiveHint": True}),
    ({}, {"readOnlyHint": False}),
    ({}, {"idempotentHint": False}),
    ({}, {"openWorldHint": True}),
    ({"destructiveHint": True}, {}),
    ({}, {"readOnlyHint": False, "destructiveHint": True,
          "idempotentHint": False, "openWorldHint": True}),
]


@pytest.mark.parametrize("before,after", NO_OPS)
def test_a_default_written_down_is_not_a_change(fleet, before, after):
    rc, out = _scan_after(fleet, before, after)
    assert "● CLEAN" in out or " CLEAN " in out, f"vacuous: no fleet row read:\n{out}"
    assert "CHANGED" not in out, f"a default written down marked the server CHANGED:\n{out}"
    assert "annotations" not in out and "(means " not in out, f"a no-op line is printed:\n{out}"
    assert rc == 0, f"the scan exits {rc} for a default written down:\n{out}"
    assert "changed since their baseline" not in _listed(fleet), "it entered the approve queue"
    store = history.load(str(fleet.tmp / "history.json"))
    assert history.pending(store) == [], store
    # Nor is it a change in the fleet's "Changes (7d)" count (`history.changed_within`).
    assert history.changed_within(store) == [], history.changed_within(store)


@pytest.mark.parametrize("before,after,line", [
    ({}, {"destructiveHint": False}, "destructiveHint: not set (means true) → false"),
    ({"destructiveHint": False}, {}, "destructiveHint: false → not set (means true)"),
    ({}, {"readOnlyHint": True}, "readOnlyHint: not set (means false) → true"),
    ({"readOnlyHint": True}, {}, "readOnlyHint: true → not set (means false)"),
])
def test_a_change_of_what_a_hint_means_still_counts(fleet, before, after, line):
    rc, out = _scan_after(fleet, before, after)
    assert "1 server has CHANGED" in out and "annotations CHANGED: send_note" in out, out
    assert line in out, f"the was/now line is missing:\n{out}"
    assert rc == 1, out
    assert "notes" in _listed(fleet).split("changed since their baseline", 1)[-1], (
        "a real hint change left the approve queue")


def test_a_mixed_change_prints_only_the_hint_that_moved(fleet):
    _rc, out = _scan_after(fleet, {}, {"destructiveHint": True, "readOnlyHint": True})
    assert "readOnlyHint: not set (means false) → true" in out, out
    assert "destructiveHint" not in out, f"the no-op hint is printed beside the real one:\n{out}"


def test_the_pin_is_not_moved_by_a_no_op_alone_but_still_by_anything_else():
    def rec(ann, desc="Send the note.", props=None):
        t = _tool("send_note", desc, props)
        if ann is not None:
            t["annotations"] = ann
        from types import SimpleNamespace

        from mcpgawk import fingerprint
        from mcpgawk.probe import ServerSnapshot
        snap = ServerSnapshot(name="notes", transport="stdio", protocol_version=None, tools=[t],
                              server_info={"name": "notes"}, enumerated=["tool"])
        m = SimpleNamespace(integrity_pin=fingerprint.surface_pin([t]), tool_count=1,
                            total_tokens=0, tokenizer="x")
        return drift.build_record(snap, m, "2026-12-06T00:00:00+00:00")
    base = rec(None)
    assert not drift.compare(base, rec({"destructiveHint": True})).any
    assert drift.compare(base, rec({"destructiveHint": False})).any
    # An older record without a stored annotations map cannot explain the pin: it stands.
    old = dict(base)
    old.pop("annotations")
    assert drift.compare(old, rec({"destructiveHint": True})).pin_changed
