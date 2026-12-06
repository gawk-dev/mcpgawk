"""The call log carries the agent's own id for the call, so it joins the agent's record exactly.

Claude Code's PreToolUse input carries `tool_use_id` (docs/research-claude-code-pretooluse-hook-
contract-2026-07-27.md), and its telemetry puts the same id on the tool_decision event
(docs/research-data/claude-code-otel-allow-and-block-2026-12-05.jsonl). The hook writes it on the
call's row as `tool_use_id`.

It is a RECORD ONLY:
  * the verdict (stdout, stderr, exit code) is the same with and without it;
  * a value that is not a short string of plain characters is dropped: never written, never a
    failure, never a changed verdict;
  * an event without it writes a row without the key (not null), so older rows and readers are
    unchanged;
  * no other agent's event has an evidenced per-call id, so no other key is read (Cursor's
    `generation_id` is per user message).

Every case runs the REAL hook as a process against a scratch home (the verdict matrix's Machine).
"""
from __future__ import annotations

import pytest

from test_hook_verdict_matrix import _denied, _event, _run, machine  # noqa: F401 - fixture

CALL_ID = "toolu_01W3NFjtFZ4ptvy27BcJYkUU"          # the shape in the recorded telemetry

#: srv is approved and unchanged (allowed); fresh was never approved (held, on every machine).
ALLOWED, HELD = "srv", "fresh"

HOSTILE = {
    "ten-kilobytes": "a" * 10_240,
    "one-over-the-limit": "a" * 129,
    "a-dict": {"id": CALL_ID},
    "a-list": [CALL_ID],
    "a-number": 7,
    "a-boolean": True,
    "null": None,
    "empty": "",
    "only-spaces": "   ",
    "newline-inside": "toolu_01\ntoolu_02",
    "quote-inside": 'toolu_"01',
    "control-inside": "toolu_\x0001\x1b[2J",
    "space-inside": "toolu 01",
    "slash-inside": "../toolu_01",
    "not-ascii": "toolu_é01",
}


def _plain(server: str, session: str = "s-1", fmt: str = "claude") -> dict:
    """A FRESH session for each run that is compared: the hook tells a session about a server once
    (its allow note), so a second call in one session answers differently for that reason alone."""
    event = _event(fmt, server)
    if "session_id" in event:
        event["session_id"] = session
    return event


def _with_id(server: str, value=CALL_ID, session: str = "s-1") -> dict:
    return {**_plain(server, session), "tool_use_id": value}


def _same_but(row: dict) -> dict:
    return {k: v for k, v in row.items() if k not in ("ts", "session", "tool_use_id")}


def _verdict(proc) -> tuple[int, bytes, bytes]:
    return proc.returncode, proc.stdout, proc.stderr


def _one_row(m) -> dict:
    rows = m.rows()
    assert len(rows) == 1, rows
    return rows[0]


def test_an_allowed_calls_row_carries_the_id(machine):  # noqa: F811
    m = machine("personal")
    proc, _ = _run(m, "claude", _with_id(ALLOWED))
    assert not _denied("claude", proc.stdout), _verdict(proc)
    row = _one_row(m)
    assert row["decision"] == "allow", row
    assert row["tool_use_id"] == CALL_ID, row


def test_a_blocked_calls_row_carries_the_id(machine):  # noqa: F811
    m = machine("personal")
    proc, _ = _run(m, "claude", _with_id(HELD))
    assert _denied("claude", proc.stdout), _verdict(proc)
    row = _one_row(m)
    assert row["decision"] == "deny", row
    assert row["tool_use_id"] == CALL_ID, row


def test_the_id_is_stored_without_the_space_around_it(machine):  # noqa: F811
    m = machine("personal")
    _run(m, "claude", _with_id(ALLOWED, f"  {CALL_ID}\n"))
    assert _one_row(m)["tool_use_id"] == CALL_ID


def test_an_id_at_the_length_limit_is_kept(machine):  # noqa: F811
    m = machine("personal")
    longest = "A1_-.:" + "z" * 122
    assert len(longest) == 128
    _run(m, "claude", _with_id(ALLOWED, longest))
    assert _one_row(m)["tool_use_id"] == longest


@pytest.mark.parametrize("server", [ALLOWED, HELD])
def test_the_verdict_is_the_same_with_and_without_the_id(machine, server):  # noqa: F811
    """Without, with, without, on ONE machine: the outer pair shows the verdict is repeatable here,
    so the middle one differing could only be the id."""
    m = machine("personal")
    before = _verdict(_run(m, "claude", _plain(server, "s-a"))[0])
    with_id = _verdict(_run(m, "claude", _with_id(server, session="s-b"))[0])
    after = _verdict(_run(m, "claude", _plain(server, "s-c"))[0])
    assert before == after, "the verdict is not repeatable, so this comparison says nothing"
    assert with_id == before
    assert with_id[1], "an empty verdict on both sides would compare nothing"
    assert _denied("claude", with_id[1]) is (server == HELD)
    rows = m.rows()
    assert [("tool_use_id" in r) for r in rows] == [False, True, False], rows
    assert _same_but(rows[0]) == _same_but(rows[1]) == _same_but(rows[2]), rows


@pytest.mark.parametrize("server", [ALLOWED, HELD])
@pytest.mark.parametrize("name", sorted(HOSTILE))
def test_a_hostile_id_is_dropped_and_changes_nothing(machine, server, name):  # noqa: F811
    m = machine("personal")
    plain = _verdict(_run(m, "claude", _plain(server, "s-a"))[0])
    hostile = _verdict(_run(m, "claude", _with_id(server, HOSTILE[name], "s-b"))[0])
    assert hostile == plain
    assert hostile[0] == 0 and b"Traceback" not in hostile[2], hostile
    rows = m.rows()
    assert len(rows) == 2, rows
    assert "tool_use_id" not in rows[1], rows[1]
    assert _same_but(rows[0]) == _same_but(rows[1]), rows
    assert "a" * 200 not in m.spool.read_text(), "part of an oversized id reached the log"


@pytest.mark.parametrize("server", [ALLOWED, HELD])
def test_an_event_without_the_id_writes_a_row_without_the_key(machine, server):  # noqa: F811
    m = machine("personal")
    _run(m, "claude", _plain(server))
    assert "tool_use_id" not in _one_row(m)
    assert "tool_use_id" not in m.spool.read_text()


def test_cursors_per_message_id_is_not_taken_as_the_calls_id(machine):  # noqa: F811
    """Cursor's documented event carries `generation_id`, which changes per user message, not per
    call. Nothing in this repository evidences a per-call id for it, so its row has none."""
    m = machine("personal")
    event = _event("cursor", ALLOWED)
    assert "generation_id" in event
    _run(m, "cursor", event)
    assert "tool_use_id" not in _one_row(m)
