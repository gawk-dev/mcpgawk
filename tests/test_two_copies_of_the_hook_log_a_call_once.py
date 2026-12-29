"""Two copies of the guard hook on one call write ONE call-log row.

MEASURED 2026-12-07 on the founder's Mac: with mcpgawk's user-level hook and the organisation's
managed one (`mcpgawk org managed-files`, plan S6) both in place, Claude Code ran both for every
MCP call (their matchers differ, so it did not merge them): two vault_search calls produced four
rows, each pair with one tool_use_id. Each copy still answers the agent with its own verdict; only
the row is written once, keyed on the agent's call id.

Every case runs the REAL hook as a process against a scratch home (the verdict matrix's Machine).
"""
from __future__ import annotations

import threading

import pytest

from test_hook_verdict_matrix import _denied, _event, _run, machine  # noqa: F401 - fixture

ALLOWED, HELD = "srv", "fresh"


@pytest.fixture(autouse=True)
def _every_account_can_run_it(monkeypatch):
    """Where this checkout and its Python live says nothing about these tests. On Windows an
    install inside a user's profile is refused (28 Dec 2026), as one under a closed home is on a
    Mac; the every-account question is replaced here, as in the other managed-files tests."""
    from mcpgawk import org_managed
    monkeypatch.setattr(org_managed, "every_account_problem", lambda *_a: None)


def _call(server: str, call_id: str | None, session: str = "s-1") -> dict:
    event = _event("claude", server)
    event["session_id"] = session
    if call_id is not None:
        event["tool_use_id"] = call_id
    return event


def test_the_same_call_twice_is_one_row_and_two_equal_verdicts(machine):  # noqa: F811
    m = machine("personal")
    first, _ = _run(m, "claude", _call(HELD, "toolu_01Dup"))
    second, _ = _run(m, "claude", _call(HELD, "toolu_01Dup"))
    assert _denied("claude", first.stdout) and _denied("claude", second.stdout)
    assert first.returncode == second.returncode
    rows = [r for r in m.rows() if r.get("tool_use_id") == "toolu_01Dup"]
    assert len(rows) == 1, rows


def test_two_copies_at_the_same_moment_write_one_row(machine):  # noqa: F811
    m = machine("personal")
    procs: list = []

    def go() -> None:
        procs.append(_run(m, "claude", _call(ALLOWED, "toolu_01Race"))[0])

    threads = [threading.Thread(target=go) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(procs) == 2 and not any(_denied("claude", p.stdout) for p in procs)
    rows = [r for r in m.rows() if r.get("tool_use_id") == "toolu_01Race"]
    assert len(rows) == 1, rows


def test_different_calls_and_calls_without_an_id_are_each_logged(machine):  # noqa: F811
    m = machine("personal")
    _run(m, "claude", _call(ALLOWED, "toolu_01A"))
    _run(m, "claude", _call(ALLOWED, "toolu_01B", session="s-2"))
    _run(m, "claude", _call(ALLOWED, None, session="s-3"))
    _run(m, "claude", _call(ALLOWED, None, session="s-4"))
    rows = m.rows()
    assert len(rows) == 4, rows


def test_a_dot_id_is_never_a_claim(machine):  # noqa: F811
    """`_tool_use_id` allows dots; ".." would name the claim folder's parent."""
    m = machine("personal")
    _run(m, "claude", _call(ALLOWED, ".."))
    _run(m, "claude", _call(ALLOWED, "..", session="s-2"))
    assert len(m.rows()) == 2, m.rows()
