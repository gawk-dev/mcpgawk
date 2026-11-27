"""The "Launch this local server? [y/N]" question never crashes when input is closed
(Windows laptop, 2026-11-22, round 2 step 4).

In Claude Code's shell on Windows, stdin reports itself as a terminal but is closed. The front
door's own question already treated EOF as "no answer" and chose remote servers only; the scan's
launch question then asked again, called input(), got EOFError, and bare `mcpgawk` exited 1 with a
traceback. Closed input is "no", the safe answer: the local server is not launched.
"""
from __future__ import annotations

import io

from mcpgawk import consent

TARGETS = [("time", {"command": "uvx", "args": ["mcp-server-time"]}),
           ("remote", {"url": "https://example.invalid/mcp"})]


def _closed():
    raise EOFError("EOF when reading a line")


def test_closed_input_is_no_and_does_not_crash():
    err = io.StringIO()
    got = consent.gate_stdio_consent(TARGETS, ask=_closed, err=err, stdin_isatty=True)
    assert [n for n, _ in got] == ["remote"], "the local server must not be launched"
    assert "NOT launched" in err.getvalue()


def test_ctrl_c_at_the_question_is_also_no():
    def interrupted():
        raise KeyboardInterrupt
    got = consent.gate_stdio_consent(TARGETS, ask=interrupted, err=io.StringIO(), stdin_isatty=True)
    assert [n for n, _ in got] == ["remote"]


def test_a_real_yes_still_launches():
    got = consent.gate_stdio_consent(TARGETS, ask=lambda: "y", err=io.StringIO(), stdin_isatty=True)
    assert [n for n, _ in got] == ["time", "remote"]
