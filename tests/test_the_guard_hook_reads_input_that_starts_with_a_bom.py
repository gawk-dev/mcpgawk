"""A hook event that starts with a UTF-8 byte-order mark is still read (Windows finding W13,
docs/windows-check-2026-11-21.md).

Measured on the Windows laptop: Windows PowerShell 5.1 adds a BOM when it pipes text into a program,
and the hook then printed "hook input was not JSON (Unexpected UTF-8 BOM ...) — deferring, not
blocking". A defer lets the call through unchecked, so any agent or wrapper on Windows that hands the
hook its event this way would get no protection at all.

Driven the way the hook runs: by file path, bytes on stdin.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

HOOK = Path(__file__).resolve().parents[1] / "src" / "mcpgawk" / "guard_hook.py"
EVENT = {"hook_event_name": "PreToolUse", "session_id": "t", "tool_name": "mcp__x__y", "tool_input": {}}


def _run(tmp_path, data: bytes, **extra):
    env = dict(os.environ, MCPGAWK_HISTORY=str(tmp_path / "history.json"),
               MCPGAWK_SPOOL=str(tmp_path / "calls.jsonl"), PYTHONUTF8="1")
    env.update(extra)
    return subprocess.run([sys.executable, str(HOOK), "--format", "claude"], input=data,
                          capture_output=True, env=env, timeout=60)


def test_an_event_with_a_bom_is_decided_like_one_without(tmp_path):
    plain = _run(tmp_path, json.dumps(EVENT).encode("utf-8"))
    bom = _run(tmp_path, b"\xef\xbb\xbf" + json.dumps(EVENT).encode("utf-8"))
    assert b"not JSON" not in bom.stderr, bom.stderr.decode(errors="replace")
    assert bom.stdout == plain.stdout and plain.stdout, (plain.stdout, bom.stdout)


def test_input_that_really_is_not_json_still_defers_loudly(tmp_path):
    r = _run(tmp_path, b"\xef\xbb\xbfnot json at all")
    assert b"not JSON" in r.stderr and r.returncode == 0


def test_a_bom_is_handled_when_stdin_is_not_utf8(tmp_path):
    """Windows before Python 3.15 decodes stdin with the code page: the BOM is then three cp1252
    characters, which stripping U+FEFF from text misses (review, 2026-11-21)."""
    plain = _run(tmp_path, json.dumps(EVENT).encode("utf-8"), PYTHONUTF8="0", PYTHONIOENCODING="cp1252")
    bom = _run(tmp_path, b"\xef\xbb\xbf" + json.dumps(EVENT).encode("utf-8"),
               PYTHONUTF8="0", PYTHONIOENCODING="cp1252")
    assert b"not JSON" not in bom.stderr, bom.stderr.decode(errors="replace")
    assert bom.stdout == plain.stdout and plain.stdout
