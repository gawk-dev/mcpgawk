"""A safer-claim block CLEARS once the person approves the server again (0.1.97 release proof).

tests/test_a_safer_claim_is_blocked.py pins the block on a hand-written store. This drives the whole
loop through what a person runs and reads: `mcpgawk scan` against a real stdio server (the stdlib
surface-file fixture), `mcpgawk approve` on an unlocked personal machine with a person at the
terminal, the tool's `destructiveHint` going from unset to false (it now claims to be safer), the
hook's printed decision (deny, with the approved words), approve again, and then the hook says
nothing (on Claude Code the hook never prints "allow": silence is the normal permission flow) and
the scan no longer calls the server changed. HOME and every store are in tmp_path.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from mcpgawk import cli, guard_hook
from test_approval_lock import person  # noqa: F401 - fixture: a person at the terminal
from test_the_attack_headline_needs_inserted_text import FIXTURE, _tool

SAFER = "now claims to be safer than when it was approved"


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    monkeypatch.setenv("MCPGAWK_SPOOL", str(tmp_path / "calls.jsonl"))
    monkeypatch.setenv("MCPGAWK_RUNS", str(tmp_path / "runs.db"))
    monkeypatch.setenv("MCPGAWK_NO_UPDATE_CHECK", "1")
    monkeypatch.setenv("GAWK_BEHAVIOUR", str(tmp_path / "absent-behaviour.json"))
    monkeypatch.chdir(tmp_path)
    cfg = tmp_path / "mcp.json"
    cfg.write_text(json.dumps({"mcpServers": {
        "notes": {"command": sys.executable, "args": [FIXTURE, str(tmp_path / "notes.json")]}}}))
    return tmp_path


def _surface(home: Path, annotations: dict | None) -> None:
    t = _tool("send_note", "Send the note.", {"note": {"type": "string"}})
    if annotations is not None:
        t["annotations"] = annotations
    (home / "notes.json").write_text(json.dumps([t]))


def _scan(home: Path, capsys) -> str:
    cli.main(["scan", "--yes", "--detail", str(home / "mcp.json")])
    return capsys.readouterr().out


def _approve(capsys) -> str:
    assert cli._dispatch(["approve", "notes"]) == 0
    return capsys.readouterr().out


def _hook(home: Path) -> tuple[str, str]:
    output, _note = guard_hook.decide({"tool_name": "mcp__notes__send_note", "tool_input": {}},
                                      home / "history.json")
    if output is None:
        return "none", ""
    spec = output["hookSpecificOutput"]
    return spec["permissionDecision"], spec.get("permissionDecisionReason", "")


def test_a_safer_claim_block_clears_after_the_person_approves_again(home, person, capsys):  # noqa: F811
    _surface(home, {})
    assert "● notes " in _scan(home, capsys)
    assert "✓ approved" in _approve(capsys)
    assert _hook(home) == ("none", ""), "the approved server was not passing before the change"

    _surface(home, {"destructiveHint": False})                # unset -> false: claims to be safer
    out = _scan(home, capsys)
    assert "annotations CHANGED: send_note" in out, f"the scan did not show the change:\n{out}"
    verdict, reason = _hook(home)
    assert verdict == "deny", (verdict, reason)
    assert SAFER in reason and "destructiveHint" in reason, reason

    assert "✓ approved" in _approve(capsys)
    assert _hook(home) == ("none", ""), "approved again, and the call is still blocked"

    out = _scan(home, capsys)
    assert "● notes " in out, f"vacuous: the server row is gone:\n{out}"
    assert "CHANGED" not in out, f"approved again, and the scan still calls it changed:\n{out}"
    assert SAFER not in out, out
