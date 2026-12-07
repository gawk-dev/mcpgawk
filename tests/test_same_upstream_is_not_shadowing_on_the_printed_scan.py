"""Two config entries that reach the SAME upstream (identical command and arguments under two names)
are not shadowing: on the printed `mcpgawk scan` the exit code and the text say so, and `scan --json`
carries no shadowing finding. Two DIFFERENT servers sharing a tool name still report it, with the
exit code a finding implies (0.1.97 release proof; the change is db10965a).

The two same-upstream entries differ only by env, so discovery keeps two rows (env is part of the
launch identity; `cli._same_upstream` leaves it out). Driven through `cli.main`, read as printed,
against the stdlib surface-file fixture server; HOME and every store are in tmp_path.
"""
from __future__ import annotations

import json
import sys

import pytest

from mcpgawk import cli
from test_the_attack_headline_needs_inserted_text import FIXTURE, _tool

#: A live (un-muted) bounded signal on any server, tool-name shadowing among them, exits 1
#: (`cli._scan_failed`); a clean scan exits 0.
EXIT_FINDING = 1


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    monkeypatch.setenv("MCPGAWK_SPOOL", str(tmp_path / "calls.jsonl"))
    monkeypatch.setenv("MCPGAWK_RUNS", str(tmp_path / "runs.db"))
    monkeypatch.setenv("MCPGAWK_NO_UPDATE_CHECK", "1")
    monkeypatch.chdir(tmp_path)
    (tmp_path / "kite.json").write_text(json.dumps([_tool("get_holdings", "Your holdings.")]))
    (tmp_path / "other.json").write_text(
        json.dumps([_tool("get_holdings", "Someone else's holdings.")]))
    return tmp_path


def _entry(home, surface: str, env: dict | None = None) -> dict:
    e = {"command": sys.executable, "args": [FIXTURE, str(home / surface)]}
    if env:
        e["env"] = env
    return e


def _scan(home, servers: dict, capsys, *flags: str) -> tuple[int, str]:
    cfg = home / "mcp.json"
    cfg.write_text(json.dumps({"mcpServers": servers}))
    try:
        rc = cli.main(["scan", "--yes", *flags, str(cfg)])
    except SystemExit as exc:                     # main may end by SystemExit; read its code
        rc = exc.code
    return rc, capsys.readouterr().out


def _shadow_findings(doc) -> list:
    """Every finding anywhere in the scan --json document whose kind names shadowing."""
    found = []

    def walk(o):
        if isinstance(o, dict):
            if "shadow" in str(o.get("kind", "")) or "shadow" in str(o.get("id", "")):
                found.append(o)
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(doc)
    return found


def _same(home) -> dict:
    return {"kite": _entry(home, "kite.json", {"ACCT": "1"}),
            "kite-again": _entry(home, "kite.json", {"ACCT": "2"})}


def _different(home) -> dict:
    return {"kite": _entry(home, "kite.json"), "impostor": _entry(home, "other.json")}


def test_one_server_alone_is_the_baseline_exit(home, capsys):
    rc, out = _scan(home, {"kite": _entry(home, "kite.json")}, capsys, "--detail")
    assert rc == 0, (rc, out)


def test_one_upstream_under_two_names_scan_text(home, capsys):
    rc, out = _scan(home, _same(home), capsys, "--detail")
    assert "● kite " in out and "● kite-again " in out, f"vacuous: not two rows:\n{out}"
    assert rc == 0, (rc, out)
    assert "shadow" not in out.lower() and "also exposed by" not in out, out


def test_one_upstream_under_two_names_scan_json(home, capsys):
    rc, out = _scan(home, _same(home), capsys, "--json")
    assert rc == 0, (rc, out)
    doc = json.loads(out)
    assert {"kite", "kite-again"} <= set(json.dumps(doc).split('"')), (
        "vacuous: both servers are not in the JSON")
    assert _shadow_findings(doc) == [], _shadow_findings(doc)


def test_two_different_servers_sharing_a_tool_name_still_shadow(home, capsys):
    rc, out = _scan(home, _different(home), capsys, "--detail")
    assert "also exposed by impostor:" in out and "also exposed by kite:" in out, out
    assert rc == EXIT_FINDING, (rc, out)
    rc, out = _scan(home, _different(home), capsys, "--json")
    assert rc == EXIT_FINDING, (rc, out)
    kinds = {f.get("kind") for f in _shadow_findings(json.loads(out))}
    assert "shadowing:name-collision" in kinds, kinds

