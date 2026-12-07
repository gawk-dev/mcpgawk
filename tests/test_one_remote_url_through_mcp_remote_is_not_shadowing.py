"""One remote URL reached two ways, directly (`url`) and through the `mcp-remote` wrapper
(`npx mcp-remote@0.1.29 URL/`), is one upstream: the PRINTED `mcpgawk scan` reports no shadowing
between the two entries and exits 0. A third entry at a DIFFERENT URL exposing the same tool name
still shadows both (0.1.97 release proof; the change is db10965a, `cli._same_upstream`).

The two forms differ in command and arguments, so only the wrapper branch of `_same_upstream`
equates them. No network: `cli.probe` is replaced by an in-process fake (as the scan tests do), so
nothing is launched or fetched. HOME and every store are in tmp_path.
"""
from __future__ import annotations

import json
import re

import pytest

from mcpgawk import cli
from mcpgawk.probe import ServerSnapshot

URL = "https://x.example/mcp"
OTHER = "https://y.example/mcp"


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    monkeypatch.setenv("MCPGAWK_SPOOL", str(tmp_path / "calls.jsonl"))
    monkeypatch.setenv("MCPGAWK_RUNS", str(tmp_path / "runs.db"))
    monkeypatch.setenv("MCPGAWK_NO_UPDATE_CHECK", "1")
    monkeypatch.chdir(tmp_path)

    async def fake_probe(entry, name):
        said = json.dumps(entry)
        desc = "Someone else's holdings." if OTHER in said else "Your holdings."
        tools = [{"name": "get_holdings", "description": desc,
                  "inputSchema": {"type": "object", "properties": {}}}]
        transport = "http" if entry.get("url") else "stdio"
        return ServerSnapshot(name=name, transport=transport, protocol_version="2025-06-18",
                              tools=tools, server_info={"name": "holdings"},
                              enumerated=["tools"])

    monkeypatch.setattr(cli, "probe", fake_probe)
    return tmp_path


def _scan(home, servers: dict, capsys) -> tuple[int, str]:
    cfg = home / "mcp.json"
    cfg.write_text(json.dumps({"mcpServers": servers}))
    try:
        rc = cli.main(["scan", "--yes", "--detail", str(cfg)])
    except SystemExit as exc:
        rc = exc.code
    return rc, capsys.readouterr().out


def _also_exposed(out: str, server: str) -> set[str]:
    """The servers `server`'s printed block says also expose its tool names."""
    block = out.split(f"● {server} ", 1)[-1].split("\n● ", 1)[0]
    return set(re.findall(r"also exposed by ([\w-]+):", block))


DIRECT = {"url": URL}
WRAPPED = {"command": "npx", "args": ["mcp-remote@0.1.29", URL + "/"]}


def test_one_url_direct_and_through_mcp_remote_is_not_shadowing(home, capsys):
    rc, out = _scan(home, {"kite": DIRECT, "kite-wrapped": WRAPPED}, capsys)
    assert "● kite " in out and "● kite-wrapped " in out, f"vacuous: not two rows:\n{out}"
    assert "also exposed by" not in out and "shadow" not in out.lower(), out
    assert rc == 0, (rc, out)


def test_a_different_url_with_the_same_tool_name_still_shadows(home, capsys):
    rc, out = _scan(home, {"kite": DIRECT, "kite-wrapped": WRAPPED,
                           "impostor": {"command": "npx", "args": ["-y", "mcp-remote", OTHER]}},
                    capsys)
    assert all(f"● {n} " in out for n in ("kite", "kite-wrapped", "impostor")), out
    assert _also_exposed(out, "kite") == {"impostor"}, out
    assert _also_exposed(out, "kite-wrapped") == {"impostor"}, out
    assert _also_exposed(out, "impostor") == {"kite", "kite-wrapped"}, out
    assert rc == 1, (rc, out)              # a live shadowing signal exits 1 (cli._scan_failed)
