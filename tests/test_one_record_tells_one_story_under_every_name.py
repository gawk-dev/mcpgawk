"""One store record tells ONE story under every name it is shown by (re-walk N3, 30 Nov 2026).

kite is configured in two agents under the same name, with two different commands, so the panel
shows two rows, `kite` and `kite#2`, for one record. Calls are logged under the name the agent
calls, `kite`, never `kite#2`. The re-walk read:
  * the Servers CALLS column 14 for one row and 0 for the other, and one drawer listing calls
    beside the other's "no calls recorded";
  * the agent map: "used, not in this config" for kite beside "configured, never used" for
    kite#2, inside one agent;
  * "what the guard has seen" 14 calls, of which 9 came through `mcpgawk wrap`, not the guard.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone

import pytest

from mcpgawk import history, panel, spool

from test_every_surface_says_the_same_hold_state import _pane, _text

TOOLS = ("get_ltp", "get_quotes", "get_holdings")
HOOK_CALLS = 5          # cursor, through the guard hook, under the name `kite`
WRAP_CALLS = 9          # through mcpgawk wrap, under the name `kite`


def _sight(at: str) -> dict:
    return {"pin": "p1", "transport": "http", "tools": {t: "h" for t in TOOLS},
            "items": {f"tool.{t}": "h" for t in TOOLS}, "measured_at": at}


def _call(adapter: str, i: int) -> dict:
    ts = (datetime.now(timezone.utc) - timedelta(hours=2 + i)).isoformat()
    return {"ts": ts, "server": "kite", "tool": TOOLS[i % len(TOOLS)],
            "decision": "allow" if adapter != "wrap" else "defer",
            "basis": "declared" if adapter != "wrap" else "wrap", "adapter": adapter,
            "session": "s1"}


@pytest.fixture
def walk(request, tmp_path, monkeypatch):
    home = request.getfixturevalue("_never_the_real_agent_configs")
    if home is None:
        pytest.skip("needs the temp home")
    (home / ".cursor").mkdir(parents=True, exist_ok=True)
    (home / ".cursor" / "mcp.json").write_text(json.dumps({"mcpServers": {
        "kite": {"command": "npx", "args": ["-y", "mcp-remote",
                                            "https://mcp.kite.example.test/mcp"]}}}),
        encoding="utf-8")
    (home / ".claude.json").write_text(json.dumps({"mcpServers": {
        "kite": {"command": "/nonexistent/kite-local", "args": []}}}), encoding="utf-8")
    store_path = tmp_path / "history.json"
    at = "2026-10-01T00:00:00+00:00"
    history.save({"servers": {"mcp:kite": {
        "aliases": ["kite", "kite#2"], "approved": _sight(at), "history": [_sight(at)],
        "approved_via": "approve", "approved_at": at, "approved_by": "person@host"}}},
        str(store_path))
    log = tmp_path / "calls.jsonl"
    rows = ([_call("cursor", i) for i in range(HOOK_CALLS)]
            + [_call("wrap", i) for i in range(WRAP_CALLS)])
    log.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    monkeypatch.setenv(spool.SPOOL_ENV, str(log))
    monkeypatch.setenv("MCPGAWK_HISTORY", str(store_path))
    monkeypatch.setenv("MCPGAWK_RUNS", str(tmp_path / "runs.db"))
    monkeypatch.setenv("MCPGAWK_PROTECTED", str(tmp_path / "protected-agents.json"))
    monkeypatch.setenv("GAWK_BEHAVIOUR_PROFILE", str(tmp_path / "behaviour.json"))
    monkeypatch.setenv("MCPGAWK_NO_UPDATE_CHECK", "1")
    monkeypatch.delenv("MCPGAWK_SERVER", raising=False)
    d = panel.collect()
    entries = d.get("entries") or {}
    assert {"kite", "kite#2"} <= set(entries), sorted(entries)
    # The walk's shape: each agent's config calls it `kite`; the panel shows the second `kite#2`,
    # and the agent that made the calls is the one whose entry is shown as `kite#2`.
    assert {c for e in (entries["kite"], entries["kite#2"]) for c in e["_names"].values()} == {"kite"}
    assert entries["kite#2"]["_clients"] == ["cursor"], entries["kite#2"]["_clients"]
    return d


def _calls_cell(page: str, name: str) -> int:
    row = next((r for r in re.findall(r'<div class="row(?: sel)?">.*?\n</div>', _pane(page, "p0"),
                                      re.S)
                if f'<span class="nm">{name}</span>' in r), None)
    assert row, f"no Servers row for {name}"
    return int(re.findall(r'<span class="n cl-num"><b>([^<]*)</b>', row)[1].replace(",", ""))


def _drawer(d: dict, name: str) -> str:
    page = panel.render(d, token="T", sel=name, tab="n0")
    return page[page.index('<aside class="side">'):].split("</aside>")[0]


def test_both_rows_of_one_record_show_its_one_call_count(walk):
    page = panel.render(walk, token="T")
    assert _calls_cell(page, "kite") == _calls_cell(page, "kite#2") == HOOK_CALLS + WRAP_CALLS
    api = {it["name"]: it["calls_seen"] for it in panel.state(walk)["servers"]}
    assert api["kite"] == api["kite#2"] == HOOK_CALLS + WRAP_CALLS
    csv = {ln.split(",")[0]: ln.rsplit(",", 1)[1].strip()
           for ln in panel.export_servers_csv().decode().splitlines()[1:]}
    assert csv["kite"] == csv["kite#2"] == str(HOOK_CALLS + WRAP_CALLS)


def test_both_drawers_list_the_same_calls(walk):
    a, b = _drawer(walk, "kite"), _drawer(walk, "kite#2")
    for side in (a, b):
        assert "no calls recorded for this server" not in side
    lists = [re.findall(r'<td class="nm">([^<]*)</td><td class="dim">(\d+) call\(s\)</td>', s)
             for s in (a, b)]
    assert lists[0] == lists[1] and sum(int(n) for _t, n in lists[0]) == HOOK_CALLS + WRAP_CALLS


def test_what_the_guard_has_seen_says_which_recorder_each_count_came_from(walk):
    side = " ".join(_text(_drawer(walk, "kite")))
    assert (f"what the guard has seen · {HOOK_CALLS + WRAP_CALLS} calls: {HOOK_CALLS} through "
            f"the guard hook, {WRAP_CALLS} through mcpgawk wrap") in side, side[:800]


def test_one_agent_has_one_line_for_one_record_configured_and_used(walk):
    tree = {n["agent"]: n for n in panel.agent_server_tree(walk)}
    cursor = tree["cursor"]["servers"]
    assert len(cursor) == 1, cursor
    line = cursor[0]
    assert line["declared"] and line["observed"] and line["calls"] == HOOK_CALLS, line
    # wrap's calls are their own bucket, said as carrying no agent, never as an agent's line
    assert tree["wrap"]["attributed"] is False and tree["wrap"]["note"]
    page = panel.render(walk, token="T")
    assert "used, not in this config" not in page
