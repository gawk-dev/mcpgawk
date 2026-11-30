"""Each page the 0.1.95 walk read says one thing, in whole sentences (W10, W13, W14, W15, W17, W18).

The machine is the shared walk fixture (`machine`, from the count tests: seven changed servers,
one record under two config names, servers never measured, a sign-in that is yours, two behind
a vendor's wall and one set aside), plus what each item needs: a call log with rows inside and
outside the 14-day window and to servers in no config, two agents, a verify run, and a changed
server whose only change is a schema. Every test reads the rendered page as a person reads it.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone

import pytest

from mcpgawk import history, panel, spool

from test_every_surface_says_the_same_hold_state import _pane, _text
from test_one_number_per_count_on_every_surface import machine  # noqa: F401 - the fixture
from test_the_baseline_count_is_one_number import _read_by_a_person


def _recollect() -> dict:
    """`machine` collects before any call log exists; a test that writes one reads it again."""
    return panel.collect()


# ── W10: the sign-in card is a whole sentence ───────────────────────────────────────────────────
def test_w10_the_sign_in_card_says_what_the_server_shows_to_a_signed_in_session(machine, tmp_path):
    store_path = tmp_path / "history.json"
    store = history.load(str(store_path))
    tools = {"list_orders": "h1", "place_order": "h2"}
    store["servers"]["mcp:s1"] = {
        "aliases": ["s1"],
        "history": [{"pin": "p1", "transport": "http", "tools": dict(tools),
                     "items": {f"tool.{t}": h for t, h in tools.items()},
                     "measured_at": "2026-11-20T10:00:00+00:00"}]}
    history.save(store, str(store_path))
    d = _recollect()
    today = " ".join(_text(_pane(panel.render(d, token="T"), "p9")))
    assert "Measured signed out: 2 tools." in today, today[:2000]
    assert "Sign in to measure what it shows to a signed-in session." in today
    assert "shows a signed-in session" not in today


# ── W18: Decisions lists what it counts, names a kind, and fits its card ────────────────────────
T_APPROVED, T_CHANGED = "2026-10-01T00:00:00+00:00", "2026-10-04T00:00:00+00:00"


def _sighting(items: dict[str, str], at: str, pin: str, **extra) -> dict:
    tools = {k.split(".", 1)[1]: h for k, h in items.items() if k.startswith("tool.")}
    return {"pin": pin, "transport": "http", "tools": tools, "items": dict(items),
            "texts": {k: f"does {k} {h}" for k, h in items.items()}, "measured_at": at, **extra}


def _changed_record(name: str, before: dict, after: dict) -> dict:
    return {"aliases": [name], "approved": before, "approved_via": "approve",
            "approved_at": "2026-10-02T00:00:00+00:00", "approved_by": "person@host",
            "history": [before, {**after, "seen": T_CHANGED}]}


def _decisions_with(tmp_path, records: dict[str, dict]) -> str:
    store_path = tmp_path / "history.json"
    store = history.load(str(store_path))
    store["servers"].update(records)
    history.save(store, str(store_path))
    return _pane(panel.render(_recollect(), token="T"), "p3")


def _decision_row(pane: str, name: str) -> str:
    row = next((r for r in re.findall(r"<tr>.*?</tr>", pane, re.S)
                if re.search(rf'<td class="nm">{re.escape(name)}\b', r)), None)
    assert row, f"{name} has no Decisions row"
    return " ".join(_text(row))


def test_w18_a_schema_only_change_is_listed_not_only_counted(machine, tmp_path):
    items = {"tool.search": "h1", "tool.send": "h2", "tool.read": "h3"}
    before = _sighting(items, T_APPROVED, "p1",
                       schemas={k: f"s-{k}" for k in items},
                       props={k: ["q"] for k in items})
    after = _sighting(items, T_CHANGED, "p2",
                      schemas={k: f"s2-{k}" for k in items},
                      props={k: ["q", "cc"] for k in items})
    pane = _decisions_with(tmp_path, {"mcp:c1": _changed_record("c1", before, after)})
    row = _decision_row(pane, "c1")
    assert "more change" not in row.split("changed its input schema")[0], row
    assert row.count("changed its input schema") == 2, row
    assert "new parameter: cc" in row and "(s)" not in row, row
    assert re.search(r"…and 1 more change — the full diff is in mcpgawk decide", row), row


def test_w18_no_more_line_is_ever_left_with_nothing_listed_before_it(machine):
    pane = _pane(panel.render(machine, token="T"), "p3")
    rows = [" ".join(_text(r)) for r in re.findall(r"<tr>.*?</tr>", pane.split("<tbody>", 1)[1],
                                                   re.S)]
    assert len(rows) == len(machine["pending"])
    for row in rows:
        assert "…and" not in row or re.search(
            r"(rewrote|declares|appeared|removed|changed)", row.split("…and")[0]), row


def test_w18_a_resource_or_a_prompt_is_never_called_a_tool(machine, tmp_path):
    before = _sighting({"tool.read": "h1"}, T_APPROVED, "p1")
    after = _sighting({"tool.read": "h1", "resource.notes": "r1", "prompt.brief": "q1"},
                      T_CHANGED, "p2")
    pane = _decisions_with(tmp_path, {"mcp:c2": _changed_record("c2", before, after)})
    row = _decision_row(pane, "c2")
    assert "resource.notes was not in the baseline and appeared since. It is a resource" in row, row
    assert "prompt.brief was not in the baseline and appeared since. It is a prompt" in row, row
    assert "A tool that shows up later" not in row, row
    # A tool added still carries the tool sentence.
    tool_row = _decision_row(pane, "c3")
    assert "tool.new_tool was not in the baseline and appeared since. A tool that shows up later" \
        in tool_row, tool_row


def test_w18_the_decisions_table_cannot_run_past_its_card(machine):
    """No browser is driven here (the brief bars MCP calls): the test pins the markup and CSS that
    make the fit hold at any width. Fixed layout shares the card's width by the colgroup; a cell's
    text, chips and the Approve button wrap inside their column."""
    page = panel.render(machine, token="T")
    pane = _pane(page, "p3")
    table = re.search(r'<table class="([^"]*)"><colgroup>(.*?)</colgroup>', pane, re.S)
    assert table and {"fx", "dec"} <= set(table.group(1).split()), pane[:800]
    widths = [float(w) for w in re.findall(r"width:(\d+(?:\.\d+)?)%", table.group(2))]
    assert len(widths) == 4 and abs(sum(widths) - 100) < 0.01, widths
    css = re.search(r"<style>(.*?)</style>", page, re.S).group(1)
    rule = lambda sel: re.search(re.escape(sel) + r"\{([^}]*)\}", css)  # noqa: E731
    assert "table-layout:fixed" in rule("table.fx").group(1)
    assert "overflow-wrap:anywhere" in rule("table.fx td").group(1)
    assert "white-space:normal" in rule("table.fx td").group(1)
    assert "white-space:normal" in rule("table.fx .chip").group(1)
    assert "flex-wrap:wrap" in rule("table.dec .rowact").group(1)
    assert "white-space:normal" in rule("table.dec .act-sm").group(1)
    assert "overflow-wrap:anywhere" in rule("table.dec td.nm").group(1)
    # Every Approve button sits in a row form under that table.
    assert pane.count('value="approve">Approve</button>') == len(machine["pending"])


# ── W17: Trust (and every page) renders code as code; its downloads say what they hold ──────────
def _every_page(d: dict) -> dict[str, str]:
    """The main page, every server's drawer and every /next item, as markup."""
    pages = {"main": panel.render(d, token="T")}
    for name in d.get("entries") or {}:
        pages[f"detail {name}"] = panel.render(d, token="T", sel=name)
    queue = panel.next_queue(d)
    for i, item in enumerate(queue):
        pages[f"next {i} {item.get('kind')} {item.get('name')}"] = panel.render_next(
            d, token="T", skip=",".join(panel.next_token(x) for x in queue[:i]))
    return pages


def test_w17_no_page_shows_a_literal_backtick(machine):
    pages = _every_page(machine)
    assert any("next" in k and "wall" in k for k in pages), "the fixture has no vendor-wall item"
    leaks = set()
    for html in pages.values():
        text = _read_by_a_person(html)
        leaks |= {m.group(0) for m in re.finditer(r"[^|`]{0,50}`[^`|]*`?", text)}
    assert not leaks, "\n".join(sorted(leaks))
    trust = _pane(pages["main"], "p5")
    assert "trusted only after <code>mcpgawk approve</code>" in trust, trust[:3000]


def test_w17_the_trust_downloads_say_they_are_the_call_log(machine):
    trust = _pane(panel.render(machine, token="T"), "p5")
    text = " ".join(_text(trust))
    assert "Every table on this page is downloadable" not in text
    note = re.search(r"[^.|]*calls\.jsonl[^|]*", _read_by_a_person(trust))
    assert note and "call log" in note.group(0), note and note.group(0)
    assert "every call your agents made, not the tables on this page" in text, text
    assert "mcpgawk-log.jsonl" in text          # the name the download is saved under


def test_w17_trust_and_servers_give_one_watched_count_with_its_unit(machine, tmp_path, monkeypatch):
    """kite: a verify run checked 15 tools; it exposes 8 now. Trust read "15", the coverage bar
    "8 / 8": one server, two numbers, neither with its unit."""
    d = _recollect()
    tools_now = len(panel.server_detail(d["store"], "mcp:c1")["current_tools"])
    d["verified_runs"] = {"c1": {"toolsChecked": tools_now + 13, "backend": "proxy",
                                 "skipped": []}}
    # The run's archive names every tool it lists now as answered (N1: a count alone, from
    # another surface, is no longer read as "watched").
    d["tool_watch"] = _answered_all(d, "c1")
    page = panel.render(d, token="T")
    want = f"{tools_now} of {tools_now} tools watched"
    trust_row = next(r for r in re.findall(r"<tr>.*?</tr>", _pane(page, "p5"), re.S)
                     if '<td class="nm">c1</td>' in r)
    assert want in " ".join(_text(trust_row)), trust_row
    bar = re.search(r'<span class="lb">c1</span>.*?<span class="vl">(.*?)</span>', page, re.S)
    assert bar and bar.group(1) == want, bar and bar.group(1)
    assert str(tools_now + 13) not in " ".join(_text(trust_row))


# ── W15: Servers counts a server's calls as the agent map does; a set-aside server is not asked ─
def _log(path, rows: list[dict]) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")


def _call(server: str, decision: str = "allow", *, days: float = 1.0, adapter: str = "cursor",
          code: str | None = None, session: str = "s1", tool: str = "read_note") -> dict:
    ts = datetime.now(timezone.utc).replace(hour=12, minute=0, second=0) - timedelta(days=days)
    row = {"ts": ts.isoformat(), "server": server, "tool": tool, "decision": decision,
           "basis": "declared" if decision != "defer" else "allowed-by-name",
           "adapter": adapter, "session": session}
    if code:
        row["reason_code"] = code
    return row


def _flat_calls(page: str, name: str) -> int:
    """The CALLS cell of one server's row in the Servers list."""
    pane = _pane(page, "p0")
    row = next((r for r in re.findall(r'<div class="row(?: sel)?">.*?\n</div>', pane, re.S)
                if f'<span class="nm">{name}</span>' in r), None)
    assert row, f"no Servers row for {name}"
    cells = re.findall(r'<span class="n cl-num"><b>([^<]*)</b>', row)
    assert len(cells) == 2, row
    return int(cells[1].replace(",", ""))                  # tools, then calls (N9: grouped)


def test_w15_a_servers_calls_column_is_the_agent_maps_count_for_that_server(machine, tmp_path):
    # Older than the 40-row display tile: 50 calls to alpha, then 45 to bravo, two to kite2.
    rows = ([_call("alpha", days=3) for _ in range(50)]
            + [_call("bravo", "deny" if i % 9 == 0 else "allow", days=2) for i in range(45)]
            + [_call("kite2", days=1), _call("kite2", "defer", days=1, code="allowed-by-name")])
    _log(tmp_path / "calls.jsonl", rows)
    d = _recollect()
    tree = panel.agent_server_tree(d)
    # Counted per store RECORD: kite and kite2 are one record under two config names, and every
    # surface gives each of its rows the record's one count (N3, 2026-11-30).
    key_of = lambda n: "mcp:" + ("kite" if n.startswith("kite") else n)    # noqa: E731
    by_record: dict[str, int] = {}
    for node in tree:
        for p in node["servers"]:
            by_record[key_of(p["server"])] = by_record.get(key_of(p["server"]), 0) + p["calls"]
    assert (by_record["mcp:alpha"], by_record["mcp:bravo"], by_record["mcp:kite"]) == (50, 45, 2)
    csv = panel.export_servers_csv().decode()
    page = panel.render(d, token="T")
    api = {it["name"]: it for it in panel.state(d)["servers"]}
    for name in ("alpha", "bravo", "kite", "kite2", "charlie"):
        want = by_record.get(key_of(name), 0)
        det = panel.server_detail(d["store"], key_of(name), d["fleet_calls"],
                                  names=panel.record_names(d, name, key_of(name)))
        assert det["calls_seen"] == want, name
        line = next(ln for ln in csv.splitlines() if ln.startswith(name + ","))
        assert line.rsplit(",", 1)[1].strip() == str(want), line
        assert api[name]["calls_seen"] == want, name
        assert _flat_calls(page, name) == want, name
    # The drawer's per-tool list is the same rows: never "no calls recorded" for a called server.
    drawer = panel.render(d, token="T", sel="bravo")
    side = drawer[drawer.index('<aside class="side">'):]
    assert "no calls recorded for this server" not in side.split("</aside>")[0]
    assert "45 call(s)" in side


def test_w15_a_set_aside_or_walled_server_is_never_said_to_need_a_sign_in(machine):
    """Already fixed by 47c98629 (X8): the map, the rows and Today read `signin_partition`."""
    page = panel.render(machine, token="T")
    text = _read_by_a_person(page)
    for name in ("aside1", "wall1", "wall2"):
        assert not re.search(rf"\b{name}\b[^|]{{0,20}}needs sign-in", text, re.I), name
    assert re.search(r"\bs1\b[^|]{0,20}needs sign-in", text, re.I), "the yours case still says it"
    for name, chip in (("aside1", "Set aside"), ("wall1", "Blocked by vendor")):
        row = re.search(rf'<span class="nm">{name}</span>.*?sign-in state">(?:<i></i>)?([^<]*)<',
                        _pane(page, "p0"), re.S)
        assert row and row.group(1) == chip, (name, row and row.group(1))


# ── W14: Agents says the machine's call counts once, one window for its two call views ─────────
def _two_agents(n_calls: int = 40) -> dict:
    """Two hooked agents and one without a hook; `shared` is configured in two agents."""
    entries = {f"cur{i}": {"_clients": ["cursor"]} for i in range(3)}
    entries.update({f"cc{i}": {"_clients": ["claude-code"]} for i in range(2)})
    entries["shared"] = {"_clients": ["cursor", "claude-code"]}
    entries["loose"] = {"_clients": ["windsurf"]}
    calls = [_call(["cur0", "cc1", "shared"][i % 3], "defer" if i % 4 == 0 else "allow",
                   days=i / 10, adapter="cursor" if i % 2 else "claude-code",
                   code="allowed-by-name") for i in range(n_calls)]
    return {"entries": entries, "adapters": {"cursor": {}, "claude-code": {}, "windsurf": {}},
            "hooks": {"cursor": True, "claude-code": True, "windsurf": False},
            "activity": {"calls": 1312, "checked": 74, "deferred": 1238},
            "recent_calls": calls, "fleet_calls": calls}


def test_w14_the_machine_wide_count_is_said_once_not_on_each_agent_row():
    d = _two_agents()
    pane = _pane(panel.render(d, token="T"), "p1")
    text = " ".join(_text(pane))
    assert text.count("74 of 1,312") == 1, text
    rows = re.findall(r"<tr>.*?</tr>", pane.split("<tbody>", 1)[1].split("</tbody>", 1)[0], re.S)
    agent_rows = [" ".join(_text(r)) for r in rows]
    assert len(agent_rows) == 3
    for r in agent_rows:
        assert "1312" not in r and "on this machine were checked" not in r, r
    assert "Every agent on this machine together, from the call log: on this machine 74 of " \
        "1,312 call(s) were checked" in text, text


def test_w14_group_by_and_the_call_list_count_the_same_calls_and_say_how_many():
    d = _two_agents(40)
    pane = _pane(panel.render(d, token="T"), "p1")
    head = re.search(r"<h2>group by · the newest ([\d,]+) calls in the log, (\S+) → (\S+)</h2>", pane)
    assert head and int(head.group(1)) == 40, re.findall(r"<h2>.*?</h2>", pane)
    first_group = re.search(r'<table class="gt" id="gt0"><tbody>(.*?)</tbody>', pane, re.S).group(1)
    assert sum(int(n) for n in re.findall(r'<td class="num">(\d+)</td>', first_group)) == 40
    listed = pane.split("recent calls ·", 1)[1]
    assert re.match(r" the same 40 calls · arguments are never recorded</h2>", listed), listed[:120]
    assert len(re.findall(r"<tr><td class=\"dim\">", listed.split("<tbody>", 1)[1]
                          .split("</tbody>", 1)[0])) == 40


def test_w14_the_agents_header_counts_servers_each_once_and_says_so():
    pane = _pane(panel.render(_two_agents(), token="T"), "p1")
    head = re.search(r'<span class="count">(.*?)</span>', pane).group(1)
    # 7 servers configured; 6 reach an agent with the hook; `shared` is in two agents, counted once.
    assert head == "6 of 7 servers on an agent with the guard hook", head


# ── W13: Activity's numbers say their window, and "not checked" is one number ──────────────────
def test_w13_activity_says_one_not_checked_number_and_what_its_list_holds(machine, tmp_path):
    old = [_call("alpha", "defer", days=40, code="allowed-by-name") for _ in range(700)]
    recent = ([_call("alpha", "defer", days=3, code="allowed-by-name") for _ in range(300)]
              + [_call("bravo", "allow", days=2) for _ in range(1500)]
              + [_call("elsewhere", "defer", days=1) for _ in range(250)]     # in no config
              + [_call("charlie", "allow", days=0.5) for _ in range(400)])
    _log(tmp_path / "calls.jsonl", old + recent)           # oldest first, as the hook appends
    d = _recollect()
    page = panel.render(d, token="T")
    act = " ".join(_text(_pane(page, "p4")))
    in_window = 300 + 250
    nots = [int(n) for n in re.findall(r"(\d[\d,]*) (?:call\(s\) in the last 14 days were not "
                                       r"checked|NOT checked)", act)]
    assert nots and set(nots) == {in_window}, (nots, act[:1500])
    assert "in this log were not checked" not in act
    # The window names its clock: the chart counts UTC days (N4, 2026-11-30).
    assert re.search(r"last 14 UTC days, \d{4}-\d\d-\d\d → \d{4}-\d\d-\d\d", act), act[:1500]
    # The list: how many it shows, of what, from when.
    total = len(old) + len(recent)
    head = re.search(r"The full record — the newest ([\d,]+) calls, every outcome, newest first, "
                     r"(\S+) → (\S+)", act)
    assert head, act
    shown = int(head.group(1).replace(",", ""))
    assert shown == 500                                    # the 2,000 read, less the folded 250
    assert f"The log holds {total:,} calls since " in act, act
    assert "This list reads its newest 2,000 rows, and folds the 250 calls to servers in no " \
        "agent config at the end; it shows the newest 500 of the 1,750 left." in act, act
    assert "every checked call" not in act
    rail = re.search(r'for="n4">.*?</label>', page, re.S).group(0)
    assert "run and decision" not in rail and "the calls your agents made" in rail


def test_w18_the_more_line_counts_the_changes_the_row_did_not_name(machine, tmp_path):
    """Three tools removed, one named: the rest is counted as "…and 2 more changes" after it,
    over the same distinct keys."""
    before = _sighting({f"tool.t{i}": "h1" for i in range(4)}, T_APPROVED, "p1")
    after = _sighting({"tool.t0": "h1"}, T_CHANGED, "p2")
    pane = _decisions_with(tmp_path, {"mcp:c4": _changed_record("c4", before, after)})
    row = _decision_row(pane, "c4")
    assert row.count("was removed.") == 1, row
    assert "…and 2 more changes — the full diff is in mcpgawk decide" in row, row


def _answered_all(d: dict, name: str) -> dict:
    """`collect()`'s `tool_watch` for one server whose kept run got an answer from every tool it
    lists now, by name (the archive's record, which N1 counts from)."""
    tools = [k.split(".", 1)[1] if k.startswith("tool.") else k
             for k in panel.server_detail(d["store"], f"mcp:{name}")["current_tools"]]
    return {name: {"run": "2026-11-20T09-00-00Z", "answered": tools, "tried": tools,
                   "signin": "", "runs": 1}}


def test_w17_a_servers_filter_does_not_change_trusts_watched_count(machine):
    d = dict(machine)
    tools_now = len(panel.server_detail(d["store"], "mcp:c1")["current_tools"])
    d["verified_runs"] = {"c1": {"toolsChecked": tools_now + 13, "backend": "proxy", "skipped": []}}
    d["tool_watch"] = _answered_all(d, "c1")
    want = f"{tools_now} of {tools_now} tools watched"
    for kw in ({}, {"q": "zzz-matches-nothing"}, {"tier_filter": "unverified"}):
        trust = _pane(panel.render(d, token="T", **kw), "p5")
        row = next(r for r in re.findall(r"<tr>.*?</tr>", trust, re.S) if '<td class="nm">c1</td>' in r)
        assert want in " ".join(_text(row)), (kw, row)
