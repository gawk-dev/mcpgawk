"""A count is ONE number on every surface that shows it, and says its unit (release walk, 27 Nov
2026: W9, W11, W12, X5, X7, X8, X9, X10, X11, X17).

The machine below is shaped like the one the walk saw and sized so every old rule gives a
different number: seven changed servers (one of them reached under two config names), servers
never measured, records in no config, a server waiting on a sign-in, a tool delta with adds and
removes, and a call log longer than the reader's cap. Each test reads what a person reads,
compares it with the count worked out here from the fixture, and follows a chip's own link to
count the rows it lands on.
"""
from __future__ import annotations

import json
import re
from urllib.parse import parse_qs, urlsplit

import pytest

from mcpgawk import history, panel, spool, status

from test_the_baseline_count_is_one_number import _read_by_a_person
from test_every_surface_says_the_same_hold_state import _pane, _text

STEADY = ("alpha", "bravo", "charlie")                 # a person approved, unchanged
CHANGED = ("c1", "c2", "c3", "c4", "c5", "c6")         # a person approved, changed since
TWO_NAMES = ("kite", "kite2")                          # ONE changed record under two config names
FRESH = ("f1", "f2", "f3")                             # configured, never scanned
GONE = ("g1", "g2")                                    # a record, in no agent's config
SIGNIN = ("s1",)                                       # waits on a browser sign-in: yours to do
WALLED = ("wall1", "wall2")                            # a vendor's wall: nobody here can sign in
ASIDE = ("aside1",)                                    # a sign-in the person set aside
PENDING = len(CHANGED) + 1                             # 7 records wait on a decision
T_APPROVED = "2026-10-01T00:00:00+00:00"
T_CHANGED = "2026-10-04T00:00:00+00:00"

#: kite's approved surface and its last sighting: 22 approved, 14 kept, 8 removed, 8 added.
KITE_APPROVED = tuple(f"old_{i:02d}" for i in range(22))
KITE_KEPT = KITE_APPROVED[:14]
KITE_ADDED = tuple(f"new_{i:02d}" for i in range(8))
KITE_REMOVED = len(KITE_APPROVED) - len(KITE_KEPT)


def _sight(tools: dict[str, str], at: str, pin: str = "p1") -> dict:
    return {"pin": pin, "transport": "http", "tools": dict(tools),
            "items": {f"tool.{t}": h for t, h in tools.items()},
            "texts": {f"tool.{t}": f"does {t} {h}" for t, h in tools.items()},
            "measured_at": at}


def _entry(aliases, approved: dict[str, str], now: dict[str, str] | None = None) -> dict:
    entry = {"aliases": list(aliases), "approved": _sight(approved, T_APPROVED),
             "history": [_sight(approved, T_APPROVED)], "approved_via": "approve",
             "approved_at": "2026-10-02T00:00:00+00:00", "approved_by": "person@host"}
    if now is not None:
        entry["history"].append({**_sight(now, T_CHANGED, "p2"), "seen": T_CHANGED})
    return entry


def _store() -> dict:
    one = {"read_note": "h1"}
    servers = {f"mcp:{n}": _entry([n], one) for n in STEADY + GONE}
    servers.update({f"mcp:{n}": _entry([n], one, {"read_note": "h2", "new_tool": "h9"})
                    for n in CHANGED})
    servers["mcp:kite"] = _entry(TWO_NAMES, {t: "h1" for t in KITE_APPROVED},
                                 {t: "h1" for t in KITE_KEPT + KITE_ADDED})
    return {"servers": servers}


@pytest.fixture
def machine(request, tmp_path, monkeypatch):
    """A temp home shaped like the walk's, read back through `panel.collect()`."""
    home = request.getfixturevalue("_never_the_real_agent_configs")
    if home is None:
        pytest.skip("needs the temp home")
    configured = {n: {"command": f"/nonexistent/{n}-binary", "args": []}
                  for n in STEADY + CHANGED + TWO_NAMES + FRESH}
    configured.update({n: {"command": "npx", "args": ["-y", "mcp-remote",
                                                      f"https://{n}.example.test/mcp"]}
                       for n in SIGNIN + ASIDE})
    configured.update({n: {"command": "npx", "args": ["-y", "mcp-remote",
                                                      f"https://mcp.figma.com/{n}"]}
                       for n in WALLED})
    from mcpgawk import remote_login
    for n in ASIDE:
        assert remote_login.set_signin_aside(n) is True
    cfg = home / ".cursor" / "mcp.json"
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text(json.dumps({"mcpServers": configured}), encoding="utf-8")
    store_path = tmp_path / "history.json"
    history.save(_store(), str(store_path))
    monkeypatch.setenv(spool.SPOOL_ENV, str(tmp_path / "calls.jsonl"))
    monkeypatch.setenv("MCPGAWK_HISTORY", str(store_path))
    monkeypatch.setenv("MCPGAWK_RUNS", str(tmp_path / "runs.db"))
    monkeypatch.setenv("MCPGAWK_PROTECTED", str(tmp_path / "protected-agents.json"))
    monkeypatch.setenv("GAWK_BEHAVIOUR_PROFILE", str(tmp_path / "behaviour.json"))
    monkeypatch.setenv("MCPGAWK_NO_UPDATE_CHECK", "1")
    monkeypatch.delenv("MCPGAWK_SERVER", raising=False)
    d = panel.collect()
    assert set(configured) <= set(d.get("entries") or {}), "the fixture's servers were not discovered"
    assert len(d["pending"]) == PENDING, "the fixture drifted"
    return d


def _follow(d: dict, href: str) -> str:
    """The page a link on the panel lands on, rendered from the link's OWN query."""
    href = href.replace("&amp;", "&")
    q = parse_qs(urlsplit(href).query)
    one = lambda k: (q.get(k) or [""])[0]                     # noqa: E731
    return panel.render(d, token=one("t"), q=one("q"), tier_filter=one("tier"), sel=one("sel"),
                        tab=one("tab"))


def _needs_you(page: str) -> str:
    """The Servers strip's "Needs you:" sentence."""
    m = re.search(r'<span class="bneeds">(.*?)</span></div>', page, re.S)
    assert m, "the Servers strip has no Needs-you line"
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", m.group(1))).strip()


# ── X7: the Servers strip's parts add up to the one queue ───────────────────────────────────────
def test_x7_the_rest_to_review_is_the_queue_less_what_the_strip_already_named(machine):
    page = panel.render(machine, token="T")
    needs = _needs_you(page)
    live = [it for it in panel.next_queue(machine) if not it.get("terminal")]
    kinds = [it["kind"] for it in live]
    assert kinds.count("decision") == PENDING and kinds.count("signin") == len(SIGNIN)
    rest = len(live) - PENDING - len(SIGNIN)
    assert rest >= len(FRESH), "the fixture has no item beyond sign-ins and approvals"
    signins = int(re.search(r"(\d+) sign-in", needs).group(1))
    approvals = int(re.search(r"(\d+) approval(?:\(s\)|s)? waiting", needs).group(1))
    more = int(re.search(r"(\d+) more to review", needs).group(1))
    assert (signins, approvals, more) == (len(SIGNIN), PENDING, rest), needs
    today = _read_by_a_person(_pane(page, "p9"))
    head = int(re.search(r"(\d+) things? needs? you", today).group(1))
    assert signins + approvals + more == head == len(live), (needs, head)


def _next_page_for(d: dict, key: str) -> str:
    """The /next page whose item is the changed server `key`."""
    queue = panel.next_queue(d)
    i = next(i for i, it in enumerate(queue) if it["kind"] == "decision" and it["key"] == key)
    return panel.render_next(d, token="T", skip=",".join(panel.next_token(x) for x in queue[:i]))


def _row(page: str, name: str) -> str:
    """One server's row of the Servers table, as markup."""
    for row in re.findall(r'<div class="row(?: sel)?">.*?</div>', _pane(page, "p0"), re.S):
        if re.search(rf'<span class="nm">{re.escape(name)}</span>', row):
            return row
    raise AssertionError(f"no Servers row for {name}")


# ── X10: one tool delta, as adds and removes, never a net figure called removals ────────────────
def test_x10_a_servers_row_states_the_same_adds_and_removes_as_next(machine):
    tally = re.search(r'<div class="tally">(.*?)</div>', _next_page_for(machine, "mcp:kite")).group(1)
    assert tally == f"0 changed · {len(KITE_ADDED)} added · {KITE_REMOVED} removed", tally
    for name in TWO_NAMES:
        row = _read_by_a_person(_row(panel.render(machine, token="T"), name))
        assert f"{len(KITE_APPROVED)} approved" in row, row
        assert f"{len(KITE_ADDED)} added" in row and f"{KITE_REMOVED} removed" in row, row
        said = {int(n) for n in re.findall(r"(\d+) removed", row)}
        assert said == {KITE_REMOVED}, f"a net figure is shown as removals: {row}"
    # status --json's server rows (panel.state) carry the same two numbers ...
    for name in TWO_NAMES:
        got = next(s for s in panel.state(machine)["servers"] if s["name"] == name)
        assert (got["tools_added"], got["tools_removed"]) == (len(KITE_ADDED), KITE_REMOVED), got
    # ... and /api/state's two tool lists give them to whoever takes the difference.
    rec = panel.api_state(machine)["store"]["servers"]["mcp:kite"]
    was, now = set(rec["approved"]["tools"]), set(rec["last"]["tools"])
    assert (len(now - was), len(was - now)) == (len(KITE_ADDED), KITE_REMOVED)


# ── X11: /next's headline is the sum of the parts under it, and says its unit ───────────────────
@pytest.mark.parametrize("key", ["mcp:kite", "mcp:c1"])
def test_x11_the_next_headline_is_the_sum_of_its_own_tally(machine, key):
    html = _next_page_for(machine, key)
    parts = re.search(r'<div class="tally">(\d+) changed · (\d+) added · (\d+) removed</div>', html)
    total = sum(int(n) for n in parts.groups())
    text = " ".join(_text(html))
    head = re.search(r"(\d+) of the tools it declares changed, were added or were removed", text)
    assert head, f"the headline states no unit: {text[:400]}"
    assert int(head.group(1)) == total, (head.group(0), parts.group(0))
    assert not re.search(r"\d+ changes? to the", text), "a second, unitless count of changes"


def test_x11_a_tool_in_several_of_the_reports_lists_is_one_change():
    from types import SimpleNamespace as NS
    r = NS(unreadable=None, injected=[], hostile=["a"], changed=["a", "b"], added=["c", "a"],
           removed=["d"], annotation_changed=["b"], schema_changed=["b", "e"])
    c = panel.change_counts(r)
    assert (c.changed, c.added, c.removed, c.total) == (2, 2, 1, 5), c   # a is added; b, e changed


# ── X9: leaving a filter keeps the person on the Servers tab ────────────────────────────────────
def test_x9_the_filters_clear_link_stays_on_the_servers_tab(machine):
    page = panel.render(machine, token="T", tier_filter="changed", tab="n0")
    links = re.findall(r'<a class="clearf" href="([^"]+)"', page) + \
        re.findall(r'href="([^"]+)">Clear the filter', panel.render(
            machine, token="T", q="no-such-server", tab="n0"))
    assert len(links) == 2, links
    for href in links:
        q = parse_qs(urlsplit(href.replace("&amp;", "&")).query)
        assert q.get("tab") == ["n0"] and "tier" not in q and "q" not in q, href


# ── X17: a row cap is never reported as the total ───────────────────────────────────────────────
LOG_ROWS, LOG_SESSIONS, LOG_SERVERS = 5300, 53, 4           # longer than the old 5,000-row cap


def _write_log(path) -> None:
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone.utc)
    names = ("alpha", "bravo", "charlie", "c1")
    with open(path, "w", encoding="utf-8") as fh:
        for i in range(LOG_ROWS):                              # oldest first, as the hook appends
            fh.write(json.dumps({
                "ts": (now - timedelta(seconds=(LOG_ROWS - i) * 20)).isoformat(),
                "server": names[i % LOG_SERVERS], "tool": "read_note", "decision": "allow",
                "basis": "declared", "adapter": "cursor", "session": f"s{i % LOG_SESSIONS}"}) + "\n")


def test_x17_status_counts_the_whole_log_not_the_readers_cap(machine, tmp_path):
    _write_log(tmp_path / "calls.jsonl")
    assert len(spool.read(limit=10 ** 9)) == LOG_ROWS
    collected = status.collect()
    text = status.render(**collected)
    seen = re.search(r"(\d[\d,]*) MCP call(?:\(s\)|s)? seen across (\d+) agent session(?:\(s\)|s)?, "
                     r"(\d+) server(?:\(s\)|s)?", text)
    assert seen, text
    assert tuple(int(n.replace(",", "")) for n in seen.groups()) == \
        (LOG_ROWS, LOG_SESSIONS, LOG_SERVERS), seen.group(0)
    as_json = status.to_json(collected)
    assert as_json["activity"]["calls"] == LOG_ROWS, as_json["activity"]
    # The panel's own totals of the same log: the same number wherever it says "seen".
    d = panel.collect()
    assert d["activity"]["calls"] == LOG_ROWS
    page = _read_by_a_person(panel.render(d, token="T"))
    for m in re.finditer(r"(\d[\d,]*) (?:MCP )?calls?(?:\(s\))? seen", page):
        assert int(m.group(1).replace(",", "")) in (LOG_ROWS, 40), page[max(0, m.start() - 80):m.end() + 40]
    assert "5000" not in page and "5,000" not in page


def test_x17_the_agent_map_counts_configured_servers_apart_from_names_only_called(machine, tmp_path):
    _write_log(tmp_path / "calls.jsonl")
    with open(tmp_path / "calls.jsonl", "a", encoding="utf-8") as fh:
        for name in ("elsewhere-1", "elsewhere-2"):              # called, in no config here
            fh.write(json.dumps({"ts": "2026-11-20T10:00:00+00:00", "server": name,
                                 "tool": "t", "decision": "defer", "basis": "declared",
                                 "adapter": "cursor", "session": "s0"}) + "\n")
    d = panel.collect()
    # The servers cursor's config reaches, one per store record: kite and kite2 are one record
    # under two config names, and one line on the map (N3, 2026-11-30).
    servers = d["store"]["servers"]
    configured = len({next((k for k, v in servers.items() if n in (v.get("aliases") or [])), n)
                      for n, e in d["entries"].items() if "cursor" in (e.get("_clients") or [])})
    page = _read_by_a_person(_pane(panel.render(d, token="T"), "p0"))
    # The node as drawn (not its tooltip): nothing a person must read is cut off.
    node = re.search(r"cursor (\d+) servers · ([\d,]+) calls 2 called, in no config ", page)
    assert node, page[:1500]
    assert int(node.group(1)) == configured == len(d["entries"]) - (len(TWO_NAMES) - 1)
    assert int(node.group(2).replace(",", "")) == LOG_ROWS + 2, "the map counts a capped window"
    assert f"{configured + 2} servers" not in page


# ── X8: one count of sign-ins, and every sentence about them names its unit ─────────────────────
def _rows_shown(page: str) -> list[str]:
    """The server names in the Servers table of `page`."""
    return re.findall(r'<div class="row(?: sel)?">.*?<span class="nm">(.*?)</span>',
                      _pane(page, "p0"), re.S)


def test_x8_each_sign_in_sentence_counts_its_own_servers_and_its_link_shows_them(machine):
    parts = panel.signin_partition(machine)
    assert (sorted(parts["yours"]), sorted(parts["walled"]), sorted(parts["aside"])) == \
        (sorted(SIGNIN), sorted(WALLED), sorted(ASIDE)), parts
    page = panel.render(machine, token="T")
    sentences = {
        "yours": re.search(r'<a class="bask" href="([^"]+)">(\d+) sign-ins? ', page),
        "walled": re.search(r'(\d+) servers? cannot be signed into from here.*?<a href="([^"]+)"',
                            page, re.S),
        "aside": re.search(r'(\d+) servers? set aside by you.*?<a href="([^"]+)"', page, re.S),
    }
    for part, m in sentences.items():
        assert m, f"no sentence for the sign-ins that are {part}"
        a, b = m.groups()
        n, href = (int(b), a) if part == "yours" else (int(a), b)
        assert n == len(parts[part]), (part, m.group(0)[:200])
        assert sorted(_rows_shown(_follow(machine, href))) == sorted(parts[part]), \
            f"the {part} sentence says {n} and its link shows other rows ({href})"
    # Today's set-up strip: the same count of servers a person can sign in to, under its unit.
    today = _read_by_a_person(page)
    strip = re.search(r"Connect what needs signing in — ([^|]*)", today).group(1)
    assert f"{len(SIGNIN)} server needs your browser sign-in" in strip, strip
    assert f"{len(WALLED)} servers cannot be signed into from here" in strip, strip
    assert f"{len(ASIDE)} server set aside by you" in strip, strip
    # The agent map's "awaiting sign-in" is the same servers.
    nodes = panel.agent_server_tree(machine)
    assert sum(n["awaiting_signin"] for n in nodes) == len(SIGNIN), nodes
    # /next serves the same ones as work a person can do.
    live = [it["name"] for it in panel.next_queue(machine)
            if it["kind"] == "signin" and not it.get("terminal")]
    assert sorted(live) == sorted(SIGNIN)


def test_x8_capabilities_that_cannot_be_signed_into_are_counted_as_capabilities(machine):
    d = {**machine, "unscannable": [{"name": f"connector-{i}", "client": "claude.ai",
                                     "reason": "account-hosted"} for i in range(3)]}
    strip = re.search(r"Connect what needs signing in — ([^|]*)",
                      _read_by_a_person(panel.render(d, token="T"))).group(1)
    assert "3 capabilities cannot be signed into from here" in strip, strip
    assert f"{len(WALLED)} servers cannot be signed into from here" in strip, strip


# ── X5, X9: a tier chip means what status means, and equals what its own filter shows ───────────
def _chips(page: str) -> dict[str, tuple[int, str]]:
    """The Servers strip's tier chips: label -> (count, the chip's own link)."""
    strip = re.search(r'<span class="bradar">(.*?)</span><span class="bneeds">', page, re.S).group(1)
    return {label: (int(n), href) for href, n, label in
            re.findall(r'<a class="chip [^"]*bchip" href="([^"]+)"[^>]*><i></i>(\d+) ([^<]+)</a>', strip)}


def _fleet_rows(page: str) -> list[str]:
    """Server names in the Servers table ABOVE the bands of records that are in no config."""
    pane = _pane(page, "p0")
    table = pane[pane.index('<div class="thead">'):]
    table = table.split('<div class="grpband">')[0]
    return re.findall(r'<div class="row(?: sel)?">.*?<span class="nm">(.*?)</span>', table, re.S)


def _count_line(page: str) -> str:
    return re.sub(r"<[^>]+>", "", re.search(r'<span class="count rowcount">(.*?)</span>',
                                           page, re.S).group(1))


def _servers_counted(page: str) -> int:
    """How many SERVERS the filter's own count line says it shows (rows, unless it says both)."""
    line = _count_line(page)
    both = re.search(r"· (\d+) servers?\b", line)
    return int(both.group(1)) if both else int(re.match(r"(\d+) of \d+ rows?", line).group(1))


@pytest.fixture
def hooked(tmp_path, monkeypatch):
    """Four changed servers with the guard hook really installed: one held, one with a tool
    blocked, one still passing, one the hook's state cannot be told for (two records, one name)."""
    from test_every_surface_says_the_same_hold_state import _build
    m = _build(tmp_path, monkeypatch, hook=True)
    # passsrv has a blocked call in its past: a fact about a call, not the server's state now.
    from datetime import datetime, timedelta, timezone
    spool.append({"ts": (datetime.now(timezone.utc) - timedelta(days=3)).isoformat(),
                  "server": "passsrv", "tool": "ghost_tool",
                  "decision": "deny", "basis": "declared", "adapter": "claude-code",
                  "session": "s1"})
    return m


def test_x5_the_held_and_changed_chips_are_statuss_own_numbers(hooked):
    d = panel.collect()
    assert "passsrv" in (d.get("denied_servers") or set()), "the fixture's blocked call is not read"
    text = status.render(**status.collect())
    said = re.search(r"(\d+) server\(s\) changed since their baseline: (\d+) held, ", text)
    assert said, text
    changed_n, held_n = int(said.group(1)), int(said.group(2))
    # 6: the shared fixture gained narrsrv (a safety hint narrowed, partly blocked) on 6 Dec 2026.
    assert (changed_n, held_n) == (6, 1)
    page = panel.render(d, token="T")
    chips = _chips(page)
    assert "Blocked" not in chips, "a past blocked call is shown as the server's state"
    # "Changed" is every server status calls changed; the held ones are a count OF THEM.
    assert chips["Changed"][0] == changed_n, (chips, said.group(0))
    assert chips["of them Held"][0] == held_n, chips
    # The coverage bar's segment is drawn without the held part, and still SAYS the chip's number.
    assert f'title="Changed: {changed_n}"' in page and f'title="Changed: {changed_n - held_n}"' \
        not in page, re.findall(r'class="seg [^"]+"[^>]*title="[^"]*"', page)
    today =_read_by_a_person(_pane(page, "p9"))
    tile = re.search(r"\| Changed since their baseline \| \| (\d+) \|", today)
    assert tile and int(tile.group(1)) == changed_n, "one word, two numbers on Today: " + today[:900]
    # Every chip that is a link lands on as many servers as it says ("5 changed this week" is a
    # different set, which no filter shows, so it is not a link).
    for label, (n, href) in chips.items():
        assert _servers_counted(_follow(d, href)) == n, (label, n, href)
    assert "changed this week" in panel.render(d, token="T") and "changed this week" not in chips
    held_page = _follow(d, chips["of them Held"][1])
    assert _fleet_rows(held_page) == ["heldsrv"]
    changed_page = _follow(d, chips["Changed"][1])
    assert sorted(_fleet_rows(changed_page)) == ["dup", "heldsrv", "narrsrv", "partsrv", "passsrv"]
    # Two records answer to the one name "dup": six servers in five rows, and the line says why.
    line = _count_line(changed_page)
    assert "6 servers in 5 rows: two records can answer to one config name" in line, line
    assert "under several names" not in line, "the explanation is for the other direction"
    # /api/state gives each record the tier its row is filtered by.
    rows = panel.api_state(d)["store"]["servers"]
    assert {k: (r["tier"], r["hold"]) for k, r in rows.items() if r["pending"]} == {
        "mcp:heldsrv": ("changed", "held"), "mcp:partsrv": ("changed", "partly"),
        "mcp:passsrv": ("changed", "passing"), "mcp:dup": ("changed", "unknown"),
        "mcp:dup#0a1b2c3d": ("changed", "unknown"),
        "mcp:narrsrv": ("changed", "partly")}     # one tool blocked: the safer claim (6 Dec 2026)
    counts = panel.state(d)["counts"]
    assert (counts["blocked"], counts["changed"]) == (held_n, changed_n), counts


def test_x5_a_record_reached_under_two_config_names_is_one_changed_server(machine):
    text = status.render(**status.collect())
    changed_n = int(re.search(r"(\d+) server\(s\) changed since their baseline", text).group(1))
    assert changed_n == PENDING
    chips = _chips(panel.render(machine, token="T"))
    assert chips["Changed"][0] == PENDING, chips
    page = _follow(machine, chips["Changed"][1])
    assert sorted(_fleet_rows(page)) == sorted(CHANGED + TWO_NAMES)
    line = _count_line(page)
    assert _servers_counted(page) == PENDING and f"{PENDING + 1} of " in line, line
    assert "a server configured under several names has a row for each" in line, line
    assert panel.state(machine)["counts"]["changed"] == PENDING


def test_x9_every_chip_equals_the_rows_its_own_filter_shows_and_no_row_is_outside(machine):
    d = {**machine, "findings": [
        {"server": "alpha", "tool": "read_note", "code": "EXFIL", "severity": "high"},
        {"server": "c1", "tool": "read_note", "code": "EXFIL", "severity": "high"}]}
    page = panel.render(d, token="T", tab="n0")
    chips = _chips(page)
    assert {"Changed", "With findings", "Unverified"} <= set(chips), chips
    every_row = _fleet_rows(page)
    seen: list[str] = []
    for label, (n, href) in chips.items():
        landed = _follow(d, href)
        assert _servers_counted(landed) == n, (label, n, _count_line(landed))
        assert not label.startswith("of them"), "nothing is held with no guard hook"
        seen += _fleet_rows(landed)
    assert sorted(seen) == sorted(every_row), "a table row is under no chip, or under two"
    # The records in no config sit outside the chips, and the strip says how many.
    strip = _read_by_a_person(re.search(r'<div class="brief">.*?</div>', page, re.S).group(0))
    assert f"{len(GONE)} remembered, configured nowhere now" in strip, strip
    assert len(_rows_shown(page)) == len(every_row) + len(GONE)
    # "With findings" counts servers whose WORST state is a finding: c1 has one and is Changed.
    findings_page = _follow(d, chips["With findings"][1])
    assert "alpha" in _fleet_rows(findings_page) and "c1" not in _fleet_rows(findings_page)
    assert "1 more server with findings is under Changed" in _count_line(findings_page), \
        _count_line(findings_page)


# ── W9: a count of blocked calls and a count of held servers each say their unit ────────────────
def test_w9_blocked_calls_and_held_servers_are_each_labelled_with_their_unit(hooked):
    d = panel.collect()
    today = _read_by_a_person(_pane(panel.render(d, token="T"), "p9"))
    blocked_calls = sum(1 for r in spool.read(limit=10 ** 9) if r.get("decision") == "deny")
    assert blocked_calls == 1
    tile = re.search(r"\| Calls blocked \| \| (\d+) \|", today)
    assert tile and int(tile.group(1)) == blocked_calls, today
    assert not re.search(r"\| Blocked \| \| \d+ \|", today), "a tile counts calls under a bare word"
    # Held is a count of the Changed servers (X5), so it follows them and says so.
    chips = re.search(r"Servers by state: (\d+) Changed (\d+) of them Held", today)
    assert chips, "the tier chips do not say they count servers: " + today[:600]
    assert not re.search(r"\d+ Blocked\b", today), "a bare count under the word for a call's outcome"


# ── W11: one word for tools a verify run has run ────────────────────────────────────────────────
def test_w11_today_and_servers_use_one_word_for_tools_a_verify_run_watched(machine):
    page = panel.render(machine, token="T")
    today, servers = (_read_by_a_person(_pane(page, p)) for p in ("p9", "p0"))
    said = re.search(r"(\d+) of (\d+) exposed tools (\w+)", servers)
    assert said and said.group(3) == "watched", servers[:400]
    assert said.group(0) in today, today[:600]
    assert "exercised" not in today


# ── W12: a time says its date when it is not today, in a unit nobody can misread ────────────────
def test_w12_one_formatter_gives_the_unit_in_words_and_the_date_when_not_today():
    from datetime import datetime, timedelta, timezone
    now = datetime(2026, 11, 29, 12, 0, 0, tzinfo=timezone.utc)

    def at(**ago):
        return (now - timedelta(**ago)).strftime("%Y-%m-%dT%H:%M:%SZ")

    def day(**ago):
        return (now - timedelta(**ago)).astimezone().strftime("%Y-%m-%d")

    assert panel._ago(at(seconds=20), now=now) == "just now"
    assert panel._ago(at(minutes=1), now=now) == "1 min ago"
    assert panel._ago(at(minutes=2), now=now) == "2 min ago"
    assert panel._ago(at(days=1, hours=6), now=now) == f"1 day ago, {day(days=1, hours=6)}"
    assert panel._ago(at(days=17), now=now) == f"17 days ago, {day(days=17)}"
    assert panel._ago(at(days=61), now=now) == f"61 days ago, {day(days=61)}", "months, not minutes"
    same_day = panel._ago(at(hours=3), now=now)
    assert same_day in ("3 h ago", f"3 h ago, {day(hours=3)}"), same_day
    assert (day(hours=3) in same_day) == (day(hours=3) != day()), "the date is said when not today"
    assert panel.count_noun(1, "call") == "1 call" and panel.count_noun(2, "call") == "2 calls"
    assert panel.count_noun(0, "call") == "0 calls" and panel.count_noun(1400, "call") == "1,400 calls"
    assert panel.count_noun(2, "capability", "capabilities") == "2 capabilities"


def test_w12_no_page_shows_a_time_without_its_date_or_a_singular_with_a_plural_noun(machine, tmp_path):
    from datetime import datetime, timedelta, timezone
    then = datetime.now(timezone.utc) - timedelta(days=3)
    with open(tmp_path / "calls.jsonl", "w", encoding="utf-8") as fh:
        fh.write(json.dumps({"ts": then.strftime("%Y-%m-%dT%H:%M:%SZ"), "server": "alpha",
                             "tool": "read_note", "decision": "deny", "basis": "declared",
                             "adapter": "cursor", "session": "s1"}) + "\n")
    d = panel.collect()
    pages = [panel.render(d, token="T"), panel.render(d, token="T", ag="cursor", br="alpha", tab="n0"),
             panel.render(d, token="T", sel="alpha", tab="n0"), panel.render_next(d, token="T")]
    text = " ".join(_read_by_a_person(p) for p in pages)
    assert not re.search(r"\b\d+[mhd] ago\b", text), re.search(r".{60}\b\d+[mhd] ago\b", text).group(0)
    assert not re.search(r"\b1 calls\b", text), re.search(r".{60}\b1 calls\b", text).group(0)
    assert f"1 call · 1 blocked" in text or "1 call 1 blocked" in text, text[:800]
    assert f"3 days ago, {then.astimezone().strftime('%Y-%m-%d')}" in text
    assert re.search(r"\bstarted \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\b", text), "no start date"
    assert not re.search(r"\bstarted \d{2}:\d{2}:\d{2}\b", text), "a start time with no date"


def test_x5_a_server_with_a_blocked_call_is_on_today_once_not_also_in_a_folded_count(machine, tmp_path):
    """The walk's vault-rag: unchanged, with a blocked call in its past. It keeps a row on Today
    saying so, under its own tier, and is not counted again in that tier's folded line."""
    from datetime import datetime, timedelta, timezone
    with open(tmp_path / "calls.jsonl", "w", encoding="utf-8") as fh:
        fh.write(json.dumps({"ts": (datetime.now(timezone.utc) - timedelta(days=2)).isoformat(),
                             "server": "alpha", "tool": "ghost_tool", "decision": "deny",
                             "basis": "declared", "adapter": "cursor", "session": "s1"}) + "\n")
    d = panel.collect()
    page = panel.render(d, token="T")
    assert "alpha" not in _fleet_rows(_follow(d, "/?t=T&tier=blocked&tab=n0")), "a past call is not a hold"
    pane = _pane(page, "p9")
    fleet = pane[pane.index("Fleet · worst first"):]
    named = re.findall(r'<span class="nm">(.*?)</span>', fleet)
    assert named.count("alpha") == 1
    row = next(ln for ln in _text(fleet) if re.search(r"\balpha\b", ln))
    assert "a call was blocked" in row and "Unverified" in row, row
    folded = sum(int(n) for n in re.findall(r'<tr class="tgrp"><td colspan="5">[^<(]*\((\d+)\)', fleet))
    every = len(_rows_shown(page))
    assert len(named) + folded == every, (len(named), folded, every)
