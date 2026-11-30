"""A count of servers "at a baseline" is ONE number, on every surface (release walk W16,
2026-11-27).

On one machine, at one moment, four numbers carried the noun:

  * Trust:              "monitor NOT running — 18 baseline(s)"   every approved record
  * Activity and /next: "14 of 20 servers have a baseline"       configured, changed ones included
  * /next:              "your 14 servers at a baseline — 13 you approved, 1 with no person's …"
  * status and Today:   "11 at a baseline — 8 you approved, 3 with no person's approval on record"

The rule is `protect.at_approved_baseline`: a server with an approved record that is NOT waiting
on a decision. `protect.baseline_facts` returns it once, with the other sets under their own
names, and a different set never borrows the noun.

The store below is shaped like that machine and sized so every old rule gives a different number:
7 approved records, 6 of them for configured servers, 5 at a baseline, 4 of those a person
approved. The tests read what a person READS on every surface and collect every number attached
to the noun, so a site added later is caught too.
"""
from __future__ import annotations

import json
import re

import pytest

from mcpgawk import history, panel, protect, spool, status

#: Config name -> how its record is set up. "gone" has a record and is in no agent's config;
#: "fresh" is configured and has never been scanned.
STEADY = ("alpha", "bravo", "charlie")          # a person approved, unchanged
UNATTENDED = ("delta",)                         # approved with no person present, unchanged
CHANGED = ("echo", "foxtrot")                   # a person approved, changed since: waiting
GONE = ("golf",)                                # a person approved, unchanged, configured nowhere
FRESH = ("hotel",)                              # configured, never scanned
CONFIGURED = STEADY + UNATTENDED + CHANGED + FRESH

AT_BASELINE = 5                                 # STEADY + UNATTENDED + GONE
YOU_APPROVED, NO_PERSON = 4, 1


def _sight(pin: str, at: str, h: str = "h1") -> dict:
    return {"pin": pin, "transport": "http", "tools": {"read_note": h},
            "items": {"tool.read_note": h}, "texts": {"tool.read_note": "reads a note " + h},
            "measured_at": at}


def _entry(name: str, *, changed: bool = False, unattended: bool = False) -> dict:
    at = "2026-10-01T00:00:00+00:00"
    entry = {"aliases": [name], "approved": _sight("p1", at), "history": [_sight("p1", at)],
             "approved_via": "approve", "approved_at": "2026-10-02T00:00:00+00:00",
             "approved_by": "person@host"}
    if unattended:
        entry["approved_evidence"] = {"person_present": False, "agent_markers": True}
    if changed:
        entry["history"].append({**_sight("p2", "2026-10-04T00:00:00+00:00", "h2"),
                                 "items": {"tool.read_note": "h2", "tool.new_tool": "h9"},
                                 "seen": "2026-10-04T00:00:00+00:00"})
    return entry


def _store() -> dict:
    servers = {f"mcp:{n}": _entry(n) for n in STEADY + GONE}
    servers.update({f"mcp:{n}": _entry(n, unattended=True) for n in UNATTENDED})
    servers.update({f"mcp:{n}": _entry(n, changed=True) for n in CHANGED})
    return {"servers": servers}


def _read_by_a_person(page: str) -> str:
    """The text of a rendered page, with tooltips and labels; scripts and styles dropped. A
    block boundary (a tile, a table cell, a paragraph) becomes " | ", so a number in one tile is
    not read as counting the words of the next; inline markup inside a sentence leaves no mark."""
    from html.parser import HTMLParser

    blocks = {"div", "p", "td", "th", "tr", "li", "section", "table", "ul", "ol", "h1", "h2",
              "h3", "h4", "summary", "details", "form", "nav", "header", "footer", "br", "button"}

    class _Reader(HTMLParser):
        def __init__(self):
            super().__init__(convert_charrefs=True)
            self.out: list[str] = []
            self._skip = 0

        def handle_starttag(self, tag, attrs):
            if tag in ("script", "style"):
                self._skip += 1
            if tag in blocks:
                self.out.append("|")
            for k, v in attrs:
                if v and k in ("title", "aria-label", "placeholder", "alt"):
                    self.out.extend(("|", v, "|"))

        def handle_endtag(self, tag):
            if tag in ("script", "style") and self._skip:
                self._skip -= 1
            if tag in blocks:
                self.out.append("|")

        def handle_data(self, data):
            if not self._skip:
                self.out.append(data)

    r = _Reader()
    r.feed(page)
    return re.sub(r"\s+", " ", " ".join(r.out))


def _machine(request, tmp_path, monkeypatch, store: dict, configured) -> dict:
    """A temp home with `configured` in one agent's config and `store` on disk, read back through
    `panel.collect()` as a person's machine is."""
    home = request.getfixturevalue("_never_the_real_agent_configs")
    if home is None:
        pytest.skip("needs the temp home")
    cfg = home / ".cursor" / "mcp.json"
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text(json.dumps({"mcpServers": {
        n: {"command": f"/nonexistent/{n}-binary", "args": []} for n in configured}}),
        encoding="utf-8")
    store_path = tmp_path / "history.json"
    store_path.write_text(json.dumps(store), encoding="utf-8")
    monkeypatch.setenv(spool.SPOOL_ENV, str(tmp_path / "calls.jsonl"))
    monkeypatch.setenv("MCPGAWK_HISTORY", str(store_path))
    monkeypatch.setenv("MCPGAWK_RUNS", str(tmp_path / "runs.db"))
    monkeypatch.setenv("GAWK_BEHAVIOUR_PROFILE", str(tmp_path / "behaviour.json"))
    monkeypatch.setenv("MCPGAWK_NO_UPDATE_CHECK", "1")
    monkeypatch.delenv("MCPGAWK_SERVER", raising=False)
    d = panel.collect()
    assert set(configured) <= set(d.get("entries") or {}), "the fixture's servers were not discovered"
    return d


def _with_the_guard_hook_on(d: dict) -> dict:
    """The same machine, its one agent's guard hook installed (the collected fact, set)."""
    return {**d, "adapters": {**(d.get("adapters") or {}), "cursor": {}},
            "hooks": {**(d.get("hooks") or {}), "cursor": True}}


@pytest.fixture
def surfaces(request, tmp_path, monkeypatch):
    """Every surface that states the count, from ONE store on disk in a temp home."""
    from mcpgawk import obot_filter_server

    d = _machine(request, tmp_path, monkeypatch, _store(), CONFIGURED)
    store_path = tmp_path / "history.json"
    store = d["store"]
    assert len(protect.at_approved_baseline(store)) == AT_BASELINE, "the fixture drifted"
    assert len(history.pending(store)) == len(CHANGED), "the fixture drifted"

    out = {
        "panel (Today, Trust, Activity and every other tab)": _read_by_a_person(panel.render(d, token="T")),
        "panel, the agent's guard hook on": _read_by_a_person(
            panel.render(_with_the_guard_hook_on(d), token="T")),
        # The Monitor tab with the monitor's own rows: three servers it never once measured.
        "panel, the monitor has servers it never measured": _read_by_a_person(panel.render(
            {**d, "monitor": {"installed": True, "running": False, "db_present": True,
                              "alerts": [], "since": "2026-09-01T00:00:00+00:00",
                              "servers": [{"server_id": n, "has_baseline": False, "open_alerts": 0,
                                           "last_check": "2026-09-09T00:00:00+00:00",
                                           "last_ok": False, "age_s": 10.0, "retired": None,
                                           "checks": 40, "ok_checks": 0}
                                          for n in ("india", "juliet", "kilo")]}}, token="T")),
        "status": status.collect_and_render(),
        "bare run, the Protected line": protect.protection_report(store, "guard on", unchecked=[]),
        "the gateway filter's startup line": obot_filter_server.coverage_note(str(store_path)),
    }
    # /next shows one item at a time: step through the whole queue, as "Not now" does.
    skipped: list[str] = []
    for it in panel.next_queue(d, set()):
        out[f"/next, item {len(skipped) + 1} ({it['kind']}: {it['name']})"] = _read_by_a_person(
            panel.render_next(d, token="T", skip=",".join(skipped)))
        skipped.append(panel.next_token(it))
    out["/next, the end state"] = _read_by_a_person(
        panel.render_next(d, token="T", skip=",".join(skipped)))
    return out


#: A count of servers AT a baseline, however a surface phrases it. Group 1 is the number.
_AT_A_BASELINE = (
    # "5 server(s) at a baseline", "5 at their approved baseline", "your 5 servers at a baseline"
    re.compile(r"\b(\d+) (?:servers?(?:\(s\))? )?(?:(?:is|are) )?at (?:a|an|its|their) "
               r"(?:approved )?baseline\b", re.I),
    # "5 of 7 servers have a baseline"
    re.compile(r"\b(\d+) of \d+ (?:\w+ )?servers?(?:\(s\))? (?:have|has) (?:a|an) "
               r"(?:approved )?baseline\b", re.I),
    # "5 baseline(s)", "5 approved baselines"
    re.compile(r"\b(\d+) (?:approved )?baselines?(?:\(s\))?(?! \w+ed\b)", re.I),
)
#: "No server here has a baseline" is the same count, said as zero.
_NONE_AT_A_BASELINE = re.compile(r"\bno (?:\w+ )?servers? (?:here )?(?:has|have|is|are) (?:at )?"
                                 r"(?:a|an) (?:approved )?baseline\b", re.I)
#: Any number that reaches the noun within a few words: the net for a phrasing nobody listed.
_NUMBER_NEAR_THE_NOUN = re.compile(r"\b\d+(?: [\w()'’·-]+){0,6}? baselines?\b", re.I)
#: Numbers near the noun that count a DIFFERENT set, under that set's own words. Each is a
#: pattern with its reason; anything else the net catches must be read by `_AT_A_BASELINE`.
_ANOTHER_SET = (
    # Servers that moved: the opposite of sitting at a baseline.
    re.compile(r"\b\d+ (?:servers?(?:\(s\))? )?(?:have |has )?(?:changed|moved)\b[^.|]{0,40}?baselines?", re.I),
    # CALLS the guard compared with a baseline: a count of calls, not of servers.
    re.compile(r"\b\d+ (?:calls?(?:\(s\))? )?checked against (?:a|your|its|their) baseline\b", re.I),
)
_SPLIT = re.compile(r"(\d+) you approved, (\d+) with no person's approval on record")


def _counts(text: str) -> list[tuple[int, str]]:
    found = [(int(m.group(1)), text[max(0, m.start() - 50):m.end() + 60])
             for rx in _AT_A_BASELINE for m in rx.finditer(text)]
    found += [(0, text[max(0, m.start() - 50):m.end() + 60])
              for m in _NONE_AT_A_BASELINE.finditer(text)]
    return found


#: A TILE states a count as a label and a bare number in neighbouring blocks ("At baseline | 7",
#: the 2026-10-05 shape), which no sentence pattern reads. Labels that count another set:
_TILES_OF_ANOTHER_SET = (
    "Checked against your baseline",            # CALLS the guard compared, not servers
    # Tier chips: the number belongs to the tier's own name ("Changed", "Unverified",
    # "Verified"); these are the tooltips that explain the tier.
    "moved off its baseline; held where the guard hook is installed",
    "not verified against a baseline — absence of a finding, not safety",
    "matches its baseline, and behaviour was observed",
)


def _tiles(text: str) -> list[tuple[int, str]]:
    """(number, label) for every bare-number block beside a short label that carries the noun."""
    blocks = [b.strip() for b in text.split("|") if b.strip()]
    out = []
    for i, b in enumerate(blocks):
        if not re.fullmatch(r"[\d,]+", b):
            continue
        for j in (i - 1, i + 1):
            if 0 <= j < len(blocks) and re.search(r"\bbaselines?\b", blocks[j], re.I) \
                    and len(blocks[j]) < 90 and blocks[j] not in _TILES_OF_ANOTHER_SET:
                out.append((int(b.replace(",", "")), blocks[j]))
    return out


def _unread(text: str) -> list[str]:
    """Numbers near the noun that neither `_AT_A_BASELINE` reads nor `_ANOTHER_SET` explains."""
    read = [m.span() for rx in _AT_A_BASELINE + _ANOTHER_SET for m in rx.finditer(text)]
    return [text[max(0, m.start() - 50):m.end() + 60] for m in _NUMBER_NEAR_THE_NOUN.finditer(text)
            if not any(a <= m.start() < b or m.start() <= a < m.end() for a, b in read)]


def test_every_surface_states_the_same_number_at_a_baseline(surfaces):
    wrong = [f"{name}: {n} in …{ctx}…" for name, text in surfaces.items()
             for n, ctx in _counts(text) if n != AT_BASELINE]
    assert not wrong, (f"{AT_BASELINE} servers are at a baseline; these say otherwise:\n"
                       + "\n".join(wrong))


def test_a_tile_states_the_same_number(surfaces):
    wrong = [f"{name}: {label!r} beside {n}" for name, text in surfaces.items()
             for n, label in _tiles(text) if n != AT_BASELINE]
    assert not wrong, "\n".join(wrong)
    # The net itself: the shape it exists for, and the tile it must leave alone.
    assert _tiles("Servers | At baseline | 7 | Changed | 2") == [(7, "At baseline")]
    assert _tiles("Calls seen | 0 | Checked against your baseline | 0 | Not checked") == []


def test_every_surface_states_the_same_split(surfaces):
    wrong = [f"{name}: {m.group(0)}" for name, text in surfaces.items()
             for m in _SPLIT.finditer(text)
             if (int(m.group(1)), int(m.group(2))) != (YOU_APPROVED, NO_PERSON)]
    assert not wrong, (f"{YOU_APPROVED} you approved, {NO_PERSON} with no person's approval:\n"
                       + "\n".join(wrong))


def test_no_number_sits_by_the_noun_unread(surfaces):
    """A new phrasing must be either read as the count or listed as another set, with a reason."""
    unread = [f"{name}: …{ctx}…" for name, text in surfaces.items() for ctx in _unread(text)]
    assert not unread, "\n".join(unread)


def test_the_scan_reaches_every_place_that_stated_a_count(surfaces):
    """The class test is only as good as what the fixture renders. Each line is a place the walk
    found a number; if one stops rendering, the scan has gone blind there."""
    page = surfaces["panel (Today, Trust, Activity and every other tab)"]
    nexts = {k: v for k, v in surfaces.items() if k.startswith("/next")}
    n = AT_BASELINE
    split = f"{YOU_APPROVED} you approved, {NO_PERSON} with no person's approval on record"
    assert re.search(rf"monitor not running — {n} server\(s\) at a baseline — {split}, "
                     rf"re-checked only when someone scans", page), \
        "Trust, the monitor row"
    assert f"· {n} at a baseline — {split}" in page, "Today, the See step"
    assert page.count("configured servers have a record to compare a call against") >= 1, \
        "Activity, the enforcement sentence"
    assert all("configured servers have a record to compare a call against" in v
               for v in nexts.values()), "/next, the enforcement sentence on every item"
    heads = [v for v in nexts.values() if "Nothing is re-checking your" in v]
    assert len(heads) == 1 and f"Nothing is re-checking your {n} servers at a baseline — {split}" \
        in heads[0], "/next, the monitoring item"
    assert re.search(rf"^\s+{n} server\(s\) at a baseline — {split}", surfaces["status"], re.M), \
        "status, EXPECTED BEHAVIOUR"
    assert f"Protected: {n} server(s) at a baseline — {split}" in \
        surfaces["bare run, the Protected line"]
    assert "MCPGAWK_SERVER is not set" in surfaces["the gateway filter's startup line"]
    hooked = surfaces["panel, the agent's guard hook on"]
    assert ("A tool that is not in the approved baseline is blocked only where both are true: "
            "the guard hook is on 1 of 1 agents and 6 of 7 "
            "configured servers have a record to compare a call against") in hooked, \
        "the enforcement sentence, an agent with the hook"


def test_the_monitor_tab_counts_the_servers_it_never_measured(surfaces):
    """One more place the walk found a number. The never-measured rule is the paid engine's, so a
    free build skips this, visibly."""
    pytest.importorskip("gawk_platform.monitor.status")
    assert "3 never succeeded (no monitor snapshot was EVER taken)" in \
        surfaces["panel, the monitor has servers it never measured"], "the Monitor tab's header"


def test_the_other_sets_keep_their_own_numbers_and_words(surfaces):
    """The sets that are NOT "at a baseline" are still said, each under its own words: nothing
    was made to agree by dropping a fact."""
    page = surfaces["panel (Today, Trust, Activity and every other tab)"]
    recorded, configured = len(STEADY + UNATTENDED + CHANGED), len(CONFIGURED)
    assert (f"{recorded} of {configured} configured servers have a record to compare a call "
            f"against") in page
    assert f"{len(CHANGED)} changed since their baseline and waiting on you" in page, \
        "Trust, the monitor row: the changed servers are also re-checked only by a scan"
    assert f"one of the {len(_store()['servers'])} servers on record here" in \
        surfaces["the gateway filter's startup line"]


def test_one_function_returns_every_set():
    store = _store()
    configured = [f"mcp:{n}" for n in STEADY + UNATTENDED + CHANGED] + [None]
    facts = protect.baseline_facts(store, configured)
    assert facts.at_baseline == protect.at_approved_baseline(store)
    assert len(facts.at_baseline) == AT_BASELINE
    assert sorted(facts.changed_waiting) == sorted(f"mcp:{n}" for n in CHANGED)
    assert (facts.configured, facts.configured_with_record) == (len(CONFIGURED), 6)
    assert facts.words() == (f"at a baseline — {YOU_APPROVED} you approved, {NO_PERSON} with no "
                             f"person's approval on record")


def test_the_monitoring_item_survives_when_every_record_is_waiting(request, tmp_path, monkeypatch):
    """Nothing at a baseline, two changed servers, monitor off: the item still shows, and does
    not say "0 servers at an approved baseline"."""
    d = _machine(request, tmp_path, monkeypatch,
                 {"servers": {f"mcp:{n}": _entry(n, changed=True) for n in CHANGED}}, CHANGED)
    [item] = [it for it in panel.next_queue(d, set()) if it["kind"] == "unwatched"]
    skip = ",".join(panel.next_token(it) for it in panel.next_queue(d, set())
                    if it["kind"] != "unwatched")
    text = _read_by_a_person(panel.render_next(d, token="T", skip=skip))
    assert "Nothing is re-checking your servers between scans." in text, text[:600]
    assert f"changed since their baseline and waiting on you {len(CHANGED)}" in text, \
        "the two changed servers are still said"
    assert not _counts(text), _counts(text)
    assert item["approved"] == 0


def test_no_configured_server_with_a_record_is_not_said_as_no_baseline(request, tmp_path, monkeypatch):
    """One server at a baseline that no agent's config declares, one configured server never
    scanned, the guard hook on. The enforcement sentence's "nothing to compare against" branch
    said "No server here has a baseline" beside Today's and status's count of 1."""
    d = _with_the_guard_hook_on(_machine(
        request, tmp_path, monkeypatch, {"servers": {f"mcp:{n}": _entry(n) for n in GONE}}, FRESH))
    page = _read_by_a_person(panel.render(d, token="T"))
    out = {"panel": page, "/next": _read_by_a_person(panel.render_next(d, token="T")),
           "status": status.collect_and_render()}
    assert "· 1 at an approved baseline" in page, "Today, the See step"
    assert re.search(r"^\s+1 server\(s\) at an approved baseline", out["status"], re.M)
    assert "No configured server here has a record to compare a call against" in page
    wrong = [f"{name}: {n} in …{ctx}…" for name, text in out.items()
             for n, ctx in _counts(text) if n != 1]
    assert not wrong, "\n".join(wrong)
    assert not [c for text in out.values() for c in _unread(text)]


def test_the_monitors_own_status_line_does_not_borrow_the_noun():
    """`mcpgawk monitor status`, a server the monitor never measured: its checks are counted
    beside the reason, and the reason is the monitor's own snapshot, not "no baseline"."""
    describe_state = pytest.importorskip("gawk_platform.monitor.status").describe_state
    line = describe_state({"server_id": "india", "has_baseline": False, "open_alerts": 0,
                           "last_check": "2026-09-09T00:00:00+00:00", "last_ok": False,
                           "age_s": 10.0, "retired": None, "checks": 40, "ok_checks": 0,
                           "first_check": "2026-08-04T09:00:00+00:00"})
    assert "NEVER SUCCEEDED · 40 checks" in line and "no monitor snapshot was ever taken" in line
    assert "baseline" not in line, line
