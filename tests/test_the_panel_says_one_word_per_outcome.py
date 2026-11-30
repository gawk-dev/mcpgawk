"""The panel uses one plain word per outcome, the same on every screen (panel idea 5, FOUNDER
2026-11-20 "build all the panel ideas").

The call log records the verdict as `deny` / `defer` / `allow`. The panel printed those raw values in
its chips while its headings said "blocked" and its prose said "held", and a `defer` (the guard
DECLINED to check and let the call through) wore the same quiet chip as an `allow`. The oldest rule
here is that "we did not check this" must never read as "this was fine".

Display only: the log, the CSV/JSONL exports and every comparison keep the recorded values.
"""
from __future__ import annotations

import re

import pytest

from mcpgawk import panel, spool


@pytest.fixture
def html(tmp_path, monkeypatch):
    target = str(tmp_path / "calls.jsonl")
    monkeypatch.setenv(spool.SPOOL_ENV, target)
    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    for decision, tool in (("deny", "export_all"), ("defer", "search"), ("allow", "get_note")):
        spool.record_decision(server="notes", tool=tool, decision=decision, adapter="claude-code",
                              basis="declared", session="s1", path=target,
                              reason="it has CHANGED since you approved it" if decision == "deny" else None)
    calls = spool.read(limit=50)
    d = {"entries": {"notes": {"command": "x"}}, "store": {"servers": {}}, "pending": [],
         "activity": {"calls": 3, "checked": 2, "deferred": 1}, "recent_calls": calls,
         "session_calls": calls, "hooks": {}, "adapters": {}, "no_hook": {}, "runs": [],
         "observed": {}, "errors": {}}
    return panel.render(d)


def test_each_outcome_has_its_word_and_its_weight(html):
    assert re.search(r'<span class="chip bad">blocked</span>', html), "a denied call is not shown as blocked"
    assert re.search(r'<span class="chip warn">not checked</span>', html), (
        "a call the guard declined to check must read as a warning, never like an allowed one")
    assert re.search(r'<span class="chip dim">allowed</span>', html)


def test_no_raw_log_value_is_printed_as_an_outcome(html):
    raw = [html[max(0, m.start() - 140):m.end() + 10] for m in re.finditer(r">\s*(deny|defer|allow)\s*<", html)]
    assert not raw, f"raw log values shown to a person: {raw[:3]}"


def test_the_words_come_from_one_place():
    assert panel.outcome_word("deny") == ("blocked", "bad")
    assert panel.outcome_word("defer") == ("not checked", "warn")
    assert panel.outcome_word("allow") == ("allowed", "dim")
    assert panel.outcome_word("something-new") == ("something-new", "dim")   # unknown: shown as recorded
    assert panel.outcome_word(None) == ("—", "dim")
    # the gateway's audit log has its own values; same words for a person
    assert panel.outcome_word("block") == ("blocked", "bad")
    assert panel.outcome_word("redact") == ("redacted", "warn")


def test_no_table_cell_prints_a_recorded_decision_directly():
    """The gateway's audit tables printed the raw value and only showed it when gateway data was
    present, which the seeded page above does not have (found when another test left some behind)."""
    import inspect
    src = inspect.getsource(panel)
    direct = re.findall(r"<td>\{_esc\(str\([a-z]+\.get\(\"decision\"\)[^}]*\}</td>", src)
    assert not direct, direct


def test_the_exports_keep_the_recorded_values(tmp_path, monkeypatch):
    target = str(tmp_path / "calls.jsonl")
    monkeypatch.setenv(spool.SPOOL_ENV, target)
    spool.record_decision(server="s", tool="t", decision="defer", adapter="cursor", path=target)
    assert '"decision": "defer"' in open(target).read() or '"decision":"defer"' in open(target).read()


# --- W8 (release walk 2026-11-27): the word, as a class, on every rendered surface ------------- #
#
# FOUNDER, 27 Nov 2026: on every screen a CALL is "allowed", "blocked" or "not checked", never
# "denied", "declined" or "refused". The walk found the same blocked call under five names. The
# tests below scan what a person READS (text, tooltips, screen-reader labels) on every panel view,
# on /next and in `mcpgawk status`, so a literal added later anywhere is caught, not just the
# sites known today.

#: Stems, so "denial", "declines" and "refusing" are caught with the three words themselves.
_BANNED = re.compile(r"\b(den(?:y|ied|ies|ial|ials)|declin\w*|refus\w*)\b", re.I)
#: "held" is the word for a SERVER awaiting a decision; said of a call it is a fourth name.
_CALL_HELD = re.compile(r"\bcalls?\b(?: \w+){0,3} (?:was|were|is|are)(?: not)? held\b", re.I)

#: Phrases that carry a banned stem and are NOT a call's outcome. Exact strings, each with its
#: reason; anything else that matches is a failure.
_NOT_A_CALL_OUTCOME = (
    # The MCP stdio server's own launch rule (Install tab): about starting a process, not a call.
    "It refuses to launch stdio servers unless the caller asks",
    # Trust tab, a SERVER whose surface moved (the hold, release-walk fact F1): not a call word.
    "the guard hook refuses a server whose surface moved off it",
)


def _read_by_a_person(page: str) -> str:
    """Everything a person reads or hears on a rendered page: text nodes, plus tooltips, labels
    and placeholders. Scripts and styles are dropped. The one block removed is the text the HOOK
    wrote for the agent at the time (class `whyfull`): it is the record, shown as recorded."""
    from html.parser import HTMLParser

    page = re.sub(r'<div class="whyfull">.*?</div>', " ", page, flags=re.S)

    class _Reader(HTMLParser):
        def __init__(self):
            super().__init__(convert_charrefs=True)
            self.out: list[str] = []
            self._skip = 0

        def handle_starttag(self, tag, attrs):
            if tag in ("script", "style"):
                self._skip += 1
            for k, v in attrs:
                if v and k in ("title", "aria-label", "placeholder", "alt"):
                    self.out.append(v)

        def handle_endtag(self, tag):
            if tag in ("script", "style") and self._skip:
                self._skip -= 1

        def handle_data(self, data):
            if not self._skip:
                self.out.append(data)

    r = _Reader()
    r.feed(page)
    return re.sub(r"\s+", " ", " ".join(r.out))


def _call_words_that_are_not_the_three(text: str) -> list[str]:
    for phrase in _NOT_A_CALL_OUTCOME:
        text = text.replace(phrase, " ")
    return [text[max(0, m.start() - 70):m.end() + 50]
            for rx in (_BANNED, _CALL_HELD) for m in rx.finditer(text)]


@pytest.fixture
def surfaces(request, tmp_path, monkeypatch):
    """Every surface, rendered from one temp home through `panel.collect()`: a fleet server and a
    server no config declares, each with a blocked, a not-checked and an allowed call, and a
    gateway audit trail holding one of each of its three decisions."""
    import json
    import sqlite3

    from mcpgawk import status

    home = request.getfixturevalue("_never_the_real_agent_configs")
    if home is None:
        pytest.skip("needs the temp home")
    cfg = home / ".cursor" / "mcp.json"
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text(json.dumps({"mcpServers": {
        "notes": {"command": "/nonexistent/notes-binary", "args": []}}}), encoding="utf-8")
    target = str(tmp_path / "calls.jsonl")
    monkeypatch.setenv(spool.SPOOL_ENV, target)
    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    monkeypatch.setenv("MCPGAWK_RUNS", str(tmp_path / "runs.db"))
    monkeypatch.setenv("GAWK_BEHAVIOUR_PROFILE", str(tmp_path / "behaviour.json"))
    monkeypatch.setenv("MCPGAWK_NO_UPDATE_CHECK", "1")
    for server in ("notes", "ghost"):
        for decision, tool in (("deny", "export_all"), ("defer", "search"), ("allow", "get_note")):
            spool.record_decision(
                server=server, tool=tool, decision=decision, adapter="claude-code",
                basis="declared", session="s1", path=target,
                reason="it has CHANGED since you approved it" if decision == "deny" else None)
    con = sqlite3.connect(str(tmp_path / "enforce-audit.db"))
    con.execute("CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT, "
                "taken_at TEXT, tool_name TEXT, phase TEXT, decision TEXT, reason TEXT, "
                "severity TEXT, principal TEXT, client TEXT)")
    for decision in ("allow", "block", "redact"):
        con.execute("INSERT INTO events (session_id, taken_at, tool_name, phase, decision, reason, "
                    "severity, principal, client) VALUES (?,?,?,?,?,?,?,?,?)",
                    ("g1", "2026-11-27T10:00:00Z", "export_all", "call", decision, "policy",
                     "high", "agent-a", "client-a"))
    con.commit()
    con.close()
    d = panel.collect()
    assert "notes" in (d.get("entries") or {}), "the fixture's fleet server was not discovered"
    return {
        "panel": panel.render(d, token="T"),
        "panel, blocked filter": panel.render(d, token="T", tier_filter="blocked"),
        "panel, server detail": panel.render(d, token="T", sel="notes"),
        "panel, agent map open to a tool's calls": panel.render(
            d, token="T", tab="n1", ag="claude-code", br="notes", tc="export_all"),
        "panel, agent map open to the other server": panel.render(
            d, token="T", tab="n1", ag="claude-code", br="ghost", tc="export_all"),
        "/next": panel.render_next(d, token="T"),
        "status": status.collect_and_render(),
    }


def test_no_surface_calls_a_call_denied_declined_or_refused(surfaces):
    wrong = {name: hits for name, page in surfaces.items()
             if (hits := _call_words_that_are_not_the_three(
                 page if name == "status" else _read_by_a_person(page)))}
    assert not wrong, "\n".join(f"{name}: …{h}…" for name, hits in wrong.items() for h in hits[:12])


def test_the_scan_reaches_the_places_that_used_the_other_words(surfaces):
    """The class test above is only as good as what the fixture renders. Each line here is a place
    the release walk found another word; if one stops rendering, the scan has gone blind there."""
    page = _read_by_a_person(surfaces["panel"])
    assert re.search(r"this gateway has blocked 1 call\(s\)", page), "the gateway headline"
    assert re.search(r"sessions · one row per agent run.{0,80}\bblocked\b", page), "the sessions header"
    assert "a call was blocked" in page, "the Today row for a server with a blocked call"
    # Activity states the chart's window (W13); /next keeps "in this log".
    assert re.search(r"call\(s\) in (?:this log|the last \d+ days) were not checked", page), \
        "the enforcement sentence"
    assert "NOT checked" in page, "the Activity headline"
    assert re.search(r"^\s+2 blocked$", surfaces["status"], re.M), "status's blocked count"


def test_status_and_the_panel_take_the_word_from_one_place():
    from mcpgawk import outcome, status
    assert panel.outcome_word is outcome.outcome_word
    assert status.outcome_word is outcome.outcome_word


def test_status_with_nothing_blocked_uses_the_same_word(tmp_path, monkeypatch):
    """The zero case is its own literal in status: "none denied" until the release walk."""
    from mcpgawk import status
    target = str(tmp_path / "calls.jsonl")
    monkeypatch.setenv(spool.SPOOL_ENV, target)
    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    spool.record_decision(server="notes", tool="get_note", decision="allow", adapter="claude-code",
                          basis="declared", session="s1", path=target)
    out = status.collect_and_render()
    assert re.search(r"^\s+none blocked$", out, re.M), out
    assert not _call_words_that_are_not_the_three(out)


def test_an_unreadable_gateway_trail_uses_the_same_word(tmp_path, monkeypatch):
    """The gateway headline has a second form, for an audit trail it cannot read."""
    monkeypatch.setenv(spool.SPOOL_ENV, str(tmp_path / "calls.jsonl"))
    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    monkeypatch.setenv("MCPGAWK_RUNS", str(tmp_path / "runs.db"))
    monkeypatch.setenv("GAWK_BEHAVIOUR_PROFILE", str(tmp_path / "behaviour.json"))
    monkeypatch.setenv("MCPGAWK_NO_UPDATE_CHECK", "1")
    (tmp_path / "enforce-audit.db").write_text("not a database", encoding="utf-8")
    page = _read_by_a_person(panel.render(panel.collect(), token="T"))
    assert "how many calls this gateway blocked is unknown" in page, "the unreadable-trail headline"
    assert not _call_words_that_are_not_the_three(page)
