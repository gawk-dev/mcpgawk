"""F1 wired (W1, X1 to X4): every surface says the SAME thing about a changed server's calls, in
the founder's words (29 Nov 2026), and what it says is what the guard hook does.

The machine is a temp home with four changed servers, built through the canonical writers as the
hold test builds them (tests/test_a_changed_server_has_three_states.py):

  heldsrv   a baseline no person stands behind, then a change that widens nothing: every call blocked
  partsrv   approved, then one tool's description changed: that tool blocked, the rest pass
  passsrv   approved, then a new optional parameter: nothing blocked (a narrowed safety hint
            blocks since the FOUNDER's decision of 6 Dec 2026, "block it.")
  narrsrv   approved, then a safety hint narrowed (the tool claims to be safer): that tool
            blocked, the rest pass
  dup       two records under one alias: not measured, so nothing is claimed

It is rendered with the guard hook installed in Claude Code (by the real installer) and with none.
Read: Today, Servers, Trust, Decisions, the server detail page, /next, /api/state, `status` text
and JSON, and the `decide` page. The oracle is the hook itself, in process.

X2 and X3 are per-call claims: a sentence about logged calls is built from the log's own outcomes.
"""
from __future__ import annotations

import copy
import json
import os
import re
import sys
from pathlib import Path

import pytest

from mcpgawk import agents, decide, guard, guard_hook, history, hold, panel, status

from test_a_changed_server_has_three_states import (ALL, B, GHOST, T0, _ann, _desc, _opt, edit, later,
                                                    rec)
from test_hook_verdict_matrix import UNATTENDED, Machine, _event

HELD_WORDS = "Held: every call is blocked until you approve it"
PARTLY_WORDS = "Changed: 1 tool blocked, the rest still pass"
PASSING_WORDS = "Changed, still passing"
STANDING = "A tool that is not in the approved baseline is blocked."
UNKNOWN_WORDS = hold.UNKNOWN_WORDS            # PROPOSED words, pinned in the hold test
NO_HOOK_WORDS = hold.NO_HOOK_WORDS            # PROPOSED words

#: name -> (state with a hook, its sentence)
SERVERS = {
    "heldsrv": ("held", HELD_WORDS),
    "partsrv": ("partly", PARTLY_WORDS),
    "passsrv": ("passing", PASSING_WORDS),
    "narrsrv": ("partly", PARTLY_WORDS),
    "dup": ("unknown", UNKNOWN_WORDS),
}
EVERY_SENTENCE = (HELD_WORDS, PARTLY_WORDS, PASSING_WORDS, UNKNOWN_WORDS, NO_HOOK_WORDS)
#: Several changed servers in one clause, each state counted apart (dup is two records).
COUNTS = ("1 held, 2 with some tools blocked, 1 still passing, "
          "2 where mcpgawk cannot say which calls are blocked")
NO_HOOK_COUNTS = "none of their calls are blocked, no guard hook is installed here"
#: A call is "allowed", "blocked" or "not checked" (FOUNDER, 27 Nov 2026).
BANNED = ("refused", "denied", "declined", "cannot call them right now", "cannot call it",
          "not held", "held where", "held by the guard hook", "held meanwhile")
HOLD_WORD = re.compile(r"\bheld\b|\bHeld\b|blocked until|tools? blocked, the rest")


# ── the machine ─────────────────────────────────────────────────────────────────────────────────
def _build(tmp_path, monkeypatch, *, hook: bool) -> Machine:
    m = Machine(tmp_path / "personal", "personal", monkeypatch)
    monkeypatch.setenv("MCPGAWK_HISTORY", str(m.store))
    # hook_watch's record of protected agents is one file for the whole test session: a hook
    # recorded here would be put back into a later test's home. This machine keeps its own.
    monkeypatch.setenv("MCPGAWK_PROTECTED", str(tmp_path / "protected-agents.json"))
    store = str(m.store)
    for name in ("heldsrv", "partsrv", "passsrv", "narrsrv", "dup"):
        history.record(f"mcp:{name}", rec(B, T0, name=name), store, alias=name)
        history.approve(f"mcp:{name}", store)
    doc = json.loads(m.store.read_text())
    doc["servers"]["mcp:heldsrv"]["approved_evidence"] = dict(UNATTENDED)   # no person behind it
    doc["servers"]["mcp:dup#0a1b2c3d"] = copy.deepcopy(doc["servers"]["mcp:dup"])
    history.save(doc, store)
    benign = edit(B, "search", _opt)
    history.record("mcp:heldsrv", rec(benign, later(), name="heldsrv"), store, alias="heldsrv")
    history.record("mcp:passsrv", rec(benign, later(), name="passsrv"), store, alias="passsrv")
    narrowed = edit(B, "send_note", _ann(readOnlyHint=True))
    history.record("mcp:narrsrv", rec(narrowed, later(), name="narrsrv"), store, alias="narrsrv")
    reworded = edit(B, "send_note", _desc)
    history.record("mcp:partsrv", rec(reworded, later(), name="partsrv"), store, alias="partsrv")
    for key in ("mcp:dup", "mcp:dup#0a1b2c3d"):
        history.record(key, rec(reworded, later(), name="dup"), store, alias="dup")

    home = Path(os.environ["HOME"])
    (home / ".claude.json").write_text(json.dumps({"mcpServers": {
        name: {"command": "/usr/bin/true", "args": [name]} for name in SERVERS}}))
    adapter = agents.ADAPTERS["claude-code"]
    if hook:
        guard.install_for(adapter, python=sys.executable)
        assert guard.hook_health_for(adapter) == "ok"
        assert status.hold_cover_here() == "all", "the hook case is not the machine it names"
    else:
        assert not guard.is_installed_for(adapter), "a hook was left in this home by another test"
        assert status.hold_cover_here() == "none", "the no-hook case has a hook"
    pending = set(history.pending(history.load(store)))
    assert pending == {"mcp:heldsrv", "mcp:partsrv", "mcp:passsrv", "mcp:narrsrv", "mcp:dup",
                       "mcp:dup#0a1b2c3d"}
    return m


def _text(html: str) -> list[str]:
    """A page as lines of text, one per row, card, paragraph or list item."""
    html = re.sub(r"<(script|style)\b.*?</\1>", "", html, flags=re.S)
    html = re.sub(r"\s+", " ", html)                # a line break in the source is not a break
    html = re.sub(r"<tr\b.*?</tr>", lambda r: re.sub(r"<[^>]+>", " ", r.group(0)) + "\n", html,
                  flags=re.S)                      # a table row is one line, whatever it holds
    html = re.sub(r"</(p|li|h[1-6]|section|aside|header|label)>|<br\s*/?>", "\n", html)
    html = re.sub(r"<[^>]+>", " ", html)
    html = (html.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
            .replace("&#x27;", "'").replace("&quot;", '"'))
    return [re.sub(r"\s+", " ", ln).strip() for ln in html.split("\n") if ln.strip()]


def _pane(page: str, pane_id: str) -> str:
    start = page.index(f'<section class="pane" id="{pane_id}"')
    return page[start:page.index("</section>", start)]


def _surfaces(m: Machine) -> dict[str, list[str]]:
    """Every surface, as lines of text. Per-server surfaces first; the aggregate ones after."""
    d = panel.collect()
    assert d["store_path"] == str(m.store)
    page = panel.render(d, token="T")
    out: dict[str, list[str]] = {
        "today": _text(_pane(page, "p9")),
        "servers": _text(_pane(page, "p0")),
        "trust": _text(_pane(page, "p5")),
        "decisions": _text(_pane(page, "p3")),
    }
    for name in SERVERS:
        drawer = panel.render(d, token="T", sel=name)
        start = drawer.index('<aside class="side">')
        out[f"detail {name}"] = _text(drawer[start:drawer.index("</aside>", start)])
    queue = panel.next_queue(d)
    seen = []
    for i, item in enumerate(queue):
        if item["kind"] != "decision":
            continue
        skip = ",".join(panel.next_token(x) for x in queue[:i])
        html = panel.render_next(d, token="T", skip=skip)
        assert f'{item["name"]} ' in re.search(r"<h1>(.*?)</h1>", html, re.S).group(1)
        out[f"next {item['key']}"] = _text(html)
        seen.append(item["key"])
    assert len(seen) == 6, "every changed server has its own /next item"
    api = panel.api_state(d)
    out["api"] = [f'{row["aliases"][0]} {row["hold_words"]} [{row["hold"]}]'
                  for row in api["store"]["servers"].values() if row.get("pending")]
    collected = status.collect()
    out["status"] = status.render(**collected).splitlines()
    as_json = status.to_json(collected, panel_data=d)
    out["status json"] = [f"{name} [{state}]" for name, state in as_json["pending_hold"].items()]
    out["status json rows"] = [f'{row["name"]} [{row.get("hold")}]' for row in as_json["servers"]
                               if row.get("pending")]
    store = history.load(str(m.store))
    page = decide.render_page(decide.pending_decisions(store, str(m.store)), "T",
                              cover=status.hold_cover_here())
    cards = re.sub(r"<section\b.*?</section>",                 # a card is one line
                   lambda r: re.sub(r"<[^>]+>", " ", r.group(0)) + "<br>", page, flags=re.S)
    out["decide"] = _text(cards)
    return out


def _lines_for(lines: list[str], name: str) -> list[str]:
    return [ln for ln in lines if re.search(rf"(?<![\w.-]){re.escape(name)}(?![\w-])", ln)]


PER_SERVER = ("today", "decisions", "detail", "next", "api", "status", "decide")


def _per_server(out: dict[str, list[str]], name: str) -> dict[str, list[str]]:
    """The lines about `name` on each surface that speaks of one server at a time."""
    got: dict[str, list[str]] = {}
    for surface, lines in out.items():
        if not surface.startswith(PER_SERVER) or surface.startswith("status json"):
            continue
        if surface.startswith("detail ") and surface != f"detail {name}":
            continue
        if surface.startswith("next ") and not re.fullmatch(rf"next mcp:{name}(#\w+)?", surface):
            continue
        got[surface] = lines if surface.startswith(("detail ", "next ")) else _lines_for(lines, name)
    return got


# ── with the guard hook installed ───────────────────────────────────────────────────────────────
@pytest.fixture
def hooked(tmp_path, monkeypatch):
    m = _build(tmp_path, monkeypatch, hook=True)
    return m, _surfaces(m)


@pytest.mark.parametrize("name", list(SERVERS))
def test_a_server_carries_one_state_on_every_surface(name, hooked):
    _m, out = hooked
    state, words = SERVERS[name]
    surfaces = _per_server(out, name)
    assert {s.split(" ")[0] for s in surfaces} == {"today", "decisions", "detail", "next", "api",
                                                   "status", "decide"}
    for surface, lines in surfaces.items():
        said = {w for w in EVERY_SENTENCE for ln in lines if w in ln}
        assert said == {words}, (name, surface, said, lines[:6])
    for face in ("status json", "status json rows", "api"):
        mine = _lines_for(out[face], name)
        assert mine and all(ln.endswith(f"[{state}]") for ln in mine), (face, out[face])


def test_the_founders_strings_are_on_the_page_exactly(hooked):
    _m, out = hooked
    for surface in ("today", "decisions", "status", "decide"):
        text = "\n".join(out[surface])
        for words in (HELD_WORDS, PARTLY_WORDS, PASSING_WORDS, STANDING):
            assert words in text, (surface, words)
    for key, words in (("mcp:heldsrv", HELD_WORDS), ("mcp:partsrv", PARTLY_WORDS),
                       ("mcp:passsrv", PASSING_WORDS)):
        assert words in "\n".join(out[f"next {key}"])
        assert STANDING in "\n".join(out[f"next {key}"]), "the standing line travels with the state"
        assert STANDING in "\n".join(out[f"detail {key[4:]}"])


def test_several_changed_servers_are_counted_state_by_state(hooked):
    """Never one blanket word over all of them (W1: "7 changed server(s) held", "your agents
    cannot call them right now", "Held meanwhile where the guard hook is installed")."""
    _m, out = hooked
    for surface in ("today", "servers", "trust", "status"):
        text = "\n".join(out[surface])
        assert COUNTS in text or COUNTS[:1].upper() + COUNTS[1:] in text, (surface, text[:1500])


def test_a_passing_server_is_never_said_to_be_held(hooked):
    _m, out = hooked
    for surface, lines in _per_server(out, "passsrv").items():
        for ln in lines:
            if PASSING_WORDS in ln:
                rest = ln.replace(STANDING, "")
                assert not HOLD_WORD.search(rest), (surface, ln)


def test_unknown_is_never_said_as_held_or_as_passing(hooked):
    _m, out = hooked
    for surface, lines in _per_server(out, "dup").items():
        for ln in lines:
            if UNKNOWN_WORDS in ln:
                rest = ln.replace(UNKNOWN_WORDS, "").replace(STANDING, "")
                assert not HOLD_WORD.search(rest) and "still pass" not in rest, (surface, ln)


def test_no_surface_uses_a_word_the_founder_ruled_out(hooked):
    _m, out = hooked
    for surface, lines in out.items():
        for ln in lines:
            low = ln.lower()
            for banned in BANNED:
                assert banned not in low, (surface, banned, ln[:300])


def test_the_hook_does_what_every_surface_says(hooked):
    """The oracle: the real hook, in process, tool by tool."""
    m, _out = hooked

    def blocked(alias: str, tool: str) -> bool:
        got, _note = guard_hook.decide(_event("claude", alias, tool), m.store)
        return ((got or {}).get("hookSpecificOutput") or {}).get("permissionDecision") == "deny"

    assert {t for t in ALL if blocked("heldsrv", t)} == ALL, "held: every call is blocked"
    assert {t for t in ALL if blocked("partsrv", t)} == {"send_note"}, "1 tool blocked, the rest pass"
    assert {t for t in ALL if blocked("narrsrv", t)} == {"send_note"}, "1 tool blocked, the rest pass"
    assert {t for t in ALL if blocked("passsrv", t)} == set(), "changed, still passing"
    for alias in ("heldsrv", "partsrv", "passsrv"):
        assert blocked(alias, GHOST), "a tool that is not in the approved baseline is blocked"
    store = history.load(str(m.store))
    for name, (state, _words) in SERVERS.items():
        result = hold.blocked_tools(store, f"mcp:{name}", path=str(m.store))
        assert hold.hold_state(result) == state


# ── with no guard hook installed: nothing is blocked, and nothing is said to be ─────────────────
@pytest.fixture
def unhooked(tmp_path, monkeypatch):
    m = _build(tmp_path, monkeypatch, hook=False)
    return m, _surfaces(m)


@pytest.mark.parametrize("name", list(SERVERS))
def test_with_no_guard_hook_no_server_is_said_to_be_held(name, unhooked):
    _m, out = unhooked
    for surface, lines in _per_server(out, name).items():
        said = {w for w in EVERY_SENTENCE for ln in lines if w in ln}
        if surface == "status":
            assert said == set(), (surface, said)          # named under one no-hook sentence
        else:
            assert said == {NO_HOOK_WORDS}, (name, surface, said, lines[:6])
    for face in ("status json", "status json rows", "api"):
        mine = _lines_for(out[face], name)
        assert mine and all(ln.endswith("[no-hook]") for ln in mine), (face, out[face])


def test_with_no_guard_hook_no_surface_shows_a_hold_word(unhooked):
    _m, out = unhooked
    for surface, lines in out.items():
        for ln in lines:
            for words in (HELD_WORDS, PARTLY_WORDS, PASSING_WORDS, STANDING, "the rest still pass"):
                assert words not in ln, (surface, words, ln[:300])
            if _lines_for([ln], "heldsrv") or NO_HOOK_COUNTS in ln:
                assert not HOLD_WORD.search(ln), (surface, ln[:300])
            for banned in BANNED:
                assert banned not in ln.lower(), (surface, banned, ln[:300])
    for surface in ("today", "servers", "trust", "status"):
        text = "\n".join(out[surface])
        assert NO_HOOK_COUNTS in text or NO_HOOK_COUNTS[:1].upper() + NO_HOOK_COUNTS[1:] in text, \
            (surface, text[:1500])


def test_a_hook_in_another_agent_only_is_not_a_claim_about_these_calls(tmp_path, monkeypatch):
    """The per-tool behaviour was measured through Claude Code's hook. With that one missing and
    another agent's installed, no state is claimed: not held, not passing, not "no hook"."""
    m = _build(tmp_path, monkeypatch, hook=False)
    home = Path(os.environ["HOME"])
    cursor = agents.ADAPTERS["cursor"]
    cursor.config.parent.mkdir(parents=True, exist_ok=True)
    (home / ".cursor" / "mcp.json").write_text(json.dumps({"mcpServers": {
        "heldsrv": {"command": "/usr/bin/true"}}}))
    guard.install_for(cursor, python=sys.executable)
    assert guard.hook_health_for(cursor) == "ok"
    assert status.hold_cover_here() == "other"
    out = _surfaces(m)
    for name in SERVERS:
        for surface, lines in _per_server(out, name).items():
            said = {w for w in EVERY_SENTENCE for ln in lines if w in ln}
            assert said == {UNKNOWN_WORDS}, (name, surface, said)


# ── the keep / "not yet" answer says the same state again ───────────────────────────────────────
def test_not_yet_says_the_servers_own_state(hooked):
    assert decide._keep_note("mcp:heldsrv") == f"Left waiting. {HELD_WORDS}."
    assert decide._keep_note("mcp:passsrv") == f"Left waiting. {PASSING_WORDS}."
    assert panel._keep_message("mcp:partsrv") == f"Left waiting. {PARTLY_WORDS}."
    assert panel._keep_message("mcp:srv") == "Left waiting.", "an unchanged server gets no state"


def test_a_store_no_hook_reads_claims_no_state(changed_server, monkeypatch):
    """A dict that was never saved has no copy for the hook to enforce: unknown, never the answer
    for whatever the default store holds (here: the same key, held)."""
    assert changed_server.add("s", "every-description") == "mcp:s"
    monkeypatch.setenv("MCPGAWK_HISTORY", changed_server.path)
    on_disk = hold.blocked_tools(changed_server.load(), "mcp:s", path=changed_server.path)
    assert hold.hold_state(on_disk) == "held"
    store = {"servers": {"mcp:s": {"aliases": ["s"], "approved": rec(B, T0),
                                   "history": [rec(B, T0), rec(edit(B, "send_note", _desc), later())]}}}
    [item] = decide.pending_decisions(store)
    assert item["hold"].unknown
    page = decide.render_page([item], "T", cover="all")
    assert UNKNOWN_WORDS in page and HELD_WORDS not in page and "still pass" not in page
    d = {"store": store, "pending": ["mcp:s"], "entries": {}, "monitor": {}, "verify_at": "",
         "hook_health": {"claude-code": "ok"}}
    nxt = panel.render_next(d, token="T")
    assert UNKNOWN_WORDS in nxt and HELD_WORDS not in nxt and "still pass" not in nxt


# ── X2, X3: what happened to logged calls is read from the log ──────────────────────────────────
def _rows(server: str, decisions: list[str]) -> list[dict]:
    from datetime import datetime, timedelta, timezone
    at = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return [{"server": server, "tool": f"t{i % 4}", "adapter": "claude-code", "ts": at,
             "decision": dec} for i, dec in enumerate(decisions)]


def test_x2_blocked_calls_are_never_said_to_have_been_let_through(monkeypatch):
    """zoho-mail-hello, walk 2: "nothing is approved for it yet, so the hook lets those calls
    through and records them", over 2 calls that were both blocked."""
    monkeypatch.setattr(panel, "signin_asks", lambda entries: ["zoho"])
    d = {"store": {"servers": {}}, "monitor": {}, "verify_at": "", "findings": [],
         "fleet_calls": _rows("zoho", ["deny", "deny"]),
         "entries": {"zoho": {"url": "https://mcp.example.test/mcp"}}}
    text = "\n".join(_text(panel.render_next(d, token="T")))
    # The one pluraliser (W12) says the unit: "2 calls to 2 tools", never "call(s)" (N5).
    assert "2 calls to 2 tools" in text and "Every one was blocked." in text, text[:1500]
    for false in ("lets those calls through", "let through", "passes without a check",
                  "passed unchecked", "enforced at the hook"):
        assert false not in text, false
    mixed = dict(d, fleet_calls=_rows("zoho", ["deny", "defer", "defer", "allow"]))
    text = "\n".join(_text(panel.render_next(mixed, token="T")))
    assert "Of those: 1 blocked, 2 not checked, 1 allowed." in text, text[:1500]


def test_x3_passed_unchecked_is_never_said_over_blocked_calls():
    """claude-in-chrome, walk 2: "4,794 calls seen … Every one passed unchecked" beside the agent
    map's "4794 calls · 16 blocked"."""
    rows = _rows("claude-in-chrome", ["deny"] * 16 + ["defer"] * 84)
    d = {"entries": {}, "store": {"servers": {}}, "fleet_calls": rows, "monitor": {},
         "verify_at": "", "findings": [], "sources": [], "verified": {}}
    [item] = [i for i in panel.next_queue(d) if i["kind"] == "observed"]
    assert item["outcomes"] == {"calls": 100, "blocked": 16, "not_checked": 84, "allowed": 0,
                                "no_outcome": 0,
                                # why, from the same rows (not_checked.py): these carry no code
                                "not_checked_causes": {"": 84}}
    assert item["outcomes"]["blocked"] == panel.blocked_calls(rows, set())["count"]
    text = "\n".join(_text(panel.render_next(d, token="T")))
    assert "100 calls seen" in text and "Of those: 16 blocked, 84 not checked." in text, text[:1500]
    assert "passed unchecked" not in text and "Every one" not in text
    unchecked = dict(d, fleet_calls=_rows("claude-in-chrome", ["defer"] * 100))
    text = "\n".join(_text(panel.render_next(unchecked, token="T")))
    assert "Every one was not checked." in text


def test_x4_a_locked_machine_and_an_unmeasured_server_do_not_contradict_each_other():
    """Walk 2: "This machine is locked: a server with no signed approval is refused entirely"
    over "No baseline exists, so every call to it passes without a check"."""
    sentence = panel.regime_sentence({"agents": 2, "hooked": 2, "servers": 3, "baselined": 3,
                                      "locked": True})
    assert sentence.startswith(STANDING)
    assert "every call to a server with no signed approval is blocked" in sentence
    assert "refused" not in sentence and "held" not in sentence.lower()
    d = {"store": {"servers": {}}, "monitor": {}, "verify_at": "", "findings": [],
         "fleet_calls": _rows("fresh", ["deny", "deny", "deny"]),
         "entries": {"fresh": {"command": "/usr/bin/true", "_clients": ["claude-code"]}}}
    queue = panel.next_queue(d)
    assert [i["kind"] for i in queue][:1] == ["unmeasured"], [i["kind"] for i in queue]
    text = "\n".join(_text(panel.render_next(d, token="T")))
    assert "passes without a check" not in text
    assert "3 calls to it are in the log. Every one was blocked." in text, text[:1500]
