"""A tool is "watched" only when a kept verify run recorded its behaviour, BY NAME, in the surface
the server lists now (re-walk N1, 30 Nov 2026; blocks 0.1.95).

The re-walk found kite "8 of 8 tools watched" on Trust, the coverage bars, both drawers and
Today's "60 of 838". Its only verify run (11 Oct) checked 15 tools of an older 22-tool surface,
skipped 7, never completed its sign-in and proved nothing behavioural; none of the 8 tools kite
lists now existed then. The count was `min(the run's toolsChecked, the tools now)`. kite and
kite#2 are one record, and Today counted its tools twice.

This is a reassurance, so the test is the lie it must not tell: the walk's exact kite, rendered,
and every page says nothing of it was watched. Each cause has its own server (a run of another
surface; the same surface with the sign-in never completed), and a control server with 3 of its
5 tools answered keeps "3 of 5", so a page that always says 0 cannot pass.
"""
from __future__ import annotations

import json
import re

import pytest

from mcpgawk import history, panel, spool

from test_every_surface_says_the_same_hold_state import _pane, _text

RUN = "2026-10-11T06-52-26Z"                     # kite's only run, as the archive names it
RUN_LOCAL_DAY = panel._local_stamp(RUN)[:10]
OLD = tuple(f"old_{i:02d}" for i in range(22))   # kite's surface on 11 Oct
NOW = tuple(f"new_{i:02d}" for i in range(8))    # kite's surface today: none existed then
CHECKED, SKIPPED = OLD[:15], OLD[15:]
SIGNIN_NEVER = ("sign-in never completed (auth-timeout) — every read answered as "
                "unauthenticated, so nothing behavioural was proven")

#: name -> (tools now, the run that names it: answered, tried-with-an-error, sign-in events)
NOTES = tuple(f"t{i}" for i in range(1, 6))
SAME = tuple(f"s{i}" for i in range(1, 5))
SHIFTED_NOW, SHIFTED_THEN = ("x1", "x2", "x3"), ("y1", "y2")


def _sight(tools, at: str, pin: str) -> dict:
    return {"pin": pin, "transport": "stdio", "tools": {t: "h" for t in tools},
            "items": {f"tool.{t}": "h" for t in tools}, "measured_at": at}


def _record(aliases, then, now) -> dict:
    return {"aliases": list(aliases), "approved": _sight(then, "2026-10-01T00:00:00+00:00", "p1"),
            "history": [_sight(then, "2026-10-01T00:00:00+00:00", "p1"),
                        # the pin moves with the surface (an equal surface under another pin
                        # is itself a change to review: spec 2026-12-12)
                        {**_sight(now, "2026-11-20T00:00:00+00:00", "p1" if now == then else "p2"),
                         "seen": "2026-11-20T00:00:00+00:00"}],
            "approved_via": "approve", "approved_at": "2026-10-02T00:00:00+00:00",
            "approved_by": "person@host"}


def _obs(server: str, tool: str, ok: bool = True, error: str | None = None) -> dict:
    ev = {"type": "raw-observation", "server": server, "tool": tool, "code": "undeclared-egress",
          "attempt": 1, "ok": ok, "resultTextExcerpt": "{}"}
    if error is not None:
        ev["errorAnswer"] = error
    return ev


def _archive(runs_dir, stamp: str, events: list[dict]) -> None:
    run = runs_dir / stamp
    run.mkdir(parents=True)
    (run / "audit.jsonl").write_text("".join(json.dumps(e) + "\n" for e in events),
                                     encoding="utf-8")


@pytest.fixture
def walk(request, tmp_path, monkeypatch):
    """A temp home shaped like the re-walk's: kite configured in two agents (so the panel shows
    kite and kite#2, one record), and three more servers, each with the archive its case needs."""
    home = request.getfixturevalue("_never_the_real_agent_configs")
    if home is None:
        pytest.skip("needs the temp home")
    cursor = {"kite": {"command": "npx", "args": ["-y", "mcp-remote",
                                                  "https://mcp.kite.example.test/mcp"]},
              "notes": {"command": "/nonexistent/notes-binary", "args": []},
              "shifted": {"command": "/nonexistent/shifted-binary", "args": []},
              "unsigned": {"command": "/nonexistent/unsigned-binary", "args": []}}
    (home / ".cursor").mkdir(parents=True, exist_ok=True)
    (home / ".cursor" / "mcp.json").write_text(json.dumps({"mcpServers": cursor}), encoding="utf-8")
    (home / ".claude.json").write_text(json.dumps({"mcpServers": {
        "kite": {"command": "/nonexistent/kite-local", "args": []}}}), encoding="utf-8")
    store_path = tmp_path / "history.json"
    history.save({"servers": {
        "mcp:kite": _record(["kite", "kite#2"], OLD, NOW),
        "mcp:notes": _record(["notes"], NOTES, NOTES),
        "mcp:shifted": _record(["shifted"], SHIFTED_THEN, SHIFTED_NOW),
        "mcp:unsigned": _record(["unsigned"], SAME, SAME)}}, str(store_path))
    gawk = tmp_path / "gawk"
    gawk.mkdir()
    profile = gawk / "behaviour.json"
    profile.write_text(json.dumps({"schema": "gawk.behaviour/1", "servers": {}, "verified": {
        "kite": {"toolsChecked": len(CHECKED), "skipped": list(SKIPPED), "checkErrors": 0,
                 "checksRun": ["undeclared-egress"], "backend": "proxy"},
        # A count that is not the by-name answer (t4 answered with its own error): the page
        # must say 3, so a count read back from here cannot pass for the evidence.
        "notes": {"toolsChecked": 4, "skipped": [], "checkErrors": 0, "checksRun": [],
                  "backend": "proxy"},
        "shifted": {"toolsChecked": 2, "skipped": [], "checkErrors": 0, "checksRun": [],
                    "backend": "proxy"},
        "unsigned": {"toolsChecked": 4, "skipped": [], "checkErrors": 0, "checksRun": [],
                     "backend": "proxy"}}}), encoding="utf-8")
    (gawk / "last-verify.json").write_text(json.dumps({"generatedAt": "2026-11-20T09:00:00Z",
        "servers": [{"server": "kite", "verifiedAt": "2026-10-11T06:52:26Z", "status": "incomplete",
                     "toolsChecked": len(CHECKED), "complete": False,
                     "incompleteReasons": [SIGNIN_NEVER], "findings": [], "skipped": [
                         {"tool": t, "class": "mutating"} for t in SKIPPED],
                     "checkErrors": [], "sandboxBackend": "proxy", "transport": "stdio"}]}),
        encoding="utf-8")
    runs = gawk / "verify-runs"
    _archive(runs, RUN, [{"type": "auth-needed", "server": "kite", "tool": "login",
                          "url": "https://kite.example.test/connect"}]
             + [_obs("kite", t) for t in CHECKED]
             + [{"type": "auth-timeout", "server": "kite"}])
    _archive(runs, "2026-11-20T09-00-00Z",
             [_obs("notes", t) for t in NOTES[:3]] + [_obs("notes", NOTES[3], error="no such id")]
             + [_obs("shifted", t) for t in SHIFTED_THEN]
             + [{"type": "auth-needed", "server": "unsigned", "tool": "login", "url": "u"}]
             + [_obs("unsigned", t) for t in SAME]
             + [{"type": "auth-timeout", "server": "unsigned"}])
    monkeypatch.setenv(spool.SPOOL_ENV, str(tmp_path / "calls.jsonl"))
    monkeypatch.setenv("MCPGAWK_HISTORY", str(store_path))
    monkeypatch.setenv("MCPGAWK_RUNS", str(tmp_path / "runs.db"))
    monkeypatch.setenv("MCPGAWK_PROTECTED", str(tmp_path / "protected-agents.json"))
    monkeypatch.setenv("GAWK_BEHAVIOUR_PROFILE", str(profile))
    monkeypatch.setenv("MCPGAWK_NO_UPDATE_CHECK", "1")
    monkeypatch.delenv("MCPGAWK_SERVER", raising=False)
    d = panel.collect()
    assert {"kite", "kite#2"} <= set(d.get("entries") or {}), sorted(d.get("entries") or {})
    return d


KITE_WORDS = (f"0 of 8 tools watched: its only verify run ({RUN_LOCAL_DAY}) saw none of the tools "
              f"it lists now, and never completed its sign-in, so it proved nothing")


def _trust_row(page: str, name: str) -> str:
    rows = [" ".join(_text(r)) for r in re.findall(r"<tr>.*?</tr>", _pane(page, "p5"), re.S)]
    row = next((r for r in rows if r.startswith(f"{name} ")), None)
    assert row, f"no Trust row for {name}: {rows}"
    return row


def _bar(page: str, name: str) -> str:
    m = re.search(rf'<span class="lb">{re.escape(name)}</span>.*?<span class="vl">(.*?)</span>',
                  page, re.S)
    assert m, f"no coverage bar for {name}"
    return " ".join(_text(m.group(1)))


def test_kite_from_the_walk_is_said_to_have_nothing_watched_on_every_surface(walk):
    page = panel.render(walk, token="T")
    assert "8 of 8 tools watched" not in page and "8/8 watched" not in page
    assert KITE_WORDS in _trust_row(page, "kite"), _trust_row(page, "kite")
    assert _bar(page, "kite") == KITE_WORDS
    assert _bar(page, "kite#2") == KITE_WORDS
    for sel in ("kite", "kite#2"):
        drawer = " ".join(_text(panel.render(walk, token="T", sel=sel, tab="n0")))
        assert "Watched 0 " in drawer, drawer[:400]
        assert f"No tool it lists now was watched: {KITE_WORDS.split(': ', 1)[1]}." in drawer


def test_a_run_of_another_surface_watched_nothing_it_lists_now(walk):
    page = panel.render(walk, token="T")
    assert _bar(page, "shifted") == (f"0 of 3 tools watched: its only verify run "
                                     f"({panel._local_stamp('2026-11-20T09-00-00Z')[:10]}) saw "
                                     f"none of the tools it lists now")


def test_a_run_whose_sign_in_never_completed_watched_nothing(walk):
    page = panel.render(walk, token="T")
    assert _bar(page, "unsigned") == (f"0 of 4 tools watched: its only verify run "
                                      f"({panel._local_stamp('2026-11-20T09-00-00Z')[:10]}) never "
                                      f"completed its sign-in, so it proved nothing")


def test_tools_a_run_got_an_answer_from_are_counted_by_name(walk):
    """The control: 3 answered, 1 answered with its own error (not judged), 1 never tried."""
    page = panel.render(walk, token="T")
    assert _bar(page, "notes") == "3 of 5 tools watched"
    assert "3 of 5 tools watched" in _trust_row(page, "notes")


def test_today_counts_one_records_tools_once(walk):
    """kite and kite#2 are one record: its 8 tools are counted once, and only notes' 3 were
    watched. The walk read "60 of 838" with kite in twice."""
    want = f"3 of {len(NOW) + len(NOTES) + len(SHIFTED_NOW) + len(SAME)} exposed tools watched"
    page = panel.render(walk, token="T")
    today = " ".join(_text(_pane(page, "p9")))
    assert want in today, today[:600]
    assert want in " ".join(_text(_pane(page, "p0")))


def _row(page: str, name: str) -> str:
    """One server's row of the Servers table, as markup."""
    for row in re.findall(r'<div class="row(?: sel)?">.*?</div>', _pane(page, "p0"), re.S):
        if re.search(rf'<span class="nm">{re.escape(name)}</span>', row):
            return row
    raise AssertionError(f"no Servers row for {name}")


def test_a_run_that_watched_nothing_never_earns_the_verified_tier(walk):
    """The same rule as the count: a run whose sign-in never completed is not a verification of
    the server it names, so its row says Unverified. (`shifted` changed since approval, and
    Changed outranks either tier.)"""
    name = "unsigned"
    page = panel.render(walk, token="T")
    labels = dict((t, lbl) for t, lbl, _ in panel.TIERS)
    row = " ".join(_text(_row(page, name)))
    assert labels["baseline"] not in row.split(), row
    assert labels["unverified"] in row, row
    assert labels["baseline"] in " ".join(_text(_row(page, "notes"))), "the control is Verified"
