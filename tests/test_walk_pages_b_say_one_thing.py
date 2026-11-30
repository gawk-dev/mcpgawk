"""The pages walk 2 read say one thing, in whole sentences (W19, W20, W21, X12-X16, X18).

The machine is the shared walk fixture (`machine`, from the count tests), plus what each item
needs: a monitor store's rows and alerts, a run registry with `scan --help` and incomplete verify
runs, findings, and server records shaped like the ones the walk saw. Every test reads the
rendered page as a person reads it.
"""
from __future__ import annotations

import re
import time

import pytest

from mcpgawk import panel, runlog

from test_every_surface_says_the_same_hold_state import _pane, _text
from test_one_number_per_count_on_every_surface import machine  # noqa: F401 - the fixture
from test_walk_pages_say_one_thing import _call


@pytest.fixture
def india_clock():
    """A clock five and a half hours off UTC, so a UTC stamp and a local one never read alike.
    Only TZ is set and put back: the rest of the environment is the other fixtures'."""
    import os
    before = os.environ.get("TZ")
    os.environ["TZ"] = "Asia/Kolkata"
    time.tzset()
    yield
    if before is None:
        os.environ.pop("TZ", None)
    else:
        os.environ["TZ"] = before
    time.tzset()


def _quiet_monitor(monkeypatch, mon: dict | None = None) -> None:
    """The Session log reads `monitor_status()`; never the real one."""
    monkeypatch.setattr(panel, "monitor_status",
                        lambda *a, **k: mon or {"installed": False, "db_present": False})


# ── W19: Monitor ────────────────────────────────────────────────────────────────────────────────
UTC_STAMP = "2026-09-17T05:55:11+00:00"
LOCAL_STAMP = "2026-09-17 11:25:11"                     # the same instant in Asia/Kolkata


def _mon(alerts: list[dict]) -> dict:
    return {"installed": True, "db_present": True, "running": True, "since": UTC_STAMP,
            "servers": [{"server_id": "brandish", "has_baseline": True, "open_alerts": 1,
                         "last_check": UTC_STAMP, "last_ok": True, "checks": 9, "ok_checks": 9,
                         "first_check": UTC_STAMP, "retired": None},
                        {"server_id": "quiet", "has_baseline": True, "open_alerts": 0,
                         "last_check": UTC_STAMP, "last_ok": True, "checks": 9, "ok_checks": 9,
                         "retired": None}],
            "alerts": alerts}


def _alert(open_: bool | None, server: str = "brandish") -> dict:
    out = {"server": server, "kind": "scan_failed", "detail": "the scan did not answer",
           "raised_at": UTC_STAMP, "state": "delivered"}
    if open_ is not None:
        out["open"] = open_
    return out


def test_w19_every_time_on_monitor_is_one_labelled_clock(machine, india_clock, monkeypatch):
    # The Monitor tab lists rows and alerts only through the paid engine's classifier.
    pytest.importorskip("gawk_platform.monitor.status")
    _quiet_monitor(monkeypatch)
    mon = _mon([_alert(True)])
    pane = _pane(panel.render({**machine, "monitor": mon}, token="T", tab="n8"), "p8")
    assert "05:55:11" not in pane, "a UTC stamp is shown beside local ones"
    assert pane.count(LOCAL_STAMP) >= 3, pane            # since, the row's check, the alert
    assert "Times on this tab are this machine's local time, UTC+05:30." in " ".join(_text(pane))


def test_w19_each_alert_says_whether_it_is_unresolved_and_the_counts_agree(machine, monkeypatch):
    pytest.importorskip("gawk_platform.monitor.status")      # as above: the paid classifier lists them
    _quiet_monitor(monkeypatch)
    mon = _mon([_alert(True), _alert(False), _alert(False, "quiet")])
    pane = _pane(panel.render({**machine, "monitor": mon}, token="T", tab="n8"), "p8")
    text = " ".join(_text(pane))
    rows = [" ".join(_text(r)) for r in re.findall(r"<tr>.*?</tr>",
                                                     pane.split("alerts · what monitoring")[1]
                                                     .split("<tbody>")[1].split("</tbody>")[0],
                                                     re.S)]
    marks = [("unresolved" in r, " resolved " in f" {r} ") for r in rows]
    assert marks == [(True, False), (False, True), (False, True)], rows
    assert "3 alerts listed, newest first; 1 of them unresolved. Unresolved across every " \
        "server: 1." in text, text
    assert "1 unresolved alert(s)" in text


def test_w19_the_session_log_says_a_status_once_and_never_cuts_a_path(machine, monkeypatch):
    _quiet_monitor(monkeypatch)
    rid = runlog.start_run("verify", "fleet")
    evidence = "/Users/someone/.mcpgawk/verify-runs/2026-09-17T05-55-11Z"
    runlog.finish_run(rid, "incomplete", {"message": (
        "incomplete — 2 server(s) ran but proved nothing · 0 clean · 3 first-party finding(s) "
        f"folded (vendors' own traffic — listed on Findings) · full evidence: {evidence}")})
    rid = runlog.start_run("scan", "http:https://mcp.example.test/v1/mcp")
    runlog.finish_run(rid, "ok", {"message": "scanned"})
    log = " ".join(_text(panel._session_log_html(panel.session_log_lines())))
    assert "incomplete — incomplete" not in log, log
    assert "verify fleet-wide · incomplete — 2 server(s) ran but proved nothing" in log, log
    for path in re.findall(r"/Users/\S*", log):
        assert path == evidence or path.endswith("/…"), f"a path cut mid-segment: {path}"
    assert "http:https://" not in log, log
    assert "scan --http https://mcp.example.test/v1/mcp · ok" in log, log


def test_w19_the_unresolved_mark_is_the_stores_own_open_alert_record(tmp_path):
    """`monitor_status` reads `open` from the store's `open_alerts` table, the record each
    server's count reads, never from the delivery state."""
    SqliteMonitorStore = pytest.importorskip("gawk_platform.monitor.store").SqliteMonitorStore
    Snapshot = pytest.importorskip("gawk_platform.monitor.model").Snapshot
    Monitor = pytest.importorskip("gawk_platform.monitor.monitor").Monitor
    db = tmp_path / ".gawk" / "monitor.db"
    db.parent.mkdir(parents=True)
    with SqliteMonitorStore(str(db)) as store:
        m = Monitor(store=store)
        m.register("gone")
        for day, why in ((1, "authentication required"), (2, "no MCP endpoint found")):
            m.check(Snapshot(server_id="gone", taken_at=f"2026-08-0{day}T00:00:00+00:00",
                             pin="p", tools=[], ok=False), failure_reason=why)
        keys = sorted(store.load_open_alerts("gone"))
        assert len(keys) == 2
        store.clear_open_alerts("gone", matching=keys[0])
    mon = panel.monitor_status(tmp_path)
    by_key = {a["detail"]: a["open"] for a in mon["alerts"]}
    assert sorted(by_key.values()) == [False, True], mon["alerts"]
    assert sum(r["open_alerts"] for r in mon["servers"]) == 1


# ── W20: Evidence ───────────────────────────────────────────────────────────────────────────────
def _runs_the_walk_saw(tmp_path) -> None:
    """A scan of a long local path, two fleet verifies that did not finish and five `scan --help`
    runs, oldest first; and a verify report stamped at a time no run started."""
    import json as _json
    runlog.finish_run(runlog.start_run(
        "scan", "stdio:/Users/someone/projects/a-long-project-name/.venv/bin/python -m srv"),
        "ok", {"exit_code": 0})
    for _ in range(2):
        runlog.finish_run(runlog.start_run("verify", "fleet"), "incomplete",
                          {"message": "incomplete — nothing was verified · 0 clean"})
    for _ in range(5):
        runlog.finish_run(runlog.start_run("scan", None), "ok", {"exit_code": 0, "help": True})
    (tmp_path / "last-verify.json").write_text(_json.dumps(
        {"generatedAt": "2026-10-11T07:01:30Z", "servers": []}), encoding="utf-8")


def test_w20_a_help_run_never_reads_as_a_scan(machine, tmp_path, monkeypatch):
    _quiet_monitor(monkeypatch)
    _runs_the_walk_saw(tmp_path)
    d = panel.collect()
    ev = _pane(panel.render(d, token="T", tab="n2"), "p2")
    rows = [" ".join(_text(r)) for r in re.findall(r"<tr>.*?</tr>", ev.split("<tbody>")[1], re.S)]
    help_rows = [r for r in rows if "--help" in r]
    assert len(help_rows) == 5, rows
    for r in help_rows:
        assert "printed its help; nothing was scanned" in r and "fleet-wide" not in r, r
        assert not re.search(r"\bok\b", r), r
    log = " ".join(_text(panel._session_log_html(panel.session_log_lines())))
    assert log.count("scan --help · printed its help; nothing was scanned") == 5, log
    from mcpgawk import status
    last = re.search(r"Last run: (.*)", status.render(**status.collect()))
    assert last and last.group(1).startswith("verify — incomplete"), last and last.group(1)
    assert "--help" not in last.group(1)


def test_w20_the_verify_header_is_a_listed_run_and_says_it_did_not_finish(machine, tmp_path,
                                                                          monkeypatch):
    _quiet_monitor(monkeypatch)
    _runs_the_walk_saw(tmp_path)
    d = panel.collect()
    ev = _pane(panel.render(d, token="T", tab="n2"), "p2")
    head = re.search(r'<span class="count">(last verify [^<]*)</span>', ev)
    assert head, ev[:600]
    verify_rows = [r for r in re.findall(r"<tr>.*?</tr>", ev.split("<tbody>")[1], re.S)
                   if '<td class="nm">verify</td>' in r]
    started = {_text(r)[0].split(" verify")[0] for r in verify_rows}
    when = re.match(r"last verify (\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)", head.group(1)).group(1)
    assert when in started, (head.group(1), started)
    assert "did not finish" in head.group(1), head.group(1)
    assert "older than" not in head.group(1), head.group(1)          # it IS a listed run
    assert panel._local_stamp("2026-10-11T07:01:30Z") not in ev       # the report's own stamp
    # /next's end state and Trust's policy row say the same.
    trust = " ".join(_text(_pane(panel.render(d, token="T"), "p5")))
    assert head.group(1) in trust, trust


def test_w20_a_target_is_cut_between_path_segments(machine, tmp_path, monkeypatch):
    _quiet_monitor(monkeypatch)
    _runs_the_walk_saw(tmp_path)
    ev = _pane(panel.render(panel.collect(), token="T", tab="n2"), "p2")
    cell = next(" ".join(_text(r)).split(" ok ", 1)[1] for r in re.findall(r"<tr>.*?</tr>", ev, re.S)
                if "a-long-project" in r)
    assert cell.startswith("--stdio /Users/someone/"), cell
    assert cell.endswith("/…"), f"a target cut mid-segment: {cell}"


# ── W21: Findings ───────────────────────────────────────────────────────────────────────────────
def _finding(server: str, tool: str, **kw) -> dict:
    base = {"server": server, "tool": tool, "code": "undeclared-egress", "class": "exfiltration",
            "severity": "high", "repro": "3/3", "suppressed": False, "evidence": "api.example.test",
            "loopback": False, "first_party": False, "verified_at": "2026-10-11T07:00:00Z"}
    base.update(kw)
    return base


def test_w21_the_first_party_note_counts_this_machines_findings(machine):
    findings = ([_finding("alpha", f"t{i}", first_party=True) for i in range(3)]
                + [_finding("bravo", "send")])
    page = panel.render({**machine, "findings": findings}, token="T", tab="n6")
    text = " ".join(_text(_pane(page, "p6")))
    assert "42 of 42" not in text and "on a real fleet" not in text, text
    assert "Here, 3 of 4 findings are that" in text, text
    empty = " ".join(_text(_pane(panel.render({**machine, "findings": []}, token="T"), "p6")))
    assert "Here," not in empty and "42 of 42" not in empty


def test_w21_the_undo_command_is_one_unbroken_flag(machine):
    page = panel.render({**machine, "findings": [_finding("alpha", "send", muted=True)]},
                        token="T", tab="n6")
    pane = _pane(page, "p6")
    cmd = re.search(r'undo: <code class="cmd">(mcpgawk wrong alpha \S+ )'
                    r'<span class="nobr">--undo</span></code>', pane)
    assert cmd, re.findall(r"undo:.{0,160}", pane)
    css = re.search(r"<style>(.*?)</style>", page, re.S).group(1)
    rule = re.search(r"code \.nobr\{([^}]*)\}", css)
    assert rule and "white-space:nowrap" in rule.group(1), rule
    assert "–undo" not in page and "—undo" not in page


# ── X15: a finding's trail is read from the run that recorded it ───────────────────────────────
def _archive(tmp_path, name: str, events: list[dict]) -> None:
    import json as _json
    run = tmp_path / "verify-runs" / name
    run.mkdir(parents=True)
    (run / "audit.jsonl").write_text("".join(_json.dumps(e) + "\n" for e in events),
                                     encoding="utf-8")


def test_x15_a_later_run_that_skipped_the_tool_does_not_empty_its_trail(machine, tmp_path):
    """The walk: every "see every attempt" link read "the newest run … recorded no attempts for
    this tool", because the newest verify did not reach those tools. The trail is the run that
    recorded them, named."""
    _archive(tmp_path, "2026-10-01T10-00-00Z", [
        {"type": "raw-observation", "server": "alpha", "tool": "send",
         "code": "undeclared-egress", "attempt": n, "ok": True, "resultTextExcerpt": f"try {n}",
         "egress": [{"host": "api.example.test:443", "allowed": False}]} for n in (1, 2, 3)])
    _archive(tmp_path, "2026-10-11T07-00-00Z", [
        {"type": "raw-observation", "server": "bravo", "tool": "read", "code": "x",
         "attempt": 1, "ok": True}])
    f = _finding("alpha", "send")
    page = panel.render({**machine, "findings": [f]}, token="T", tab="n6",
                        tl="alpha\x1fsend\x1fundeclared-egress")
    text = " ".join(_text(_pane(page, "p6")))
    assert "recorded no attempts" not in text, text
    assert "3 attempt(s) recorded · 3 produced an observation · run 2026-10-01T10-00-00Z" in text


def test_x15_with_no_kept_attempts_the_trail_says_which_runs_were_kept(machine, tmp_path):
    _archive(tmp_path, "2026-10-11T07-00-00Z", [
        {"type": "raw-observation", "server": "bravo", "tool": "read", "code": "x",
         "attempt": 1, "ok": True}])
    tlm = panel.finding_timeline("alpha", "send", "undeclared-egress")
    assert not tlm["found"]
    assert tlm["why"].startswith("no kept run recorded an attempt for this tool: one verify run "
                                 "is kept on this machine, 2026-10-11T07-00-00Z."), tlm["why"]
    assert "attempts were not kept" in tlm["why"]


# ── X12: "approved" only on what a person approved ─────────────────────────────────────────────
def _drawer(d: dict, name: str) -> str:
    page = panel.render(d, token="T", sel=name)
    side = page[page.index('<aside class="side">'):]
    return side[:side.index("</aside>")]


def _dvo(side: str) -> dict[str, str]:
    """tool -> its baseline chip, from the declared-vs-observed table."""
    table = side.split("declared vs observed")[1]
    return {m.group(1): m.group(2) for m in re.finditer(
        r'<tr><td class="nm">([^<]+)</td><td><span class="chip[^"]*">([^<]+)</span>', table)}


def _stat(side: str, value_of: str) -> str:
    m = re.search(r'<span class="sl">([^<]*)</span><span class="sv">' + value_of, side)
    return m.group(1) if m else ""


def test_x12_a_first_sighting_is_never_called_approved(machine, tmp_path):
    from mcpgawk import history
    store_path = tmp_path / "history.json"
    store = history.load(str(store_path))
    rec = store["servers"]["mcp:alpha"]
    for k in ("approved_at", "approved_by"):
        rec.pop(k, None)
    rec["approved_via"] = "first-sighting"
    rec["approved"]["measured_at"] = rec["history"][0]["measured_at"] = "2026-10-01T00:00:00+00:00"
    history.save(store, str(store_path))
    side = _drawer(panel.collect(), "alpha")
    labels = re.findall(r'<span class="sl">([^<]*)</span>', side)
    assert "Approved" not in labels and "In its baseline (nobody approved it)" in labels, labels
    assert _dvo(side) == {"read_note": "in baseline"}, _dvo(side)


def test_x12_a_changed_first_sighting_row_never_says_approved(machine, tmp_path):
    """The Servers row's delta read "+1 −0 since approval" over a baseline nobody approved."""
    from mcpgawk import history
    store_path = tmp_path / "history.json"
    store = history.load(str(store_path))
    rec = store["servers"]["mcp:c1"]
    for k in ("approved_at", "approved_by"):
        rec.pop(k, None)
    rec["approved_via"] = "first-sighting"
    history.save(store, str(store_path))
    d = panel.collect()
    page = panel.render(d, token="T")
    row = next(r for r in re.findall(r'<div class="row(?: sel)?">.*?</div>', _pane(page, "p0"), re.S)
               if '<span class="nm">c1</span>' in r)
    assert "since approval" not in row and " approved," not in row, row
    assert "since its baseline" in row, row
    side = _drawer(d, "c1")
    assert "Approved" not in re.findall(r'<span class="sl">([^<]*)</span>', side)
    assert _dvo(side) == {"read_note": "changed", "new_tool": "added"}, _dvo(side)


def test_x12_a_changed_tool_is_marked_changed_and_a_removed_one_is_listed(machine):
    side = _drawer(machine, "c1")
    assert _dvo(side) == {"read_note": "changed", "new_tool": "added"}, _dvo(side)
    kite = _dvo(_drawer(machine, "kite"))
    from test_one_number_per_count_on_every_surface import KITE_ADDED, KITE_APPROVED, KITE_KEPT
    removed = set(KITE_APPROVED) - set(KITE_KEPT)
    assert {t for t, b in kite.items() if b == "removed"} == removed, kite
    assert {t for t, b in kite.items() if b == "added"} == set(KITE_ADDED), kite
    assert {t for t, b in kite.items() if b == "approved"} == set(KITE_KEPT), kite


def test_x12_a_server_in_no_config_does_not_say_approved(machine):
    side = _drawer(machine, "g1")
    labels = re.findall(r'<span class="sl">([^<]*)</span>', side)
    assert "Approved" not in labels and "In its baseline (in no agent config)" in labels, labels


# ── X13: a server that cannot be scanned says why on its own page ──────────────────────────────
@pytest.mark.parametrize("name,chip", [("wall1", "Blocked by vendor"), ("aside1", "Set aside")])
def test_x13_a_walled_or_set_aside_server_says_the_tables_reason(machine, name, chip):
    page = panel.render(machine, token="T")
    row = re.search(rf'<span class="nm">{name}</span>.*?sign-in state">(?:<i></i>)?([^<]*)<',
                    _pane(page, "p0"), re.S)
    assert row and row.group(1) == chip
    side = " ".join(_text(_drawer(machine, name)))
    assert f"{chip}." in side, side
    assert "Re-scan records" not in side and "Never measured" not in side, side
    st = panel.signin_state(machine["entries"][name], name, store=machine["store"])
    assert st["headline"] in side


def test_x13_the_name_and_the_key_are_separate_words(machine):
    """The title read "figmamcp:figma": the name, then a key nobody recorded, with nothing
    between them. Read with the tags removed and nothing put in their place."""
    for name, want in (("wall1", "no record in the store yet"), ("f1", "no record in the store yet"),
                       ("alpha", "store key mcp:alpha")):
        head = re.search(rf'<h3>{name}</h3>\s*<span class="id">([^<]*)</span>', _drawer(machine, name))
        assert head and head.group(1) == want, head and head.group(1)
        assert f"{name}mcp:" not in re.sub(r"<[^>]+>", "", _drawer(machine, name))


# ── X14: the detail page never denies what wrap recorded ───────────────────────────────────────
def _wrap_obs(calls: int, summary: str) -> dict:
    return {"server": "kite", "tools_declared": 22, "calls_seen": calls,
            "tools_exercised": ["old_00"], "not_tested": ["egress"], "would_block": [],
            "summary": summary}


def test_x14_wrap_calls_and_the_observation_sentence_agree(machine):
    d = {**machine, "wrap_observed": {"mcp:kite": _wrap_obs(5, "OBSERVED via wrap — 5 calls")}}
    for name in ("kite", "kite2"):                 # one record under two config names
        side = " ".join(_text(_drawer(d, name)))
        assert "OBSERVED via wrap — 5 calls" in side, side
        assert "Nothing here was observed" not in side, side
        assert "wrap saw 5 calls to it" in side, side


def test_x14_a_record_reads_its_own_wrap_observation_by_its_key(machine):
    """Two records answer to the name "kite" (kite, kite#2); the by-name entry is whichever was
    written last. The drawer of the record keyed mcp:kite reads mcp:kite's."""
    d = {**machine, "wrap_observed": {"kite": _wrap_obs(9, "OTHER RECORD — 9 calls"),
                                      "mcp:kite": _wrap_obs(5, "THIS RECORD — 5 calls")}}
    side = " ".join(_text(_drawer(d, "kite")))
    assert "THIS RECORD — 5 calls" in side and "OTHER RECORD" not in side, side


# ── X16: a plugin's server is one server, not an account-hosted capability as well ─────────────
def test_x16_a_configured_plugin_server_is_not_also_account_hosted(machine, tmp_path):
    """Claude Code's needs-auth cache names a plugin's server `plugin:vend:vend`; the fleet names
    it `plugin_vend_vend`, as the agent calls it. One server read as "runs in your Anthropic
    account — no local endpoint to scan" in the capability table and as "has never been
    measured" with a Scan button on /next."""
    import json as _json
    import os
    from pathlib import Path
    home = Path(os.environ["HOME"])
    cfg_path = home / ".cursor" / "mcp.json"
    cfg = _json.loads(cfg_path.read_text(encoding="utf-8"))
    cfg["mcpServers"]["plugin_vend_vend"] = {"url": "https://mcp.vend.example.test/mcp"}
    cfg_path.write_text(_json.dumps(cfg), encoding="utf-8")
    (home / ".claude").mkdir(exist_ok=True)
    (home / ".claude" / "mcp-needs-auth-cache.json").write_text(
        _json.dumps({"plugin:vend:vend": {"timestamp": 1}, "claude.ai Gmail": {"timestamp": 1}}),
        encoding="utf-8")
    d = panel.collect()
    hosted = {u["name"] for u in d["unscannable"]}
    assert "plugin:vend:vend" not in hosted, d["unscannable"]
    assert "claude.ai Gmail" in hosted, "an account connector is still named"
    page = " ".join(_text(panel.render(d, token="T")))
    assert "plugin:vend:vend" not in page


# ── X18: smaller wording ───────────────────────────────────────────────────────────────────────
def test_x18_no_alias_is_the_servers_own_name(machine):
    for name, want in (("alpha", "—"), ("kite", "kite2")):
        m = re.search(r'<span class="sl">Also known as</span><span class="sv">([^<]*)</span>',
                      _drawer(machine, name))
        assert m and m.group(1) == want, (name, m and m.group(1))


def test_x18_an_agent_with_no_hook_has_its_reason_in_one_register():
    from mcpgawk.agents import NO_HOOK_POINT
    d = {"entries": {"v1": {"_clients": ["vscode"]}, "d1": {"_clients": ["claude-desktop"]}},
         "adapters": {}, "hooks": {}, "no_hook": dict(NO_HOOK_POINT), "activity": {},
         "recent_calls": [], "fleet_calls": []}
    reasons = [r[4] for r in panel._agent_rows(d)]
    assert len(reasons) == 2 and all(re.fullmatch(r"(VS Code|Claude Desktop) has no hook point "
                                                   r"that can block a tool call", r)
                                      for r in reasons), reasons
    page = " ".join(_text(_pane(panel.render(d, token="T"), "p1")))
    assert "needs the proxy" not in page and "lifecycle hooks" not in page, page


def test_x18_an_unfinished_verify_names_the_server_not_a_possessive(machine):
    d = {**machine, "verified": {"alpha": {"status": "incomplete", "complete": False,
                                           "incomplete_reasons": ["the sandbox did not start"],
                                           "at": "2026-10-11T07:00:00Z"}}}
    queue = panel.next_queue(d)
    i = next(i for i, it in enumerate(queue) if it["kind"] == "unverified")
    html = panel.render_next(d, token="T", skip=",".join(panel.next_token(x) for x in queue[:i]))
    text = " ".join(_text(html))
    assert "The last verify did not finish for the server configured as alpha." in text, text[:600]
    assert "alpha's last verify" not in text


def test_x18_a_set_aside_server_is_not_counted_as_unfinishable(machine):
    """aside1 is set aside (its page offers "Put it back in the queue"); wall1 and wall2 are
    behind a vendor's wall."""
    nxt = " ".join(_text(panel.render_next(machine, token="T")))
    assert "another 2 cannot be finished from here · 1 set aside by you" in nxt, nxt[:600]
    today = " ".join(_text(_pane(panel.render(machine, token="T"), "p9")))
    assert "another 2 cannot be finished from here · 1 set aside by you" in today, today[:900]
    assert "another 3 cannot be finished from here" not in today + nxt


def test_x18_an_unknown_sel_says_so(machine):
    page = panel.render(machine, token="T", sel="no-such-server")
    text = " ".join(_text(_pane(page, "p0")))
    assert "No server named no-such-server is on this machine, so no detail is open." in text
    assert "No server named" not in " ".join(_text(_pane(panel.render(machine, token="T",
                                                                      sel="alpha"), "p0")))


def test_x18_rulings_past_the_newest_eight_are_reachable():
    calls = [_call("srv", "deny", days=i / 100, adapter="cursor", tool="send") for i in range(12)]
    d = {"entries": {"srv": {"_clients": ["cursor"]}}, "adapters": {"cursor": {}},
         "hooks": {"cursor": True}, "activity": {}, "recent_calls": calls, "fleet_calls": calls}
    page = panel.render(d, token="T", ag="cursor", br="srv", tc="send")
    m = re.search(r'<a href="([^"]*)"[^>]*>\s*<title>4 older rulings, not drawn here: open the '
                  r'call log, which holds every one</title>', page)
    assert m and m.group(1) == "/export/calls.csv", re.findall(r"more ruling.{0,200}", page)[:2]


# ── X19: a later sighting never rewrites when a change was first seen ─────────────────────────
def test_x19_a_later_scan_does_not_move_change_first_seen(machine, tmp_path):
    """/next printed the LAST sighting's time as "Change first seen": every later scan or
    monitor share of an unchanged-since change moved it (kite, 2026-11-27 18:17:17, minutes
    before the walk's panel, for a change walk 1 had already seen)."""
    from mcpgawk import history
    from test_one_number_per_count_on_every_surface import T_CHANGED, _sight
    store_path = tmp_path / "history.json"
    store = history.load(str(store_path))
    later = "2026-11-27T12:47:17+00:00"
    history.append(store, "mcp:c1", {**_sight({"read_note": "h2", "new_tool": "h9"}, later, "p2"),
                                      "seen": later})
    history.save(store, str(store_path))
    d = panel.collect()
    queue = panel.next_queue(d)
    i = next(i for i, it in enumerate(queue) if it["kind"] == "decision" and it["key"] == "mcp:c1")
    html = panel.render_next(d, token="T", skip=",".join(panel.next_token(x) for x in queue[:i]))
    text = " ".join(_text(html))
    assert f"Change first seen {panel._local_stamp(T_CHANGED)}." in text, text[:900]
    assert f"Last seen {panel._local_stamp(later)}." in text
    assert f"Change first seen {panel._local_stamp(later)}" not in text


def test_w20_a_verify_older_than_the_listed_runs_says_so(machine, tmp_path, monkeypatch):
    import json as _json
    _quiet_monitor(monkeypatch)
    runlog.finish_run(runlog.start_run("verify", "fleet"), "ok", {"message": "clean"})
    for _ in range(12):
        runlog.finish_run(runlog.start_run("scan", None), "ok", {"exit_code": 0})
    d = panel.collect()
    ev = _pane(panel.render(d, token="T", tab="n2"), "p2")
    head = re.search(r'<span class="count">(last verify [^<]*)</span>', ev).group(1)
    assert head.endswith("(older than the 12 runs listed)"), head
    assert '<td class="nm">verify</td>' not in ev
    _json.dumps(panel.api_state(d))                     # the served run row serialises


def test_x19_a_change_older_than_the_kept_sightings_is_said_as_seen_by(machine, tmp_path):
    """The store keeps a bounded history: once the sighting at the approved pin is trimmed, the
    oldest kept differing sighting bounds the change and does not date it."""
    from mcpgawk import history
    from test_one_number_per_count_on_every_surface import T_CHANGED
    store_path = tmp_path / "history.json"
    store = history.load(str(store_path))
    rec = store["servers"]["mcp:c1"]
    rec["history"] = rec["history"][1:]                 # the at-pin sighting is gone
    history.save(store, str(store_path))
    d = panel.collect()
    queue = panel.next_queue(d)
    i = next(i for i, it in enumerate(queue) if it["kind"] == "decision" and it["key"] == "mcp:c1")
    text = " ".join(_text(panel.render_next(d, token="T", skip=",".join(
        panel.next_token(x) for x in queue[:i]))))
    assert (f"Change seen by {panel._local_stamp(T_CHANGED)}; the sightings before it are no "
            "longer kept.") in text, text[:900]
    assert "Change first seen" not in text


def test_x14_one_record_under_two_names_shows_one_watch_state(machine, tmp_path):
    """kite and kite2 are one record under two config names (X5): a verify or a profile that
    recorded it under one name is the same server's evidence under the other."""
    import json as _json
    (tmp_path / "behaviour.json").write_text(_json.dumps({
        "servers": {"kite": {"old_00": {"source": True}}},
        "verified": {"kite": {"toolsChecked": 5, "backend": "proxy", "skipped": []}}}),
        encoding="utf-8")
    d = panel.collect()
    seen = {}
    for name in ("kite", "kite2"):
        side = _drawer(d, name)
        stats = dict(re.findall(r'<span class="sl">([^<]*)</span><span class="sv">([^<]*)</span>',
                                side))
        seen[name] = (stats.get("Watched"), stats.get("Isolation"), _dvo(side).get("old_00"),
                      "source" in side.split("declared vs observed")[1])
    assert seen["kite"] == seen["kite2"], seen
