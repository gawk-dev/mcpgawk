"""Is the monitor running; is a gateway running, and is it enforcing: ONE answer each, on every
surface (release walk W3, W4 and W17's chip, 2026-11-27).

On one machine, in one render:

  * Today's header said "monitor live", /next said "monitor not running" and the Monitor tab said
    "Monitoring is NOT running". The monitor had stopped; its old snapshot rows were still there.
  * The Gateway tab said "The gateway is passing every call through and enforcing NOTHING … they
    are not protected" directly above "No gateway activity recorded on this machine yet". No
    gateway was running: the sentence came from the licence state alone. `mcpgawk status` printed
    the same alarm. Trust said "gateway not running", and the guard hook was on 3 of 5 agents.
  * Trust's green chip read "… gateway trail absent …" as if that were a pass.

Since the founder's 8 Dec 2026 decision (docs/design-licence-lapse-2026-12-08.md) a lapsed licence
(beta grace/ended, paid lapsed) keeps a running gateway ENFORCING: every surface says the lapse and
that the gateway keeps checking calls, and none says it passes calls through.

The rules are `liveness.monitor_word` and `liveness.gateway_state`. These tests never call them:
they build the machine on disk in a temp home (a run row under this process's own pid, a corrupt
run registry, a monitor store with old rows, a licence state, an audit trail), render the panel,
/next and status as a person gets them, and read every phrase that states either fact, so a site
added later is read too.
"""
from __future__ import annotations

import importlib.util
import json
import re
import sqlite3

import pytest

from mcpgawk import guard, hook_watch, panel, runlog, spool, status
from mcpgawk import agents as agent_mod

PAID = importlib.util.find_spec("gawk_platform") is not None
SERVERS = ("alpha", "bravo")


# ------------------------------------------------------------------------------- the machine

def _sight(pin: str, at: str) -> dict:
    return {"pin": pin, "transport": "http", "tools": {"read_note": "h1"},
            "items": {"tool.read_note": "h1"}, "texts": {"tool.read_note": "reads a note"},
            "measured_at": at}


def _store() -> dict:
    at = "2026-10-01T00:00:00+00:00"
    return {"servers": {f"mcp:{n}": {
        "aliases": [n], "approved": _sight("p1", at), "history": [_sight("p1", at)],
        "approved_via": "approve", "approved_at": "2026-10-02T00:00:00+00:00",
        "approved_by": "person@host"} for n in SERVERS}}


@pytest.fixture
def machine(request, tmp_path, monkeypatch):
    """A temp home: two approved servers in one agent's config, every store under tmp_path."""
    home = request.getfixturevalue("_never_the_real_agent_configs")
    if home is None:
        pytest.skip("needs the temp home")
    cfg = home / ".cursor" / "mcp.json"
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text(json.dumps({"mcpServers": {
        n: {"command": f"/nonexistent/{n}-binary", "args": []} for n in SERVERS}}),
        encoding="utf-8")
    store_path = tmp_path / "history.json"
    store_path.write_text(json.dumps(_store()), encoding="utf-8")
    monkeypatch.setenv(spool.SPOOL_ENV, str(tmp_path / "calls.jsonl"))
    monkeypatch.setenv("MCPGAWK_HISTORY", str(store_path))
    monkeypatch.setenv("MCPGAWK_RUNS", str(tmp_path / "runs.db"))
    monkeypatch.setenv("GAWK_BEHAVIOUR_PROFILE", str(tmp_path / "behaviour.json"))
    monkeypatch.setenv("GAWK_MONITOR_DB", str(tmp_path / "monitor.db"))
    monkeypatch.setenv("MCPGAWK_NO_UPDATE_CHECK", "1")
    # The hook watcher's record of "a person installed this hook": per test, or it puts the hook
    # back in the next test's home and a "no hook" case is not one.
    monkeypatch.setenv(hook_watch.STORE_ENV, str(tmp_path / "hook-watch.json"))
    monkeypatch.delenv("MCPGAWK_SERVER", raising=False)
    monkeypatch.delenv("MCPGAWK_STATE_HOME", raising=False)
    return tmp_path


def _a_live_run(kind: str, **summary) -> None:
    """A run row that IS live: this process's pid, this host, never finished."""
    assert runlog.start_run(kind, "fleet", summary=summary), "the run row was not written"


def _an_unreadable_registry(tmp_path) -> None:
    (tmp_path / "runs.db").write_bytes(b"not an sqlite database " * 40)


def _old_monitor_rows(tmp_path, at: str = "2026-09-09T00:00:00+00:00") -> None:
    """What a stopped monitor leaves behind: its store, with a snapshot per server."""
    Snapshot = pytest.importorskip("gawk_platform.monitor.model").Snapshot
    SqliteMonitorStore = pytest.importorskip("gawk_platform.monitor.store").SqliteMonitorStore
    with SqliteMonitorStore(str(tmp_path / "monitor.db")) as store:
        for n in SERVERS:
            s = Snapshot(n, at, "p1", ("read_note",), "A", (), (), True)
            store.append_snapshot(s)
            store.set_baseline(s)


def _an_audit_trail(tmp_path) -> None:
    con = sqlite3.connect(tmp_path / "enforce-audit.db")
    con.execute("CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT,"
                " taken_at TEXT, tool_name TEXT, phase TEXT, decision TEXT, reason TEXT,"
                " severity TEXT, principal TEXT, client TEXT)")
    con.execute("INSERT INTO events (session_id, taken_at, tool_name, phase, decision, reason,"
                " severity, principal, client) VALUES ('s1', '2026-10-03T00:00:00+00:00',"
                " 'read_note', 'pre', 'allow', 'ok', 'info', 'agent-one', 'cursor')")
    con.commit()
    con.close()


def _the_licence_is(monkeypatch, lic: str) -> None:
    if not PAID:
        assert lic == "ok"
        return
    gp_cli = pytest.importorskip("gawk_platform.cli")

    def state():
        if lic == "unchecked":
            raise RuntimeError("licence cache unreadable")
        return ({"ok": gp_cli.LICENSED, "grace": gp_cli.GRACE, "ended": gp_cli.ENDED,
                 "lapsed": gp_cli.LAPSED}[lic], None)
    monkeypatch.setattr(gp_cli, "license_state", state)


def _the_guard_hook_is_on() -> None:
    guard.install_for(agent_mod.ADAPTERS["cursor"])
    assert guard.hook_health_for(agent_mod.ADAPTERS["cursor"]) == "ok", "the hook did not install"


# ------------------------------------------------------------------------------- reading it

def _read_by_a_person(page: str) -> str:
    """The text of a rendered page, with tooltips and labels; scripts and styles dropped. A block
    boundary becomes " | "; inline markup inside a sentence leaves no mark."""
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


def _panes(page: str) -> dict[str, str]:
    """The panel's tabs, each as a person reads it, keyed by what the tab is."""
    parts = re.split(r'<section class="pane" id="(p\d+)">', page)
    by_id = {parts[i]: _read_by_a_person(parts[i + 1]) for i in range(1, len(parts) - 1, 2)}
    out = {}
    for name, mark in (("Today", "p9"), ("Trust", "p5"), ("Gateway", "p7"), ("Monitor", "p8")):
        assert mark in by_id, f"the {name} tab was not found in the page"
        out[name] = by_id[mark]
    assert "Least privilege" in out["Trust"], "p5 is no longer the Trust tab"
    assert "One endpoint in front of every server" in out["Gateway"] or "gateway" in out["Gateway"].lower()
    assert "Monitoring re-checks" in out["Monitor"], "p8 is no longer the Monitor tab"
    return out


def _next_pages(d: dict) -> dict[str, str]:
    """/next shows one item at a time: every item, as "Not now" steps through them."""
    out, skipped = {}, []
    for it in panel.next_queue(d, set()):
        out[f"/next, item {len(skipped) + 1} ({it['kind']})"] = _read_by_a_person(
            panel.render_next(d, token="T", skip=",".join(skipped)))
        skipped.append(panel.next_token(it))
    out["/next, the end state"] = _read_by_a_person(
        panel.render_next(d, token="T", skip=",".join(skipped)))
    return out


def _surfaces() -> tuple[dict[str, str], str]:
    """Every surface, from the stores on disk: (name -> text a person reads, the panel's HTML)."""
    d = panel.collect()
    assert set(SERVERS) <= set(d.get("entries") or {}), "the fixture's servers were not discovered"
    html = panel.render(d, token="T")
    out = dict(_panes(html))
    out["panel, whole page"] = _read_by_a_person(html)
    out.update(_next_pages(d))
    out["status"] = status.collect_and_render()
    return out, html


# ------------------------------------------------------------------------------- the monitor

#: Every way a surface says whether the monitor is running. Read in this order: "cannot tell"
#: first, so "cannot tell whether the monitor is running" is not read as "running".
_MONITOR_SAYS = re.compile(
    r"cannot tell whether (?:the )?monitor(?:ing)? is running"
    r"|monitor(?:ing)?(?: daemon)?:?(?: is)? (?:not running|running|live|off)\b"
    r"|nothing is re-checking", re.I)


def _monitor_state_of(phrase: str) -> str:
    p = phrase.lower()
    if "cannot tell" in p:
        return "cannot tell"
    if "not running" in p or p.endswith("off") or "nothing is re-checking" in p:
        return "not running"
    return "running"


MONITOR_STATES = ("running", "not running", "cannot tell")


@pytest.mark.parametrize("truth", MONITOR_STATES)
def test_every_surface_gives_the_same_answer_about_the_monitor(machine, truth):
    """Running (a live run row), stopped with its old rows still in the store (the walk's
    machine), and a run registry nobody can read: every phrase on every surface agrees."""
    if PAID:
        _old_monitor_rows(machine)            # in all three states: the rows say nothing of NOW
    if truth == "running":
        _a_live_run("monitor")
    elif truth == "cannot tell":
        _an_unreadable_registry(machine)
    surfaces, _html = _surfaces()

    said: dict[str, list[str]] = {}
    for name, text in surfaces.items():
        said[name] = [m.group(0) for m in _MONITOR_SAYS.finditer(text)]
    wrong = {name: [p for p in phrases if _monitor_state_of(p) != truth]
             for name, phrases in said.items()}
    wrong = {k: v for k, v in wrong.items() if v}
    assert not wrong, f"the monitor is {truth!r}, and these say otherwise: {wrong}"

    # Silence is not agreement: the surfaces that state the fact must each state it.
    must_say = ["Today", "Trust", "/next, the end state"] + (["Monitor", "status"] if PAID else [])
    quiet = [name for name in must_say if not said[name]]
    assert not quiet, f"these say nothing about whether the monitor is running: {quiet}"
    assert not re.search(r"monitor live", surfaces["panel, whole page"], re.I), \
        '"live" is not one of the three answers'


@pytest.mark.skipif(not PAID, reason="the monitor's store ships with the paid package")
@pytest.mark.parametrize("fresh", (True, False))
def test_trust_counts_the_servers_the_running_monitor_is_rechecking(machine, fresh):
    """Trust tested `isinstance(servers, dict)` on a list, so a running monitor always read
    "0 server(s) re-checked on a schedule". The count is the Monitor tab's "watched live": rows
    checked just now count, rows last checked months ago do not."""
    import datetime
    now = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    _old_monitor_rows(machine, at=now) if fresh else _old_monitor_rows(machine)
    _a_live_run("monitor")
    surfaces, _html = _surfaces()
    m = re.search(r"monitor running · (\d+) server\(s\) re-checked on a schedule", surfaces["Trust"])
    assert m, surfaces["Trust"]
    tab = re.search(r"(\d+) server\(s\) watched live", surfaces["Monitor"])
    assert tab, surfaces["Monitor"][:600]
    assert int(m.group(1)) == int(tab.group(1)) == (len(SERVERS) if fresh else 0)


def test_the_next_screen_does_not_call_an_unreadable_registry_monitoring_off(machine):
    """The "nothing is re-checking your servers" item is a claim that the monitor is NOT running;
    with the registry unreadable nobody knows that."""
    _an_unreadable_registry(machine)
    d = panel.collect()
    assert d["monitor"].get("running") is None, \
        f"an unreadable run registry was read as an answer: {d['monitor'].get('running')!r}"
    assert not [it for it in panel.next_queue(d, set()) if it["kind"] == "unwatched"]


# ------------------------------------------------------------------------------- the gateway

RUNS = ("none", "http", "stdio", "unreadable")
LICENCES = ("ok", "grace", "ended", "lapsed", "unchecked")
#: The lapses (beta grace/ended, paid lapsed), how each is named, and the verb that ends it.
LAPSES = ("grace", "ended", "lapsed")
_LAPSE_SAID = {"grace": "trial has ended", "ended": "trial has ended",
               "lapsed": "licence has lapsed"}
_LAPSE_VERB = {"grace": "subscribe", "ended": "subscribe", "lapsed": "renew"}

#: Every way a surface says whether a gateway is running.
_GATEWAY_SAYS = re.compile(
    r"cannot tell whether a gateway is running"
    r"|no gateway (?:is )?running"
    r"|gateway (?:is )?(?:not running|running)\b", re.I)
#: The pre-8-Dec alarm: a claim that calls pass through a gateway unenforced. Since the founder's
#: 8 Dec 2026 decision (docs/design-licence-lapse-2026-12-08.md) a lapse keeps the gateway
#: enforcing, so this is false in EVERY state and no surface may say it.
_ALARM = re.compile(r"passing every call through|enforcing nothing|not enforcing"
                    r"|enforces? nothing|restore the gateway's enforcement", re.I)
#: What a live gateway on a lapsed licence does now (the 8 Dec 2026 lapse note).
_KEEPS_CHECKING = "The gateway keeps checking every call against what you approved."
#: A blanket claim that the agents have no protection at all.
_BLANKET = re.compile(r"\bunprotected\b|\b(?:not|no longer) protected\b", re.I)


def _gateway_run_state_of(phrase: str) -> str:
    p = phrase.lower()
    if "cannot tell" in p:
        return "unreadable"
    return "off" if ("not running" in p or p.startswith("no gateway")) else "live"


def _gateway_cases():
    for run in RUNS:
        for lic in LICENCES:
            for trail in (True, False):
                for hook in (True, False):
                    marks = [] if (PAID or lic == "ok") else [pytest.mark.skip(
                        reason="licence states need the paid package")]
                    yield pytest.param(run, lic, trail, hook, marks=marks,
                                       id=f"{run}-{lic}-{'trail' if trail else 'notrail'}-"
                                          f"{'hook' if hook else 'nohook'}")


@pytest.mark.parametrize("run,lic,trail,hook", list(_gateway_cases()))
def test_every_surface_gives_the_same_answer_about_the_gateway(machine, monkeypatch, run, lic,
                                                               trail, hook):
    _the_licence_is(monkeypatch, lic)
    # One hooked call on record, so the audit chip is green unless something is wrong.
    spool.record_decision(server="alpha", tool="read_note", decision="allow", adapter="cursor",
                          reason="ok")
    if hook:
        _the_guard_hook_is_on()
    if trail:
        _an_audit_trail(machine)
    if run == "http":
        _a_live_run("enforce", listen="http://127.0.0.1:9/mcp")
    elif run == "stdio":
        _a_live_run("enforce", transport="stdio")
    elif run == "unreadable":
        _an_unreadable_registry(machine)
    live = run in ("http", "stdio")
    lapsed = lic in LAPSES
    truth = "live" if live else "unreadable" if run == "unreadable" else "off"
    surfaces, html = _surfaces()
    tab, trust, stat = surfaces["Gateway"], surfaces["Trust"], surfaces["status"]
    where = f"gateway {run}, licence {lic}, trail {trail}, hook {hook}"

    # 1. Running or not: one answer, and the Gateway tab and Trust both give it.
    said = {name: [m.group(0) for m in _GATEWAY_SAYS.finditer(text)]
            for name, text in surfaces.items()}
    wrong = {name: [p for p in phrases if _gateway_run_state_of(p) != truth]
             for name, phrases in said.items()}
    wrong = {k: v for k, v in wrong.items() if v}
    assert not wrong, f"{where}: the gateway is {truth!r}, and these say otherwise: {wrong}"
    if PAID:
        assert said["Gateway"], f"{where}: the Gateway tab does not say whether one is running"
    assert said["Trust"], f"{where}: Trust does not say whether a gateway is running"

    # 2. No surface ever says calls pass through unenforced: since 8 Dec 2026 a lapse keeps the
    #    gateway enforcing (docs/design-licence-lapse-2026-12-08.md). A live gateway on a lapsed
    #    licence is said as a warning that it keeps checking calls, never as the red alarm.
    for name, text in surfaces.items():
        m = _ALARM.search(text)
        assert not m, (f"{where}: {name} says the gateway is not enforcing: "
                       f"{text[max(0, m.start() - 120):][:300]}")
    if live and lapsed:
        for name in ("Gateway", "status"):
            assert _KEEPS_CHECKING in surfaces[name], \
                f"{where}: a live gateway on a lapsed licence, and {name} does not say it keeps " \
                f"checking calls: {surfaces[name][:600]}"
            assert (f"No new servers can be added to it until you {_LAPSE_VERB[lic]}."
                    in surfaces[name]), f"{where}: {name} omits what the lapse stops"
        assert "allowlists enforced; your " + _LAPSE_SAID[lic] in trust, \
            f"{where}: Trust does not say the gateway enforces on a lapsed licence: {trust}"
    if not (live and lapsed):
        for name, text in surfaces.items():
            assert _KEEPS_CHECKING not in text, \
                f"{where}: {name} says a running gateway keeps checking calls on a lapsed licence"
    if live:
        assert "No gateway activity recorded" not in tab, f"{where}: {tab[:400]}"

    # 3. A lapsed licence is visible, in true words, whether or not a gateway runs.
    if lapsed:
        for name in ("Gateway", "status"):
            assert _LAPSE_SAID[lic] in surfaces[name], f"{where}: {name} hides the lapsed licence"
            assert ("the grant is still valid" in surfaces[name]) == (lic == "grace"), \
                f"{where}: {name} confuses grace with ended"
        if run != "unreadable":
            verb = _LAPSE_VERB[lic].capitalize()
            assert (f"{verb} at https://mcp.gawk.dev/{verb.lower()} to use the paid features again."
                    in stat), f"{where}: status omits the {verb} link: {stat[:600]}"
            assert (f'<a href="https://mcp.gawk.dev/{verb.lower()}">{verb}</a> to use the paid '
                    "features again.</div>") in html, f"{where}: the Gateway pane omits the {verb} link"
    if lic == "unchecked":
        assert "could not check the licence" in tab.lower(), f"{where}: {tab[:400]}"
        if live:
            assert "could not check the licence" in stat.lower(), f"{where}: status is silent"
            assert "could not check the licence" in trust.lower(), f"{where}: {trust}"

    # 4. Enforcement is claimed only for a live gateway whose licence is good or lapsed (a lapse
    #    keeps it enforcing, 8 Dec 2026); never for one off, unread, or on an unchecked licence.
    for name, text in surfaces.items():
        assert ("allowlists enforced" in text) <= (live and (lic == "ok" or lapsed)), \
            f"{where}: {name} claims allowlists are enforced"
    if live and (lic == "ok" or lapsed):
        assert "allowlists enforced" in trust, f"{where}: {trust}"

    # 5. Nobody is told they have no protection at all: the hook is not the gateway.
    for name, text in surfaces.items():
        m = _BLANKET.search(text)
        assert not m, f"{where}: {name} makes a blanket claim: {text[max(0, m.start() - 160):][:320]}"
    if lapsed and run != "unreadable":
        for name in ("Gateway", "status"):
            says_hook = "guard hook still checks calls" in surfaces[name]
            assert says_hook == hook, \
                f"{where}: {name} {'omits' if hook else 'claims'} the guard hook's checking"

    # 6. The audit chip: an absent trail is not a pass, and is no fault when no gateway runs.
    assert "trail absent" not in surfaces["panel, whole page"], f"{where}: 'trail absent' is back"
    chip = re.search(r'<span class="chip (\w+)"><i></i>([^<]*call\(s\) recorded[^<]*)</span>', html)
    assert chip, f"{where}: the audit row was not found"
    chip_class, chip_text = chip.group(1), chip.group(2)
    assert "gateway" in chip_text and "trail" in chip_text, chip_text
    assert chip_class == ("warn" if live and not trail else "ok"), \
        f"{where}: the audit chip is {chip_class}: {chip_text}"
    if live and not trail:
        assert "no audit trail" in chip_text.lower(), chip_text
    if not live and not trail and run != "unreadable":
        assert "no gateway running" in chip_text.lower(), chip_text


def test_an_unreadable_registry_is_not_read_as_no_gateway(machine):
    """`list_runs` hands back [] for a registry it cannot read; the gateway's own liveness read
    took that for "not running" and never recorded the error."""
    _an_unreadable_registry(machine)
    gw = panel.collect()["gateway"]
    assert gw.get("runs_error"), f"an unreadable run registry left no error: {gw}"
    assert not gw.get("live")
