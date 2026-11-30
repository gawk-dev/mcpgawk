"""No panel page, JSON route, export or `status` output prints a secret-shaped part of a target.

Ledger X6 (0.1.95 walk). A server's detail page printed, under "Also known as", a vendor MCP URL
whose PATH carried a 32-hex segment; `/api/state` carried the same value. The store keeps the path
on purpose (`history.adhoc_target`: masking it would re-key servers and could merge two), so the
value is whole in every alias, in the KEY of a server that asserts no name, in the fleet's
recorded targets and in an `mcp-remote <url>` argument. Each surface that shows one is read here,
from a machine whose store and agent config carry SYNTHETIC values, one distinct value per
carrier, so a leak names the carrier it came through.

The page is read, never a helper: the masker (`redact.redact_url_for_display`) was already
correct and the detail page simply did not call it.

Identifiers still have to work once they are masked: a row's link, a form's hidden key and the
`approve` command `status` prints all carry the shown form, and each resolves back to exactly one
stored server, or to none when two servers differ only by the masked part.
"""
from __future__ import annotations

import html as _html
import json
import re
from urllib.parse import parse_qs, urlsplit

import pytest

from mcpgawk import panel, status


def _hex(prefix: str) -> str:
    """A made-up 32-hex path segment; the prefix tells the carriers apart."""
    return prefix + "456789abcdef0123456789abcdef"


#: carrier -> the planted value. None of these exists anywhere but this file.
PLANTED = {
    "an alias URL": _hex("0123"),
    "a store key": _hex("aaaa"),
    "a config URL path": _hex("bbbb"),
    "an mcp-remote argument": _hex("cccc"),
    "a command-line alias": _hex("dddd"),
    "the key of a held server": _hex("eeee"),
    "the key of a changed server": _hex("ffff"),
    "a fleet target": _hex("1111"),
    "a config URL that appeared": _hex("4444"),
    "a query-string token": "SYNTHqueryTOKEN5521",
    "a bearer value in argv": "SYNTHbearerVALUE5522abcdefgh",
}
P = PLANTED

KEY_URL = f"https://mcp.key.example.com/{P['a store key']}/mcp"
HELD_URL = f"https://mcp.held.example.com/{P['the key of a held server']}/mcp"
DRIFT_URL = f"https://mcp.drift.example.com/{P['the key of a changed server']}/mcp"
ALIAS_URL = f"https://mcp.alias.example.com/{P['an alias URL']}/sse"
CMD_ALIAS = f"npx -y mcp-remote https://mcp.cmd.example.com/{P['a command-line alias']}/sse"


def _snap(tools=("search",), at="2026-08-01T00:00:00Z") -> dict:
    return {"pin": f"p{len(tools)}", "tools": {t: "h" for t in tools},
            "items": {f"tool.{t}": "h" for t in tools}, "measured_at": at, "transport": "http"}


def _store() -> dict:
    one, two = _snap(), _snap(("search", "extra"), "2026-08-02T00:00:00Z")
    return {
        "servers": {
            # the ledger's case: a configured server that was also reached by its URL
            "mcp:vendor": {"approved": one, "history": [one], "aliases": ["vendor", ALIAS_URL]},
            # a server that asserts no name and answers to no alias, at its baseline: the KEY is
            # the only place its path is recorded, and no queue names it
            KEY_URL: {"approved": one, "history": [one], "aliases": []},
            # scanned ad hoc over stdio: the command line is the alias
            "mcp:stdio-one": {"approved": one, "history": [one], "aliases": [CMD_ALIAS]},
            # appeared after the fleet approval, kept and never approved
            HELD_URL: {"awaiting_approval": "appeared", "appeared_at": "2026-08-02T00:00:00Z",
                       "history": [one], "aliases": [HELD_URL]},
            # changed since its baseline: the decision queue and /next name it
            # (no alias: its KEY is the only place its path is recorded)
            DRIFT_URL: {"approved": one, "history": [one, two], "aliases": []},
        },
        "fleet": {"approved_at": "2026-08-01T00:00:00Z", "entries": {
            "cursor/vendor": {"kind": "http", "sha256": "x",
                              "url": f"https://mcp.fleet.example.com/{P['a fleet target']}/sse"}}},
    }


@pytest.fixture
def machine(tmp_path, monkeypatch):
    """A temp HOME with one agent config and a trust store, both carrying the planted values."""
    home = tmp_path / "home"
    (home / ".cursor").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    monkeypatch.setenv("GAWK_BEHAVIOUR_PROFILE", str(tmp_path / "behaviour.json"))
    monkeypatch.setenv("MCPGAWK_SPOOL", str(tmp_path / "spool.jsonl"))
    monkeypatch.setenv("MCPGAWK_RUNS", str(tmp_path / "runs.db"))
    monkeypatch.setenv("MCPGAWK_NO_UPDATE_CHECK", "1")
    monkeypatch.chdir(home)
    (home / ".cursor" / "mcp.json").write_text(json.dumps({"mcpServers": {
        "vendor": {"url": f"https://mcp.cfg.example.com/{P['a config URL path']}/sse"
                          f"?token={P['a query-string token']}"},
        "bridge": {"command": "npx", "args": [
            "-y", "mcp-remote", f"https://mcp.arg.example.com/{P['an mcp-remote argument']}/sse",
            "--header", f"Authorization: Bearer {P['a bearer value in argv']}"]},
        "newcomer": {"url": f"https://mcp.new.example.com/{P['a config URL that appeared']}/mcp"},
    }}), encoding="utf-8")
    (tmp_path / "history.json").write_text(json.dumps(_store()), encoding="utf-8")
    d = panel.collect()
    assert set(d.get("entries") or {}) == {"vendor", "bridge", "newcomer"}, "the config was read"
    assert len((d.get("store") or {}).get("servers") or {}) == 5, "the store was read"
    assert DRIFT_URL in (d.get("pending") or []), "the changed server is waiting on a decision"
    assert HELD_URL in (d.get("appeared") or {}), "the held server counts as appeared"
    return d


def _leaks(body: str) -> list[str]:
    """Carriers whose value, or the first half of it (a cell cut short by a slice still prints
    half a secret), is in `body`."""
    return [carrier for carrier, value in PLANTED.items() if value[:16] in body]


def _assert_clean(body: str, where: str, *names: str) -> None:
    assert not _leaks(body), f"{where} printed the planted value of: {_leaks(body)}"
    missing = [n for n in names if n not in body]
    assert not missing, f"{where} no longer names {missing}: a mask must not hide the server"


TABS = [t for t, _ in panel._TAB_LABELS]


# --- the pages ----------------------------------------------------------------------------------

@pytest.mark.parametrize("token", ["T", ""])
def test_the_detail_page_names_an_alias_by_host_not_by_its_path_secret(machine, token):
    page = panel.render(machine, token=token, sel="vendor", tab="n0")
    assert "Also known as" in page, "the detail drawer is open"
    _assert_clean(page, "the detail page", "vendor", "mcp.alias.example.com")


@pytest.mark.parametrize("token", ["T", ""])
@pytest.mark.parametrize("tab", TABS)
def test_no_tab_prints_a_planted_value(machine, tab, token):
    _assert_clean(panel.render(machine, token=token, tab=tab), f"tab {tab}")


def test_the_servers_table_still_names_every_server(machine):
    page = panel.render(machine, token="T", tab="n0")
    _assert_clean(page, "the Servers table", "vendor", "bridge", "newcomer",
                  "mcp.key.example.com", "mcp.cmd.example.com", "mcp.held.example.com",
                  "mcp.drift.example.com")


@pytest.mark.parametrize("token", ["T", ""])
def test_next_names_the_changed_server_by_host(machine, token):
    page = panel.render_next(machine, token=token)
    _assert_clean(page, "/next", "mcp.drift.example.com")


def test_every_step_of_next_is_clean_and_a_set_aside_item_stays_aside(machine):
    """Walk the queue by its own "set aside" link: every item gets its turn at position 1, and an
    item whose key is masked in that link does not come back."""
    skip, headings = "", []
    for _ in range(20):
        page = panel.render_next(machine, token="T", skip=skip)
        _assert_clean(page, f"/next after {len(headings)} set aside")
        m = re.search(r'href="/next\?[^"]*skip=([^"&]+)', page)
        if not m:
            break
        nxt = parse_qs("skip=" + _html.unescape(m.group(1)))["skip"][0]
        if nxt == skip:
            break
        headings.append(re.search(r"<h1>(.*?)</h1>", page, re.S).group(1))
        skip = nxt
    assert "mcp.drift.example.com" in headings[0], "the changed server is the first decision"
    for host in ("mcp.drift.example.com", "mcp.held.example.com"):
        turns = [h for h in headings if host in h]
        assert len(turns) == 1, f"{host} was set aside and came back: {headings}"


# --- the JSON routes and the exports -------------------------------------------------------------

def test_api_state_carries_no_planted_value_and_drops_no_server(machine):
    api = panel.api_state(machine)
    body = json.dumps(api, sort_keys=True)
    _assert_clean(body, "/api/state", "mcp.alias.example.com", "mcp.key.example.com",
                  "mcp.cmd.example.com", "mcp.held.example.com", "mcp.drift.example.com",
                  "mcp.arg.example.com", "mcp.cfg.example.com", "mcp.new.example.com")
    assert len(api["store"]["servers"]) == 5, "one row per stored server, masked or not"
    assert "mcp-remote" in body and "vendor" in body, "package and config names survive"


def test_api_state_keeps_two_servers_whose_keys_differ_only_by_the_masked_part(machine):
    d = dict(machine)
    store = json.loads(json.dumps(d["store"]))
    twin = KEY_URL.replace(P["a store key"], _hex("9999"))
    store["servers"][twin] = store["servers"][KEY_URL]
    d["store"] = store
    api = panel.api_state(d)
    assert len(api["store"]["servers"]) == 6, "a masked key collision must not drop a server"
    assert _hex("9999") not in json.dumps(api)


def test_status_json_carries_no_planted_value(machine):
    out = status.to_json(status.collect(), panel_data=machine)
    assert not out["errors"].get("servers"), out["errors"]
    _assert_clean(json.dumps(out, sort_keys=True), "status --json", "vendor",
                  "mcp.alias.example.com", "mcp.drift.example.com")
    by_name = {r["name"]: r for r in out["servers"]}
    assert by_name["vendor"]["approved"], "the per-key join still finds the approval"


def test_status_text_carries_no_planted_value(machine):
    text = status.collect_and_render()
    _assert_clean(text, "mcpgawk status", "mcp.drift.example.com", "mcp.held.example.com",
                  "mcp.cfg.example.com", "mcp.arg.example.com", "mcp.new.example.com")


def test_the_servers_export_carries_no_planted_value(machine):
    body = panel.export_servers_csv().decode("utf-8")
    _assert_clean(body, "servers.csv", "vendor", "mcp.key.example.com", "mcp.cmd.example.com",
                  "mcp.held.example.com", "mcp.drift.example.com")


# --- a masked identifier still reaches its server ------------------------------------------------

def _row_link(page: str, host: str) -> str:
    """The `sel` value of the Servers row that names `host`."""
    for href in re.findall(r'<a class="who" href="([^"]+)"', page):
        sel = (parse_qs(urlsplit(_html.unescape(href)).query).get("sel") or [""])[0]
        if host in sel:
            return sel
    raise AssertionError(f"no Servers row links to {host}")


@pytest.mark.parametrize("host", [
    "mcp.key.example.com",      # named by its key alone
    "mcp.held.example.com",     # its key is also its alias
    "mcp.drift.example.com",    # waiting on a decision
    "mcp.cmd.example.com",      # named by a whole command line
])
def test_a_masked_row_link_opens_that_servers_detail(machine, host):
    sel = _row_link(panel.render(machine, token="T", tab="n0"), host)
    assert not _leaks(sel), "the link itself carries the shown form"
    opened = panel.render(machine, token="T", sel=sel, tab="n0")
    closed = panel.render(machine, token="T", tab="n0")
    assert "Also known as" in opened and "Also known as" not in closed
    _assert_clean(opened, "the detail page reached by a masked link", host)


def test_a_masked_link_shared_by_two_servers_opens_neither(machine):
    d = dict(machine)
    store = json.loads(json.dumps(d["store"]))
    twin = KEY_URL.replace(P["a store key"], _hex("9999"))
    store["servers"][twin] = dict(store["servers"][KEY_URL], aliases=[twin])
    d["store"] = store
    sel = panel.shown(KEY_URL)
    assert "Also known as" not in panel.render(d, token="T", sel=sel, tab="n0"), \
        "an ambiguous masked name must not open a guessed server"


def test_a_masked_form_key_resolves_to_the_stored_key(machine):
    page = panel.render_next(machine, token="T")
    keys = [_html.unescape(k) for k in re.findall(r'name="key" value="([^"]*)"', page)]
    masked = next(k for k in keys if "mcp.drift.example.com" in k)
    assert P["the key of a changed server"] not in masked
    assert panel.stored_key(masked) == DRIFT_URL, "what the POST handler hands every action"
    assert panel.stored_key("vendor") == "vendor"
    assert panel.resolve_shown(masked, panel.known_idents(machine)) == DRIFT_URL
    assert panel.resolve_shown("vendor", panel.known_idents(machine)) == "vendor"
    assert panel.resolve_shown("no-such-server", panel.known_idents(machine)) == "no-such-server"


def test_the_approve_command_status_prints_reaches_the_server(machine):
    """`status` prints `mcpgawk approve <key>`; with the key masked, the command must still
    resolve — a printed command that cannot run is a dead end."""
    from mcpgawk import cli, history
    text = status.collect_and_render()
    m = re.search(r"mcpgawk approve (\S*mcp\.drift\.example\.com\S*)", text)
    assert m, "status names the approve command for the changed server"
    import shlex
    line = next(ln for ln in text.splitlines() if "mcp.drift.example.com" in ln
                and "mcpgawk approve" in ln)
    assert "'" in m.group(1), "a `***` left unquoted is a glob: zsh refuses the line"
    typed = shlex.split(line)[-1]
    assert typed == panel.shown(DRIFT_URL), "what a shell hands mcpgawk is the shown key"
    assert P["the key of a changed server"] not in typed
    assert cli._typed_server(history.load(), typed) == DRIFT_URL
    assert cli._typed_server(history.load(), "vendor") == "vendor"


def test_a_posted_masked_key_reaches_the_approve_action_as_the_stored_key(machine, monkeypatch):
    """Through the served panel: the form's masked key, POSTed with the token and the approval
    code, is the STORED key by the time the action runs."""
    import http.client
    import socket
    import threading
    import time
    from urllib.parse import urlencode

    from mcpgawk import baseline

    got: list[str] = []
    monkeypatch.setattr(baseline, "approval_blocked_reason", lambda *_a, **_k: None)
    monkeypatch.setattr(panel, "_approve_from_panel",
                        lambda key, expect_pin=None: got.append(key) or ("approved", "ok"))
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    seen: list[str] = []
    threading.Thread(target=lambda: panel.serve(port=port, open_browser=False, log=seen.append),
                     daemon=True).start()
    token = code = ""
    for _ in range(100):
        time.sleep(0.05)
        text = "\n".join(seen)
        t = re.search(r"http://127\.0\.0\.1:\d+/\?t=(\S+)", text)
        c = re.search(r"approval code — ([A-Z0-9]{4}-[A-Z0-9]{4})", text)
        if t and c:
            token, code = t.group(1), c.group(1)
            break
    assert token and code, f"the panel did not start: {seen!r}"

    masked = panel.shown(DRIFT_URL)
    assert masked != DRIFT_URL
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request("POST", "/", body=urlencode({"token": token, "act": "unlock", "then": "approve",
                                              "key": masked, "pin": "p2", "code": code}),
                 headers={"Content-Type": "application/x-www-form-urlencoded",
                          "Host": f"127.0.0.1:{port}"})
    conn.getresponse().read()
    assert got == [DRIFT_URL], f"the approve action was handed {got!r}"


def test_approve_with_the_shown_key_moves_that_servers_baseline(machine, capsys):
    """The command as `status` prints it, run: the stored server's baseline moves."""
    from mcpgawk import cli, history
    assert sorted(history.approved(history.load(), DRIFT_URL)["tools"]) == ["search"]
    rc = cli.main(["approve", panel.shown(DRIFT_URL)])
    out = capsys.readouterr()
    assert rc == 0, out.out + out.err
    assert sorted(history.approved(history.load(), DRIFT_URL)["tools"]) == ["extra", "search"]


def test_the_live_banner_stream_carries_no_planted_value(machine, monkeypatch):
    """`/events` sends the action banner, built outside `render`: its text is masked as it is
    stored (`_ActionState._mask`), by the same display masker."""
    for field in ("label", "message", "notice"):
        monkeypatch.setitem(panel._ACTION, field, "")
    panel._ACTION.update(label=f"approve {DRIFT_URL}", message=f"approved {DRIFT_URL} ({ALIAS_URL})")
    banner = panel._action_banner(dict(panel._ACTION), "T")
    _assert_clean(banner, "the /events banner", "mcp.drift.example.com")


# --- W19 (0.1.95 walk): a vendor's client id in a query string ---------------------------------
#: A made-up client id and key; neither exists anywhere but this file.
CLIENT_ID = "SYNTHclient7731idQ"
API_KEY = "SYNTHapikey5523value"
ALERT_URL = (f"https://api.brandish.example.test/v2/search?clientId={CLIENT_ID}"
             f"&apiKey={API_KEY}")


def _monitor_with_an_alert() -> dict:
    """The Monitor tab's input, as `monitor_status` builds it, with the walk's alert: a probe
    error that quotes the vendor URL it called."""
    detail = f"scan failed: Client error '401 Unauthorized' for url '{ALERT_URL}'"
    return {"installed": True, "db_present": True, "running": True,
            "since": "2026-09-17T05:55:11+00:00",
            "servers": [{"server_id": "brandish", "has_baseline": True, "open_alerts": 1,
                         "last_check": "2026-09-17T05:55:11+00:00", "last_ok": False,
                         "checks": 3, "ok_checks": 1, "retired": None}],
            "alerts": [{"server": "brandish", "kind": "scan_failed", "detail": detail,
                        "raised_at": "2026-09-17T05:55:11+00:00", "state": "delivered",
                        "open": True}]}


def test_a_monitor_alert_never_prints_a_vendor_client_id(machine, monkeypatch):
    # The Monitor tab lists alerts only through the paid engine's classifier; a free build says it
    # cannot classify them and lists none.
    pytest.importorskip("gawk_platform.monitor.status")
    mon = _monitor_with_an_alert()
    page = panel.render({**machine, "monitor": mon}, token="T", tab="n8")
    assert "api.brandish.example.test" in page, "the alert row is on the Monitor tab"
    assert CLIENT_ID[:8] not in page and API_KEY[:8] not in page, "a secret-shaped value is shown"
    assert "clientId=***" in page and "apiKey=***" in page, "the parameter names stay"
    # The Session log reads the same alerts through `monitor_status`.
    monkeypatch.setattr(panel, "monitor_status", lambda *a, **k: mon)
    log = panel._session_log_html(panel.session_log_lines())
    assert CLIENT_ID[:8] not in log and API_KEY[:8] not in log


def test_a_configured_url_with_a_client_id_is_masked_in_every_link(machine, tmp_path):
    """A server configured by a URL whose query carries a client id: the id is in the stored
    alias and in the row's own `sel=` link, and is shown in neither."""
    cfg = json.loads((tmp_path / "home" / ".cursor" / "mcp.json").read_text(encoding="utf-8"))
    cfg["mcpServers"]["brandish"] = {"url": ALERT_URL}
    (tmp_path / "home" / ".cursor" / "mcp.json").write_text(json.dumps(cfg), encoding="utf-8")
    d = panel.collect()
    for page in (panel.render(d, token="T", tab="n0"), panel.render(d, token="T", sel="brandish"),
                 json.dumps(panel.api_state(d))):
        assert CLIENT_ID[:8] not in page and API_KEY[:8] not in page


@pytest.mark.parametrize("query", ["page=2", "w=400", "v=1.2.3", "date=2026-11-29", "q=hello",
                                   "sort=created_at", "lang=en-GB", "valid=yes", "paid=1"])
def test_an_ordinary_query_value_is_left_as_written(query):
    from mcpgawk.redact import redact_url_for_display
    url = f"https://docs.example.test/list?{query}"
    assert redact_url_for_display(url) == url
