"""The re-walk's plain mismatches, each read on the page a person reads (re-walk N7, N10, N11 and
the badly-reading words, 30 Nov 2026).

  N7   /next read "Next: monitor monitoring is off ›", and "Nothing needs you." over items the
       person had put off with "Not now"; the skip was counted as "set aside", the sign-in
       state's word.
  N10  `mcpgawk status` named an agent's claude.ai connectors; the Agents tab did not.
  N11  one claude.ai connector was "account-hosted" on Servers and "a built-in bridge or an
       extension" on /next.
  ...  "(this machine is locked and its approval is not signed.)" began in lower case after a
       full stop.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from mcpgawk import panel, status

from test_every_surface_says_the_same_hold_state import _text


def _queue(monkeypatch, items: list[dict]) -> None:
    monkeypatch.setattr(panel, "next_queue", lambda d, skip=frozenset(): [
        i for i in items if panel.next_token(i) not in skip])


def _d() -> dict:
    return {"store": {"servers": {}}, "entries": {}, "monitor": {"running": False},
            "verify_at": ""}


FRESH = {"kind": "unmeasured", "key": "fresh", "name": "fresh", "clients": [], "transport": "local"}
MONITOR = {"kind": "unwatched", "key": "monitor", "name": "monitor", "approved": 1, "alerts": 0,
           "last_check": ""}


def test_n7_the_next_link_names_the_monitor_item_once(monkeypatch):
    _queue(monkeypatch, [FRESH, MONITOR])
    text = " ".join(_text(panel.render_next(_d(), token="T")))
    assert "Next: monitoring is off ›" in text and "monitor monitoring" not in text, text[:800]


def test_n7_items_put_off_still_need_you_and_are_not_called_set_aside(monkeypatch):
    _queue(monkeypatch, [FRESH, MONITOR])
    skip = ",".join(panel.next_token(i) for i in (FRESH, MONITOR))
    text = " ".join(_text(panel.render_next(_d(), token="T", skip=skip)))
    assert "Nothing needs you" not in text and "nothing needs you" not in text, text[:800]
    assert "2 items put off with “Not now” still need you." in text, text[:800]
    assert "set aside" not in text, text[:800]


def test_n10_the_agents_tab_names_an_agents_connectors_as_status_does():
    d = {"entries": {"notes": {"command": "x", "_clients": ["claude-code"]}},
         "store": {"servers": {}}, "pending": [], "activity": {}, "recent_calls": [],
         "adapters": {"claude-code": True}, "hooks": {"claude-code": True},
         "connectors": {"claude-code": 3}, "runtime": {"mode": "personal"}}
    rows = {r[0]: r for r in panel._agent_rows(d)}
    want = status.connector_words(3)
    assert want and want in rows["claude-code"][4], rows["claude-code"]
    assert want in " ".join(_text(panel.render(d, token="T")))


def test_n11_a_claude_ai_connector_is_account_hosted_on_next_as_on_servers(monkeypatch):
    now = datetime.now(timezone.utc)
    calls = [{"server": "claude_ai_Gmail", "tool": "search", "adapter": "claude-code",
              "decision": "defer", "ts": (now - timedelta(hours=i)).isoformat()}
             for i in range(panel.OBSERVED_MIN_CALLS + 2)]
    d = {**_d(), "fleet_calls": calls,
         "unscannable": [{"name": "claude.ai Gmail", "kind": "account-hosted",
                          "why": "runs in your Anthropic account — no local endpoint to scan"}]}
    items = [it for it in panel.observed_only(d) if it["name"] == "claude_ai_Gmail"]
    assert items and items[0]["account_hosted"], items
    item = {**items[0], "kind": "observed", "outcomes": {"calls": items[0]["calls"]}}
    _queue(monkeypatch, [item])
    text = " ".join(_text(panel.render_next(d, token="T")))
    assert "account-hosted" in text, text[:900]
    assert "a built-in bridge or an extension" not in text, text[:900]


def test_a_clause_after_a_full_stop_starts_with_a_capital():
    assert panel._sentence_case("this machine is locked") == "This machine is locked"
    assert panel._sentence_case("") == ""
    # a tool's name is never re-spelled
    assert panel._sentence_case("send_note: description changed") == "send_note: description changed"


def test_the_hook_qualifier_is_said_once_per_list_not_on_every_row(changed_server):
    """"Only an agent with the guard hook installed is checked." ran as a fragment on every row
    of Today and Decisions; it is said once on each, and never on a row."""
    from mcpgawk import history, hold
    from test_panel_next import _UNREAD, _machine_d
    from test_every_surface_says_the_same_hold_state import _pane
    changed_server.add("seven", "every-description")
    d = _machine_d(changed_server, "every-description", hook_health=_UNREAD, dash=True)
    d["entries"]["seven"] = {"command": "npx", "args": ["-y", "seven@1"]}
    d["pending"] = history.pending(changed_server.load())
    assert len(d["pending"]) == 2, d["pending"]
    page = panel.render(d, token="T")
    for pane in ("p9", "p3"):
        text = " ".join(_text(_pane(page, pane)))
        assert text.count(hold.SOME_HOOKED_WORDS) == 1, (pane, text.count(hold.SOME_HOOKED_WORDS),
                                                          text[:1200])


def test_n7_a_stale_not_now_token_is_not_counted_as_something_that_needs_you(monkeypatch):
    _queue(monkeypatch, [FRESH])
    skip = ",".join([panel.next_token(FRESH), "unmeasured:gone-since"])
    text = " ".join(_text(panel.render_next(_d(), token="T", skip=skip)))
    assert "1 item put off with “Not now” still needs you." in text, text[:800]
