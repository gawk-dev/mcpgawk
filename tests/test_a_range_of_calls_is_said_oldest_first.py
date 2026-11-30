"""A range of calls is said from its OLDEST date, never "since" the newest (re-walk N5, 30 Nov
2026).

/next read "54 call(s) to 8 tool(s) since 2026-11-17" for calls made from 6 Oct to 17 Nov: the
observation kept only the newest stamp, and "since" printed it.
"""
from __future__ import annotations

from mcpgawk import panel

from test_every_surface_says_the_same_hold_state import _text

OLDEST, NEWEST = "2026-10-06T09:00:00Z", "2026-11-17T09:00:00Z"


def _rows() -> list[dict]:
    stamps = [OLDEST, "2026-10-20T09:00:00Z", "2026-11-02T09:00:00Z", NEWEST]
    return [{"server": "zoho", "tool": f"t{i % 8}", "adapter": "claude-code",
             "ts": stamps[i % len(stamps)], "decision": "allow"} for i in range(54)]


def test_the_sign_in_item_states_the_range_its_calls_span(monkeypatch):
    monkeypatch.setattr(panel, "signin_asks", lambda entries: ["zoho"])
    d = {"store": {"servers": {}}, "monitor": {}, "verify_at": "", "findings": [],
         "fleet_calls": _rows(), "entries": {"zoho": {"url": "https://mcp.example.test/mcp"}}}
    text = " ".join(_text(panel.render_next(d, token="T")))
    a, b = panel._local_stamp(OLDEST)[:10], panel._local_stamp(NEWEST)[:10]
    assert f"54 calls to 8 tools, {a} → {b}." in text, text[:1500]
    assert "since" not in text.split("Observed through", 1)[1].split(".", 1)[0], text[:1500]
