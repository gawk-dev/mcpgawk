"""The display masker leaves a clean URL with masked values, whatever an earlier mask left in it
(re-walk N8, 30 Nov 2026).

A Monitor alert rendered `clientId=***&%5BREDACTED=]`. The alert text had been through `redact`,
which put `[REDACTED]` where `apiKey=<key>` was. The free-text masker then cut the URL at the
placeholder's `]` and rebuilt the whole query with `urlencode`, twice (`redact_url`, then the id
mask), so the placeholder came back percent-encoded with an `=` before the `]`. Not a leak; a
garbled URL a person cannot read or match to the server.

Display only: `redact_url` keeps its encoding (it builds history keys) and the lookup key's frozen
derivation (released_masking.py) is untouched; tests/test_a_lookup_key_never_moves_with_the_
display_masker.py and the differential gate hold both.
"""
from __future__ import annotations

import pytest

from mcpgawk import panel, redact

#: The walk's shape: a vendor URL with a client id, its key already masked by `redact`.
ALERT = ("scan failed: https://api.brand.example.test/v2/search?clientId=1a2b3c4d5e6f7a8b9c0d"
         "&[REDACTED] answered 401")
CLEAN = "scan failed: https://api.brand.example.test/v2/search?clientId=***&[REDACTED] answered 401"


def test_a_placeholder_in_a_url_stays_one_token_and_the_id_is_masked():
    assert redact.redact_urls_in_text(ALERT) == CLEAN
    assert redact.redact_urls_in_text(CLEAN) == CLEAN, "the masker is idempotent"


@pytest.mark.parametrize("url,want", [
    # a key and a placeholder in one query: neither the placeholder nor the rest is re-encoded
    ("https://h.example.test/p?apiKey=abc&q=a%20b&[REDACTED]",
     "https://h.example.test/p?apiKey=***&q=a%20b&[REDACTED]"),
    ("https://u:pw@h.example.test/p?client_id=xyz&page=2",
     "https://u:***@h.example.test/p?client_id=***&page=2"),
    ("https://h.example.test/p?page=2&sort=name", "https://h.example.test/p?page=2&sort=name"),
])
def test_only_a_masked_value_is_rewritten(url, want):
    assert redact.redact_url_for_display(url) == want


def test_redact_url_keeps_the_encoding_a_history_key_was_built_with():
    """The key path is not the display path: `redact_url` still re-encodes as it always did."""
    assert redact.redact_url("https://h.example.test/p?apiKey=abc&q=a%20b") == \
        "https://h.example.test/p?apiKey=***&q=a+b"


def test_the_monitor_alert_renders_the_clean_url(monkeypatch):
    pytest.importorskip("gawk_platform.monitor.status")          # the paid classifier lists alerts
    from test_walk_pages_b_say_one_thing import UTC_STAMP, _mon, _quiet_monitor
    _quiet_monitor(monkeypatch)
    alert = {"server": "brandish", "kind": "scan_failed", "detail": ALERT, "raised_at": UTC_STAMP,
             "state": "delivered", "open": True}
    d = {"entries": {}, "store": {"servers": {}}, "pending": [], "activity": {}, "monitor": _mon([alert])}
    page = panel.render(d, token="T", tab="n8")
    assert "%5BREDACTED" not in page and "REDACTED=]" not in page
    assert panel._esc("clientId=***&[REDACTED]") in page
