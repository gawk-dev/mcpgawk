"""What the panel said wrong on a real Windows 10 laptop (docs/windows-check-2026-11-21.md, W27,
W28, W30, W31). Each test renders the words a Windows (or Linux) person reads.

Public-safe: imports only mcpgawk.
"""
from __future__ import annotations

import re
from pathlib import PurePosixPath, PureWindowsPath

from mcpgawk import panel


# --- W27: the Claude Desktop snippet names this platform's config file -------------------------

def test_claude_desktop_snippet_names_the_windows_path():
    card = panel._connect_card(platform="win32")
    assert r"%APPDATA%\Claude\claude_desktop_config.json" in card
    assert "Library/Application Support" not in card


def test_claude_desktop_snippet_names_the_linux_path():
    card = panel._connect_card(platform="linux")
    assert "~/.config/Claude/claude_desktop_config.json" in card
    assert "Library/Application Support" not in card


def test_claude_desktop_snippet_keeps_the_mac_path():
    card = panel._connect_card(platform="darwin")
    assert "~/Library/Application Support/Claude/claude_desktop_config.json" in card


def test_the_snippet_paths_are_the_ones_discovery_reads():
    """One path per platform, owned by discover._locations: the card may not invent its own."""
    from mcpgawk.discover import _locations
    for plat in ("darwin", "linux", "win32"):
        rel = next(p for c, p, _s in _locations(plat) if c == "claude-desktop")
        shown = panel._claude_desktop_config_path(plat)
        tail = rel.split("Claude/", 1)[1]
        assert shown.replace("\\", "/").endswith("Claude/" + tail), (plat, shown, rel)


# --- W28: every path in "where everything lives" uses one separator ----------------------------

def test_native_path_never_mixes_separators():
    assert panel._native_path(r"C:\Users\someone/.mcpgawk/history.json", PureWindowsPath) == \
        r"C:\Users\someone\.mcpgawk\history.json"
    assert panel._native_path("/home/t/.mcpgawk/history.json", PurePosixPath) == \
        "/home/t/.mcpgawk/history.json"


def _trust_paths(html: str) -> list[str]:
    body = html[html.index("where everything lives"):]
    body = body[:body.index("</table>")]
    return re.findall(r'<td class="dim">([^<]*)</td>', body)


def test_the_trust_table_reads_windows_paths_with_backslashes(monkeypatch, tmp_path):
    from mcpgawk import history
    monkeypatch.setattr(history, "default_path", lambda: r"C:\Users\someone/.mcpgawk/history.json")
    monkeypatch.setattr(panel, "_PATH_TYPE", PureWindowsPath)
    monkeypatch.setenv("MCPGAWK_SPOOL", str(tmp_path / "calls.jsonl"))
    # The run log too: without it the log sits beside the fake Windows history path, which on
    # POSIX is a folder named "C:\\Users\\someone" inside whatever folder the suite runs from
    # (the public repo's root, found by its release preflight on 2026-11-27).
    monkeypatch.setenv("MCPGAWK_RUNS", str(tmp_path / "runs.db"))
    d = {"entries": {}, "store": {"servers": {}}, "pending": [], "activity": {},
         "recent_calls": [], "findings": [], "unscannable": [], "monitor": {}, "verify_at": ""}
    paths = _trust_paths(panel.render(d, token="t"))
    assert r"C:\Users\someone\.mcpgawk\history.json" in paths, paths
    assert paths and not any("/" in p for p in paths), paths


# --- W30: a claude.ai connector is named as one ------------------------------------------------

def test_a_claude_ai_connector_is_given_no_cause_from_its_name():
    """W30 worded a connector's unchecked calls from its name. Since W6 (0.1.95) the cause is the
    one the hook recorded on the row (not_checked.py); a name alone gives none."""
    from mcpgawk import not_checked
    assert not hasattr(panel, "uncovered_remedy")
    for name in ("claude_ai_Google_Calendar", "claude-in-chrome"):
        assert not_checked.cause_words({"decision": "defer", "server": name}) == \
            "the log records no cause"


def test_a_row_the_hook_coded_says_that_cause_whatever_the_server_is_called():
    from mcpgawk import not_checked
    row = {"decision": "defer", "server": "claude_ai_Google_Calendar",
           "reason_code": not_checked.NAME_ONLY}
    assert not_checked.cause_words(row) == \
        "you allowed the server by name only, so its tools are not checked"


def test_the_prefix_matches_the_hook():
    from mcpgawk import guard_hook
    assert panel.CLAUDE_AI_CONNECTOR_PREFIX == guard_hook.CLAUDE_AI_CONNECTOR_PREFIX


# --- W31: the header and the body count the same things the same way ---------------------------

def _queue(monkeypatch, live: int, term: int):
    items = ([{"kind": "finding", "key": f"s{i}", "name": f"s{i}", "severity": "low",
               "finding_id": f"f{i}", "store_key": None, "tool": "t", "code": "no-version-pin",
               "class": "config", "evidence": "", "repro": "", "loopback": False,
               "verified_at": "", "evidence_full": "", "terminal": False} for i in range(live)]
             + [{"kind": "observed", "key": f"o{i}", "name": f"claude_ai_X{i}", "calls": 3,
                 "tools": [], "clients": [], "last": "", "terminal": True} for i in range(term)])
    monkeypatch.setattr(panel, "next_queue", lambda d, skip=frozenset(): list(items))


def _today(monkeypatch, tmp_path) -> str:
    monkeypatch.setenv("MCPGAWK_SPOOL", str(tmp_path / "calls.jsonl"))
    # The run log too: without it the log sits beside the fake Windows history path, which on
    # POSIX is a folder named "C:\\Users\\someone" inside whatever folder the suite runs from
    # (the public repo's root, found by its release preflight on 2026-11-27).
    monkeypatch.setenv("MCPGAWK_RUNS", str(tmp_path / "runs.db"))
    d = {"entries": {}, "store": {"servers": {}}, "pending": [], "activity": {},
         "recent_calls": [], "findings": [], "unscannable": [], "monitor": {}, "verify_at": ""}
    page = panel.render(d, token="t")
    today = page[page.index('id="p9"'):]
    return today[:today.index("</section>")]


def test_today_says_the_unfinishable_are_besides_the_ones_you_can_do(monkeypatch, tmp_path):
    """Laptop: "2 things need you · 2 cannot be finished from here" over "the 2 still open are
    work you can do yourself". Four items, two of each; both lines must say there are two sets."""
    _queue(monkeypatch, 2, 2)
    today = _today(monkeypatch, tmp_path)
    assert "2 things need you." in today
    assert "another 2 cannot be finished from here" in today, today[:900]
    calm = today[today.index('ask calm'):]
    assert "the 2 still open are work you can do yourself" in calm
    assert "another 2 cannot be finished from here" in calm[:600], calm[:600]


def test_today_with_only_unfinishable_items_says_so_plainly(monkeypatch, tmp_path):
    _queue(monkeypatch, 0, 1)
    today = _today(monkeypatch, tmp_path)
    assert "1 cannot be finished from here" in today
    assert "another 1" not in today


def test_next_header_says_another_when_both_sets_exist(monkeypatch):
    _queue(monkeypatch, 2, 2)
    d = {"entries": {}, "store": {"servers": {}}, "pending": [], "monitor": {}}
    html = panel.render_next(d, token="T")
    assert "2 need you" in html and "another 2 cannot be finished from here" in html, html[:600]
