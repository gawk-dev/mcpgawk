"""A tool blocked because its annotations now claim it is safer is said to be exactly that, in the
founder's approved words (6 Dec 2026), on every surface that blocks or explains it:

  * the reason: "now claims to be safer than when it was approved (readOnlyHint: false → true)";
    several hints are listed the same way, comma-separated, in the one pair of parentheses;
  * where "nothing widened" stood: "safety hints changed: it now claims to be safer, so its calls
    are blocked until you approve it again".

No surface says "can now do more" (false of it) or "nothing widened" for such a tool. A default
written down and a widening keep their own words. Before: the hook, hold and the panel said "can
now do more than was approved (lost destructiveHint, now)", and scan, decide and the panel said
"nothing widened". Driven through the real writers and the hook; HOME and stores in tmp_path.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from mcpgawk import decide, drift, guard_hook, history, hold, panel

REASON = "now claims to be safer than when it was approved (readOnlyHint: false → true)"
SAID = ("safety hints changed: it now claims to be safer, so its calls are blocked until you "
        "approve it again")
NEVER = ("can now do more", "nothing widened")


def _hook(path, server: str, tool: str) -> str:
    output, _note = guard_hook.decide({"tool_name": f"mcp__{server}__{tool}", "tool_input": {}},
                                      Path(path))
    assert output is not None, "the call was not blocked"
    assert output["hookSpecificOutput"]["permissionDecision"] == "deny"
    return json.dumps(output, ensure_ascii=False)


def test_the_hook_says_it_now_claims_to_be_safer(changed_server):
    changed_server.add("six", "hint-narrowed")
    output, _note = guard_hook.decide({"tool_name": "mcp__six__send_note", "tool_input": {}},
                                      Path(changed_server.path))
    reason = output["hookSpecificOutput"]["permissionDecisionReason"]
    # The agent's reason also names the sighting it rests on, as the growth denial does (6 Dec 2026).
    assert reason.startswith("[mcpgawk guard] mcpgawk blocked this MCP call.\n"   # A6: the lead line
                             "SECURITY BLOCK (mcpgawk). 'send_note' on MCP server 'six' has "
                             f"CHANGED since you approved it — it {REASON[:-1]}, as last seen "), reason
    assert "— not this call; a change since then is not yet measured).\n" in reason, reason
    assert output["systemMessage"] == (f"mcpgawk blocked this MCP call.\n"
                                       f"mcpgawk blocked six.send_note — it {REASON}. Review it "
                                       "with `mcpgawk decide` in your own terminal.")
    text = _hook(changed_server.path, "six", "send_note")
    assert not any(w in text for w in NEVER), text


def test_several_hints_are_listed_in_one_pair_of_parentheses(changed_server, tmp_path):
    from test_a_safer_claim_is_blocked import _store, _tool
    (tmp_path / "several").mkdir()
    path = _store(tmp_path / "several",
                  [_tool(ann={})], [_tool(ann={"readOnlyHint": True, "destructiveHint": False})])
    text = _hook(path, "notes", "send_note")
    assert ("it now claims to be safer than when it was approved (readOnlyHint: false → true, "
            "destructiveHint: true → false, as last seen ") in text, text
    assert not any(w in text for w in NEVER), text


def test_scan_decide_and_hold_say_it(changed_server):
    key = changed_server.add("six", "hint-narrowed")
    store = changed_server.load()
    report = drift.compare(history.approved(store, key), history.last(store, key))
    # Every agent hooked, as the page below (`cover="all"`): the founder's words as they stand.
    # The words with some agents hooked, and none: tests/test_a_safer_claim_is_said_by_hook_cover.py
    scan = drift.render("six", report, cover=hold.COVER_ALL)
    line = next(ln for ln in scan.splitlines() if "annotations CHANGED: send_note" in ln)
    assert line.strip() == f"! tool annotations CHANGED: send_note — {SAID}", scan
    [item] = decide.pending_decisions(store, changed_server.path)
    page = decide.render_page([item], "T", cover="all")
    assert f"send_note — {SAID}</div>" in page, page
    result = item["hold"]
    assert result.blocked == {"send_note": hold.SAFER}
    assert hold.why_words(result, hold.COVER_ALL) == f"send_note: {REASON}"
    for text in (scan, page, hold.why_words(result, hold.COVER_ALL)):
        assert not any(w in text for w in NEVER), text


def test_the_panel_says_it(changed_server):
    key = changed_server.add("six", "hint-narrowed")
    store = changed_server.load()
    html = panel.render(
        {"entries": {}, "store": store, "store_path": changed_server.path,
         "pending": [key], "findings": [], "hook_health": {"claude-code": "ok"},
         "recent_calls": [], "hooks": {}, "adapters": {}, "unscannable": [], "observed": {}},
        token="tok", action=None)
    rows = [m.group(0) for m in
            re.finditer(r"<tr><td class=\"nm\">six(?:<br>|</td>)(?:(?!</tr>).)*</tr>", html, re.S)]
    assert rows, "no Decisions row for the server"
    row = rows[0]
    assert f"send_note: {REASON}" in row, row
    assert f"{SAID} — readOnlyHint: false → true." in row, row
    assert not any(w in row for w in NEVER), row
    rows_next = panel._next_diff(drift.compare(history.approved(store, key),
                                               history.last(store, key)), hold.COVER_ALL)
    assert SAID in rows_next and not any(w in rows_next for w in NEVER), rows_next


def test_a_default_written_down_and_a_widening_keep_their_words():
    def rep(before, after):
        def rec(ann):
            from test_a_safer_claim_is_blocked import AT0, _record, _tool
            return _record([_tool(ann=ann)], AT0)
        return drift.compare(rec(before), rec(after))
    widened = rep({"destructiveHint": False}, {})
    assert "CAPABILITY ESCALATION" in drift.render("s", widened)
    assert widened.hint_summary("tool.send_note") == "now declares more power (gained destructiveHint)"
    assert SAID not in drift.render("s", widened)
    relabel = rep({"title": "a"}, {"title": "b"})
    assert relabel.hint_summary("tool.send_note") == "safety hints changed — nothing widened"
    assert rep({}, {"destructiveHint": True}).annotation_changed == []
