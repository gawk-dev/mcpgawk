"""How a laptop in organisation mode decides one MCP call (enterprise plane slice S3a; non-negotiables 6
and 7). A pure function; the hook wiring is S3b.

ONE comparator: `tool_fingerprints(sighting)` turns a full sighting record into one fingerprint per
tool covering its description, its input schema and its annotations, plus the rules they were
computed by. The approver's side and the laptop's side both use it, so a schema-only widening or a
dropped read-only marker is a change, not a pass (history.pending once compared one axis and missed
exactly that). Anything missing gives no fingerprint, and no fingerprint means hold.

FOUNDER 2026-11-21: a new laptop must never hold the organisation up. Holds are per laptop and per
tool; a server the organisation approved runs as soon as this laptop has seen it match; the other
approved tools of a server keep working while one is held.
"""
from __future__ import annotations

import copy

import pytest

from mcpgawk import org_guard

SID = "a" * 20


def _sighting(**over):
    r = {"schema_version": 1, "items_basis": 2, "params_basis": 2, "pin_basis": 2, "tools_basis": 1,
         "pin": "pin-1",
         "items": {"tool.get_status": "648a5b6ff73f", "tool.send": "111111111111"},
         "schemas": {"tool.get_status": "efddc7bd8bbc", "tool.send": "222222222222"},
         "annotations": {"tool.get_status": {"readOnlyHint": True}, "tool.send": {}},
         "props": {"tool.get_status": [], "tool.send": ["to", "body"]},
         "tools": {"get_status": "648a5b6ff73f", "send": "111111111111"}}
    r.update(over)
    return r


def _entry(sighting, group="*"):
    return {"group": group, "server_id": SID, "surface": sighting["pin"],
            "tools": org_guard.tool_fingerprints(sighting),
            "props": org_guard.approved_props(sighting),
            "approved_by": "sec-2026", "approved_at": "2026-11-21T11:00:00Z"}


def _cat(*entries):
    return {"v": 1, "organisation": "acme", "version": 1, "issued_at": "2026-11-21T11:00:00Z",
            "expires_at": "2026-12-21T11:00:00Z", "key_id": "sec-2026", "entries": list(entries)}


def test_fingerprints_cover_description_schema_and_annotations():
    base = org_guard.tool_fingerprints(_sighting())
    assert set(base) == {"get_status", "send"}
    s = _sighting()
    s["schemas"]["tool.send"] = "333333333333"                  # schema-only widening
    assert org_guard.tool_fingerprints(s)["send"] != base["send"]
    assert org_guard.tool_fingerprints(s)["get_status"] == base["get_status"]
    s = _sighting()
    s["annotations"]["tool.get_status"] = {}                     # read-only marker dropped
    assert org_guard.tool_fingerprints(s)["get_status"] != base["get_status"]
    s = _sighting()
    s["items"]["tool.send"] = "999999999999"                     # description changed
    assert org_guard.tool_fingerprints(s)["send"] != base["send"]


def test_a_sighting_missing_an_axis_or_made_by_other_rules_gives_no_fingerprint():
    assert org_guard.tool_fingerprints(_sighting(schemas={})) is None
    s = _sighting()
    del s["annotations"]
    assert org_guard.tool_fingerprints(s) is None
    a, b = org_guard.tool_fingerprints(_sighting()), org_guard.tool_fingerprints(_sighting(items_basis=3))
    assert a != b, "hashes minted by a different rule must not compare equal"
    assert org_guard.tool_fingerprints(None) is None


def test_an_approved_unchanged_tool_is_allowed():
    s = _sighting()
    d = org_guard.decide(_cat(_entry(s)), group="engineering/payments", server_id=SID, tool="send",
                         seen=org_guard.tool_fingerprints(s))
    assert d.allow and d.code == "approved"
    assert d.approved_props == ["to", "body"]


@pytest.mark.parametrize("change, code", [
    (lambda s: s["schemas"].__setitem__("tool.send", "333333333333"), "changed"),
    (lambda s: s["items"].__setitem__("tool.send", "999999999999"), "changed"),
])
def test_a_changed_tool_is_held_and_the_servers_other_tools_keep_working(change, code):
    approved = _sighting()
    now = _sighting()
    change(now)
    cat = _cat(_entry(approved))
    seen = org_guard.tool_fingerprints(now)
    held = org_guard.decide(cat, group="*", server_id=SID, tool="send", seen=seen)
    assert not held.allow and held.code == code
    ok = org_guard.decide(cat, group="*", server_id=SID, tool="get_status", seen=seen)
    assert ok.allow, "one changed tool must not hold the rest of the server"


def test_a_tool_added_since_approval_is_held():
    approved = _sighting()
    now = copy.deepcopy(approved)
    for k, v in (("items", "444444444444"), ("schemas", "555555555555")):
        now[k]["tool.export_all"] = v
    now["annotations"]["tool.export_all"] = {}
    d = org_guard.decide(_cat(_entry(approved)), group="*", server_id=SID, tool="export_all",
                         seen=org_guard.tool_fingerprints(now))
    assert not d.allow and d.code == "added"


def test_a_server_the_organisation_never_approved_is_held_as_a_first_sighting():
    s = _sighting()
    d = org_guard.decide(_cat(), group="*", server_id=SID, tool="send", seen=org_guard.tool_fingerprints(s))
    assert not d.allow and d.code == "not-approved"


def test_no_sighting_yet_is_held_until_the_first_scan():
    s = _sighting()
    d = org_guard.decide(_cat(_entry(s)), group="*", server_id=SID, tool="send", seen=None)
    assert not d.allow and d.code == "not-seen"
    d = org_guard.decide(_cat(_entry(s)), group="*", server_id=SID, tool="send", seen={"get_status": "x"})
    assert not d.allow and d.code == "not-seen"


def test_no_catalogue_holds_everything():
    d = org_guard.decide(None, group="*", server_id=SID, tool="send", seen={"send": "x"})
    assert not d.allow and d.code == "no-catalogue"


def test_the_nearest_group_decides():
    old = _sighting()
    new = _sighting()
    new["schemas"]["tool.send"] = "333333333333"
    cat = _cat(_entry(old, group="*"), _entry(new, group="engineering"))
    seen = org_guard.tool_fingerprints(new)
    assert org_guard.decide(cat, group="engineering/payments", server_id=SID, tool="send", seen=seen).allow
    assert not org_guard.decide(cat, group="contractors", server_id=SID, tool="send", seen=seen).allow


def test_a_new_laptop_runs_already_approved_servers_once_it_has_seen_them():
    """FOUNDER 2026-11-21: a new device must not bring the organisation to a halt. The laptop's own
    first scan is all it needs for servers the organisation already approved."""
    s = _sighting()
    cat = _cat(_entry(s))
    before = org_guard.decide(cat, group="*", server_id=SID, tool="send", seen=None)
    after = org_guard.decide(cat, group="*", server_id=SID, tool="send", seen=org_guard.tool_fingerprints(s))
    assert not before.allow and after.allow


def test_every_hold_says_why_in_plain_words():
    for d in (org_guard.decide(None, group="*", server_id=SID, tool="send", seen=None),
              org_guard.decide(_cat(), group="*", server_id=SID, tool="send", seen=None)):
        assert d.reason and "mcpgawk" in d.reason and "security team" in d.reason


@pytest.mark.parametrize("basis", ["schema_version", "items_basis", "params_basis", "pin_basis"])
def test_a_sighting_that_does_not_say_which_rules_minted_it_gives_no_fingerprint(basis):
    s = _sighting()
    del s[basis]
    assert org_guard.tool_fingerprints(s) is None
