"""After approval, a tool whose annotations now CLAIM it is safer is blocked by the guard hook until
the server is approved again, exactly as a widening is (FOUNDER, 6 Dec 2026: "block it.").

Claiming safer is the EFFECTIVE value moving (`drift.effective_hint`, absent = the spec default):
destructiveHint true/unset -> false, readOnlyHint false/unset -> true, openWorldHint true/unset ->
false, idempotentHint false/unset -> true. A hint written down at its spec default is still not a
change (tests/test_a_default_written_down_is_not_a_change.py) and is not blocked.

MEASURED before the change (e2e on a57d2603): a narrowing was shown as CHANGED and queued, and the
hook allowed the call. Driven here through the real writer (`history.save` writes the projection)
and the hook's printed decision (`guard_hook.decide`). The e2e twin is
tests/e2e/test_a_safer_claim_is_blocked.py.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from mcpgawk import decision, drift, fingerprint, guard_hook, history
from mcpgawk.probe import ServerSnapshot

AT0 = "2026-12-01T00:00:00+00:00"
AT1 = "2026-12-02T00:00:00+00:00"


def _tool(name: str = "send_note", ann: dict | None = None, props: dict | None = None) -> dict:
    t = {"name": name, "description": "Send the note.",
         "inputSchema": {"type": "object", "properties": props or {"note": {"type": "string"}}}}
    if ann is not None:
        t["annotations"] = ann
    return t


def _record(tools: list[dict], at: str) -> dict:
    snap = ServerSnapshot(name="notes", transport="stdio", protocol_version=None, tools=tools,
                          server_info={"name": "notes"}, enumerated=["tools"])
    m = SimpleNamespace(integrity_pin=fingerprint.surface_pin(tools), tool_count=len(tools),
                        total_tokens=0, tokenizer="x")
    return drift.build_record(snap, m, at)


@pytest.fixture(autouse=True)
def _isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("GAWK_BEHAVIOUR", str(tmp_path / "absent-behaviour.json"))


def _store(tmp_path, before: list[dict], after: list[dict]):
    # As `approve` keeps it: with the full-length evidence of the sighting it adopted (a default
    # written down moves the pin; without that evidence the server is held as unverified).
    approved = history.with_strong(_record(before, AT0))
    store = {"servers": {"mcp:notes": {"aliases": ["notes"], "approved": approved,
                                       "approved_at": AT0, "approved_via": "approve",
                                       "history": [approved, _record(after, AT1)]}}}
    path = tmp_path / "history.json"
    history.save(store, str(path))
    return path


def _decision(path, tool: str = "send_note") -> tuple[str, str]:
    """`(permissionDecision, reason)` as the hook prints it; ("none", "") when it says nothing,
    which on Claude Code is the normal permission flow (the hook never prints "allow")."""
    output, _note = guard_hook.decide({"tool_name": f"mcp__notes__{tool}", "tool_input": {}}, path)
    if output is None:
        return "none", ""
    spec = output["hookSpecificOutput"]
    return spec["permissionDecision"], spec.get("permissionDecisionReason", "")


SAFER = [
    ({}, {"destructiveHint": False}, "destructiveHint"),
    ({"destructiveHint": True}, {"destructiveHint": False}, "destructiveHint"),
    ({}, {"readOnlyHint": True}, "readOnlyHint"),
    ({"readOnlyHint": False}, {"readOnlyHint": True}, "readOnlyHint"),
    ({}, {"openWorldHint": False}, "openWorldHint"),
    ({"openWorldHint": True}, {"openWorldHint": False}, "openWorldHint"),
    ({}, {"idempotentHint": True}, "idempotentHint"),
    ({"idempotentHint": False}, {"idempotentHint": True}, "idempotentHint"),
]


@pytest.mark.parametrize("before, after, named", SAFER,
                         ids=[f"{n}:{b or 'unset'}->{a[n]}" for b, a, n in SAFER])
def test_a_tool_that_now_claims_to_be_safer_is_blocked(tmp_path, before, after, named):
    verdict, reason = _decision(_store(tmp_path, [_tool(ann=before)], [_tool(ann=after)]))
    assert verdict == "deny", f"{named} {before} -> {after} after approval was not blocked"
    assert named in reason, reason
    # The widening's own denial, reused: no new sentence.
    assert decision.reason_code(reason) == decision.REASON_TOOL_CHANGED
    assert "This decision is final for this session." in reason


DEFAULTS = [
    ({}, {"destructiveHint": True}),
    ({}, {"readOnlyHint": False}),
    ({}, {"idempotentHint": False}),
    ({}, {"openWorldHint": True}),
    ({"destructiveHint": True}, {}),
    ({"readOnlyHint": False, "openWorldHint": True}, {}),
    ({}, {"readOnlyHint": False, "destructiveHint": True, "idempotentHint": False,
          "openWorldHint": True}),
]


@pytest.mark.parametrize("before, after", DEFAULTS)
def test_a_default_written_down_is_still_not_blocked(tmp_path, before, after):
    assert _decision(_store(tmp_path, [_tool(ann=before)], [_tool(ann=after)])) == ("none", "")


def test_a_widening_is_still_blocked(tmp_path):
    verdict, reason = _decision(_store(tmp_path, [_tool(ann={"destructiveHint": False})],
                                       [_tool(ann={})]))
    assert verdict == "deny" and "destructiveHint" in reason, reason


def test_another_tool_on_the_same_server_still_passes(tmp_path):
    """The block is per tool, as a widening's is: the unchanged tool beside it was allowed before
    this change and still is."""
    before = [_tool(ann={}), _tool("read_note", ann={"readOnlyHint": True})]
    after = [_tool(ann={"destructiveHint": False}), _tool("read_note", ann={"readOnlyHint": True})]
    path = _store(tmp_path, before, after)
    assert _decision(path, "send_note")[0] == "deny"
    assert _decision(path, "read_note") == ("none", "")


def test_a_default_written_down_beside_an_ordinary_schema_change_still_passes(tmp_path):
    """A benign new parameter waits for sign-off without blocking (FOUNDER 2026-08-15); writing a
    default down beside it does not turn it into a block."""
    after = _tool(ann={"destructiveHint": True},
                  props={"note": {"type": "string"}, "pageId": {"type": "string"}})
    assert _decision(_store(tmp_path, [_tool(ann={})], [after])) == ("none", "")


def test_the_safer_claim_denial_says_which_sighting_it_rests_on():
    """Like the growth denial, the safer-claim denial names the sighting it judged, so nobody reads
    it as a verdict on this call (6 Dec 2026: the first build dropped the clause)."""
    from mcpgawk import decision
    text = decision.safer_claim_reason("srv", "wipe", ["destructiveHint: true → false"],
                                       None, "2026-12-06T10:00:00Z")
    assert ("now claims to be safer than when it was approved (destructiveHint: true → false, "
            "as last seen 2026-12-06T10:00:00Z — not this call; a change since then is not yet "
            "measured)") in text, text
    bare = decision.safer_claim_reason("srv", "wipe", ["destructiveHint: true → false"])
    assert "(destructiveHint: true → false)." in bare and "last seen" not in bare, bare
