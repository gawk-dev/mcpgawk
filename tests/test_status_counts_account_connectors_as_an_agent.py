"""A Claude Code user whose only MCP servers are claude.ai account connectors is not told
"No MCP-using agents found" (Windows finding W14, docs/windows-check-2026-11-21.md).

Measured on the Windows laptop: 0 local servers, 5 claude.ai connectors in ~/.claude.json
(`claudeAiMcpEverConnected`), and `status` printed "No MCP-using agents found on this machine."
beside "38 MCP call(s) seen". status counted agents only from local scannable servers. The cause
is the same on every platform. Claude Code's hook does see connector calls, so Claude Code is an
MCP-using agent there.
"""
from __future__ import annotations

import json

from mcpgawk import status


def _render(**overrides) -> str:
    base = dict(hook_health={}, guard_path=None, agents={}, baseline_total=0, pending=[],
                behaviour_tools=None, enforce_available=False, last_activity=None)
    base.update(overrides)
    return status.render(**base)


def test_connectors_only_claude_code_is_listed_not_no_agents():
    out = _render(hook_health={"claude-code": "ok"}, agents={"claude-code": 0},
                  connectors={"claude-code": 5})
    assert "No MCP-using agents found" not in out
    row = next(ln for ln in out.splitlines() if "Claude Code" in ln)
    assert "ON" in row
    assert "5 claude.ai connector" in out and "named, not measured" in out


def test_connectors_are_counted_from_claude_json(tmp_path):
    (tmp_path / ".claude.json").write_text(json.dumps({"claudeAiMcpEverConnected": ["claude.ai A", "claude.ai B", "claude.ai C"]}))
    assert status.account_connectors(home=tmp_path, exclude=set()) == {"claude-code": 3}
    assert status.account_connectors(home=tmp_path, exclude={"claude.ai A"}) == {"claude-code": 2}


def test_with_no_servers_and_no_connectors_the_sentence_stays():
    assert "No MCP-using agents found" in _render(agents={}, connectors={})


def test_connectors_alone_list_claude_code_even_with_no_local_agent_row():
    """The laptop's exact shape: discovery found no agents at all, only connectors."""
    out = _render(hook_health={"claude-code": "ok"}, agents={}, connectors={"claude-code": 5})
    assert "No MCP-using agents found" not in out
    assert any("Claude Code" in ln for ln in out.splitlines())


def test_on_does_not_claim_calls_are_checked_when_nothing_has_a_baseline():
    """W18, Windows laptop 2026-11-22: connectors only, hook installed. status said ON "every MCP call
    checked against your baseline" while the front door said "Protected: 0 server(s)".

    Then, until 0.1.95, it said "calls are seen and logged, not checked" — while the hook, since
    W1 class G, HELD every connector call not allowed by name (measured 2026-11-26 on the
    candidate wheel). The row says what the hook does."""
    out = _render(hook_health={"claude-code": "ok"}, agents={"claude-code": 0},
                  connectors={"claude-code": 5}, baseline_total=0)
    row = next(ln for ln in out.splitlines() if "Claude Code" in ln)
    assert "ON" in row and "checked against your baseline" not in row
    assert "seen and logged" not in row
    assert "claude.ai connector is blocked until you allow that connector by name" in row
    assert "mcpgawk approve" not in row            # no approval command where an agent reads it


def test_on_with_approved_servers_still_says_checked():
    out = _render(hook_health={"claude-code": "ok"}, agents={"claude-code": 3}, baseline_total=3)
    row = next(ln for ln in out.splitlines() if "Claude Code" in ln)
    assert "checked against your baseline" in row


def test_off_with_no_local_servers_does_not_say_zero_servers_unchecked():
    out = _render(hook_health={}, agents={"claude-code": 0}, connectors={"claude-code": 5})
    row = next(ln for ln in out.splitlines() if "Claude Code" in ln)
    assert "OFF" in row and "0 server(s)" not in row


def test_recorded_behaviour_with_nothing_approved_is_still_held():
    """A verify profile is evidence, not an approval: with nothing approved the hook holds every call
    whatever the profile says (guard_hook._decide: class G after _judge). This row used to read
    "every MCP call checked against your baseline" here, with no baseline at all."""
    out = _render(hook_health={"claude-code": "ok"}, agents={"claude-code": 2}, baseline_total=0,
                  behaviour_tools=4)
    row = next(ln for ln in out.splitlines() if "Claude Code" in ln)
    assert "checked against your baseline" not in row
    assert "no server is approved yet, so every call to an MCP server is blocked" in row


def test_local_servers_none_approved_are_held():
    out = _render(hook_health={"claude-code": "ok"}, agents={"claude-code": 2}, baseline_total=0)
    row = next(ln for ln in out.splitlines() if "Claude Code" in ln)
    assert "not checked" not in row and "seen and logged" not in row
    assert "every call to an MCP server is blocked" in row
    assert "until you run `mcpgawk` in your own terminal to scan your servers" in row


def test_servers_allowed_by_name_are_said_to_pass_unchecked():
    """Allowed by name only passes, its tools not checked (V6b). Never folded into "held" or into
    "checked": either would misstate what the hook does with those calls."""
    alone = _render(hook_health={"claude-code": "ok"}, agents={"claude-code": 2}, baseline_total=0,
                    name_only_total=2)
    row = next(ln for ln in alone.splitlines() if "Claude Code" in ln)
    assert "every call to an MCP server is blocked" in row and "2 server(s) allowed by name pass" in row
    beside = _render(hook_health={"claude-code": "ok"}, agents={"claude-code": 3}, baseline_total=3,
                     name_only_total=1)
    row = next(ln for ln in beside.splitlines() if "Claude Code" in ln)
    assert "checked against your baseline" in row
    assert "1 server(s) allowed by name pass, their tools not checked" in row


def test_connectors_only_agent_beside_an_approved_server_elsewhere_is_still_held():
    """`baseline_total` is machine-wide: another agent's approved server does not let this agent's
    connector calls through."""
    out = _render(hook_health={"claude-code": "ok"}, agents={"claude-code": 0},
                  connectors={"claude-code": 4}, baseline_total=3)
    row = next(ln for ln in out.splitlines() if "Claude Code" in ln)
    assert "checked against your baseline" not in row
    assert "claude.ai connector is blocked" in row


def test_locked_counts_only_signed_approvals():
    """Locked: an approval with no valid signature is refused, so it is not "checked against"."""
    out = _render(hook_health={"claude-code": "ok"}, agents={"claude-code": 2}, baseline_total=2,
                  machine_mode="locked", usable_total=0)
    row = next(ln for ln in out.splitlines() if "Claude Code" in ln)
    assert "checked against your baseline" not in row
    assert "no server has an approval signed with your passphrase" in row
    signed = _render(hook_health={"claude-code": "ok"}, agents={"claude-code": 2}, baseline_total=2,
                     machine_mode="locked", usable_total=2)
    assert "checked against your baseline" in next(
        ln for ln in signed.splitlines() if "Claude Code" in ln)


def test_organisation_and_undecidable_machines_say_who_decides():
    org = _render(hook_health={"claude-code": "ok"}, agents={"claude-code": 2}, baseline_total=5,
                  machine_mode="organisation")
    row = next(ln for ln in org.splitlines() if "Claude Code" in ln)
    assert "your organisation's signed list" in row and "your administrator approves it" in row
    assert "checked against your baseline" not in row
    odd = _render(hook_health={"claude-code": "ok"}, agents={"claude-code": 2}, baseline_total=5,
                  machine_mode="undecidable", machine_mode_why="its approval anchor could not be read")
    row = next(ln for ln in odd.splitlines() if "Claude Code" in ln)
    assert "every MCP call is blocked" in row and "its approval anchor could not be read" in row


def test_when_status_cannot_read_the_facts_it_claims_neither_held_nor_checked():
    """A swallowed error must not read as an answer: with the facts unreadable the row says so, and
    claims neither "held" nor "checked" (a NameError once rendered "0 allowed by name")."""
    out = _render(hook_health={"claude-code": "ok"}, agents={"claude-code": 2}, baseline_total=2,
                  facts_error="NameError")
    row = next(ln for ln in out.splitlines() if "Claude Code" in ln)
    assert "could not read what the hook checks here (NameError)" in row
    assert "held" not in row and "checked against your baseline" not in row
