"""The fleet row of a local server that hung names the step it stopped at.

The founder's fleet, 7 Dec 2026: dadan (`mcpgawk wrap -- npx mcp-remote … https://mcp.dadan.io/mcp`)
printed "TIMED-OUT  accepted the connection, then never answered". probe had recorded the step
("it never answered initialize", FOUNDER wording 6 Dec) and what mcp-remote printed, and the row
read only error_kind. Driven through `fleet.render_fleet`, the text `scan` prints.
"""
from __future__ import annotations

import pytest

from mcpgawk import fleet
from mcpgawk.label import build_label
from mcpgawk.measure import measure
from mcpgawk.probe import HUNG_AT_INITIALIZE, HUNG_AT_TOOLS_LIST, ServerSnapshot


def _printed(error: str) -> str:
    snap = ServerSnapshot(name="dadan", transport="stdio", protocol_version="", tools=[],
                          error=error, error_kind="timed-out")
    return fleet.render_fleet(fleet.build_rows([build_label(snap, measure(snap))]))


@pytest.mark.parametrize("step", [HUNG_AT_INITIALIZE, HUNG_AT_TOOLS_LIST], ids=["initialize", "tools-list"])
def test_the_row_names_the_step(step):
    out = _printed(step)
    assert f"dadan  {step}" in out, out
    assert "accepted the connection" not in out and "see its own message" not in out, out


def test_a_server_that_printed_something_points_at_detail_not_the_text():
    out = _printed(f"{HUNG_AT_INITIALIZE} — the server said: Please authorize this client by visiting x")
    assert f"{HUNG_AT_INITIALIZE} — see its own message with --detail" in out, out
    assert "Please authorize" not in out, out


def test_a_timeout_with_no_step_keeps_its_words():
    out = _printed("no MCP response within 30s")
    assert "accepted the connection, then never answered" in out, out
