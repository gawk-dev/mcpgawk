"""The JSON a front-end reads for a local server that hung names the step it stopped at, as the text
row does (test_a_hung_server_row_names_the_step).

`scan --fleet-json` prints `json.dumps(fleet.to_json(fleet.build_rows(labels, ...)))` (cli, the
fleet_json branch): the rows' `detail` is computed by the same function the terminal view uses.
`scan --json` prints the raw labels, which carry the probe's error as a caveat.
"""
from __future__ import annotations

import json

import pytest

from mcpgawk import fleet
from mcpgawk.label import build_label
from mcpgawk.measure import measure
from mcpgawk.probe import HUNG_AT_INITIALIZE, HUNG_AT_TOOLS_LIST, ServerSnapshot


def _label(error: str) -> dict:
    snap = ServerSnapshot(name="dadan", transport="stdio", protocol_version="", tools=[],
                          error=error, error_kind="timed-out")
    return build_label(snap, measure(snap))


def _fleet_json_row(error: str) -> dict:
    printed = json.dumps(fleet.to_json(fleet.build_rows([_label(error)])), indent=2)
    (row,) = json.loads(printed)["servers"]
    return row


@pytest.mark.parametrize("step", [HUNG_AT_INITIALIZE, HUNG_AT_TOOLS_LIST], ids=["initialize", "tools-list"])
def test_the_fleet_json_row_detail_is_the_step(step):
    row = _fleet_json_row(step)
    assert row["state"] == "TIMED-OUT" and row["detail"] == step, row


def test_a_server_that_printed_something_points_at_detail_in_json_too():
    row = _fleet_json_row(f"{HUNG_AT_INITIALIZE} — the server said: Please authorize this client by visiting x")
    assert row["detail"] == f"{HUNG_AT_INITIALIZE} — see its own message with --detail", row
    assert "Please authorize" not in json.dumps(row), row


@pytest.mark.parametrize("step", [HUNG_AT_INITIALIZE, HUNG_AT_TOOLS_LIST], ids=["initialize", "tools-list"])
def test_the_raw_json_label_carries_the_step(step):
    assert step in json.dumps([_label(step)], indent=2)
