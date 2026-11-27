"""The hook's one line of context says "verified in a sandbox" only when that was earned.

Measured on the Windows laptop, 2026-11-26: the behaviour profile held
`verified.time = {toolsChecked: 0, rejectedInput: [get_current_time, ...], backend: "proxy"}`
from a verify run that never finished, and every call to get_current_time was told "verified in a
proxy sandbox". The hook read only `backend`. The panel had the toolsChecked rule; the hook did not.
"""
from __future__ import annotations

import pytest

from mcpgawk import guard_hook

LAPTOP = {"toolsChecked": 0, "skipped": ["convert_time"], "checkErrors": 0,
          "rejectedInput": ["get_current_time", "get_time_ago"],
          "checksRun": ["undeclared-egress", "ssrf", "tool-poisoning", "secret-leak"],
          "backend": "proxy"}


def _fact(rec, tool="get_current_time"):
    return guard_hook._sandbox_fact({"verified": {"time": rec}}, "time", tool)


def test_the_laptops_record_is_not_verified():
    said = _fact(LAPTOP)
    assert said.startswith("not verified") and "exercised none" in said
    assert "verified in a proxy sandbox" not in said


@pytest.mark.parametrize("rec", [
    None, {}, {"backend": ""}, {"backend": 7}, "proxy",
    {"backend": "proxy"},                                   # an older record: no count, no claim
    {"backend": "proxy", "toolsChecked": 0},
    {"backend": "proxy", "toolsChecked": "3"},
    {"backend": "proxy", "toolsChecked": True},
    {"backend": "proxy", "toolsChecked": -1},
    {"backend": "none", "toolsChecked": 3},                 # checked, but in no sandbox
])
def test_a_record_that_did_not_earn_it_never_says_verified_in(rec):
    said = _fact(rec)
    assert said.startswith("not verified"), said
    assert "verified in a" not in said


@pytest.mark.parametrize("key", ["skipped", "rejectedInput"])
def test_a_tool_the_run_did_not_exercise_is_not_verified(key):
    rec = {"backend": "docker", "toolsChecked": 2, key: ["get_current_time"]}
    said = _fact(rec)
    assert said.startswith("this tool not verified") and "verified in a" not in said
    assert _fact(rec, tool="convert_time") == "verified in a docker sandbox"


def test_a_run_that_exercised_the_tool_says_so():
    earned = {"backend": "proxy", "toolsChecked": 3, "skipped": [], "rejectedInput": []}
    assert _fact(earned) == "verified in a proxy sandbox"
    assert guard_hook._sandbox_fact(None, "time", "x") == "not verified"
    assert guard_hook._sandbox_fact({"verified": "junk"}, "time", "x") == "not verified"
