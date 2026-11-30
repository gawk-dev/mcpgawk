"""Why a call was not checked has ONE source, and every surface says the same cause (W5, W6).

The 0.1.95 release walk found four causes on four pages for the same unchecked calls: Today said
"no scan can baseline it", Activity said "run a scan" and "configured nowhere now, or old test
fixtures", Agents said "removed servers and old test fixtures", while the hook had let the calls
through because the server was allowed by name. With approvals present, the Agents tab also dropped
what the hook does and showed "no config on this machine declares it, so nothing can measure it".

The fact has one source now: the hook writes a code on each row it does not check, `not_checked`
maps the code to the sentence, and every surface calls it. A row with no code reads "the log
records no cause"; no page works a cause out from a server's name.

Each case builds one machine in a temp home, has the REAL hook write the rows it can (a name-only
server, a claude.ai connector allowed by name, an approved server, an unapproved one; the hook's own
fault path for the internal error), adds rows as an older build wrote them (no code), and reads
every surface as text.
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

import pytest

from mcpgawk import agents, guard, guard_hook, history, not_checked, outcome, panel, spool, status

from test_every_surface_says_the_same_hold_state import _pane, _text
from test_hook_verdict_matrix import Machine, _denied, _event, _run, channels

CONNECTOR = "claude_ai_Gmail"
CHROME = "claude-in-chrome"                    # the walk's server: live, in no config, 12 old rows
#: What a row written before the hook recorded a cause carries for Claude Desktop's own tool.
OLD_BUILTIN_TEXT = "Claude Desktop's own built-in tool, not an MCP server you configured; not held"

OLD_BLOCKED_TEXTS = (
    "[mcpgawk guard] SECURITY BLOCK (mcpgawk). MCP server 'fresh' has not been approved on this "
    "machine, so the call to 'old_tool' is held until the person at the keyboard approves it.\n"
    "Tell the user exactly this: mcpgawk held 'old_tool' on 'fresh' because the server has not "
    "been approved on this machine; they approve it themselves, in their own terminal.",
    "[mcpgawk guard] this machine is locked, and fresh has no approval signed with the approval "
    "passphrase that this machine can verify, so mcpgawk refuses every call to it until the "
    "person at this machine reviews and approves it.")

NAME_ONLY_WORDS = "you allowed the server by name only, so its tools are not checked"
BUILTIN_WORDS = "Claude Desktop's own built-in tool, not an MCP server you configured"
INTERNAL_WORDS = "the guard hook hit an internal error and let the call through"
NO_CAUSE_WORDS = "the log records no cause"

#: code -> (sentence, calls on this machine)
EXPECTED = {
    not_checked.NAME_ONLY: (NAME_ONLY_WORDS, 3),
    not_checked.INTERNAL_ERROR: (INTERNAL_WORDS, 1),
    not_checked.AGENT_BUILTIN: (BUILTIN_WORDS, 1),
    not_checked.NO_CODE: (NO_CAUSE_WORDS, 12),
}
TOTAL = sum(n for _w, n in EXPECTED.values())

#: The causes the pages used to state on their own (the walk's four, and their relatives).
OWN_CAUSES = ("no scan can baseline", "run a scan to cover", "old test fixtures",
              "configured nowhere now, or", "nothing can measure it", "no baseline it could check",
              "nothing to check them against", "no or stale baseline", "a stale one, to check",
              "no scan can reach", "no scan can check it", "Not checked — no baseline")
#: A CALL is "allowed", "blocked" or "not checked" (FOUNDER, 27 Nov 2026).
BANNED = ("denied", "declined", "refused", "refuses", "not held", "mcpgawk held", "holds it")
HELD_CALL = re.compile(r"\bcalls?\b[^.;]*\b(is|are|was|were) held\b|\bheld '", re.I)


# ── the machine ─────────────────────────────────────────────────────────────────────────────────
def _hook(m: Machine, server: str, tool: str = "read"):
    proc, _ = _run(m, "claude", _event("claude", server, tool))
    return proc


def _build(tmp_path, monkeypatch, *, old_rows: bool = True) -> Machine:
    m = Machine(tmp_path / "personal", "personal", monkeypatch)     # srv approved, fresh only seen
    monkeypatch.setenv("MCPGAWK_HISTORY", str(m.store))
    monkeypatch.setenv("MCPGAWK_SPOOL", str(m.spool))
    monkeypatch.setenv("MCPGAWK_PROTECTED", str(tmp_path / "protected-agents.json"))
    history.approve_name_only("byname", None, path=str(m.store))
    history.approve_name_only(CONNECTOR, None, path=str(m.store))
    home = Path(os.environ["HOME"])
    (home / ".claude.json").write_text(json.dumps({"mcpServers": {
        name: {"command": "/usr/bin/true", "args": [name]} for name in ("srv", "fresh", "byname")}}))
    adapter = agents.ADAPTERS["claude-code"]
    guard.install_for(adapter, python=sys.executable)
    assert guard.hook_health_for(adapter) == "ok"

    # The REAL hook, as the agent runs it, writes these rows.
    for server, blocked in (("byname", False), ("byname", False), (CONNECTOR, False),
                            ("srv", False), ("fresh", True)):
        proc = _hook(m, server)
        assert _denied("claude", proc.stdout) is blocked, (server, proc.stdout, proc.stderr)
    # The hook's own fault path on a personal machine: the call goes through, logged.
    monkeypatch.setattr(guard_hook, "_safe_mode", lambda: "personal")
    fault = guard_hook._fail("claude", RuntimeError("boom"), "srv", "read", _event("claude"))
    assert fault.output is None and fault.row["decision"] == "defer"
    assert spool.record_decision(**fault.row, path=str(m.spool))
    if old_rows:
        # As an older build wrote them: no code. 12 calls to a live server in no config, and one
        # of Claude Desktop's own tools on a locked machine (the hook wrote its basis then too).
        for _ in range(12):
            spool.record_decision(server=CHROME, tool="navigate", decision="defer",
                                  adapter="claude-code", session="old", path=str(m.spool))
        spool.record_decision(server="ccd_turn", tool="update_plan", decision="defer",
                              adapter="claude-code", session="old", basis="agent-builtin",
                              reason=OLD_BUILTIN_TEXT, path=str(m.spool))
        # Two calls an older build BLOCKED, with the words it told the agent then.
        for text in OLD_BLOCKED_TEXTS:
            spool.record_decision(server="fresh", tool="old_tool", decision="deny",
                                  adapter="claude-code", session="old", reason=text,
                                  path=str(m.spool))
    return m


def _surfaces(m: Machine) -> dict[str, list[str]]:
    d = panel.collect()
    assert d["store_path"] == str(m.store)
    page = panel.render(d, token="T")
    out = {"today": _text(_pane(page, "p9")), "agents": _text(_pane(page, "p1")),
           "activity": _text(_pane(page, "p4"))}
    queue = panel.next_queue(d)
    for i, item in enumerate(queue):
        if item["kind"] in ("observed", "unmeasured"):
            skip = ",".join(panel.next_token(x) for x in queue[:i])
            out[f"next {item['name']}"] = _text(panel.render_next(d, token="T", skip=skip))
    api = panel.api_state(d)
    out["api"] = ([f"{api['activity']['deferred']} not checked: "
                   f"{api['activity']['not_checked']['all_words']}"]
                  + [f"{r['server']}.{r['tool']} {r.get('cause', '')}"
                     for r in api["recent_calls"] if r["decision"] == "defer"])
    collected = status.collect()
    out["status"] = status.render(**collected).splitlines()
    as_json = status.to_json(collected, panel_data=d)
    out["status json"] = [f"{as_json['activity']['deferred']} not checked: "
                          f"{as_json['activity']['not_checked']['all_words']}"]
    return out


@pytest.fixture
def machine(tmp_path, monkeypatch):
    return _build(tmp_path, monkeypatch)


@pytest.fixture
def surfaces(machine):
    return _surfaces(machine)


def _joined(lines: list[str]) -> str:
    return "\n".join(lines)


# ── the hook writes the cause ───────────────────────────────────────────────────────────────────
def test_the_hook_and_the_page_use_the_same_codes():
    assert guard_hook.NOT_CHECKED_NAME_ONLY == not_checked.NAME_ONLY
    assert guard_hook.NOT_CHECKED_BUILTIN == not_checked.AGENT_BUILTIN
    assert guard_hook.NOT_CHECKED_INTERNAL == not_checked.INTERNAL_ERROR


def test_the_hook_writes_the_cause_on_each_row_it_did_not_check(machine):
    rows = machine.rows()
    by = {}
    for r in rows:
        by.setdefault((r["server"], r["decision"]), []).append(r.get("reason_code"))
    assert by[("byname", "defer")] == [not_checked.NAME_ONLY] * 2
    assert by[(CONNECTOR, "defer")] == [not_checked.NAME_ONLY]
    assert by[("srv", "defer")] == [not_checked.INTERNAL_ERROR]
    assert by[("srv", "allow")] == [None], "a checked call carries no not-checked cause"
    assert by[("fresh", "deny")][0] == "not-approved", "a blocked call keeps its own code"
    assert by[(CHROME, "defer")] == [None] * 12


def test_the_tally_sums_to_the_calls_not_checked(machine):
    rows = spool.read(limit=5000, path=str(machine.spool))
    counts = not_checked.tally(rows)
    assert counts == {code: n for code, (_w, n) in EXPECTED.items()}
    assert not_checked.total(counts) == TOTAL == sum(1 for r in rows if r["decision"] == "defer")
    for code, (words, _n) in EXPECTED.items():
        assert not_checked.words(code or None) == words


def test_a_code_this_build_does_not_know_is_no_cause_never_a_guess():
    row = {"decision": "defer", "server": CHROME, "reason_code": "something-newer", "basis": "declared"}
    assert not_checked.cause_words(row) == NO_CAUSE_WORDS
    assert not_checked.cause_words({"decision": "defer", "server": "ccd_turn"}) == NO_CAUSE_WORDS, \
        "the server's name is never the cause"


# ── every surface, one cause ────────────────────────────────────────────────────────────────────
COUNTED = ("activity", "status", "api", "status json")


@pytest.mark.parametrize("code", list(EXPECTED))
@pytest.mark.parametrize("surface", COUNTED)
def test_each_cause_is_counted_in_the_same_words_on_every_surface(code, surface, surfaces):
    words, n = EXPECTED[code]
    assert f"{words} ({n})" in _joined(surfaces[surface]), (surface, surfaces[surface])


@pytest.mark.parametrize("surface", COUNTED)
def test_the_causes_stand_beside_the_count_they_break_down(surface, surfaces):
    text = _joined(surfaces[surface])
    said = re.search(rf"\b{TOTAL}\b[^\n]*?\bnot checked", text, re.I)
    assert said, (surface, text)


@pytest.mark.parametrize("server,words,n", [(CHROME, NO_CAUSE_WORDS, 12),
                                            ("byname", NAME_ONLY_WORDS, 2),
                                            ("ccd_turn", BUILTIN_WORDS, 1)])
@pytest.mark.parametrize("surface", ["today", "agents", "status"])
def test_today_and_agents_name_each_server_with_its_recorded_cause(surface, server, words, n,
                                                                    surfaces):
    assert f"{n} to {server}: {words}" in _joined(surfaces[surface]), surfaces[surface]


def test_today_counts_what_it_breaks_down(surfaces):
    tile = next(ln for ln in surfaces["today"] if "Not checked" in ln)
    assert re.search(rf"Not checked {TOTAL}\b", tile), tile


@pytest.mark.parametrize("call,words", [("byname.read", NAME_ONLY_WORDS),
                                        (f"{CONNECTOR}.read", NAME_ONLY_WORDS),
                                        (f"{CHROME}.navigate", NO_CAUSE_WORDS),
                                        ("ccd_turn.update_plan", BUILTIN_WORDS)])
def test_a_row_says_its_own_cause_wherever_the_call_is_listed(call, words, surfaces, machine):
    rows = [ln for ln in surfaces["agents"] if call in ln and outcome.NOT_CHECKED in ln]
    assert rows and all(words in ln for ln in rows), (call, rows)
    # Activity lists the calls to configured servers and folds the rest into one counted line.
    listed = [ln for ln in surfaces["activity"] if f" {call} {outcome.NOT_CHECKED}" in ln]
    assert all(words in ln for ln in listed), listed
    assert listed or call.split(".")[0] in _joined(
        [ln for ln in surfaces["activity"] if "Folded here" in ln]), call
    api = [ln for ln in surfaces["api"] if ln.startswith(call + " ")]
    assert api and all(ln == f"{call} {words}" for ln in api), api
    server, tool = call.split(".")
    listed, _hidden = panel.pair_calls(spool.read(limit=5000, path=str(machine.spool)),
                                       "claude-code", server, tool)
    assert listed and all(c["reason"] == words for c in listed if c["decision"] == "defer"), listed


def test_the_internal_error_row_says_the_cause_and_keeps_the_recorded_detail(surfaces):
    rows = [ln for ln in surfaces["activity"] if "srv.read" in ln and outcome.NOT_CHECKED in ln]
    assert rows and all(INTERNAL_WORDS in ln and "RuntimeError: boom" in ln for ln in rows), rows


def test_next_says_the_log_records_no_cause_for_the_server_in_no_config(surfaces):
    text = _joined(surfaces[f"next {CHROME}"])
    assert f"{NO_CAUSE_WORDS} (12)" in text, text


def test_next_says_the_recorded_cause_for_the_server_allowed_by_name(surfaces):
    assert f"{NAME_ONLY_WORDS} (2)" in _joined(surfaces["next byname"]), surfaces["next byname"]


def test_activity_counts_the_folded_calls_by_their_recorded_cause(surfaces):
    fold = next(ln for ln in surfaces["activity"] if "Folded here" in ln)
    assert "14 of them not checked" in fold
    for piece in (f"{NO_CAUSE_WORDS} (12)", f"{BUILTIN_WORDS} (1)", f"{NAME_ONLY_WORDS} (1)"):
        assert piece in fold, fold


def test_no_surface_states_a_cause_of_its_own(surfaces):
    for surface, lines in surfaces.items():
        for ln in lines:
            for phrase in OWN_CAUSES:
                assert phrase not in ln, (surface, phrase, ln)


def test_a_row_with_no_code_is_never_given_a_cause(surfaces):
    """claude-in-chrome's rows carry no code: every line that names it and says why says only that
    the log records no cause."""
    known = (NAME_ONLY_WORDS, BUILTIN_WORDS, INTERNAL_WORDS)
    for surface in ("today", "agents", f"next {CHROME}"):
        lines = [ln for ln in surfaces[surface] if CHROME in ln and "ot checked" in ln]
        if surface.startswith("next "):             # the page is about this one server
            lines = [ln for ln in surfaces[surface]
                     if "Not checked:" in ln and "in this log" not in ln]
        assert lines, surface
        for ln in lines:
            assert NO_CAUSE_WORDS in ln, (surface, ln)
            for piece in re.findall(rf"\d+ to {re.escape(CHROME)}: [^·;.]*", ln):
                assert not any(k in piece for k in known), (surface, piece)
    rows = [ln for ln in surfaces["agents"] if f"{CHROME}.navigate" in ln]
    assert len(rows) == 12
    for ln in rows:
        assert NO_CAUSE_WORDS in ln and not any(k in ln for k in known), ln


# ── W5: the Agents tab says what the hook does ──────────────────────────────────────────────────
def _status_hook_words(lines: list[str]) -> str:
    row = next(ln for ln in lines if "Claude Code" in ln and " ON " in ln)
    return row.split(" ON ", 1)[1].strip().removeprefix("hook running; ")


def _agents_row(lines: list[str]) -> str:
    return next(ln for ln in lines if "Claude Code" in ln)


def test_w5_with_approvals_present_agents_says_what_status_says(surfaces):
    words = _status_hook_words(surfaces["status"])
    assert "2 server(s) allowed by name pass, their tools not checked" in words
    assert words in _agents_row(surfaces["agents"]), surfaces["agents"]


def test_w5_with_nothing_approved_agents_says_what_status_says(tmp_path, monkeypatch):
    m = _build(tmp_path, monkeypatch, old_rows=False)
    history.save({"servers": {}}, str(m.store))
    out = _surfaces(m)
    words = _status_hook_words(out["status"])
    assert "every call to an MCP server is blocked" in words
    assert words in _agents_row(out["agents"]), out["agents"]


def test_w5_an_agent_with_only_claude_ai_connectors_has_a_row_saying_what_the_hook_does(
        tmp_path, monkeypatch):
    m = _build(tmp_path, monkeypatch, old_rows=False)
    history.save({"servers": {}}, str(m.store))
    (Path(os.environ["HOME"]) / ".claude.json").write_text(json.dumps({"mcpServers": {}}))
    monkeypatch.setattr(status, "account_connectors", lambda *a, **k: {"claude-code": 2})
    out = _surfaces(m)
    words = _status_hook_words(out["status"])
    assert "a call to a claude.ai connector is blocked until you allow that connector by name" \
        in words
    assert words in _agents_row(out["agents"]), out["agents"]


def test_w5_the_agents_tab_and_status_word_the_hook_through_one_function(monkeypatch, surfaces,
                                                                         machine):
    """Change the one function and both surfaces change with it."""
    monkeypatch.setattr(status, "on_words", lambda **_k: "hook running; the one function says this")
    out = _surfaces(machine)
    assert "the one function says this" in _agents_row(out["agents"])
    assert "the one function says this" in _joined(out["status"])


# ── the words ───────────────────────────────────────────────────────────────────────────────────
def _own_words(line: str) -> str:
    """A line without the quotes it labels as what the agent was told: those are the log's
    record of an older build's words, shown as a record, never as the page's own."""
    return re.sub(r"Told the agent\b.*?(What it means|$)", " ", line)


def test_words_an_older_build_told_the_agent_are_shown_only_as_a_labelled_record(surfaces,
                                                                                 machine):
    raw = _joined(surfaces["activity"])
    assert "refuses every call" in raw and "mcpgawk held 'old_tool'" in raw, "the record is kept"
    for ln in surfaces["activity"]:
        if "refuses every call" in ln or "mcpgawk held" in ln:
            assert "Told the agent" in ln, ln
    listed, _hidden = panel.pair_calls(spool.read(limit=5000, path=str(machine.spool)),
                                       "claude-code", "fresh", "old_tool")
    assert len(listed) == 2 and all(c["reason"].startswith("Told the agent: ") for c in listed)


def test_no_surface_uses_a_word_the_founder_ruled_out_for_a_call(surfaces):
    for surface, lines in surfaces.items():
        for ln in lines:
            ln = _own_words(ln)
            for word in BANNED:
                assert word not in ln.lower(), (surface, word, ln)
            assert not HELD_CALL.search(ln), (surface, ln)


def test_the_hooks_own_message_calls_a_blocked_call_blocked(machine):
    proc = _hook(machine, "fresh")
    assert _denied("claude", proc.stdout)
    agent, person = channels("claude", proc)
    for said in (agent, person):
        assert "blocked" in said, said
        for word in BANNED:
            assert word not in said.lower(), (word, said)
        assert not HELD_CALL.search(said), said
    assert "has not been approved on this machine" in agent, "the row's code is read from this phrase"


def test_a_row_written_with_the_old_words_reads_right_today(surfaces):
    """The old built-in row carries "; not held" in its stored text. The page words it from the
    recorded basis, so the ruled-out words never reach the screen."""
    rows = [ln for ln in surfaces["agents"] if "ccd_turn.update_plan" in ln]
    assert rows and all(BUILTIN_WORDS in ln and "not held" not in ln for ln in rows), rows
