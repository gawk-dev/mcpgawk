"""A CALL is "allowed", "blocked" or "not checked", never "held" or "holding" (FOUNDER, 27 Nov
2026). "Held" is a SERVER's state, and only in the founder's three strings (29 Nov 2026).

The changelog check (30 Nov 2026) found the product still calling a call held: the first run's
approve-all lines, two status rows, the hook's messages and the organisation's. Each surface here
is RENDERED: status's own text and JSON, the first run's output, and what the REAL hook (the
verdict-matrix harness, run as a process) tells the agent and the person for each kind of block.
What may say "held" is removed first, by name (the founder's server state, and the count of
servers in it); whatever is left may not say held, holding or holds.

Two hook texts no ordinary call reaches (the last-resort deny, and the line written when a deny's
own message cannot be built) are checked as the hook's own output, and every string the hook files
hold is checked as a whole, so a reword cannot come back one string at a time.
"""
from __future__ import annotations

import ast
import io
import json
import os
import re
import tokenize
from pathlib import Path

import pytest

from mcpgawk import cli, guard_hook, history, hold, org_mode, status

from test_every_surface_says_the_same_hold_state import _build
from test_first_run_approves_or_holds import _tty, box, hooked  # noqa: F401 - fixtures
from test_hook_verdict_matrix import WIN, _event, _in_process, _run, channels
from test_status_says_what_the_hook_does import _call, _machine, _row, _status

SRC = Path(__file__).resolve().parents[1] / "src" / "mcpgawk"

#: The founder's words for a changed SERVER (29 Nov 2026), as literals.
FOUNDER_HELD = "Held: every call is blocked until you approve it"
FOUNDER_PARTLY = "Changed: {n} tools blocked, the rest still pass"
FOUNDER_PASSING = "Changed, still passing"
#: How many servers are in that state ("1 held"): hold.COUNT_WORDS, a server count.
SERVER_COUNT = re.compile(r"\b\d+ held\b")
HELD = re.compile(r"\b(held|holding|holds)\b", re.I)


def _no_call_held(text: str, where: str) -> None:
    left = SERVER_COUNT.sub("", text.replace(FOUNDER_HELD, ""))
    m = HELD.search(left)
    assert m is None, f"{where}: …{left[max(0, m.start() - 160):m.end() + 160]}…"


def _said(proc) -> str:
    """Everything one hook run said: what the agent reads, and what only the person sees."""
    agent, person = channels("claude", proc)
    return agent + "\n" + person


def test_the_server_states_are_the_founders_words_unchanged():
    assert hold.HELD_WORDS == FOUNDER_HELD
    assert hold.PARTLY_WORDS == FOUNDER_PARTLY
    assert hold.PASSING_WORDS == FOUNDER_PASSING


# ── status ──────────────────────────────────────────────────────────────────────────────────────

def test_status_text_and_json_say_held_only_of_a_server(tmp_path, monkeypatch):
    """A changed server in each state, the hook installed: the server may be Held, a call never."""
    _build(tmp_path, monkeypatch, hook=True)
    collected = status.collect()
    text = status.render(**collected)
    assert f"heldsrv: {FOUNDER_HELD}" in " ".join(text.split()), text
    _no_call_held(text, "status")
    doc = json.dumps(status.to_json(collected))
    # In JSON a server's state is a code ("held"), beside the founder's words for it.
    _no_call_held(doc.replace('"held"', '""'), "status --json")


def test_status_in_an_organisation_says_a_call_to_an_unlisted_server_is_blocked(tmp_path,
                                                                                 monkeypatch):
    m = _machine(tmp_path, monkeypatch, "organisation")   # the signed list approves srv only
    row = _row(m)
    assert ("every call to a server not on it is blocked until your security team approves it"
            in row), row
    _no_call_held(_status(m), "status, organisation")


def test_status_with_an_unreadable_baseline_says_the_hook_blocks_the_calls():
    out = status.render(hook_health={"claude-code": "ok"}, guard_path=None,
                        agents={"claude-code": 1}, baseline_total=0, pending=[],
                        behaviour_tools=None, enforce_available=False, last_activity=None,
                        baseline_error="PermissionError: [Errno 13] Permission denied")
    flat = " ".join(out.split())
    assert "The hook blocks every call to a server it cannot show is approved" in flat, out
    _no_call_held(out, "status, baseline unreadable")


# ── the first run ───────────────────────────────────────────────────────────────────────────────
# These pin the CALL's words ("blocked", never "held"), which the first run says only where a guard
# hook is installed (FOUNDER, 6 Dec 2026, "Ok"): `box` alone has none, so each runs `hooked`.
# tests/test_the_first_run_says_blocked_by_hook_cover.py: the same lines, some agents hooked, and none.


def test_first_run_under_an_agent_says_their_calls_are_blocked(hooked, monkeypatch, capsys):
    monkeypatch.setenv("CLAUDECODE", "1")                    # approving is refused here
    cli._offer_approve_all()
    out = capsys.readouterr().out
    assert "mcpgawk blocks their calls until the person at this machine approves them" in out, out
    _no_call_held(out, "first run, under an agent")


def test_first_run_off_a_terminal_says_their_calls_are_blocked(hooked, capsys):
    cli._offer_approve_all()                                  # no terminal: never asked
    out = capsys.readouterr().out
    assert "their calls are blocked until you approve them" in out, out
    _no_call_held(out, "first run, off a terminal")


def test_first_run_asked_and_answered_no_says_the_calls_stay_blocked(hooked, monkeypatch, capsys):
    _tty(monkeypatch)
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    cli._offer_approve_all()
    out = capsys.readouterr().out
    assert "Every call to these is blocked until you approve them: alpha, beta, gamma." in out, out
    assert "Calls to these 3 servers are blocked until you approve them" in out, out
    _no_call_held(out, "first run, answered no")


def test_first_run_answered_yes_names_what_is_still_blocked(hooked, monkeypatch, capsys):
    """Yes approves what a scan measured. A configured server no scan recorded, and one a scan
    named with no tools, stay blocked, and the lines say so in the call's words."""
    doc = history.load(str(hooked.store))
    doc["servers"]["mcp:epsilon"] = {"aliases": ["epsilon"],
                                     history.AWAITING_APPROVAL: "appeared"}
    history.save(doc, str(hooked.store))
    hooked.found["epsilon"] = {"command": "npx", "args": ["@acme/epsilon-mcp"],
                            "_names": {"claude-code": "epsilon"}}
    hooked.found["zeta"] = {"command": "npx", "args": ["@acme/zeta-mcp"],
                         "_names": {"claude-code": "zeta"}}
    _tty(monkeypatch)
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    cli._offer_approve_all()
    out = capsys.readouterr().out
    assert "Calls to these are still blocked, not measured by a scan yet: zeta." in out, out
    assert "Calls to these are still blocked: epsilon — a scan named it" in out, out
    _no_call_held(out, "first run, answered yes")


# ── the hook, for each kind of block (the real hook, as a process) ──────────────────────────────

def test_the_hook_on_a_server_nobody_approved(tmp_path, monkeypatch):
    m = _machine(tmp_path, monkeypatch, "personal")
    proc, _ = _run(m, "claude", _event("claude", "fresh", "read"))
    said = _said(proc)
    assert "mcpgawk: blocked fresh.read:" in said, said         # the line on stderr
    _no_call_held(said, "the hook, a server nobody approved")


def test_the_hook_on_a_stale_copy_of_the_approvals(tmp_path, monkeypatch):
    m = _machine(tmp_path, monkeypatch, "personal")         # srv approved
    with open(m.store, "a", encoding="utf-8") as f:         # the store changes; its copy does not
        f.write("\n")
    proc, _ = _run(m, "claude", _event("claude", "srv", "read"))
    said = _said(proc)
    assert "blocking the call" in said, said                 # the copy's note, on stderr
    assert "if calls to it are still blocked after that" in said, said   # the person's line
    _no_call_held(said, "the hook, a stale copy")


def test_the_hook_on_input_it_cannot_read(tmp_path, monkeypatch):
    m = _machine(tmp_path, monkeypatch, "personal")
    proc, _ = _run(m, "claude", "not json at all")
    said = _said(proc)
    assert "mcpgawk is blocking" in said and "shows the blocked call" in said, said
    _no_call_held(said, "the hook, unreadable input")


@pytest.mark.skipif(WIN, reason="a mode-000 folder is still searchable on Windows")
def test_the_hook_on_a_machine_whose_set_up_it_cannot_tell(tmp_path, monkeypatch):
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        pytest.skip("root can search a mode-000 folder")
    m = _machine(tmp_path, monkeypatch, "personal")
    os.chmod(m.anchor_dir, 0o000)
    try:
        proc, _ = _run(m, "claude", _event("claude", "srv", "read"))
    finally:
        os.chmod(m.anchor_dir, 0o755)
    said = _said(proc)
    assert "every MCP call is blocked" in said, said
    _no_call_held(said, "the hook, a machine it cannot tell")


def test_the_hook_in_an_organisation_on_a_server_not_on_its_list(tmp_path, monkeypatch):
    m = _machine(tmp_path, monkeypatch, "organisation")
    blocked, said = _call(m, "fresh")
    assert blocked, said
    assert "mcpgawk is blocking fresh.read" in said and "shows what is blocked" in said, said
    _no_call_held(said, "the hook, organisation, a server not on its list")


def test_the_hook_in_an_organisation_with_an_out_of_date_record(tmp_path, monkeypatch):
    m = _machine(tmp_path, monkeypatch, "organisation")
    with open(m.store, "a", encoding="utf-8") as f:         # the store changes; its copy does not
        f.write(" ")
    blocked, said = _call(m, "srv")
    assert blocked, said
    assert "mcpgawk is blocking srv.read: this laptop's record of its servers is out of date" \
        in said, said
    _no_call_held(said, "the hook, organisation, record out of date")


def test_the_hook_in_an_organisation_whose_list_is_not_usable(tmp_path, monkeypatch):
    m = _machine(tmp_path, monkeypatch, "organisation")
    path = org_mode.catalogue_path(m.store)
    signed = json.loads(path.read_text(encoding="utf-8"))   # {"catalogue": ..., "sig": ...}
    signed["catalogue"]["version"] = 99                       # changed after it was signed
    path.write_text(json.dumps(signed), encoding="utf-8")
    blocked, said = _call(m, "srv")
    assert blocked, said
    assert "Every MCP call is blocked until an approver signs a new one." in said, said
    _no_call_held(said, "the hook, organisation, list not usable")


def test_the_last_resort_deny_says_blocked(capsys):
    v = guard_hook._last_resort_verdict("claude")
    said = json.dumps(v.output) + "\n" + "\n".join(v.err)
    assert "so it blocked it" in said and "mcpgawk: blocked this call" in said, said
    _no_call_held(said, "the hook's last-resort deny")


def test_a_deny_whose_message_cannot_be_built_says_blocked(monkeypatch, tmp_path, capsys):
    _in_process(monkeypatch, tmp_path, json.dumps(_event("claude", "srv", "read")))

    def broken(*a, **k):
        raise RuntimeError("no words")
    monkeypatch.setattr(guard_hook, "_describe", broken)
    guard_hook.main(["--format", "claude"])
    err = capsys.readouterr().err
    assert "mcpgawk: blocked srv.read; its message could not be built" in err, err
    _no_call_held(err, "the hook, a deny whose message could not be built")


# ── every string the hook files hold ───────────────────────────────────────────────────────────

def _strings(path: Path) -> list[tuple[int, str]]:
    """(line, text) of every string literal in a module, docstrings left out."""
    src = path.read_text(encoding="utf-8")
    docs: set[int] = set()
    for node in ast.walk(ast.parse(src)):
        body = getattr(node, "body", None)
        if isinstance(body, list):
            for stmt in body:
                if (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant)
                        and isinstance(stmt.value.value, str)):
                    docs.update(range(stmt.lineno, stmt.end_lineno + 1))
    return [(t.start[0], t.string) for t in tokenize.generate_tokens(io.StringIO(src).readline)
            if t.type == tokenize.STRING and t.start[0] not in docs]


@pytest.mark.parametrize("module", ["guard_hook.py", "org_mode.py", "org_guard.py", "org_sign.py",
                                    "org_wrap.py", "org_rescan.py"])   # the last two: review 25 Dec 2026, L8
def test_no_string_the_hook_can_say_calls_a_call_held(module):
    """The hook and the organisation modules it loads: no string in them may say held, holding or
    holds (none of theirs is a server's state)."""
    bad = [f"{module}:{n}: {s[:120]}" for n, s in _strings(SRC / module) if HELD.search(s)]
    assert not bad, bad
