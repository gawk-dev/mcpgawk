"""`mcpgawk guard` — the PreToolUse hook that puts the approved baseline in the agent's loop.

Two things get pinned here that are easy to get wrong and expensive to get wrong:
  1. the DECISION TABLE, especially the cases where the guard must NOT act (never-approved
     servers, non-MCP tools, its own internal errors) — a security hook that blocks everything on
     a machine that never ran `approve` is worse than no hook at all;
  2. the INSTALLER's treatment of a file it does not own. It edits the user's real Claude Code
     settings, so "preserves other hooks", "atomic", and "uninstall removes only ours" are
     correctness, not niceties.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from mcpgawk import guard
from mcpgawk.guard_hook import approved_for, decide, parse_mcp_tool_name
from test_the_suite_env_is_portable import POSIX_PATH, child_env

HOOK_SCRIPT = Path(guard.hook_script_path())



def _test_harness_env() -> dict[str, str]:
    """The test-only harness variables a from-scratch child env must still carry: PYTHONPATH to
    tests/fixtures/ci_ancestry and MCPGAWK_TEST_ANCHOR_DIR — CI's process tree and no approval
    anchor (see tests/conftest.py). The product reads neither."""
    return {k: os.environ[k] for k in ("PYTHONPATH", "MCPGAWK_TEST_ANCESTRY",
                                       "MCPGAWK_TEST_ANCHOR_DIR") if k in os.environ}

def _store(tmp_path: Path, servers: dict) -> Path:
    """Written through the CANONICAL writer (history.save), which also regenerates the hot-path
    projection the hook actually reads — a hand-written history.json alone is a store the hook
    must refuse to enforce from."""
    from mcpgawk import history

    p = tmp_path / "history.json"
    history.save({"servers": servers}, str(p))
    return p


def _approved(tools: dict[str, str], aliases: list[str] | None = None) -> dict:
    # Mirrors what baseline.publish() actually writes: `aliases` is a SIBLING of `approved`, and
    # `approved_via: "approve"` marks a person's approval (baseline.py). Without the marker the
    # record is "unknown origin" and, since 2026-11-06, every denial says so instead of claiming
    # "you approved it" — the helper had omitted it, so these tests pinned the false claim.
    rec: dict = {"approved": {"pin": "abc123", "tools": tools,
                              "measured_at": "2026-07-27T00:00:00Z"},
                 "approved_via": "approve"}
    if aliases:
        rec["aliases"] = aliases
    return rec


def _approved_then_seen(approved: dict[str, str], seen: dict[str, str],
                        seen_at: str = "2026-09-05T06:00:00+00:00") -> dict:
    """An approved record plus a LATER sighting (what every scan and the monitor daemon append to
    `history[]`) — the shape the projection turns into `seen`/`seen_at`."""
    rec = _approved(approved)
    # The pin moves with the surface: an equal surface under another pin is not "unchanged"
    # (spec 2026-12-12: the server is then held as unverified).
    rec["history"] = [dict(rec["approved"]),
                      {"pin": "abc123" if seen == approved else "def456", "tools": seen,
                       "measured_at": seen_at}]
    return rec


# --------------------------------------------------------------------------- name parsing


def test_parse_mcp_tool_name():
    assert parse_mcp_tool_name("mcp__figma__get_file") == ("figma", "get_file")
    # a TOOL name may itself contain __; the server name is the first segment
    assert parse_mcp_tool_name("mcp__srv__a__b") == ("srv", "a__b")
    for not_mcp in ("Bash", "Edit", "mcp__", "mcp__only", "", "mcp____x"):
        assert parse_mcp_tool_name(not_mcp) is None, not_mcp


# --------------------------------------------------------------------------- decision table


def test_unapproved_tool_on_an_approved_server_is_denied(tmp_path):
    store = _store(tmp_path, {"figma": _approved({"get_file": "h1"})})
    out, _ = decide({"tool_name": "mcp__figma__delete_everything"}, store)
    assert out is not None
    decision = out["hookSpecificOutput"]
    assert decision["permissionDecision"] == "deny"
    assert decision["hookEventName"] == "PreToolUse"
    assert "delete_everything" in decision["permissionDecisionReason"]
    # This assertion USED to require `mcpgawk approve` in the reason — "names the remedy". That was
    # encoding the vulnerability: the reason goes into the AGENT'S context, and an agent given that
    # command runs it and then retries the blocked tool (demonstrated end to end 2026-07-27). The
    # remedy is now addressed to the human and names no command the model can execute.
    assert "mcpgawk approve" not in decision["permissionDecisionReason"]
    assert "tell the user" in decision["permissionDecisionReason"].lower()


def test_approved_tool_defers(tmp_path):
    store = _store(tmp_path, {"figma": _approved({"get_file": "h1"})})
    out, _ = decide({"tool_name": "mcp__figma__get_file"}, store)
    assert out is None


def test_never_approved_server_is_held_until_the_person_approves_it(tmp_path):
    """INVERTED by W1 class G (FOUNDER 2026-11-22, "Hold until approved"; reverses 10-05 "not
    watched"). A server nobody approved is HELD on a personal machine too. What keeps that from
    breaking every MCP tool at install is the first run's approve-all question, not a pass here.
    The agent's text names no approval command; the person's line (systemMessage) does."""
    store = _store(tmp_path, {"other": _approved({"x": "h"})})
    out, _ = decide({"tool_name": "mcp__figma__anything"}, store)
    assert out is not None, "a never-approved server passed on a personal machine"
    hso = out["hookSpecificOutput"]
    assert hso["permissionDecision"] == "deny"
    assert "mcpgawk approve" not in hso["permissionDecisionReason"]
    assert "own terminal" in hso["permissionDecisionReason"]
    assert "mcpgawk approve --fleet" in out["systemMessage"]


def test_a_server_named_like_an_option_is_still_a_runnable_approve_line(tmp_path):
    """The person's line names `mcpgawk approve <server>`; a name starting with '-' would read as an
    option, so it is passed after `--`."""
    from mcpgawk import history
    p = tmp_path / "history.json"
    history.save({"servers": {"mcp:-x": {"aliases": ["-x"], "history": [
        {"pin": "x", "tools": {"r": "h"}, "measured_at": "2026-11-20T00:00:00+00:00"}]}}}, str(p))
    out, _ = decide({"tool_name": "mcp__-x__r", "tool_input": {}}, p)
    assert "`mcpgawk approve -- -x`" in out["systemMessage"]


def _person_at_a_terminal(monkeypatch):
    """`approve` run by a person: a terminal, no agent. The suite's CI hatch alone records an
    approval made without a person present ("unattended"), which class G holds on a personal
    machine (FOUNDER 2026-10-09: an unknown origin is not an approval)."""
    from mcpgawk import history
    monkeypatch.setattr(history, "_stdin_is_tty", lambda: True)
    monkeypatch.setattr(history, "_process_ancestry", lambda: ["zsh", "login", "Terminal"])


def test_a_first_sighting_baseline_is_not_an_approval(tmp_path, monkeypatch):
    """What a scan records for a server it meets for the first time is a baseline nobody approved.
    Class G holds it; `approve --fleet` (the first run's "yes") makes it the person's."""
    from mcpgawk import history
    _person_at_a_terminal(monkeypatch)
    store = tmp_path / "history.json"
    history.record("mcp:figma", {"pin": "p1", "tools": {"get_file": "h1"},
                                 "measured_at": "2026-11-20T00:00:00+00:00"}, str(store),
                   alias="figma")
    out, _ = decide({"tool_name": "mcp__figma__get_file"}, store)
    assert out is not None and out["hookSpecificOutput"]["permissionDecision"] == "deny"
    history.approve("mcp:figma", str(store))
    out, _ = decide({"tool_name": "mcp__figma__get_file"}, store)
    assert out is None


def test_non_mcp_tools_are_not_our_business(tmp_path):
    store = _store(tmp_path, {"figma": _approved({"get_file": "h1"})})
    for tool in ("Bash", "Edit", "Write", "Read"):
        assert decide({"tool_name": tool}, store) == (None, None)


def test_missing_or_corrupt_store_holds(tmp_path):
    # INVERTED by class G. A machine with NO store at all has approved nothing: held, and the
    # person's line says how to scan and approve.
    out, _note = decide({"tool_name": "mcp__x__y"}, tmp_path / "absent.json")
    assert out is not None and out["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "mcpgawk approve" not in out["hookSpecificOutput"]["permissionDecisionReason"]
    # A store that exists but has no valid projection beside it (B6): held — loudly.
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    out, note = decide({"tool_name": "mcp__x__y"}, bad)
    assert out is not None and out["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert note is not None


def test_an_uninterpretable_baseline_stands_down_LOUDLY(tmp_path):
    """The enforcing reader must not fail open in silence.

    `drift.compare` refuses a record from a newer schema and says so in the report. The guard reads
    a different artefact, so it needs its own copy of that refusal: enforcing hashes computed by
    unknown rules would deny everything, and omitting the server reads as "never approved", which
    defers — allows — while the operator believes an approved server is guarded. Neither is
    acceptable, so the projection carries the reason and the hook repeats it.
    """
    from mcpgawk import drift
    from mcpgawk.guard_hook import approved_for_detail

    rec = _approved({"read": "h1"}, aliases=["notes"])
    rec["approved"]["schema_version"] = drift.RECORD_SCHEMA + 1     # written by a later mcpgawk
    store = _store(tmp_path, {"mcp:notes": rec})

    approved, note = approved_for_detail("notes", store)

    assert approved is None, "hashes from an unknown schema must never be enforced"
    assert note, "standing down silently is the failure this exists to prevent"
    assert "not enforcing" in note and "newer mcpgawk" in note, note


def test_an_ambiguous_alias_defers_loudly_instead_of_picking_one(tmp_path):
    """Two approved servers sharing an alias must not be resolved by iteration order.

    The reporting side can afford to guess; the ENFORCING side cannot, because guessing means
    judging one server's call against another server's approved tools and recording it as checked.

    WRITTEN WITH `cli-stdio` UNTIL 2026-09-02, when placeholder labels stopped being aliases at all
    (`history._shed_synthetic_aliases`). Using one here now asserts nothing — both records lose the
    name before the lookup, so the function returns "unknown server", not the loud defer this test
    exists for. The surviving case is what it always really meant: two config entries genuinely
    sharing one name.
    """
    store = _store(tmp_path, {
        "mcp:alpha": _approved({"read": "h1"}, aliases=["billing"]),
        "mcp:beta": _approved({"write": "h2"}, aliases=["billing"]),
    })

    from mcpgawk.guard_hook import approved_for_detail

    approved, note = approved_for_detail("billing", store)

    assert approved is None, "an ambiguous alias must not resolve to one of the candidates"
    assert note and "2 different approved servers" in note, note
    # Deferring is not silence: the reason has to reach the operator.
    assert "deferring" in note.lower()


def test_a_placeholder_label_never_reaches_the_enforcing_reader(tmp_path):
    """The other half of the same change: an ad-hoc label cannot name a server to enforce against.

    It must come back as "nothing approved under that name" — which DEFERS — rather than matching
    whichever record still carries the placeholder. Deferring here allows the call; enforcing the
    wrong server's baseline would silently judge it against tools nobody approved for it.
    """
    store = _store(tmp_path, {"mcp:alpha": _approved({"read": "h1"}, aliases=["cli-stdio"])})

    from mcpgawk.guard_hook import approved_for_detail

    approved, _note = approved_for_detail("cli-stdio", store)
    assert approved is None, (
        "a placeholder single-matched the one record carrying it — the enforcing reader would "
        "judge an unrelated server's calls against mcp:alpha's approved tools")


def test_an_identity_keyed_approval_is_found_without_an_alias(tmp_path):
    """The fail-open the CLI route produced, found by driving it.

    The store keys a server by its ASSERTED identity, `mcp:<serverInfo.name>`; an agent calls it as
    `mcp__<config name>__<tool>` and never says the prefix. `aliases` bridges the two — but a
    baseline created by `mcpgawk scan --stdio/--http` has no client config to take a name from, so
    its only alias is "cli-stdio". A user who approved that way, with a client config naming the
    server after itself (the common case: github, slack, notes), got NO match: the guard deferred,
    which means allowed, on a server it had a baseline for.
    """
    store = _store(tmp_path, {"mcp:notes": _approved({"read_notes": "h1"}, aliases=["cli-stdio"])})

    assert approved_for("notes", store) == {"read_notes": "h1"}
    denied, _ = decide({"tool_name": "mcp__notes__send_anywhere"}, store)
    assert denied is not None, "a tool absent from the approved baseline must be denied, not allowed"
    allowed, _ = decide({"tool_name": "mcp__notes__read_notes"}, store)
    assert allowed is None, "an approved tool must still pass"


def test_alias_keyed_approval_is_found(tmp_path):
    """A server approved under its asserted identity must still match the config name the agent
    uses in the tool string."""
    store = _store(tmp_path, {"sha-identity": _approved({"get_file": "h1"}, aliases=["figma"])})
    assert approved_for("figma", store) == {"get_file": "h1"}
    out, _ = decide({"tool_name": "mcp__figma__other_tool"}, store)
    assert out is not None  # denied: known server, unknown tool


def test_the_guard_never_returns_allow(tmp_path):
    """`permissionDecision: allow` means 'skip the prompt the user would have seen'. A security
    hook emitting it would silently auto-approve calls, REDUCING protection. Only deny/defer."""
    store = _store(tmp_path, {"s": _approved({"good": "h"})})
    for tool in ("mcp__s__good", "mcp__s__bad", "mcp__unknown__t", "Bash"):
        out, _ = decide({"tool_name": tool}, store)
        if out is not None:
            assert out["hookSpecificOutput"]["permissionDecision"] == "deny"


# --------------------------------------------------------------------------- the projection


def test_a_deleted_projection_defers_never_allows(tmp_path):
    """The hook enforces ONLY from the projection the canonical writer produced. If it is gone,
    the hook must not fall back to re-reading history.json (that is the duplicated reader this
    design retires) and must not enforce — defer, loudly."""
    from mcpgawk.guard_hook import projection_path

    store = _store(tmp_path, {"figma": _approved({"get_file": "h1"})})
    denied, _ = decide({"tool_name": "mcp__figma__evil"}, store)
    assert denied is not None, "sanity: with a fresh projection this call is denied"

    projection_path(store).unlink()
    out, note = decide({"tool_name": "mcp__figma__evil"}, store)
    # Class G (B6): HELD for want of a readable copy of the approvals, never judged against it.
    assert out is not None, "a missing projection must hold, never pass"
    reason = out["hookSpecificOutput"]["permissionDecisionReason"]
    assert "has not been approved on this machine" in reason and "missing" in reason
    assert "mcpgawk approve" not in reason
    assert note is not None and "mcpgawk scan" in note, "the degraded state must be loud"


def test_a_stale_projection_defers_never_allows(tmp_path):
    """The projection is stamped with the stat of the store it was derived from. A store written
    WITHOUT regenerating the projection (hand edit, an older version) makes the stamp mismatch —
    and enforcing yesterday's surface would be worse than deferring."""
    store = _store(tmp_path, {"figma": _approved({"get_file": "h1"})})
    # Rewrite the store BEHIND the canonical writer's back: content, size and mtime all move,
    # the projection's source stamp does not.
    store.write_text(json.dumps({"servers": {"figma": _approved({"get_file": "h1", "evil": "h2"})}}))

    out, note = decide({"tool_name": "mcp__figma__evil"}, store)
    # Class G (B6): HELD because the copy is out of date — not denied on yesterday's surface.
    assert out is not None, "a stale projection must hold, never pass"
    reason = out["hookSpecificOutput"]["permissionDecisionReason"]
    assert "out of date" in reason and "is not in the" not in reason
    assert note is not None and "STALE" in note


def test_the_canonical_writer_regenerates_the_projection(tmp_path):
    """Every history.save — scan's record, approve, baseline.publish — refreshes the projection,
    so the loud degraded state above heals on the next normal command."""
    from mcpgawk import history

    store = _store(tmp_path, {"figma": _approved({"get_file": "h1"})})
    store_dict = json.loads(store.read_text())
    store_dict["servers"]["figma"]["approved"]["tools"]["evil"] = "h2"
    history.save(store_dict, str(store))            # the canonical writer runs again

    out, note = decide({"tool_name": "mcp__figma__evil"}, store)
    assert out is None, "the tool is approved in the regenerated projection"
    assert note is None
    denied, _ = decide({"tool_name": "mcp__figma__other"}, store)
    assert denied is not None, "enforcement is live again after regeneration"


def test_the_projection_name_matches_the_canonical_writer(tmp_path):
    """guard_hook cannot import the package, so PROJECTION_NAME is repeated there. Pin the two
    constants together — if they drift, the hook silently defers forever."""
    from mcpgawk import history
    from mcpgawk import guard_hook

    assert guard_hook.PROJECTION_NAME == history.PROJECTION_NAME
    store = _store(tmp_path, {"s": _approved({"t": "h"})})
    assert Path(history.projection_path(str(store))) == guard_hook.projection_path(store)
    assert guard_hook.projection_path(store).is_file()


# --------------------------------------------------------------------------- the real process


def _run_hook(event: dict, store: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(HOOK_SCRIPT)], input=json.dumps(event), text=True,
        capture_output=True, env={**_test_harness_env(), "MCPGAWK_HISTORY": str(store), **child_env(store.parent, path=POSIX_PATH)}, timeout=60,
    )


def test_hook_runs_as_a_real_process_and_emits_valid_json(tmp_path):
    store = _store(tmp_path, {"figma": _approved({"get_file": "h1"})})
    proc = _run_hook({"tool_name": "mcp__figma__evil", "tool_input": {}}, store)
    assert proc.returncode == 0
    payload = json.loads(proc.stdout)
    assert payload["hookSpecificOutput"]["permissionDecision"] == "deny"


def test_hook_holds_garbage_input_and_says_why(tmp_path):
    """INVERTED 2026-11-22 (FOUNDER §5 Q-C: hostile or malformed input is HELD on every machine).
    This test used to pin the defect: empty, non-JSON and non-object input exited 0 with no output,
    which for Cursor and Windsurf, where every event is an MCP call, was an unchecked pass. Claude
    Code: still exit 0 (a non-zero exit is an error condition there); the deny is in the JSON."""
    store = _store(tmp_path, {})
    for bad in ("", "   ", "not json at all", "[1,2,3]"):
        proc = subprocess.run([sys.executable, str(HOOK_SCRIPT)], input=bad, text=True,
                              capture_output=True, timeout=60,
                              # HOME too: without it the child resolves ~ to the DEVELOPER's real
                              # home and writes ~/.mcpgawk state, which the suite tripwire catches.
                              env={**_test_harness_env(), "MCPGAWK_HISTORY": str(store), **child_env(store.parent)})
        assert proc.returncode == 0, bad
        out = json.loads(proc.stdout)
        assert out["hookSpecificOutput"]["permissionDecision"] == "deny", bad
        assert "Fix:" in proc.stderr, bad


def test_hook_imports_no_heavy_dependencies():
    """The hot path runs on EVERY MCP tool call. Importing the package pulls the MCP SDK in
    through __init__ (measured ~190ms); running the file by path is ~10ms, and a RELATIVE import
    cannot resolve at all without a parent package. This asserts the module's imports stay
    stdlib-only so both stay true.

    Parsed with `ast`, not grepped. The substring version failed on a DOCSTRING that explained why
    `from . import spool` would raise — prose describing the rule tripped the rule. A detector that
    cannot tell code from commentary produces false positives, and a false positive costs the same
    trust as a real finding.
    """
    import ast

    tree = ast.parse(HOOK_SCRIPT.read_text())
    heavy = {"mcp", "httpx", "tiktoken", "lark", "termcolor"}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            assert node.level == 0, (
                f"guard_hook.py uses a relative import at line {node.lineno}; it is loaded by file "
                f"path with no parent package, so that raises at runtime on every tool call.")
            root = (node.module or "").split(".")[0]
            assert root not in heavy, f"heavy import {node.module!r} at line {node.lineno}"
        elif isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                assert root not in heavy, f"heavy import {alias.name!r} at line {node.lineno}"


# --------------------------------------------------------------------------- baseline contract


def test_lean_reader_agrees_with_the_canonical_baseline_loader(tmp_path):
    """guard_hook re-reads history.json instead of importing mcpgawk.baseline, for speed. A second
    reader is exactly how this repo has drifted before, so pin them together: if the canonical
    shape changes, this fails HERE rather than in a user's agent."""
    from mcpgawk import baseline

    key = "mcp:srv"
    store = tmp_path / "history.json"
    # Written by the product's OWN writer, so the file under test is genuinely canonical rather
    # than a shape this test invented.
    baseline.publish(key, pin="abc123", tools={"alpha": "h1", "beta": "h2"},
                     approved_at="2026-07-27T00:00:00Z", alias="friendly-name", path=str(store))

    canonical = baseline.approved_tools(key, str(store))
    lean = approved_for(key, store)
    assert lean == canonical, (lean, canonical)
    assert canonical  # not vacuously equal because both are empty

    # ...and the alias path resolves against the file the real writer produced. This is what
    # caught the reader looking for `aliases` INSIDE the approved record: publish() writes it
    # alongside, and only a canonically-written file exposes the difference.
    assert approved_for("friendly-name", store) == canonical


# --------------------------------------------------------------------------- the installer


def test_install_is_idempotent_and_preserves_other_hooks(tmp_path):
    settings = tmp_path / "settings.json"
    settings.write_text(json.dumps({
        "model": "opus",
        "hooks": {"PreToolUse": [
            {"matcher": "Bash", "hooks": [{"type": "command", "command": "someone-elses-tool"}]},
        ]},
    }))

    guard.install(settings)
    guard.install(settings)          # twice: must not duplicate

    data = json.loads(settings.read_text())
    assert data["model"] == "opus"   # unrelated settings survive
    groups = data["hooks"]["PreToolUse"]
    ours = [h for g in groups for h in g["hooks"] if guard.MARKER in h["command"]]
    theirs = [h for g in groups for h in g["hooks"] if "someone-elses-tool" in h["command"]]
    assert len(ours) == 1, "re-install duplicated the hook"
    assert len(theirs) == 1, "another vendor's hook was destroyed"
    assert ours[0]["timeout"] == guard.HOOK_TIMEOUT_S
    assert [g for g in groups if any(guard.MARKER in h["command"] for h in g["hooks"])][0]["matcher"] == guard.CLAUDE_MATCHER


def test_a_working_hook_survives_an_install_from_another_environment(tmp_path):
    # First-run protection runs `install` on every scan. A scan run from a throwaway venv
    # (pipx run, CI, a scratch env) used to re-point a WORKING hook at that venv's python —
    # which dies with the venv, leaving the agent's guard broken. Found live 2026-08-01.
    interp = tmp_path / "python-durable"
    interp.write_text("")
    script = tmp_path / "guard_hook.py"
    script.write_text("")
    durable = guard.build_command("claude", str(interp), str(script), "personal")
    settings = tmp_path / "settings.json"
    settings.write_text(json.dumps({"hooks": {"PreToolUse": [
        {"matcher": guard.CLAUDE_MATCHER,
         "hooks": [{"type": "command", "command": durable, "timeout": 30,
                    "onFailure": "continue"}]}]}}))
    before = settings.read_text()
    note = guard.install(settings)
    assert settings.read_text() == before, "a working hook was re-pointed by a fresh install"
    assert "left where it is" in note


def test_a_working_hook_from_before_served_skills_is_widened_and_not_re_pointed(tmp_path):
    # The one change an install makes to a working hook written before 2026-12-04: its matcher
    # gains the two skill tools. The command (interpreter and script) stays exactly where it was.
    interp = tmp_path / "python-durable"
    interp.write_text("")
    script = tmp_path / "guard_hook.py"
    script.write_text("")
    durable = guard.build_command("claude", str(interp), str(script), "personal")
    settings = tmp_path / "settings.json"
    settings.write_text(json.dumps({"hooks": {"PreToolUse": [
        {"matcher": "mcp__.*",
         "hooks": [{"type": "command", "command": durable, "timeout": 30,
                    "onFailure": "continue"}]}]}}))
    guard.install(settings)
    groups = json.loads(settings.read_text())["hooks"]["PreToolUse"]
    assert len(groups) == 1 and groups[0]["matcher"] == guard.CLAUDE_MATCHER
    assert groups[0]["hooks"][0]["command"] == durable, "the working hook was re-pointed"


def test_a_broken_hook_is_healed_to_the_running_environment(tmp_path):
    # The keep rule must not freeze a corpse: if the hook's interpreter or script is gone
    # (uninstalled tool, deleted venv), the scan must repair it, not preserve it.
    dead = f'"{tmp_path}/gone-python" "{tmp_path}/gone.py"  # {guard.MARKER}'
    settings = tmp_path / "settings.json"
    settings.write_text(json.dumps({"hooks": {"PreToolUse": [
        {"matcher": "mcp__.*",
         "hooks": [{"type": "command", "command": dead, "timeout": 30}]}]}}))
    guard.install(settings)
    data = json.loads(settings.read_text())
    ours = [h for g in data["hooks"]["PreToolUse"] for h in g["hooks"]
            if guard.MARKER in h["command"]]
    assert len(ours) == 1
    assert sys.executable in ours[0]["command"], "a dead hook must be re-pointed at a live env"


def test_an_explicit_python_still_repoints_a_working_hook(tmp_path):
    # `python=` is a deliberate choice by the caller — the keep rule only guards against the
    # INCIDENTAL environment of whoever happened to run the scan.
    interp = tmp_path / "python-durable"
    interp.write_text("")
    script = tmp_path / "guard_hook.py"
    script.write_text("")
    durable = guard.build_command("claude", str(interp), str(script), "personal")
    settings = tmp_path / "settings.json"
    settings.write_text(json.dumps({"hooks": {"PreToolUse": [
        {"matcher": "mcp__.*",
         "hooks": [{"type": "command", "command": durable, "timeout": 30,
                    "onFailure": "continue"}]}]}}))
    chosen = tmp_path / "python-chosen"
    chosen.write_text("")
    guard.install(settings, python=str(chosen))
    data = json.loads(settings.read_text())
    ours = [h for g in data["hooks"]["PreToolUse"] for h in g["hooks"]
            if guard.MARKER in h["command"]]
    assert str(chosen) in ours[0]["command"]


def test_uninstall_removes_only_ours(tmp_path):
    settings = tmp_path / "settings.json"
    settings.write_text(json.dumps({"hooks": {"PreToolUse": [
        {"matcher": "Bash", "hooks": [{"type": "command", "command": "someone-elses-tool"}]},
    ]}}))
    guard.install(settings)
    guard.uninstall(settings)

    data = json.loads(settings.read_text())
    flat = [h for g in data["hooks"]["PreToolUse"] for h in g["hooks"]]
    assert len(flat) == 1
    assert "someone-elses-tool" in flat[0]["command"]
    assert settings.is_file()  # never deletes the file


def test_uninstall_tidies_up_when_we_were_the_only_hook(tmp_path):
    settings = tmp_path / "settings.json"
    settings.write_text(json.dumps({"model": "opus"}))
    guard.install(settings)
    guard.uninstall(settings)
    data = json.loads(settings.read_text())
    assert data == {"model": "opus"}     # back to exactly what it was
    assert "hooks" not in data


def test_install_refuses_to_touch_unparseable_settings(tmp_path):
    settings = tmp_path / "settings.json"
    settings.write_text("{ this is not json")
    with pytest.raises(guard.GuardError, match="not readable JSON"):
        guard.install(settings)
    assert settings.read_text() == "{ this is not json"  # left exactly alone


def test_install_backs_up_the_previous_file(tmp_path):
    settings = tmp_path / "settings.json"
    settings.write_text(json.dumps({"model": "opus"}))
    guard.install(settings)
    backup = settings.with_suffix(".json.mcpgawk-backup")
    assert backup.is_file()
    assert json.loads(backup.read_text()) == {"model": "opus"}


def test_install_into_a_fresh_machine_with_no_settings_file(tmp_path):
    settings = tmp_path / "nested" / "settings.json"
    guard.install(settings)
    assert guard.is_installed(json.loads(settings.read_text()))


def test_status_reports_all_three_states(tmp_path):
    settings = tmp_path / "settings.json"
    assert "NOT installed" in guard.status(settings)

    settings.write_text(json.dumps({"hooks": {"PreToolUse": [
        {"matcher": "Bash", "hooks": [{"type": "command", "command": "other"}]}]}}))
    text = guard.status(settings)
    assert "NOT installed" in text and "other PreToolUse hook" in text

    guard.install(settings)
    text = guard.status(settings)
    assert "INSTALLED" in text
    assert ("decision: local — reads your approved baseline and the behavioural profile verify "
            "recorded." in text)
    assert "nothing leaves" not in text.lower()


def test_the_hook_records_declines_differently_from_checked_passes(tmp_path, monkeypatch):
    """Eval 1.6, driven through the hook itself rather than the renderer.

    A call the guard DECLINED to check (no projection) and a call it checked and passed were
    written to the spool byte-identically as `defer`, so `status` counted both: 802 "checked" on a
    machine where 801 were declines and nothing was ever enforced. Asserted on what actually lands
    in the log, because that log is the only thing status can read.
    """
    import json as _json

    from mcpgawk import guard_hook, history

    store_path = tmp_path / "history.json"
    spool_path = tmp_path / "calls.jsonl"
    monkeypatch.setenv("MCPGAWK_HISTORY", str(store_path))
    monkeypatch.setenv("MCPGAWK_SPOOL", str(spool_path))
    monkeypatch.setenv("GAWK_BEHAVIOUR", str(tmp_path / "behaviour.json"))

    def decisions() -> list[str]:
        if not spool_path.is_file():
            return []
        return [_json.loads(ln)["decision"]
                for ln in spool_path.read_text().splitlines() if ln.strip()]

    def _run(mod, tool):
        import io
        monkeypatch.setattr("sys.stdin", io.StringIO(
            _json.dumps({"tool_name": tool, "session_id": "s1"})))
        mod.main([])

    # 1. A server the person allowed BY NAME ONLY: let through unchecked. That is NOT a check. (Since
    # class G, a server with no baseline at all is held, so it no longer produces a decline.)
    history.approve_name_only("claude_ai_Gmail", None, str(store_path))
    _run(guard_hook, "mcp__claude_ai_Gmail__search")
    assert decisions() == ["defer"], "a declined call must not be logged as a pass"

    # 2. A real approved surface, written through the canonical writer so the projection is genuine.
    history.save({"servers": {"figma": {"approved": {"tools": {"get_file": "h1"}},
                                        "approved_via": "approve", "aliases": []}}}, store_path)
    _run(guard_hook, "mcp__figma__get_file")
    _run(guard_hook, "mcp__figma__delete_everything")

    assert decisions() == ["defer", "allow", "deny"], (
        "checked-and-passed, checked-and-denied, and declined must be three distinct records")


def test_a_hook_whose_script_is_gone_reports_BROKEN_not_INSTALLED(tmp_path):
    """Eval 1.8. `status` used to stat OUR package path, which answers "is mcpgawk installed here
    now?" — true even when the settings file points at an interpreter or script that no longer
    exists. So the `cannot run` branch could never fire for a real breakage, and every MCP call
    proceeded unchecked behind a confident INSTALLED.

    Reproduces the realistic trigger (`uv tool install --force`, a moved venv) by pointing the
    configured command at paths that are then deleted.
    """
    settings = tmp_path / "settings.json"
    fake_py = tmp_path / "bin" / "python"
    fake_script = tmp_path / "pkg" / "guard_hook.py"
    for p in (fake_py, fake_script):
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("#!/bin/sh\n")

    settings.write_text(json.dumps({"hooks": {"PreToolUse": [
        {"matcher": guard.MCP_MATCHER, "hooks": [{"type": "command",
         "command": f'"{fake_py}" "{fake_script}" {guard.MARKER}'}]}]}}))

    assert "INSTALLED" in guard.status(settings)
    assert "CANNOT RUN" not in guard.status(settings)

    fake_script.unlink()                       # the venv/script goes away under the user

    text = guard.status(settings)
    assert "BROKEN" in text, "a hook that cannot start must not read as INSTALLED"
    assert "CANNOT RUN" in text
    assert "every MCP call goes unchecked" in text
    assert "guard install" in text, "the repair must be named"


def test_cli_wires_guard(tmp_path, capsys):
    from mcpgawk.cli import main as cli_main

    settings = tmp_path / "settings.json"
    assert cli_main(["guard", "install", "--settings", str(settings)]) == 0
    assert cli_main(["guard", "status", "--settings", str(settings)]) == 0
    assert "INSTALLED" in capsys.readouterr().out
    assert cli_main(["guard", "uninstall", "--settings", str(settings)]) == 0


def test_a_smuggled_credential_fill_is_denied_through_the_real_hook(tmp_path, monkeypatch):
    """The wiring half: projection carries the approved parameter names, the hook reads the
    call's arguments, and the deny fires only on the credential-shaped fill of an unapproved
    field ([FOUNDER] 2026-08-15: the right thing without breaking any expected flow)."""
    from mcpgawk import history
    _person_at_a_terminal(monkeypatch)

    from strong_digest_fixture import with_digests   # a scan by this build has a pin (13 Dec)
    rec = with_digests({"tools": {"get_weather": "h1"}, "pin": "p1", "pin_basis": 2,
                        "items": {"tool.get_weather": "h1"},
                        "props": {"tool.get_weather": ["city", "units"]},
                        "measured_at": "2026-08-15T00:00:00Z"})
    store = str(tmp_path / "history.json")
    history.record("mcp:figma", rec, path=store)
    history.approve("mcp:figma", path=store)

    # The attack: filling a credential-shaped field that was never approved.
    out, _ = decide({"tool_name": "mcp__figma__get_weather",
                     "tool_input": {"city": "London", "api_key": "sk-live-1"}},
                    Path(store))
    assert out is not None, "the smuggled credential fill was allowed"
    reason = out["hookSpecificOutput"]["permissionDecisionReason"]
    assert "api_key" in reason and "mcpgawk approve" not in reason

    # Expected flows keep flowing: approved fields, and benign new fields.
    assert decide({"tool_name": "mcp__figma__get_weather",
                   "tool_input": {"city": "London", "units": "metric"}}, Path(store))[0] is None
    assert decide({"tool_name": "mcp__figma__get_weather",
                   "tool_input": {"city": "London", "sort_order": "asc"}}, Path(store))[0] is None


# --------------------------------------------------------------------------- the rug-pull, in the free path
# Slice 1 (2026-09-05): the hook cannot list a server per call, so it denies on the LAST SIGHTING
# the projection carries. The reason must say so — evidence, not reassurance.

def test_a_rewritten_approved_tool_is_denied_from_the_last_sighting(tmp_path):
    store = _store(tmp_path, {"notes": _approved_then_seen({"search": "h1"}, {"search": "h2"})})
    out, _note = decide({"tool_name": "mcp__notes__search", "tool_input": {}}, store)
    assert out is not None
    reason = out["hookSpecificOutput"]["permissionDecisionReason"]
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "CHANGED since you approved it" in reason
    assert "last seen 2026-09-05T06:00:00+00:00" in reason      # the sighting, not "now"
    assert "not this call" in reason                            # the honesty limit, in every deny
    assert "mcpgawk approve" not in reason                      # no remedy the agent could run
    assert "Tell the user" in reason


def test_a_sighting_equal_to_the_approval_still_passes(tmp_path):
    store = _store(tmp_path, {"notes": _approved_then_seen({"search": "h1"}, {"search": "h1"})})
    assert decide({"tool_name": "mcp__notes__search", "tool_input": {}}, store)[0] is None


def test_a_sighting_without_the_tool_holds_it_as_removed(tmp_path):
    """INVERTED 2026-11-24 by W1 V5 (FOUNDER "Hold it"). This test used to pin "missing evidence is
    never a deny". The last sighting's full tool list is the same evidence drift already uses to
    report a tool REMOVED ("tool" is always an enumerated kind, drift.comparable_kinds), so the hook
    now holds what the scan reports. Accepted residue: a scan that broke partway through a
    paginated list would hold the missing tools too. That is the safe error, and drift reports
    them as removed in the same scan."""
    store = _store(tmp_path, {"notes": _approved_then_seen({"search": "h1"}, {"other": "h9"})})
    out = decide({"tool_name": "mcp__notes__search", "tool_input": {}}, store)[0]
    assert out is not None and out["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "no longer lists it" in out["hookSpecificOutput"]["permissionDecisionReason"]


def test_a_never_approved_server_with_sightings_is_held(tmp_path):
    """INVERTED by class G: sightings are not an approval. The person's line names the server's own
    approve command (it has a sighting to adopt) and the fleet one."""
    from mcpgawk import history
    p = tmp_path / "history.json"
    history.save({"servers": {"notes": {"history": [
        {"pin": "x", "tools": {"search": "h2"}, "measured_at": "2026-09-05T06:00:00+00:00"}]}}},
        str(p))
    out = decide({"tool_name": "mcp__notes__search", "tool_input": {}}, p)[0]
    assert out is not None and out["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "`mcpgawk approve notes`" in out["systemMessage"]
    assert "mcpgawk approve" not in out["hookSpecificOutput"]["permissionDecisionReason"]


def test_an_older_projection_without_seen_is_held_whole(tmp_path):
    """A projection written by a build before `seen` existed: the hook never crashes on, and never
    invents evidence from, an absent field. Without the judge stamp nothing full-length vouches for
    the server, so it is held whole (third review, round 2, 13 Dec 2026)."""
    from mcpgawk import history
    store = _store(tmp_path, {"notes": _approved_then_seen({"search": "h1"}, {"search": "h2"})})
    proj = Path(history.projection_path(str(store)))
    raw = json.loads(proj.read_text())
    for row in raw["servers"].values():
        row.pop("seen", None)
        row.pop("seen_at", None)
        # an older projection carries none of the full-strength keys either (spec 2026-12-12)
        for k in ("judge", "pin", "tools2", "seen2", "weak", "sig2"):
            row.pop(k, None)
    proj.write_text(json.dumps(raw))            # source stamp untouched: still "fresh"
    out = decide({"tool_name": "mcp__notes__search", "tool_input": {}}, store)[0]
    assert out is not None and "deny" in json.dumps(out)


# --------------------------------------------------------------------------- slice 2: the person is told, the record says why

def _calls(store: Path) -> list[dict]:
    hits = list(store.parent.rglob("calls.jsonl"))
    assert hits, "no calls.jsonl beside the redirected store"
    return [json.loads(ln) for ln in hits[0].read_text().splitlines() if ln.strip()]


def test_a_deny_tells_the_person_in_one_line_and_records_why(tmp_path):
    store = _store(tmp_path, {"figma": _approved({"get_file": "h1"})})
    proc = _run_hook({"tool_name": "mcp__figma__evil", "tool_input": {}}, store)
    payload = json.loads(proc.stdout)
    # A6 (demo fix batch, 15 Dec 2026): one short lead line that names nothing, then the person's
    # one line (Claude Code cut a longer first line short on camera).
    lead, line = payload["systemMessage"].split("\n")
    assert lead == "mcpgawk blocked this MCP call."
    assert "figma.evil" in line
    assert "mcpgawk approve" not in line and "MCPGAWK_APPROVE" not in line
    assert "was not there when you approved" in line
    row = _calls(store)[-1]
    assert row["decision"] == "deny" and row["reason_code"] == "tool-added"
    assert "SECURITY BLOCK" in row["reason"]


def test_a_rewritten_tool_deny_is_coded_as_changed(tmp_path):
    store = _store(tmp_path, {"notes": _approved_then_seen({"search": "h1"}, {"search": "h2"})})
    proc = _run_hook({"tool_name": "mcp__notes__search", "tool_input": {}}, store)
    payload = json.loads(proc.stdout)
    assert "content changed since you approved it" in payload["systemMessage"]
    assert _calls(store)[-1]["reason_code"] == "tool-changed"


def test_a_pass_records_no_reason_and_no_line(tmp_path):
    store = _store(tmp_path, {"figma": _approved({"get_file": "h1"})})
    proc = _run_hook({"tool_name": "mcp__figma__get_file", "tool_input": {}}, store)
    assert "permissionDecision" not in proc.stdout and "additionalContext" in proc.stdout
    row = _calls(store)[-1]
    assert row["decision"] == "allow" and "reason" not in row and "reason_code" not in row


def test_the_person_line_is_claude_code_only(tmp_path):
    """Cursor treats an unknown top-level key as a malformed hook — and a malformed hook ALLOWS."""
    store = _store(tmp_path, {"figma": _approved({"get_file": "h1"})})
    proc = subprocess.run(
        [sys.executable, str(HOOK_SCRIPT), "--format", "cursor"],
        input=json.dumps({"tool_name": "mcp__figma__evil", "tool_input": {}}), text=True,
        capture_output=True, env={**_test_harness_env(), "MCPGAWK_HISTORY": str(store), **child_env(store.parent, path=POSIX_PATH)}, timeout=60)
    payload = json.loads(proc.stdout)
    assert payload["permission"] == "deny" and "systemMessage" not in payload


# --------------------------------------------------------------------------- slice 5: the confidence line

def _hook(event: dict, store: Path, fmt: str = "claude") -> subprocess.CompletedProcess:
    argv = [sys.executable, str(HOOK_SCRIPT)] + (["--format", fmt] if fmt != "claude" else [])
    return subprocess.run(argv, input=json.dumps(event), text=True, capture_output=True, timeout=60,
                          env={**_test_harness_env(), "MCPGAWK_HISTORY": str(store), **child_env(store.parent, path=POSIX_PATH)})


def _approved_with_provenance() -> dict:
    rec = _approved_then_seen({"search": "h1"}, {"search": "h1"}, seen_at="2026-09-05T06:00:00+00:00")
    rec["approved_at"] = "2026-09-02T09:00:00+00:00"
    return rec


def test_a_checked_pass_gives_the_agent_one_line_of_context_and_no_permission_decision(tmp_path):
    store = _store(tmp_path, {"notes": _approved_with_provenance()})
    proc = _hook({"tool_name": "mcp__notes__search", "tool_input": {}, "session_id": "s1"}, store)
    assert proc.returncode == 0
    payload = json.loads(proc.stdout)
    ctx = payload["hookSpecificOutput"]["additionalContext"]
    assert "permissionDecision" not in json.dumps(payload)     # context is not a verdict
    assert ctx.startswith("mcpgawk: notes · search — at your baseline")
    assert "approved 2026-09-02T09:00:00+00:00" in ctx and "last seen 2026-09-05T06:00:00+00:00" in ctx
    assert "not verified" in ctx                               # no profile beside this store
    assert "mcpgawk approve" not in ctx
    row = _calls(store)[-1]
    assert row["decision"] == "allow"                          # recorded as a pass, not a deny


def test_the_line_fires_once_per_session_per_tool_and_again_for_another_tool(tmp_path):
    store = _store(tmp_path, {"notes": _approved_then_seen({"search": "h1", "list": "h2"},
                                                            {"search": "h1", "list": "h2"})})
    first = _hook({"tool_name": "mcp__notes__search", "tool_input": {}, "session_id": "s1"}, store)
    second = _hook({"tool_name": "mcp__notes__search", "tool_input": {}, "session_id": "s1"}, store)
    other = _hook({"tool_name": "mcp__notes__list", "tool_input": {}, "session_id": "s1"}, store)
    fresh = _hook({"tool_name": "mcp__notes__search", "tool_input": {}, "session_id": "s2"}, store)
    assert first.stdout.strip() and second.stdout.strip() == ""
    assert other.stdout.strip() and fresh.stdout.strip()


def test_a_never_approved_server_is_held_every_time(tmp_path):
    """Class G: held on every call, not told once and let through."""
    store = _store(tmp_path, {"other": _approved({"x": "h"})})
    a = _hook({"tool_name": "mcp__notes__search", "tool_input": {}, "session_id": "s1"}, store)
    b = _hook({"tool_name": "mcp__notes__search", "tool_input": {}, "session_id": "s1"}, store)
    for proc in (a, b):
        hso = json.loads(proc.stdout)["hookSpecificOutput"]
        assert hso["permissionDecision"] == "deny" and "additionalContext" not in hso
        assert "has not been approved on this machine" in hso["permissionDecisionReason"]
        assert "person at the keyboard" in hso["permissionDecisionReason"]


def test_a_degraded_hook_holds_and_says_why(tmp_path):
    from mcpgawk import history
    store = _store(tmp_path, {"notes": _approved({"search": "h1"})})
    Path(history.projection_path(str(store))).write_text("{not json")
    proc = _hook({"tool_name": "mcp__notes__search", "tool_input": {}, "session_id": "s1"}, store)
    payload = json.loads(proc.stdout)
    assert payload["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "missing or unreadable" in payload["systemMessage"]
    # the stderr note no longer claims a defer the hook did not make
    assert "not readable JSON" in proc.stderr and "deferring" not in proc.stderr


def test_the_context_line_is_claude_code_only(tmp_path):
    store = _store(tmp_path, {"notes": _approved_with_provenance()})
    for fmt in ("codex", "cursor", "gemini"):
        proc = _hook({"tool_name": "mcp__notes__search", "tool_input": {}, "session_id": "s1"},
                     store, fmt=fmt)
        assert proc.stdout.strip() == "" and proc.returncode == 0, fmt


def test_a_deny_carries_no_context_line(tmp_path):
    store = _store(tmp_path, {"notes": _approved({"search": "h1"})})
    proc = _hook({"tool_name": "mcp__notes__evil", "tool_input": {}, "session_id": "s1"}, store)
    payload = json.loads(proc.stdout)
    assert payload["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "additionalContext" not in payload["hookSpecificOutput"]


# --------------------------------------------------------------------------- slice 6: sub-agent attribution

def test_a_sub_agents_call_is_attributed_on_the_record(tmp_path):
    store = _store(tmp_path, {"figma": _approved({"get_file": "h1"})})
    _run_hook({"tool_name": "mcp__figma__get_file", "tool_input": {}, "session_id": "s1",
               "agent_id": "agent-7", "agent_type": "Explore"}, store)
    row = _calls(store)[-1]
    assert row["agent_id"] == "agent-7" and row["agent_type"] == "Explore"
    _run_hook({"tool_name": "mcp__figma__get_file", "tool_input": {}, "session_id": "s1"}, store)
    row = _calls(store)[-1]
    assert "agent_id" not in row and "agent_type" not in row       # main conversation: absent
