"""W1 class G's first run and upgrade (docs/plan-2026-11-22.md §5 Q-A and Q-B, FOUNDER 2026-11-22).

With class G a server nobody approved is HELD on a personal machine, and a scan's first sighting is
not an approval. So:

* Q-A. Bare `mcpgawk` ends, after the scan result, on "N servers found. Approve all N now? [Y/n]".
  Yes approves the N (`approve --fleet`) and their calls then pass. No leaves the N held, each held
  call naming the fix to the person. Run by an agent, the question is never asked and nothing is
  approved: the person approves in their own terminal.
* Q-B. A machine upgrading with a live hook gets no first run. Its held calls tell the PERSON (only
  through a field the agent does not read) to run `mcpgawk approve --fleet`. Nothing is automatic.

Every hook call here is the REAL hook as a process, against a store written by the canonical writer
(`history.record`, which is what every scan does).
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from mcpgawk import cli, guard, history, protect
from test_the_suite_env_is_portable import POSIX_PATH, child_env

HOOK = Path(guard.hook_script_path())
CI_ANCESTRY_DIR = str(Path(__file__).resolve().parent / "fixtures" / "ci_ancestry")
NAMES = ("alpha", "beta", "gamma")
#: Deny fields only the PERSON sees (tests/test_hook_verdict_matrix.py, PERSON_ONLY).
PERSON_ONLY = {"claude": ("systemMessage",), "cursor": ("user_message",)}


class Box:
    """A scratch personal machine with three configured servers a scan has already seen once."""

    def __init__(self, root: Path, monkeypatch):
        self.home = root / "home"
        self.store = self.home / ".mcpgawk" / "history.json"
        self.store.parent.mkdir(parents=True)
        self.spool = self.home / "logs" / "calls.jsonl"
        self.spool.parent.mkdir()
        monkeypatch.setenv("MCPGAWK_HISTORY", str(self.store))
        monkeypatch.setenv("MCPGAWK_SPOOL", str(self.spool))
        # A person at a terminal: no agent marker, no agent above us, no CI hatch.
        for m in history.AGENT_ENV_MARKERS:
            monkeypatch.delenv(m, raising=False)
        monkeypatch.delenv(history.APPROVE_OVERRIDE_ENV, raising=False)
        monkeypatch.setattr(history, "_stdin_is_tty", lambda: True)
        monkeypatch.setattr(history, "_process_ancestry", lambda: ["zsh", "login", "Terminal"])
        self.found = {n: {"command": "npx", "args": [f"@acme/{n}-mcp"], "_names": {"claude-code": n}}
                      for n in NAMES}
        monkeypatch.setattr(cli, "discover_report", lambda *a, **k: (self.found, []))
        for n in NAMES:
            history.record(f"mcp:{n}", {"pin": f"p-{n}", "tools": {"read": "a" * 12},
                                        "measured_at": "2026-11-20T00:00:00+00:00"},
                           str(self.store), alias=n)
        st = history.load(str(self.store))
        assert all(history.baseline_origin(st, f"mcp:{n}") == "first-sighting" for n in NAMES)

    def call(self, server: str, fmt: str = "claude") -> subprocess.CompletedProcess:
        name = f"mcp__{server}__read"
        event = ({"hook_event_name": "beforeMCPExecution", "tool_name": name, "tool_input": "{}"}
                 if fmt == "cursor" else
                 {"hook_event_name": "PreToolUse", "session_id": "s-1", "tool_name": name,
                  "tool_input": {}})
        env = {**child_env(self.home, path=POSIX_PATH), "MCPGAWK_HISTORY": str(self.store),
               "MCPGAWK_SPOOL": str(self.spool), "PYTHONPATH": CI_ANCESTRY_DIR,
               "MCPGAWK_TEST_ANCESTRY": ""}
        for k in ("MCPGAWK_TEST_ANCHOR_DIR",):
            if k in os.environ:
                env[k] = os.environ[k]
        return subprocess.run([sys.executable, str(HOOK), "--format", fmt],
                              input=json.dumps(event).encode(), capture_output=True, env=env,
                              timeout=60)


def _held(fmt: str, proc) -> bool:
    text = proc.stdout.decode().strip()
    if not text:
        return False
    out = json.loads(text)
    if fmt == "cursor":
        return out.get("permission") == "deny"
    if fmt in ("gemini", "windsurf"):
        return out.get("decision") == "deny"
    return (out.get("hookSpecificOutput") or {}).get("permissionDecision") == "deny"


def _channels(fmt: str, proc) -> tuple[str, str]:
    """(what the agent reads, what only the person sees)."""
    err = proc.stderr.decode()
    text = proc.stdout.decode().strip()
    if not text:
        return err, ""
    out = json.loads(text)
    person = [out.pop(k) for k in PERSON_ONLY.get(fmt, ()) if isinstance(out.get(k), str)]
    return json.dumps(out) + "\n" + err, "\n".join(person)


@pytest.fixture
def box(tmp_path, monkeypatch):
    return Box(tmp_path, monkeypatch)


@pytest.fixture
def hooked(box, tmp_path, monkeypatch):
    """`box` with Claude Code's guard hook installed in its home: the hook these tests run as a
    process is then the one the machine has, and the first run says calls ARE blocked (FOUNDER,
    6 Dec 2026, "Ok": only where a guard hook is installed)."""
    from mcpgawk import agents, guard, status
    monkeypatch.setenv("MCPGAWK_PROTECTED", str(tmp_path / "protected-agents.json"))
    guard.install_for(agents.ADAPTERS["claude-code"], python=sys.executable)
    assert status.hold_cover_here() == "all", "the hooked first run is not hooked"
    return box


def _tty(monkeypatch):
    """A terminal on both ends. Patched INSIDE the test, after capsys has swapped the streams, so
    the check sees the captured ones (tests/test_first_run_offers_verify.py does the same)."""
    monkeypatch.setattr(cli.sys.stdout, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True, raising=False)


def _unapproved(b: Box) -> list[str]:
    return history.unapproved(history.load(str(b.store)))


# ── Q-A: the first run asks, after the scan result ───────────────────────────────────────────────

def test_before_the_question_every_scanned_server_is_held(box):
    for n in NAMES:
        assert _held("claude", box.call(n)), n


def test_yes_approves_all_n_and_then_all_n_calls_pass(box, monkeypatch, capsys):
    _tty(monkeypatch)
    asked: list[str] = []
    monkeypatch.setattr("builtins.input", lambda prompt="": asked.append(prompt) or "")   # Enter = yes
    cli._offer_approve_all()
    out = capsys.readouterr().out
    assert asked == ["  3 servers found. Approve all 3 now? [Y/n] "], asked
    assert "fleet approved" in out
    assert _unapproved(box) == []
    for n in NAMES:
        proc = box.call(n)
        assert proc.returncode == 0 and not _held("claude", proc), (n, proc.stdout, proc.stderr)


def test_no_leaves_all_n_blocked_each_naming_the_fix_to_the_person(hooked, box, monkeypatch, capsys):
    _tty(monkeypatch)
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    cli._offer_approve_all()
    out = capsys.readouterr().out
    # A call is "blocked", never "held" (FOUNDER, 27 Nov 2026).
    assert "blocked until you approve them" in out and "held" not in out
    assert "mcpgawk approve --fleet" in out                       # the person's own terminal
    assert len(_unapproved(box)) == 3
    for n in NAMES:
        for fmt in ("claude", "cursor", "codex"):
            proc = box.call(n, fmt)
            assert _held(fmt, proc), (n, fmt)
            agent, person = _channels(fmt, proc)
            assert "mcpgawk approve" not in agent, (n, fmt, agent)
            if fmt in PERSON_ONLY:
                assert f"mcpgawk approve {n}" in person and "mcpgawk approve --fleet" in person
            else:
                assert "own terminal" in agent


@pytest.mark.parametrize("how", ["marker", "ancestry"])
def test_under_an_agent_it_never_asks_and_approves_nothing(box, monkeypatch, capsys, how):
    _tty(monkeypatch)
    if how == "marker":
        monkeypatch.setenv("CLAUDECODE", "1")
    else:
        monkeypatch.setattr(history, "_process_ancestry", lambda: ["zsh", "claude", "Terminal"])
    monkeypatch.setattr("builtins.input", lambda *a, **k: pytest.fail("asked an agent to approve"))
    cli._offer_approve_all()
    cap = capsys.readouterr()
    text = cap.out + cap.err
    assert "refus" in text and "own terminal" in text
    # The agent reads this: it names no approval command (decision.py's rule).
    assert "mcpgawk approve" not in text, text
    assert len(_unapproved(box)) == 3
    for n in NAMES:
        assert _held("claude", box.call(n)), n


def test_off_a_terminal_it_does_not_ask(box, monkeypatch, capsys):
    _tty(monkeypatch)
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False, raising=False)
    monkeypatch.setattr("builtins.input", lambda *a, **k: pytest.fail("prompted off a TTY"))
    cli._offer_approve_all()
    assert len(_unapproved(box)) == 3
    assert "own terminal" in capsys.readouterr().out


def test_nothing_to_approve_asks_nothing(box, monkeypatch, capsys):
    _tty(monkeypatch)
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    cli._offer_approve_all()
    capsys.readouterr()
    monkeypatch.setattr("builtins.input", lambda *a, **k: pytest.fail("asked with nothing held"))
    cli._offer_approve_all()
    assert capsys.readouterr().out == ""


def test_a_configured_server_the_scan_never_measured_is_said_and_stays_held(hooked, box, monkeypatch,
                                                                             capsys):
    """Yes can only approve what a scan recorded. A configured server with no sighting gets a fleet
    entry and no baseline, so it stays held; the count must not claim it."""
    box.found["delta"] = {"command": "npx", "args": ["@acme/delta-mcp"],
                          "_names": {"claude-code": "delta"}}
    _tty(monkeypatch)
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    cli._offer_approve_all()
    out = capsys.readouterr().out
    assert "Approve all 3 now?" not in out          # the prompt went to input(), not stdout
    assert "delta" in out and "not measured" in out
    assert _held("claude", box.call("delta"))
    for n in NAMES:
        assert not _held("claude", box.call(n)), n


def test_the_question_comes_after_the_scan_result_and_before_verify(monkeypatch):
    order: list[str] = []
    monkeypatch.setattr(protect, "load_consent", lambda *a, **k: protect.REMOTE_ONLY)
    monkeypatch.setattr(cli, "_dispatch", lambda *a, **k: 0)
    monkeypatch.setattr("mcpgawk.discover.discover_servers", lambda *a, **k: {})
    monkeypatch.setattr(protect, "protection_report", lambda *a, **k: order.append("report") or "R")
    monkeypatch.setattr(cli, "_offer_approve_all", lambda: order.append("approve"))
    monkeypatch.setattr(cli, "_offer_verify", lambda choice: order.append("verify"))
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False, raising=False)
    cli._protect()
    assert order == ["report", "approve", "verify"]


# ── Q-B: an upgrade with a live hook gets no first run ───────────────────────────────────────────

def test_upgrade_held_call_tells_the_person_to_approve_the_fleet_and_the_agent_nothing(box):
    texts: dict[str, tuple[str, str]] = {}
    for fmt in ("claude", "cursor", "codex", "gemini", "kimi"):   # windsurf: the matrix's V1b row
        proc = box.call("alpha", fmt)
        assert _held(fmt, proc), fmt
        texts[fmt] = _channels(fmt, proc)
    for fmt, (agent, person) in texts.items():
        assert "mcpgawk approve" not in agent, (fmt, agent)
        assert "own terminal" in agent, (fmt, agent)
        if fmt in PERSON_ONLY:
            assert "mcpgawk approve --fleet" in person, (fmt, person)
    # Nothing was approved by the hook, and the person's `approve --fleet` is what clears it.
    assert len(_unapproved(box)) == 3
    assert cli._approve_fleet() == 0
    assert not _held("claude", box.call("alpha"))


UNATTENDED = {"source": "cli", "terminal": False, "agent_markers": ["CLAUDECODE"],
              "agent_process": None, "hatch": False, "person_present": False}


def _unvouch(b: Box, how: str) -> None:
    """mcp:alpha's baseline made one no person stands behind (FOUNDER 2026-10-09, "an unknown
    origin is not an approval"): no marker and measured before the markers existed ("unknown"),
    approved without a person present ("unattended"), or a projection row with no origin at all
    (an older writer: "missing")."""
    if how == "missing":
        history.approve("mcp:alpha", str(b.store))
        proj = Path(history.projection_path(str(b.store)))
        doc = json.loads(proj.read_text())
        doc["servers"]["mcp:alpha"].pop("origin")
        proj.write_text(json.dumps(doc))           # the store is untouched, so the copy stays fresh
        return
    doc = history.load(str(b.store))
    e = doc["servers"]["mcp:alpha"]
    e["approved"]["measured_at"] = "2026-08-01T00:00:00+00:00"
    e.pop("approved_via", None)
    if how == "unattended":
        e.update(approved_via="approve", approved_at="2026-11-01T00:00:00+00:00",
                 approved_evidence=dict(UNATTENDED))
    history.save(doc, str(b.store))


def test_the_hook_and_the_store_agree_on_which_origins_a_person_stands_behind():
    """guard_hook cannot import history (stdlib only, loaded by path), so it holds a copy."""
    from mcpgawk import guard_hook
    assert guard_hook.PERSON_ORIGINS == history.VOUCHED_ORIGINS


@pytest.mark.parametrize("how", ["unknown", "unattended", "missing"])
def test_a_fleet_run_by_the_person_clears_a_baseline_no_person_stood_behind(box, how):
    _unvouch(box, how)
    if how != "missing":
        assert history.baseline_origin(history.load(str(box.store)), "mcp:alpha") != "approve"
        # counted by the first run's approve-all question, as the hook holds it
        assert "mcp:alpha" in history.unapproved(history.load(str(box.store)))
    for fmt in ("claude", "cursor"):
        proc = box.call("alpha", fmt)
        assert _held(fmt, proc), (how, fmt)
        agent, person = _channels(fmt, proc)
        assert "mcpgawk approve" not in agent and "mcpgawk approve --fleet" in person
    assert cli._approve_fleet() == 0
    assert history.baseline_origin(history.load(str(box.store)), "mcp:alpha") == "approve"
    assert not _held("claude", box.call("alpha"))
    assert history.unapproved(history.load(str(box.store))) == []


@pytest.mark.parametrize("how", ["unknown", "unattended"])
def test_approve_by_name_clears_it_too(box, how):
    _unvouch(box, how)
    history.approve("mcp:alpha", str(box.store))
    assert not _held("claude", box.call("alpha"))


def test_an_agent_cannot_clear_them_with_a_fleet_run(box, monkeypatch, capsys):
    _unvouch(box, "unknown")
    monkeypatch.setenv("CLAUDECODE", "1")
    assert cli._approve_fleet() == 4
    assert "refusing" in capsys.readouterr().err
    assert _held("claude", box.call("alpha"))


def test_a_locked_or_organisation_machine_is_never_asked(box, monkeypatch, capsys):
    """Class G and its question are the PERSONAL machine's. A locked machine approves with the
    passphrase and signs; an organisation's approvals are its administrator's."""
    from mcpgawk import guard_hook
    _tty(monkeypatch)
    monkeypatch.setattr("builtins.input", lambda *a, **k: pytest.fail("asked off a personal machine"))
    for mode in ("locked", "organisation", "undecidable"):
        monkeypatch.setattr(guard_hook, "_machine_mode", lambda m=mode: m)
        cli._offer_approve_all()
    assert capsys.readouterr().out == ""
    assert len(_unapproved(box)) == 3


# ── review 2026-11-23: approve-all covers what an agent config names, and nothing else ───────────

def _plant(b: Box, awaiting: bool) -> None:
    """A sighting from an ad-hoc scan (which an agent can run): in no agent config on this machine."""
    history.record("stdio:planted", {"pin": "pp", "tools": {"read": "c" * 12},
                                     "measured_at": "2026-11-20T00:00:00+00:00"},
                   str(b.store), alias="planted", adopt_first=not awaiting)


@pytest.mark.parametrize("awaiting", [False, True], ids=["first-sighting", "held-sighting"])
def test_one_keypress_never_approves_a_server_in_no_agent_config(box, monkeypatch, capsys,
                                                                 awaiting):
    _plant(box, awaiting)
    _tty(monkeypatch)
    asked: list[str] = []
    monkeypatch.setattr("builtins.input", lambda prompt="": asked.append(prompt) or "")
    cli._offer_approve_all()
    out = capsys.readouterr().out
    assert asked == ["  3 servers found. Approve all 3 now? [Y/n] "], asked
    assert "not in any agent config" in out and "planted" in out
    assert "stdio:planted" in _unapproved(box)
    assert _held("claude", box.call("planted"))
    for n in NAMES:
        assert not _held("claude", box.call(n)), n


def test_approve_fleet_never_approves_a_server_in_no_agent_config(box, capsys):
    _plant(box, awaiting=True)
    assert cli._approve_fleet() == 0
    out = capsys.readouterr().out
    assert "not in any agent config" in out and "planted" in out
    assert _unapproved(box) == ["stdio:planted"]
    # and the person can still approve it by name
    history.approve("stdio:planted", str(box.store))
    assert not _held("claude", box.call("planted"))


def test_the_question_says_connectors_are_approved_one_by_one(box, monkeypatch, capsys):
    _tty(monkeypatch)
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    cli._offer_approve_all()
    out = capsys.readouterr().out
    assert "claude.ai connectors are not included" in out and "--name-only" in out


def test_a_configured_server_with_no_recorded_tools_says_so(box, monkeypatch, capsys):
    """A held record with no sighting to adopt: the cause is said, not "not in an agent config"."""
    doc = history.load(str(box.store))
    doc["servers"]["mcp:epsilon"] = {"aliases": ["epsilon"],
                                     history.AWAITING_APPROVAL: "appeared"}
    history.save(doc, str(box.store))
    box.found["epsilon"] = {"command": "npx", "args": ["@acme/epsilon-mcp"],
                            "_names": {"claude-code": "epsilon"}}
    _tty(monkeypatch)
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    cli._offer_approve_all()
    out = capsys.readouterr().out
    # `box` has no guard hook, so nothing is blocked and the line says so (FOUNDER, 6 Dec 2026,
    # "Ok"); the hooked words are tests/test_a_call_is_never_held.py's.
    assert ("epsilon: none of their calls are blocked, no guard hook is installed here" in out
            and "recorded no tools" in out), out
    assert "not in an agent config" not in out


def test_an_agent_running_approve_reads_no_approval_command(box, monkeypatch, capsys):
    """No agent-readable CLI text names an approval command (the hook's rule, review item 3)."""
    monkeypatch.setenv("CLAUDECODE", "1")
    for argv in (["approve", "claude_ai_Gmail"], ["approve", "--fleet"],
                 ["approve", "claude_ai_Gmail", "--name-only"]):
        assert cli._dispatch(argv) == 4, argv
        cap = capsys.readouterr()
        assert "mcpgawk approve" not in cap.out + cap.err, (argv, cap.err)
    monkeypatch.delenv("CLAUDECODE")
    assert cli._dispatch(["approve", "claude_ai_Gmail"]) == 2          # the person: hint shown
    assert "--name-only" in capsys.readouterr().err
