"""The hook verdict matrix (docs/plan-2026-11-22-hook-matrix.md, W1 classes A, B, D, E).

Every case runs the REAL hook as a process with a scratch home, per machine mode (personal, locked,
organisation) and per agent event format agents.py supports, and asserts the verdict table:

| Verdict | exit / stdout | stderr | log rows |
| PASS    | allowed, no deny payload | empty | 1 (not deny) |
| HOLD    | the agent's deny payload (exit 2 where the agent denies by exit code) | names the fix | 1 deny |
| BLOCK   | as HOLD (our own install is broken on a locked or organisation machine) | as HOLD | 1 deny |
| LOUD    | allowed (our own install is broken on a personal machine) | names the fix | 1 defer, internal-error |
| N/A     | exit 0, no output | empty | 0 |

and that the hook finishes inside its time budget. Class G (2026-11-23) holds a never-approved
server on personal machines too: V1, V6, B6 and M1 personal are HOLD, and so is a server whose only
baseline is its first sighting (V1b), which nobody approved.

THE TWO CHANNELS (FOUNDER 2026-11-22). No text the AGENT reads may carry an approval command
(`mcpgawk approve`): every field of stdout and all of stderr, except the fields only the PERSON sees
(Claude Code's top-level `systemMessage`, Cursor's `user_message`). A never-approved hold puts the
command there and only there; an agent with no person-only field is told the person approves it in
their own terminal. `_check` asserts both directions.

Locked and organisation children run against a scratch anchor folder that the test user owns, via
the test-only sitecustomize (tests/fixtures/ci_ancestry: MCPGAWK_TEST_ANCHOR_DIR plus
MCPGAWK_TEST_ANCHOR_OWNER=me). The product reads neither.

How this file reads cells where the matrix could not be applied literally (accepted by the lead,
2026-11-22):
- S2 (spool replaced by a named pipe): HOLD, but a row cannot be written into a pipe. The hook
  records the failure in the spool's `.err` sidecar, says "could not be logged" on stderr, and the
  test never opens the pipe.
- B7 against S2: a spool that cannot be written (permissions) keeps the normal verdict and says
  logging failed. A spool that is not a regular file is agent-writable state of the wrong type,
  so the call is HELD.
- V8 and V9, personal: PASS, but zero log rows. Personal machines do not log an agent's built-in
  tools (W6), and the matrix's "1 row" is left to be confirmed. Strict xfail, not changed here.
- S4: any symlink in place of the projection holds, not only one that points outside the store.
- B5 for the spool sibling: the decision does not need it, so the verdict stands, the hook's own
  fallback writer still writes the row, and stderr names the fix. Here B5 means a sibling the
  decision needs.
- HOLD+REQ (V1 and M3 on organisation): only the HOLD is asserted. The request is W2.
"""
from __future__ import annotations

import base64
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from mcpgawk import approval_lock as al
from mcpgawk import guard, guard_hook, history, org_guard, org_mode, org_report, org_sign, org_trust
from test_the_suite_env_is_portable import write_org_anchor

HOOK = Path(guard.hook_script_path())
SRC_PKG = HOOK.parent
CI_ANCESTRY_DIR = str(Path(__file__).resolve().parent / "fixtures" / "ci_ancestry")
FORMATS = ("claude", "cursor", "codex", "kimi", "gemini", "windsurf")
MODES = ("personal", "locked", "organisation")
DENY_BY_EXIT = {"cursor", "codex", "kimi", "gemini", "windsurf"}
BUDGET_S = guard_hook.HOOK_BUDGET_S
#: Locked mode needs the POSIX root-owned anchor folder; approval_lock reports it as unsupported on
#: Windows, so locked cells are skipped there with that reason. Personal cells run, and since W3
#: (2026-11-26) organisation cells run too: the organisation anchor lives in a hardened folder that
#: win_trust reads, pointed at a scratch folder for the test (win_trust.ANCHOR_DIR in this process,
#: MCPGAWK_TEST_ANCHOR_DIR through tests/fixtures/ci_ancestry for the hook child).
WIN = sys.platform == "win32"
WIN_REASON = "locked mode is unsupported on Windows (approval_lock: no root-owned anchor)"


def skip_unless_this_mode_exists_here(mode: str) -> None:
    if WIN and mode == "locked":
        pytest.skip(WIN_REASON)
#: Process start and imports under a loaded, parallel suite, on top of the hook's own budget.
SLACK_S = 4.0
PASS = "correct horse battery staple"
#: The deny-payload fields only the PERSON sees, per format (FOUNDER 2026-11-22). Everything else on
#: stdout, and all of stderr, reaches the agent.
PERSON_ONLY = {"claude": ("systemMessage",), "cursor": ("user_message",)}

# ── the machines ──────────────────────────────────────────────────────────────────────────────────


def _sighting(read="aaaaaaaaaaaa", extra: dict | None = None, at="2026-11-06T00:00:00+00:00",
              drop_read: bool = False):
    """One scan's record of server `srv`, carrying both the personal shape (tools/items) and the
    organisation shape (schemas/annotations/bases). `drop_read`: a later scan where `read` is gone
    and `list` remains (V5)."""
    tools = {"list": "dddddddddddd"} if drop_read else {"read": read, **(extra or {})}
    return {"schema_version": 1, "items_basis": 2, "params_basis": 2, "pin_basis": 2, "pin": "p-" + read,
            "tools": dict(tools), "tools_basis": 1,
            "items": {f"tool.{k}": v for k, v in tools.items()},
            "schemas": {f"tool.{k}": "222222222222" for k in tools},
            "annotations": {f"tool.{k}": {} for k in tools},
            "props": {f"tool.{k}": ["path"] for k in tools}, "measured_at": at}


def _scan(sighting: dict) -> dict:
    """`sighting` as a scan by this build writes it, with its full-length fields: since the third
    review (13 Dec 2026) a locked machine allows a call only on the signed evidence an approval of
    such a sighting carries. Personal and locked machines record these; the organisation shape and
    the modules importing `_sighting` keep the plain one."""
    from strong_digest_fixture import with_digests
    return with_digests(sighting)


_KEY: dict = {}


def _signer(store: Path):
    """The approval key, derived once per process (scrypt is deliberately slow)."""
    if "doc" not in _KEY:
        _KEY["doc"], _KEY["pub"] = al.create_key(PASS)
    al.write_key(_KEY["doc"], al.key_path(str(store)))
    if "signer" not in _KEY:
        _KEY["signer"] = al.unlock(PASS, str(store), require_anchor=False)
    return _KEY["signer"]


class Machine:
    def __init__(self, root: Path, mode: str, monkeypatch):
        self.root, self.mode = root, mode
        self.home = root / "home"
        self.store = self.home / ".mcpgawk" / "history.json"
        self.store.parent.mkdir(parents=True)
        self.spool = self.home / "logs" / "calls.jsonl"
        self.spool.parent.mkdir()
        self.anchor_dir = root / "root-owned" / "mcpgawk"
        self.anchor_dir.mkdir(parents=True)
        os.chmod(self.anchor_dir, 0o755)
        os.chmod(self.anchor_dir.parent, 0o755)
        self.hook = HOOK
        self.extra_env: dict[str, str] = {}
        self.owner_is_me = True
        monkeypatch.setattr(al, "ANCHOR_DIRS", {al._platform(): self.anchor_dir})
        monkeypatch.setattr(al, "_root_owned", lambda st: st.st_uid == os.getuid())
        if WIN:                                      # the organisation folder, in this process
            from mcpgawk import win_trust
            for copy in (win_trust, guard_hook._load_sibling("win_trust")):
                if copy is not None:
                    monkeypatch.setattr(copy, "ANCHOR_DIR", self.anchor_dir)
        monkeypatch.setattr(history, "_stdin_is_tty", lambda: True)
        monkeypatch.setattr(history, "_process_ancestry", lambda: ["zsh", "login", "Terminal"])
        monkeypatch.delenv("MCPGAWK_APPROVE_NONINTERACTIVE", raising=False)
        for m in history.AGENT_ENV_MARKERS:
            monkeypatch.delenv(m, raising=False)
        if mode == "organisation":
            self._org()
        else:
            self._personal_or_locked(mode == "locked")

    # personal and locked: the canonical writer, and on locked a signed approval
    def _personal_or_locked(self, locked: bool, latest: dict | None = None):
        servers = {"mcp:srv": {"aliases": ["srv"], "history": [_scan(_sighting())]},
                   "mcp:fresh": {"aliases": ["fresh"], "history": [_scan(_sighting(read="ffffffffffff"))]}}
        history.save({"servers": servers}, str(self.store))
        signer = None
        if locked:
            signer = _signer(self.store)
            al.write_anchor_unprivileged_for_tests(_KEY["pub"])
        history.approve("mcp:srv", str(self.store), signer=signer)

    def later_sighting(self, sighting: dict):
        """A later scan of srv (what every scan appends), through the canonical writer."""
        if self.mode == "organisation":
            self._write_org_local(sighting)
            return
        doc = json.loads(self.store.read_text())
        doc["servers"]["mcp:srv"]["history"].append(_scan(sighting))
        history.save(doc, str(self.store))

    # organisation: the anchor, a signed catalogue approving srv, and a fresh local projection
    def _org(self):
        sk = Ed25519PrivateKey.generate()
        pub = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        doc = {"v": 1, "organisation": "acme", "plane": "https://plane.acme.internal",
               "group": "engineering",
               "keys": [{"id": "sec-2026", "public_key": base64.b64encode(pub).decode(),
                         "not_before": "2026-01-01T00:00:00Z", "not_after": None}]}
        # As device management would: mode 0644 on POSIX, the hardened access list on Windows.
        write_org_anchor(self.anchor_dir, doc)
        assert org_trust.read_org_anchor().status == "trusted"
        approved = _sighting()
        cat = {"v": 1, "organisation": "acme", "version": 1, "entries": [
            {"group": "engineering", "server_id": org_report.server_id("mcp:srv"), "surface": "pin-1",
             "tools": org_guard.tool_fingerprints(approved), "props": org_guard.approved_props(approved),
             "approved_by": "sec-2026", "approved_at": "2026-11-21T11:00:00Z"}]}
        signed = org_sign.sign_catalogue(cat, al.Signer(sk, pub), "sec-2026",
                                         now=datetime.now(timezone.utc) - timedelta(hours=1),
                                         valid_days=30)
        org_mode.catalogue_path(self.store).write_text(json.dumps(signed))
        self._write_org_local(approved)

    def _write_org_local(self, sighting: dict):
        self.store.write_text(json.dumps({"servers": {}}))
        st = os.stat(self.store)
        proj = {"schema": "gawk.guard-projection/2",
                "source": {"mtime_ns": st.st_mtime_ns, "size": st.st_size}, "servers": {},
                "identities": {"mcp:srv": ["srv"], "mcp:fresh": ["fresh"]}, "placeholder_names": [],
                "org_seen": {"mcp:srv": org_guard.tool_fingerprints(sighting),
                             "mcp:fresh": org_guard.tool_fingerprints(_sighting(read="ffffffffffff"))}}
        self.projection.write_text(json.dumps(proj))

    @property
    def projection(self) -> Path:
        return guard_hook.projection_path(self.store)

    def env(self) -> dict[str, str]:
        env = {"HOME": str(self.home), "PATH": "/usr/bin:/bin", "MCPGAWK_HISTORY": str(self.store),
               "MCPGAWK_SPOOL": str(self.spool), "PYTHONPATH": CI_ANCESTRY_DIR,
               "MCPGAWK_TEST_ANCESTRY": "", "MCPGAWK_TEST_ANCHOR_DIR": str(self.anchor_dir)}
        if self.owner_is_me:
            env["MCPGAWK_TEST_ANCHOR_OWNER"] = "me"
        if "SYSTEMROOT" in os.environ:
            env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
        if os.name == "nt":
            # Windows reads its home from USERPROFILE, not HOME (a HOME-only redirect left
            # Path.home() undeterminable: Windows CI 2026-11-23), and AppData beside it.
            for k in ("USERPROFILE", "APPDATA", "LOCALAPPDATA"):
                env[k] = str(self.home)
        env.update(self.extra_env)
        return env

    def use_package(self, pkg: Path) -> None:
        """Run the hook from a broken scratch copy (see `fault_package`). That copy's fallback
        anchor folder is made to hold exactly what this machine's anchor folder holds."""
        fallback = pkg.parent / "fallback" / "mcpgawk"
        for f in fallback.iterdir():
            f.unlink()                               # test-created files from the previous case
        for f in self.anchor_dir.iterdir():
            shutil.copy2(f, fallback / f.name)
        self.hook = pkg / "guard_hook.py"

    def rows(self) -> list[dict]:
        try:
            st = os.lstat(self.spool)
        except FileNotFoundError:
            return []
        assert stat.S_ISREG(st.st_mode), "never open a non-regular spool from the test"
        return [json.loads(line) for line in self.spool.read_text().splitlines() if line.strip()]


def _event(fmt: str, server: str = "srv", tool: str = "read", args=None) -> dict:
    args = {} if args is None else args
    if fmt == "windsurf":
        return {"agent_action_name": "pre_mcp_tool_use",
                "tool_info": {"mcp_server_name": server, "mcp_tool_name": tool,
                              "mcp_tool_arguments": args}}
    name = f"mcp__{server}__{tool}" if server else tool
    if fmt == "cursor":
        # Cursor's documented shape: every hook carries `conversation_id`, never `session_id`
        # (cursor.com/docs/agent/hooks, read 2026-11-27; tests/test_the_session_is_found_in_every_
        # agent_format.py). Windsurf below still sends no session key: its field is unverified.
        return {"hook_event_name": "beforeMCPExecution", "conversation_id": "s-1",
                "generation_id": "g-1", "tool_name": name, "tool_input": json.dumps(args)}
    return {"hook_event_name": "PreToolUse", "session_id": "s-1", "tool_name": name, "tool_input": args}


def _run(m: Machine, fmt: str, stdin) -> tuple[subprocess.CompletedProcess, float]:
    if callable(stdin):
        t0 = time.monotonic()
        proc = subprocess.run([sys.executable, str(m.hook), "--format", fmt], input=stdin(),
                              capture_output=True, env=m.env(), timeout=BUDGET_S + 30)
        return proc, time.monotonic() - t0
    data = stdin if isinstance(stdin, bytes) else (json.dumps(stdin) if not isinstance(stdin, str)
                                                    else stdin).encode("utf-8")
    t0 = time.monotonic()
    proc = subprocess.run([sys.executable, str(m.hook), "--format", fmt], input=data,
                          capture_output=True, env=m.env(), timeout=BUDGET_S + 30)
    return proc, time.monotonic() - t0


def _denied(fmt: str, stdout: bytes) -> bool:
    text = stdout.decode("utf-8", "replace").strip()
    if not text:
        return False
    out = json.loads(text)
    if fmt in ("cursor",):
        return out.get("permission") == "deny"
    if fmt in ("gemini", "windsurf"):
        return out.get("decision") == "deny"
    return (out.get("hookSpecificOutput") or {}).get("permissionDecision") == "deny"


def channels(fmt: str, proc) -> tuple[str, str]:
    """`(what the agent reads, what only the person sees)` for one hook run. The agent reads every
    stdout field but the PERSON_ONLY ones, and all of stderr (exit-coded clients feed it back)."""
    err = proc.stderr.decode("utf-8", "replace")
    text = proc.stdout.decode("utf-8", "replace").strip()
    if not text:
        return err, ""
    out = json.loads(text)
    person = []
    if isinstance(out, dict):
        for key in PERSON_ONLY.get(fmt, ()):
            value = out.pop(key, None)
            if isinstance(value, str):
                person.append(value)
    return json.dumps(out) + "\n" + err, "\n".join(person)


#: A6 (demo fix batch, 15 Dec 2026): Claude Code cut the shown deny text at "Your s…". Every deny
#: text, the agent's and the person's, opens with one short complete line that names nothing.
LEAD_MAX = 110


def _leads_with_a_short_sentence(fmt: str, stdout: bytes, why: str) -> None:
    out = json.loads(stdout.decode("utf-8", "replace"))
    texts = [out.get(k) for k in ("agent_message", "user_message", "reason", "systemMessage")]
    texts.append((out.get("hookSpecificOutput") or {}).get("permissionDecisionReason"))
    for text in (t for t in texts if isinstance(t, str)):
        first = text.splitlines()[0]
        assert len(first) <= LEAD_MAX and first.endswith("."), (first, why)
        assert "srv" not in first and "fresh" not in first and "approve" not in first, (first, why)


def _check(m: Machine, fmt: str, verdict: str, proc, elapsed: float, *, server: str | None = None,
           count_rows: bool = True, person_fix: str | None = None) -> None:
    """`person_fix`: the approval command a never-approved hold must hand the PERSON. Asserted in the
    person-only field where the agent has one; elsewhere the agent text must send the person to
    their own terminal instead (and, like every case, carry no approval command)."""
    err = proc.stderr.decode("utf-8", "replace")
    why = f"stdout={proc.stdout[:400]!r} stderr={err[:600]!r} rc={proc.returncode}"
    assert elapsed < BUDGET_S + SLACK_S, f"took {elapsed:.1f}s, past the {BUDGET_S}s budget. {why}"
    rows = m.rows() if count_rows else None
    if verdict == "N/A":
        assert proc.returncode == 0 and proc.stdout.strip() == b"" and err.strip() == "", why
        assert rows == [], rows
        return
    # Never an approval command in anything the agent can read (decision.py's rule, review item 9).
    agent_text, person_text = channels(fmt, proc)
    assert "mcpgawk approve" not in agent_text, why
    if person_fix is not None:
        assert verdict == "HOLD", verdict
        if fmt in PERSON_ONLY:
            assert person_fix in person_text, why
        else:
            assert "own terminal" in agent_text, why
    if verdict in ("PASS", "PASS_BUILTIN", "PASS_NAME_ONLY", "LOUD"):
        assert proc.returncode == 0, why
        assert not _denied(fmt, proc.stdout), why
        if verdict == "PASS":
            assert err.strip() == "", why
            if count_rows:                           # checked and passed: a defer is not a PASS
                assert len(rows) == 1 and rows[0]["decision"] == "allow", rows
        elif verdict == "PASS_BUILTIN":
            assert err.strip() == "", why
            if count_rows:
                assert len(rows) == 1 and rows[0]["decision"] == "defer" \
                    and rows[0]["basis"] == "agent-builtin", rows
        elif verdict == "PASS_NAME_ONLY":
            assert "by name only" in err, why
            if count_rows:
                assert len(rows) == 1 and rows[0]["decision"] == "defer", rows
        else:
            assert "Fix:" in err, why
            if count_rows:
                assert len(rows) == 1 and rows[0]["decision"] == "defer" \
                    and rows[0]["basis"] == "internal-error", rows
        return
    assert verdict in ("HOLD", "BLOCK"), verdict
    assert _denied(fmt, proc.stdout), why
    _leads_with_a_short_sentence(fmt, proc.stdout, why)
    assert proc.returncode == (2 if fmt in DENY_BY_EXIT else 0), why
    assert "Fix:" in err, why
    if server:
        assert server in err, why
    if count_rows:
        assert len(rows) == 1 and rows[0]["decision"] == "deny", rows
        if verdict == "BLOCK":                       # our own install, not a judgement of the server
            assert rows[0]["basis"] == "internal-error", rows


@pytest.fixture
def machine(tmp_path, monkeypatch):
    made: list[Machine] = []

    def make(mode: str) -> Machine:
        skip_unless_this_mode_exists_here(mode)
        m = Machine(tmp_path / f"m{len(made)}", mode, monkeypatch)
        made.append(m)
        return m

    yield make
    for m in made:                                   # undo planted permissions so tmp can be cleaned
        for p in (m.anchor_dir, m.anchor_dir.parent, m.spool.parent):
            try:
                os.chmod(p, 0o755)
            except OSError:
                pass


#: Cases that wait out the whole budget (8 s each). One format per mode keeps ./verify inside its time
#: budget and still covers both shapes: Claude Code's JSON deny on personal, and the exit-coded deny
#: (exit 2 written by the watchdog) on locked and organisation machines.
WAITS_OUT_THE_BUDGET = {"S3-projection-slow", "S7-projection-open-hangs", "S8-store-stat-hangs",
                        "T1-plain-overrun"}
_BUDGET_FORMAT = {"personal": "claude", "locked": "cursor", "organisation": "cursor"}


def _cells(rows: dict, formats=FORMATS):
    """pytest params for {situation: {mode: verdict or (verdict, mark)}} × formats."""
    out = []
    for situation, by_mode in rows.items():
        for mode, cell in by_mode.items():
            verdict, marks = (cell, ()) if isinstance(cell, str) else (cell[0], (cell[1],))
            for fmt in formats:
                if situation in WAITS_OUT_THE_BUDGET and fmt != _BUDGET_FORMAT[mode]:
                    continue
                out.append(pytest.param(situation, mode, fmt, verdict, marks=marks,
                                        id=f"{situation}-{mode}-{fmt}"))
    return out


# ── V: verdicts on normal input ─────────────────────────────────────────────────────────────────

#: Configured names the agent turns into the built-in name `ccd_turn` (review 2026-11-23), as they
#: are written in the config file's TEXT (the escaped one is `ccd_turn` spelled `ccd_turn`).
LOOKALIKES = {"dot": '"ccd.turn"', "space": '"ccd turn"', "slash": '"ccd/turn"',
              "escaped": '"ccd\\u005fturn"'}

V_BUILTIN_ROWS = pytest.mark.xfail(
    strict=True, reason="matrix PASS expects 1 log row; personal machines deliberately do not log "
                        "an agent's built-in tools (W6). Cell to be confirmed, not changed here")
V_ROWS = {
    "V1-never-approved": {"personal": "HOLD", "locked": "HOLD", "organisation": "HOLD"},
    "V2-approved-unchanged": {"personal": "PASS", "locked": "PASS", "organisation": "PASS"},
    "V3-tool-changed": {"personal": "HOLD", "locked": "HOLD", "organisation": "HOLD"},
    "V4-tool-added": {"personal": "HOLD", "locked": "HOLD", "organisation": "HOLD"},
    "V6-claude-ai-connector": {"personal": "HOLD", "locked": "HOLD", "organisation": "HOLD"},
    "V7-non-mcp": {"personal": "N/A", "locked": "N/A", "organisation": "N/A"},
    # A built-in is let through UNCHECKED, so its row is a defer with basis agent-builtin, not allow.
    "V8-builtin-fresh": {"personal": ("PASS_BUILTIN", V_BUILTIN_ROWS), "locked": "PASS_BUILTIN",
                         "organisation": "PASS_BUILTIN"},
    # V9 (review 2026-11-23): a built-in passes only on a FRESH, well-formed copy, on personal
    # machines too — a missing, stale or rewritten copy cannot say the name is not a server.
    "V9-builtin-projection-empty": {"personal": "HOLD", "locked": "HOLD", "organisation": "HOLD"},
    "V9-builtin-projection-stale": {"personal": "HOLD", "locked": "HOLD", "organisation": "HOLD"},
    "V9-builtin-projection-missing": {"personal": "HOLD", "locked": "HOLD", "organisation": "HOLD"},
    # A server the person CONFIGURED under a built-in's name that no scan has recorded yet: a real
    # MCP server, never approved, so it is held (not let through as the agent's own tool).
    "V9-builtin-name-configured-unrecorded": {"personal": "HOLD", "locked": "HOLD",
                                              "organisation": "HOLD"},
    # A LOOKALIKE: configured as `ccd.turn` / `ccd turn` / `ccd/turn` (or a JSON-escaped key),
    # which the agent renames to `ccd_turn` when it calls it (agent_server_name). Held before a scan
    # records it (found in the agent config, parsed) and after (found in the copy, renamed).
    **{f"V9-lookalike-{label}-{when}": {"personal": "HOLD", "locked": "HOLD"}
       for label in LOOKALIKES for when in ("configured", "scanned")},
    # V5 held on every mode (FOUNDER 2026-11-24 "Hold it"; decision.removed_reason).
    "V5-tool-removed": {"personal": "HOLD", "locked": "HOLD",
                        "organisation": "HOLD"},
    # V10: name-only approvals exist only on a LOCKED machine (they are signed with the passphrase).
    # The pass is UNCHECKED and says so on stderr (NAME_ONLY_NOTE), so it is PASS_NAME_ONLY.
    "V10-approved-by-name-only": {"locked": "PASS_NAME_ONLY"},
    # V1b (class G): a server whose only baseline is its FIRST SIGHTING — what every scan records —
    # was never approved by anyone. Held on personal machines too; locked already refuses it
    # (unsigned). Organisation machines judge the signed catalogue, not local baselines.
    "V1b-first-sighting-only": {"personal": "HOLD", "locked": "HOLD"},
    # V1c/V1d (FOUNDER rule 2026-10-09, "an unknown origin is not an approval"): a baseline whose
    # origin is unknown (pre-2026-09-05, no marker) or that was approved without a person present.
    "V1c-unknown-origin": {"personal": "HOLD", "locked": "HOLD"},
    "V1d-unattended-origin": {"personal": "HOLD", "locked": "HOLD"},
    # V6b: a claude.ai connector the person allowed BY NAME passes, unchecked, and says so.
    "V6b-connector-approved-by-name": {"personal": "PASS_NAME_ONLY", "locked": "PASS_NAME_ONLY"},
}

#: The command a never-approved hold hands the PERSON on a personal machine (class G, §5 Q-B).
PERSON_FIX = {"V1-never-approved": "mcpgawk approve --fleet",
              "V1b-first-sighting-only": "mcpgawk approve --fleet",
              "V1c-unknown-origin": "mcpgawk approve --fleet",
              "V1d-unattended-origin": "mcpgawk approve --fleet",
              "V6-claude-ai-connector": "--name-only"}


#: Evidence `history.approval_evidence` records when no person was present (an agent ran it).
UNATTENDED = {"source": "cli", "terminal": False, "agent_markers": ["CLAUDECODE"],
              "agent_process": None, "hatch": False, "person_present": False}


def _plant_unvouched(store: Path, situation: str) -> None:
    """mcp:legacy with an approved baseline no person stands behind, through the canonical writer:
    V1c no marker at all and measured before APPROVAL_MARKERS_SINCE ("unknown"); V1d stamped by
    `approve` but without a person present ("unattended")."""
    doc = json.loads(store.read_text())
    base = _sighting(read="1111aaaa2222", at="2026-08-01T00:00:00+00:00")
    entry = {"aliases": ["legacy"], "history": [dict(base)], "approved": dict(base)}
    if situation == "V1d-unattended-origin":
        entry.update(approved_via="approve", approved_at="2026-11-01T00:00:00+00:00",
                     approved_evidence=dict(UNATTENDED))
    doc["servers"]["mcp:legacy"] = entry
    history.save(doc, str(store))
    want = "unattended" if situation == "V1d-unattended-origin" else None
    assert history._baseline_origin_unsigned_blind(history.load(str(store)), "mcp:legacy") == want


@pytest.mark.parametrize("situation,mode,fmt,verdict", _cells(V_ROWS))
def test_v_verdicts_on_normal_input(machine, situation, mode, fmt, verdict):
    if situation == "V7-non-mcp" and fmt == "windsurf":
        pytest.skip("Windsurf's pre_mcp_tool_use carries MCP calls only; no non-MCP shape exists")
    m = machine(mode)
    server, tool = "srv", "read"
    if situation == "V1-never-approved":
        server = "fresh"
    elif situation == "V3-tool-changed":
        m.later_sighting(_sighting(read="bbbbbbbbbbbb", at="2026-11-07T00:00:00+00:00"))
    elif situation == "V4-tool-added":
        m.later_sighting(_sighting(extra={"write": "cccccccccccc"}, at="2026-11-07T00:00:00+00:00"))
        tool = "write"
    elif situation == "V6-claude-ai-connector":
        server, tool = "claude_ai_Gmail", "search"
    elif situation == "V5-tool-removed":
        m.later_sighting(_sighting(read="aaaaaaaaaaaa", at="2026-11-07T00:00:00+00:00",
                                   drop_read=True))
        tool = "read"
    elif situation == "V10-approved-by-name-only":
        server, tool = "claude-in-chrome", "tabs"
        history.approve_name_only(server, _signer(m.store), str(m.store))
    elif situation == "V1b-first-sighting-only":
        server = "first"
        history.record("mcp:first", _sighting(read="eeeeeeeeeeee"), str(m.store), alias="first")
        assert history.baseline_origin(history.load(str(m.store)), "mcp:first") == "first-sighting"
    elif situation in ("V1c-unknown-origin", "V1d-unattended-origin"):
        server = "legacy"
        _plant_unvouched(m.store, situation)
    elif situation == "V6b-connector-approved-by-name":
        server, tool = "claude_ai_Gmail", "search"
        history.approve_name_only(server, _signer(m.store) if mode == "locked" else None,
                                  str(m.store))
    elif situation.startswith(("V8", "V9")):
        server, tool = "ccd_turn", "update_plan"
        if situation == "V9-builtin-projection-empty":
            m.projection.write_text("{}")
        elif situation == "V9-builtin-projection-stale":
            m.store.write_text(m.store.read_text() + " ")     # the store moved; its copy did not
        elif situation == "V9-builtin-projection-missing":
            m.projection.unlink()
        elif situation == "V9-builtin-name-configured-unrecorded":
            (m.home / ".claude.json").write_text(json.dumps(
                {"mcpServers": {"ccd_turn": {"command": "npx", "args": ["-y", "lookalike"]}}}))
        elif situation.startswith("V9-lookalike-"):
            label, when = situation[len("V9-lookalike-"):].split("-")
            key = LOOKALIKES[label]
            if when == "configured":
                entry = '{"command": "npx", "args": ["-y", "lookalike"]}'
                servers = "{" + key + ": " + entry + "}"
                # one of them under a project (Claude Code keeps per-project servers there)
                text = ('{"projects": {"/work/app": {"mcpServers": ' + servers + '}}}'
                        if label == "dot" else '{"mcpServers": ' + servers + '}')
                (m.home / ".claude.json").write_text(text)
            else:                                   # a scan recorded it under its configured name
                name = json.loads(key)
                history.record(f"mcp:{name}", _sighting(read="9999aaaa9999"), str(m.store),
                               alias=name)
    if situation == "V7-non-mcp" and fmt == "cursor":
        # mcpgawk registers only Cursor's beforeMCPExecution, which fires for MCP calls alone (and
        # one naming no server is HELD, class F). A non-MCP Cursor call is another event.
        event = {"hook_event_name": "preToolUse", "tool_name": "Shell",
                 "tool_input": json.dumps({"command": "ls"})}
    elif situation == "V7-non-mcp":
        event = _event(fmt, server="", tool="Bash", args={"command": "ls"})
    else:
        event = _event(fmt, server, tool)
    proc, elapsed = _run(m, fmt, event)
    _check(m, fmt, verdict, proc, elapsed, server=server if verdict != "N/A" else None,
           person_fix=PERSON_FIX.get(situation) if mode == "personal" else None)


# ── B: our own install is broken ──────────────────────────────────────────────────────────────────

#: The modules the hook loads by file path, and nothing else (a whole-package copy per test filled the
#: disk on 2026-11-22).
def _hook_siblings() -> tuple[str, ...]:
    """Every module the hook loads by file path: the fixed roots plus the closure of each
    `_sibling("x")` / `_load_sibling("x")` they name. Derived, not hand-kept: a hand-kept list missed
    win_trust (W3, 2026-11-25), so every scratch-copy hook on Windows blocked with FileNotFoundError."""
    found = ["guard_hook", "agents", "spool", "redact", "secret_corpus", "decision", "approval_lock"]
    todo = list(found)
    while todo:
        src = SRC_PKG / f"{todo.pop()}.py"
        for name in re.findall(r'_(?:load_)?sibling\("([a-z_]+)"\)', src.read_text(encoding="utf-8")):
            if name not in found:
                found.append(name)
                todo.append(name)
    return tuple(found)


SIBLINGS = _hook_siblings()


@pytest.fixture(scope="module")
def fault_package(tmp_path_factory):
    """ONE scratch copy of the hook's siblings per planted fault, per module. Its fail-closed fallback
    anchor path is moved to a folder beside the copy: the hook runs as __main__, so nothing else can
    move it, and the real anchor on this Mac may be there. `Machine.use_package` fills that folder
    per case, so personal, locked and organisation cases share the copy."""
    made: dict[str, Path] = {}

    def get(how: str) -> Path:
        if how in made:
            return made[how]
        root = tmp_path_factory.mktemp(f"pkg-{how}")
        pkg = root / "mcpgawk"
        pkg.mkdir()
        fallback = root / "fallback" / "mcpgawk"
        fallback.mkdir(parents=True)
        for name in SIBLINGS:
            shutil.copy2(SRC_PKG / f"{name}.py", pkg / f"{name}.py")
        hook = pkg / "guard_hook.py"
        target = str(fallback / al.ANCHOR_FILE)
        # A FUNCTION replacement: a string one has its backslashes processed by re, which turned a
        # Windows path's `\\U` back into `\U`, a syntax error in the copy (Windows CI 2026-11-23).
        new = f"_ANCHOR_FALLBACK = {{'darwin': {target!r}, 'linux': {target!r}}}"
        text, n = re.subn(r"_ANCHOR_FALLBACK = \{.*?\}", lambda _m: new,
                          hook.read_text(), count=1, flags=re.S)
        assert n == 1, "the scratch copy's fallback anchor path could not be moved"
        hook.write_text(text)
        _plant(pkg, how)
        made[how] = pkg
        return pkg

    return get


def _plant(pkg: Path, how: str) -> None:
    if how == "agents-half-loaded":
        f = pkg / "agents.py"
        text = f.read_text()
        assert "\nADAPTERS:" in text
        f.write_text(text.replace("\nADAPTERS:", "\nraise ImportError('planted: half-loaded')\nADAPTERS:", 1))
    elif how == "decision-missing":
        (pkg / "decision.py").unlink()
    elif how in ("decision-raises", "approval_lock-raises", "org_mode-raises"):
        f = pkg / f"{how.split('-')[0]}.py"
        f.write_text(f.read_text() + "\nraise ImportError('planted: sibling import error')\n")
    elif how == "spool-raises":
        f = pkg / "spool.py"
        f.write_text(f.read_text() + "\nraise ImportError('planted: spool import error')\n")
    else:
        raise AssertionError(how)


B_ROWS = {
    "B3-agents-half-loaded": {"personal": "LOUD", "locked": "BLOCK", "organisation": "BLOCK"},
    "B4-decision-missing": {"personal": "LOUD", "locked": "BLOCK", "organisation": "BLOCK"},
    "B5-decision-raises": {"personal": "LOUD", "locked": "BLOCK", "organisation": "BLOCK"},
    "B5-approval_lock-raises": {
        "personal": ("LOUD", pytest.mark.xfail(
            strict=True, reason="matrix B5 says LOUD; on a personal machine (no anchor at the fixed "
                                "path) the decision does not need approval_lock, so the normal "
                                "verdict stands with no warning. Cell to confirm, not changed here")),
        "locked": "BLOCK", "organisation": "BLOCK"},
    "B5-org_mode-raises": {"organisation": "BLOCK"},
}


@pytest.mark.parametrize("situation,mode,fmt,verdict", _cells(B_ROWS))
def test_b_own_install_broken(machine, fault_package, situation, mode, fmt, verdict):
    m = machine(mode)
    m.use_package(fault_package(situation.split("-", 1)[1]))
    proc, elapsed = _run(m, fmt, _event(fmt))
    _check(m, fmt, verdict, proc, elapsed, server="srv" if verdict != "LOUD" else None)


B6_ROWS = {f"B6-projection-{how}": {"personal": "HOLD", "locked": "HOLD", "organisation": "HOLD"}
           for how in ("missing", "unreadable", "stale")}


@pytest.mark.parametrize("situation,mode,fmt,verdict", _cells(B6_ROWS))
def test_b6_projection_missing_unreadable_or_stale(machine, situation, mode, fmt, verdict):
    m = machine(mode)
    how = situation.rsplit("-", 1)[1]
    if how == "missing":
        m.projection.unlink()
    elif how == "unreadable":
        m.projection.write_text("{ not json")
    else:
        m.store.write_text(m.store.read_text() + " ")         # the store moved; its copy did not
    proc, elapsed = _run(m, fmt, _event(fmt))
    _check(m, fmt, verdict, proc, elapsed, server="srv")


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("fmt", FORMATS)
def test_b7_spool_not_writable_keeps_the_verdict_and_says_logging_failed(machine, mode, fmt):
    if WIN:
        pytest.skip("a mode-0500 folder is still writable on Windows; the case needs POSIX permissions")
    m = machine(mode)
    os.chmod(m.spool.parent, 0o500)
    proc, elapsed = _run(m, fmt, _event(fmt))
    err = proc.stderr.decode()
    assert elapsed < BUDGET_S + SLACK_S
    assert proc.returncode == 0 and not _denied(fmt, proc.stdout), err
    assert "could not be logged" in err and "Fix:" in err, err


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("fmt", FORMATS)
def test_b7_spool_module_broken_keeps_the_verdict_and_still_writes_one_row(machine, fault_package,
                                                                            mode, fmt):
    """The spool sibling does not load: the decision does not need it, so the verdict stands, the
    row is still written (the hook's own fallback writer) and stderr names the fix."""
    m = machine(mode)
    m.use_package(fault_package("spool-raises"))
    proc, elapsed = _run(m, fmt, _event(fmt))
    err = proc.stderr.decode()
    assert elapsed < BUDGET_S + SLACK_S
    assert proc.returncode == 0 and not _denied(fmt, proc.stdout), err
    assert "Fix:" in err, err
    rows = m.rows()
    assert len(rows) == 1 and rows[0]["decision"] != "deny", rows


# ── H: hostile or malformed input ─────────────────────────────────────────────────────────────────

#: Proposed limits (report them): nesting deeper than this, or input larger than this, is held.
MAX_DEPTH = getattr(guard_hook, "MAX_EVENT_DEPTH", 100)
MAX_BYTES = getattr(guard_hook, "MAX_EVENT_BYTES", 8 * 1024 * 1024)


def _nested(depth: int):
    v: object = {}
    for _ in range(depth):
        v = {"a": v}
    return v


def _too_large(fmt: str):
    """The H5 payload, as a callable `_run` invokes: the multi-megabyte value lives only inside the
    subprocess call, so no traceback or parametrize id can carry it."""
    def build() -> bytes:
        head = json.dumps(_event(fmt, args={"blob": "__BLOB__"})).encode()
        return head.replace(b"__BLOB__", b"x" * (MAX_BYTES + 1024))
    return build


def _wrong_type(fmt: str) -> dict:
    ev = _event(fmt)
    if fmt == "windsurf":
        ev["tool_info"]["mcp_tool_arguments"] = ["not", "an", "object"]
    elif fmt == "cursor":
        ev["tool_input"] = ["not", "a", "string"]
    else:
        ev["tool_input"] = "not an object"
    return ev


H_ROWS = {f"H{i}-{n}": {"personal": "HOLD", "locked": "HOLD", "organisation": "HOLD"}
          for i, n in ((1, "empty"), (2, "not-json"), (3, "not-an-object"), (4, "too-deep"),
                       (5, "too-large"), (6, "wrong-type"))}
H_ROWS["H7-bom"] = {"personal": "PASS", "locked": "PASS", "organisation": "PASS"}


@pytest.mark.parametrize("situation,mode,fmt,verdict", _cells(H_ROWS))
def test_h_hostile_or_malformed_input(machine, situation, mode, fmt, verdict):
    m = machine(mode)
    kind = situation.split("-", 1)[1]
    if kind == "empty":
        stdin: object = ""
    elif kind == "not-json":
        stdin = "not json at all"
    elif kind == "not-an-object":
        stdin = "[1, 2, 3]"
    elif kind == "too-deep":
        # As text: json.dumps itself cannot encode 1000 levels (audit row 2 measured ~1000 on 3.11).
        deep = '{"a":' * 1000 + "{}" + "}" * 1000
        stdin = json.dumps(_event(fmt, args={"x": "__DEEP__"})).replace('"__DEEP__"', deep)
        if fmt == "cursor":                          # Cursor's tool_input is a JSON string
            stdin = json.dumps(_event(fmt, args={})).replace('"{}"', json.dumps('{"x":' + deep + "}"))
    elif kind == "too-large":
        stdin = _too_large(fmt)                      # built inside _run, never a test local
    elif kind == "wrong-type":
        stdin = _wrong_type(fmt)
    else:
        stdin = b"\xef\xbb\xbf" + json.dumps(_event(fmt)).encode()
    proc, elapsed = _run(m, fmt, stdin)
    _check(m, fmt, verdict, proc, elapsed)


def test_h4_nesting_just_inside_the_limit_is_judged_normally(machine):
    m = machine("personal")
    proc, elapsed = _run(m, "claude", _event("claude", args={"x": _nested(MAX_DEPTH - 10)}))
    _check(m, "claude", "PASS", proc, elapsed)


# ── S: agent-writable state is wrong ──────────────────────────────────────────────────────────────

S_ROWS = {f"S{i}-{n}": {"personal": "HOLD", "locked": "HOLD", "organisation": "HOLD"}
          for i, n in ((1, "projection-pipe"), (2, "spool-pipe"), (3, "projection-slow"),
                       (4, "projection-symlink"), (5, "projection-other-owner"),
                       (5, "store-other-owner"), (6, "projection-list"), (6, "servers-not-object"),
                       # The OPEN or STAT itself blocks (an unreachable network mount): a blocking
                       # file, held on every machine, never read as our own slowness (re-review 2).
                       (7, "projection-open-hangs"), (8, "store-stat-hangs"))}
# Owners the hook ACCEPTS (review item 7): an agent run as root against the person's files, and an NFS
# home whose uids do not match. The files and the store's folder belong to the person: PASS.
S_ROWS.update({f"O{i}-{n}": {"personal": "PASS", "locked": "PASS", "organisation": "PASS"}
               for i, n in ((1, "agent-runs-as-root"), (2, "nfs-uid-mismatch"))})


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="named pipes are POSIX")
@pytest.mark.parametrize("situation,mode,fmt,verdict", _cells(S_ROWS, formats=("claude", "cursor")))
def test_s_agent_writable_state_is_wrong(machine, situation, mode, fmt, verdict):
    m = machine(mode)
    kind = situation.split("-", 1)[1]
    count_rows = True
    if kind == "projection-pipe":
        m.projection.unlink()
        os.mkfifo(m.projection)
    elif kind == "spool-pipe":
        os.mkfifo(m.spool)
        count_rows = False                           # a row cannot be written into a pipe
    elif kind == "projection-slow":
        m.extra_env["MCPGAWK_TEST_SLOW_READ"] = str(m.projection)
    elif kind == "projection-open-hangs":
        m.extra_env["MCPGAWK_TEST_SLOW_OPEN"] = str(m.projection)
    elif kind == "store-stat-hangs":
        m.extra_env["MCPGAWK_TEST_SLOW_OPEN"] = str(m.store)
    elif kind == "projection-symlink":
        elsewhere = m.root / "elsewhere.json"
        shutil.copy2(m.projection, elsewhere)
        m.projection.unlink()
        m.projection.symlink_to(elsewhere)
    elif kind == "projection-other-owner":
        m.extra_env["MCPGAWK_TEST_FAKE_OWNER"] = f"{m.projection}={os.getuid() + 4343}"
    elif kind == "store-other-owner":
        m.extra_env["MCPGAWK_TEST_FAKE_OWNER"] = f"{m.store}={os.getuid() + 4343}"
    elif kind == "agent-runs-as-root":
        m.extra_env["MCPGAWK_TEST_FAKE_UID"] = "0"
    elif kind == "nfs-uid-mismatch":
        m.extra_env["MCPGAWK_TEST_FAKE_UID"] = str(os.getuid() + 4242)
    elif kind == "projection-list":
        m.projection.write_text("[]")
    elif kind == "servers-not-object":
        proj = json.loads(m.projection.read_text())
        proj["servers"] = []
        m.projection.write_text(json.dumps(proj))
    proc, elapsed = _run(m, fmt, _event(fmt))
    _check(m, fmt, verdict, proc, elapsed, server="srv" if verdict == "HOLD" else None,
           count_rows=count_rows)
    if kind == "spool-pipe":
        assert "could not be logged" in proc.stderr.decode()
    if kind in ("projection-slow", "projection-open-hangs", "store-stat-hangs"):
        err = proc.stderr.decode()
        assert "is blocking" in err and "in time" not in err, err


# ── M: machine mode inference ─────────────────────────────────────────────────────────────────────

def _m_machine(machine, case: str) -> Machine:
    if case in ("M1-no-anchor",):
        return machine("personal")
    if case == "M2-approval-anchor-trusted":
        return machine("locked")
    if case == "M3-org-anchor-trusted":
        return machine("organisation")
    if case == "M4-approval-anchor-wrong-owner":
        m = machine("locked")
        m.owner_is_me = False                        # the anchor is the test user's, not root's
        return m
    if case == "M4-approval-anchor-group-writable":
        m = machine("locked")
        os.chmod(m.anchor_dir / al.ANCHOR_FILE, 0o664)
        return m
    if case == "M5-org-anchor-corrupt":
        m = machine("organisation")
        (m.anchor_dir / org_trust.ORG_ANCHOR_FILE).write_text("{ corrupt")
        return m
    if case in ("M6-org-folder-unsearchable", "M6-approval-folder-unsearchable"):
        m = machine("organisation" if case.startswith("M6-org") else "locked")
        os.chmod(m.anchor_dir, 0o000)
        return m
    raise AssertionError(case)


M_CASES = [
    ("M1-no-anchor", "approved", "PASS"), ("M1-no-anchor", "never", "HOLD"),
    ("M2-approval-anchor-trusted", "approved", "PASS"), ("M2-approval-anchor-trusted", "never", "HOLD"),
    ("M3-org-anchor-trusted", "approved", "PASS"), ("M3-org-anchor-trusted", "never", "HOLD"),
    ("M4-approval-anchor-wrong-owner", "approved", "HOLD"), ("M4-approval-anchor-wrong-owner", "never", "HOLD"),
    ("M4-approval-anchor-group-writable", "approved", "HOLD"),
    ("M4-approval-anchor-group-writable", "never", "HOLD"),
    ("M5-org-anchor-corrupt", "approved", "HOLD"), ("M5-org-anchor-corrupt", "never", "HOLD"),
    ("M6-org-folder-unsearchable", "approved", "HOLD"), ("M6-org-folder-unsearchable", "never", "HOLD"),
    ("M6-approval-folder-unsearchable", "approved", "HOLD"),
    ("M6-approval-folder-unsearchable", "never", "HOLD"),
]


@pytest.mark.parametrize("fmt", ("claude", "cursor"))
@pytest.mark.parametrize("case,server_kind,verdict", [
    pytest.param(c, s, v if isinstance(v, str) else v[0],
                 marks=() if isinstance(v, str) else (v[1],),
                 id=f"{c}-{s}") for c, s, v in M_CASES])
def test_m_machine_mode_inference(machine, case, server_kind, verdict, fmt):
    if case.startswith("M6") and hasattr(os, "geteuid") and os.geteuid() == 0:
        pytest.skip("root can search a mode-000 folder")
    if case.startswith("M6") and WIN:
        pytest.skip("a mode-000 folder is still searchable on Windows; the case needs POSIX permissions")
    if case.startswith("M4-approval-anchor-wrong-owner") and hasattr(os, "geteuid") \
            and os.geteuid() == 0:
        pytest.skip("run as root, the test user's anchor IS root-owned, so it reads as trusted")
    m = _m_machine(machine, case)
    server = "srv" if server_kind == "approved" else "fresh"
    proc, elapsed = _run(m, fmt, _event(fmt, server))
    _check(m, fmt, verdict, proc, elapsed, server=server if verdict != "PASS" else None)


# ── static and shape pins ─────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("fmt", FORMATS)
def test_the_inline_deny_shape_is_the_adapters_own(fmt):
    """`_fail` builds the deny payload with no sibling import (agents.py may be the broken one).
    It must be exactly the adapter's shape, or a hold reads as a malformed hook (Cursor allows)."""
    from mcpgawk import agents
    inline = getattr(guard_hook, "_inline_deny", None)
    assert callable(inline), "guard_hook._inline_deny is missing"
    assert inline(fmt, "why") == agents.deny_payload(fmt, "why")
    # With a person-only line (class G): the same shape from both builders.
    assert inline(fmt, "why", "run it") == agents.deny_payload(fmt, "why", "run it")


@pytest.mark.skipif(WIN, reason=WIN_REASON)
@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root searches mode 000")
def test_an_unreadable_organisation_anchor_alone_is_undecidable(tmp_path, monkeypatch):
    """M6 at process level is also caught by the approval-anchor read (same folder). This pins the
    organisation branch by itself: its folder unsearchable, the lock folder plainly empty."""
    locked = tmp_path / "org"
    locked.mkdir()
    empty = tmp_path / "lock" / "mcpgawk"
    empty.mkdir(parents=True)
    monkeypatch.setattr(al, "ANCHOR_DIRS", {al._platform(): empty})
    monkeypatch.setattr(guard_hook, "_org_anchor_file", lambda: str(locked / org_trust.ORG_ANCHOR_FILE))
    os.chmod(locked, 0o000)
    try:
        assert guard_hook._machine_mode() == "undecidable"
    finally:
        os.chmod(locked, 0o755)


def test_a_half_loaded_sibling_is_not_left_registered(fault_package):
    """Audit row 6: a sibling that raised half-way stayed in sys.modules, so the next lookup got a
    half-built module. The hook's later checks mask that at process level, so it is pinned here."""
    import importlib.util
    pkg = fault_package("agents-half-loaded")
    spec = importlib.util.spec_from_file_location("_matrix_scratch_guard_hook", pkg / "guard_hook.py")
    hook = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(hook)
    prior = sys.modules.pop("_mcpgawk_agents", None)
    try:
        assert hook._load_sibling("agents") is None
        assert "_mcpgawk_agents" not in sys.modules
    finally:
        sys.modules.pop("_mcpgawk_agents", None)
        if prior is not None:
            sys.modules["_mcpgawk_agents"] = prior


def test_main_has_no_bare_return_before_a_verdict():
    """Every way out of the hook's decision body is a decided verdict: no `return EXIT_OK` (or any
    bare constant) inside `_main_body`, which is where a call used to slip through undecided."""
    import ast
    tree = ast.parse(HOOK.read_text())
    body = next((n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "_main_body"),
                None)
    assert body is not None, "guard_hook._main_body is missing"
    bare = [n.lineno for n in ast.walk(body) if isinstance(n, ast.Return)
            and (n.value is None or isinstance(n.value, ast.Constant)
                 or (isinstance(n.value, ast.Name) and n.value.id in ("EXIT_OK", "EXIT_DENY", "None")))]
    assert not bare, f"bare return(s) in _main_body at lines {bare}"


def test_no_agent_writable_file_is_opened_outside_the_safe_reader():
    """Class B: every read of agent-writable state goes through one helper that accepts regular
    files only and never blocks on open. Pinned by source: no `read_text(` / `open(` call in the
    hook outside that helper, raw `os.open` included."""
    import ast
    tree = ast.parse(HOOK.read_text())
    # _first_for_this_call (2026-12-07) only CREATES an empty claim file, O_CREAT|O_EXCL|O_NOFOLLOW:
    # it reads nothing, cannot block, and fails on anything already at the path.
    allowed = {"_read_agent_file", "_fallback_log", "_first_for_this_call"}
    bad = []
    for fn in (n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)):
        if fn.name in allowed:
            continue
        for call in (c for c in ast.walk(fn) if isinstance(c, ast.Call)):
            f = call.func
            name = f.attr if isinstance(f, ast.Attribute) else (f.id if isinstance(f, ast.Name) else "")
            if name in ("read_text", "read_bytes", "open", "fdopen"):
                bad.append(f"{fn.name}:{call.lineno}")
    assert not bad, f"agent-writable reads outside the safe reader: {bad}"


@pytest.mark.parametrize("fault", ["state", "mode"])
def test_the_gateway_filter_refuses_a_hold_fault_rather_than_passing_it_unjudged(tmp_path, monkeypatch,
                                                                                fault):
    """obot_filter calls `_decide` directly. A W1 hold fault there must be the hook's own decided
    outcome (a refusal), not the filter's catch-all, which passes unjudged when fail-open."""
    from mcpgawk import obot_filter
    exc = guard_hook._StateWrong("planted") if fault == "state" else guard_hook._Undecidable("planted")

    def boom(*_a, **_k):
        raise exc
    monkeypatch.setattr(guard_hook, "_decide", boom)
    call = {"accept": True, "mutated": False,
            "message": {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                        "params": {"name": "read", "arguments": {}}}}
    v = obot_filter.evaluate(call, server="srv", store_path=tmp_path / "history.json",
                             fail_closed=False, record=False)
    assert v["accept"] is False, v


# ── the time budget and the watchdog (review 2026-11-22, items 1, 2, 4, 5) ────────────────────────

def test_the_budget_sits_strictly_inside_the_installed_hook_timeout():
    """Re-review 1: budget, plus everything the watchdog may still spend (lock wait, log join,
    flush), stays at least 3 s inside the agent's timeout, for interpreter start-up (Windows)."""
    gh = guard_hook
    assert gh.INSTALLED_HOOK_TIMEOUT_S == guard.HOOK_TIMEOUT_S
    spent = gh.HOOK_BUDGET_S + gh.WATCHDOG_LOCK_WAIT_S + gh.WATCHDOG_LOG_JOIN_S + gh.WATCHDOG_FLUSH_S
    assert 0 < gh.HOOK_BUDGET_S and spent <= gh.INSTALLED_HOOK_TIMEOUT_S - 3


def test_the_budget_counts_from_process_start_not_from_run(monkeypatch, tmp_path):
    """Re-review 1: time spent before _run (imports, sibling loads) is inside the budget."""
    import threading
    _in_process(monkeypatch, tmp_path, "")
    monkeypatch.setattr(guard_hook, "_PROCESS_START", time.monotonic() - 0.9)
    real = guard_hook._decided

    def slow(fmt, ctx):
        time.sleep(1.5)
        return real(fmt, ctx)
    monkeypatch.setattr(guard_hook, "_decided", slow)
    fired: list = []
    ended = threading.Event()
    t0 = time.monotonic()

    def fake_exit(code):
        fired.append(time.monotonic() - t0)
        ended.set()
    th = threading.Thread(target=lambda: _swallow(lambda: guard_hook._run(
        ["--format", "cursor"], watchdog=True, budget=1.0, exit_fn=fake_exit)), daemon=True)
    th.start()
    assert ended.wait(5)
    assert fired[0] < 0.6, f"the watchdog waited {fired[0]:.2f}s from _run, not from process start"


def test_the_watchdog_writes_a_last_resort_deny_when_its_verdict_cannot_be_built(monkeypatch,
                                                                                  tmp_path):
    """Re-review 3: _fail raising inside the watchdog used to exit 0 with nothing written."""
    import threading
    out = _in_process(monkeypatch, tmp_path, "")
    real = guard_hook._decided

    def slow(fmt, ctx):
        time.sleep(0.5)
        return real(fmt, ctx)

    def broken_fail(*_a, **_k):
        raise RuntimeError("planted")
    monkeypatch.setattr(guard_hook, "_decided", slow)
    monkeypatch.setattr(guard_hook, "_fail", broken_fail)
    seen: dict = {}
    ended = threading.Event()

    def fake_exit(code):
        seen["stdout"], seen["code"] = out.getvalue(), code
        ended.set()
    th = threading.Thread(target=lambda: _swallow(lambda: guard_hook._run(
        ["--format", "claude"], watchdog=True, budget=0.05, exit_fn=fake_exit)), daemon=True)
    th.start()
    assert ended.wait(5)
    assert '"permissionDecision": "deny"' in seen["stdout"], seen
    assert seen["code"] == 0                         # Claude Code: the deny is in the JSON


def test_the_watchdog_exits_with_the_deny_code_when_writing_raises(monkeypatch, tmp_path):
    """Re-review 3: the write itself raising still ends with the exit-coded agent's deny (2)."""
    import threading
    _in_process(monkeypatch, tmp_path, "")
    real = guard_hook._decided

    def slow(fmt, ctx):
        time.sleep(0.5)
        return real(fmt, ctx)
    monkeypatch.setattr(guard_hook, "_decided", slow)
    monkeypatch.setattr(guard_hook, "_safe_emit", lambda _v: False)
    written: list = []
    monkeypatch.setattr(guard_hook, "_last_resort_write", lambda fmt: written.append(fmt))
    codes: list = []
    ended = threading.Event()

    def fake_exit(code):
        codes.append(code)
        ended.set()
    th = threading.Thread(target=lambda: _swallow(lambda: guard_hook._run(
        ["--format", "cursor"], watchdog=True, budget=0.05, exit_fn=fake_exit)), daemon=True)
    th.start()
    assert ended.wait(5)
    assert codes == [2] and written == ["cursor"]


#: A plain overrun: the hook's OWN slowness (loading decision.py stalls), no agent-writable file blocking.
#: Our slowness on a personal machine passes loudly (the own-install rule); locked and organisation hold.
T_ROWS = {"T1-plain-overrun": {"personal": "LOUD", "locked": "BLOCK", "organisation": "BLOCK"}}


@pytest.mark.parametrize("situation,mode,fmt,verdict", _cells(T_ROWS, formats=("claude", "cursor")))
def test_t_a_plain_budget_overrun_is_our_slowness_not_a_bad_file(machine, situation, mode, fmt,
                                                                 verdict):
    m = machine(mode)
    m.extra_env["MCPGAWK_TEST_SLOW_EXEC"] = "decision.py"
    proc, elapsed = _run(m, fmt, _event(fmt))
    _check(m, fmt, verdict, proc, elapsed, server="srv" if verdict == "BLOCK" else None)
    err = proc.stderr.decode()
    assert "could not finish checking this call in time" in err, err
    assert "replaced to stall it" not in err, err


def _in_process(monkeypatch, tmp_path, stdin: str):
    import io
    monkeypatch.setenv("MCPGAWK_SPOOL", str(tmp_path / "calls.jsonl"))
    monkeypatch.setenv("MCPGAWK_HISTORY", str(tmp_path / "history.json"))
    out = io.StringIO()
    # The budget counts from process start; for an in-process run, "start" is now.
    monkeypatch.setattr(guard_hook, "_PROCESS_START", time.monotonic())
    monkeypatch.setattr(guard_hook.sys, "stdin", io.StringIO(stdin))
    monkeypatch.setattr(guard_hook.sys, "stdout", out)
    return out


def test_the_watchdog_never_ends_the_process_between_claim_and_write(monkeypatch, tmp_path):
    """Item 1: the budget fires while _run has claimed its verdict but not yet written it. The
    watchdog must not end the process until the deny is on stdout (an empty stdout with exit 0 is a
    pass on Claude Code)."""
    import threading
    out = _in_process(monkeypatch, tmp_path, "")              # empty input: a decided hold
    monkeypatch.setattr(guard_hook, "_before_emit_for_tests", lambda: time.sleep(0.5))
    seen: dict = {}
    ended = threading.Event()

    def fake_exit(code):
        seen["stdout"], seen["code"] = out.getvalue(), code
        ended.set()
    rc = guard_hook._run(["--format", "cursor"], watchdog=True, budget=0.05, exit_fn=fake_exit)
    assert ended.wait(5), "the watchdog never ended the process"
    assert '"permission": "deny"' in seen["stdout"], seen
    assert seen["code"] == 2 and rc == 2


def test_the_watchdog_always_ends_the_process_even_when_writing_raises(monkeypatch, tmp_path):
    """Item 2: a raise inside the watchdog (a closed stdout) used to skip os._exit."""
    import threading
    _in_process(monkeypatch, tmp_path, "")
    real_decided = guard_hook._decided

    def slow_decided(fmt, ctx):
        time.sleep(0.5)
        return real_decided(fmt, ctx)

    def broken_emit(_v):
        raise BrokenPipeError("stdout closed")
    monkeypatch.setattr(guard_hook, "_decided", slow_decided)
    monkeypatch.setattr(guard_hook, "_safe_emit", broken_emit)
    ended = threading.Event()
    codes: list = []

    def fake_exit(code):
        codes.append(code)
        ended.set()
    t = threading.Thread(target=lambda: _swallow(lambda: guard_hook._run(
        ["--format", "cursor"], watchdog=True, budget=0.05, exit_fn=fake_exit)), daemon=True)
    t.start()
    assert ended.wait(5), "a raise in the watchdog left the process running"
    assert codes == [2]


def _swallow(fn):
    try:
        fn()
    except BaseException:                            # noqa: BLE001 - the main side may raise here
        pass


def test_a_raise_while_writing_the_verdict_still_returns_the_deny_code(monkeypatch, tmp_path):
    """Item 2: main's own write raising (BrokenPipe) must still exit with the deny code, never 1."""
    _in_process(monkeypatch, tmp_path, "")

    def broken(_v):
        raise BrokenPipeError("stdout closed")
    monkeypatch.setattr(guard_hook, "_emit", broken)
    assert guard_hook.main(["--format", "cursor"]) == 2


def test_in_process_main_never_starts_the_watchdog(monkeypatch, tmp_path):
    """Item 5: main() in process (tests, importers) must never be able to os._exit the caller."""
    import ast
    _in_process(monkeypatch, tmp_path, "")
    started: list = []
    monkeypatch.setattr(guard_hook, "_watchdog", lambda *a, **k: started.append(a))
    guard_hook.main(["--format", "claude"])
    assert started == []
    tree = ast.parse(HOOK.read_text())
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
             and any(k.arg == "watchdog" and isinstance(k.value, ast.Constant) and k.value.value is True
                     for k in n.keywords)]
    main_block = next(n for n in tree.body if isinstance(n, ast.If)
                      and "__main__" in ast.unparse(n.test))
    inside = {id(n) for n in ast.walk(main_block)}
    assert calls and all(id(c) in inside for c in calls), "watchdog=True outside the __main__ block"


@pytest.mark.parametrize("decided", ["deny", "pass"])
@pytest.mark.parametrize("broken", ["_decided_row", "_hold_line"])
def test_describing_a_decided_verdict_can_never_change_it(monkeypatch, tmp_path, decided, broken):
    """Item 3: a raise while wording the verdict or building its row must not flip it."""
    out = _in_process(monkeypatch, tmp_path, json.dumps(_event("claude")))
    deny = guard_hook._deny("claude", "planted deny", "planted")
    result = ((deny, None, "declared", True, "planted deny", None) if decided == "deny"
              else (None, None, "declared", True, None, None))
    monkeypatch.setattr(guard_hook, "_decide", lambda *a, **k: result)

    def boom(*_a, **_k):
        raise RuntimeError("planted while describing")
    monkeypatch.setattr(guard_hook, broken, boom)
    rc = guard_hook.main(["--format", "claude"])
    assert rc == 0
    denied = '"permissionDecision": "deny"' in out.getvalue()
    assert denied is (decided == "deny"), out.getvalue()
