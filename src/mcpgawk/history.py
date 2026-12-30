"""Local, human-readable drift history. JSON on disk — never leaves the machine.

Default: $MCPGAWK_HISTORY or ~/.mcpgawk/history.json. This is the ONLY state mcpgawk persists,
and it's the user's own machine. No sync, no cloud.
"""
from __future__ import annotations

import hashlib
import copy
import json
import os
import re
import shutil
import sys
import time
from contextlib import contextmanager
from typing import Any

from . import state, state_home
from .probe import ServerSnapshot


#: The store's single owner also owns the two literals that name it, so anything that must build
#: a redirected store path (a test harness, `mcpgawk demo`) references these instead of repeating
#: the strings — which is what the layer invariant `test_only_history_py_derives_the_history_store
#: _path` enforces.
STORE_ENV = "MCPGAWK_HISTORY"
STORE_FILENAME = "history.json"


def default_path() -> str:
    override = os.environ.get(STORE_ENV)
    if override and state_home._ignored():
        override = None                             # D8: not on a managed machine
    if override:
        # Absolute, always. A bare file name has no directory part, and everything that writes
        # beside the store (`os.makedirs(dirname)`, the lock file) crashed on the empty string:
        # `MCPGAWK_HISTORY=history.json mcpgawk scan` ended in a traceback (found 2026-11-14).
        return os.path.abspath(override)
    return str(state_home.mcpgawk_dir() / STORE_FILENAME)


class InvalidServerKey(ValueError):
    """A proposed NEW trust-store key that is not a server identity mcpgawk could have produced."""


#: Every scheme `key_for` / `legacy_key_for` can emit. A top-level entry is created by exactly one
#: thing — a server we probed — so its key is always `<scheme>:<name>`. That prefix, not a character
#: class, is the honest discriminator: the real store legitimately contains
#: `mcp:BrowserStack MCP Server` (spaces and all), while the junk rows were bare `s` and `srv`.
SERVER_KEY_SCHEMES = ("mcp", "stdio", "http", "sse")

#: A key is a permanent row that `status` and `baseline` COUNT as "a server you approved", so it is
#: also a display string. Bound the length and refuse control characters rather than render them.
_MAX_SERVER_KEY = 256


def validated_server_key(key: str) -> str:
    """The one gate on what may BECOME a top-level trust-store entry. Returns `key` unchanged.

    Every writer used `setdefault(key, {})` on whatever string it was handed, so
    `mcpgawk monitor approve srv` wrote that literal string as an approved server — no scheme, no
    alias, no validation. `mcpgawk status` and `mcpgawk baseline` then counted and rendered it: the
    founder's real store reported **15 approved servers where 13 were real**, the two extras being
    `s` and `srv` leaked out of `tests/test_monitor_approve_cli.py`. An inflated count of "servers
    you approved" is not cosmetic — it is the number the product uses to tell someone how much of
    their fleet is covered, so it overstates coverage in the one place that must never overstate.

    Raises rather than normalising. A caller holding a name this rejects does not know what it is
    approving; rewriting it quietly would move that confusion into the store instead of stopping it.
    Callers with a bare config name (monitor's `server_id`) must say which scheme they mean — see
    `spine.publish`, which resolves first and falls back to `mcp:` explicitly.

    Applied only on CREATION (see `server_entry`): an existing key, including a legacy junk row,
    stays writable so that muting or re-approving a server recorded by an older build still works.
    """
    if not isinstance(key, str):
        raise InvalidServerKey(f"server key must be a string, got {type(key).__name__}")
    if not key or key.strip() != key:
        raise InvalidServerKey(f"{key!r} is empty or has surrounding whitespace")
    if len(key) > _MAX_SERVER_KEY:
        raise InvalidServerKey(
            f"server key is {len(key)} characters, over the {_MAX_SERVER_KEY} limit")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in key):
        raise InvalidServerKey(f"{key!r} contains control characters")
    scheme, sep, name = key.partition(":")
    if not sep or scheme not in SERVER_KEY_SCHEMES or not name.strip():
        raise InvalidServerKey(
            f"{key!r} is not a server identity — a trust-store entry is written as "
            f"'<scheme>:<name>' with scheme one of {', '.join(SERVER_KEY_SCHEMES)} "
            f"(e.g. 'mcp:{key}'). This would become a permanent row that `mcpgawk status` counts "
            f"as a server you approved."
        )
    return key


def server_entry(store: dict[str, Any], key: str) -> dict[str, Any]:
    """The ONLY way to reach a server's entry for writing. Validates on creation.

    Gated here, at the write, rather than in each command: "every caller validates" is a property
    that decays the moment someone adds a caller, and this store has four writers already.
    `tests/test_server_key_gate_invariant.py` fails the build if a fifth reaches `servers` directly.
    """
    servers = store.setdefault("servers", {})
    if key not in servers:
        validated_server_key(key)
    return servers.setdefault(key, {})


#: Environment markers set by coding agents. Their presence means the process was started by an
#: agent, so whoever is "typing" is a model — not the human whose trust decision this is.
AGENT_ENV_MARKERS = ("CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "AI_AGENT", "CURSOR_TRACE_ID")

#: The deliberate escape hatch for CI, which legitimately has no TTY and no human. Deliberately NOT
#: mentioned in any blocked-call message: the whole point is that an agent reading a denial cannot
#: learn the bypass from it. It waives ONLY the missing terminal, never an agent-session marker:
#: an agent with a shell can set an env var as easily as a pipeline can (founder 2026-09-27).
APPROVE_OVERRIDE_ENV = "MCPGAWK_APPROVE_NONINTERACTIVE"


class ApprovalBlocked(RuntimeError):
    """A process with no demonstrable human present tried to move a trusted baseline.

    Raised by the WRITERS, not by the commands. Every command that approves already checks the gate
    itself so it can print a decent message and exit 4; this exists so that a route which forgets to
    — or one written next year — fails loudly instead of moving the baseline anyway. That is not
    hypothetical: `mcpgawk monitor approve` was exactly such a route, and it exited 0.
    """

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


#: What the refusal says the person is deciding. Approvals use the default; a caller that is not
#: an approval names its own action (round 12: `guard watch --remove` was refused for "moving the
#: trusted baseline", which it does not do).
MOVING_THE_BASELINE = "Moving the trusted baseline"


def approval_blocked_reason(action: str = MOVING_THE_BASELINE) -> str | None:
    """Why this process must not be allowed to move the trusted baseline, or None if it may.

    THE HOLE THIS CLOSES (found 2026-07-27 by running the product as an agent would): the guard
    blocked a malicious tool, and the denial text told the agent to run `mcpgawk approve <server>`
    to accept the change. The agent has a shell. It ran it, and the malicious tool was allowed on
    the retry — the control handed its own bypass to the audience most likely to be acting on an
    injected instruction.

    Approval is the one operation that must come from the human. It is the moment trust moves, so
    it is gated on evidence a human is present: an interactive terminal, and no agent-session
    marker in the environment. Both, because either alone is weak — an agent can run without a TTY
    marker set, and a human can be inside an agent's terminal.

    Lives HERE, in the store module, rather than beside the command that first needed it. The gate
    guards a WRITE to this file; keeping it next to one caller is what let another caller reach the
    same write without it.
    """
    agent = [m for m in AGENT_ENV_MARKERS if os.environ.get(m)]
    # The agent check comes FIRST and the CI hatch cannot waive it. Until 2026-09-27 the hatch was
    # read first, so `MCPGAWK_APPROVE_NONINTERACTIVE=1 mcpgawk approve` from inside an agent
    # session moved the baseline — one env var, settable by the very agent this gate exists to stop.
    if agent:
        return (f"this looks like an agent session ({', '.join(agent)} set). {action} "
                f"is a decision for the person at the keyboard, not for the assistant — "
                f"a blocked tool call is exactly when an agent would be asked to approve its way "
                f"past one. Run this yourself in your own terminal.")
    # AN AGENT ABOVE US, markers stripped. MEASURED 2026-11-05 (docs/design-approve-presence-
    # 2026-11-05.md run 2): `env -u <markers> script -q /dev/null mcpgawk approve` from an agent's
    # tool call moved the baseline — this walk saw `claude` and only RECORDED it. Refused here,
    # before the hatch, which cannot waive it. Evidence, not proof (see AGENT_PROCESS_NAMES); the
    # message names the agent and never how it was found.
    proc = agent_process()
    if proc:
        return (f"{proc} is running this. {action} is a decision for the person "
                f"at the keyboard, not for the assistant. Run this yourself in your own terminal.")
    if os.environ.get(APPROVE_OVERRIDE_ENV) == "1":
        return None
    if not _stdin_is_tty():
        if action != MOVING_THE_BASELINE:
            return (f"no interactive terminal. {action} needs a person present; refusing rather "
                    f"than assuming consent.")
        return ("no interactive terminal. Approving a changed server is a trust decision and needs "
                "a human present; refusing rather than assuming consent.")
    return None


#: What a locked machine says to a writer that holds no unlocked key. Names the person and the
#: terminal, never a flag or a file: an agent reading this learns nothing it can set.
LOCKED_NEEDS_PASSPHRASE = ("this machine requires the approval passphrase to approve. Run this "
                           "yourself in your own terminal and type it when asked.")


ORG_MANAGED = ("this laptop is managed by your organisation, so its approver decides which MCP servers "
               "it may use. Nothing was approved here.")


def org_managed() -> bool:
    """Whether a root-owned organisation anchor is present (trusted, or present but untrusted: either
    way a local approval would decide nothing). Unloadable code is "not managed": the hook, not this
    gate, holds an undecidable machine."""
    try:
        from . import org_trust
        return org_trust.read_org_anchor().status in ("trusted", "untrusted")
    except Exception:                               # noqa: BLE001 - loaded by path in the hook
        return False


def require_human_approval(signer: Any = None) -> None:
    """Raise `ApprovalBlocked` unless a human is demonstrably present — and, on a LOCKED machine,
    unless `signer` is an unlocked approval key the anchor trusts (approval_lock, FOUNDER 2026-11-06).

    The single call every function that moves a trusted baseline must make, passing the signer it
    holds (None when it holds none). `tests/test_baseline_writer_gate_invariant.py` enumerates those
    functions and fails the build if one stops making it, or stops passing `signer=`.
    """
    reason = approval_blocked_reason()
    if reason is not None:
        raise ApprovalBlocked(reason)
    # NON-NEGOTIABLE #7 (W5a, D5): on a laptop managed by an organisation, no local approval moves
    # anything. The organisation's signed list decides; a held server is asked for in the report.
    if org_managed():
        raise ApprovalBlocked(ORG_MANAGED)
    from . import approval_lock
    anchor = approval_lock.read_anchor()
    if anchor.status == "trusted":
        if signer is None:
            raise ApprovalBlocked(LOCKED_NEEDS_PASSPHRASE)
        if getattr(signer, "public_key", None) != anchor.public_key:
            raise ApprovalBlocked("the approval key in use is not the one this machine's anchor "
                                  "trusts, so nothing was approved.")


def approval_payload(key: str, rec: dict[str, Any], approved_at: Any) -> dict[str, Any]:
    """What enforcement reads FROM AN APPROVAL (design §4.1): the server key, the tool hashes, the
    approved parameter names in the projection's own shape, and when. Recomputed identically from
    a projection row. The signature covers the approval and nothing beside it; see
    approval_lock.payload for what the guard reads that is not signed (review G6)."""
    from . import approval_lock
    return approval_lock.payload(key, rec.get("tools"), projected_props(rec), approved_at)


def projected_props(rec: dict[str, Any]) -> dict[str, list] | None:
    """`{tool: [param, …]}` from an approved record's `props`, the shape the projection carries."""
    props = rec.get("props")
    if not isinstance(props, dict):
        return None
    return {ident[len("tool."):]: list(v) for ident, v in props.items()
            if isinstance(ident, str) and ident.startswith("tool.") and isinstance(v, list)}


#: The entry key holding the SECOND approval signature (approval_lock.payload2): over the
#: full-length evidence of the approval. Beside `approved_sig`, which is unchanged.
SIG2_KEY = "approved_sig2"
#: The keys of a sighting that carry full-length evidence, and the block an approval keeps.
STRONG_FIELDS = ("items2", "schemas2", "strong_rule", "strong")


def approval_payload2(key: str, rec: Any, approved_at: Any) -> dict[str, Any] | None:
    """What `sig2` signs for this approved record, or None when it carries no valid `strong`."""
    from . import approval_lock, surface_judge
    strong = surface_judge.valid_strong(rec)
    if strong is None:
        return None
    return approval_lock.payload2(key, strong["pin"], surface_judge.tool_digests(strong["items2"]),
                                  approved_at)


def _machine_lock() -> tuple[str, bytes | None]:
    """`("open", None)`: no approval lock here, the store is all there is to trust. `("locked",
    key)`: approvals are signed. `("closed", None)`: an anchor is there and cannot be trusted, so
    nothing unsigned is taken as strong and nothing is gained."""
    from . import approval_lock
    try:
        anchor = approval_lock.read_anchor()
    except Exception:                                   # noqa: BLE001 - cannot tell: trust nothing
        return "closed", None
    if anchor.status == "trusted":
        return "locked", anchor.public_key
    return ("open", None) if anchor.status in ("absent", "unsupported") else ("closed", None)


def strong_trust(entry: Any, key: str, lock: "tuple[str, bytes | None] | None" = None) -> str:
    """Whether the `strong` block of this entry's approval may be read (spec N6): "trusted" on an
    unlocked machine; on a locked one only under a `sig2` that verifies, else "unsigned" (none was
    made: the approval is a weak one) or "invalid" (one was made and no longer matches: nothing
    about this server is taken on trust). ONE rule for the projection, the queue and the latch."""
    from . import approval_lock
    state, public_key = lock if lock is not None else _machine_lock()
    if state == "open":
        return "trusted"
    sig2 = entry.get(SIG2_KEY) if isinstance(entry, dict) else None
    if not sig2:
        return "unsigned"
    if state != "locked" or not public_key:
        return "invalid"
    payload = approval_payload2(key, entry.get("approved"), entry.get("approved_at"))
    if payload is not None and approval_lock.verify(public_key, payload, sig2):
        return "trusted"
    return "invalid"


def judgement(entry: Any, key: str, rec: Any, lock: "tuple[str, bytes | None] | None" = None):
    """`surface_judge`'s verdict on `rec` against this entry's approval, under `strong_trust`.
    None when either is not a record. THE call every store reader makes: the projection writer,
    `pending`, the latch and the mutes."""
    from . import drift
    base = entry.get("approved") if isinstance(entry, dict) else None
    if not (isinstance(base, dict) and isinstance(rec, dict)):
        return None
    trust = strong_trust(entry, key, lock)
    try:
        j = drift.surface_judgement(base, rec, trusted=trust == "trusted")
    except Exception:                                   # noqa: BLE001 - a malformed record
        return None
    return j.distrusted() if j is not None and trust == "invalid" else j


def with_strong(rec: dict[str, Any]) -> dict[str, Any]:
    """The record an approval keeps for this sighting: a COPY carrying `strong` when the sighting
    has full-length digests for exactly its items, else the sighting itself (a weak approval).
    A copy, so the sighting in `history[]` is never rewritten."""
    from . import surface_judge
    strong = surface_judge.strong_of(rec)
    if strong is None:
        if isinstance(rec, dict) and "strong" in rec:
            return {k: v for k, v in rec.items() if k != "strong"}
        return rec
    return {**rec, "strong": strong}


def sign_strong(entry: dict[str, Any], key: str, signer: Any) -> None:
    """Write or clear `sig2` for the approval as it now stands. Every path that sets `approved`
    or its signature calls this, so a signature never outlives the record it vouched for."""
    payload = approval_payload2(key, entry.get("approved"), entry.get("approved_at"))
    if signer is not None and payload is not None:
        entry[SIG2_KEY] = signer.sign(payload)
    else:
        entry.pop(SIG2_KEY, None)


def strengthenable(store: dict[str, Any]) -> list[str]:
    """Weak approvals `approve --stronger` may move: the last scan carries full-length digests
    and is, by everything the older evidence can say, the approved server. Two kinds:
      - S1: the pin, the names and every short hash agree, with nothing waiting on the person;
      - HELD (second review, 12 Dec 2026): the approval's own pin is from an older rule or
        missing (S4, held as S3), and the short hashes itemise nothing (the same names, no tool
        changed, added or removed). `approve --stronger` shows each of these in full, as
        `approve SERVER` does, before it asks (`held_strengthenable`)."""
    from . import surface_judge
    waiting = set(pending(store))
    older = set(unprotected_baselines(store))
    out = []
    for key in weak_baselines(store):
        entry = store["servers"][key]
        seen = last(store, key)
        if not isinstance(seen, dict) or surface_judge.strong_of(seen) is None:
            continue
        j = judgement(entry, key, seen, ("locked", None))      # nothing taken on trust
        if j is None:
            continue
        if j.state == surface_judge.S1 and key not in waiting:
            out.append(key)
        elif (key in older and j.state == surface_judge.S4 and j.keys
              and set(j.keys.values()) == {surface_judge.UNVERIFIED}):
            out.append(key)
    return sorted(out)


def held_strengthenable(store: dict[str, Any]) -> list[str]:
    """The HELD kind of `strengthenable`: shown one by one, in full, before anything is signed."""
    older = set(unprotected_baselines(store))
    return [k for k in strengthenable(store) if k in older]


def unprotected_baselines(store: dict[str, Any]) -> list[str]:
    """Weak approvals whose OWN pin predates today's pin rule, or that have none: for these
    nothing but the twelve-character hashes can say a tool changed, so a rewrite prepared to
    keep them is not caught until the person approves the server again. `status` names them."""
    from . import drift
    out = []
    for key in weak_baselines(store):
        base = store["servers"][key]["approved"]
        if not (drift._pin_basis_of(base) == drift.PIN_BASIS and isinstance(base.get("pin"), str)
                and base.get("pin")):
            out.append(key)
    return out


def weak_baselines(store: dict[str, Any]) -> list[str]:
    """Approved servers whose approval carries no full-length evidence this machine trusts: they
    are still checked (pin, short hashes and names at every sighting), and `status` counts them."""
    lock = _machine_lock()
    out = []
    for key, entry in (store.get("servers") or {}).items():
        if not (isinstance(entry, dict) and isinstance(entry.get("approved"), dict)):
            continue
        from . import drift, surface_judge
        if (surface_judge.valid_strong(entry["approved"]) is None
                or strong_trust(entry, key, lock) != "trusted"
                or drift.skills_on_the_older_check(entry["approved"])):
            out.append(key)
    return sorted(out)


def guard_file_from_an_older_build(path: str | None = None) -> str | None:
    """The guard file's path when an OLDER mcpgawk on this machine wrote it (no readable server row
    carries this build's `judge` stamp), else None. Spec case 17: the hook holds every server with
    the older-writer words, and `status` says so. Never raises."""
    proj = projection_path(path)
    try:
        with open(proj, encoding="utf-8") as f:
            rows = (json.load(f).get("servers") or {}).values()
    except (OSError, ValueError, AttributeError):
        return None
    # EVERY readable row without the stamp (final review, round 3): one unstamped row among
    # stamped ones is that server's own hold, not an older writer of the file.
    readable = [r for r in rows if isinstance(r, dict) and not r.get("unreadable")]
    stale = bool(readable) and all(r.get("judge") != JUDGE for r in readable)
    return proj if stale else None


def signature_state(store: dict[str, Any], key: str) -> str | None:
    """None on an unlocked machine. Locked: "valid" when this server's approval carries a signature
    the anchor's key verifies over `approval_payload`, "missing" when it carries none, "invalid"
    otherwise (tampered, or signed by another key)."""
    from . import approval_lock
    anchor = approval_lock.read_anchor()
    if anchor.status != "trusted":
        return None
    e = (store.get("servers") or {}).get(key) or {}
    rec = e.get("approved")
    sig = e.get("approved_sig")
    if not isinstance(rec, dict) or not sig:
        return "missing"
    ok = approval_lock.verify(anchor.public_key, approval_payload(key, rec, e.get("approved_at")), sig)
    return "valid" if ok else "invalid"


def needs_signature(store: dict[str, Any]) -> list[str]:
    """On a locked machine: every server holding a baseline that carries no valid signature — a
    first sighting, an approval from before the lock, or a record nobody signed (an edit to the
    store). Each waits for the person. Empty on an unlocked machine."""
    from . import approval_lock
    if not approval_lock.locked():
        return []
    return sorted(k for k, e in (store.get("servers") or {}).items()
                  if isinstance(e, dict) and isinstance(e.get("approved"), dict)
                  and signature_state(store, k) != "valid")


def approval_mark(entry: Any) -> str:
    """A digest of one server's approval as recorded: the whole approved record and when it was
    approved. What `approvals lock` lists is bound to what it signs by this (`sign_approvals`,
    `expect`). The whole record, not its pin: a record edited by hand may keep its pin."""
    if not (isinstance(entry, dict) and isinstance(entry.get("approved"), dict)):
        return ""
    raw = json.dumps([entry["approved"], entry.get("approved_at")], sort_keys=True, default=str)
    return hashlib.sha256(raw.encode()).hexdigest()


def sign_approvals(keys: "list[str]", signer: Any, path: str | None = None, *,
                   expect: "dict[str, str] | None" = None) -> list[str]:
    """Sign the CURRENT approved baseline of each key, moving nothing. Used once, by
    `approvals lock`, for approvals made before the lock: the person lists them and says yes.
    Gated like every approval, because a signature is what a locked machine trusts.

    `expect` is key -> `approval_mark` as it was LISTED. An approval that is no longer that one
    when the lock is taken here is not signed (6 Dec 2026: what was shown is what is signed, on
    every path); the caller says which, from the keys missing in the return."""
    require_human_approval(signer=signer)
    path = path or default_path()
    signed: list[str] = []
    with locked(path):
        store = load(path)
        for key in keys:
            entry = (store.get("servers") or {}).get(key)
            if not (isinstance(entry, dict) and isinstance(entry.get("approved"), dict)):
                continue
            if expect is not None and approval_mark(entry) != expect.get(key):
                continue
            # A PERSON'S APPROVAL only. A first sighting has no approval to vouch for, and giving
            # it an `approved_at` here would turn it into "you approved it" with no decision made;
            # it is approved the normal way (`mcpgawk approve`), which records what was accepted.
            if not entry.get("approved_at"):
                continue
            entry["approved_sig"] = signer.sign(
                approval_payload(key, entry["approved"], entry["approved_at"]))
            # The person listed this approval and said yes with the passphrase: its full-length
            # evidence, when it has any, is signed with it (not silent: the gate above).
            sign_strong(entry, key, signer)
            signed.append(key)
        save(store, path)
    return signed


#: Agents whose children are the agent's own tool calls. MEASURED: `claude` (Claude Code 2.1.289,
#: 2026-10-05 — `ps` ancestry of a Bash tool call reads zsh → claude → -zsh → login → Terminal). The
#: rest are those agents' own CLI names, not yet measured. A detached child (`nohup … &` in a
#: subshell) is reparented to init and escapes this walk — measured the same day — so this is
#: evidence, never proof.
AGENT_PROCESS_NAMES = frozenset({"claude", "codex", "gemini", "kimi", "opencode", "goose", "aider",
                                 "cursor-agent"})


#: Said when a Windows user cannot read their own store. Measured 2026-11-26 on the laptop: one
#: `mcpgawk scan` from an elevated window left history.json owned by the Administrators group, and
#: the same person's ordinary window then got "Permission denied" from every command, with advice
#: to restore a backup that did not exist. From 0.1.95 an elevated run adds the user's own entry
#: to the files (state._let_the_owner_in; they stay owned by Administrators), so the fix is one
#: more run from that elevated window. Worded to sit inside the caller's brackets: no full stop.
WINDOWS_ELEVATED_HINT = ("; on Windows this happens after mcpgawk was run from an elevated (Run as "
                         "administrator) window, which leaves the file belonging to "
                         "Administrators, so your ordinary window cannot open it. Fix: run "
                         "`mcpgawk scan` once from an elevated window, which lets your own "
                         "account open it again")


def _elevated_run_hint(exc: BaseException) -> str:
    return WINDOWS_ELEVATED_HINT if sys.platform == "win32" and isinstance(exc, PermissionError) else ""


def _stdin_is_tty() -> bool:
    # terminal.py: on Windows isatty() is also true for NUL, so `approve < NUL` read as a person.
    from . import terminal
    return terminal.stdin_is_terminal()


def _ancestors(parent: dict[int, int], name: dict[int, str], start: int, floor: int) -> list[str]:
    """Walk `parent` from `start`, nearest first, stopping at a pid <= floor, an unknown pid or a
    loop (Windows reuses process ids, so a recorded parent can point back down the chain)."""
    chain: list[str] = []
    pid, seen = start, set()
    while pid > floor and pid in name and pid not in seen:
        seen.add(pid)
        chain.append(name[pid])
        pid = parent.get(pid, 0)
    return chain


def _windows_process_table() -> tuple[dict[int, int], dict[int, str]]:
    """(parent by pid, name by pid) from a Toolhelp snapshot. Names lose their `.exe`, so
    `claude.exe` matches AGENT_PROCESS_NAMES the way `claude` does. Raises on any failure."""
    import ctypes
    from ctypes import wintypes

    class Entry(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
                    ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", wintypes.LONG),
                    ("dwFlags", wintypes.DWORD), ("szExeFile", wintypes.WCHAR * 260)]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)      # type: ignore[attr-defined]
    k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(Entry)]
    k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(Entry)]
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    snap = k32.CreateToolhelp32Snapshot(0x00000002, 0)        # TH32CS_SNAPPROCESS
    if snap in (None, 0, ctypes.c_void_p(-1).value):
        raise OSError("no process snapshot")
    parent: dict[int, int] = {}
    name: dict[int, str] = {}
    try:
        entry = Entry()
        entry.dwSize = ctypes.sizeof(Entry)
        more = k32.Process32FirstW(snap, ctypes.byref(entry))
        while more:
            exe = entry.szExeFile
            parent[int(entry.th32ProcessID)] = int(entry.th32ParentProcessID)
            name[int(entry.th32ProcessID)] = exe[:-4] if exe.lower().endswith(".exe") else exe
            more = k32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        k32.CloseHandle(snap)
    return parent, name


def _process_ancestry() -> list[str]:
    """Names of this process's ancestors, nearest first; [] where they cannot be read.

    Windows reads a process snapshot (until 2026-11-25 it returned [] there, so an agent above us
    was never seen on Windows). A parent id there can belong to a process that has since exited
    and whose id was reused: the chain can then name a stranger. That errs towards "an agent is
    above us", which withholds "a person approved this"; it never grants it."""
    if sys.platform == "win32":
        try:
            parent, name = _windows_process_table()
        except Exception:                           # noqa: BLE001 - cannot read is "cannot tell"
            return []
        return _ancestors(parent, name, os.getppid(), 4)      # 0 = Idle, 4 = System
    if os.name != "posix":
        return []
    import subprocess
    try:
        out = subprocess.run(["ps", "-axo", "pid=,ppid=,comm="], capture_output=True, text=True,
                             errors="replace", timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    parent: dict[int, int] = {}
    name: dict[int, str] = {}
    for line in out.splitlines():
        parts = line.split(None, 2)
        if len(parts) == 3 and parts[0].isdigit() and parts[1].isdigit():
            parent[int(parts[0])] = int(parts[1])
            name[int(parts[0])] = os.path.basename(parts[2].strip())
    return _ancestors(parent, name, os.getppid(), 1)


def agent_process() -> str | None:
    """The first ancestor that is an agent (`AGENT_PROCESS_NAMES`), or None."""
    for n in _process_ancestry():
        if n.lstrip("-").lower() in AGENT_PROCESS_NAMES:
            return n
    return None


def approval_evidence(source: str = "cli") -> dict[str, Any]:
    """What this process can show about WHO is approving, recorded beside every approval.

    A person is present only with a terminal, no agent-session marker and no agent process above
    us. A same-user agent can forge or evade every one of these, so this is never proof: it is what
    lets every surface NAME an approval that came without a person, instead of showing it as "you
    approved it" (FOUNDER 2026-10-05, "Block + name it"). A panel approval is never a person's on
    this evidence alone: the panel's process is the person's, the POST may not be.
    """
    markers = [m for m in AGENT_ENV_MARKERS if os.environ.get(m)]
    proc = agent_process()
    terminal = _stdin_is_tty()
    return {"source": source, "terminal": terminal, "agent_markers": markers,
            "agent_process": proc, "hatch": os.environ.get(APPROVE_OVERRIDE_ENV) == "1",
            "person_present": source != "panel" and terminal and not markers and proc is None}


def evidence_words(ev: Any) -> str | None:
    """"approved without a person present — <why>", or None when a person was present or the
    approval predates the evidence (unknown is not re-judged). Never names the hatch's variable: an
    agent reads these surfaces, and the name is the bypass."""
    if not isinstance(ev, dict) or ev.get("person_present", True) is not False:
        return None
    why: list[str] = []
    if ev.get("agent_process"):
        why.append(f"an agent ({ev['agent_process']}) was running it")
    if ev.get("agent_markers"):
        why.append("an agent session was marked")
    if ev.get("source") == "panel":
        why.append("it came from the panel and was not confirmed at a terminal")
    elif not ev.get("terminal"):
        why.append("no terminal")
    if ev.get("hatch"):
        why.append("an automation setting allowed it")
    return "approved without a person present — " + "; ".join(why or ["no sign of a person"])


def load(path: str | None = None) -> dict[str, Any]:
    return load_checked_hardened(path)[0]


def load_checked_hardened(path: str | None = None) -> tuple[dict[str, Any], str | None]:
    """`load_checked` plus the tighten-on-read that `load()` performs — in ONE place.

    Tighten on READ as well as write. A file created by an older version stays world-readable
    until something rewrites it, and a user who only ever reads (a `runs` or `baseline` call)
    would keep the exposure indefinitely. Cheap, and it converges every install on first touch.

    Split out for callers that need BOTH the harden and the read error: `spine.approved_pin`
    treated "the store raised" as its unreadable signal, but this layer never raises — the error
    travels in the tuple — so the trust-on-first-use refusal was dead code on the one failure it
    was written for. A caller reading through `load()` gets the `[0]` that discards the error;
    a caller pairing `state.harden` with `load_checked` by hand is the second copy of a rule
    that then drifts. This is the single door for "harden, read, and keep the reason".
    """
    path = path or default_path()
    state.harden(path)
    return load_checked(path)


def load_checked(path: str | None = None) -> tuple[dict[str, Any], str | None]:
    """`(store, error)` — the same read, plus the reason it came back empty.

    "This machine has approved nothing yet" and "the file holding every approval is unreadable"
    both returned `{"servers": {}}`, so a corrupt store rendered as a calm, confident empty panel:
    no servers, no findings, nothing wrong. The caller could not say otherwise, because the
    information had already been discarded here.

    Still degrades rather than raising — a security tool that refuses to start because its own
    store is damaged does more harm than the drift it was watching for — but the reason now
    travels with the result, so every surface can say it out loud.
    """
    path = path or default_path()
    tail = "nothing shown reflects what you approved"
    try:
        with open(path, encoding="utf-8") as f:
            store = json.load(f)
    except FileNotFoundError:
        return {"servers": {}}, None            # a fresh machine: genuinely nothing approved yet
    except json.JSONDecodeError as exc:
        return {"servers": {}}, (
            f"the approved-baseline store at {path} is not readable JSON "
            f"(line {exc.lineno}, column {exc.colno}) — {tail}"
        )
    except UnicodeDecodeError as exc:
        # A ValueError, like JSONDecodeError, but raised by the file's text decoding before the
        # parser sees a character — so it escaped every handler here and crashed the caller.
        return {"servers": {}}, (
            f"the approved-baseline store at {path} is not UTF-8 text "
            f"(byte {exc.start}) — {tail}"
        )
    except RecursionError:
        # Nesting deeper than the interpreter's stack: the stdlib parser raises instead of
        # reporting a malformed document. A few KB of `[` is enough.
        return {"servers": {}}, (
            f"the approved-baseline store at {path} is nested too deeply to read — {tail}"
        )
    except OSError as exc:
        return {"servers": {}}, (
            f"the approved-baseline store at {path} could not be read ({exc.strerror}) — {tail}"
            f"{_elevated_run_hint(exc)}"
        )
    # VALID JSON IS NOT YET A STORE. A bare `[]`/`7`/`null` came back AS the store with error None,
    # and every reader then raised on `.get` — or, worse, read it as "nothing approved". A
    # non-object `servers` raised AttributeError out of the alias shed below. Both degrade the way
    # unreadable JSON does: the empty store, plus the reason.
    if not isinstance(store, dict):
        return {"servers": {}}, (
            f"the approved-baseline store at {path} holds a JSON {_json_kind(store)}, not an "
            f"object — {tail}"
        )
    if "servers" in store and not isinstance(store["servers"], dict):
        return {"servers": {}}, (
            f"the approved-baseline store at {path} has a `servers` field that is a JSON "
            f"{_json_kind(store['servers'])}, not an object — {tail}"
        )
    # A store written before the synthetic-alias gate still carries placeholders. Shed them
    # HERE so every alias reader gets the cleaned view, not just the ones that also save.
    _shed_synthetic_aliases(store)
    # The same for a secret a released masker left in an alias or a key: no reader sees it.
    _scrub_leaked_identities(store)
    return store, None


def _json_kind(value: Any) -> str:
    """The JSON type name of a parsed value, for a message a person reads."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    return "array" if isinstance(value, list) else "object"


#: The item-key shape drift mints: `tool.<name>`, `prompt.<name>`, `resource.<uri>`. The IDENT half
#: is server-controlled, and until 2026-08-13 it went to disk verbatim while only the description
#: text was redacted — so a tool NAMED with a credential, or the ordinary shape of a URI-only
#: resource (`https://host/doc?apiKey=…`), wrote a live key into `history.json` as a MAP KEY, in
#: `texts`, `items`, `tools`, `schemas`, `props` and `annotations` at once.
_KIND_PREFIX = ("tool.", "prompt.", "resource.")


def _mask_ident(ident: str) -> str:
    """Mask a credential inside one item identity, shape-preserving.

    URL-shaped idents go through `redact_url` (keeps the host and the parameter NAMES, so a drift
    report can still say WHICH resource changed); everything else through the prose redactor.
    Idempotent: a masked ident carries no credential shape, so re-masking is a no-op — which is
    what lets this run at both ingress and the write without compounding.
    """
    from .redact import redact_ident
    kind, _, rest = ident.partition(".")
    if f"{kind}." in _KIND_PREFIX and rest:
        return f"{kind}.{_mask_ident(rest)}"
    return redact_ident(ident)


#: Bumped whenever the REDACTION RULES change, so every stored record is masked again once under
#: the new rules instead of keeping whatever the old ones produced. Raised to 2 on 2026-09-11 when
#: the redactors began consuming the detector's 46 provider signatures — records written before
#: that carry only the old structural masking.
#:
#: WHY A STAMP AT ALL. `save()` re-redacted every record of every server on every write: measured
#: 0.944 s and 80,159 calls over 593 immutable, already-masked records, which is the dominant cost
#: of a store write and the main driver of lock hold time. Skipping records already masked at the
#: CURRENT version keeps the boundary's guarantee — an unstamped record from any writer, present or
#: future, is still masked here — while making the work proportional to what actually changed.
#: Moving redaction into the callers would have been the other way to make it cheap, and it is
#: exactly the defect this module's own docstring warns about: a rule that lives in one caller is
#: not a rule.
_REDACTION_VERSION = 2

#: The stamp's key. Leading underscore so it reads as machinery, not as recorded evidence.
#:
#: CONTENT-BOUND, NOT A BARE FLAG. The stamp is a claim, and a claim about content must be checked
#: against that content or it is just a request to be trusted. The value is
#: `"<version>:<digest of the record's redactable fields>"`, so anything that edits a record after
#: it was masked — a migration, a hand edit, a rewrite by another tool — changes the digest and the
#: record is masked again. Caught by an existing test on the first run: it simulates a pre-gate
#: store by replacing "[REDACTED]" with a raw credential, which a bare version stamp would have
#: sailed straight past, leaving the credential on disk and inventing drift against it.
_REDACTED_AT = "_redacted"


def _redaction_stamp(rec: dict[str, Any]) -> str:
    """`<version>:<digest>` over everything in the record except the stamp itself."""
    body = {k: v for k, v in rec.items() if k != _REDACTED_AT}
    digest = hashlib.sha256(
        json.dumps(body, sort_keys=True, default=str).encode("utf-8")).hexdigest()[:16]
    return f"{_REDACTION_VERSION}:{digest}"


def _is_proven_masked(rec: dict[str, Any]) -> bool:
    """True only when the record still matches the stamp it carries, under the CURRENT rules."""
    stamp = rec.get(_REDACTED_AT)
    return isinstance(stamp, str) and stamp == _redaction_stamp(rec)


def redact_record(rec: dict[str, Any]) -> dict[str, Any]:
    """Mask credential shapes in one record, IN PLACE. Field-aware, never a whole-blob pass.

    ADR-0012 says redaction happens at the persistence boundary. It did not: the only `redact()`
    call lived in `drift._item_texts`, one caller, covering descriptions alone — the seventh
    instance of this repo's most repeated defect, a rule living in one file instead of on the write.

    A whole-blob `redact()` is deliberately NOT what this does. The store holds identity the drift
    report must show verbatim — pins, item hashes, timestamps — and this module's own doctrine is
    that over-redaction destroys the evidence the feature exists to display (`fleet.py` records an
    attempt at exactly that, backed out because it mangled ordinary paths). So: map KEYS are item
    identities and go through `_mask_ident`; prose VALUES (`texts`, annotation values, property
    names) go through the prose redactor; hashes and scalars are left alone.

    Applied at BOTH `record()` ingress and `save()`. Ingress masks the caller's own object in place
    so the record that gets compared for drift is the same one that gets stored — mask only on the
    way to disk and every scan would diff a raw `current` against a masked baseline and report a
    rename that never happened. `save()` then catches every other writer, present and future
    (`baseline.approve` writes measured annotations through its own direct save).
    """
    from .redact import redact
    for field, value in list(rec.items()):
        if not isinstance(value, dict):
            continue
        if field == "strong":
            rec[field] = _redact_strong(value)
            continue
        masked: dict[str, Any] = {}
        for k, v in value.items():
            if isinstance(v, str) and field == "texts":
                v = redact(v) or v
            elif isinstance(v, dict):
                # annotations: {ident: {title: "…"}} — server-authored prose, one level down.
                v = {ak: (redact(av) or av) if isinstance(av, str) else av for ak, av in v.items()}
            elif isinstance(v, list):
                # props: {ident: [property names]} — server-chosen names, same trust as an ident.
                v = [(_mask_ident(i) if isinstance(i, str) else i) for i in v]
            masked[_mask_ident(k) if isinstance(k, str) else k] = v
        rec[field] = masked
    rec[_REDACTED_AT] = _redaction_stamp(rec)   # binds the claim to what was actually masked
    return rec


def _redact_strong(strong: dict[str, Any]) -> dict[str, Any]:
    """The approval's full-length evidence (`strong`, spec 2026-12-12 section 3): its two maps are
    keyed by the SAME item identities as `items` and `schemas`, one level further down, so they are
    masked by the same rule (`_mask_ident`) or a credential in a tool name survives there. The
    names digest binds the evidence to the baseline's key set (N7): when it was the digest of the
    raw keys it is minted again over the masked ones, so masking never turns a valid block weak."""
    from .surface_judge import names_digest
    out = dict(strong)
    raw_keys = None
    for sub in ("items2", "schemas2"):
        m = strong.get(sub)
        if isinstance(m, dict):
            if sub == "items2":
                raw_keys = list(m)
            out[sub] = {(_mask_ident(k) if isinstance(k, str) else k): v for k, v in m.items()}
    if raw_keys is not None and strong.get("names_digest") == names_digest(raw_keys):
        out["names_digest"] = names_digest(out["items2"])
    return out


def entry_records(entry: dict[str, Any]) -> list[Any]:
    """EVERY full record an entry stores: the approval, the sightings, and the copies kept for the
    latch (`changed_since_approval`) and the original baseline (`original_approved`). One list, so
    the masking at `save` cannot miss a record-shaped key added later (found 2026-10-09: a pre-gate
    credential survived in `original_approved` because the loop named approved + history only)."""
    return [entry.get("approved"), *(entry.get("history") or []),
            entry.get("changed_since_approval"), entry.get("original_approved")]


def save(store: dict[str, Any], path: str | None = None) -> None:
    path = path or default_path()
    # THE persistence boundary — every writer lands here (record, approve, baseline). Masking here
    # rather than in each caller is the whole point: a rule that lives in one caller is not a rule.
    # The same argument carries the alias shed: converge the FILE, so a store repaired in memory by
    # one read does not go back to disk carrying the placeholders again.
    _shed_synthetic_aliases(store)
    # Aliases and keys are identities `redact_record` never touches; re-mask them here too, so a
    # secret a released masker wrote into one does not go back to disk (or into the projection).
    _scrub_leaked_identities(store)
    for entry in (store.get("servers") or {}).values():
        if not isinstance(entry, dict):
            continue
        for rec in entry_records(entry):
            # Skip only what is PROVABLY already masked under the current rules. Anything
            # unstamped — a record from `baseline.approve`'s direct save, from an older version,
            # or from a writer that does not exist yet — is masked here exactly as before, so the
            # boundary's guarantee is unchanged. Bumping `_REDACTION_VERSION` re-masks everything
            # once. See the note on that constant for the cost this avoids.
            if isinstance(rec, dict) and not _is_proven_masked(rec):
                redact_record(rec)
    # Owner-only: this file is a complete inventory of the user's MCP servers and their tool
    # descriptions. It was world-readable until 2026-07-27 — see state.py.
    state.secure_dir(os.path.dirname(path))
    # NEVER overwrite an unreadable store without keeping a copy. `load` degrades a corrupt file to
    # an empty store, so a scan that reads-then-writes would quietly replace every approval the
    # user ever made with `{}` — the damage indistinguishable from having approved nothing. Two
    # credential files were destroyed this way in one day; this is the same shape, on the file that
    # holds the entire trust baseline.
    if os.path.exists(path) and load_checked(path)[1] is not None:
        keep = f"{path}.corrupt-{int(time.time())}"
        try:
            shutil.copy2(path, keep)
            print(f"mcpgawk: {path} was unreadable; a copy was kept at {keep} before it was "
                  f"replaced. If it had approvals you still want, recover them from that copy.",
                  file=sys.stderr)
        except OSError as exc:
            print(f"mcpgawk: {path} is unreadable AND could not be backed up ({exc}). "
                  f"Refusing to overwrite it — fix or move it, then re-run.", file=sys.stderr)
            return
    # Unique temp name per process: a FIXED `path + ".tmp"` meant two concurrent scans wrote the
    # same temp file and one produced a truncated/interleaved JSON before renaming it over the real
    # history — losing the whole store, not just one record.
    tmp = f"{path}.{os.getpid()}.tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(store, f, indent=2, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())   # the rename is atomic; without fsync its CONTENT need not be
        written = _stamp_past(tmp, path)
        os.replace(tmp, path)      # atomic
        state.secure_file(path)
    finally:
        if os.path.exists(tmp):    # a failed write must not litter the user's ~/.mcpgawk
            try:
                os.remove(tmp)
            except OSError:
                pass
    # EVERY save regenerates the hot-path projection. This is what lets the agent hook consume an
    # artefact the canonical writer produced instead of re-deriving the approved surface itself —
    # drift between the two readers stops being possible instead of being test-detected
    # (docs/architecture-runtime-monitoring-2026-07-27.md §4).
    _write_projection(store, path, written)


def _stamp_past(tmp: str, path: str) -> os.stat_result | None:
    """The stat of the file about to become the store, with a modification time LATER than the
    store it replaces. Returns None when it cannot be read (the projection then stats the store).

    The hook calls its projection fresh when the store's modification time and size are the ones
    the projection was stamped with. Two things made that stamp say less than it claims:
      - two saves inside one tick of the clock, at one size, carry the same time and size (the
        Windows clock ticks every few milliseconds), so a projection left over from the first
        save read fresh against the second store;
      - the stamp was read from the store AFTER the rename, so another process's save landing in
        between stamped this projection with that other store.
    Stamping the temporary file before the rename fixes the second: a rename keeps time and size.
    Pushing its time past the old store's fixes the first, at no cost to the hook. Not covered:
    two processes saving at once whose files end up with one time and one size."""
    try:
        st = os.stat(tmp)
        try:
            before = os.stat(path).st_mtime_ns
        except OSError:
            return st
        # Filesystems keep time in steps from 1 ns to 2 s (FAT); take the first step that moves it.
        for step in (1, 100, 1_000, 1_000_000, 1_000_000_000, 2_000_000_000):
            if st.st_mtime_ns > before:
                break
            os.utime(tmp, ns=(st.st_atime_ns, before + step))
            st = os.stat(tmp)
        return st
    except OSError:
        return None


#: The flat, stdlib-parsable file the agent hook reads instead of this store. Always a sibling of
#: the history file it projects, so an MCPGAWK_HISTORY override relocates both together.
PROJECTION_NAME = "guard-baseline.json"
#: /2 added `identities` + `placeholder_names` (top level; `servers` is unchanged, approved rows only),
#: so the hook can resolve a name over EVERY record in `resolve_all`'s order. A /1 reader ignores
#: both and behaves exactly as before; a /2 reader that finds them absent fails closed in strict mode.
PROJECTION_SCHEMA = "gawk.guard-projection/2"
#: The stamp on every server ROW this build writes (spec 2026-12-12): the row was made by the one
#: judge, and `tools2`/`seen2`/`weak`/`sig2` beside it mean what `surface_judge` says. A row
#: without it was written by an older mcpgawk, and the hook gives it today's verdict (case 17).
JUDGE = 2


def _permission_growth(approved: dict[str, Any], last: dict[str, Any]) -> dict[str, list[str]]:
    """`{tool: [what grew]}` between the approved record and the last sighting, by
    `drift.DriftReport.permission_changes`. Empty when nothing grew or the records cannot be
    compared — never a guess."""
    from . import drift
    try:
        report = drift.compare(approved, last)
    except Exception:                                  # noqa: BLE001 — a projection must still write
        return {}
    if report is None:
        return {}
    keys = dict.fromkeys(list(report.annotation_changed) + list(report.schema_changed))
    out: dict[str, list[str]] = {}
    for key in keys:
        if isinstance(key, str) and key.startswith("tool."):
            # A tool that now CLAIMS to be safer blocks exactly as a widening does (FOUNDER, 6 Dec
            # 2026: "block it."): same list, same projection key, same deny.
            grown = report.permission_changes(key) + report.safer_claims(key)
            if grown:
                out[key[len("tool."):]] = grown
    return out


def projection_path(path: str | None = None) -> str:
    return os.path.join(os.path.dirname(path or default_path()), PROJECTION_NAME)


#: Key on a server ENTRY holding a nameless server's organisation identity (org_identity.ref_for):
#: `{"by": "url"|"package", "id": <digest>}` or `{"by": "config"}`. Digest only, never the URL.
ORG_REF_KEY = "org_ref"

#: Key on a server ENTRY keyed by its config identity (`legacy_key_for`) because another entry
#: asserts the same name: the asserted key it stands in for (`mcp:<name>`, with any login
#: discriminator). Written by the sighting writer so the split is a durable fact of the store, not
#: something re-derived from which siblings answered this time (spec-stable-entry-key, C4).
SPLIT_OF_KEY = "split_of"

#: On a server ENTRY, beside its sightings: a digest of the launch line (the command and its
#: arguments, nothing else) as it was at the last look a person started or `wrap` made. The
#: 15-minute job starts a local server by itself only while the configured line still has this
#: digest (org_rescan; spec plane phase 2, item B, Q14). Written only by a caller that passes
#: `launch` to `record`. The unattended look passes none, so it can never refresh the value it is
#: compared against.
LAUNCH_KEY = "launch_digest"


def launch_digest(entry: Any) -> str | None:
    """The digest kept under LAUNCH_KEY for a config entry: everything that decides WHAT the
    15-minute job would start or contact by itself (plane phase 2, item B; review 25 Dec 2026).

    A LOCAL entry: its command, arguments, environment (names and values) and working folder. A
    REMOTE entry: its address and the NAMES of its headers (a refreshed token is not a new
    address). None for an entry that is neither, or whose shape cannot be read.

    Only ever a digest. The values that go into it sit in the settings file this account already
    reads; the store gains no copy of them. `wrap` knows its own command line and nothing else,
    so it keeps the digest of `{command, args}`: an entry that also sets an environment or a
    working folder does not match it and waits for a person's scan."""
    if not isinstance(entry, dict):
        return None
    if isinstance(entry.get("command"), str) and entry["command"]:
        args, env, cwd = entry.get("args") or [], entry.get("env") or {}, entry.get("cwd")
        if not isinstance(args, list) or not isinstance(env, dict) or not (cwd is None or isinstance(cwd, str)):
            return None
        body: list[Any] = ["local", entry["command"], [str(a) for a in args],
                           sorted([str(k), str(v)] for k, v in env.items()), cwd or ""]
    elif isinstance(entry.get("url"), str) and entry["url"]:
        headers = entry.get("headers") or {}
        if not isinstance(headers, dict):
            return None
        body = ["remote", entry["url"], sorted(str(k).lower() for k in headers)]
    else:
        return None
    line = json.dumps(body, ensure_ascii=True)
    return hashlib.sha256(("gawk.launch/2:" + line).encode("utf-8")).hexdigest()


def _org_ids(store: dict[str, Any]) -> dict[str, list[str]]:
    """`{key: [organisation id, old id]}` (old id only for a re-keyed nameless server), the ids
    org_report puts in the report, for the hook (org_mode.decide_call)."""
    from . import org_report
    out: dict[str, list[str]] = {}
    for key, entry in (store.get("servers") or {}).items():
        if not isinstance(entry, dict):
            continue
        sid, also, _by_config = org_report.org_ids(str(key), entry.get(ORG_REF_KEY))
        out[str(key)] = [sid, also] if also else [sid]
    return out


def _org_seen(store: dict[str, Any]) -> dict[str, dict[str, str]]:
    from . import org_guard
    out: dict[str, dict[str, str]] = {}
    for key, entry in (store.get("servers") or {}).items():
        sightings = entry.get("history") if isinstance(entry, dict) else None
        last = sightings[-1] if isinstance(sightings, list) and sightings else None
        fps = org_guard.tool_fingerprints(last)
        if fps is not None:
            out[str(key)] = fps
    return out


def _org_seen_at(store: dict[str, Any]) -> dict[str, str]:
    """`{record key: measured_at of its last sighting}`; a record with no such time is absent."""
    out: dict[str, str] = {}
    for key, entry in (store.get("servers") or {}).items():
        sightings = entry.get("history") if isinstance(entry, dict) else None
        last = sightings[-1] if isinstance(sightings, list) and sightings else None
        when = last.get("measured_at") if isinstance(last, dict) else None
        if isinstance(when, str) and when:
            out[str(key)] = when
    return out


#: On an entry: this laptop's own digests at a surface the organisation's signed list names,
#: `{pin: {"tools": fingerprints, "items2": digests}}`. Kept apart from `history[]`, which holds
#: fifty sightings: fifty junk surfaces must not make the laptop forget the approved one.
#: A signed surface seen with the lone-surrogate mark is kept as `{pin: {"lone": True}}` instead,
#: so the hold outlives the fifty sightings too (third review, 13 Dec 2026, MJ1).
ORG_KEPT_KEY = "org_kept"


def _signed_surfaces(path: str) -> "set[str] | None":
    """Every `surface` the organisation's list beside this store names, or None when there is no
    list. Read WITHOUT checking its signature: this only chooses which of the laptop's own
    sightings to keep; `org_guard.strong_for` and the hook still decide against the accepted list."""
    try:
        from pathlib import Path

        from . import org_mode
        doc = json.loads(org_mode.catalogue_path(Path(path)).read_text(encoding="utf-8"))
        entries = doc["catalogue"]["entries"]
    except Exception:                               # noqa: BLE001 - no list, or not one we can read
        return None
    return {e["surface"] for e in entries
            if isinstance(e, dict) and isinstance(e.get("surface"), str) and e["surface"]}


def _has_organisation(path: str) -> bool:
    return _signed_surfaces(path) is not None or org_managed()


def _keep_org_surfaces(entry: dict[str, Any], surfaces: "set[str]") -> None:
    """Remember this laptop's digests at each signed surface it has a sighting of."""
    from . import org_guard
    kept = {p: v for p, v in (entry.get(ORG_KEPT_KEY) or {}).items() if p in surfaces}
    for s in reversed(entry.get("history") or []):
        pin = s.get("pin") if isinstance(s, dict) else None
        if not (isinstance(pin, str) and pin in surfaces):
            continue
        if org_guard.lone_marked(s):
            kept[pin] = {"lone": True}              # never replaced by a clean sighting at the pin
            continue
        if pin in kept:
            continue
        digests, fps = org_guard.tool_digests(s), org_guard.tool_fingerprints(s)
        if digests is not None and fps is not None and set(fps) == set(digests):
            kept[pin] = {"tools": fps, "items2": digests}
    if kept:
        entry[ORG_KEPT_KEY] = kept
    else:
        entry.pop(ORG_KEPT_KEY, None)


def _org_strong(store: dict[str, Any],
                surfaces: "set[str] | None" = None) -> tuple[dict[str, str], dict[str, Any]]:
    """`(org_pin, org_strong)` for organisation mode (spec 2026-12-12 section 6): each record's
    last pin, and the full-length digests this laptop took at its recent surfaces
    (`org_guard.strong_candidates`: the hook matches one to the signed entry, and reads the last
    sighting's own digests from the same table). Local, unsigned, never sent to the plane.

    KEPT SMALL, because the hook parses this file on every call: the fingerprints of the LAST
    surface are already in `org_seen`, so they are not written twice (`org_guard.candidates_from`
    puts them back)."""
    from . import org_guard
    pins: dict[str, str] = {}
    strong: dict[str, Any] = {}
    for key, entry in (store.get("servers") or {}).items():
        sightings = entry.get("history") if isinstance(entry, dict) else None
        last = sightings[-1] if isinstance(sightings, list) and sightings else None
        if not isinstance(last, dict):
            continue
        pin = last.get("pin")
        if isinstance(pin, str) and pin:
            pins[str(key)] = pin
        found = org_guard.strong_candidates(sightings, surfaces or ())
        for kept_pin, kept in (entry.get(ORG_KEPT_KEY) or {}).items():
            if isinstance(kept, dict) and not kept.get("lone") and kept_pin not in found:
                found[kept_pin] = kept              # past the fifty-sighting cap: kept apart
        if found:
            if pin in found and found[pin]["tools"] == org_guard.tool_fingerprints(last):
                found[pin] = {"items2": found[pin]["items2"]}
            last_s2 = org_guard.tool_schemas2(last)
            if pin in found and last_s2 is not None and found[pin]["items2"] == org_guard.tool_digests(last):
                # the LAST scan's own digests, marked: what a signed strong list is compared with
                found[pin] = {**found[pin], "schemas2": last_s2, "of_last": True}
            strong[str(key)] = found
    return pins, strong


def _org_lone(store: dict[str, Any], surfaces: "set[str] | None") -> dict[str, str]:
    """`{key: "last" | "signed"}` for organisation mode: records whose LAST sighting, or a recent
    sighting at a surface the signed list names, carries the lone-surrogate mark
    (`org_guard.lone_marked`). The hook holds those servers whole instead of reading the mark as
    "no full-length digests" (second review, 13 Dec 2026, B1)."""
    from . import org_guard
    out: dict[str, str] = {}
    for key, entry in (store.get("servers") or {}).items():
        sightings = entry.get("history") if isinstance(entry, dict) else None
        if not isinstance(sightings, list) or not sightings:
            continue
        if org_guard.lone_marked(sightings[-1]):
            out[str(key)] = org_guard.LONE_LAST
        elif any(isinstance(s, dict) and s.get("pin") in (surfaces or ()) and org_guard.lone_marked(s)
                 for s in sightings) or any(
                isinstance(v, dict) and v.get("lone") and p in (surfaces or ())
                for p, v in (entry.get(ORG_KEPT_KEY) or {}).items()):
            # the kept mark: a marked signed surface past the fifty-sighting cap (MJ1)
            out[str(key)] = org_guard.LONE_SIGNED
    return out


def _write_projection(store: dict[str, Any], path: str,
                      written: os.stat_result | None = None) -> None:
    """Project the APPROVED surface (tools + aliases per server, nothing else) into a small flat
    file, stamped with the stat of the history file it was derived from. The hook compares that
    stamp before trusting the projection: a mismatch means someone wrote the store without coming
    through here, and the hook must defer rather than enforce yesterday's baseline.

    Best-effort but never silent: a failure here means the hook will (loudly) defer until the next
    successful save, which is the safe direction — it must not fail the scan/approve that called us.
    """
    from . import drift     # local: keeps the module graph acyclic, as drift does for signals
    from . import surface_judge

    try:
        st = written if written is not None else os.stat(path)
        servers: dict[str, Any] = {}
        lock = _machine_lock()
        for key, entry in (store.get("servers") or {}).items():
            if not isinstance(entry, dict):
                continue
            rec = entry.get("approved")
            if not isinstance(rec, dict) or not isinstance(rec.get("tools"), dict):
                continue
            # NOT skipped on an unreadable `schema_version`. That was tried and reverted the same
            # day: omitting a server makes the hook read "never approved", which DEFERS — i.e.
            # allows every call on it — where the previous behaviour denied (hashes from another
            # algorithm cannot match). Worse, the omission is undetectable: this function stamps
            # `source` with the current store stat, so the staleness check passes and the hook
            # trusts a projection it cannot know is partial. A loud refusal in the report path plus
            # a silent fail-open in the enforce path is the worst combination available.
            # Covering the enforcing reader properly needs the projection to CARRY the refusal
            # (so the hook can deny loudly rather than infer from absence) — see HANDOFF.
            row = {"tools": dict(rec["tools"]),
                   "aliases": list(entry.get("aliases") or [])}
            # THE LAST SIGHTING, so the hook can deny the rug-pull it could never see: the hook
            # cannot list a server per call, but every scan and every monitor tick already writes
            # a full record into `history[]`. Its `{tool: hash}` and `measured_at` ride along as
            # `seen`/`seen_at`; the decision core compares `seen[tool]` against the approved hash
            # and the reason names the sighting time — a deny on the last sighting, not on this
            # call (2026-09-05, slice 1 of docs/plan-mcpgawk-fit-readiness-friction-2026-09-05.md).
            # Absent when the server has no sighting at all: an older projection reads the same.
            approved_at = entry.get("approved_at")
            if isinstance(approved_at, str):
                row["approved_at"] = approved_at      # for the confidence line; absent = not recorded
            # WHO SET THIS BASELINE, so a denial words it as the scan does (`baseline_origin`, the
            # one rule). "unknown" = this rule could not tell; an absent field = an older writer,
            # and the core then claims nothing either way (decision._anchor). Found 2026-11-06:
            # every denial said "since you approved it" of first-sighting baselines.
            row["origin"] = baseline_origin(store, key) or "unknown"
            # THE SIGNATURE, carried verbatim: on a LOCKED machine the guard hook rebuilds
            # approval_lock.payload from this row and refuses the server unless it verifies against
            # the anchor (design §4.1 slice 2). Unsigned rows carry nothing; the hook decides.
            if entry.get("approved_sig"):
                row["sig"] = entry["approved_sig"]
            sightings = entry.get("history")
            last = sightings[-1] if isinstance(sightings, list) and sightings else None
            # ONLY when the two maps were minted by the SAME RULE. `baseline.publish` (monitor
            # approval) writes this field under `fingerprint.surface_hashes` while every sighting
            # writes it under `drift._tool_hashes`; comparing across them denied all 22 tools of a
            # server whose pin proved it had not changed (kite, measured 2026-09-08). Withholding
            # `seen` is the precise stand-down: `declared_verdict` skips the content check when it
            # has no live hash, and tool NAMES — which need no hash — keep enforcing exactly.
            if not drift.tools_comparable(rec):
                row["seen_not_compared"] = drift.TOOLS_NOT_COMPARED.format(server=key)
            elif isinstance(last, dict) and isinstance(last.get("tools"), dict):
                if drift.tools_comparable(last):
                    row["seen"] = dict(last["tools"])
                    measured = last.get("measured_at")
                    if isinstance(measured, str):
                        row["seen_at"] = measured
                    # PERMISSION GROWTH since approval, judged by scan's own `compare` so the guard
                    # refuses exactly what scan reports as an escalation or a new destination
                    # parameter (FOUNDER 2026-10-06). `seen` carries the description only; without
                    # this, a dropped read-only or a new `forward_to` was allowed (measured).
                    grown = _permission_growth(rec, last)
                    if grown:
                        row["permission_changes"] = grown
                    # THE LATCH: tools that changed at an earlier sighting since approval and are
                    # back to their approved form now (`reverted_tools`, the panel reads the same).
                    reverted = reverted_tools(store, key)
                    if reverted:
                        row["reverted"] = reverted
                else:
                    row["seen_not_compared"] = drift.TOOLS_NOT_COMPARED.format(server=key)
            # THE FULL-STRENGTH CHECK (spec 2026-12-12). Every key above is unchanged and is all an
            # older hook reads. `judge` says this build wrote the row; `tools2` is each approved
            # tool's full-length digest, only from a valid `strong` this machine trusts (N6, N7);
            # `seen2` the last sighting's, only when the judge compared the two (S0); `weak` says
            # what the short evidence proved when it did not ("pin-ok": the pin, the names and
            # every short hash agree; "unverified": they do not, and the hook holds the server).
            row["judge"] = JUDGE
            trust = strong_trust(entry, key, lock)
            strong = surface_judge.valid_strong(rec) if trust == "trusted" else None
            # The approved pin, for a reader that mints its own from a live list (the gateway) and
            # for `sig2`. Only a pin minted under TODAY'S rule: one from an older rule would never
            # equal a pin minted now, and an unchanged server would be held for it.
            if isinstance(rec.get("pin"), str) and rec.get("pin") and (
                    entry.get(SIG2_KEY) or drift._pin_basis_of(rec) == drift.PIN_BASIS):
                row["pin"] = rec["pin"]
            if strong is not None:
                row["tools2"] = surface_judge.tool_digests(strong["items2"])
                # What else the pin covers, per tool, so a reader that mints a pin from a live
                # list (the gateway) explains a schema-only or hint-only move as the judge does
                # (`surface_judge.explained`) instead of holding the whole server for it
                # (second review, 12 Dec 2026, finding 5). Digests only: no text leaves.
                s2 = surface_judge.tool_digests(strong.get("schemas2"))
                if s2:
                    row["schemas2"] = s2
                h2 = surface_judge.tool_digests(surface_judge.hint_digests(rec.get("annotations")))
                if h2:
                    row["hints2"] = h2
                if entry.get(SIG2_KEY):
                    row["sig2"] = entry[SIG2_KEY]
            verdict = judgement(entry, key, last, lock) if isinstance(last, dict) else None
            if entry.get(RECORD_FAILED_KEY):
                # The newest sighting of this server could not be recorded, so `last` is not what
                # it serves now and nothing here may vouch for it (review 12 Dec 2026, finding 3).
                row["weak"] = "unverified"
                # The cause, so a reader words the one remedy (a scan), not an approval (W2).
                row[RECORD_FAILED_KEY] = entry[RECORD_FAILED_KEY]
            elif verdict is not None:
                if verdict.state == surface_judge.S0 and verdict.verified:
                    row["seen2"] = surface_judge.tool_digests(
                        surface_judge.sighting_digests(last))
                    # The last sighting's pin, when it is not the approved one and the judge
                    # found the move itemised (a schema, a hint, another tool): a reader that
                    # mints a pin from a live list (the gateway) is then not left holding a
                    # server for a change a scan has already measured and explained.
                    if isinstance(last.get("pin"), str) and last["pin"] and last["pin"] != rec.get("pin"):
                        row["seen_pin"] = last["pin"]
                elif verdict.state == surface_judge.S0:
                    row["weak"] = "unverified"      # the pin moved and no digest explains it
                else:
                    # "pin-ok": the pin, the names and every short hash agree; anything else
                    # ("unverified") holds the server. There is no short-check pass (second
                    # review, 12 Dec 2026): an approval with an older-rule pin or none is held.
                    # Never "pin-ok" without the approved pin beside it (third review, 13 Dec
                    # 2026): a reader that mints a live pin (the gateway) has nothing to
                    # compare, and an approval with an older-rule pin or none proves nothing.
                    row["weak"] = "pin-ok" if verdict.verified and row.get("pin") else "unverified"
                    # The Claude Code plugin judges the RENDERED text, which can change after
                    # this scan: on a "pin-ok" row it compares that text with this scan's whole
                    # digests, taken under the approved pin. The hook and the gateway never read
                    # `seen2` on a "pin-ok" row. Unsigned, like the "pin-ok" word itself.
                    seen_digests = (surface_judge.sighting_digests(last)
                                    if row["weak"] == "pin-ok" else None)
                    if seen_digests is not None:
                        row["seen2"] = surface_judge.tool_digests(seen_digests)
            # DELIVERED SKILLS (the MCP skills extension, slice D 2026-12-04). The hook cannot ask
            # a server what it serves, so, as with `seen`, the last sighting stands in: the
            # skills in it that differ from the approved ones, judged by `drift._compare_skills`
            # (the rule the report uses), ride along as `skills_held`. Absent = nothing differs,
            # or one of the two records never looked: the hook then holds nothing. NOT part of
            # the signed approval payload: an older or newer reader ignores or lacks these keys.
            if isinstance(last, dict):
                # A skill that differed earlier and does not now stays held (REVIEW_SKILLS_KEY, I13).
                held = {**skills_still_held(entry), **drift.skills_held(rec, last)}
                if held:
                    row["skills_held"] = held
                    measured = last.get("measured_at")
                    if isinstance(measured, str):
                        row["skills_seen_at"] = measured
            known = drift.skill_names(rec, last if isinstance(last, dict) else None)
            if known:
                row["skill_uris"] = known
            # Whether the APPROVAL looked at skills at all. Only then does "not in it" mean "nobody
            # approved this skill", as for a tool (D34, 30 Dec 2026). Absent: the hook says nothing
            # new. When it did not look, and more skills appeared than marks are kept for, the hook
            # refuses the unknown ones too: the marks can no longer name them all.
            marks = entry.get(REVIEW_SKILLS_KEY)
            mine = rec.get("skills") if isinstance(rec.get("skills"), dict) else None
            if mine is not None or (isinstance(marks, dict) and len(marks) >= MAX_UNAPPROVED_SKILL_MARKS):
                row["skills_asked"] = True
            if mine is not None:
                # The files each approved skill stated, so a file it never stated is not taken for
                # one of its own (review, 30 Dec 2026). A skill that states none is not listed here.
                row["skill_files"] = {u: sorted(s["files"]) for u, s in mine.items()
                                      if isinstance(s, dict) and isinstance(s.get("files"), dict)}
                # An APPROVED skill's URI was stored cut, so the approval cannot say a long name is
                # absent. Only the approval counts: a server could otherwise switch the refusal off.
                if any(len(u) >= drift.SKILL_URI_KEPT for u in mine):
                    row["skill_uri_cut"] = True
            # The APPROVED parameter names per tool, so the hook can catch the smuggled-field
            # rug-pull at call time: a schema widened after approval breaks nothing by itself,
            # but an agent FILLING a parameter the human never approved — and one shaped like a
            # credential — is the attack becoming real ([FOUNDER] 2026-08-15: "do the right
            # thing without breaking any expected flow"). Absent props (older records) simply
            # skip the check.
            props = rec.get("props")
            if isinstance(props, dict):
                row["props"] = {ident[len("tool."):]: list(v)
                                for ident, v in props.items()
                                if isinstance(ident, str) and ident.startswith("tool.")
                                and isinstance(v, list)}
            # CARRY the refusal rather than implying it by absence. A record this build cannot
            # interpret must neither be enforced (its hashes were computed by rules we do not know)
            # nor silently omitted (absent reads as "never approved", which DEFERS = allows, and the
            # hook cannot tell a partial projection from a complete one because `source` still
            # stamps fresh). Emitting the server with an explicit reason and NO tools lets the hook
            # say why it is standing down.
            stored = rec.get("schema_version")
            if stored is not None and (not isinstance(stored, int)
                                       or stored > drift.RECORD_SCHEMA):
                row = {"tools": {}, "aliases": row["aliases"],
                       "unreadable": (f"its approved record was written by a newer mcpgawk "
                                      f"(record schema {stored!r}; this build reads "
                                      f"{drift.RECORD_SCHEMA})")}
            servers[key] = row
        # EVERY RECORD'S IDENTITY, approved or not: its key and the config names it answers to,
        # nothing else (no surface, no hashes, no sightings). `servers` holds approved rows only,
        # and a hook resolving a name over approved rows alone does not do what `resolve` does:
        # when `<name>` is the key of an UNAPPROVED record (resolve -> `mcp:<name>`, no baseline)
        # and an approved record carries `<name>` as an alias, the hook enforced the OTHER record's
        # baseline — in strict mode, a call to a never-approved server let through (found by
        # tests/test_differential_duplicates.py pair 5, pinned by
        # tests/test_guard_resolves_like_history.py). With every identity in hand the hook runs
        # `resolve_all`'s exact order and lands where `resolve` lands. Kept OUT of `servers` on
        # purpose: older readers treat a row there as "approved".
        identities = {key: [a for a in ((entry.get("aliases") or [])
                                        if isinstance(entry, dict) else [])
                            if isinstance(a, str)]
                      for key, entry in (store.get("servers") or {}).items()}
        projection = {"schema": PROJECTION_SCHEMA,
                      "source": {"mtime_ns": st.st_mtime_ns, "size": st.st_size},
                      "servers": servers,
                      "identities": identities,
                      # `resolve_all` refuses a placeholder label outright; carried rather than
                      # duplicated, so the hook's copy of the rule cannot drift from this one.
                      "placeholder_names": sorted(SYNTHETIC_NAMES),
                      # STRICT rides in the same file the hook already trusts, so the hook needs no
                      # second reader of history.json to know whether "no baseline" means deny.
                      "guard": {"strict": guard_strict(store)},
                      # NAME-ONLY approvals (approve_name_only): the name and the signature, nothing
                      # else. The hook consults these only on a LOCKED machine and only when no
                      # signed server row answers to the name.
                      "name_only": {n: {"approved_at": r.get("approved_at"), "sig": r.get("sig")}
                                    for n, r in name_only_approvals(store).items()},
                      # ORGANISATION MODE (enterprise plane S3b): per-tool fingerprints of EVERY
                      # record's last sighting, approved locally or not, by the one comparator
                      # the approver's side uses (org_guard.tool_fingerprints). Top level, never in
                      # `servers`: older readers treat a row there as approved. A record whose last
                      # sighting lacks an axis is absent, and the hook then holds its tools.
                      "org_seen": _org_seen(store),
                      # The organisation id(s) of every record (FOUNDER 9 Dec 2026): a nameless
                      # server is matched by its URL or package, not by its config name.
                      "org_ids": _org_ids(store)}
        # Only on a machine that has an organisation (a list beside the store, or the anchor):
        # everywhere else these tables were dead weight in a file the hook parses on every call.
        if _has_organisation(path):
            surfaces = _signed_surfaces(path)
            projection["org_pin"], projection["org_strong"] = _org_strong(store, surfaces)
            projection["org_lone"] = _org_lone(store, surfaces)
            # Plane phase 2, item E: when each server was last looked at with success (the last
            # sighting's own time), for the anchor's optional record-age limit. The developer's
            # own file: it stops neglect, not forgery (spec case G7).
            projection["org_seen_at"] = _org_seen_at(store)
        proj = projection_path(path)
        tmp = f"{proj}.{os.getpid()}.tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(projection, f, indent=2, sort_keys=True)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, proj)
            state.secure_file(proj)
        finally:
            if os.path.exists(tmp):
                try:
                    os.remove(tmp)
                except OSError:
                    pass
    except Exception as exc:  # noqa: BLE001 — the projection is derived state; the store write stood
        print(f"mcpgawk: could not regenerate the guard projection ({type(exc).__name__}: {exc}). "
              f"The agent hook will defer (not enforce) until the next successful scan/approve.",
              file=sys.stderr)


@contextmanager
def locked(path: str | None = None):
    """Hold an exclusive lock for a whole read-modify-write cycle.

    `load()` → mutate → `save()` is a read-modify-write, and mcpgawk legitimately runs concurrently
    (a zero-arg scan in one terminal, a CI scan in another). Unserialised, the second writer's
    `save()` overwrites a store loaded before the first writer's append — silently dropping drift
    history, which is the one thing this file exists to keep.

    Degrades to a no-op where advisory locks aren't available (Windows without msvcrt, exotic
    filesystems). Losing the lock must never stop a scan — history is a convenience, not the
    product, and a scanner that refuses to run because it can't lock a cache is worse than one that
    races on it."""
    path = path or default_path()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    lock_path = path + ".lock"
    fh = None
    try:
        fh = open(lock_path, "a+")
        try:
            import fcntl
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        except (ImportError, AttributeError, OSError):
            try:
                import msvcrt
                # Windows-only module: a checker running on POSIX sees no attributes on it at all,
                # which is the same fact this branch already exists to handle.
                msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)   # type: ignore[attr-defined]
            except Exception:      # noqa: BLE001 — no lock available; proceed unserialised
                pass
        yield
    except OSError:
        yield                      # could not even open the lock file — still let the scan finish
    finally:
        if fh is not None:
            try:
                fh.close()         # closing releases both flock and msvcrt locks
            except OSError:
                pass


#: Names an ad-hoc scan invents for a target that HAS no config name (`--http`, `--stdio`,
#: `--sse`). They are labels for one run, never identities, and they must never be recorded as
#: aliases: the same placeholder is reused for every ad-hoc scan, so it accumulates on unrelated
#: servers and then names none of them. Measured on the founder's store 2026-08-27 —
#: `cli-http` was an alias on BOTH `mcp:Kite MCP Server` and `mcp:Notion MCP`, so
#: `resolve("cli-http")` returned None: an approve by that name could not land anywhere, and the
#: alias table said two different servers answered to one word.
#:
#: Gated HERE, at the write, and not in the callers: every path that records a sighting goes
#: through this function, and a rule enforced in one caller is a rule the next caller will miss.
SYNTHETIC_NAMES = frozenset({"cli-http", "cli-stdio", "cli-sse"})


def _shed_synthetic_aliases(store: dict[str, Any]) -> int:
    """Strip placeholder labels from every record's alias list. Returns how many were removed.

    THE WRITE GATE CAME LATER THAN THE DATA. `record` has refused to write a `SYNTHETIC_NAMES`
    alias since 2026-08-27, but stores written before it keep what they already had — measured on
    the founder's machine 2026-09-02: `cli-stdio` sat on FOUR records (`driftling`, `mcpgawk`,
    `notes-pro`, `secure-filesystem-server`). A gate on new writes does nothing about them.

    WHY IT IS NOT INERT, though today it looks it. Four records answering to one word makes
    `resolve` return None, so nothing lands — which reads as harmless. It is one deletion away from
    harm: drop three of those servers and the word resolves to the SURVIVOR, and
    `mcpgawk approve cli-stdio` then moves a baseline the operator never meant to touch, silently.
    The hazard is not the collision; it is the collision ENDING.

    Both doors, deliberately. On READ so every alias reader — the panel, the fleet rows, the
    protect report, `baseline.export`, the guard hook's projection — is covered by one change
    instead of fourteen; on WRITE so the file itself converges the first time anything saves.
    """
    shed = 0
    for entry in (store.get("servers") or {}).values():
        if not isinstance(entry, dict):
            continue
        aliases = entry.get("aliases")
        if not isinstance(aliases, list):
            continue
        kept = [a for a in aliases if a not in SYNTHETIC_NAMES]
        if len(kept) != len(aliases):
            shed += len(aliases) - len(kept)
            entry["aliases"] = kept
    return shed


#: What every release up to 0.1.69 left of a Slack webhook URL that also carried userinfo: the
#: basic-auth signature swallowed scheme, userinfo and host as `[REDACTED]`, and the rest — the
#: webhook's secret path — no longer matched the webhook signature, which is anchored on that host.
#: No current masking can see it, because the anchor is gone; only this shape can.
_LEAKED_WEBHOOK_RESIDUE = re.compile(
    r"\[REDACTED\]/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+")


def _scrub_residue(value: str) -> str:
    from .redact import PLACEHOLDER
    return _LEAKED_WEBHOOK_RESIDUE.sub(PLACEHOLDER, value)


def _scrub_identity(value: str) -> str:
    """One stored identity string (an alias, a key's target half, a fleet URL) under the CURRENT
    masking, plus the residue no current rule recognises. Idempotent on anything already masked."""
    out = _scrub_residue(value)
    return adhoc_target(out) if _is_adhoc_target(out) else out


def _scrub_key(key: str) -> str:
    transport, sep, rest = key.partition(":")
    if sep and transport in _TRANSPORTS:
        return f"{transport}:{_scrub_identity(rest)}"      # a nameless ad-hoc server: the target
    return _scrub_residue(key)


def _baseline_rank(entry: dict[str, Any]) -> tuple[bool, bool]:
    """Which of two entries that turn out to be one identity keeps the record."""
    explicit = bool(entry.get("approved_at")) or entry.get("approved_via") == "approve"
    return explicit, isinstance(entry.get("approved"), dict)


def _scrub_leaked_identities(store: dict[str, Any]) -> int:
    """Re-mask every server's aliases and KEY, and the fleet's recorded targets. Returns how many
    strings changed.

    `save()` re-masks RECORDS (`redact_record`), and a record's stamp binds only the record. Aliases
    and keys are identities and were never re-masked, so a secret a released masker left in one
    stayed on disk for good — measured 2026-10-05: a Slack webhook secret behind userinfo, stored by
    0.1.69 as `[REDACTED]/services/T…/B…/<secret>` in the alias and in the nameless server's key.

    A KEY IS AN IDENTITY, so a scrubbed key is a MIGRATION, not an edit: the entry moves to the key
    a scan of the same target computes today (`key_for` → `adhoc_target`), keeping its approved
    baseline and provenance, exactly as `record`'s legacy-key migration would have moved it. If that
    key is already taken, the two are one identity under the current rules: the entry a person
    approved explicitly wins, then one with any baseline, then the one already there; aliases are
    merged.

    Both doors, like the synthetic-alias shed: on READ so every reader sees no secret, on WRITE so
    the file — and the guard projection derived from it — converges the first time anything saves.
    """
    changed = 0
    servers = store.get("servers")
    if isinstance(servers, dict):
        for key in list(servers):
            entry = servers[key]
            if isinstance(entry, dict) and isinstance(entry.get("aliases"), list):
                new: list[Any] = []
                for a in entry["aliases"]:
                    a2 = _scrub_identity(a) if isinstance(a, str) else a
                    if a2 not in new:
                        new.append(a2)
                if new != entry["aliases"]:
                    changed += 1
                    entry["aliases"] = new
            new_key = _scrub_key(key) if isinstance(key, str) else key
            if new_key == key:
                continue
            changed += 1
            moved = servers.pop(key)
            there = servers.get(new_key)
            if not isinstance(there, dict) or not isinstance(moved, dict):
                servers[new_key] = moved
                continue
            winner, loser = ((moved, there) if _baseline_rank(moved) > _baseline_rank(there)
                             else (there, moved))
            aliases = list(winner.get("aliases") or [])
            aliases += [a for a in (loser.get("aliases") or []) if a not in aliases]
            winner["aliases"] = aliases
            servers[new_key] = winner
    fleet = store.get(FLEET_KEY)
    entries = fleet.get("entries") if isinstance(fleet, dict) else None
    for target in (entries.values() if isinstance(entries, dict) else ()):
        if not isinstance(target, dict):
            continue
        if isinstance(target.get("url"), str):
            url = _scrub_identity(target["url"])
            if url != target["url"]:
                target["url"], changed = url, changed + 1
        if isinstance(target.get("command"), list):
            cmd = [(_scrub_identity(t) if "://" in t else _scrub_residue(t))
                   if isinstance(t, str) else t for t in target["command"]]
            if cmd != target["command"]:
                target["command"], changed = cmd, changed + 1
    return changed



def record(key: str, rec: dict[str, Any], path: str | None = None,
           keep: int = 50, migrate_from: tuple[str, ...] = (),
           alias: str | None = None, adopt_first: bool = True,
           org: dict[str, Any] | None = None, split_of: str | None = None,
           converge: bool = False, judged_by: str | None = None,
           launch: str | None = None) -> dict[str, Any] | None:
    """Append `rec` under `key` and return the APPROVED baseline, the whole cycle under one lock.

    `launch`: `launch_digest` of the entry this look started, kept on the ENTRY (LAUNCH_KEY). None
    leaves what is there untouched, which is what the unattended look relies on.

    `split_of`: the asserted key this config-identity record stands in for (SPLIT_OF_KEY).
    `converge`: after writing, take `alias` off other records that carry the same surface
    (`_converge_alias`, spec-stable-entry-key C8/C9). Only the sighting writer asks for it.
    `judged_by`: the asserted record this entry was judged by before it was kept apart; its
    person approval is taken onto `key` when `key` has none (`_take_person_approval`).

    `org`: a nameless server's organisation identity (snapshot.org_ref), kept on the ENTRY, not the
    sighting, so a writer that has no config entry (wrap, a reduced record) never makes it flap.

    Returning the baseline from inside the lock is what makes drift correct under concurrency:
    reading "what am I diffing against" and writing "what I see now" have to be one indivisible
    step, or two concurrent scans each diff against a baseline the other just replaced.

    ADR-0012: this returns the last **approved** record, NOT the last *seen* one. Returning the last
    seen record meant a rug-pull was reported exactly once — the poisoned description became the
    baseline and the next scan was silently clean, so an attacker only had to survive one scan. The
    baseline now moves only when a human runs `approve`.

    First sighting is trust-on-first-use: with nothing approved yet, this record becomes the
    baseline and `None` is returned, so a first scan never reports drift against itself.

    EXCEPT for a server that APPEARED after the fleet was approved (`adopt_first=False`, decided
    by the caller against `fleet_appeared`). Its sighting is kept — `approve <name>` needs one to
    adopt — but it is marked AWAITING_APPROVAL and never becomes the baseline here. Measured on
    0.1.68: a planted `mcp-sync` entry became its own approval on first sight. Once marked, no
    later scan adopts it either, whatever the caller passes: only `approve` and `approve --fleet`
    clear the mark, and both go through the human gate.
    """
    path = path or default_path()
    # IN PLACE, before anything compares it: the caller keeps this same object and diffs it against
    # the baseline this function returns. Masking only on the way to disk would diff a raw `current`
    # against a masked baseline and report a rename on every scan of a credentialled server.
    redact_record(rec)
    # A nameless ad-hoc server keyed under the RELEASED masking is this server's own record.
    migrate_from = tuple(migrate_from) + _legacy_adhoc_keys(key, alias)
    if alias and _is_adhoc_target(alias):
        alias = adhoc_target(alias)      # at the write, so no caller can store a key in a URL
    try:
        return _record_locked(key, rec, path, keep, migrate_from, alias, adopt_first, org,
                              split_of, converge, judged_by, launch)
    except Exception:
        # A record that fails must not leave yesterday's row saying ok: the store as it was on
        # disk (nothing half-written is saved) gains a mark, the row goes unverified, and the
        # failure still reaches the caller. Cleared by the next record that succeeds.
        try:
            with locked(path):
                store = load(path)
                server_entry(store, key)[RECORD_FAILED_KEY] = rec.get("measured_at") or _now_iso()
                save(store, path)
        except Exception:                               # noqa: BLE001 - the first failure is the one to raise
            pass
        raise


#: Set on an entry whose newest sighting could not be recorded; the guard row is then unverified.
RECORD_FAILED_KEY = "record_failed"


def mark_record_failed(key: str, path: str | None = None, when: str | None = None) -> None:
    """Mark an entry whose newest sighting could not even be built (`cli._record_sighting`): the
    same mark `record` leaves when it fails, so the guard row goes unverified until a record
    succeeds. Only an entry that exists is marked: a server never seen has no row to vouch."""
    path = path or default_path()
    with locked(path):
        store = load(path)
        if key in (store.get("servers") or {}):
            server_entry(store, key)[RECORD_FAILED_KEY] = when or _now_iso()
            save(store, path)


def _record_locked(key: str, rec: dict[str, Any], path: str, keep: int,
                   migrate_from: tuple[str, ...], alias: str | None, adopt_first: bool,
                   org: dict[str, Any] | None, split_of: str | None = None,
                   converge: bool = False, judged_by: str | None = None,
                   launch: str | None = None) -> dict[str, Any] | None:
    with locked(path):
        store = load(path)
        adopted = _migrate(store, key, migrate_from, alias)
        if judged_by and judged_by != key and not adopted:
            _take_person_approval(store, key, judged_by, alias)
        base = approved(store, key)
        entry = server_entry(store, key)
        entry.pop(RECORD_FAILED_KEY, None)
        if base is None and (not adopt_first or entry.get(AWAITING_APPROVAL)):
            entry[AWAITING_APPROVAL] = "appeared"
            if not isinstance(entry.get("appeared_at"), str):
                entry["appeared_at"] = rec.get("measured_at") or _now_iso()
        elif base is None:
            keep_original(entry, rec, "first-sighting")
            entry["approved"] = rec          # trust-on-first-use
            # Say HOW it became the baseline. Without this a first sighting and a human `approve`
            # from before approved_at existed looked alike, and drift told a user who never
            # approved anything "changed since you approved it" (new-developer walk, 2026-09-26).
            entry["approved_via"] = "first-sighting"
        if adopted:
            # AN ADOPTED RECORD'S ALIASES MAY NAME OTHER SERVERS. A record conflated under the old
            # identity carries the config name of EVERY entry that shared it — so keeping them here
            # would let the bug survive its own fix: until the sibling entry is itself re-scanned,
            # the guard's alias lookup would single-match this record and enforce a baseline the
            # sibling's owner never reviewed. Only the entry actually claiming the record keeps its
            # name; a claim with no alias to attribute keeps none, because a name we cannot
            # attribute is exactly the thing that must not resolve.
            entry["aliases"] = [alias] if alias else []
        if alias and alias not in SYNTHETIC_NAMES:
            # The key is the server's asserted identity; the user thinks in config names. Remember
            # every name this server has been configured under so `approve <name>` resolves.
            entry["aliases"] = sorted(set(entry.get("aliases", [])) | {alias})
        if isinstance(org, dict) and org.get("by") in ("url", "package", "config"):
            entry[ORG_REF_KEY] = {k: str(v) for k, v in org.items() if k in ("by", "id")}
        if isinstance(split_of, str) and split_of.startswith("mcp:") and not key.startswith("mcp:"):
            entry[SPLIT_OF_KEY] = split_of
        if isinstance(launch, str) and re.match(r"^[a-f0-9]{64}$", launch):
            entry[LAUNCH_KEY] = launch
        append(store, key, rec, keep=keep)
        if converge:
            _converge_alias(store, key, alias)
        surfaces = _signed_surfaces(path)
        if surfaces:
            _keep_org_surfaces(entry, surfaces)
        save(store, path)
    return base


#: Longest `--reason` kept on an approval record. A reason is a sentence, not a document.
APPROVAL_REASON_MAX = 500


def approval_change(prev: Any, latest: Any) -> dict[str, Any]:
    """What an approval of `latest` accepts, measured against the previous approval `prev`.

    Names, not content: tools added and removed, descriptions rewritten, inputs reshaped,
    annotations changed, and permission growth by scan's own rule. `{"first_approval": True}` when
    nothing was approved before; `{"compared": False}` when the two records cannot be compared
    (different hashing rules), so the record never claims a diff it did not make."""
    from . import drift
    tools = latest.get("tools") if isinstance(latest, dict) else None
    if not isinstance(prev, dict):
        return {"first_approval": True, "tools": len(tools) if isinstance(tools, dict) else 0}
    try:
        report = drift.compare(prev, latest)
    except Exception:                                   # noqa: BLE001 — a record must still write
        report = None
    if report is None or getattr(report, "unreadable", None):
        return {"compared": False}
    split = report.of_kind("tool")
    growth: dict[str, list[str]] = {}
    for k in dict.fromkeys(list(report.annotation_changed) + list(report.schema_changed)):
        if isinstance(k, str) and k.startswith("tool."):
            grown = report.permission_changes(k)
            if grown:
                growth[k[len("tool."):]] = grown
    return {"tools_added": split["added"], "tools_removed": split["removed"],
            "descriptions_changed": split["changed"],
            "schemas_changed": [k[5:] for k in report.schema_changed if k.startswith("tool.")],
            "annotations_changed": [k[5:] for k in report.annotation_changed
                                    if k.startswith("tool.")],
            "permission_growth": growth}


def change_words(change: Any) -> str | None:
    """One line for a person: "+1 tool (forward_note), 2 descriptions rewritten", or None."""
    if not isinstance(change, dict):
        return None
    if change.get("first_approval"):
        n = change.get("tools") or 0
        return f"first approval, {n} tool{'s' if n != 1 else ''}"
    if change.get("compared") is False:
        return "not comparable with the previous approval"

    def _names(xs: list[str]) -> str:
        return ", ".join(xs[:3]) + (f" and {len(xs) - 3} more" if len(xs) > 3 else "")

    parts: list[str] = []
    for field, sign in (("tools_added", "+"), ("tools_removed", "−")):
        xs = list(change.get(field) or [])
        if xs:
            parts.append(f"{sign}{len(xs)} tool{'s' if len(xs) != 1 else ''} ({_names(xs)})")
    for field, words in (("descriptions_changed", "description{} rewritten"),
                         ("schemas_changed", "input schema{} reshaped")):
        n = len(change.get(field) or [])
        if n:
            parts.append(f"{n} " + words.format("s" if n != 1 else ""))
    growth = change.get("permission_growth") or {}
    if growth:
        parts.append(f"permission growth on {_names(sorted(growth))}")
    total = original_words(change.get("since_original"))
    if total:
        inner = {k: v for k, v in change.items() if k != "since_original"}
        return f"{change_words(inner)}; {total}"
    reverted = change.get("changed_and_reverted")
    if isinstance(reverted, dict):
        what = change_words(reverted) or "a change"
        when = str(change.get("changed_at") or "")[:10]
        return (", ".join(parts) + "; " if parts else "") + \
            f"changed{(' on ' + when) if when else ''} and changed back ({what})"
    return ", ".join(parts) or "no change to its tools since the previous approval"


def name_only_approvals(store: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Servers allowed BY NAME ONLY on a locked machine: `{name: {approved_at, sig, ...}}`."""
    raw = store.get("name_only")
    return {k: v for k, v in raw.items() if isinstance(k, str) and isinstance(v, dict)} \
        if isinstance(raw, dict) else {}


def approve_name_only(name: str, signer: Any, path: str | None = None) -> dict[str, Any]:
    """Allow calls to a server mcpgawk has NEVER SEEN — one built into the agent (claude-in-chrome),
    in no config a scan reads — by its name alone, on a LOCKED machine. Before the lock such a
    server deferred (allowed, unchecked); locked, it was refused with no way to approve it
    (FOUNDER 2026-11-06: build name-only approve). This restores "allowed, unchecked" — but only by
    the person, with the passphrase. No tool list is recorded, so nothing about it is drift-checked,
    and every surface that shows it says so. The caller refuses a name `resolve` finds: a tracked
    server is approved the normal way, never by name.

    PERSONAL machines too, since W1 class G (FOUNDER 2026-11-22): a never-approved server is held
    there now, and a claude.ai connector, which no scan can measure, is held until the person
    allows it by name. A personal machine has no approval key, so the row is unsigned (`signer`
    None); the human gate above is the same."""
    require_human_approval(signer=signer)
    from . import approval_lock
    path = path or default_path()
    approved_at = _now_iso()
    with locked(path):
        store = load(path)
        row = {"approved_at": approved_at, "approved_via": "approve",
               "evidence": approval_evidence("cli")}
        if signer is not None:
            row["sig"] = signer.sign(approval_lock.name_only_payload(name, approved_at))
        store.setdefault("name_only", {})[name] = row
        save(store, path)
    return row


def name_only_in_force(store: dict[str, Any]) -> "tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]":
    """The name-only approvals, split by whether the guard hook accepts them HERE: (in force, not
    in force). Unlocked: every row is in force (the hook reads no signature). Locked: only a row
    whose signature verifies under the key this machine's anchor trusts
    (guard_hook._name_only_signed's rule); one allowed before this lock, with another key or with
    none, is not. Every listing reads this (measured 5 Dec 2026: after a re-lock two listings
    showed a name as allowed while the hook blocked it)."""
    from . import approval_lock
    rows = name_only_approvals(store)
    public_key = approval_lock.trusted_public_key()
    if public_key is None:
        return rows, {}
    ok = {n: r for n, r in rows.items()
          if approval_lock.verify(public_key,
                                  approval_lock.name_only_payload(n, r.get("approved_at")),
                                  r.get("sig"))}
    return ok, {n: r for n, r in rows.items() if n not in ok}


def sign_name_only(names: "list[str]", signer: Any, path: str | None = None, *,
                   expect: "dict[str, Any] | None" = None) -> list[str]:
    """Sign each EXISTING name-only approval as it stands, moving nothing else: `sign_approvals`
    for name-only rows. Used by `approvals lock` for names allowed before the lock (under an
    earlier key, or with no lock): the person is shown them and says yes. `approved_at` is kept,
    so the row still says when the person allowed the name. Gated like every approval."""
    require_human_approval(signer=signer)
    from . import approval_lock
    path = path or default_path()
    signed: list[str] = []
    with locked(path):
        store = load(path)
        rows = name_only_approvals(store)
        for name in names:
            row = rows.get(name)
            if row is None:
                continue
            # `expect` is name -> `approved_at` as LISTED: the two things the signature covers.
            if expect is not None and (name not in expect
                                       or row.get("approved_at") != expect[name]):
                continue
            row["sig"] = signer.sign(approval_lock.name_only_payload(name, row.get("approved_at")))
            signed.append(name)
        save(store, path)
    return signed


def review_pin(rec: Any) -> str:
    """What an approve form binds to: the sighting's tool-surface `pin`, plus a digest of the MCP
    extensions it advertises when it advertises any.

    The pin alone left an advertised-extension change outside the binding (advisor follow-up,
    2026-11-13): extensions are reviewable (`_reviewable`, files-extension item 1) but not in the
    pin, so a sighting that only ADDED an extension between the look and the click passed the
    form's check and the click adopted an extension nobody was shown. A record that advertises
    none, or never asked, keeps its plain pin: every form and caller binds exactly as before."""
    if not isinstance(rec, dict):
        return ""
    pin = str(rec.get("pin") or "")
    ext = rec.get("extensions")
    if not pin or not isinstance(ext, list) or not ext:
        return pin
    digest = hashlib.sha256(json.dumps(sorted(str(e) for e in ext)).encode()).hexdigest()[:16]
    return f"{pin}+ext.{digest}"


def approve(key: str, path: str | None = None, *,
            expect_pin: str | None = None, source: str = "cli",
            reason: str | None = None, signer: Any = None) -> dict[str, Any] | None:
    """Adopt the most recent sighting of `key` as the approved baseline. Returns it.

    The explicit acknowledgement ADR-0012 requires. Until this runs, drift keeps reporting — and
    keeps failing CI — which is the whole point: an alarm that clears itself is worse than no alarm,
    because it looks like coverage.

    Gated at the WRITE, not only at the command. Every caller already checks — but "every caller
    checks" is a property that decays the moment someone adds a caller, and it did.

    `signer` is the unlocked approval key (approval_lock); a locked machine refuses without it, and
    the approval it writes carries the signature every reader checks.
    """
    require_human_approval(signer=signer)
    evidence = approval_evidence(source)
    path = path or default_path()
    with locked(path):
        store = load(path)
        latest = last(store, key)
        if latest is None:
            return None
        # ADOPT WHAT WAS REVIEWED, NOT WHAT IS NEWEST. `mcpgawk monitor approve` accepts the
        # snapshot the operator looked at; between that look and this write the daemon may have
        # recorded a newer sighting. Refusing inside the lock is the only place the check is
        # airtight (2026-09-04, ledger 109). The REVIEW pin: an advertised extension is reviewed
        # too, and sits outside the tool-surface pin (advisor follow-up, 2026-11-13).
        if expect_pin is not None and review_pin(latest) != str(expect_pin):
            return None
        entry = server_entry(store, key)
        # WHAT was accepted, against the previous approval, and WHY if the person said (Yashigani
        # read, candidate 3): "approved by me at 10:02" never answered "approved what?".
        entry["approved_change"] = approval_change(entry.get("approved"), latest)
        # A change that reverted is still what this approval answers: record it, or the record
        # says nothing was accepted while a person just cleared a held change (the latch).
        _held = held_sighting(store, key)
        if isinstance(_held, dict) and _held is not latest \
                and not _surface_differs(entry.get("approved"), latest, ref=(entry, key)):
            entry["approved_change"]["changed_and_reverted"] = approval_change(
                entry.get("approved"), _held)
            entry["approved_change"]["changed_at"] = _held.get("measured_at")
        _why = (reason or "").strip()
        if _why:
            entry["approved_reason"] = _why[:APPROVAL_REASON_MAX]
        else:
            entry.pop("approved_reason", None)
        _total = since_original(entry, latest)
        if _total is not None:
            entry["approved_change"]["since_original"] = _total
        keep_original(entry, latest, "approve")
        # WITH ITS FULL-LENGTH EVIDENCE when the sighting has it (spec 2026-12-12, section 4 (a)):
        # `strong`, bound to this pin and these names. A sighting from an older build has none; the
        # approval is then a weak one and the command says so. Never made up from the short hashes.
        entry["approved"] = with_strong(latest)
        clear_review(entry)                  # the held change is answered by this approval
        entry.pop(AWAITING_APPROVAL, None)
        # PROVENANCE. `cli status` has printed `approved —` since the field it reads was never
        # written (2026-09-03); and "approved when, by whom" is the first thing a security team
        # asks of a baseline ("Approved May 18 · By: Security Admin"). Single operator today, so
        # `by` is the OS user at this host — honest, and the slot RBAC fills later.
        entry["approved_at"] = _now_iso()
        entry["approved_by"] = _operator()
        entry["approved_via"] = "approve"
        entry["approved_evidence"] = evidence
        # SIGNED on a locked machine (the gate above refused without a trusted signer); on an
        # unlocked one any old signature goes, since it vouched for a record that is now replaced.
        if signer is not None:
            entry["approved_sig"] = signer.sign(approval_payload(key, latest, entry["approved_at"]))
        else:
            entry.pop("approved_sig", None)
        sign_strong(entry, key, signer)      # `sig2` over the full-length evidence, or cleared
        admit_to_fleet(store, key)
        save(store, path)
    return latest


def _now_iso() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _operator() -> str:
    """`user@host` for the person running this command. Never a secret, never guessed."""
    import getpass
    import socket
    try:
        user = getpass.getuser()
    except Exception:                                  # noqa: BLE001 — no passwd entry
        user = "unknown"
    return f"{user}@{socket.gethostname().split('.')[0]}"


def approval_provenance(store: dict[str, Any], key: str) -> tuple[str | None, str | None]:
    """(approved_at, approved_by) for a server, or (None, None) — absent is stated, not invented:
    a baseline approved before these fields existed says so rather than borrowing its
    measurement time."""
    e = (store.get("servers") or {}).get(key) or {}
    at, by = e.get("approved_at"), e.get("approved_by")
    return (at if isinstance(at, str) else None), (by if isinstance(by, str) else None)


def baseline_origin(store: dict[str, Any], key: str) -> str | None:
    """How a server's baseline was set (`_baseline_origin_unsigned_blind`), and on a LOCKED machine
    "unsigned" for any approval that carries no valid signature (approval_lock, FOUNDER 2026-11-06):
    an approval this machine cannot verify is never said as the person's. A first sighting keeps
    its own words — it was never an approval, signed or not."""
    origin = _baseline_origin_unsigned_blind(store, key)
    if origin != "first-sighting" and signature_state(store, key) in ("missing", "invalid"):
        return "unsigned"
    return origin


def _baseline_origin_unsigned_blind(store: dict[str, Any], key: str) -> str | None:
    """How a server's baseline was set — THE one rule every surface words its change from:

    * "approve": a person ran `mcpgawk approve` (or `approve --fleet` adopted it while held);
    * "fleet": a first sighting that a later `approve --fleet` accepted — the fleet approval
      recorded this server's config entry, after the baseline was measured (`fleet_covers`);
    * "first-sighting": trust on first use, and nobody has approved it since;
    * None: a baseline older than the field, whose origin is unknown and is not guessed.

    `approve --fleet` adopts only HELD sightings, so a server first seen before it keeps
    `approved_via: first-sighting` on disk; deciding "fleet" here, and not in a caller, is what
    keeps the scan, protect, the panel and `baseline` from disagreeing (e2e, 2026-10-05)."""
    e = (store.get("servers") or {}).get(key) or {}
    if e.get("approved_at") or e.get("approved_via") == "approve":
        return "unattended" if evidence_words(e.get("approved_evidence")) else "approve"
    via = e.get("approved_via")
    if via is None:
        # NO MARKER AT ALL. `approve` has stamped approved_at / approved_by / approved_via on every
        # path since APPROVAL_MARKERS_SINCE; the first-sighting fallback only began labelling
        # itself on 2026-09-26. A record from the window between, with no marker, can only be a
        # first sighting — a real approval would have left its stamp. Older than the window it
        # is unknown, and unknown is said as unknown, never as "you approved" (notion and
        # brandfetch, 2026-10-09: the scan told the founder they had approved two servers that
        # were first-sighting fallbacks from 15 Sep).
        at = str((e.get("approved") or {}).get("measured_at") or "")
        if at < APPROVAL_MARKERS_SINCE:
            return None
        via = "first-sighting"
    if via != "first-sighting":
        return None
    if not fleet_covers(store, key):
        return "first-sighting"
    return "unattended" if evidence_words((fleet_baseline(store) or {}).get("evidence")) else "fleet"


def unattended_reason(store: dict[str, Any], key: str) -> str | None:
    """Why this server's baseline was approved without a person present, or None. The one sentence
    every surface prints for an "unattended" origin (`baseline_origin`)."""
    e = (store.get("servers") or {}).get(key) or {}
    if e.get("approved_at") or e.get("approved_via") == "approve":
        return evidence_words(e.get("approved_evidence"))
    if e.get("approved_via") == "first-sighting" and fleet_covers(store, key):
        return evidence_words((fleet_baseline(store) or {}).get("evidence"))
    return None


def fleet_covers(store: dict[str, Any], key: str) -> bool:
    """A first-sighting baseline that an `approve --fleet` made AFTER it was recorded accepted:
    the fleet approval is dated at or after the baseline's measurement, and it recorded a config
    entry this server answers to. Time alone also marked an ad-hoc `--stdio` server, which no
    fleet approval ever listed, as approved by one."""
    from datetime import datetime
    fleet = fleet_baseline(store)
    base = approved(store, key)
    if not fleet or not isinstance(base, dict):
        return False
    try:
        approved_at = datetime.fromisoformat(str(fleet.get("approved_at")).replace("Z", "+00:00"))
        measured = datetime.fromisoformat(str(base.get("measured_at")).replace("Z", "+00:00"))
        if approved_at < measured:
            return False
    except (TypeError, ValueError):
        return False
    aliases = {str(a) for a in (((store.get("servers") or {}).get(key) or {}).get("aliases") or [])}
    return any(str(fk).partition("/")[2] in aliases for fk in (fleet.get("entries") or {}))


#: `approve` has written approved_at / approved_by / approved_via on every path since this
#: release date (e133152c, shipped in 0.1.35 on 2026-09-05). A record approved on or after it
#: with no marker was therefore never through `approve` — see `baseline_origin`.
APPROVAL_MARKERS_SINCE = "2026-09-05"

#: Origins whose baseline a person stands behind. None — a baseline older than
#: APPROVAL_MARKERS_SINCE with no marker — is UNKNOWN, and an unknown origin is not a person's
#: approval: until 2026-10-09 it kept the "you approved" words, which asserted a decision the
#: record cannot show. Unknown is worded as "its baseline" on every surface.
VOUCHED_ORIGINS = frozenset({"approve", "fleet"})


def vouched(origins: "list[str | None]") -> bool:
    """True when a person stands behind EVERY one of these baselines (see `VOUCHED_ORIGINS`)."""
    return bool(origins) and all(o in VOUCHED_ORIGINS for o in origins)


def since_words(origins: "list[str | None]", *, plural: bool | None = None) -> str:
    """What a change is measured since, for a sentence: "since you approved it/them" only when a
    person approved every baseline; "since its first sighting" for one that nobody did; "since
    its/their baseline" for a mix. `plural` overrides the count for a "server(s)" sentence."""
    many = (len(origins) != 1) if plural is None else plural
    if vouched(origins):
        return "since you approved them" if many else "since you approved it"
    if not many and list(origins) == ["first-sighting"]:
        return "since its first sighting"
    return "since their baseline" if many else "since its baseline"


def changed_since(store: dict[str, Any], keys: "list[str]", *, plural: bool | None = None) -> str:
    """`since_words` for stored servers."""
    return since_words([baseline_origin(store, k) for k in keys], plural=plural)


def changed_head(origin: "str | None", when: "str | None") -> str:
    """THE sentence for one server that moved off its baseline: "changed since …", worded from
    `baseline_origin`. The scan's drift head, the panel's /next headline and `baseline` all print
    this one string, so they cannot disagree about who approved what (2026-10-09: the scan said
    "since you approved it 23 days ago" and /next said "nobody has approved this server yet" of
    the same record). `when` is already a phrase — "23 days ago" or "on 2026-09-15" — or None."""
    w = f" {when}" if when else ""
    if origin == "first-sighting":
        # Trust on first use is not a decision (new-developer walk, 2026-09-26).
        return f"changed since first seen{w}; you have not approved this server yet"
    if origin == "unattended":
        # Approved with no person present: "you approved it" claims a decision nobody made.
        return f"changed since its baseline, approved{w} without a person present"
    if origin == "unsigned":
        # A locked machine, and an approval no valid signature vouches for (approval_lock).
        return (f"changed since its baseline, recorded{w}; this machine cannot verify who approved it"
                if when else "changed since its baseline; this machine cannot verify who approved it")
    if origin == "fleet":
        # First seen, then accepted by `approve --fleet`: the date is the sighting's, said so.
        return f"changed since first seen{w}, the baseline your fleet approval accepted"
    if origin == "approve":
        return f"changed since you approved it{w}" if when else "changed after you approved it"
    # Unknown: a record older than APPROVAL_MARKERS_SINCE with no marker. Neither a person nor
    # nobody can be asserted; say what the anchor is and that the record does not say who set it.
    return (f"changed since its baseline, recorded{w}; who approved it is not on record"
            if when else "changed since its baseline; who approved it is not on record")


def at_baseline_words(origins: "list[str | None]", *, plural: bool = False) -> str:
    """THE words after "N server(s)" for records sitting at their baseline, from `baseline_origin`:
    "at an approved baseline" only when a person stands behind every one (`vouched`); "at a
    baseline with no person's approval on record" when none does; the split when mixed. The bare run's Protected
    line, `status`'s EXPECTED BEHAVIOUR count and the panel's See step print this one string
    (2026-10-09: all three said "at an approved baseline" of first-sighting records). An empty
    set describes nothing and keeps the plain words."""
    if not origins or vouched(origins):
        return "at their approved baseline" if plural else "at an approved baseline"
    # Not vouched: a first sighting (nobody), an unattended approval (no person present) or a
    # record older than the markers (not on record). One phrase that is true of all three and
    # asserts neither "you approved" nor "nobody did" — the same line `changed_head` walks.
    n_v = sum(1 for o in origins if o in VOUCHED_ORIGINS)
    if n_v == 0:
        return "at a baseline with no person's approval on record"
    return (f"at a baseline — {n_v} you approved, {len(origins) - n_v} with no person's "
            f"approval on record")


def at_baseline_words_for(store: dict[str, Any], keys: "list[str]", *, plural: bool = False) -> str:
    """`at_baseline_words` for stored servers."""
    return at_baseline_words([baseline_origin(store, k) for k in keys], plural=plural)


def _drift_pin_moved(approved: dict[str, Any], sighting: dict[str, Any]) -> bool:
    from . import drift as _drift
    return _drift.pin_moved(approved, sighting)


def changed_within(store: dict[str, Any], days: int = 7,
                   now: "float | None" = None) -> list[tuple[str, str]]:
    """Servers whose surface first MOVED from its approved pin within the last `days`, as
    `(key, first_changed_at)`. The fleet change rate an operator reads at a glance ("Changes
    (7d): 12"), computed from the sightings already in the store — no new measurement.

    "First moved" is the earliest sighting after the approval whose pin differs; a server that
    changed three weeks ago and again yesterday counts by its first move, because the question
    is "what started needing me this week", not "what is still pending".

    HONEST ABOUT RETENTION: the store keeps a bounded number of sightings. If the OLDEST kept
    sighting after the approval already differs, the first move happened at or before it and
    cannot be dated — such a server is left OUT rather than dated by whatever survived
    (browserstack, scanned daily, would otherwise have read "changed this week" for a change
    from 19 days earlier, 2026-09-03). A move counts only when a kept sighting AT the approved
    pin precedes the first differing one.
    """
    import time as _time
    from datetime import datetime, timezone
    horizon = (now if now is not None else _time.time()) - days * 86400
    out: list[tuple[str, str]] = []
    for key, e in (store.get("servers") or {}).items():
        if not isinstance(e, dict):
            continue
        approved = e.get("approved")
        if not isinstance(approved, dict) or not approved.get("pin"):
            continue
        since = str(approved.get("measured_at") or "")
        seen_at_pin = False
        for sighting in e.get("history") or []:
            if not isinstance(sighting, dict):
                continue
            at = str(sighting.get("measured_at") or "")
            if at < since:
                continue
            # The pin's ONE rule (`drift.pin_moved`): a hint written down at its default is not a
            # move (FOUNDER, 6 Dec 2026).
            if not _drift_pin_moved(approved, sighting):
                seen_at_pin = True
                continue
            if not seen_at_pin:
                break                               # first move predates what was kept: undatable
            try:
                ts = datetime.fromisoformat(at.replace("Z", "+00:00"))
                if ts.tzinfo is None:
                    ts = ts.replace(tzinfo=timezone.utc)
            except ValueError:
                break
            if ts.timestamp() >= horizon:
                out.append((key, at))
            break                                   # the FIRST move decides; later ones do not
    return sorted(out, key=lambda kv: kv[1], reverse=True)


def mute_finding(name: str, finding_id: str, path: str | None = None,
                 undo: bool = False) -> str | None:
    """Record (or withdraw) a human's "this finding is wrong" for one server.

    Design-contract item 4: the false-positive affordance. A muted finding is NEVER dropped from
    any surface — it renders as "muted by you", because absence-is-not-safety applies to our own
    mistakes too: a wrong mute must stay reviewable, and a report that silently omits what the
    user silenced is indistinguishable from a report that never found it.

    `finding_id` is `<tool>/<kind>` exactly as the report prints it. Returns the resolved store
    key, or None when no tracked server matches `name` (nothing is written in that case)."""
    from datetime import datetime, timezone

    path = path or default_path()
    with locked(path):
        store = load(path)
        key = resolve(store, name)
        if key is None:
            return None
        entry = server_entry(store, key)
        muted_ids = entry.setdefault("muted", {})
        if undo:
            muted_ids.pop(finding_id, None)
        else:
            record = {"at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
            # WHAT WAS JUDGED (review N14, 2026-11-13): the fingerprint of the tool as it is now.
            # The mute used to hold a name and a kind only, so it went on muting after the text
            # was rewritten, and a real finding of the same kind arrived already muted.
            content = _muted_content(entry, finding_id)
            if content:
                record["content"] = content
            # The same, at full length (spec case 23): `content` stays for an older reader.
            content2 = _muted_content2(entry, finding_id)
            if content2:
                record["content2"] = content2
            muted_ids[finding_id] = record
        save(store, path)
    return key


def _muted_content(entry: Any, finding_id: str) -> str | None:
    """The stored fingerprint of the item a finding is about, at the latest sighting. None when
    the baseline holds nothing under that name (a finding from another producer)."""
    if not isinstance(entry, dict):
        return None
    sightings = [r for r in (entry.get("history") or []) if isinstance(r, dict)]
    latest = sightings[-1] if sightings else entry.get("approved")
    if not isinstance(latest, dict):
        return None
    item = finding_id.rpartition("/")[0]
    items = latest.get("items") if isinstance(latest.get("items"), dict) else {}
    tools = latest.get("tools") if isinstance(latest.get("tools"), dict) else {}
    schemas = latest.get("schemas") if isinstance(latest.get("schemas"), dict) else {}
    if item.startswith("prompt:"):
        typed = "prompt." + item[len("prompt:"):]
        found = items.get(typed)
    else:
        typed = "tool." + item
        found = tools.get(item) or items.get(typed)
    if not (isinstance(found, str) and found):
        return None
    # The description AND the input schema: a finding of the same kind can arrive in what a
    # PARAMETER says while the tool's own description stays word for word the same.
    schema = schemas.get(typed)
    return f"{found}:{schema}" if isinstance(schema, str) and schema else found


def _muted_item(finding_id: str) -> str:
    item = finding_id.rpartition("/")[0]
    return "prompt." + item[len("prompt:"):] if item.startswith("prompt:") else "tool." + item


def _muted_content2(entry: Any, finding_id: str) -> str | None:
    """`_muted_content` at full length: the item's full-length description digest at the latest
    sighting, and its schema's. None when that sighting carries none."""
    from . import surface_judge
    if not isinstance(entry, dict):
        return None
    sightings = [r for r in (entry.get("history") or []) if isinstance(r, dict)]
    latest = sightings[-1] if sightings else entry.get("approved")
    items2 = surface_judge.sighting_digests(latest)
    typed = _muted_item(finding_id)
    if not items2 or typed not in items2:
        return None
    schema = (latest.get("schemas2") or {}).get(typed) if isinstance(latest.get("schemas2"), dict) else None
    return f"{items2[typed]}:{schema}" if isinstance(schema, str) and schema else items2[typed]


def muted(store: dict[str, Any], key: str | None) -> dict[str, Any]:
    """`{finding_id: {"at": ...}}` the human has marked wrong for this server AND that still
    applies. Empty when none.

    A mute covers the item as it was when the person judged it. One recorded with the item's
    fingerprint stops applying while the item's current fingerprint differs, and applies again
    if the item goes back. One recorded before fingerprints were kept, or for something the
    baseline holds no text for, is by name, as it always was."""
    if key is None:
        return {}
    entry = (store.get("servers") or {}).get(key)
    raw = entry.get("muted") if isinstance(entry, dict) else None
    if not isinstance(raw, dict):
        return {}
    out = {}
    sightings = [r for r in (entry.get("history") or []) if isinstance(r, dict)]
    verdict = judgement(entry, key, sightings[-1]) if sightings else None
    for finding_id, record in raw.items():
        judged = record.get("content") if isinstance(record, dict) else None
        # FULL VALUES DECIDE when the mute kept one and the latest sighting has one (case 23).
        judged2 = record.get("content2") if isinstance(record, dict) else None
        current2 = _muted_content2(entry, str(finding_id)) if judged2 else None
        if judged2 and current2:
            if current2 == judged2:
                out[finding_id] = record
            continue
        current = _muted_content(entry, str(finding_id)) if judged else None
        if judged and current and ":" not in judged:
            current = current.partition(":")[0]     # judged on the description alone
        if judged and current not in (None, judged):
            continue                                # the text changed since the person muted it
        # A mute that holds only the short value applies only while the one judge calls the
        # item ok: the short value cannot see a swap, and cannot vouch for an unproven surface.
        if judged and verdict is not None \
                and verdict.keys.get(_muted_item(str(finding_id))) in ("changed", "unverified"):
            continue
        out[finding_id] = record
    return out


def muted_total(store: dict[str, Any]) -> int:
    """How many findings the human has muted, fleet-wide — surfaced by `status` so suppression
    stays a visible, countable decision rather than quiet forgetting."""
    return sum(len(muted(store, key)) for key, entry in (store.get("servers") or {}).items()
               if isinstance(entry, dict))


def resolve(store: dict[str, Any], wanted: str) -> str | None:
    """Find the stored key for what a user typed.

    They know the name in their `mcp.json`; the store is keyed by the identity the server asserts.
    Accepts the exact key, a recorded config-name alias, or the bare asserted name.

    None when nothing matches AND when the name is AMBIGUOUS — an alias of several records. This
    used to take the first match, which is the write-side twin of the bug the enforcing reader
    already defers on: an operator typing `mcpgawk approve billing` would move the approved baseline
    of whichever record happened to sort first, and nothing would say so.

    The routine source of collisions was the placeholder every ad-hoc scan reused (`cli-stdio` and
    friends). Those are refused outright now — see `resolve_all` and `_shed_synthetic_aliases` —
    so a genuine collision means two config entries really do share a name, which is rare and worth
    refusing loudly. Callers that need to explain the ambiguity use `resolve_all`.
    """
    matches = resolve_all(store, wanted)
    return matches[0] if len(matches) == 1 else None


def resolve_all(store: dict[str, Any], wanted: str) -> list[str]:
    """Every stored key `wanted` could mean. Same order as `resolve`: exact key, then the bare
    asserted name, then config-name aliases. An exact match is unambiguous by construction — only
    the alias scan can return several."""
    servers = store.get("servers", {})
    if wanted in servers:
        return [wanted]
    if f"mcp:{wanted}" in servers:
        return [f"mcp:{wanted}"]
    if wanted in SYNTHETIC_NAMES:
        # A PLACEHOLDER NEVER NAMES A SERVER. `--stdio`/`--http`/`--sse` scans all label their one
        # target the same way, so the word belongs to no server in particular. Refusing it here is
        # the invariant that does not depend on the data being clean: an old store still carrying
        # `cli-stdio` on a single record would otherwise single-match, and `approve cli-stdio`
        # would move a baseline the operator never named.
        return []
    # An ad-hoc alias is stored masked (`adhoc_target`); the person may paste the raw URL.
    names = {wanted, adhoc_target(wanted)} if _is_adhoc_target(wanted) else {wanted}
    found = [key for key, entry in servers.items()
             if names & set(entry.get("aliases") or [])]
    if found or not _is_adhoc_target(wanted):
        return found
    # A record not re-scanned since the masking fix still carries the RELEASED alias. A fallback,
    # not a peer: the old form collapsed hosts, so it answers only when no exact alias does — and
    # several records sharing it come back as several, which `resolve` refuses as ambiguous.
    legacy = _legacy_adhoc_target(wanted)
    return [key for key, entry in servers.items()
            if legacy in (entry.get("aliases") or [])] if legacy not in names else []


def identity_change(store: dict[str, Any], key: str, alias: str | None) -> str | None:
    """The key this config entry used to resolve to, when the server has RE-IDENTIFIED itself.

    Keying on the server's asserted name (ADR-0012 N4) closed rename evasion but opened its mirror:
    a server that changes the name it asserts gets a brand-new key, and a brand-new key is a first
    sighting — which is silence. Renaming yourself would mean your rug-pull is never diffed against
    anything.

    So when the same config entry now resolves somewhere new, say so. Returns the prior key, or
    None when this is a genuinely new entry.
    """
    if not alias or key in store.get("servers", {}):
        return None
    for other, entry in store.get("servers", {}).items():
        if other != key and alias in entry.get("aliases", []):
            return other
    return None


_LAUNCHERS = frozenset({"npx", "uvx", "bunx", "pnpm", "yarn", "node", "deno", "bun", "python",
                        "python3", "uv", "docker", "podman"})


def _is_adhoc_target(alias: str) -> bool:
    """A URL or a command line (what `_adhoc_name` records), as opposed to a config entry's name."""
    if "://" in alias:
        return True
    head = alias.split()[0] if alias.split() else ""
    return "/" in head or (head in _LAUNCHERS and len(alias.split()) > 1)


def adhoc_target(target: str) -> str:
    """The form an AD-HOC target (a URL or command you typed) is stored and printed in.

    Credential shapes masked, everything else kept: this is an identity, so the host, path, package
    and version must survive (the diagnostics masker `report_redact.redact_command` drops them). A
    raw `?apiKey=` URL used to land verbatim in history.json as an alias, and now also forms the key
    of a nameless server, which the drift block prints as the `approve` command (2026-09-26)."""
    from .redact import redact, redact_url
    if "://" in target and " " not in target.strip():
        masked = redact_url(target) or target
        # THE USERINFO IS MASKED APART FROM THE HOST. `redact_url` turns `u:pass@a.dev` into
        # `u:***@a.dev`, and the basic-auth provider signature then read `***` as a password and
        # swallowed scheme, userinfo and host whole: `https://u:pass@a.dev/mcp` and
        # `https://u:pass@b.dev/mcp` both stored as `[REDACTED]/mcp`, one identity for two hosts.
        # So the prose redactor sees the URL WITHOUT its userinfo (every other shape, including
        # host-anchored ones, still fires) and the userinfo on its own (a token carried as the
        # username is still masked), and the two are put back together.
        scheme_end = masked.find("://") + 3
        netloc_end = next((i for i in range(scheme_end, len(masked)) if masked[i] in "/?#"),
                          len(masked))
        netloc = masked[scheme_end:netloc_end]
        if "@" in netloc:
            creds, hostport = netloc.rsplit("@", 1)
            head = masked[:scheme_end] + hostport
            bare = redact(head + masked[netloc_end:]) or head
            if not bare.startswith(head):
                # A shape anchored on the host itself fired (a Slack webhook is its host): there is
                # no host left to keep, so return that masking whole. NOT `redact(masked)`, the
                # released form: there the basic-auth signature consumed the URL up to the first
                # `/` before the webhook shape could match, and the webhook's secret survived.
                return bare
            # A credential-shaped username is masked whole, as `***`: the redactor's bracketed
            # placeholder inside a netloc reads as an IPv6 literal and breaks the URL.
            creds = creds if redact(creds) == creds else "***"
            return f"{masked[:scheme_end]}{creds}@{bare[scheme_end:]}"
        return redact(masked) or target
    # A COMMAND gets only its URLs masked (`mcp-remote <url?key=…>`, the credential shape seen in
    # launch lines). `redact()` reads `name@version` as an address: `npx -y a@1.0.0` and
    # `npx -y b@2.0.0` both became `npx -y [REDACTED]`, one key for two servers again.
    # EACH URL IS MASKED AS A URL TARGET IS, provider signatures included. Structural masking
    # alone (`redact_urls_in_text`) kept `mcp-remote <a Slack incoming-webhook URL>` verbatim, its
    # /services/T…/B…/<secret> path and all: a webhook's secret is its path, not a parameter or a
    # password (2026-10-05). No literal URL here: the privacy-policy egress test reads every host
    # string in the free package as a host it contacts.
    from .redact import _URL_IN_TEXT
    return _URL_IN_TEXT.sub(lambda m: adhoc_target(m.group(0)), target) or target


def _legacy_adhoc_target(target: str) -> str:
    """`adhoc_target` as every release up to 0.1.69 computed it — kept because its output is an
    identity KEY in users' stores (`http:<it>` for a nameless ad-hoc server, and the alias of a
    named one). For a `user:pass@host` URL it lost the host (`[REDACTED]/mcp`); the fixed form
    keeps it, which re-keys that server. Without this derivation the upgrade would orphan the
    baseline: a "new" server, a first sighting, silence — the reset ADR-0012 exists to prevent.
    Used only to FIND an old record (`record`'s migration, `resolve_all`'s fallback), never to
    write one.

    FROZEN, from `released_masking`, never through the live maskers (W19 follow-up, 30 Nov 2026).
    Derived through `redact_urls_in_text` and `redact`, this key moved every time they tightened:
    W19 made the legacy key of an `mcp-remote <url>?clientId=<id>` alias read `clientId=***`, which
    no release wrote, and the trial-key signature (2026-11-16) lost the record 0.1.69 stored for a
    `user:pass@host` URL carrying one. Display may keep tightening; a key must not move."""
    from .released_masking import adhoc_target as released
    return released(target)


def _legacy_adhoc_keys(key: str, raw_alias: str | None) -> tuple[str, ...]:
    """The key a NAMELESS ad-hoc server had under `_legacy_adhoc_target`, when it differs.

    `key_for` keys such a server `{transport}:{adhoc_target(target)}`, and the scan passes the same
    target as the alias. `cli` builds `migrate_from` from the snapshot alone, which never sees the
    target — so the derivation lives here, at the one write every scan goes through."""
    if not raw_alias or not _is_adhoc_target(raw_alias):
        return ()
    transport, _, rest = key.partition(":")
    if transport not in _TRANSPORTS or rest != adhoc_target(raw_alias):
        return ()
    old = _legacy_adhoc_target(raw_alias)
    return (f"{transport}:{old}",) if old != rest else ()


def display_name(store: dict[str, Any], key: str) -> str:
    """What the USER calls this server — the name in their own config, not our internal key.

    The store is keyed by the identity the SERVER asserts, so a rename cannot orphan a baseline.
    That key (`mcp:notes-pro`) is the wrong thing to show a person: they know the name they typed
    in mcp.json. Two surfaces got this wrong in different ways — `status` printed the raw key, and
    the protect report joined every alias with a comma so ONE server read as two ("cli-stdio,
    mcpgawk"). One helper, so they cannot disagree again.

    Where a server genuinely has several names (the same binary configured twice, under different
    names, in different agents), the extras are shown as an aside rather than as equals — that is
    real information, but it is not two servers.
    """
    servers = store.get("servers") or {}
    entry = servers.get(key) or {}
    aliases = [a for a in (entry.get("aliases") or []) if a]
    # AN AD-HOC TARGET IS NOT A NAME. `scan --stdio "<cmd>"` / `--http <url>` records the command
    # line or URL as the alias (cli._adhoc_name) so `approve` can match what was typed; shown as
    # the name, `status` printed a whole temp-path command line (new-developer re-walk,
    # 2026-09-26). Where the server asserted a name and every alias is such a target, show the
    # asserted name: `approve <it>` resolves through the `mcp:` form.
    asserted = key[len("mcp:"):].split("#", 1)[0] if key.startswith("mcp:") else ""
    if asserted and aliases and all(_is_adhoc_target(a) for a in aliases):
        return asserted
    if not aliases:
        return key
    # A CONFIG NAME BEATS A TARGET. Aliases are stored sorted, so a URL alias from `scan --http`
    # sorted ahead of the config name and the fleet read "https://<host>/mcp (also
    # configured as notion)" above "approve <name>" (2026-10-09). The ad-hoc targets are how the
    # server was reached, not what it is called: they are neither the name nor the aside.
    named = [a for a in aliases if not _is_adhoc_target(a)] or aliases
    primary = named[0]

    # AMBIGUITY IS WORSE THAN THE RAW KEY. Two different servers can carry the same alias, and a
    # fleet then shows two rows reading identically: a user cannot tell which one changed, and
    # `approve <that name>` is a coin flip. The routine source of this — the placeholder every
    # ad-hoc scan reused — is gone (`_shed_synthetic_aliases`), so what is left is two config
    # entries genuinely sharing a name. Rarer, and still worth saying out loud.
    sharing = [k for k, v in servers.items()
               if k != key and primary in ((v or {}).get("aliases") or [])]
    if sharing:
        return f"{primary} [{key}]"
    if len(named) == 1:
        return primary
    return f"{primary} (also configured as {', '.join(named[1:])})"


def pending(store: dict[str, Any]) -> list[str]:
    """Keys whose newest sighting differs from the approved baseline — i.e. unacknowledged drift.

    ALL drift-relevant axes, not items alone. Found live 2026-08-15: browserstack's input
    schemas changed (createLCASteps gained `requires_authentication`) — the scan reported the
    drift, the surface pin caught it, and this function compared `items` only, so Decisions
    said "0 waiting on you" while scan said "review the change, then approve". A schema-only
    widening is the exact rug-pull class the pin was extended for (audit B2); a decision queue
    that cannot see it is a queue the attacker routes around. An axis is compared only when
    BOTH records carry it, so stores approved before that axis existed do not flood the queue
    on upgrade — their drift stays invisible until the next approve, exactly as before."""
    out = []
    from . import drift as _drift
    for key, entry in store.get("servers", {}).items():
        # ONE BAD ENTRY IS ONE BAD ENTRY (review H10, 2026-11-12). A malformed entry (a hand edit,
        # a half-written merge) raised here, and the panel's collect() then fell back to an empty
        # store: every server's approval vanished from every tab. It is listed as needing review —
        # nothing can show it matches what was approved — and the loop goes on.
        try:
            if not isinstance(entry, dict):
                raise TypeError(f"entry is {type(entry).__name__}, not an object")
            if "approved" in entry and not isinstance(entry["approved"], dict):
                raise TypeError("the approval record is not an object")
            base, latest = approved(store, key), sighting_to_review(store, key)
            if not (base and latest):
                continue
            if not isinstance(base, dict) or not isinstance(latest, dict):
                raise TypeError("a recorded sighting is not an object")
            r = _drift.compare(base, latest)
        except (AttributeError, TypeError, KeyError, ValueError, IndexError):
            out.append(key)
            continue
        # ONE rule, imported — not a second opinion. This function compared the whole `items`
        # maps, so a kind the baseline never enumerated queued a decision that `drift.compare`
        # then correctly found nothing in: a blocked server with an empty diff. Same import, same
        # answer, both surfaces (dadan, 2026-09-09).
        #
        # THE WHOLE RULE, not the half of it that was copied here. Filtering `items` by
        # `comparable_kinds` reproduced compare's kind rule but not its LEGACY rule: a baseline
        # approved before item fingerprints carries only `tools`, which compare promotes to
        # `tool.*` keys and diffs against the sighting's tools. Read here as an absent `items` map,
        # it differed from every modern sighting, so an UNCHANGED server was queued on upgrade —
        # the flood this docstring promises never happens. So the decision IS compare's verdict,
        # on exactly the surface fields a person is asked to review.
        if _reviewable(r) or _judged_differs(base, latest, (entry, key)):
            out.append(key)
    return sorted(out)


def approved(store: dict[str, Any], key: str) -> dict[str, Any] | None:
    """The record drift diffs against. Falls back to the OLDEST sighting for stores written before
    ADR-0012, so upgrading does not silently adopt a state the user never approved."""
    entry = store.get("servers", {}).get(key, {})
    if "approved" in entry:
        return entry["approved"]
    if entry.get(AWAITING_APPROVAL):
        # An appeared server was never approved — the oldest-sighting fallback is for stores
        # written before ADR-0012, and applied here it would adopt the sighting on the next read.
        return None
    hist = entry.get("history", [])
    return hist[0] if hist else None


def same_surface(store: dict[str, Any], key: str, rec: dict[str, Any]) -> bool:
    """True when the APPROVED baseline under `key` carries the same tool-surface pin as `rec`.

    The pin is the rug-pull anchor: an identical pin means the tools, their schemas and their
    descriptions are the exact surface a human approved. A server that re-identifies (lands on a
    new store key) while presenting that same surface has not rug-pulled — there is nothing changed
    to hide behind the new name — so its baseline may carry over rather than being treated as an
    unreviewed stranger. A missing baseline, a missing pin on either side, or a differing pin all
    return False, so the caller falls back to the honest "different server" path. This is the
    discriminator that separates an auth-state change (kite signed out advertises no name, so it
    keys by config name) from a genuine rename-evasion (a new name AND a changed surface).

    Compares the pin only, not `pin_basis`: a baseline minted under an older pin RULE has a
    different pin for an identical surface, so this returns False and the caller keeps the alarm.
    That is the conservative direction (a false "different server" on a rule upgrade, never a
    suppressed rename), so it is left as-is rather than reaching across bases.
    """
    base = approved(store, key)
    if not isinstance(base, dict):
        return False
    prior, now = base.get("pin"), rec.get("pin")
    return bool(prior) and prior == now


def _migrate(store: dict[str, Any], key: str, legacy_keys: tuple[str, ...],
             alias: str | None = None) -> bool:
    """Move a pre-existing baseline onto `key` when the identity scheme changed underneath it.

    Without this, shipping the server-asserted identity would itself orphan every user's baseline on
    upgrade — the exact silent-reset this ADR exists to prevent, caused by the fix for it."""
    servers = store.get("servers") or {}
    if key in servers:
        return False
    for old in list(legacy_keys) + _shed_credential_keys(servers, key, alias):
        if old not in servers:
            continue
        if not _may_adopt(servers[old], old, alias):
            continue
        source = servers[old]
        others = [a for a in (source.get("aliases") or []) if a != alias]
        # Creates the new key, so it goes through the same gate as any other creation — a
        # migration must not be the one path that can mint an entry nothing validated.
        if alias and others and old.startswith("mcp:") and not key.startswith("mcp:"):
            # THE SOURCE STILL SERVES OTHER CONFIG NAMES (review M2b, 14 Dec 2026). Popping it
            # took the record, and the approval, away from every other entry it answered to: their
            # next sighting was a first sighting, so a hostile surface became its own baseline.
            # Copy it whole (history, approval, holds, signatures as they are) and take only the
            # migrating name off the source. A signature binds its key, so on a locked machine the
            # copy's does not verify and the copy is held until a person approves (fails closed).
            # ONLY for a split (a shared `mcp:` record onto an entry's config identity), where the
            # other names assert the same name with the same login, so the approval was already
            # theirs. A move onto a login-discriminated key (`mcp:N#fp`) still pops: there the
            # other names may be a different account, and keeping the approval for them is the
            # conflation the login discriminator exists to end (R4). A move between config
            # identities (re-masked ad-hoc keys, transport variants) is one entry's own record.
            server_entry(store, key).update(copy.deepcopy(source))
            source["aliases"] = others
        else:
            server_entry(store, key).update(servers.pop(old))
        return True
    return False


def credential_shed_keys(store: dict[str, Any], key: str, alias: str | None) -> tuple[str, ...]:
    """`_shed_credential_keys` for callers that must know the answer BEFORE recording.

    `record()` applies the migration itself, but the scan also has to decide whether to ANNOUNCE a
    re-identification. A key the migration is about to adopt is not a different server, and saying
    "its baseline does not carry over" about a baseline that does is a false alarm that would fire
    once for every OAuth server on upgrade. One function, consulted by both."""
    return tuple(_shed_credential_keys(store.get("servers") or {}, key, alias))


def _shed_credential_keys(servers: dict[str, Any], key: str, alias: str | None) -> list[str]:
    """Discriminated records this now-UNDISCRIMINATED entry could already be recorded under.

    `legacy_identity_keys` covers the direction identity has moved before: bare -> discriminated,
    when an entry gained a login. This is its mirror, and it opened on 2026-08-27 when the
    discriminator stopped hashing a token this machine attached for itself (see
    `credentials.IDENTITY_AS_DECLARED`). Every OAuth server keyed `mcp:<name>#<token-hash>` now
    keys `mcp:<name>`, and without this every one of those baselines is orphaned on upgrade — the
    silent reset ADR-0012 exists to prevent, caused once again by the fix for a different one.

    Store-aware because it has to be: the snapshot no longer carries the fingerprint it is shedding,
    so the old key is not derivable from it — only findable.

    AMBIGUITY IS REFUSED, not resolved by sort order. Several discriminated records naming this
    alias means one server was genuinely tracked under several accounts; adopting whichever comes
    first would hand this entry an approval granted to a different account. Returning nothing gives
    an honest first sighting instead, which asks a human rather than assuming one.
    """
    if not key.startswith("mcp:") or "#" in key or not alias:
        return []
    prefix = f"{key}#"
    found = [k for k, rec in servers.items()
             if k.startswith(prefix) and alias in ((rec or {}).get("aliases") or [])]
    return found if len(found) == 1 else []


def _may_adopt(record: dict[str, Any], old_key: str, alias: str | None) -> bool:
    """May this entry take over `old_key`'s record — or does that record belong to someone else?

    A `{transport}:{name}` key is scoped to ONE config name, so adopting it can only ever reclaim
    this entry's own history (B3). `mcp:<asserted>` is not: once the login is part of the identity,
    an entry WITHOUT credentials keeps that bare key as its live, current identity. A credentialled
    sibling asserting the same name would otherwise walk off with it — destroying a real baseline
    and inheriting an approval granted to a different account, which is both halves of the bug this
    identity change exists to close, reintroduced by its own migration.

    So a bare `mcp:` record is adoptable only when it names this entry as one of its aliases. A
    genuinely conflated pre-upgrade record does (every `--track` scan records `alias=sn.name`); a
    stranger's live record does not.
    """
    if old_key.split(":", 1)[-1] in SYNTHETIC_NAMES:
        # `http:cli-http` was the key of EVERY nameless ad-hoc target, so one record can hold
        # several servers' history (bureau's tools "removed", inference's "added", 2026-09-26).
        # Reclaim it only when this target is the one server it ever answered to.
        names = {adhoc_target(a) for a in (record.get("aliases") or []) if isinstance(a, str)}
        return bool(alias) and names == {alias}
    if not old_key.startswith("mcp:"):
        return True
    return bool(alias) and alias in (record.get("aliases") or [])


def should_record(snap: ServerSnapshot) -> bool:
    """Only a successful probe may become history.

    An errored snapshot carries an empty tool list. Recorded, it would read as "every tool was
    removed" and then become the baseline — so anyone able to make a server fail to probe could
    erase the record of what it used to look like."""
    return not snap.error


def key_for(snap: ServerSnapshot, target: str | None = None) -> str:
    """Stable identity for a server across config edits.

    Prefers what the server asserts about itself in `initialize` (`serverInfo.name`), so renaming an
    entry in `mcp.json` no longer starts a fresh baseline with no drift — previously a one-line
    evasion and an easy way to lose history by accident.

    Falls back to the old `transport:name` when a server declares nothing. Note the asserted name is
    server-controlled: changing it is itself a re-identification, which surfaces as a first sighting
    rather than as silence. That is a deliberate trade — see ADR-0012.

    THE LOGIN IS PART OF THE IDENTITY when the entry carries one (ADR-0012 addendum, 2026-08-10).
    The asserted name alone made the same server configured twice with different credentials — a
    work GitHub and a personal one — collapse onto one baseline, so approving the tools on one made
    the guard wave calls through on the other, a server the user never reviewed. Reproduced, then
    fixed here. The discriminator is appended ONLY when the entry has an `env`/`headers` login, so
    every credential-free server keys exactly as before and no existing baseline is disturbed.
    """
    asserted = (snap.server_info or {}).get("name")
    if isinstance(asserted, str) and asserted.strip():
        key = f"mcp:{asserted.strip()}"
        # A nameless server already keys by its CONFIG name (`transport:name`), which is distinct
        # per entry — the conflation is only possible under a shared asserted name.
        return f"{key}#{snap.credential_fingerprint}" if snap.credential_fingerprint else key
    if target and snap.name in SYNTHETIC_NAMES:
        # A NAMELESS AD-HOC TARGET is keyed by what was typed. Its label is a placeholder shared by
        # every `--http` (or `--stdio`) scan, so `transport:name` put every such server on ONE record
        # and the second reported the first's tools as drift. Every server on the 2026-07-28
        # revision is nameless: `server/discover` carries no serverInfo (probe._snapshot).
        return f"{snap.transport}:{adhoc_target(target)}"
    return legacy_key_for(snap)


def _latest_pin(entry: Any) -> str | None:
    hist = entry.get("history") if isinstance(entry, dict) else None
    last = hist[-1] if isinstance(hist, list) and hist else None
    pin = last.get("pin") if isinstance(last, dict) else None
    return pin if isinstance(pin, str) and pin else None


def _person_approved(entry: Any) -> bool:
    """An approval a PERSON gave (`approve`), not trust-on-first-use, not `approved()`'s fallback
    to the oldest sighting, and not a server held as appeared."""
    return (isinstance(entry, dict) and isinstance(entry.get("approved"), dict)
            and entry.get("approved_via") == "approve"
            and isinstance(entry.get("approved_at"), str) and bool(entry.get("approved_at"))
            and not entry.get(AWAITING_APPROVAL))


#: Holds kept on an entry OFF its pins. A record carrying any of them still refuses calls whatever
#: its pins say, so convergence never takes an alias off it.
_HOLD_KEYS = ("changed_since_approval", "tools_changed_since_approval",
              "skills_changed_since_approval", "record_failed", "awaiting_approval")


def _full_length(entry: dict[str, Any], key: str, lock: Any) -> "tuple[Any, Any] | None":
    """`(approved strong, latest strong)` as comparable tuples, or None when this entry cannot give
    full-length evidence for BOTH, or this machine may not trust its approval's (`strong_trust`).
    Pin-only evidence is never enough: equal 16-hex pins are the weakness 0.1.105 closed."""
    from . import surface_judge
    if strong_trust(entry, key, lock) != "trusted":
        return None
    approved_strong = surface_judge.valid_strong(entry.get("approved"))
    hist = entry.get("history")
    latest = hist[-1] if isinstance(hist, list) and hist else None
    latest_strong = surface_judge.strong_of(latest)
    if approved_strong is None or latest_strong is None:
        return None

    def core(st: dict[str, Any]) -> Any:
        return (st.get("pin"), st.get("names_digest"),
                tuple(sorted((st.get("items2") or {}).items())),
                tuple(sorted((st.get("schemas2") or {}).items())))
    return core(approved_strong), core(latest_strong)


def split_exists(servers: dict[str, Any], snap: ServerSnapshot, asserted: str) -> bool:
    """Does the store already keep this config entry apart from others asserting `asserted`?

    True when the entry's config-identity record (`legacy_key_for`) lists the entry and either
    carries SPLIT_OF_KEY naming `asserted`, or (a store written before the marker) the asserted
    record lists the entry too AND both records' latest sightings carry the same pin. The pin is
    what ties an unmarked config-identity record to the asserted name; without it a lone record
    from when the server was signed out (it asserted nothing) would capture every later signed-in
    sighting. A lone config-identity record with no asserted twin is not a split, so it still
    migrates onto the asserted key as before (B3, the signed-out re-sighting)."""
    name = snap.name
    if not isinstance(name, str) or name in SYNTHETIC_NAMES or not asserted.startswith("mcp:"):
        return False
    own = servers.get(legacy_key_for(snap))
    if not isinstance(own, dict) or name not in (own.get("aliases") or []):
        return False
    marked = own.get(SPLIT_OF_KEY)
    if isinstance(marked, str) and marked:
        return marked == asserted
    twin = servers.get(asserted)
    if not isinstance(twin, dict) or name not in (twin.get("aliases") or []):
        return False
    pin = _latest_pin(own)
    return pin is not None and pin == _latest_pin(twin)


def entry_key(store: dict[str, Any], snap: ServerSnapshot, alias: str | None = None,
              collided: "frozenset[str] | set[str]" = frozenset()) -> str:
    """THE key a sighting of this config entry is written under, for every writer (the scan's main
    pass, the sign-in pass, a failed record, wrap). A function of the entry and the store, never of
    which siblings answered or which writer wrote (spec-stable-entry-key, 14 Dec 2026).

    A named server keys `mcp:<name>` (C1) unless another configured entry asserts the same name
    (`collided`, C2/C3) or the store already keeps this entry apart (`split_exists`, C4); then its
    config identity. Nameless and ad-hoc servers are unchanged (C6)."""
    asserted = key_for(snap, target=alias)
    if not asserted.startswith("mcp:"):
        return asserted
    if asserted in collided or split_exists(store.get("servers") or {}, snap, asserted):
        return legacy_key_for(snap)
    return asserted


def stored_assertions(servers: dict[str, Any], name: str) -> set[str]:
    """The asserted keys config entry `name` is ALREADY kept apart from, by a split on file: its
    config-identity record carrying SPLIT_OF_KEY, or (before the marker) that record listing it
    beside an `mcp:` record that lists it too with the same latest pin (`split_exists`'s rule).
    Feeds `_collisions` for a configured sibling that did not answer this scan (C3).

    An `mcp:N` record that merely lists the sibling creates no split (review M2a, 14 Dec 2026):
    counting it split a shared record whenever one twin was quiet, and the migration then moved
    the approval away from the twin. A bare config-identity record ties `name` to nothing either:
    it may be a nameless server's (C6)."""
    if not isinstance(name, str) or name in SYNTHETIC_NAMES:
        return set()
    found: set[str] = set()
    for t in _TRANSPORTS:
        own = servers.get(f"{t}:{name}")
        if not isinstance(own, dict) or name not in (own.get("aliases") or []):
            continue
        marked = own.get(SPLIT_OF_KEY)
        if isinstance(marked, str) and marked:
            if marked.startswith("mcp:"):
                found.add(marked)
            continue
        pin = _latest_pin(own)
        if pin is None:
            continue
        for key, rec in servers.items():
            if (isinstance(key, str) and key.startswith("mcp:") and isinstance(rec, dict)
                    and name in (rec.get("aliases") or []) and _latest_pin(rec) == pin):
                found.add(key)
    return found


#: What `_take_person_approval` never copies: the record's own identity, sightings and holds.
_NOT_APPROVAL = frozenset({"aliases", "history", "split_of", "org_ref", "record_failed",
                           "awaiting_approval", "appeared_at", "changed_since_approval",
                           "tools_changed_since_approval", "skills_changed_since_approval"})


def _take_person_approval(store: dict[str, Any], key: str, source: str,
                          alias: str | None) -> bool:
    """A split record no person approved takes the approval of the record this entry was judged
    by (second review, 14 Dec 2026). INVARIANT: a hostile later surface is judged as a CHANGE
    against a person's approval, never as not-approved or a first sighting. Without this a split
    landing on an existing config-identity record held as appeared, or approved only on first
    sight, reported nothing and latched nothing, while `source`, approved by a person and listing
    the entry, had judged it until then.

    Copies only when `key` exists without a person approval and `source` has one and lists
    `alias`. The approval copied is one a person gave, of the surface they saw: nothing is
    approved that a person did not approve, and a trust-on-first-use baseline (possibly of the
    hostile surface) is replaced by the stricter one. The record's own sightings and holds stay;
    `source`'s latches come along when the record has none. A signature binds its key, so on a
    locked machine the copy does not verify and the call is held (fails closed)."""
    servers = store.get("servers") or {}
    dest, src = servers.get(key), servers.get(source)
    if (not isinstance(dest, dict) or _person_approved(dest) or not _person_approved(src)
            or not alias or alias not in (src.get("aliases") or [])):
        return False
    for f in [f for f in dest if f not in _NOT_APPROVAL]:
        dest.pop(f)
    dest.update({f: copy.deepcopy(v) for f, v in src.items() if f not in _NOT_APPROVAL})
    dest.pop(AWAITING_APPROVAL, None)
    dest.pop("appeared_at", None)
    for latch in (REVIEW_KEY, REVIEW_TOOLS_KEY):
        if latch not in dest and latch in src:
            dest[latch] = copy.deepcopy(src[latch])
    # MERGED, the source's first: its marks belong to the approval just taken. The record's own were
    # made against the approval it gave up, and one of them must not hide the source's.
    if isinstance(src.get(REVIEW_SKILLS_KEY), dict):
        own = dest.get(REVIEW_SKILLS_KEY) if isinstance(dest.get(REVIEW_SKILLS_KEY), dict) else {}
        dest[REVIEW_SKILLS_KEY] = {**own, **copy.deepcopy(src[REVIEW_SKILLS_KEY])}
    return True


def _converge_alias(store: dict[str, Any], keeper: str, alias: str | None) -> list[str]:
    """Take `alias` off every OTHER record once the keeper (where this entry's sightings now go)
    provably carries the same surface, so the guard resolves the alias to one record
    (spec-stable-entry-key C8, tightened after review, 14 Dec 2026).

    Removed from record R only when ALL hold:
      (a) the keeper K was approved by a person (`approve`, not trust-on-first-use);
      (b) R carries no hold kept off the pins (`_HOLD_KEYS`: the latch, the per-tool latch, a
          failed record, appeared);
      (c) R is approved, and the surface judge finds R's latest sighting identical to R's approval
          (S0, verified, every item ok), so R's own guard row gives no deny for any tool;
      (d) full-length evidence on both, trusted on this machine: R's approved and latest
          `strong` records equal K's approved and latest.
    Anything else leaves everything as it is: the alias stays on several records and the guard
    keeps refusing it as ambiguous (C9, fails closed). Never deletes a record, never moves or
    creates an approval: only the alias list changes. Returns the records the alias was taken
    off."""
    from . import surface_judge
    servers = store.get("servers") or {}
    k = servers.get(keeper)
    if (not alias or alias in SYNTHETIC_NAMES or _is_adhoc_target(alias)
            or not _person_approved(k)):
        return []
    lock = _machine_lock()
    k_evidence = _full_length(k, keeper, lock)
    if k_evidence is None:
        return []
    shed: list[str] = []
    for other, rec in servers.items():
        if other == keeper or not isinstance(rec, dict):
            continue
        aliases = rec.get("aliases")
        if not isinstance(aliases, list) or alias not in aliases:
            continue
        if any(rec.get(h) for h in _HOLD_KEYS) or not isinstance(rec.get("approved"), dict):
            continue
        hist = rec.get("history")
        latest = hist[-1] if isinstance(hist, list) and hist else None
        verdict = judgement(rec, other, latest, lock)
        # A schema change alone is never a hold (surface_judge, N1), so it is not checked here:
        # R's row would deny nothing for it, and (d) makes the keeper carry the same change.
        if (verdict is None or verdict.state != surface_judge.S0 or not verdict.verified
                or verdict.differs):
            continue
        if _full_length(rec, other, lock) != k_evidence:
            continue
        rec["aliases"] = [a for a in aliases if a != alias]
        shed.append(other)
    return shed


def legacy_key_for(snap: ServerSnapshot) -> str:
    """The pre-ADR-0012 identity. Kept so `record(..., migrate_from=...)` can adopt an existing
    baseline instead of orphaning it."""
    return f"{snap.transport}:{snap.name}"


#: Every transport a legacy `{transport}:{name}` key could have used.
_TRANSPORTS = ("stdio", "http", "sse")


def transport_variant_keys(snap: ServerSnapshot) -> tuple[str, ...]:
    """Every legacy `{transport}:{name}` key this server could already be recorded under (B3).

    A NAMELESS server (no `serverInfo.name`) is keyed by its transport, so switching stdio→http would
    silently orphan its baseline and start a fresh one — a config edit erasing history, the exact
    class of silent reset ADR-0012 exists to stop. Migrating from every transport variant lets the new
    key adopt the old baseline instead. Harmless for a NAMED server: its `mcp:name` key already exists
    (transport-independent), so `_migrate` no-ops rather than adopting anything."""
    return tuple(f"{t}:{snap.name}" for t in _TRANSPORTS)


def legacy_identity_keys(snap: ServerSnapshot) -> tuple[str, ...]:
    """Every key this server could ALREADY be recorded under, for `record(..., migrate_from=...)`.

    The transport variants (B3), plus — for an entry that now carries a credential discriminator —
    the un-discriminated `mcp:<asserted>` it was keyed under before that change. Without this the
    fix for credential conflation would orphan every existing approval on upgrade, which is the
    silent baseline reset ADR-0012 exists to prevent, caused by the fix for a different one.

    Where two entries shared a conflated record, the FIRST one re-scanned adopts it and the other
    gets an honest first sighting. Which one wins is scan order; both keep working, and only the
    loser re-approves.
    """
    keys = list(transport_variant_keys(snap))
    asserted = (snap.server_info or {}).get("name")
    if snap.credential_fingerprint and isinstance(asserted, str) and asserted.strip():
        keys.append(f"mcp:{asserted.strip()}")
    return tuple(keys)


def last(store: dict[str, Any], key: str) -> dict[str, Any] | None:
    hist = store.get("servers", {}).get(key, {}).get("history", [])
    return hist[-1] if hist else None


#: The entry key holding the first sighting since approval that differed from it (see `append`).
REVIEW_KEY = "changed_since_approval"
#: THE PER-TOOL LATCH (review I6, 2026-11-12): `{tool: {"at", "hash", "permission_changes"}}`, the
#: first sighting since approval at which THAT tool differed. REVIEW_KEY keeps one record whole (what
#: `decide` shows), so a second tool that changed and changed back after it was never held: history
#: [approved A, B (t1), A, D (t2), A] held t1 only (measured). Same lifetime: approval clears it.
REVIEW_TOOLS_KEY = "tools_changed_since_approval"
#: THE PER-SKILL LATCH (D34, 30 Dec 2026): `{skill uri: {"at", "name", "why", "files", "is"}}`, the
#: first sighting since approval at which THAT delivered skill was not the approved one. A skill that
#: changed and changed back was let through while a tool that did the same was held (measured side by
#: side). `is` is a digest of what was seen, so a screen can tell whether its diff shows it. Same
#: lifetime as the tool latch: approval clears it.
REVIEW_SKILLS_KEY = "skills_changed_since_approval"


def _judged_differs(base: Any, rec: Any, ref: "tuple[Any, str] | None") -> bool:
    """The one judge's answer to "is anything here not proven equal to the approval": a changed
    description the short hash cannot see, or a surface nothing vouches for (`unverified`). `ref`
    is `(entry, key)`, so a locked machine reads `strong` only under its signature."""
    try:
        if ref is not None and isinstance(ref[0], dict) and ref[0].get("approved") is base:
            j = judgement(ref[0], ref[1], rec)
        else:
            from . import drift as _drift
            j = _drift.surface_judgement(base, rec, trusted=_machine_lock()[0] == "open")
    except Exception:                                   # noqa: BLE001 - never block a write on this
        return False
    return bool(j is not None and j.differs)


def _surface_differs(base: Any, rec: Any, *, by_pin_across_rules: bool = False,
                     ref: "tuple[Any, str] | None" = None) -> bool:
    """True when `rec` differs from `base` on the surface a person is asked to review: the exact
    rule `pending` has always used (drift.compare, all axes). False when they cannot be compared.

    `by_pin_across_rules` is for THE LATCH only (holding a sighting until a person approves): there
    a false difference is permanent, so across two hashing rules the pin decides. The last-sighting
    rule keeps compare's answer unchanged, so `pending` and `scan` keep agreeing
    (tests/test_monitor_shares_full_records.py)."""
    if not (isinstance(base, dict) and isinstance(rec, dict)):
        return False
    from . import drift as _drift
    # TWO HASHING RULES, ONE PIN. A monitor sighting (`baseline.record_observed`) stores tool hashes
    # under the surface rule, a scan under the content rule; compared tool by tool, an unchanged
    # server read as every tool "changed" (measured 2026-10-08: same pin, 2/2 tools "changed"). The
    # pin is computed one way by both writers, so across rules it is the evidence.
    try:
        if by_pin_across_rules and _drift.tools_basis_of(base) != _drift.tools_basis_of(rec):
            pa, pb = base.get("pin"), rec.get("pin")
            return isinstance(pa, str) and isinstance(pb, str) and pa != pb
    except Exception:                                   # noqa: BLE001 — fall through to compare
        pass
    try:
        r = _drift.compare(base, rec)
    except Exception:                                   # noqa: BLE001 — never block a write on this
        return False
    # ONE JUDGE (spec 2026-12-12, N5): what `compare` reports, or what `surface_judge` cannot
    # prove equal. The second half is what queues and latches the swap the short hash misses.
    return _reviewable(r) or _judged_differs(base, rec, ref)


def _reviewable(r: Any) -> bool:
    """THE axes a person is asked to review, ONE rule for `pending` and `_surface_differs` (they
    were two copies of it). An ADVERTISED-EXTENSION change counts (files-extension item 1, FOUNDER
    "yes 1", 2026-11-12): the server gained or lost an ability no tool definition shows. It is
    compared only between two records that asked (drift.build_record), so writers cannot flap it."""
    return bool(r is not None and (r.added or r.removed or r.changed or r.schema_changed
                                   or r.annotation_changed
                                   or getattr(r, "extensions_changed", None) is not None
                                   # A DELIVERED-SKILL change counts too (skills slice D: the guard
                                   # blocks it, so the person must be able to review it). Compared
                                   # only between two records of the same skills basis
                                   # (drift._compare_skills), so writers cannot flap it. Release
                                   # 0.1.96 proof row 12c: a skill-only change never reached decide.
                                   or getattr(r, "skills_changed", None) is not None))


def _approval_anchor(entry: dict[str, Any], base: dict[str, Any]):
    """When the current approval was made: `approved_at`, else the approved record's measured_at
    (a first-sighting or monitor approval records no approved_at). None when neither parses."""
    from datetime import datetime
    for raw in (entry.get("approved_at"), base.get("measured_at")):
        if isinstance(raw, str):
            try:
                return datetime.fromisoformat(raw.replace("Z", "+00:00"))
            except ValueError:
                continue
    return None


def held_sighting(store: dict[str, Any], key: str) -> dict[str, Any] | None:
    """The FIRST sighting since the current approval that differed from it, or None: the latched
    record (`append`), else, for stores written before the latch existed, the first such sighting
    still in history, dated after `approved_at` (or the approved record's measured_at)."""
    entry = (store.get("servers") or {}).get(key) or {}
    base = entry.get("approved")
    if not isinstance(base, dict):
        return None
    held = entry.get(REVIEW_KEY)
    if isinstance(held, dict):
        return held
    anchor = _approval_anchor(entry, base)
    if anchor is None:
        return None
    from datetime import datetime
    for s in entry.get("history") or []:
        raw = s.get("measured_at") if isinstance(s, dict) else None
        try:
            at = datetime.fromisoformat(raw.replace("Z", "+00:00")) if isinstance(raw, str) else None
        except ValueError:
            at = None
        if at is not None and at > anchor and _surface_differs(base, s, by_pin_across_rules=True,
                                                               ref=(entry, key)):
            return s
    return None


def sighting_to_review(store: dict[str, Any], key: str) -> dict[str, Any] | None:
    """The sighting a person must review for this server, or None. ONE rule for pending, decide and
    the panel: the LAST sighting when it differs from the approval (what `approve` would accept, so
    the diff shown is the diff approved); else the held sighting (`held_sighting`), so a change that
    reverted stays open until a person approves. A server that never changed has nothing."""
    base = approved(store, key)
    if not isinstance(base, dict):
        return None
    latest = last(store, key)
    if _surface_differs(base, latest, ref=((store.get("servers") or {}).get(key), key)):
        return latest
    return held_sighting(store, key)


def reverted_tools(store: dict[str, Any], key: str) -> dict[str, dict[str, Any]]:
    """`{tool: {"at", "hash", "permission_changes"}}` for THE LATCH: tools whose description changed
    or whose permissions grew at the held sighting (`held_sighting`) and are back to the approved
    form at the last sighting. Per tool, so a tool that never changed stays allowed. Empty unless the
    approved and last records were minted by the content rule (the stand-down `seen` obeys: across
    rules a per-tool hash comparison is meaningless); the held record counts only under that rule,
    and the per-tool latch (REVIEW_TOOLS_KEY) adds every LATER tool's first change (review I6). ONE
    rule: the guard projection and the panel both read it."""
    from . import drift
    entry = (store.get("servers") or {}).get(key) or {}
    rec, held = entry.get("approved"), held_sighting(store, key)
    hist = entry.get("history") or []
    latest = hist[-1] if hist else None
    if not all(isinstance(x, dict) and isinstance(x.get("tools"), dict) for x in (rec, held, latest)):
        return {}
    if held is latest or not all(drift.tools_comparable(x) for x in (rec, latest)):
        return {}
    # The held record speaks only when the approval's rule minted it. The per-tool latch is written
    # under that rule only (`_latch_tools`), so it still speaks when the held record cannot: a first
    # sighting from another rule must not hide a later poisoned window (review I6).
    held_ok = drift.tools_comparable(held)
    from . import surface_judge
    # THE ONE JUDGE (case 20). "Changed then": the short hash says so, or the judge does (a swap
    # the short hash misses; a surface nothing vouched for). "Back now": the short hash agrees
    # and the judge does not call the tool changed.
    j_held = judgement(entry, key, held) if held_ok else None
    j_now = judgement(entry, key, latest)
    strong = surface_judge.valid_strong(rec) if strong_trust(entry, key) == "trusted" else None
    approved2 = surface_judge.tool_digests(strong["items2"]) if strong else {}
    beyond = (surface_judge.CHANGED, surface_judge.UNVERIFIED)
    held_growth = _permission_growth(rec, held) if held_ok else {}
    grown_now = _permission_growth(rec, latest)
    at = held.get("measured_at") if isinstance(held.get("measured_at"), str) else None
    # Every tool's FIRST change since approval: the held record's, then the per-tool latch's for a
    # tool the held record did not change (review I6). Each keeps the date it changed.
    first: dict[str, dict[str, Any]] = {}
    judged_then: set[str] = set()
    latched = entry.get(REVIEW_TOOLS_KEY)
    for tool, seen in (latched.items() if isinstance(latched, dict) else ()):
        if isinstance(seen, dict):
            first[tool] = {"at": seen.get("at") if isinstance(seen.get("at"), str) else None,
                           "hash": seen.get("hash"),
                           "permission_changes": list(seen.get("permission_changes") or [])}
            # Beyond the short hash: with full-length values on both sides they decide; a tool
            # latched as unverified with nothing to compare counts as changed.
            h2 = seen.get("hash2")
            if isinstance(h2, str) and approved2.get(tool):
                if h2 != approved2[tool]:
                    judged_then.add(tool)
            elif seen.get("unverified") or isinstance(h2, str):
                judged_then.add(tool)
    out: dict[str, dict[str, Any]] = {}
    for tool, approved_hash in rec["tools"].items():
        then_held = held["tools"].get(tool) if held_ok else None
        held_judged = (j_held is not None and isinstance(then_held, str)
                       and j_held.of_tool(tool) in beyond)
        if (isinstance(then_held, str) and then_held != approved_hash) or held_growth.get(tool) \
                or held_judged:
            then = {"at": at, "hash": then_held, "permission_changes": held_growth.get(tool) or []}
        else:
            then = first.get(tool)
            held_judged = tool in judged_then
        if then is None:
            continue
        now = latest["tools"].get(tool)
        judged_now = j_now.of_tool(tool) if j_now is not None else None
        short_then = isinstance(then["hash"], str) and then["hash"] != approved_hash
        # What the short hash saw change is back when the short hash agrees again (as before,
        # unless the judge now calls it changed). What only the judge saw is back only when the
        # judge calls it ok: until then it is still changed or unproven, not reverted.
        content_back = now == approved_hash and (
            (short_then and judged_now != surface_judge.CHANGED)
            or (held_judged and judged_now == surface_judge.OK))
        growth_back = bool(then["permission_changes"]) and not grown_now.get(tool)
        if content_back or growth_back:
            out[tool] = then
    return out


def unshown_changes(store: dict[str, Any], key: str) -> list[dict[str, Any]]:
    """The changes since approval that the review diff does NOT show: `[{"at", "tools", "record"}]`,
    one per sighting, oldest first (review I6 follow-up, 2026-11-12).

    The review screens diff the approval against ONE sighting (`sighting_to_review`), but the latch
    holds every tool's first change (the held record, and REVIEW_TOOLS_KEY). Trusting the change
    adopts the shown sighting and answers all of them, so each one the diff leaves out is named where
    the person decides: [A, B (t1), A, D (t2), A] shows B and must name D; [A, B, A, D] shows D and
    must name B. `record` is that sighting while the history (or the latch) still holds it, so its
    own diff can be shown; None once trimmed, when only the tool and the day survive."""
    from . import drift
    entry = (store.get("servers") or {}).get(key) or {}
    base, shown = approved(store, key), sighting_to_review(store, key)
    if not all(isinstance(x, dict) and isinstance(x.get("tools"), dict) and drift.tools_comparable(x)
               for x in (base, shown)):
        return []
    held = held_sighting(store, key)
    # Every tool's FIRST change since approval: the per-tool latch, then (stores written before it)
    # the held record's own changed tools.
    firsts: dict[str, dict[str, Any]] = {}
    latched = entry.get(REVIEW_TOOLS_KEY)
    for tool, seen in (latched.items() if isinstance(latched, dict) else ()):
        if isinstance(seen, dict) and tool in base["tools"]:
            firsts[tool] = {"at": seen.get("at"), "hash": seen.get("hash"),
                            "grew": bool(seen.get("permission_changes"))}
    if (isinstance(held, dict) and isinstance(held.get("tools"), dict)
            and drift.tools_comparable(held)):
        held_growth = _permission_growth(base, held)
        for tool, approved_hash in base["tools"].items():
            then = held["tools"].get(tool)
            if tool not in firsts and ((isinstance(then, str) and then != approved_hash)
                                       or held_growth.get(tool)):
                firsts[tool] = {"at": held.get("measured_at"), "hash": then,
                                "grew": bool(held_growth.get(tool))}
    shown_growth = _permission_growth(base, shown)
    by_day: dict[Any, list[str]] = {}
    for tool, first in firsts.items():
        approved_hash = base["tools"].get(tool)
        content = isinstance(first["hash"], str) and first["hash"] != approved_hash
        if content and shown["tools"].get(tool) == first["hash"]:
            continue                       # the same text is the one on screen
        if not content and (not first["grew"] or shown_growth.get(tool)):
            continue                       # nothing to name, or the growth is on screen
        by_day.setdefault(first["at"], []).append(tool)
    # A delivered skill's first change, when the diff on screen shows another state of it (I13).
    skills = entry.get(REVIEW_SKILLS_KEY)
    for uri, seen in (skills.items() if isinstance(skills, dict) else ()):
        if (isinstance(seen, dict) and seen.get("is") != _skill_state(shown, uri)
                and not _skill_answered(base, seen)):
            by_day.setdefault(seen.get("at"), []).append(f"skill {uri}")
    kept = [r for r in [held, *(entry.get("history") or [])] if isinstance(r, dict)]
    out = []
    for at, tools in sorted(by_day.items(), key=lambda kv: str(kv[0] or "")):
        record = next((r for r in kept if at is not None and r.get("measured_at") == at), None)
        out.append({"at": at, "tools": sorted(tools), "record": record})
    return out


#: THE ORIGINAL BASELINE (2026-10-08): the first record this server was trusted at, kept beside
#: `approved` and never moved, so a person can see what the server has become since, not only the
#: last step (a widening in small steps never shows a total otherwise). For the person only: the
#: guard enforces `approved`.
ORIGINAL_KEY = "original_approved"


def keep_original(entry: dict[str, Any], new: dict[str, Any], via: str) -> None:
    """Record the original baseline, once, just before `approved` is first set or moved. A store
    written before this existed keeps the approval being replaced, labelled "earliest-known" so no
    surface calls it the first. Every path that sets `approved` calls this."""
    if isinstance(entry.get(ORIGINAL_KEY), dict):
        return
    prior = entry.get("approved")
    if isinstance(prior, dict):
        entry[ORIGINAL_KEY] = prior
        entry["original_via"] = "earliest-known"
        entry["original_approved_at"] = entry.get("approved_at") or prior.get("measured_at")
    elif isinstance(new, dict):
        entry[ORIGINAL_KEY] = new
        entry["original_via"] = via
        entry["original_approved_at"] = (_now_iso() if via != "first-sighting"
                                         else new.get("measured_at") or _now_iso())


def _same_record(a: Any, b: Any) -> bool:
    return (isinstance(a, dict) and isinstance(b, dict) and a.get("pin") == b.get("pin")
            and a.get("measured_at") == b.get("measured_at"))


def since_original(entry: dict[str, Any], latest: Any) -> dict[str, Any] | None:
    """The change from the original baseline to `latest`, labelled with how the original was
    recorded; None when the original IS the current approval (the one diff already says it)."""
    orig = entry.get(ORIGINAL_KEY)
    if not isinstance(orig, dict) or _same_record(orig, entry.get("approved")):
        return None
    change = approval_change(orig, latest)
    change["original_via"] = entry.get("original_via")
    change["original_at"] = entry.get("original_approved_at")
    return change


def original_words(change: Any) -> str | None:
    """"since first seen 2026-10-01: +1 tool (forward_note), …", or None."""
    if not isinstance(change, dict):
        return None
    when = str(change.get("original_at") or "")[:10]
    label = {"first-sighting": "since first seen", "approve": "since first approval",
             "earliest-known": "since the earliest approval on record"}.get(
                 str(change.get("original_via")), "since the earliest approval on record")
    inner = {k: v for k, v in change.items() if k not in ("original_via", "original_at")}
    what = change_words(inner) or "no change"
    return f"{label}{(' ' + when) if when else ''}: {what}"


def clear_review(entry: dict[str, Any]) -> None:
    """A person approved: the held sighting is answered. Every approval path calls this."""
    entry.pop(REVIEW_KEY, None)
    entry.pop(REVIEW_TOOLS_KEY, None)
    entry.pop(REVIEW_SKILLS_KEY, None)


def append(store: dict[str, Any], key: str, record: dict[str, Any], keep: int = 50) -> None:
    entry = server_entry(store, key)
    hist = entry.setdefault("history", [])
    hist.append(record)
    del hist[:-keep]  # bounded — keep the last `keep` sightings
    # THE LATCH (2026-10-08). The FIRST sighting since approval that differs from it is kept on the
    # entry, outside the trimmed history, until a person approves again. Without it a server could
    # serve a poisoned tool for one window and revert before the next scan: every reader compared
    # the approval with the LAST sighting only, so [approved A, hostile B, A again] left nothing
    # open (measured). Kept here, at the one append every writer goes through, so a monitor sighting
    # and a scan sighting latch alike; and kept whole, so the hold outlives 50 later sightings.
    base = entry.get("approved")
    if (isinstance(base, dict) and not isinstance(entry.get(REVIEW_KEY), dict)
            and not entry.get(AWAITING_APPROVAL)
            and _surface_differs(base, record, by_pin_across_rules=True, ref=(entry, key))):
        entry[REVIEW_KEY] = record
    if isinstance(base, dict) and not entry.get(AWAITING_APPROVAL):
        _latch_tools(entry, base, record, key)
        _latch_skills(entry, base, record)
        _gain_strong(entry, key, record)


def _gain_strong(entry: dict[str, Any], key: str, record: dict[str, Any]) -> None:
    """Spec section 4 (b): on an UNLOCKED machine, at a sighting the judge places in S1 (the pin,
    the names and every short hash agree with the approval), the approval gains `strong` from
    that sighting, silently. Never on a locked or organisation-managed machine (they gain it at an
    `approve` only), never in any other state, never over an existing valid block.

    THE SAFE READING OF N2 (a stated deviation): the pin covers tools only, so for a prompt or a
    resource S1 is the short hash alone. A baseline that lists either gains nothing here unless
    the sighting IS the baseline (a first sighting adopted as it stands); it stays S1, re-proved
    at every sighting, until an `approve`."""
    from . import surface_judge
    base = entry.get("approved")
    if not isinstance(base, dict) or surface_judge.valid_strong(base) is not None:
        return
    strong = surface_judge.strong_of(record)
    if strong is None or _machine_lock()[0] != "open" or org_managed():
        return
    same_sighting = base is record
    if not same_sighting and any(not k.startswith("tool.") for k in strong["items2"]):
        return
    j = judgement(entry, key, record, ("open", None))
    # S1; or the sighting IS the baseline (a first sighting adopted as it stands), which a list
    # with the pin's separator in its text reaches as SAME_SIGHTING, never S1.
    at_s1 = j is not None and (j.state == surface_judge.S1 or (
        same_sighting and j.state == surface_judge.SAME_SIGHTING))
    if not at_s1:
        return
    gained = {**base, "strong": strong}
    if surface_judge.valid_strong(gained) is not None:      # bound to THIS baseline's pin and names
        entry["approved"] = gained


def _latch_tools(entry: dict[str, Any], base: dict[str, Any], record: dict[str, Any],
                 key: str | None = None) -> None:
    """THE PER-TOOL LATCH (REVIEW_TOOLS_KEY): note each approved tool's first sighting that differs
    from the approval, in content or in permissions. Only within one content rule, as
    `reverted_tools` compares: across rules a per-tool hash comparison is meaningless."""
    from . import drift
    if not (isinstance(base.get("tools"), dict) and isinstance(record.get("tools"), dict)
            and drift.tools_comparable(base) and drift.tools_comparable(record)):
        return
    latched = entry.get(REVIEW_TOOLS_KEY)
    latched = dict(latched) if isinstance(latched, dict) else {}
    grown = _permission_growth(base, record)
    at = record.get("measured_at") if isinstance(record.get("measured_at"), str) else None
    # THE ONE JUDGE (case 20): a description the short hash calls equal may be changed (S0) or
    # unproven (S3). Both are latched; `hash2` and `unverified` are kept only for those, so a
    # latch the short hash explains is stored exactly as before.
    from . import surface_judge
    j = judgement(entry, key, record) if key is not None else None
    now2 = surface_judge.tool_digests(surface_judge.sighting_digests(record) or {})
    for tool, approved_hash in base["tools"].items():
        now = record["tools"].get(tool)
        changed = isinstance(now, str) and now != approved_hash
        judged = j.of_tool(tool) if j is not None else None
        beyond = not changed and isinstance(now, str) and judged in (surface_judge.CHANGED,
                                                                     surface_judge.UNVERIFIED)
        if tool not in latched and (changed or grown.get(tool) or beyond):
            latched[tool] = {"at": at, "hash": now, "permission_changes": grown.get(tool) or []}
            if beyond:
                if now2.get(tool):
                    latched[tool]["hash2"] = now2[tool]
                if judged == surface_judge.UNVERIFIED:
                    latched[tool]["unverified"] = True
    if latched:
        entry[REVIEW_TOOLS_KEY] = latched


def _skill_state(record: Any, uri: str) -> str:
    """A digest of one delivered skill as `record` holds it; the digest of "absent" when it does not."""
    skills = record.get("skills") if isinstance(record, dict) else None
    seen = skills.get(uri) if isinstance(skills, dict) else None
    return hashlib.sha256(json.dumps(seen, sort_keys=True, default=str).encode()).hexdigest()[:16]


#: Marks kept for skills the approval does NOT hold. The hook refuses such a skill by its absence, so
#: a mark adds only the day; without a cap a server listing new names at every sighting grew the store
#: without end (measured: 30,000 marks). Marks for APPROVED skills are bounded by the approval.
MAX_UNAPPROVED_SKILL_MARKS = 200


def keep_skill_marks(entry: dict[str, Any], marks: Any, was: Any, held: Any = None) -> None:
    """After an approval that showed NO skill (the monitor's: it holds tools only and carries the old
    skills forward), put back the marks the replaced approval `was` had not answered, bound to the new
    record. Otherwise approving a tool change released a skill change nobody was shown. The server
    also stays on the review list, by the first sighting that shows such a skill (`held`, the cleared
    held sighting, or one in the history), with the tools just approved in place of its own."""
    from . import drift
    base = entry.get("approved")
    if not (isinstance(marks, dict) and isinstance(was, dict) and isinstance(base, dict)):
        return
    live = {u: {**s, "base": _approval_id(base)} for u, s in marks.items()
            if isinstance(s, dict) and not _skill_answered(was, s)}
    if not live:
        return
    entry[REVIEW_SKILLS_KEY] = live
    for seen in (held, *(entry.get("history") or [])):
        if isinstance(seen, dict) and live.keys() & drift.skills_held(base, seen).keys():
            entry[REVIEW_KEY] = {**copy.deepcopy(base), "measured_at": seen.get("measured_at"),
                                 "skills": copy.deepcopy(seen.get("skills"))}
            return


def _latch_skills(entry: dict[str, Any], base: dict[str, Any], record: dict[str, Any]) -> None:
    """THE PER-SKILL LATCH (REVIEW_SKILLS_KEY): note each delivered skill's first sighting that is
    not the approved one, by the rule the guard and the report use (`drift.skills_held`). A sighting
    that did not ask about skills, or asked under another rule, notes nothing; nor does one that is
    only unconfirmed because an older mcpgawk wrote it, which is not a change. Marks the current
    approval answered go first, so a later change is marked afresh."""
    from . import drift
    old = entry.get(REVIEW_SKILLS_KEY)
    latched = {u: s for u, s in (old.items() if isinstance(old, dict) else ())
               if isinstance(s, dict) and not _skill_answered(base, s)}
    at = record.get("measured_at") if isinstance(record.get("measured_at"), str) else None
    was = base.get("skills") if isinstance(base.get("skills"), dict) else {}
    spare = MAX_UNAPPROVED_SKILL_MARKS - sum(u not in was for u in latched)
    for uri, seen in drift.skills_held(base, record).items():
        if uri in latched or not [w for w in seen["why"] if w != drift.SKILL_NOT_CONFIRMED]:
            continue
        if uri not in was:
            if spare <= 0:
                continue
            spare -= 1
            seen = {**seen, "files": [uri]}         # its other files are found by its path
        latched[uri] = {"at": at, **seen, "is": _skill_state(record, uri), "base": _approval_id(base)}
    if latched:
        entry[REVIEW_SKILLS_KEY] = latched
    else:
        entry.pop(REVIEW_SKILLS_KEY, None)


def _approval_id(base: dict[str, Any]) -> str:
    """Which approved record this is: the sighting's day and its skills. Not the whole record, which
    gains `strong` in place (`_gain_strong`) with nobody approving anything."""
    return hashlib.sha256(json.dumps([base.get("measured_at"), base.get("skills")], sort_keys=True,
                                     default=str).encode()).hexdigest()[:16]


def _skill_answered(base: dict[str, Any], seen: dict[str, Any]) -> bool:
    """Did the current approval answer this mark? Yes when ANOTHER record is approved now than when
    it was made. No date is compared: `approve --fleet` can stamp an unchanged baseline "as it stands"
    without showing the change, and a clock that once ran ahead dates a baseline after every later
    sighting; both switched the hold off (review, 30 Dec 2026). An mcpgawk from before the mark
    existed approves without clearing it; this is what ends the hold then."""
    return isinstance(seen.get("base"), str) and seen["base"] != _approval_id(base)


def skills_still_held(entry: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Delivered skills that differed from the approval at an earlier sighting and that the LAST
    sighting does not name: changed back, gone again, or not asked about. In the shape of
    `drift.skills_held`, so the projection carries both in one key and a hook installed before the
    latch existed holds them too."""
    from . import drift
    base, hist, latched = entry.get("approved"), entry.get("history") or [], entry.get(REVIEW_SKILLS_KEY)
    if not (isinstance(base, dict) and isinstance(latched, dict)):
        return {}
    latest = hist[-1] if hist and isinstance(hist[-1], dict) else {}
    now = drift.skills_held(base, latest)
    was = base.get("skills") if isinstance(base.get("skills"), dict) else {}
    listed = latest.get("skills")
    out: dict[str, dict[str, Any]] = {}
    for uri, seen in latched.items():
        if uri in now or not isinstance(seen, dict) or _skill_answered(base, seen):
            continue
        day = str(seen.get("at") or "")[:10]
        on = f" on {day}" if day else ""
        what = "; ".join(str(w) for w in (seen.get("why") or [])[:3]) or "it differed"
        if uri in was and isinstance(listed, dict) and uri in listed:
            why = f"it changed{on} and changed back ({what})"
        elif uri in was:
            why = f"it changed{on} ({what})"
        else:
            why = f"it was first seen{on} and was not part of what was approved"
        out[uri] = {"name": str(seen.get("name") or ""), "why": [why],
                    "files": [str(f) for f in seen.get("files") or [uri]]}
    return out


# ------------------------------------------------------------------------------------------- #
# THE FLEET BASELINE. Trust-on-first-use answers "what did this server look like when I first saw
# it" — it cannot answer "should this server be here at all". A remote entry planted in an agent
# config was scanned, labelled CLEAN and given a baseline on its first run (0.1.68, 2026-10-04).
# `approve --fleet` records which entries a person accepted; anything discovered afterwards that
# is not in that list is APPEARED, and its first sighting is kept without becoming a baseline.
# ------------------------------------------------------------------------------------------- #

#: Top-level key in history.json holding the approved fleet.
FLEET_KEY = "fleet"
#: Marker on a server entry whose sighting is kept but must not become its baseline.
AWAITING_APPROVAL = "awaiting_approval"
#: Top-level key holding guard settings the hook reads through the projection.
GUARD_KEY = "guard"


def _fleet_token(tok: str) -> str:
    """One launch token as stored: credential shapes masked, identity kept. A `name@version`
    package spec is left alone — `redact()` reads it as an address and would mask the package."""
    from .redact import redact
    if "://" in tok:
        return adhoc_target(tok)
    if _PACKAGE_SPEC.match(tok):
        return tok
    return redact(tok) or tok


#: `name@version` / `@scope/name@version` — the only `@` shape left unmasked. A bare "contains @"
#: test let `--token=abc@123` through verbatim.
_PACKAGE_SPEC = re.compile(r"^@?[\w.-]+(/[\w.-]+)?@[\w.^~<>=*-]+$")


def fleet_targets(discovered: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """`{"<client>/<config name>": {"kind", "command"|"url", "sha256"}}` for a discovery map.

    The stored command/url is MASKED (history.json is a file people open); the comparison runs on
    `sha256` of the raw launch target, so masking can never make two different targets look the
    same. `env` and `headers` are never stored."""
    out: dict[str, dict[str, Any]] = {}
    for disp, e in (discovered or {}).items():
        if not isinstance(e, dict):
            continue
        if e.get("command"):
            args = e.get("args") or []
            raw = [str(e["command"]), *(str(a) for a in (args if isinstance(args, list)
                                                          else [args]))]
            target: dict[str, Any] = {"kind": "stdio",
                                      "command": [_fleet_token(t) for t in raw]}
        elif e.get("url"):
            raw = [str(e["url"])]
            target = {"kind": "http", "url": adhoc_target(str(e["url"]))}
        else:
            continue
        target["sha256"] = hashlib.sha256(json.dumps(raw).encode("utf-8")).hexdigest()
        names = e.get("_names")
        keys = ([f"{c}/{n}" for c, n in names.items()] if isinstance(names, dict) and names
                else [f"config/{disp}"])
        for k in keys:
            out[k] = dict(target)
    return out


def fleet_baseline(store: dict[str, Any]) -> dict[str, Any] | None:
    """The approved fleet, or None when `approve --fleet` has never run on this machine."""
    fleet = store.get(FLEET_KEY)
    if isinstance(fleet, dict) and isinstance(fleet.get("entries"), dict):
        return fleet
    return None


def fleet_appeared(fleet: dict[str, Any] | None,
                   discovered: dict[str, Any]) -> dict[str, list[tuple[str, dict[str, Any]]]]:
    """`{display name: [(client/name, target), …]}` for every discovered entry that is not in the
    approved fleet — new, or the same name now pointing at a different command or URL. Empty when
    there is no fleet baseline: nothing was approved, so nothing can have appeared after it."""
    if fleet is None:
        return {}
    approved_entries = fleet.get("entries") or {}
    out: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    for disp, e in (discovered or {}).items():
        for k, t in fleet_targets({disp: e}).items():
            prior = approved_entries.get(k)
            if not isinstance(prior, dict) or prior.get("sha256") != t["sha256"]:
                out.setdefault(disp, []).append((k, t))
    return out


def held(store: dict[str, Any]) -> list[str]:
    """Keys whose sighting is kept but was never approved — servers that appeared after the fleet
    approval and are waiting on a person."""
    return sorted(k for k, e in (store.get("servers") or {}).items()
                  if isinstance(e, dict) and e.get(AWAITING_APPROVAL) and "approved" not in e)


def unapproved(store: dict[str, Any]) -> list[str]:
    """Keys the guard HOLDS on a personal machine for want of a person's approval (W1 class G): a
    sighting kept and never approved (`held`), or a baseline no person stands behind — its first
    sighting, an unknown origin, or approved without a person present (FOUNDER 2026-10-09, "an
    unknown origin is not an approval"). What the first run's approve-all question counts, and what
    `approve --fleet` clears."""
    servers = store.get("servers") or {}
    return sorted(k for k, e in servers.items()
                  if isinstance(e, dict)
                  and ((e.get(AWAITING_APPROVAL) and "approved" not in e)
                       or (isinstance(e.get("approved"), dict)
                           and baseline_origin(store, k) not in VOUCHED_ORIGINS)))


def held_display_name(store: dict[str, Any], key: str, discovered: dict[str, Any]) -> str:
    """The name a held store key is shown under — the panel's `classified_servers` rule exactly:
    the discovered config name that is one of its aliases, else its first alias, else the key."""
    entry = (store.get("servers") or {}).get(key) or {}
    aliases = [str(a) for a in (entry.get("aliases") or []) if a]
    return next((a for a in aliases if a in (discovered or {})), None) or \
        (aliases[0] if aliases else key)


def appeared_now(store: dict[str, Any], discovered: dict[str, Any]
                 ) -> tuple[dict[str, list[tuple[str, dict[str, Any]]]], str | None]:
    """ONE answer to "which servers appeared after the fleet approval?" for the CLI, `status` and
    the panel — `({display name: [(client/name or store key, target)]}, approval date)`.

    Two populations, because either alone misses one. `fleet_appeared` judges discovery as WRITTEN
    against the approved fleet; `held` is every store entry whose sighting was kept without ever
    being approved — including one whose config entry has since gone, which discovery alone can
    no longer see. Three surfaces each answering this their own way is how one HOME read "1
    appeared", "2 at an approved baseline" and "At baseline 0" at once (walk, 2026-10-05).

    Returns ({}, None) when no fleet was ever approved and nothing is held. Pure: it RAISES on bad
    input, and every caller turns that into a stated "the fleet check could not run", never into
    an empty answer."""
    fleet = fleet_baseline(store)
    held_keys = held(store)
    if fleet is None and not held_keys:
        return {}, None
    since = (str((fleet or {}).get("approved_at") or "")[:10] or "an earlier date")
    appeared = fleet_appeared(fleet, discovered)
    for key in held_keys:
        name = held_display_name(store, key, discovered)
        if name in appeared:
            continue
        if name in (discovered or {}):
            appeared[name] = list(fleet_targets({name: discovered[name]}).items()) or \
                [(key, {"kind": "held"})]
        else:
            appeared[name] = [(key, {"kind": "held"})]
    return appeared, since


def admit_to_fleet(store: dict[str, Any], key: str,
                   discovered: dict[str, Any] | None = None) -> list[str]:
    """Add the config entries that name `key` to the approved fleet. Returns the entries written.

    Called INSIDE every gated writer of `approved`, under its lock, in its write. Approving one
    server used to write its baseline and not its fleet entry, so the scan after `mcpgawk approve
    mcp-sync` — the exact step every surface told the operator to take — printed "APPEARED (1)" and
    "Protected: 2 server(s)" on the same run (live drive, 2026-10-05). Only this server's entries
    are written (its aliases that a config names today, keyed client/name as `fleet_targets` keys
    them), each stamped with its own `admitted_at`; the fleet's `approved_at` is not touched,
    because nobody re-approved the fleet.

    No fleet record: nothing to do — this never invents one. Discovery unreadable: said on stderr
    and nothing written, so the server stays NAMED as appeared; that is the safe direction."""
    fleet = fleet_baseline(store)
    if fleet is None:
        return []
    if discovered is None:
        try:
            from .discover import discover_report
            discovered, _sources = discover_report()
        except Exception as exc:                   # noqa: BLE001 - say it, never go quiet
            print(f"mcpgawk: approved {key}, but its fleet entry was NOT written — the agent "
                  f"configs could not be read ({type(exc).__name__}: {exc}). It will still be "
                  f"named as appeared; run `mcpgawk approve --fleet` once they can be read.",
                  file=sys.stderr)
            return []
    entry = (store.get("servers") or {}).get(key) or {}
    names = [str(a) for a in (entry.get("aliases") or []) if a and str(a) in (discovered or {})]
    written: list[str] = []
    now = _now_iso()
    for name in names:
        for fk, target in fleet_targets({name: discovered[name]}).items():
            fleet["entries"][fk] = {**target, "admitted_at": now}
            written.append(fk)
    return written


def config_names(discovered: dict[str, Any]) -> set[str]:
    """Every server name an agent config on this machine uses (`fleet_targets`' naming)."""
    out: set[str] = set()
    for disp, e in (discovered or {}).items():
        names = e.get("_names") if isinstance(e, dict) else None
        if isinstance(names, dict) and names:
            out.update(str(n) for n in names.values())
        else:
            out.add(str(disp))
    return out


def in_config(store: dict[str, Any], key: str, configured: set[str]) -> bool:
    """Whether a store record answers to a name an agent config uses (one of its aliases)."""
    entry = (store.get("servers") or {}).get(key) or {}
    return any(str(a) in configured for a in (entry.get("aliases") or []))


def outside_config(store: dict[str, Any], discovered: dict[str, Any]) -> list[str]:
    """Unapproved keys (`unapproved`) that no agent config names: seen by a scan (an ad-hoc one, which
    an agent can run) but not configured. `approve --fleet` and the first run's approve-all leave
    them alone; the person approves each by name."""
    configured = config_names(discovered)
    return [k for k in unapproved(store) if not in_config(store, k, configured)]


def fleet_adoptions(store: dict[str, Any], discovered: dict[str, Any], *,
                    signed: bool) -> tuple[list[str], list[str]]:
    """WHICH servers `approve_fleet` moves, decided before anything is written: (keys whose last
    sighting becomes the baseline, keys whose baseline is stamped as the person's as it stands).
    One selection for the write and for what `approve --fleet` shows before it signs (5 Dec 2026:
    an approval must say what it is about to approve). `signed` is a locked machine: nothing is
    stamped in bulk there (see `approve_fleet`). Reads only; `store` is not changed."""
    configured = config_names(discovered)
    adopt = [k for k in held(store)
             if in_config(store, k, configured) and last(store, k) is not None]
    stamp = [] if signed else [
        k for k, e in sorted((store.get("servers") or {}).items())
        if k not in adopt and isinstance(e, dict) and in_config(store, k, configured)
        and isinstance(e.get("approved"), dict)
        and baseline_origin(store, k) not in VOUCHED_ORIGINS]
    return adopt, stamp


def fleet_covered(store: dict[str, Any], discovered: dict[str, Any], taken: "list[str]", *,
                  signed: bool) -> list[str]:
    """Servers the fleet RECORD in `store` approves by covering them, with nothing written to
    their own entry: a configured first-sighting baseline reads as approved by the fleet from the
    moment the record is dated after it (`fleet_covers`). Not on a locked machine, where only a
    signature vouches. `taken` are the keys already adopted or stamped. An approval of several
    names and binds these too (audit, 6 Dec 2026: `approve --fleet` said nothing about them)."""
    if signed:
        return []
    configured, skip = config_names(discovered), set(taken)
    return [k for k, e in sorted((store.get("servers") or {}).items())
            if k not in skip and isinstance(e, dict) and in_config(store, k, configured)
            and isinstance(e.get("approved"), dict)
            and _baseline_origin_unsigned_blind(store, k) == "fleet"]


def fleet_shown(store: dict[str, Any], discovered: dict[str, Any], *,
                signed: bool) -> "tuple[list[str], list[str], dict[str, str]]":
    """For showing before `approve_fleet` runs: (keys whose last sighting it adopts, keys it
    approves at their baseline as it stands, `fleet_marks` of both to pass back as `expect`)."""
    as_if = _as_if_fleet(store, discovered)
    adopt, stamp = fleet_adoptions(as_if, discovered, signed=signed)
    as_stands = sorted(stamp + fleet_covered(as_if, discovered, adopt + stamp, signed=signed))
    return adopt, as_stands, fleet_marks(as_if, adopt, as_stands)


def fleet_adoptions_now(store: dict[str, Any], discovered: dict[str, Any], *,
                        signed: bool) -> tuple[list[str], list[str]]:
    """`fleet_adoptions` as `approve_fleet` would decide it if it ran now, for showing before it
    runs. The fleet record is part of the rule (`baseline_origin` reads it), so the selection is
    made against a copy that already holds the record this run would write. Nothing is saved."""
    return fleet_adoptions(_as_if_fleet(store, discovered), discovered, signed=signed)


def _as_if_fleet(store: dict[str, Any], discovered: dict[str, Any]) -> dict[str, Any]:
    as_if = dict(store)
    # The evidence too: `baseline_origin` words a fleet-covered baseline from it, so without it
    # an approval made with no person present was shown one selection and wrote another (found
    # by the binding in `approve_fleet`, 6 Dec 2026).
    as_if[FLEET_KEY] = {"approved_at": _now_iso(), "entries": fleet_targets(discovered),
                        "evidence": approval_evidence()}
    return as_if


class ShownIsStale(RuntimeError):
    """What an approval of several was about to move is no longer what the person was shown.
    Nothing was written. `keys` are the servers that differ."""

    def __init__(self, keys: "list[str]"):
        super().__init__(", ".join(keys))
        self.keys = keys


def _mark(rec: Any) -> str:
    """`review_pin`, or a digest of the whole record when it carries no pin: never empty for a
    record, so two different records never compare as the same."""
    if not isinstance(rec, dict):
        return ""
    return review_pin(rec) or hashlib.sha256(
        json.dumps(rec, sort_keys=True, default=str).encode()).hexdigest()


def fleet_marks(store: dict[str, Any], adopt: "list[str]", stamp: "list[str]") -> dict[str, str]:
    """What a fleet approval is about to move, as one comparable value per server: the sighting it
    would adopt, or the baseline it would stamp as the person's. Taken when the summary is drawn
    and again under the lock (`approve_fleet`, `expect`)."""
    marks = {k: "adopt:" + _mark(last(store, k)) for k in adopt}
    marks.update({k: "stamp:" + _mark(((store.get("servers") or {}).get(k) or {}).get("approved"))
                  for k in stamp})
    return marks


def approve_fleet(discovered: dict[str, Any],
                  path: str | None = None, *, signer: Any = None,
                  expect: "dict[str, str] | None" = None) -> tuple[int, list[str]]:
    """Record `discovered` as the approved fleet, and adopt every held sighting. Returns (number of
    fleet entries, keys adopted). Gated exactly like `approve`: this moves trust — and on a locked
    machine each adopted server's approval is signed, as `approve` signs.

    `expect` is `fleet_marks` as the person was SHOWN it. If what this run would move differs when
    the lock is taken (a server seen again, one more server, one fewer), `ShownIsStale` is raised
    and nothing is written, the fleet record included: `approve`'s `expect_pin`, for a batch."""
    require_human_approval(signer=signer)
    evidence = approval_evidence()
    path = path or default_path()
    entries = fleet_targets(discovered)
    adopted: list[str] = []
    with locked(path):
        store = load(path)
        now = _now_iso()
        store[FLEET_KEY] = {"approved_at": now, "approved_by": _operator(), "entries": entries,
                            "evidence": evidence}
        # ONLY WHAT AN AGENT CONFIG NAMES (review 2026-11-23): a sighting from an ad-hoc scan — which
        # an agent can run — is approved by name, never swept in by one keypress (`outside_config`).
        to_adopt, to_stamp = fleet_adoptions(store, discovered, signed=signer is not None)
        if expect is not None:
            now_marks = fleet_marks(store, to_adopt, to_stamp + fleet_covered(
                store, discovered, to_adopt + to_stamp, signed=signer is not None))
            moved = sorted(k for k in set(now_marks) | set(expect)
                           if now_marks.get(k) != expect.get(k))
            if moved:
                raise ShownIsStale(moved)              # before save(): nothing is written
        for key in to_adopt:
            latest = last(store, key)
            entry = server_entry(store, key)
            keep_original(entry, latest, "approve")
            entry["approved"] = with_strong(latest)      # as `approve` does
            clear_review(entry)              # the held change is answered by this approval
            entry.pop(AWAITING_APPROVAL, None)
            entry["approved_at"] = now
            entry["approved_by"] = _operator()
            entry["approved_via"] = "approve"
            entry["approved_evidence"] = evidence
            if signer is not None:
                entry["approved_sig"] = signer.sign(approval_payload(key, latest, now))
            else:
                entry.pop("approved_sig", None)
            sign_strong(entry, key, signer)
            adopted.append(key)
        # A BASELINE NO PERSON STOOD BEHIND becomes the person's (coordinator 2026-11-23, by the
        # FOUNDER rule of 2026-10-09: an unknown origin is not an approval). First sighting, unknown
        # origin, approved without a person present: this run, gated above, is the person's word for
        # each, so it is stamped as theirs — the same fields `approve` writes, on the baseline as it
        # stands. On a personal machine the guard holds these until this happens (class G). Not on
        # a LOCKED machine (`signer` set): there an unsigned baseline is signed one by one, after the
        # person is shown it (`approve` with no arguments), never in bulk by a fleet run.
        for key in to_stamp:
            entry = store["servers"][key]
            entry["approved_at"] = now
            entry["approved_by"] = _operator()
            entry["approved_via"] = "approve"
            entry["approved_evidence"] = evidence
            entry.pop("approved_sig", None)
            entry.pop(SIG2_KEY, None)        # `approved_at` moved: what it signed is gone
            adopted.append(key)
        save(store, path)
    return len(entries), adopted


def guard_strict(store: dict[str, Any]) -> bool:
    """Whether the guard refuses calls to a server with no baseline."""
    guard = store.get(GUARD_KEY)
    return isinstance(guard, dict) and guard.get("strict") is True


def set_guard_strict(on: bool, path: str | None = None) -> None:
    """Persist strict mode. Switching it OFF loosens the guard, so it needs the person at the
    keyboard; switching it on only tightens and needs no gate."""
    if not on:
        require_human_approval()
    path = path or default_path()
    with locked(path):
        store = load(path)
        guard = store.get(GUARD_KEY)
        store[GUARD_KEY] = {**(guard if isinstance(guard, dict) else {}), "strict": bool(on)}
        save(store, path)
