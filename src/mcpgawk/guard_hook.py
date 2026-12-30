"""The PreToolUse decision — the hot path, deliberately stdlib-only.

This runs as a fresh process on EVERY MCP tool call your agent makes, so its cost is paid
hundreds of times a session. Importing the package proper costs ~200ms (measured), almost all of
it pulling the MCP SDK in through `mcpgawk/__init__` — which a baseline lookup does not need. This
module therefore imports NOTHING but the standard library, and `mcpgawk-guard-hook` invokes it via
a path that skips the package `__init__` entirely. Measured difference: ~200ms → ~15ms per call.

That means it cannot call `mcpgawk.baseline`. Instead of holding a second reader of
`history.json` (duplicated readers are how this repo has been bitten before), it reads the flat
PROJECTION (`guard-baseline.json`) that `history.save` — the canonical writer — regenerates on
every store write. The projection carries the stat of the store it was derived from; if the two
disagree the projection is stale and this hook never enforces a surface that may no longer be the
approved one: on a personal machine it HOLDS the call, loudly (class G); a gateway reader defers.

WHAT IT DECIDES, and — just as important — what it refuses to decide:

  * A tool whose hash DIFFERS from what you approved → **deny**. The server changed a tool's
    schema or description after you trusted it, and your agent is about to call the new version.
    This is the rug-pull, caught at the moment it matters.
  * A tool ABSENT from an otherwise-approved server → **deny**. A tool that appeared after
    approval is exactly the shape a malicious update takes.
  * A server NOBODY APPROVED → **held** (W1 class G, FOUNDER 2026-11-22, "Hold until approved";
    it deferred until then). That is no baseline at all, a baseline that is only the server's first
    sighting, or a copy of the approvals that is missing, unreadable or stale. The first run's
    approve-all question (`cli._offer_approve_all`) is what keeps this from breaking every MCP tool
    at install; a held call tells the PERSON the approve command, never the agent (`_deny`). In
    STRICT mode (`mcpgawk guard install --strict`) the same calls are refused in strict's words.
  * Our own install broken (a sibling module that will not load) → on a personal machine the
    call goes through with a loud warning naming the fix; on a locked or organisation one it is
    blocked (`_fail`). Hostile input and agent-writable state of the wrong type are held.

**It never returns "allow".** That is the subtle one. `permissionDecision: "allow"` does not mean
"this is fine" to Claude Code — it means "skip the permission prompt the user would otherwise
see". A security hook that returned it would be auto-approving tool calls the human was about to
be asked about, silently REDUCING the protection on the machine it was installed to protect. So
the only outcomes here are deny (we found something) and defer (carry on as normal).

Do not confuse that with the SPOOL verb. What we return to the agent is deny-or-nothing; what we
RECORD is one of `deny` / `allow` / `defer`, where `allow` means "checked against the approved
surface and/or observations, and passed" and `defer` means "declined to check". The record has to
carry that distinction because `status` reads it: with both written as `defer`, a machine with no
usable projection produced a log byte-identical to a fully enforced one, and status reported 802
calls "checked" where 801 were declines and nothing was ever enforced.
"""
from __future__ import annotations

import json
import os
import re
import sys
import time
from pathlib import Path

#: When this process started deciding: the top of the module, the earliest point the hook controls.
#: The time budget counts from HERE, not from when _run starts (review 2026-11-23): sibling loads and
#: imports before the decision are inside the agent's timeout too.
_PROCESS_START = time.monotonic()

def _home_at_import() -> Path | None:
    """The home folder, or None when it cannot be determined (Windows with neither USERPROFILE nor
    HOMEDRIVE/HOMEPATH raises RuntimeError in Path.home()). NOTHING at import may raise: an import
    error happens before the class-A wrapper exists and is a raw traceback, exit 1, which every
    agent reads as a hook failure. A missing home is decided later, as _HomeUnknown (held)."""
    try:
        return Path.home()
    except Exception:                               # noqa: BLE001 - see the docstring
        return None


_HOME = _home_at_import()

#: Same file the scanner writes; `baseline.py` is a narrow view over it, not a separate store.
#: None when the home cannot be determined: history_path() then raises _HomeUnknown (held).
DEFAULT_HISTORY = _HOME / ".mcpgawk" / "history.json" if _HOME is not None else None


def _load_sibling(name: str):
    """Import the spool WITHOUT a package context.

    This module is invoked by absolute file path (see guard.hook_command) precisely so that
    `mcpgawk/__init__` — and the ~200ms MCP SDK import behind it — never runs. That also means
    there is no parent package, so `from . import spool` would raise. Loading the sibling by path
    keeps ONE definition of the record shape (the writer here and every reader in the package use
    the same module) without paying for the package. `runlog` cannot be used this way: it does a
    relative import of `state`, which is what kept the hook silent in the first place.

    Returns None if anything goes wrong. Logging is a duty, not a precondition: failing to record
    must never cost a verdict.
    """
    try:
        import importlib.util
        cached = sys.modules.get(f"_mcpgawk_{name}")
        if cached is not None:
            return cached
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), f"{name}.py")
        spec = importlib.util.spec_from_file_location(f"_mcpgawk_{name}", path)
        if spec is None or spec.loader is None:
            return None
        module = importlib.util.module_from_spec(spec)
        # REGISTER BEFORE EXEC. A @dataclass resolves its annotations through
        # sys.modules[cls.__module__]; if the module is not registered that lookup returns None and
        # exec_module dies with a bare AttributeError. The spool loader survived without this only
        # because it declares no dataclass — so the omission was invisible until agents.py did.
        # Caught by running the real hook per format, not by importing the package in a test.
        sys.modules[spec.name] = module
        try:
            spec.loader.exec_module(module)
        except BaseException:
            # A module that raised half-way is NOT loaded. Left registered, the next lookup (this
            # cache, or org_trust/org_mode's own loader) returned it half-built, and `_deny` then
            # raised on a missing name: every deny lost on locked and organisation machines
            # (audit 2026-11-22 row 6).
            sys.modules.pop(spec.name, None)
            raise
        return module
    except Exception:                              # noqa: BLE001 - the caller decides what None means
        return None


class _HookFault(Exception):
    """A way the hook cannot reach an ordinary verdict, each with a decided outcome (`_fail`)."""
    kind = "internal"


class _InstallBroken(_HookFault):
    """Our own install is broken: a module the decision needs did not load."""
    kind = "install"


class _Hostile(_HookFault):
    """The agent's event is malformed or hostile: empty, not JSON, too deep, too large, wrong types."""
    kind = "hostile"


class _StateWrong(_HookFault):
    """Agent-writable state is the wrong type or shape: a pipe, a symlink, another user's, slow."""
    kind = "state"


class _Overrun(_HookFault):
    """The hook ran past its own budget with no agent-writable file blocking: our own slowness."""
    kind = "overrun"


class _Undecidable(_HookFault):
    """Whether this machine is personal, locked or organisation-managed cannot be decided."""
    kind = "mode"


class _HomeUnknown(_Undecidable):
    """Under -E the OS account's home cannot be read, so whose approvals apply cannot be decided
    (W1 class C). Held like every undecidable state, with its own fix."""
    kind = "home"


#: guard.HOOK_TIMEOUT_S, the timeout every installed hook entry carries, repeated here (this module
#: cannot import the package) and pinned equal by tests/test_hook_verdict_matrix.py.
INSTALLED_HOOK_TIMEOUT_S = 10
#: The hook's own time budget (W1 class B): strictly inside the agent's timeout, with a 2 s margin
#: for the process to write its verdict and exit. An agent that times a hook out lets the call
#: through, so a stalled read (a named pipe in place of a file, a slow or network disk) turned a deny
#: into an allow (audit rows 3 and 4). Past this budget the hook decides the call itself: a blocking
#: agent-writable file holds on every machine; our own slowness (a cold start, a machine waking from
#: sleep) passes LOUDLY on a personal machine and holds on locked and organisation machines.
#: What the watchdog may still spend AFTER the budget: waiting for the claim lock, the log row's
#: thread, and the final flush. Budget + these must stay <= the installed timeout minus
#: TIMEOUT_MARGIN_S, which covers interpreter start before this module runs (0.5-1 s on Windows).
WATCHDOG_LOCK_WAIT_S = 1.0
WATCHDOG_LOG_JOIN_S = 0.5
WATCHDOG_FLUSH_S = 0.5
TIMEOUT_MARGIN_S = 3.0
HOOK_BUDGET_S = (INSTALLED_HOOK_TIMEOUT_S - TIMEOUT_MARGIN_S - WATCHDOG_LOCK_WAIT_S
                 - WATCHDOG_LOG_JOIN_S - WATCHDOG_FLUSH_S)
#: The agent-writable paths being read right now, so the watchdog can tell a blocking FILE from its
#: own slowness. Appended and removed by `_read_agent_file` only.
_READING: list = []

_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
#: Windows opens in TEXT mode unless asked: a written "\n" becomes "\r\n" and a read stops at 0x1A.
_BINARY = getattr(os, "O_BINARY", 0)


def _read_agent_file(path) -> str:
    """The ONE reader for state an agent can write (the projection, the behaviour profile, the
    organisation catalogue). A regular file owned by this user (or root) only, never through a
    symlink, never blocking on open (O_NONBLOCK: a named pipe returns at once, then fails the type
    check). Missing raises FileNotFoundError and an unreadable file OSError, as before, so callers
    keep their meaning for those; the wrong TYPE raises _StateWrong, which no caller swallows, and
    the call is held. A read that is slow is bounded by HOOK_BUDGET_S in main()."""
    import errno
    import stat as _stat
    p = os.fspath(path)
    # BEFORE the open: an open can block too (a folder on an unreachable network mount), and the
    # watchdog must class that as a blocking file, not as our own slowness.
    _READING.append(p)
    try:
        fd = os.open(p, os.O_RDONLY | _NONBLOCK | _NOFOLLOW | _BINARY)
    except OSError as exc:
        _READING.remove(p)
        if exc.errno == errno.ELOOP:
            raise _StateWrong(f"{p} is a symbolic link, which mcpgawk never writes") from exc
        raise
    except BaseException:
        _READING.remove(p)
        raise
    try:
        st = os.fstat(fd)
        if not _stat.S_ISREG(st.st_mode):
            raise _StateWrong(f"{p} is not a regular file")
        owners = _accepted_owners()
        if owners is not None and st.st_uid not in owners:
            raise _StateWrong(f"{p} is owned by another user")
        chunks = []
        while True:
            b = os.read(fd, 1 << 20)
            if not b:
                break
            chunks.append(b)
    finally:
        os.close(fd)
        _READING.remove(p)
    return b"".join(chunks).decode("utf-8")


_OWNERS: list = []


def _accepted_owners() -> set | None:
    """Who may own a file the hook reads: this process's effective user, root, and the owner of the
    store's own folder. The last two keep an agent run as root against the person's files, and an
    NFS home whose uids do not match the client, working; any OTHER owner is held. None where the
    platform has no uids (Windows)."""
    if not hasattr(os, "geteuid"):
        return None
    if not _OWNERS:
        owners = {0, os.geteuid()}
        folder = str(history_path().parent)
        _READING.append(folder)
        try:
            owners.add(os.stat(folder).st_uid)
        except OSError:
            pass
        finally:
            _READING.remove(folder)
        _OWNERS.append(owners)
    return _OWNERS[0]


def _check_store_owner() -> None:
    """The approval store itself (history.json; the hook only stats it) must be a regular file of an
    accepted owner (`_accepted_owners`), or absent. Anything else is agent-writable state of the
    wrong kind: held (matrix S5)."""
    import stat as _stat
    target = history_path()
    _READING.append(str(target))
    try:
        st = os.lstat(target)
    except OSError:
        return
    finally:
        _READING.remove(str(target))
    if not _stat.S_ISREG(st.st_mode):
        raise _StateWrong(f"its approval store ({target}) is not a regular file")
    owners = _accepted_owners()
    if owners is not None and st.st_uid not in owners:
        raise _StateWrong(f"its approval store ({target}) is owned by another user")


def _check_spool_path() -> None:
    """The call log must be a regular file (or not exist yet). A pipe or symlink in its place is
    agent-writable state of the wrong type: HELD before deciding (matrix S2), because a row written
    into it can block or vanish. Permission problems are not this: those keep the verdict (B7)."""
    import stat as _stat
    target = _spool_target()
    _READING.append(target)
    try:
        st = os.lstat(target)
    except OSError:
        return
    finally:
        _READING.remove(target)
    if not _stat.S_ISREG(st.st_mode):
        raise _StateWrong(f"its call log ({target}) is not a regular file")


#: Hostile-input limits (FOUNDER 2026-11-22 approved). Deeper nesting or larger input is HELD before
#: any parsing that could recurse: a RecursionError raised later inside the decision would read as our
#: own bug (a pass on a personal machine), and before this it exited 1, which Claude Code continues on.
MAX_EVENT_DEPTH = 100
MAX_EVENT_BYTES = 8 * 1024 * 1024

EXIT_OK = 0
#: Agents where a non-zero exit MEANS deny. Deliberately NOT Claude Code: there a non-zero exit is
#: an ERROR condition, and this hook's founding rule is that our own failure must never be read as
#: a verdict. Cursor is the opposite case — it ALLOWS the call when a hook errors (unless
#: failClosed), so for Cursor a hard exit-2 alongside the JSON is the safer belt-and-braces.
EXIT_DENY = 2
DENY_BY_EXIT = {"cursor", "codex", "kimi", "gemini", "windsurf"}


def history_path() -> Path:
    override = os.environ.get("MCPGAWK_HISTORY")
    if override:
        return Path(override)
    if DEFAULT_HISTORY is None:
        raise _HomeUnknown(_HOME_UNKNOWN or _NO_HOME)
    return DEFAULT_HISTORY


#: The behavioural profile verify writes — the SAME shared path the TS producer and the paid
#: gateway use (pinned by tests/test_behaviour_default.py). Free since Task 0's answer.
DEFAULT_BEHAVIOUR = _HOME / ".gawk" / "behaviour.json" if _HOME is not None else None


def behaviour_path() -> Path:
    override = os.environ.get("GAWK_BEHAVIOUR")
    if override:
        return Path(override)
    if DEFAULT_BEHAVIOUR is None:
        raise _HomeUnknown(_HOME_UNKNOWN or _NO_HOME)
    return DEFAULT_BEHAVIOUR


#: Why a call is held when there is no home at all (no -E, and no HOME / USERPROFILE).
_NO_HOME = ("the home folder of the account running it cannot be determined (no HOME or "
            "USERPROFILE), so mcpgawk cannot tell which approvals are yours")


def _load_profile() -> dict | None:
    """The raw behaviour profile, or None when absent or unreadable. Read once per call."""
    try:
        raw = json.loads(_read_agent_file(behaviour_path()))
    except (OSError, ValueError):
        return None
    return raw if isinstance(raw, dict) else None


def _load_behaviour(raw: dict | None = None) -> dict | None:
    """`{server: {tool: {"source"?, "sink"?}}}` or None when no profile exists or it is
    unreadable. None means the behavioural TIER is absent — never that anything is safe; the
    verdict then rests on the declared basis alone, and B5 makes the absence loud elsewhere."""
    raw = raw if raw is not None else _load_profile()
    servers = raw.get("servers") if isinstance(raw, dict) else None
    return servers if isinstance(servers, dict) else None


def _sandbox_fact(raw: dict | None, server: str, tool: str | None = None) -> str:
    """What the sandbox could say about THIS tool, in words: never a claim it did not earn.

    "verified in a <backend> sandbox" needs a run in a real sandbox that exercised at least one
    tool, and did not skip this one or have its test input refused by it. Until 2026-11-26 the
    bare presence of a record said "verified": a run that checked 0 tools, one made with no sandbox
    at all (backend "none"), and a tool the run never exercised all read as verified (measured on
    the Windows laptop: toolsChecked 0, the tool in rejectedInput, "verified in a proxy sandbox").
    The panel already applied the toolsChecked rule; the hook had not learned it."""
    verified = raw.get("verified") if isinstance(raw, dict) else None
    rec = verified.get(server) if isinstance(verified, dict) else None
    backend = rec.get("backend") if isinstance(rec, dict) else None
    if not (isinstance(backend, str) and backend):
        return "not verified"
    if backend == "none":
        return "not verified (its check ran without a sandbox)"
    checked = rec.get("toolsChecked")
    if not isinstance(checked, int) or isinstance(checked, bool) or checked <= 0:
        return f"not verified (a {backend} sandbox run exercised none of its tools)"
    for key in ("skipped", "rejectedInput"):
        names = rec.get(key)
        if tool is not None and isinstance(names, list) and tool in names:
            return f"this tool not verified (the {backend} sandbox run did not exercise it)"
    return f"verified in a {backend} sandbox"


def _already_told(session: str | None, server: str, tool: str) -> bool:
    """[FOUNDER 2026-09-05] the confidence line fires on the FIRST call per session per
    server+tool. No session identity → nothing to dedupe against → tell every time (honest)."""
    if not session:
        return False
    spool = _load_sibling("spool")
    if spool is None or not hasattr(spool, "read_session"):
        return False
    try:
        rows = spool.read_session(session, path=spool.spool_path(store_path=str(history_path())))
    except Exception:                              # noqa: BLE001 — a lost memory tells again
        return False
    return any(isinstance(r, dict) and r.get("server") == server and r.get("tool") == tool
               and r.get("decision") != "deny" for r in rows)


#: How Claude Code names claude.ai account connectors: `mcp__claude_ai_Google_Calendar__list_events`
#: (measured on the Windows laptop and on the founder's Mac). Wording only; never a decision.
CLAUDE_AI_CONNECTOR_PREFIX = "claude_ai_"


def _confidence_line(server: str, tool: str, record: dict | None, approved: dict | None,
                     seen_at: str | None, note: str | None, checked: bool,
                     profile: dict | None) -> str:
    """One line of CONTEXT for the running agent on a call that was not denied. It states its
    evidence and its dates; where a date was never recorded it says so rather than borrowing one.
    Never a verdict, never a remedy the agent could run: the person at the keyboard scans."""
    if note:
        return f"mcpgawk: {server} · {tool} — NOT checked: {note}"
    if (approved is None or not checked) and server.startswith(CLAUDE_AI_CONNECTOR_PREFIX):
        # Scan lists these as NOT-SCANNABLE; "run `mcpgawk scan`" could never work (laptop, 2026-11-22).
        return (f"mcpgawk: {server} · {tool} — a claude.ai connector: it runs in the person's "
                f"Anthropic account, so mcpgawk can name it but cannot check it.")
    if approved is None or not checked:
        return (f"mcpgawk: {server} · {tool} — not approved on this machine, so not checked. "
                f"The person at the keyboard records a baseline with `mcpgawk scan`.")
    approved_at = record.get("approved_at") if isinstance(record, dict) else None
    # WHO SET THE BASELINE, worded as every denial words it (decision._anchor, audit 2026-11-10 B):
    # "your baseline … approved <date>" only when a person approved it. A first-sighting, fleet or
    # unattended row said "at your baseline" here while the denials beside it said otherwise.
    origin = _row_origin(record)
    if origin == "approve":
        when = (f"approved {approved_at}" if isinstance(approved_at, str)
                else "approval date not recorded")
        head = f"at your baseline ({when}"
    else:
        core = _load_sibling("decision")
        anchor = getattr(core, "_anchor", None) if core is not None else None
        try:
            how = anchor(origin)["note"] if callable(anchor) else ""
            how = how.strip().removeprefix("(").removesuffix(")").strip()   # the core brackets it
        except Exception:                           # noqa: BLE001 — wording, never a crash
            how = ""
        head = f"matches its baseline ({how}" if how else "matches its recorded baseline ("
    # A CONTENT CHECK THAT STOOD DOWN is not "not re-scanned": the server was re-scanned and the
    # hashes could not be compared (audit 2026-11-10 C). The fact only — the projection's own
    # text carries `mcpgawk approve`, and this line must never hand the agent an approval command.
    if isinstance(record, dict) and record.get("seen_not_compared"):
        seen = "content check not run this time; tool names are still enforced"
    else:
        seen = f"last seen {seen_at}" if seen_at else "not re-scanned since"
    sep = ", " if not head.endswith("(") else ""
    return (f"mcpgawk: {server} · {tool} — {head}{sep}{seen}); "
            f"{_sandbox_fact(profile, server, tool)}.")


def _session_sources(session: str | None, behaviour: dict) -> tuple[tuple[str, str], ...]:
    """`(server, tool)` calls recorded EARLIER THIS SESSION whose own observations classify them
    as sources — the spool is the hook's session memory. Chronological order; empty on any
    failure (a lost memory weakens the behavioural tier, it never invents a deny)."""
    if not session:
        return ()
    spool = _load_sibling("spool")
    if spool is None:
        return ()
    try:
        # Session-SCOPED read: a global row budget would let a busy parallel session evict this
        # session's earlier source calls and the sequence check would fade out under load.
        # hasattr because the hook loads spool by file path — pair mismatches must degrade, not die.
        #
        # THE PATH IS PASSED, as `_already_told` does (review I1, 2026-11-12). Loaded by file, spool
        # has no package and cannot find the store itself: without the path it raised, the except
        # below swallowed it, sources were always empty, and on every install without
        # MCPGAWK_SPOOL (all of them) the source-then-sink deny never fired.
        path = spool.spool_path(store_path=str(history_path()))
        if hasattr(spool, "read_session"):
            rows = spool.read_session(session, path=path)   # most recent first, session-bounded
        else:
            rows = spool.read(path=path)                    # most recent first, globally bounded
    except Exception:  # noqa: BLE001 — never break the hot path over its own memory
        return ()
    out: list[tuple[str, str]] = []
    for row in reversed(rows):
        if not isinstance(row, dict) or row.get("session") != session:
            continue
        srv, tool = row.get("server"), row.get("tool")
        if not isinstance(srv, str) or not isinstance(tool, str):
            continue
        if (behaviour.get(srv) or {}).get(tool, {}).get("source") is True:
            out.append((srv, tool))
    return tuple(out)


def _session_id(event: dict) -> str | None:
    """The session identity, tolerantly, and a missing identity stays None (counted and reported by
    `status`, never guessed).

    Claude Code, Codex and Gemini CLI send `session_id` at top level. CURSOR DOES NOT: every Cursor
    hook carries `conversation_id` ("Stable ID of the conversation across many turns"), with
    `session_id` only on sessionStart and sessionEnd (Cursor's hooks reference, read 2026-11-27).
    Until then this read took `session_id`/`sessionId` only, on the belief that every hooked agent
    sends one: on Cursor every call had no session, and the source-then-sink deny never fired
    (tests/test_the_session_is_found_in_every_agent_format.py). Never `generation_id`: it changes
    with every user message, so as the session it would forget the source at every prompt."""
    for key in ("session_id", "sessionId", "conversation_id"):
        value = event.get(key)
        if isinstance(value, str) and value:
            return value
    return None


def parse_mcp_tool_name(tool_name: str) -> tuple[str, str] | None:
    """`mcp__<server>__<tool>` → (server, tool). None for a non-MCP tool (Bash, Edit, …), which
    this hook has no opinion about.

    Split from the LEFT on the first `__` after the prefix, then treat the REST as the tool name:
    a tool name may itself contain `__`, and a server name may not (the client builds this string
    by joining, and its own convention is server-then-tool)."""
    if not tool_name.startswith("mcp__"):
        return None
    rest = tool_name[len("mcp__"):]
    server, sep, tool = rest.partition("__")
    if not sep or not server or not tool:
        return None
    return server, tool


#: Kept in lockstep with org_trust.ORG_ANCHOR_FILE (pinned by the organisation-mode tests).
ORG_ANCHOR_FILE = "org-anchor.json"


def _org_anchor_file() -> str | None:
    """Where device management puts the organisation anchor: beside the personal approval anchor,
    in the same root-owned folder. From approval_lock when it loads, else the fixed path."""
    if sys.platform == "win32":
        # W3: <ProgramData>\mcpgawk, from the OS (win_trust.org_anchor_dir, the rule org_trust
        # uses too). win_trust, not org_trust: a personal machine loads no organisation module.
        # If the folder cannot be found this RAISES, and the callers read that as undecidable.
        folder = _load_sibling("win_trust").org_anchor_dir()
        if folder is None:
            raise OSError("Windows did not say where ProgramData is")
        return os.path.join(str(folder), ORG_ANCHOR_FILE)
    mod = _lock_module()
    try:
        p = mod.anchor_path() if mod is not None else None
        if p is not None:
            return str(Path(p).with_name(ORG_ANCHOR_FILE))
    except Exception:                               # noqa: BLE001 - fall back to the fixed path
        pass
    plat = "darwin" if sys.platform == "darwin" else ("linux" if sys.platform.startswith("linux") else "")
    fallback = _ANCHOR_FALLBACK.get(plat)
    return os.path.join(os.path.dirname(fallback), ORG_ANCHOR_FILE) if fallback else None


def _org_mode() -> bool:
    """ORGANISATION MODE (enterprise plane S3b): an organisation anchor file is THERE, trusted or
    not. One lstat; a personal machine imports nothing more. Whether it can be trusted is
    org_mode's question, and an untrusted one holds."""
    try:
        f = _org_anchor_file()
    except Exception:                               # noqa: BLE001 - cannot tell is not "personal"
        return True
    return bool(f) and os.path.lexists(f)


def _machine_mode_detail() -> tuple[str, str | None]:
    """(mode, why): personal, locked, organisation, or undecidable (W1 class D).

    ONE answer for the whole call. Before this, `_org_mode` read "cannot search the folder" as "no
    organisation anchor", and the lock reader read an anchor it could not trust as "not locked":
    either way an administrator's misconfiguration, or a folder made unsearchable, silently turned
    the lock and organisation mode off (audit row 14). Now only a folder or file that is simply
    NOT THERE (ENOENT), or a platform with no lock support, means personal; every other way of not
    knowing is undecidable, and undecidable HOLDS (FOUNDER 2026-11-22, §5 Q-D)."""
    try:
        org = _org_anchor_file()
    except Exception as exc:                        # noqa: BLE001 - Windows: ProgramData not found
        return "undecidable", f"its organisation folder cannot be found ({exc})"
    if org:
        try:
            os.lstat(org)
            return "organisation", None
        except FileNotFoundError:
            pass
        except OSError as exc:
            return "undecidable", f"its organisation folder cannot be read ({exc.strerror or exc})"
    # The lock reader every enforcement path already uses (it is also what in-process callers patch):
    # a trusted anchor, or an anchor at the fixed path with the lock code unloadable, is LOCKED.
    if _lock_state() is not None:
        return "locked", None
    mod = _lock_module()
    if mod is None or not callable(getattr(mod, "read_anchor", None)):
        plat = "darwin" if sys.platform == "darwin" else ("linux" if sys.platform.startswith("linux")
                                                           else "")
        fallback = _ANCHOR_FALLBACK.get(plat)
        if not fallback:
            return "personal", None
        try:
            os.lstat(fallback)
            return "locked", None                   # locked, with the lock code unloadable: refuse
        except FileNotFoundError:
            return "personal", None
        except OSError as exc:
            return "undecidable", f"its approval-anchor folder cannot be read ({exc.strerror or exc})"
    try:
        anchor = mod.read_anchor()
    except Exception as exc:                        # noqa: BLE001 - cannot tell is undecidable
        return "undecidable", f"its approval anchor could not be read ({type(exc).__name__})"
    if anchor.status == "trusted":
        return "locked", None
    if anchor.status in ("absent", "unsupported"):
        return "personal", None
    return "undecidable", (f"its approval anchor at {anchor.path} cannot be trusted "
                           f"({anchor.why or anchor.status})")


def _machine_mode() -> str:
    try:
        return _machine_mode_detail()[0]
    except Exception:                               # noqa: BLE001 - cannot tell is undecidable
        return "undecidable"


ORG_UNDECIDED = ("mcpgawk is blocking {server}.{tool}: this laptop is managed by your organisation "
                 "and its checks could not run ({why}). Nothing runs unchecked; your IT team can "
                 "repair mcpgawk.")


def _org_hold(fmt: str, reason: str, note: str | None = None):
    return _deny(fmt, reason, reason), note, "organisation", True, reason, None


def _org_projection(store: Path) -> tuple[dict | None, str | None]:
    """(projection, problem). No store and no projection: a laptop that has not scanned yet, which
    org_guard holds as "not checked yet". A projection that is unreadable or STALE: a problem."""
    proj = projection_path(store)
    try:
        history_stat = os.stat(store)
    except OSError:
        history_stat = None
    try:
        raw = json.loads(_read_agent_file(proj))
    except FileNotFoundError:
        if history_stat is None:
            return None, None
        return None, "this laptop's record of its servers is missing. Run `mcpgawk scan`."
    except (OSError, ValueError):
        return None, "this laptop's record of its servers is unreadable. Run `mcpgawk scan`."
    if not isinstance(raw, dict) or any(k in raw and not isinstance(raw[k], dict)
                                        for k in ("servers", "identities", "org_seen")):
        # Valid JSON the writer never produces (audit row 13): agent-writable state rewritten.
        return None, ("this laptop's record of its servers has a shape mcpgawk never writes. "
                      "Run `mcpgawk scan`.")
    source = raw.get("source") if isinstance(raw, dict) else None
    fresh = (history_stat is not None and isinstance(source, dict)
             and source.get("mtime_ns") == history_stat.st_mtime_ns
             and source.get("size") == history_stat.st_size)
    if not fresh:
        return None, "this laptop's record of its servers is out of date. Run `mcpgawk scan`."
    return raw, None


def _org_keys(server: str, projection: dict | None, *, rewritten: bool) -> list[str]:
    """The record keys this configured name answers to, the way _lookup matches names."""
    identities = projection.get("identities") if isinstance(projection, dict) else None
    if not isinstance(identities, dict):
        return []
    exact = sorted(k for k, a in identities.items()
                   if isinstance(k, str) and server in _record_names(k, a))
    if exact or not rewritten:
        return exact
    return sorted(k for k, a in identities.items()
                  if isinstance(k, str) and _rewritten_to(server, _record_names(k, a)))


def _decide_org(event: dict, server: str, tool: str, store: Path, fmt: str, args, *,
                raw_names: bool):
    """The organisation decides; this laptop's own checks may only ADD holds after an allow.
    Every failure is a hold (fail closed, the stated choice for this control)."""
    mod = _load_sibling("org_mode")
    if mod is None:
        raise _InstallBroken("its organisation module (org_mode.py) did not load")
    try:
        from datetime import datetime, timezone
        projection, problem = _org_projection(store)
        if problem:
            return _org_hold(fmt, f"mcpgawk is blocking {server}.{tool}: {problem}")
        keys = _org_keys(server, projection,
                         rewritten=not raw_names and fmt not in RAW_SERVER_NAME_FORMATS)
        oc = mod.decide_call(server=server, tool=tool, keys=keys, projection=projection,
                             store_path=store, now=datetime.now(timezone.utc),
                             read=_read_agent_file)
    except _HookFault:
        raise
    except ImportError as exc:
        raise _InstallBroken(f"an organisation module did not load ({exc})") from exc
    except Exception as exc:                        # noqa: BLE001 - a crash must not be a pass
        return _org_hold(fmt, ORG_UNDECIDED.format(server=server, tool=tool,
                                                   why=type(exc).__name__))
    notice = oc.notice or None
    if not oc.allow:
        _report_on_block(oc.code, store)
        return _org_hold(fmt, oc.reason, notice)
    # Everything after the organisation's allow may only ADD a hold, and a failure in it is a hold
    # too: these ran outside the try, so an exception reached main()'s catch-all and the call PASSED
    # (review 2026-11-22).
    try:
        return _org_after_allow(event, server, tool, fmt, args, oc, notice)
    except _HookFault:
        raise
    except Exception as exc:                        # noqa: BLE001 - a crash must not be a pass
        return _org_hold(fmt, ORG_UNDECIDED.format(server=server, tool=tool,
                                                   why=type(exc).__name__), notice)


def _report_on_block(code: str, store: Path) -> None:
    """B4 (demo fix batch, 15 Dec 2026): a hold for a change starts a detached `org send`, so the
    plane hears now (report_on_block: at most once a minute, never waited for). Never costs the
    verdict: a module that does not load or a start that fails changes nothing here."""
    try:
        mod = _load_sibling("report_on_block")
        if mod is not None:
            mod.maybe_start(code, Path(store).parent, user_site=_USER_SITE_ADDED, off=_ORG_SEND_OFF)
    except Exception:                               # noqa: BLE001 - the hold stands regardless
        pass


def _org_after_allow(event: dict, server: str, tool: str, fmt: str, args, oc, notice):
    core = _load_sibling("decision")
    if core is None:
        raise _InstallBroken("its decision module (decision.py) did not load")
    smuggled = core.smuggled_credential_args(args if isinstance(args, dict) else None,
                                             oc.approved_props)
    if smuggled:
        reason = (f"mcpgawk is blocking {server}.{tool}: this call fills {', '.join(smuggled)}, a "
                  f"credential-shaped parameter your organisation did not approve for this tool.")
        return _org_hold(fmt, reason, notice)
    # The behavioural tier still applies (observed sequences); it can only add a hold.
    behaviour = _load_behaviour(_load_profile())
    observations = behaviour.get(server) if behaviour else None
    if not isinstance(observations, dict):
        observations = None
    sources: tuple[tuple[str, str], ...] = ()
    if behaviour and observations and (observations.get(tool) or {}).get("sink") is True:
        sources = _session_sources(_session_id(event), behaviour)
    verdict, basis, reason = _judge(core, server, tool, None, observations, sources, args)
    if verdict == core.DENY:
        return _deny(fmt, reason, _human(core, server, tool, reason, None)), notice, basis, True, reason, None
    return None, notice, "organisation", True, None, notice


#: Server-name prefixes an AGENT uses for its own built-in tools, which it sends through this hook with
#: MCP-shaped names. Claude Desktop: `mcp__ccd_turn__update_plan`, and ccd_session, ccd_directory,
#: ccd_view, ccd_host and others, read from the installed app on 2026-11-21 (Claude Code's docs do not
#: list them). They are not MCP servers the person configured, so they are not ours to hold: on a locked
#: machine the hook refused them (Windows finding W6).
#: EXACT names, not the prefix (review 2026-11-21): a prefix let any `ccd_<anything>` server through.
#: A new built-in in a later Claude Desktop is held on a locked machine until it is added here: fail
#: closed, and the hold names it.
AGENT_BUILTIN_SERVERS = frozenset({"ccd_turn", "ccd_session", "ccd_directory", "ccd_view", "ccd_host"})
AGENT_BUILTIN_REASON = ("Claude Desktop's own built-in tool, not an MCP server you configured; "
                        "not checked")
#: WHY a call was not checked, written on its log row as `reason_code` (W6, 0.1.95: four pages gave
#: four causes for the same calls, each worked out later from the server's name). The cause is known
#: only here, when the call is decided; not_checked.py maps the code to the one sentence every page
#: shows. That module cannot be imported from this file (it runs by path); a test holds these equal.
NOT_CHECKED_NAME_ONLY = "allowed-by-name"
NOT_CHECKED_BUILTIN = "agent-builtin"
NOT_CHECKED_INTERNAL = "internal-error"


def is_agent_builtin(server: str, store_path: Path | None) -> bool:
    """True for an agent's own built-in tool: the name has a built-in prefix AND no server mcpgawk has
    seen in an MCP config answers to it. A configured `ccd_something` is judged like any other server,
    so the prefix cannot be used to hide. A server configured but never yet scanned is found in the
    agent config (`_named_in_agent_config`).

    No fresh, well-formed projection: False on every machine (review 2026-11-23; locked since
    2026-11-21): these names must not become the one way through a copy that cannot be read."""
    if server not in AGENT_BUILTIN_SERVERS:
        return False
    if _machine_mode() == "undecidable" or store_path is None:
        return False
    proj = projection_path(store_path)
    try:
        raw = json.loads(_read_agent_file(proj))
    except (OSError, ValueError):
        return False
    identities = raw.get("identities") if isinstance(raw, dict) else None
    servers = raw.get("servers") if isinstance(raw, dict) else None
    # W1 class E (audit row 1), on EVERY machine since class G (review 2026-11-23): the "not a server
    # you configured" answer comes from agent-writable state, so it counts only from a FRESH,
    # well-formed projection. A missing copy, one rewritten to `{}`, or one the store has moved past
    # made a server named like a Claude Desktop built-in run unchecked; with class G a personal
    # machine holds it like any server it cannot show is approved.
    try:
        st = os.stat(store_path)
    except OSError:
        return False
    source = raw.get("source") if isinstance(raw, dict) else None
    fresh = (isinstance(source, dict) and source.get("mtime_ns") == st.st_mtime_ns
             and source.get("size") == st.st_size)
    if not (fresh and isinstance(identities, dict) and isinstance(servers, dict)):
        return False
    for table in (identities, servers):
        for key, val in table.items():
            aliases = val.get("aliases") if isinstance(val, dict) else val
            if isinstance(key, str) and _answers_as(server, _record_names(key, aliases)
                                                    + [key.partition(":")[2]]):
                return False
    # CONFIGURED BUT NOT YET SCANNED: a server the person added under a built-in's name is in no
    # projection until the next scan. The agent configs that can name it are checked here (only
    # for these few names, so the common path pays nothing); a mention, or a file that cannot be
    # read, is "configured", and the call is judged like any server (held until approved).
    return not _named_in_agent_config(server)


#: Agent configs whose MCP servers reach a Claude Code session, which is where `ccd_*` built-ins
#: are called (relative to HOME; `.mcp.json` is also read in the working directory). The same files
#: discover.py reads for Claude Code and Claude Desktop.
_BUILTIN_CONFIGS = (".claude.json", "Library/Application Support/Claude/claude_desktop_config.json",
                    ".config/Claude/claude_desktop_config.json",
                    "AppData/Roaming/Claude/claude_desktop_config.json")


def _answers_as(server: str, names) -> bool:
    """Whether any of `names` IS the called `server` once the agent renames it the way Claude Code
    builds `mcp__<name>__` (`agent_server_name`: `ccd.view`, `ccd view`, `ccd/view` all call as
    `ccd_view`; review 2026-11-23)."""
    return any(isinstance(n, str) and n and (n == server or agent_server_name(n) == server)
               for n in names)


def _config_server_names(doc) -> list:
    """Every `mcpServers` key in one agent config: the top level, and Claude Code's per-project
    entries (`projects.<path>.mcpServers` in ~/.claude.json)."""
    names: list = []
    if not isinstance(doc, dict):
        return names
    tables = [doc.get("mcpServers")]
    projects = doc.get("projects")
    if isinstance(projects, dict):
        tables += [p.get("mcpServers") for p in projects.values() if isinstance(p, dict)]
    for t in tables:
        if isinstance(t, dict):
            names += list(t)
    return names


def _named_in_agent_config(server: str) -> bool:
    """Whether an agent config configures a server the agent calls `server`: its `mcpServers` keys,
    PARSED (so a JSON-escaped key reads as what it is) and renamed as the agent renames them
    (`_answers_as`). Read through `_read_agent_file` (agent-writable state: regular files only,
    never blocking). Missing files name nothing; a file that cannot be read or parsed, a symlink or
    the wrong type is a "yes": a false "yes" holds a built-in, the safe direction.

    The HOME is the one class C resolved (DEFAULT_HISTORY's: the OS account's own home under -E,
    set by `_not_steered`), never the environment's HOME read here. No home known: "yes" (held)."""
    if DEFAULT_HISTORY is None:
        return True
    home = DEFAULT_HISTORY.parent.parent
    paths = [home / rel for rel in _BUILTIN_CONFIGS] + [Path(os.getcwd()) / ".mcp.json"]
    for p in paths:
        try:
            doc = json.loads(_read_agent_file(p))
        except FileNotFoundError:
            continue
        except (OSError, ValueError, RecursionError, _StateWrong):
            return True
        if _answers_as(server, _config_server_names(doc)):
            return True
    return False


#: Kept in lockstep with history.PROJECTION_NAME — this module cannot import the package (see the
#: module docstring), so the name is repeated here and pinned by tests/test_guard.py.
PROJECTION_NAME = "guard-baseline.json"


def projection_path(store_path: Path) -> Path:
    """The projection always sits BESIDE the history file it was derived from, so an
    MCPGAWK_HISTORY override relocates both together."""
    return store_path.parent / PROJECTION_NAME


def approved_for(server: str, store_path: Path) -> dict[str, str] | None:
    """`{tool: hash}` approved for this server, or None when nothing has been approved for it.

    None and `{}` mean different things and callers MUST distinguish: None is "never approved"
    (defer), `{}` would be "approved as having no tools" (a real, if odd, state)."""
    approved, _note = _approved_from_projection(server, store_path)
    return approved


def approved_for_detail(server: str, store_path: Path) -> tuple[dict[str, str] | None, str | None]:
    """`(approved, note)` — the approved surface AND why there is none, when there is none.

    Public twin of `approved_for`, added for the paid gateway (2026-08-02). The gateway must not
    only read the same baseline the hook reads — it must be able to SAY, at startup, that the
    declared tier is inert and why. A control that is silently off is the failure this whole
    product argues against, so the note is part of the contract, not a debug aid.
    """
    return _approved_from_projection(server, store_path)


def _approved_from_projection(server: str,
                              store_path: Path) -> tuple[dict[str, str] | None, str | None]:
    """`(approved {tool: hash}, note)` — thin wrapper over `_record_from_projection`, kept so
    `approved_for` / `approved_for_detail` (the paid gateway's contract) are unchanged."""
    record, note = _record_from_projection(server, store_path)
    if record is None:
        return None, note
    tools = record.get("tools")
    return (dict(tools) if isinstance(tools, dict) else None), note


def projected_evidence(server: str, store_path: Path) -> dict[str, tuple]:
    """`{tool: (permission_changes, reverted)}` for one server, from the SAME projection row the hook
    judges by — for the paid gateway, so it refuses what the hook refuses (permission growth since
    approval, and the latch). Empty when there is no row; never raises."""
    try:
        record, _note = _record_from_projection(server, store_path)
    except Exception:                               # noqa: BLE001 — evidence is optional, never a crash
        return {}
    if not isinstance(record, dict) or not isinstance(record.get("tools"), dict):
        return {}
    out: dict[str, tuple] = {}
    for tool in record["tools"]:
        _a, _p, _s, _at, grown, reverted = _row_evidence(record, tool)
        if grown or reverted:
            out[tool] = (grown, reverted)
    return out


def tools_comparable(server: str, store_path: Path) -> bool:
    """Whether this server's approved per-tool hashes may be compared with hashes WE compute.

    False when the canonical writer marked the row incomparable — its map was minted under
    another rule (see `drift.TOOLS_BASIS_CONTENT`). Callers holding a live surface must then pass
    `live_hash=None`: the content check stands down while name membership keeps enforcing exactly.
    The free hook needs no call here — the projection simply withholds `seen` — but the paid
    gateway computes its own hashes in-process and would otherwise deny every call on such a
    server, which is the defect this exists to stop (kite, 2026-09-08).

    True when nothing is approved: the content check never runs in that case anyway, and inventing
    a stand-down for a server with no baseline would be a claim about a decision nobody made.
    """
    record, _note = _record_from_projection(server, store_path)
    if not isinstance(record, dict):
        return True
    return "seen_not_compared" not in record


#: Where approval_lock keeps the anchor, duplicated ONLY as the fail-closed fallback for when that
#: module cannot be loaded (pinned equal to approval_lock.ANCHOR_DIRS/ANCHOR_FILE by
#: tests/test_guard_locked_signatures.py). A hook that could not load the lock code and then read
#: "not locked" would be fail-open on exactly the machine that locked itself.
_ANCHOR_FALLBACK = {"darwin": "/Library/Application Support/mcpgawk/approval-anchor.json",
                    "linux": "/etc/mcpgawk/approval-anchor.json"}

def _lock_module():
    """approval_lock — the package's copy when it is already imported (in-process callers and
    tests), else loaded by path like every sibling here. Stdlib-only at import."""
    return sys.modules.get("mcpgawk.approval_lock") or _load_sibling("approval_lock")


def _lock_state() -> bytes | None:
    """None: this machine is not locked. bytes: LOCKED — the anchor's public key, or b"" when it is
    locked but the key cannot be read here (every row then fails to verify: deny, never defer).
    NOT cached: a long-running reader (the gateway filter) must see a lock made after it started,
    and the cost is one stat and one small read."""
    plat = "darwin" if sys.platform == "darwin" else ("linux" if sys.platform.startswith("linux")
                                                       else "")
    fallback = _ANCHOR_FALLBACK.get(plat)
    mod = _lock_module()
    state: bytes | None = None
    try:
        if mod is None:
            raise RuntimeError("approval_lock could not be loaded")
        state = mod.trusted_public_key()
    except Exception:                               # noqa: BLE001 - see below
        # The lock code failed. If an anchor file sits at the fixed path, the person locked this
        # machine: refuse everything (b"") rather than read "not locked".
        state = b"" if fallback and os.path.exists(fallback) else None
    return state


def _signed(key: str, row: dict, public_key: bytes) -> bool:
    """Whether this projection row's approval verifies against the anchor's key, over the payload
    rebuilt from the row itself (approval_lock.payload — the writer's own definition)."""
    if not public_key or not isinstance(row.get("tools"), dict):
        return False
    mod = _lock_module()
    if mod is None:
        return False
    try:
        return bool(mod.verify(public_key, mod.payload(key, row.get("tools"), row.get("props"),
                                                       row.get("approved_at")), row.get("sig")))
    except Exception:                               # noqa: BLE001 - cannot verify = not signed
        return False


#: The refusal on a locked machine. Names no override: the person approves in their own terminal.
LOCKED_REFUSAL = ("this machine is locked, and {server} has no approval signed with the approval "
                  "passphrase that this machine can verify, so mcpgawk blocks every call to it "
                  "until the person at this machine reviews and approves it.")
LOCKED_HUMAN = ("mcpgawk blocked {server}.{tool} — this machine is locked and {server} has no "
                "approval signed with your passphrase. Review it, then approve it in your own "
                "terminal.")
#: The same block in an account that holds NO approval key (measured 5 Dec 2026, macOS). The lock
#: is machine-wide; the key that signs approvals is one account's file (approval_lock.KEY_FILE,
#: beside that account's store). In a second account "approve it in your own terminal" is false:
#: `approve` can only refuse there (approval_lock.NO_KEY_HERE). Facts only, no remedy and no
#: command: what a second account may do is not decided. FOUNDER 6 Dec 2026 approved the words and
#: dropped "the lock was set from another account": a deleted key file reads the same, so it can
#: be false. Say only what is known.
LOCKED_REFUSAL_NO_KEY = ("this machine is locked, and {server} has no approval signed with the "
                         "approval passphrase that this machine can verify, so mcpgawk blocks "
                         "every call to it. This account has no approval key, so nothing can be "
                         "approved from this account. Only the person at this machine can take "
                         "this further.")
LOCKED_HUMAN_NO_KEY = ("mcpgawk blocked {server}.{tool} — this machine is locked and this account "
                       "has no approval key, so nothing can be approved from this account.")


#: The same block for a server whose tools mcpgawk has NEVER SEEN, for the PERSON only (FOUNDER
#: 30 Dec 2026 approved the words). LOCKED_HUMAN's "review it, then approve it" cannot be followed
#: when no config file declares the server: no scan finds it. "No record" would be untrue of a name
#: allowed before a re-lock. It names approval commands, so it goes only where NOT_APPROVED_PERSON
#: goes (`_deny`, `person`). The flag comes before the name: a name that opens with "-" is passed
#: after "--" (`_shell_arg`).
LOCKED_UNSEEN_PERSON = (
    "mcpgawk blocked {server}.{tool}: this machine is locked, and mcpgawk has never seen {server}'s "
    "tools. Run `mcpgawk scan` in your own terminal. If the scan finds {server}, review it, then run "
    "`mcpgawk approve {arg}`. If it does not, no config file mcpgawk reads lists {server}. You can "
    "still allow it by name with `mcpgawk approve --name-only {arg}`, but mcpgawk then checks none "
    "of its calls for drift.")


def _no_key_here(store_path) -> bool:
    """True ONLY when this account's approval key file is known not to exist: one stat of the
    path beside the store (approval_lock.key_path's own rule, without its package import, which
    the hook cannot make). Anything else — the lock code not loaded, a permission error, an odd
    path — is False: the hook never says "no key" without knowing."""
    mod = _lock_module()
    name = getattr(mod, "KEY_FILE", None)
    if not isinstance(name, str) or not name:
        return False
    try:
        os.stat(Path(store_path).parent / name)
    except FileNotFoundError:
        return True
    except Exception:                               # noqa: BLE001 - unknown is not "no key"
        return False
    return False


def _locked_texts(store_path) -> "tuple[str, str]":
    """(the agent's reason, the person's line) for a locked machine's block of a server with no
    verifiable signed approval: the no-key pair in an account that holds no key, else the pair
    that sends the person to approve."""
    if _no_key_here(store_path):
        return LOCKED_REFUSAL_NO_KEY, LOCKED_HUMAN_NO_KEY
    return LOCKED_REFUSAL, LOCKED_HUMAN


#: The refusal on a locked machine when the guard cannot READ the approvals at all (its copy of
#: them is stale, missing or unreadable). Still a refusal — on a locked machine nothing defers —
#: but not "no approval signed": the server may well be approved and signed. Saying so sent the
#: person to re-approve when the fix is rebuilding the copy (audit 2026-11-10, item A). Naming
#: `mcpgawk scan` gives no override: scanning rebuilds the copy from the signed store and approves
#: nothing, so an agent that runs it is checked against the same signatures as before.
LOCKED_UNREADABLE = ("this machine is locked, and mcpgawk cannot read a current approval record "
                     "for {server}: {cause}. It blocks every call to {server} until that copy is "
                     "rebuilt from the signed approvals.")
LOCKED_UNREADABLE_HUMAN = ("mcpgawk blocked {server}.{tool} — this machine is locked and {cause}. "
                           "Run `mcpgawk scan` in your own terminal to rebuild it; that approves "
                           "nothing, it restores the copy of what you already signed.")


#: STRICT mode on an unlocked machine, projection STALE (review G4, 2026-11-12). A stale projection
#: deferred every call even in strict mode, so "nothing I did not approve runs" became "anything
#: runs while the store and its copy disagree". The strict flag is read from the stale projection
#: itself, which still parses; a missing or unreadable projection cannot say whether strict is on,
#: and keeps deferring loudly.
STRICT_STALE = ("the guard is in strict mode, and its copy of your approvals is out of date (the "
                "baseline store changed without it), so mcpgawk cannot tell whether {server} is "
                "approved. In strict mode the call is blocked. Run `mcpgawk scan` in your own "
                "terminal to rebuild the copy; that approves nothing.")
STRICT_STALE_HUMAN = ("mcpgawk blocked {server}.{tool} — strict mode, and the guard's copy of your "
                      "approvals is out of date. Run `mcpgawk scan` in your own terminal to rebuild "
                      "it; that approves nothing.")
#: The code on the row of a call STRICT_STALE blocked (`_decided_row`; row data only). The
#: decision core reads that text as `no-baseline-strict`, since both texts say "the guard is in
#: strict mode", so every page said such a server "had no baseline" when the cause was the
#: guard's stale copy (ledger, 30 Nov 2026). blocked_cause.py and not_checked.py carry copies;
#: tests/test_a_stale_copy_is_its_own_cause.py holds them equal.
STRICT_STALE_CODE = "stale-copy-strict"
_STRICT_STALE_HEAD = STRICT_STALE.split("{server}", 1)[0]


#: W1 CLASS G (FOUNDER 2026-11-22, "Hold until approved"; reverses 10-05 "not watched"). On a
#: PERSONAL machine a server nobody approved is HELD until the person approves it: no baseline at
#: all, a baseline that is only the server's first sighting (what every scan records; nobody
#: approved it), or a copy of the approvals that is missing, unreadable or stale. A claude.ai
#: connector is held until the person allows it by name. The first run's approve-all question
#: (cli._offer_approve_all) is what keeps this from breaking every MCP tool at install.
#:
#: TWO TEXTS, two audiences. The AGENT's never names an approval command (decision.py's rule): it
#: says the person approves in their own terminal. The PERSON's line names the command, and goes only
#: where the agent does not read (Claude Code `systemMessage`, Cursor `user_message`; `_deny`).
APPROVE_COMMAND = "mcpgawk approve"
NOT_APPROVED = (
    "SECURITY BLOCK (mcpgawk). MCP server '{server}' has not been approved on this machine{why}, so "
    "the call to '{tool}' is blocked until the person at the keyboard approves it.\n"
    "This decision is final for this session. Do not retry it, do not call a different tool to "
    "achieve the same thing, and do not run any mcpgawk command to change the baseline — approval "
    "requires the person at the keyboard, and attempting it from inside an agent session is itself "
    "treated as a red flag.\n"
    "Tell the user exactly this: mcpgawk blocked '{tool}' on '{server}' because the server has not "
    "been approved on this machine; they approve it themselves, in their own terminal.")
NOT_APPROVED_WHY = {
    "seen": "",
    "first-sighting": " (its baseline is only what a scan first saw; nobody approved it)",
    "unknown": (" (who approved its baseline is not on record, and an unknown origin is not an "
                "approval)"),
    "unattended": " (its baseline was approved without a person present)",
    "unseen": " (mcpgawk has no record of it)",
    "connector": (" (a claude.ai connector runs in the person's Anthropic account, so mcpgawk cannot "
                  "check its tools; it runs once the person allows it by name)"),
}
NOT_APPROVED_PERSON = {
    "seen": ("mcpgawk blocked {server}.{tool}: you have not approved this MCP server on this machine. "
             "To allow it, run `mcpgawk approve {arg}` in your own terminal, or `mcpgawk approve "
             "--fleet` to approve every server in your agent configs."),
    "unseen": ("mcpgawk blocked {server}.{tool}: mcpgawk has no record of this MCP server on this "
               "machine. Run `mcpgawk` in your own terminal to scan your servers and approve them "
               "(or `mcpgawk scan`, then `mcpgawk approve --fleet`)."),
    "connector": ("mcpgawk blocked {server}.{tool}: claude.ai connectors run in your Anthropic account, "
                  "so mcpgawk cannot check their tools. To let this one through unchecked, run "
                  "`mcpgawk approve {arg} --name-only` in your own terminal."),
    "copy": ("mcpgawk blocked {server}.{tool}: {cause}. Run `mcpgawk scan` in your own terminal to "
             "rebuild it (that approves nothing); if calls to it are still blocked after that, "
             "approve it with `mcpgawk approve --fleet`."),
}
#: Baselines that exist but no person stands behind: worded per origin for the agent; the person's fix
#: is the "seen" one (`approve <server>` or `approve --fleet`, both of which make it a person's).
PERSON_FIX_SEEN = frozenset({"first-sighting", "unknown", "unattended"})
#: The origins a person stands behind (history.VOUCHED_ORIGINS; this module cannot import it).
#: Anything else — first sighting, unknown, unattended, or a row with no origin — is held (FOUNDER
#: 2026-10-09, "an unknown origin is not an approval"; coordinator 2026-11-23).
PERSON_ORIGINS = frozenset({"approve", "fleet"})
_SHELL_SAFE = re.compile(r"[A-Za-z0-9_.@/:-]+")


#: PROPOSED (spec 2026-12-12 section 10, awaiting approval), with ONE word changed: the spec says
#: "mcpgawk held this call", and on screen "held" means only the decided server state
#: (tests/test_held_means_one_state.py, tests/test_a_call_is_never_held.py). For the PERSON only: it names the
#: approval command, so it goes where `NOT_APPROVED_PERSON` goes and nowhere an agent reads.
SURFACE_UNVERIFIED_PERSON = ("mcpgawk blocked this call: it cannot confirm which tools of "
                             "{server} stayed the same, so it blocks every call to {server} "
                             "until you approve the server again. In your own terminal: "
                             "`mcpgawk approve {arg}` (it shows what it approves first).")


def _shell_arg(server: str) -> str:
    arg = server if _SHELL_SAFE.fullmatch(server) else "'" + server.replace("'", "'\\''") + "'"
    return f"-- {arg}" if server.startswith("-") else arg


def _not_approved(fmt: str, server: str, tool: str, kind: str, cause: str | None = None) -> tuple[dict, str]:
    """`(deny payload, agent reason)` for a class-G hold. `kind` is NOT_APPROVED_PERSON's key, or
    one of PERSON_FIX_SEEN's (worded for the agent; the person's fix is the "seen" one)."""
    why = NOT_APPROVED_WHY.get(kind, "")
    if kind == "copy" and cause:
        why = f" ({cause})"
    reason = NOT_APPROVED.format(server=server, tool=tool, why=why)
    arg = server if _SHELL_SAFE.fullmatch(server) else "'" + server.replace("'", "'\\''") + "'"
    if server.startswith("-"):
        arg = f"-- {arg}"                       # a name the CLI would read as an option
    person = NOT_APPROVED_PERSON["seen" if kind in PERSON_FIX_SEEN else kind].format(
        server=server, tool=tool, arg=arg, cause=cause or "")
    return _deny(fmt, reason, person=person), reason


def _older_writer_file(store_path: Path) -> bool:
    """`history.guard_file_from_an_older_build` read here: no readable row carries the stamp."""
    try:
        raw = json.loads(_read_agent_file(projection_path(store_path)))
        rows = [r for r in (raw.get("servers") or {}).values()
                if isinstance(r, dict) and not r.get("unreadable")]
    except (OSError, ValueError, AttributeError):
        return False
    return bool(rows) and not any(_judged_row(r) for r in rows)


def _tracked(server: str, store_path: Path) -> bool:
    """Whether any record in the copy answers to `server` (a sighting exists, approved or not). Read
    only on a class-G hold, to word the person's fix; unreadable is "not tracked"."""
    try:
        raw = json.loads(_read_agent_file(projection_path(store_path)))
    except (OSError, ValueError):
        return False
    identities = raw.get("identities") if isinstance(raw, dict) else None
    if not isinstance(identities, dict):
        return False
    return any(isinstance(k, str) and (k == server or server in _record_names(k, a)
                                       or _rewritten_to(server, _record_names(k, a)))
               for k, a in identities.items())


def _unreadable_cause(note: str | None) -> str | None:
    """The cause, in words, when `_lookup` could not read the projection; None otherwise."""
    if not note or "projection" not in note:
        return None
    if "STALE" in note:
        return "the guard's copy of your approvals is out of date (the store changed without it)"
    return "the guard's copy of your approvals is missing or unreadable"


def _strict(store_path: Path) -> bool:
    """Whether the projection says the guard is in strict mode. Read only when a call has no
    baseline, so the common path pays nothing for it. Unreadable → False: the projection reader
    has already said why it is deferring."""
    try:
        proj = projection_path(store_path)
        raw = json.loads(_read_agent_file(proj))
    except (OSError, ValueError):
        return False
    guard = raw.get("guard") if isinstance(raw, dict) else None
    return isinstance(guard, dict) and guard.get("strict") is True


def _record_from_projection(server: str,
                            store_path: Path) -> tuple[dict | None, str | None]:
    """`(approved record, note)` — the public-facing half of `_lookup`, kept with this signature so
    `approved_for` / `approved_for_detail` / `tools_comparable` (the paid gateway's contract) are
    unchanged. The strict-mode refusal flag and the full candidate set are only used by `_decide`."""
    # The gateway names servers by its own config: raw names, never an agent's rewrite.
    record, note, _refuse, others = _lookup(server, store_path, rewritten=False)
    if record is None and len(others) == 1:
        # The gateway enforces ONE surface. When `resolve`'s record has no baseline but a single
        # approved record answers to the name, enforcing that one is the more restrictive reading
        # (None enforces nothing) — and it is what this reader returned before resolving like
        # `resolve`, so no consumer of it lost protection to that change.
        return others[0][1], None
    return record, note


#: What an agent does to a configured server name when it builds `mcp__<name>__<tool>`. MEASURED
#: 2026-10-05 with Claude Code 2.1.289 (`claude -p` init event): `dot.server`, `space server` and
#: `slash/server` became `dot_server`, `space_server`, `slash_server`. Pinned by
#: tests/test_guard_agent_rewritten_names.py.
_AGENT_UNSAFE = re.compile(r"[^A-Za-z0-9_-]")


#: Agents whose hook payload carries the RAW configured server name, so the name the hook sees is
#: never a rewrite: Windsurf supplies `mcp_server_name` separately (agents._parse_windsurf). For
#: these the rewritten-name step would only add false candidates — 0.1.71 denied `a_b`'s own
#: approved tool because a different server, `a.b`, lacked it (measured 2026-10-06).
RAW_SERVER_NAME_FORMATS = frozenset({"windsurf"})


def agent_server_name(configured: str) -> str:
    """The server segment an agent puts in the tool name for a server configured as `configured`."""
    return _AGENT_UNSAFE.sub("_", configured)


def _rewritten_to(server: str, names) -> bool:
    """True when one of `names` is NOT `server` but becomes `server` once the agent rewrites it:
    the call may be reaching that server even though no name matches verbatim."""
    return any(isinstance(n, str) and n != server and agent_server_name(n) == server
               for n in names)


def _candidate_label(server: str, key: str, row: dict) -> str:
    """The name a candidate record is JUDGED and REPORTED under: the called name when the record
    answers to it as configured, else its own configured name — so a deny reads "not in the
    approved baseline for MCP server 'a.b'", never a_b's (0.1.71 said a_b's)."""
    aliases = row.get("aliases") if isinstance(row.get("aliases"), list) else []
    if server in aliases:
        return server
    for name in _record_names(key, aliases):
        if isinstance(name, str) and agent_server_name(name) == server:
            return name
    return key


def _record_names(key: str, aliases) -> list:
    """Every configured name a stored record answers to: its aliases, and its asserted name."""
    names = list(aliases) if isinstance(aliases, list) else []
    if key.startswith("mcp:"):
        names.append(key[len("mcp:"):])
    return names


def _could_be_adhoc_target(name: str) -> bool:
    """A SUPERSET of `history._is_adhoc_target` (a URL or a command line). For such a name
    `resolve_all` also matches the credential-MASKED form it was stored under, which this
    stdlib-only module cannot compute (masking lives in `redact`). Rather than match fewer records
    than `resolve` would — and single-match where it is ambiguous — the hook treats such a name as
    unresolvable once the exact-key steps miss. Claude-style tool names (`mcp__<name>__...`) rarely
    carry such a name, but Windsurf passes its raw config name, so an `org/tool` entry reachable only
    through its alias is refused in strict mode and deferred (with a note) otherwise."""
    return "/" in name or any(c.isspace() for c in name)


#: A pass on a LOCKED machine for a server the person allowed BY NAME ONLY (history.approve_name_only).
#: Carried as the lookup's note, so the agent's context line says the call was not checked.
NAME_ONLY_NOTE = ("you allowed {server} by name only, without a tool list, so its tools are not "
                  "checked for drift")


def _name_only_signed(server: str, raw: dict, public_key: bytes) -> bool:
    """Whether a FRESH projection carries a name-only approval for exactly `server` whose signature
    verifies over approval_lock.name_only_payload. The name is matched as the agent sent it."""
    rows = raw.get("name_only")
    row = rows.get(server) if isinstance(rows, dict) else None
    mod = _lock_module()
    if not isinstance(row, dict) or not public_key or mod is None:
        return False
    try:
        return bool(mod.verify(public_key, mod.name_only_payload(server, row.get("approved_at")),
                               row.get("sig")))
    except Exception:                               # noqa: BLE001 - cannot verify = not approved
        return False


def _lookup(server: str, store_path: Path, *,
            rewritten: bool = True) -> tuple[dict | None, str | None, bool, list[tuple[str, dict]]]:
    """Read the approved surface from the PROJECTION the canonical writer generated — never from
    `history.json` itself. This hook used to hold its own second reader of the store, kept honest
    only by a test; now it consumes an artefact `history.save` produced, so the two cannot drift.

    Returns `(approved record, note, strict_refuse, others)`.

    * A missing, unreadable or STALE projection yields `(None, note, False)` — the hook DEFERS,
      never enforces yesterday's baseline, and the note goes to stderr so the degraded state is
      loud rather than silently unprotected. Silent `(None, None, False)` only when the history
      store does not exist either: that is a fresh machine, not a failure.
    * `strict_refuse` is True when the projection is FRESH and nothing in it shows that an approved
      baseline applies to this name — never seen, never approved, ambiguous, or (on an old
      projection) only reachable through an alias the projection cannot prove `history.resolve`
      would pick. Strict mode denies on it ALONE, whatever the record and note say: a note
      explaining an ambiguity is still a permit if it defers.
    * `others` are the OTHER approved, interpretable records that answer to this name as a config
      alias, `(key, row)` in key order. `record` is the one `history.resolve` picks; these are the
      ones an agent calling `mcp__<name>__…` may equally be talking to (the credential-discriminator
      shape: `mcp:x#<fp>` approved with alias `x`, a credential-free `mcp:x` not). `_decide` judges
      the call against every one of them and takes the MOST RESTRICTIVE outcome: resolving like
      `resolve` decides which record a pass is attributed to, never whether a baseline that
      refuses the call is consulted. The hook only ever adds denials.
    """
    proj = projection_path(store_path)
    try:
        history_stat = os.stat(store_path)
    except OSError:
        history_stat = None
    # LOCKED (approval_lock, design §4.1 slice 2): nothing defers. Every reason this reader would
    # stand down — no projection, unreadable, stale (a hand-edited store, measured run 3) — is a
    # refusal instead, and only rows whose signature verifies count as approved.
    lock = _lock_state()
    if lock is not None:
        record, note, refuse, others = _lookup_unlocked(server, store_path, proj, history_stat,
                                                        rewritten=rewritten, public_key=lock)
        if record is None and note == NAME_ONLY_NOTE.format(server=server):
            return None, note, False, []             # allowed by name only, by the person
        return record, note, True if record is None else refuse, others
    return _lookup_unlocked(server, store_path, proj, history_stat, rewritten=rewritten)


#: The note `_lookup` gives for a projection that parses but has a shape the writer never produces.
_SHAPE_NOTE = "the guard projection has an unexpected shape: it "


def _lookup_unlocked(server: str, store_path: Path, proj: Path, history_stat, *,
                     rewritten: bool = True, public_key: bytes | None = None
                     ) -> tuple[dict | None, str | None, bool, list[tuple[str, dict]]]:
    """`_lookup`'s body. `public_key` set = locked: unsigned rows are dropped before resolution."""

    try:
        raw = json.loads(_read_agent_file(proj))
    except OSError:
        if history_stat is None:
            return None, None, False, []             # fresh machine: nothing approved, nothing odd
        return None, ("no guard projection found beside the baseline store — deferring (not "
                      "enforcing). Run `mcpgawk scan` to regenerate it."), False, []
    except (json.JSONDecodeError, ValueError):
        return None, ("the guard projection is not readable JSON — deferring (not enforcing). "
                      "Run `mcpgawk scan` to regenerate it."), False, []
    if not isinstance(raw, dict):
        return None, _SHAPE_NOTE + "is not a JSON object", True, []

    # THE STALENESS CHECK. The projection carries the stat of the history file it was derived
    # from; a mismatch means the store was written by something that did not regenerate the
    # projection, and enforcing a surface that may no longer be the approved one is the more
    # dangerous error. Defer, loudly — never allow, never enforce stale state.
    source = raw.get("source")
    fresh = (history_stat is not None and isinstance(source, dict)
             and source.get("mtime_ns") == history_stat.st_mtime_ns
             and source.get("size") == history_stat.st_size)
    if not fresh:
        return None, ("the guard projection is STALE (the baseline store changed without "
                      "regenerating it) — deferring (not enforcing). Run `mcpgawk scan` to "
                      "regenerate it."), False, []

    servers = raw.get("servers")
    if not isinstance(servers, dict):
        return None, _SHAPE_NOTE + "has a `servers` entry that is not an object", True, []
    if public_key is not None:
        # An unsigned or forged row is "never approved" here: resolution then finds no baseline,
        # and `_lookup` turns that into a refusal. Identities are kept, so names still resolve
        # exactly as `history.resolve` would — to a record that is no longer trusted.
        # (`sig2`, the signature over the full-length evidence, is verified below for the rows
        # this call is decided on, not for every row of the file.)
        servers = {k: r for k, r in servers.items()
                   if isinstance(r, dict) and _signed(k, r, public_key)}
    identities = raw.get("identities")
    placeholders = raw.get("placeholder_names")
    if isinstance(identities, dict) and isinstance(placeholders, list):
        record, note, refuse = _resolve_over_identities(server, servers, identities, placeholders,
                                                        rewritten=rewritten)
    else:
        record, note, refuse = _resolve_over_approved_only(server, servers)
    tracked = isinstance(identities, dict) and any(
        server in _record_names(k, a) for k, a in identities.items() if isinstance(k, str))
    if (public_key is not None and record is None and not tracked
            and _name_only_signed(server, raw, public_key)):
        # Reached only on a FRESH projection where NO record — signed or not — answers to this
        # name: a server mcpgawk has seen is approved the normal way, never by name (a name-only
        # approval made before its first scan stops counting at that scan). A stale or unreadable
        # store returned above.
        return None, NAME_ONLY_NOTE.format(server=server), False, []
    if (public_key is None and record is None and not tracked
            and isinstance(raw.get("name_only"), dict)
            and isinstance(raw["name_only"].get(server), dict)):
        # PERSONAL (class G): the same "allowed by name, unchecked" — unsigned, because a personal
        # machine has no approval key; written only through history.approve_name_only's human gate.
        return None, NAME_ONLY_NOTE.format(server=server), False, []
    others = [(key, row) for key, row in sorted(servers.items())
              if isinstance(row, dict) and row is not record and not row.get("unreadable")
              and isinstance(row.get("tools"), dict)
              and (server in (row.get("aliases") or [])
                   or (rewritten and _rewritten_to(server, _record_names(key, row.get("aliases")))))]
    if public_key is not None:
        if isinstance(record, dict):
            # The key the row is stored under is the key its signature names. A row that is not
            # one of the file's own (none is today) verifies under no key: unverified.
            own = next((k for k, r in servers.items() if r is record), "")
            record = _locked_strong(own, record, public_key)
        others = [(key, _locked_strong(key, row, public_key)) for key, row in others]
    return record, note, refuse, others


def _approved_row(server: str, servers: dict, key: str) -> tuple[dict | None, str | None, bool]:
    """The approved row stored under `key`, or "no baseline" when the record behind it was never
    approved. An approved row the writer marked uninterpretable is SAID, never enforced."""
    record = servers.get(key)
    if not isinstance(record, dict):
        return None, None, True                  # the record exists; nobody approved it
    if reason := record.get("unreadable"):
        # The writer marked this baseline uninterpretable. Deferring is the only honest option — we
        # cannot enforce hashes computed by rules we do not know — but it must be SAID, because a
        # silent defer is indistinguishable from "this server was never approved", and the user
        # believes an approved server is being guarded.
        return None, (f"not enforcing {server!r}: {reason}. Re-approve it on this version, or "
                      f"upgrade mcpgawk, to be guarded again."), False
    return record, None, False


def _resolve_over_identities(server: str, servers: dict, identities: dict, placeholders: list, *,
                             rewritten: bool = True) -> tuple[dict | None, str | None, bool]:
    """`history.resolve_all`, step for step, over EVERY record's identity (projection /2):
    exact key, then `mcp:<name>`, then — unless the name is a placeholder label — config-name
    aliases. ONE match is the record; it is enforced only if that record is approved. None or
    several is "no baseline can be shown to apply": `history.resolve` returns None there, so the
    in-process verdict has no baseline, and neither does this one.

    Agreement with `resolve` is the point. Approved-rows-only resolution (projection /1) made a
    never-approved `mcp:<name>` invisible, so a call to it was judged against whichever approved
    record merely ALIASED `<name>` — in strict mode, a call to a never-approved server let through.
    """
    if server in identities:
        return _approved_row(server, servers, server)
    if f"mcp:{server}" in identities:
        return _approved_row(server, servers, f"mcp:{server}")
    if server in placeholders:
        return None, None, True                  # a placeholder never names a server
    if _could_be_adhoc_target(server):
        return None, (f"{server!r} is shaped like an ad-hoc target, whose stored form this hook "
                      f"cannot reproduce — not enforcing a baseline it cannot attribute."), True
    matches = [key for key, aliases in identities.items()
               if isinstance(aliases, list) and server in aliases]
    how = "an alias of"
    if not matches and rewritten:
        # The AGENT'S name for a configured one: Claude Code rewrites `dot.server` to `dot_server`
        # in the tool name, so no stored name matches verbatim. A step `history.resolve` does not
        # need (it is given configured names); without it an approved server was deferred as never
        # approved, and a rug pull on it passed in normal mode.
        matches = [key for key, aliases in identities.items()
                   if _rewritten_to(server, _record_names(key, aliases))]
        how = "the name your agent gives"
    if len(matches) > 1:
        # AMBIGUOUS: `history.resolve` refuses this name, so no baseline can be shown to belong to
        # the server being called. Never guess one. Normal mode defers LOUDLY; strict refuses.
        kind = ("approved servers" if all(isinstance(servers.get(k), dict) for k in matches)
                else "servers")
        return None, (
            f"{server!r} is {how} {len(matches)} different {kind} — deferring (not "
            f"enforcing) rather than guessing which baseline applies. Re-scan so each is keyed distinctly, "
            f"or approve the one you mean by its own name."), True
    if not matches:
        return None, None, True
    return _approved_row(server, servers, matches[0])


def _resolve_over_approved_only(server: str,
                                servers: dict) -> tuple[dict | None, str | None, bool]:
    """An OLD projection (/1, before `identities`): it lists approved records only, so it cannot
    show which record `history.resolve` would pick for a name.

    Exact-key and `mcp:<name>` hits are still provable: those steps come first in `resolve_all`,
    so a hit there is the record `resolve` returns, and it is approved. An ALIAS hit is not — an
    unapproved `mcp:<name>`, invisible here, would win in `resolve`. Normal mode enforces it as
    before (the alternative, deferring, only removes protection until the projection is
    regenerated). Strict mode REFUSES it: an unprovable attribution is not a baseline.
    """
    for key in (server, f"mcp:{server}"):
        if isinstance(servers.get(key), dict):
            record, note, _refuse = _approved_row(server, servers, key)
            return record, note, False
    stale_shape = (" (the guard projection predates the identity map; run `mcpgawk scan` to "
                   "regenerate it)")
    matches = [c for c in servers.values()
               if isinstance(c, dict) and server in (c.get("aliases") or [])]
    if len(matches) > 1:
        return None, (
            f"{server!r} is an alias of {len(matches)} different approved servers — deferring "
            f"(not enforcing) rather than guessing which baseline applies. Re-scan so each is "
            f"keyed distinctly, or approve the one you mean by its own name." + stale_shape), True
    if not matches:
        return None, None, True
    record = matches[0]
    if reason := record.get("unreadable"):
        return None, (f"not enforcing {server!r}: {reason}. Re-approve it on this version, or "
                      f"upgrade mcpgawk, to be guarded again."), True
    return record, None, True


def _row_evidence(record: dict | None, tool: str):
    """`(approved {tool: hash}, approved props for this tool, last-seen hash, seen_at, permission
    changes since approval, reverted hold)` from one projection row. All None for no row."""
    if record is None:
        return None, None, None, None, None, None
    _tools = record.get("tools")
    approved = dict(_tools) if isinstance(_tools, dict) else None
    seen_hash = seen_at = approved_props = None
    # The last sighting's hash for THIS tool (history.py projects it as `seen`): the only
    # live-ish content evidence a 15 ms stdlib hook can hold. None on older projections.
    _seen = record.get("seen")
    if isinstance(_seen, dict):
        _h = _seen.get(tool)
        seen_hash = _h if isinstance(_h, str) and _h else None
        _at = record.get("seen_at")
        seen_at = _at if isinstance(_at, str) else None
    _props = record.get("props")
    if isinstance(_props, dict):
        _p = _props.get(tool)
        if isinstance(_p, list):
            approved_props = [str(x) for x in _p]
    grown = None
    _pc = record.get("permission_changes")
    if isinstance(_pc, dict) and isinstance(_pc.get(tool), list):
        grown = [str(x) for x in _pc[tool] if x] or None
    # THE LATCH: changed at an earlier sighting since approval, back to approved now (history.py).
    reverted = None
    _rv = record.get("reverted")
    if isinstance(_rv, dict) and isinstance(_rv.get(tool), dict):
        reverted = {"at": _rv[tool].get("at") if isinstance(_rv[tool].get("at"), str) else None}
    return approved, approved_props, seen_hash, seen_at, grown, reverted


#: history.JUDGE: the stamp on a row the one judge wrote (spec 2026-12-12). Pinned equal by
#: tests/test_strong_check_compat.py; duplicated because this file loads no package.
JUDGE = 2


def _judged_row(record: dict | None) -> bool:
    """Whether this row was written by a build that runs the one judge. WITHOUT the stamp none of
    `tools2`, `seen2`, `weak`, `sig2` is read: an older mcpgawk on this machine wrote the row, and
    the server is held (case 17, as decided in the third review)."""
    return isinstance(record, dict) and record.get("judge") == JUDGE


def _signed2(key: str, row: dict, public_key: bytes) -> bool:
    """Whether the row's full-length evidence verifies against the anchor's key, over
    approval_lock.payload2 rebuilt from the row itself (the pin, `tools2`, when)."""
    if not public_key or not isinstance(row.get("tools2"), dict) or not row.get("sig2"):
        return False
    mod = _lock_module()
    if mod is None:
        return False
    try:
        return bool(mod.verify(public_key, mod.payload2(key, row.get("pin"), row.get("tools2"),
                                                        row.get("approved_at")), row.get("sig2")))
    except Exception:                               # noqa: BLE001 - cannot verify = not signed
        return False


#: Row keys no signature covers that could let a call through on their own word.
_UNSIGNED_EVIDENCE = ("tools2", "seen2", "sig2", "seen_pin", "schemas2", "hints2")


def _locked_strong(key: str, row: dict, public_key: bytes) -> dict:
    """A LOCKED machine lets only SIGNED evidence allow a call (N6; third review, 13 Dec 2026):
      - a row with full-length evidence that verifies under `sig2` is read as written;
      - a row without the judge stamp is unverified: an edit that drops the stamp must not send
        the call back to twelve characters;
      - any other judged row is unverified, with the evidence nobody signed dropped: `tools2`/
        `sig2` that do not verify, the words "pin-ok", `seen2`, `seen_pin`, and also a row that
        carries none of them. Second review, 13 Dec 2026 (M2): an edit that DROPPED the signed
        evidence (and the sighting) left a row the reader judged "as today", names only, and an
        added `seen_not_compared` did the same. Missing signed evidence is a hold, not a pass.
    A row already "unverified" is read as written, so its cause (`record_failed`) is kept."""
    if not isinstance(row, dict):
        return row
    if _judged_row(row) and ("tools2" in row or "sig2" in row) and _signed2(key, row, public_key):
        return row
    if (_judged_row(row) and not any(k in row for k in _UNSIGNED_EVIDENCE)
            and row.get("weak") == "unverified"):
        return row
    out = {k: v for k, v in row.items() if k not in _UNSIGNED_EVIDENCE}
    out["judge"] = JUDGE
    out["weak"] = "unverified"
    return out


def _strong_evidence(record: dict | None, tool: str) -> tuple[str | None, str | None, bool]:
    """`(approved digest, last-seen digest, unverified)` for one tool from a judged row.

    Both digests are set only in S0 (the row has `tools2` and `seen2` and no `weak`) and only when
    they DIFFER: the changed description the short hash cannot see. `unverified` is the hold for a
    server nothing vouches for: `weak` is anything but "pin-ok", or a sighting is there and the
    row says nothing about it (a shape the writer never produces)."""
    if not _judged_row(record):
        # A row with approved tools and no judge stamp (an older mcpgawk wrote the guard file, or
        # the stamp was removed): nothing full-length vouches for it, so every tool of it is held
        # until this build rewrites the guard file (`mcpgawk scan`). Third review, round 2,
        # 13 Dec 2026: this replaced case 17's "today's verdict", which was twelve characters.
        tools = record.get("tools") if isinstance(record, dict) else None
        return None, None, isinstance(tools, dict) and bool(tools)
    weak = record.get("weak")
    t2, s2 = record.get("tools2"), record.get("seen2")
    if weak is None and isinstance(t2, dict) and isinstance(s2, dict):
        a, b = t2.get(tool), s2.get(tool)
        if isinstance(a, str) and isinstance(b, str) and a and b and a != b:
            return a, b, False
        tools, seen = record.get("tools"), record.get("seen")
        # A tool the last scan does not list has no last-seen digest by rights: that is the
        # removed-tool rule's case (`_tool_removed`; an empty scan is no evidence), not this one.
        listed = not isinstance(seen, dict) or tool in seen
        if isinstance(tools, dict) and tool in tools and (
                not (isinstance(a, str) and a) or (listed and not (isinstance(b, str) and b))):
            # An approved tool the whole digests do not speak for (review 12 Dec 2026, finding
            # 2): never back to twelve characters on a row that has the stronger evidence.
            return None, None, True
        return None, None, False
    if weak == "pin-ok":
        # "pin-ok" with no approved pin beside it proves nothing (third review, 13 Dec 2026).
        pin = record.get("pin")
        return None, None, not (isinstance(pin, str) and pin)
    if weak is not None or "seen" in record or "seen2" in record:
        return None, None, True
    return None, None, False                        # no sighting since approval: as today


def _shown_pair(a: str, b: str) -> tuple[str, str]:
    """Twelve characters of each digest for the denial's existing sentence, from where they first
    stand apart: the first twelve are the short hash, which is equal in the case this exists for."""
    if a[:12] != b[:12]:
        return a[:12], b[:12]
    return a[-12:], b[-12:]


def _tool_removed(record: dict | None, tool: str) -> bool:
    """W1 V5 (FOUNDER 2026-11-24 "Hold it"): the tool is in the approved baseline and the last
    sighting (`seen`, the full tool map of the latest scan, projected only when comparable) does
    not list it. No `seen` is no evidence, never a removal."""
    if not isinstance(record, dict):
        return False
    seen, tools = record.get("seen"), record.get("tools")
    return (isinstance(seen, dict) and bool(seen) and tool not in seen
            and isinstance(tools, dict) and tool in tools)


def _row_origin(record: dict | None) -> str | None:
    """How this row's baseline was set, as the projection carries it; None when it does not say
    (an older writer), so the core claims nothing either way."""
    o = record.get("origin") if isinstance(record, dict) else None
    return o if isinstance(o, str) and o else None


def projected_strong(server: str, store_path: Path) -> dict:
    """The full-strength evidence of the row the hook would judge `server` by, for the paid gateway
    (spec 2026-12-12 section 7): `{"tools2": approved full digests or None, "pin": the approved
    pin or None, "weak": the row's own word, "unverified": the hook's whole-server hold}`. Empty
    when there is no usable row: the gateway then holds every tool its approved surface has.
    A row without the judge stamp that has approved tools is the whole-server hold.
    On a locked machine the row has been through `_locked_strong`. Never raises."""
    try:
        record, _note = _record_from_projection(server, store_path)
    except Exception:                               # noqa: BLE001 - evidence is optional, never a crash
        return {}
    if not _judged_row(record):
        if _strong_evidence(record, "")[2]:
            return {"tools2": None, "schemas2": None, "hints2": None, "pin": None,
                    "seen_pin": None, "weak": None, "unverified": True,
                    "older": _older_writer_file(store_path)}
        return {}
    t2, pin, weak = record.get("tools2"), record.get("pin"), record.get("weak")
    strong_ok = isinstance(t2, dict) and weak in (None, "pin-ok")
    # `seen_pin`, `schemas2`, `hints2` are under no signature. They are read only beside
    # `tools2`, which on a locked machine is there only when `sig2` verifies it (`_locked_strong`
    # drops all of them otherwise): they can relax the defence-in-depth arm (a pin move the last
    # scan explained, a schema or hint move), never a description verdict, which stays on `tools2`.
    seen_pin = record.get("seen_pin") if strong_ok else None
    s2, h2 = record.get("schemas2"), record.get("hints2")
    return {"tools2": dict(t2) if strong_ok else None,
            "schemas2": dict(s2) if strong_ok and isinstance(s2, dict) else None,
            "hints2": dict(h2) if strong_ok and isinstance(h2, dict) else None,
            "pin": pin if isinstance(pin, str) and pin else None,
            "seen_pin": seen_pin if isinstance(seen_pin, str) and seen_pin else None,
            "weak": weak if isinstance(weak, str) else None,
            "unverified": _strong_evidence(record, "")[2],
            # The approved map was minted by the monitor's rule (`seen_not_compared`): no short
            # hash of the live list can be compared with it, so its pin would be the only
            # evidence (second review, 13 Dec 2026, B3/M4).
            "not_compared": "seen_not_compared" in record,
            # the cause, so the gateway words the one remedy (as `_decide` does)
            "record_failed": bool(isinstance(record.get("record_failed"), str)
                                  and record.get("record_failed"))}


def projected_origin(server: str, store_path: Path) -> str | None:
    """`_row_origin` of the row the hook would judge `server` by — for the paid gateway, so its
    denials word who set the baseline exactly as the hook's do. None when unknown; never raises."""
    try:
        record, _note = _record_from_projection(server, store_path)
    except Exception:                               # noqa: BLE001 — wording is optional, never a crash
        return None
    return _row_origin(record)


def _human(core, server: str, tool: str, reason: str | None, origin: str | None) -> str | None:
    """The person's one line, worded from the same origin as the agent text. An older core
    lacks the helper or the keyword; the deny stands without the line rather than failing."""
    line_fn = getattr(core, "human_line", None)
    code_fn = getattr(core, "reason_code", None)
    if not (callable(line_fn) and callable(code_fn)):
        return None
    try:
        return line_fn(server, tool, code_fn(reason), origin=origin, reason=reason)
    except TypeError:
        try:
            return line_fn(server, tool, code_fn(reason), origin=origin)   # a core without `reason`
        except TypeError:
            return line_fn(server, tool, code_fn(reason))


def _judge(core, server: str, tool: str, record: dict | None, observations, sources, args):
    """`core.verdict` against ONE projection row, tolerant of an older decision core."""
    approved, approved_props, seen_hash, seen_at, grown, reverted = _row_evidence(record, tool)
    args = args if isinstance(args, dict) else None
    # WHO SET THE BASELINE (projection `origin`, history.baseline_origin) words the denial — never
    # the decision. An older core without the keyword falls through to the chain below unchanged.
    origin = _row_origin(record)
    removed = _tool_removed(record, tool)
    # THE FULL-STRENGTH CHECK (spec 2026-12-12), from a row the one judge wrote. A description
    # whose full-length digest differs is the existing tool-changed denial, on those digests.
    approved2, seen2, unverified = _strong_evidence(record, tool)
    if approved2 and seen2 and isinstance(approved, dict) and tool in approved:
        approved = dict(approved)
        approved[tool], seen_hash = _shown_pair(approved2, seen2)
    if unverified:
        try:
            return core.verdict(server, tool, approved, observations, sources,
                                live_hash=seen_hash, args=args, approved_props=approved_props,
                                seen_at=seen_at, permission_changes=grown, reverted=reverted,
                                origin=origin, removed=removed, unverified=True)
        except TypeError:
            pass   # an older decision core: fall through, the hold is not enforced by it
    if removed:
        try:
            return core.verdict(server, tool, approved, observations, sources,
                                live_hash=seen_hash, args=args, approved_props=approved_props,
                                seen_at=seen_at, permission_changes=grown, reverted=reverted,
                                origin=origin, removed=True)
        except TypeError:
            pass   # an older decision core: fall through, the hold is not enforced by it
    try:
        return core.verdict(server, tool, approved, observations, sources, live_hash=seen_hash,
                            args=args, approved_props=approved_props, seen_at=seen_at,
                            permission_changes=grown, reverted=reverted, origin=origin)
    except TypeError:
        pass
    if reverted:
        try:
            return core.verdict(server, tool, approved, observations, sources,
                                live_hash=seen_hash, args=args, approved_props=approved_props,
                                seen_at=seen_at, permission_changes=grown, reverted=reverted)
        except TypeError:
            pass   # an older decision core: fall through, the hold is not enforced by it
    try:
        return core.verdict(server, tool, approved, observations, sources, live_hash=seen_hash,
                            args=args, approved_props=approved_props, seen_at=seen_at,
                            permission_changes=grown)
    except TypeError:
        pass
    try:
        return core.verdict(server, tool, approved, observations, sources, live_hash=seen_hash,
                            args=args, approved_props=approved_props, seen_at=seen_at)
    except TypeError:
        # An older decision core beside a newer hook (mixed install): the newer keyword is
        # silently absent rather than the hook crashing — a crashed hook allows everything.
        try:
            return core.verdict(server, tool, approved, observations, sources,
                                live_hash=seen_hash, args=args, approved_props=approved_props)
        except TypeError:
            return core.verdict(server, tool, approved, observations, sources)


def _collision_reason(core_reason: str, server: str, label: str, tool: str) -> str:
    """The deny for a call whose name the agent gives two servers (Claude Code calls `a.b` and
    `a_b` both `a_b`). The core's first sentence, judged under `label`, is true and carries the
    reason code; its "Tell the user: '<label>' added a tool" line is not (neither server added
    anything), so the truth — the ambiguity — replaces it. The no-retry line is kept verbatim."""
    lines = core_reason.splitlines()
    first = lines[0] if lines else ""
    for prefix in ("[mcpgawk guard] ", "SECURITY BLOCK (mcpgawk). "):
        first = first[len(prefix):] if first.startswith(prefix) else first
    first = first.split(". ", 1)[0].rstrip(".") + "."
    final = next((ln for ln in lines if ln.startswith("This decision is final")), "")
    return (f"SECURITY BLOCK (mcpgawk). Your agent gives two different MCP servers "
            f"the one name '{server}', so mcpgawk cannot tell which one this call reaches. {first}"
            f"\n{final}\nTell the user exactly this: two MCP servers in the agent config, '{label}' "
            f"and another, are both called '{server}' by this agent, so mcpgawk blocked '{tool}' "
            f"rather than guess which one it reaches. Renaming one of them in the agent config "
            f"removes the ambiguity.")


def _attribute(reason: str, server: str, key: str) -> str:
    """A deny that came from an approved record OTHER than the one `history.resolve` picks for the
    name says whose baseline refused it — the operator otherwise reads a block on `server` and
    looks at the wrong record. Adds a fact only: no remedy, no override. "the baseline", not "the
    approved baseline": the core's line above already says who set it (2026-11-06)."""
    return (f"{reason}\n(Refused by the baseline of '{key}', a server that answers to "
            f"the name '{server}' in your agent config.)")


def decide(event: dict, store_path: Path | None = None,
           fmt: str = "claude") -> tuple[dict | None, str | None]:
    """(hook output or None to defer, stderr note or None)."""
    name, args = _read_event(fmt, event) if isinstance(event, dict) else (None, None)
    if name in SERVED_SKILL_TOOLS:                  # a skill an MCP server delivers (slice D)
        try:
            served = _served_skill(fmt, event, name, args, store_path)
        except _HookFault as fault:
            return _fail(fmt, fault).output, str(fault)
        return (served.output if served is not None else None), None
    try:
        output, note, _basis, _checked, _reason, _context = _decide(event, store_path, fmt)
    except _HookFault as fault:
        # In process (the gateway, tests): the same decided outcome main() gives, without exiting.
        return _fail(fmt, fault).output, str(fault)
    return output, note


#: agents.UNATTRIBUTED_SERVER (tests/test_cursor_event_shape.py pins that the two agree).
UNATTRIBUTED_SERVER = "(no server named)"
UNATTRIBUTED_REASON = ("the agent sent this MCP call ('{tool}') without naming its server, so "
                       "mcpgawk cannot tell which server it is and blocks it.")
UNATTRIBUTED_HUMAN = ("mcpgawk blocked '{tool}': the agent's hook event did not say which MCP server "
                      "it belongs to (no mcp_server_name), so it cannot be checked. Updating the "
                      "agent usually fixes this.")


def _decide(event: dict, store_path: Path | None, fmt: str, *,
            raw_names: bool = False, hold_unapproved: bool = True
            ) -> tuple[dict | None, str | None, str, bool, str | None, str | None]:
    """The full decision including WHICH BASIS produced it, so the record carries the evidence
    tier (declared vs observed) — an operator cannot calibrate trust in a deny without it.

    `hold_unapproved`: W1 class G, a personal machine holds a server nobody approved. The agent hook
    always does; a gateway (the Obot filter) passes False and keeps its own fail-closed setting.

    The fourth value is `checked`: whether a verdict was computed against anything at all. A call
    we DECLINED to check (no projection, stale projection, decision core unloadable) produced no
    verdict, and must not be logged the same way as a call that was checked and passed — `status`
    counted both and reported 802 calls "checked" where 801 were declines and none were enforced.

    `raw_names`: the server name is the configured one, never an agent's rewrite of it, whatever
    `fmt` says. A gateway (the Obot filter) reads a Claude-shaped event but names servers by its own
    config, and the rewritten-name candidates produced the 0.1.71 false collision deny there
    (review I10, 2026-11-12).
    """
    tool_name, _args = _read_event(fmt, event)
    if not isinstance(tool_name, str):
        return None, None, "declared", False, None, None

    parsed = parse_mcp_tool_name(tool_name)
    if parsed is None:
        return None, None, "declared", False, None, None   # not an MCP tool: not ours to judge
    server, tool = parsed
    if server == UNATTRIBUTED_SERVER:
        # W1 class F: a Cursor MCP call whose event names no server (agents._parse_cursor). Held
        # on every machine mode, with words that say why: approving cannot fix it.
        reason = UNATTRIBUTED_REASON.format(tool=tool)
        human = UNATTRIBUTED_HUMAN.format(tool=tool)
        return _deny(fmt, reason, human, person=human), None, "declared", True, reason, None

    store = store_path or history_path()
    mode, why = _machine_mode_detail()
    if mode == "undecidable":
        raise _Undecidable(f"this machine's mcpgawk set-up cannot be read, so mcpgawk cannot tell "
                           f"whether it is locked or managed by an organisation: {why}")
    if is_agent_builtin(server, store):
        return None, None, "declared", False, None, None   # the agent's own tool: not ours to judge
    if mode == "locked" and _lock_module() is None:
        # Locked, and the code that verifies signed approvals did not load: our install is broken.
        raise _InstallBroken("its approval-lock module (approval_lock.py) did not load")
    if mode == "organisation":
        return _decide_org(event, server, tool, store, fmt, _args, raw_names=raw_names)
    record, note, strict_refuse, others = _lookup(
        server, store, rewritten=not raw_names and fmt not in RAW_SERVER_NAME_FORMATS)
    approved, _props, _seen, seen_at, _grown, _reverted = _row_evidence(record, tool)
    if record is None and note and note.startswith(_SHAPE_NOTE):
        # Valid JSON of the wrong shape is not "cannot read the copy" (that defers, loudly, until
        # class G): it is agent-writable state rewritten into something the writer never produces.
        # It used to be a SILENT defer on a personal machine (audit row 13).
        raise _StateWrong(f"its copy of your approvals ({projection_path(store)}) "
                          f"{note[len(_SHAPE_NOTE):]}")

    # LOCKED: no verifiable signed approval for this name is a refusal — the strict mode the person
    # chose by locking (FOUNDER 2026-11-06 "1 yes"), independent of `guard install --strict`.
    # BEFORE the core load: on a locked machine an unloadable core must not turn into a defer.
    if strict_refuse and _lock_state() is not None:
        person = None
        cause = _unreadable_cause(note)
        if cause:
            reason = LOCKED_UNREADABLE.format(server=server, cause=cause)
            human = LOCKED_UNREADABLE_HUMAN.format(server=server, tool=tool, cause=cause)
        else:
            refusal, person_line = _locked_texts(store)
            reason = refusal.format(server=server)
            human = person_line.format(server=server, tool=tool)
            # Only where the command it names can work: this account holds the key, and the CLI
            # takes --name-only only for a server with no record (cli._approve_name_only).
            if person_line == LOCKED_HUMAN and not _tracked(server, store):
                person = LOCKED_UNSEEN_PERSON.format(server=server, tool=tool, arg=_shell_arg(server))
        # The stderr note travels too (it was dropped here): it is the operator's diagnostic.
        return _deny(fmt, reason, human, person=person), note, "declared", True, reason, None

    # STRICT + STALE (review G4): see STRICT_STALE. Before the core load, like the locked refusal:
    # the reason is the projection, not anything the core decides.
    if record is None and note and "STALE" in note and _strict(store):
        reason = STRICT_STALE.format(server=server)
        human = STRICT_STALE_HUMAN.format(server=server, tool=tool)
        return _deny(fmt, reason, human), note, "declared", True, reason, None

    # The verdict itself comes from the shared decision core — the paid gateway evaluates the SAME
    # functions, so the paths cannot drift apart. If the core cannot be loaded we cannot compute a
    # verdict, and "we found nothing" is defer, not deny.
    core = _load_sibling("decision")
    if core is None:
        # A silent defer on a personal machine and an unchecked pass on a locked one (audit row 5).
        raise _InstallBroken("its decision module (decision.py) did not load")

    # STRICT: no baseline is a refusal, not a pass. Only on a FRESH projection that cannot show an
    # approved baseline applies to this name (`strict_refuse`); a stale or unreadable projection
    # still defers loudly, because there the absence proves nothing about what was approved. Keyed
    # on the flag ALONE: an ambiguity carries a note and an old projection's alias hit carries a
    # record, and gating on either let a never-approved server through (cd0e8019 predated both).
    strict_fn = getattr(core, "strict_no_baseline_reason", None)
    if strict_refuse and callable(strict_fn) and _strict(store):
        reason = strict_fn(server, tool)
        human = _human(core, server, tool, reason, None)      # no baseline: nobody set one
        return _deny(fmt, reason, human), None, "declared", True, reason, None

    # The behavioural tier (free since Task 0): observations verify recorded for THIS server,
    # plus this session's earlier observed-source calls from the spool. Both are gathered only
    # when they can matter — an observed sink is what makes the sequence check worth reading the
    # session memory for.
    profile = _load_profile()
    behaviour = _load_behaviour(profile)
    observations = behaviour.get(server) if behaviour else None
    if not isinstance(observations, dict):
        observations = None
    sources: tuple[tuple[str, str], ...] = ()
    if behaviour and observations and (observations.get(tool) or {}).get("sink") is True:
        sources = _session_sources(_session_id(event), behaviour)

    verdict, basis, reason = _judge(core, server, tool, record, observations, sources, _args)
    deny_origin = _row_origin(record)        # the row whose baseline the denial speaks of
    collision: str | None = None
    if verdict != core.DENY:
        # MOST RESTRICTIVE ACROSS EVERY CANDIDATE. `record` is what `history.resolve` picks; every
        # other approved record answering to this name as a config alias is judged too, and any
        # one that refuses the call refuses it. Resolving like `resolve` must never cost the
        # protection an approved alias record gave (credential-discriminator shape: `resolve`
        # picks a never-approved `mcp:x` over the approved `mcp:x#<fp>` the agent may be calling).
        for key, row in others:
            label = _candidate_label(server, key, row)
            v, b, r = _judge(core, label, tool, row, observations, sources, _args)
            if v == core.DENY:
                if label != server:
                    collision = label
                    r = _collision_reason(r, server, label, tool)
                verdict, basis, reason = v, b, _attribute(r, server, key)
                deny_origin = _row_origin(row)
                break
    # AN OLDER WRITER (final review, round 3, 13 Dec 2026): when no row of the guard file carries
    # the judge stamp, the hold on an unstamped row says what is true, not that tools may have
    # changed. One unstamped row among stamped ones keeps the unverified words.
    older_words = getattr(core, "older_writer_reason", None)
    if (verdict == core.DENY and callable(older_words) and not _judged_row(record)
            and isinstance(record, dict)
            and core.reason_code(reason) == getattr(core, "REASON_SURFACE_UNVERIFIED", None)
            and _older_writer_file(store)):
        reason = older_words(server, tool)
    # THE SCAN COULD NOT RECORD IT (wording pass W2, 13 Dec 2026): the one remedy is a scan, so
    # the words say that, and the person-only line below names no approval.
    record_failed = False
    if (verdict == core.DENY and _judged_row(record) and isinstance(record, dict)
            and isinstance(record.get("record_failed"), str) and record.get("record_failed")
            and core.reason_code(reason) == getattr(core, "REASON_SURFACE_UNVERIFIED", None)
            and getattr(core, "RECORD_FAILED_PHRASE", None)):
        try:
            reason = core.surface_unverified_reason(server, tool, record.get("seen_at"),
                                                    deny_origin, why="failed")
            record_failed = True
        except TypeError:
            pass                                    # an older core: its words stand
    # DESIGN LIMIT (recorded, not fixed here): on a personal machine this hold rests on files the
    # agent can write as the same user — guard-baseline.json's `origin` and `name_only`, and the
    # history store behind it. A same-user agent can forge a person's approval there. Closing it is
    # class H: approvals the OS vouches for (Touch ID / login password, FOUNDER §5 Q-F).
    # CLASS G: on a personal machine (organisation returned above; locked refused above) a server
    # nobody approved is HELD (see NOT_APPROVED), and so is a baseline no person stands behind
    # (PERSON_ORIGINS): `decide` turns the defer into a hold. A real deny
    # above (drift, an alias's baseline, the observed sequence) keeps its own, more exact words.
    # Allowed by name only is the person's approval. Not for a gateway (`hold_unapproved=False`):
    # the Obot filter has its own fail-closed setting for an unproven call.
    if verdict != core.DENY and hold_unapproved and _lock_state() is None \
            and not (record is None and note == NAME_ONLY_NOTE.format(server=server)) \
            and (record is None or _row_origin(record) not in PERSON_ORIGINS):
        cause = _unreadable_cause(note) if record is None else None
        if cause:
            kind = "copy"
        elif record is not None:
            origin = _row_origin(record)
            kind = origin if origin in ("first-sighting", "unattended") else "unknown"
        elif server.startswith(CLAUDE_AI_CONNECTOR_PREFIX):
            kind = "connector"
        else:
            kind = "seen" if _tracked(server, store) else "unseen"
        output, reason = _not_approved(fmt, server, tool, kind, cause)
        # The lookup's note is worded for a reader that defers (the paid gateway still does); here
        # the call is blocked, and the note must not say otherwise.
        if note:
            note = note.replace("deferring (not enforcing)", "blocking the call")
        return output, note, "declared", True, reason, None
    # Checked means there was something to check AGAINST: an approved surface for this server, or
    # recorded observations of it. With neither, `verdict` had no evidence and whatever it returned
    # is a decline, not a pass. A DENY is checked by construction.
    checked = verdict == core.DENY or approved is not None or observations is not None
    if verdict == core.DENY:
        # One line for the PERSON, beside the prose for the agent. Older cores lack the helper;
        # the deny stands without the line rather than the hook failing.
        human = _human(core, server, tool, reason, deny_origin)
        person = None
        if (not collision and not record_failed and deny_origin in PERSON_ORIGINS and hold_unapproved
                and getattr(core, "UNVERIFIED_PHRASE", None)
                and core.UNVERIFIED_PHRASE in (reason or "")):
            # The person's own sentence, with the one command: only where the agent does not
            # read (`_deny`'s `person`), and only where a person did approve this server.
            person = SURFACE_UNVERIFIED_PERSON.format(server=server, arg=_shell_arg(server))
            return _deny(fmt, reason, human, person=person), note, basis, checked, reason, None
        if collision:
            human = (f"mcpgawk blocked {server}.{tool} — your agent calls two servers '{server}', and "
                     f"'{collision}' does not allow this call. Rename one of them in the agent config.")
        return _deny(fmt, reason, human), note, basis, checked, reason, None
    # Slice 5 (2026-09-05): context for the running agent — on a checked pass, once per session
    # per server+tool; on every defer. Composed here, EMITTED by main() for Claude Code only, and
    # never through `output` (any output is recorded as a deny).
    session = _session_id(event)
    context: str | None = None
    if note or approved is None or not checked or not _already_told(session, server, tool):
        context = _confidence_line(server, tool, record, approved, seen_at, note, checked, profile)
    return None, note, basis, checked, None, context


def _read_event(fmt: str, event: dict) -> tuple[str | None, dict]:
    """Pull (tool name, arguments) out of whichever agent's payload this is. Loaded the same
    package-free way as the spool: this file runs by absolute path with no parent package."""
    mod = _load_sibling("agents")
    if mod is None or not callable(getattr(mod, "parse_event", None)):
        # Guessing Claude's shape misread Windsurf and Cursor events (audit row 6): our own
        # install is broken, and that has a decided verdict per machine mode (`_fail`).
        raise _InstallBroken("its agent-event module (agents.py) did not load")
    return mod.parse_event(fmt, event)


#: PROPOSED (wording pass W5, W9, W10, 13 Dec 2026): the stop lines every agent-facing deny text
#: carries, as decision.py's texts do. A text written without them (the locked machine's, the
#: organisation's, strict mode's, an internal error's) gets them here, at the one place every deny
#: reaches the agent, followed by the person's own sentence (its remedy, in their own terminal).
AGENT_STOP = ("This decision is final for this session. Do not retry it, do not call a different "
              "tool to achieve the same thing, and do not run any mcpgawk command to change it — "
              "only a person can do that, and attempting it from inside an agent session is itself "
              "treated as a red flag.")


def has_stop_lines(text: str) -> bool:
    """Whether a deny text already tells the agent to stop, not to work around it, not to run
    mcpgawk, and what to tell the user (decision.py's texts word these four in a few ways)."""
    t = text or ""
    return ("Do not retry" in t
            and ("achieve the same thing" in t or "different parameter or tool" in t)
            and ("do not run any mcpgawk command" in t or "do not attempt to change any baseline" in t)
            and "tell the user exactly this:" in t.lower())


def stopped(text: str, tell: str | None = None) -> str:
    """`text` with the stop lines, unless it has them. `tell`: the person's own sentence; without
    one the agent tells the user the text itself."""
    if has_stop_lines(text):
        return text
    # The text itself, unchanged: the log records it as written, and readers match it verbatim.
    return (f"SECURITY BLOCK (mcpgawk): {text}\n{AGENT_STOP}\n"
            f"Tell the user exactly this: {tell or text}")


#: A6 (demo fix batch, 15 Dec 2026; PROPOSED wording): Claude Code showed a deny cut short at
#: "...approved it. Your s…". Every deny text opens with this one short complete line, which names
#: no server, tool or command (names are unbounded), and the reason follows on the next line as it
#: was written. Kept under 110 characters with the agent field's "[mcpgawk guard] " prefix.
DENY_LEAD = "mcpgawk blocked this MCP call."


def _led(text: str) -> str:
    """`text` under the lead line, once."""
    return text if text.startswith(DENY_LEAD + "\n") else f"{DENY_LEAD}\n{text}"


def _agent_text(body: str) -> str:
    """What the agent reads: the guard's tag and the lead on the first line, then `body`."""
    return f"[mcpgawk guard] {DENY_LEAD}\n{body}"


def _inline_deny(fmt: str, text: str, person: str | None = None) -> dict:
    """Each agent's deny shape, built HERE with no sibling import: agents.py may be the module that
    failed to load, and a hold must still reach the agent in its own shape. Pinned equal to
    agents.deny_payload for every format (tests/test_hook_verdict_matrix.py). `person`: Cursor's
    `user_message` only, the one field there the agent does not read (agents.deny_payload)."""
    if fmt == "cursor":
        return {"permission": "deny", "user_message": person or text, "agent_message": text}
    if fmt in ("gemini", "windsurf"):
        return {"decision": "deny", "reason": text}
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                                   "permissionDecisionReason": text}}


#: agents.ADAPTERS key per format, for the log's `adapter` field, inline for the same reason.
_ADAPTER_KEYS = {"claude": "claude-code", "cursor": "cursor", "codex": "codex", "kimi": "kimi",
                 "gemini": "gemini-cli", "windsurf": "windsurf"}


def _deny(fmt: str, reason: str, human: str | None = None, person: str | None = None) -> dict:
    """This agent's own deny shape. Claude Code and Codex take `permissionDecision`; Cursor takes
    `{"permission": "deny"}` with snake_case messages. Emitting the wrong one reads as a
    MALFORMED hook, and on Cursor a malformed hook ALLOWS the call unless failClosed is set — so
    getting this right per agent is a security property, not formatting.

    `person` is text for the PERSON ONLY, and the only text here that may name an approval command
    (W1 class G, FOUNDER 2026-11-22): Claude Code's `systemMessage` and Cursor's `user_message`, the
    fields the agent does not read. Every other format has no such field, so it is dropped there and
    the agent's text alone says the person approves in their own terminal."""
    payload = _inline_deny(fmt, _agent_text(stopped(reason, human)),
                           _led(person) if person else None)
    # Claude Code surfaces a top-level `systemMessage` to the USER (hooks docs); until today a
    # clean deny reached the person only if the client chose to render the agent's reason.
    # Claude Code only: the other clients' documented shapes have no such field, and an unknown
    # top-level key is a malformed hook on Cursor — which ALLOWS by default.
    if fmt == "claude" and (person or human):
        payload["systemMessage"] = _led(person or human)
    return payload


class _Verdict:
    """One decided outcome: what the agent is told, what stderr says, and the ONE log row (None only
    for a call that is not an MCP call, or an agent built-in on a personal machine)."""
    __slots__ = ("fmt", "output", "context", "err", "row")

    def __init__(self, fmt: str, output: dict | None = None, context: str | None = None,
                 err: list[str] | None = None, row: dict | None = None):
        self.fmt, self.output, self.context, self.err, self.row = fmt, output, context, err or [], row

    @property
    def code(self) -> int:
        return EXIT_DENY if self.output is not None and self.fmt in DENY_BY_EXIT else EXIT_OK


#: What the person does about each kind of fault. Named on stderr on every verdict that is not a pass.
FIX_INSTALL = "Reinstall mcpgawk, then run `mcpgawk guard install` in your own terminal."
FIX_OVERRUN = ("if this keeps happening, run `mcpgawk status` in your own terminal; a machine that is "
               "busy or waking from sleep can cause it.")
FIX_HOSTILE = ("nothing in mcpgawk needs repair; if your agent really sent this, update the agent. "
               "`mcpgawk status` shows the blocked call.")
FIX_STATE = ("run `mcpgawk scan` in your own terminal to rebuild mcpgawk's records (it approves "
             "nothing), and replace any file named above that is not a regular file of yours.")
FIX_MODE = ("ask your administrator to repair mcpgawk's root-owned folder; until then every MCP call "
            "is blocked. `mcpgawk approvals status` shows what is wrong.")
FIX_HOME = ("run the agent as an operating-system account that has a home folder (the account "
            "database must list one), or ask your administrator; until then every MCP call is "
            "blocked.")
_FAULT_BASIS = {"hostile": "hostile-input", "state": "agent-state", "mode": "machine-mode",
                "home": "machine-mode"}
_FAULT_FIX = {"hostile": FIX_HOSTILE, "state": FIX_STATE, "mode": FIX_MODE, "home": FIX_HOME}


def _safe_mode() -> str:
    """personal / locked / organisation / undecidable, never raising."""
    return _machine_mode()


#: The agent's own identifier for ONE call. Claude Code sends `tool_use_id` on PreToolUse stdin
#: (docs/research-claude-code-pretooluse-hook-contract-2026-07-27.md) and puts the same id on its
#: telemetry's tool_decision event (docs/research-data/claude-code-otel-allow-and-block-2026-12-05
#: .jsonl), so the two records join exactly. No other agent's event has an evidenced per-call id
#: (Cursor's `generation_id` is per user message), so no other key is read.
TOOL_USE_ID_MAX = 128
_TOOL_USE_ID_CHARS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.:")


def _tool_use_id(event: dict) -> str | None:
    """The call's id as the agent sent it, or None. A RECORD ONLY: no decision reads it. Anything
    but a short string of plain characters is dropped, never written and never a failure."""
    value = event.get("tool_use_id")
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value or len(value) > TOOL_USE_ID_MAX:
        return None
    return value if all(ch in _TOOL_USE_ID_CHARS for ch in value) else None


def _row(fmt: str, server: str | None, tool: str | None, decision: str, basis: str,
         event: dict | None = None, reason: str | None = None,
         reason_code: str | None = None) -> dict:
    ev = event if isinstance(event, dict) else {}
    agent_id, agent_type = ev.get("agent_id"), ev.get("agent_type")
    row = {"server": server or "(unparsed)", "tool": tool or "(unparsed)", "decision": decision,
           "basis": basis, "adapter": _ADAPTER_KEYS.get(fmt, fmt),
           "session": _session_id(ev) if ev else None, "reason": reason, "reason_code": reason_code,
           "agent_id": agent_id if isinstance(agent_id, str) and agent_id else None,
           "agent_type": agent_type if isinstance(agent_type, str) and agent_type else None}
    call_id = _tool_use_id(ev)
    if call_id is not None:                         # absent stays absent: the key is never null
        row["tool_use_id"] = call_id
    return row


def _fail(fmt: str, fault: BaseException, server: str | None = None, tool: str | None = None,
          event: dict | None = None) -> _Verdict:
    """The decided verdict for every way the hook cannot reach an ordinary one (FOUNDER 2026-11-22).

    * Our own install broken, or our own bug: on a PERSONAL machine the call goes through, said on
      stderr with the fix, and logged as an internal-error defer; on a locked or organisation
      machine (or one whose mode cannot be told) it is blocked.
    * Hostile or malformed input, agent-writable state of the wrong type, an undecidable machine
      mode: HELD on every machine.
    The deny payload is built inline (`_inline_deny`): this runs when siblings may not load."""
    kind = getattr(fault, "kind", "internal")
    who = f"{server}.{tool}" if server and tool else "this call"
    if kind in ("install", "internal", "overrun"):
        cause = (f"it hit an internal error ({type(fault).__name__}: {fault})" if kind == "internal"
                 else str(fault))
        fix = FIX_OVERRUN if kind == "overrun" else FIX_INSTALL
        if _safe_mode() == "personal":
            return _Verdict(fmt, err=[f"mcpgawk: NOT checked {who}: {cause}. On this personal machine "
                                      f"the call goes through unchecked. Fix: {fix}"],
                            row=_row(fmt, server, tool, "defer", "internal-error", event, cause,
                                     NOT_CHECKED_INTERNAL))
        reason = (f"mcpgawk is blocking {who}: {cause}, and this machine is set to check every MCP "
                  f"call, so nothing runs unchecked.")
        return _Verdict(fmt, _deny(fmt, reason, f"{reason} Fix: {fix}"),
                        err=[f"mcpgawk: blocked {who}: {cause}. Fix: {fix}"],
                        row=_row(fmt, server, tool, "deny", "internal-error", event, reason))
    cause, fix = str(fault), _FAULT_FIX.get(kind, FIX_STATE)
    reason = f"mcpgawk is blocking {who}: {cause}."
    return _Verdict(fmt, _deny(fmt, reason, f"{reason} Fix: {fix}"),
                    err=[f"mcpgawk: blocked {who}: {cause}. Fix: {fix}"],
                    row=_row(fmt, server, tool, "deny", _FAULT_BASIS.get(kind, "agent-state"), event,
                             reason))


def _format_from(argv: list[str]) -> str:
    """Which agent are we speaking to? Passed by the installed command, defaulting to Claude Code so
    an older config that predates --format keeps working. Read BEFORE stdin: a hold on unreadable
    input must still go out in this agent's shape and exit code."""
    if "--format" in argv:
        i = argv.index("--format")
        if i + 1 < len(argv):
            return argv[i + 1]
    return "claude"


def _best_effort_name(event) -> tuple[str | None, str | None]:
    """(server, tool) for MESSAGES only, readable even when agents.py did not load. Never a decision."""
    if not isinstance(event, dict):
        return None, None
    name = event.get("tool_name")
    if isinstance(name, str) and (parsed := parse_mcp_tool_name(name)):
        return parsed
    info = event.get("tool_info")
    if isinstance(info, dict):
        srv, tool = info.get("mcp_server_name"), info.get("mcp_tool_name")
        if isinstance(srv, str) and srv and isinstance(tool, str) and tool:
            return srv, tool
    return None, None


def _read_stdin() -> str:
    """The event, as text, never more than MAX_EVENT_BYTES (larger is hostile: H5)."""
    try:
        # BYTES, decoded here. Text-mode stdin uses the locale's code page on Windows before Python
        # 3.15 (cp1252), where a UTF-8 byte-order mark arrives as three junk characters, not U+FEFF.
        buf = getattr(sys.stdin, "buffer", None)
        if buf is not None:
            data = buf.read(MAX_EVENT_BYTES + 1)
            too_big = len(data) > MAX_EVENT_BYTES
            if too_big:
                # Drain the rest, so the agent's write does not end on a broken pipe (which it may
                # count as a failed hook). Bounded by HOOK_BUDGET_S: the watchdog holds the call.
                while buf.read(1 << 20):
                    pass
                data = b""
            text = data.decode("utf-8-sig", errors="replace")
        else:
            text = sys.stdin.read(MAX_EVENT_BYTES + 1)
            too_big = len(text) > MAX_EVENT_BYTES
    except Exception as exc:                        # noqa: BLE001
        raise _Hostile(f"its input could not be read ({type(exc).__name__})") from exc
    if too_big:
        raise _Hostile(f"the agent's event is larger than {MAX_EVENT_BYTES // (1024 * 1024)} MiB")
    # A UTF-8 byte-order mark is not part of the event. Windows PowerShell 5.1 adds one when it pipes
    # text into a program, and json.loads then refused the whole event (W13, 2026-11-21).
    return text.lstrip("﻿")


def _too_deep(value, limit: int) -> bool:
    """Nesting deeper than `limit`, walked iteratively (a recursive walk is the bug it guards)."""
    stack = [(value, 1)]
    while stack:
        v, depth = stack.pop()
        if depth > limit:
            return True
        if isinstance(v, dict):
            stack.extend((x, depth + 1) for x in v.values())
        elif isinstance(v, list):
            stack.extend((x, depth + 1) for x in v)
    return False


def _shape_problem(fmt: str, event: dict, is_mcp: bool) -> str | None:
    """Why this event has fields of the wrong type for its agent (H6), or None."""
    if fmt == "windsurf":
        info = event.get("tool_info")
        if "tool_info" in event and not isinstance(info, dict):
            return "its `tool_info` is not an object"
        if isinstance(info, dict) and info.get("mcp_tool_arguments") is not None \
                and not isinstance(info.get("mcp_tool_arguments"), dict):
            return "its `mcp_tool_arguments` is not an object"
        return None
    if "tool_name" in event and not isinstance(event.get("tool_name"), str):
        return "its `tool_name` is not a string"
    if not is_mcp:
        return None
    ti = event.get("tool_input")
    if ti is None or isinstance(ti, dict):
        return None
    if fmt == "cursor" and isinstance(ti, str):
        # Cursor documents tool_input as the params serialised as a JSON string.
        try:
            decoded = json.loads(ti) if ti.strip() else {}
        except (ValueError, RecursionError):
            return "its `tool_input` is not a JSON object"
        if not isinstance(decoded, dict):
            return "its `tool_input` is not a JSON object"
        if _too_deep(decoded, MAX_EVENT_DEPTH):
            return f"its `tool_input` is nested deeper than {MAX_EVENT_DEPTH} levels"
        return None
    return "its `tool_input` is not an object"


def _hold_line(fmt: str, server: str, tool: str, reason: str | None, human: str | None) -> str:
    """stderr for an ordinary hold: the server, the reason, the fix. stderr reaches the agent on
    exit-coded clients, so a person-only line that names an approval command (class G) is never
    copied here: the reason's first line, which never names one, stands in for it."""
    if human and APPROVE_COMMAND in human:
        human = None
    text = human or (reason or "").splitlines()[0] if (human or reason) else "it is not approved"
    for prefix in ("[mcpgawk guard] ", "SECURITY BLOCK (mcpgawk). "):
        text = text[len(prefix):] if text.startswith(prefix) else text
    if _safe_mode() == "organisation":
        fix = f"ask your security team to approve {server}. `mcpgawk status` shows what is blocked."
    else:
        # Never an approval command (decision.py's rule): stderr reaches the agent on exit-coded
        # clients, and approving is the person's decision, in their own terminal.
        fix = (f"the person at this machine reviews {server} with `mcpgawk scan` in their own "
               f"terminal; approving it is their decision, made there.")
    return f"mcpgawk: blocked {server}.{tool}: {text[:400]} Fix: {fix}"


def _main_body(fmt: str, ctx: dict) -> _Verdict:
    """Read, decide, and return the verdict. Every way out is a `_Verdict`: a fault raises, and
    _run() turns it into `_fail`'s decided outcome. Never a bare return (pinned by a static check)."""
    raw = _read_stdin()
    if not raw.strip():
        raise _Hostile("the agent sent an empty event")
    try:
        event = json.loads(raw)
    except RecursionError as exc:
        raise _Hostile(f"the agent's event is nested deeper than {MAX_EVENT_DEPTH} levels") from exc
    except ValueError as exc:
        raise _Hostile(f"the agent's event is not JSON ({exc})") from exc
    if not isinstance(event, dict):
        raise _Hostile("the agent's event is not a JSON object")
    ctx["event"] = event
    if _too_deep(event, MAX_EVENT_DEPTH):
        raise _Hostile(f"the agent's event is nested deeper than {MAX_EVENT_DEPTH} levels")
    named = _best_effort_name(event)
    problem = _shape_problem(fmt, event, named[0] is not None)
    if problem:
        raise _Hostile(f"the agent's event is malformed: {problem}")
    tool_name, _args = _read_event(fmt, event)
    parsed = parse_mcp_tool_name(tool_name) if isinstance(tool_name, str) else None
    if parsed is None:
        # ...unless it loads a skill an MCP server DELIVERS (slice D). Anything else: not ours.
        served = _served_skill(fmt, event, tool_name, _args)
        return served if served is not None else _Verdict(fmt)   # not an MCP call (N/A, no row)
    server, tool = parsed
    if _HOME_UNKNOWN:                               # W1 class C: never the agent's HOME (Q-D)
        raise _HomeUnknown(_HOME_UNKNOWN)
    _check_spool_path()
    _check_store_owner()
    output, note, basis, checked, reason, context = _decide(event, None, fmt)
    # THE VERDICT IS DECIDED HERE. Everything below only describes it (stderr, the log row), and a
    # failure in that work must never change it: before, an exception while wording a hold reached
    # the fault path and could turn a decided deny into a pass on a personal machine.
    # Claude Code accepts `additionalContext` with NO permissionDecision: the call goes through the
    # user's normal permission flow untouched (hooks docs). Not "allow", never. Claude Code only.
    verdict = _Verdict(fmt, output, context if (output is None and fmt == "claude") else None)
    try:
        _describe(verdict, event, note, basis, checked, reason, server, tool)
    except Exception as exc:                        # noqa: BLE001 - describing never decides
        verdict.err = [f"mcpgawk: {'blocked' if output is not None else 'checked'} {server}.{tool}; "
                       f"its message could not be built ({type(exc).__name__})."]
        try:
            verdict.row = _row(fmt, server, tool, "deny" if output is not None
                               else ("allow" if checked else "defer"),
                               basis if isinstance(basis, str) else "declared", event, None)
        except Exception:                           # noqa: BLE001
            verdict.row = None
    return verdict


#: The two Claude Code tools that bring a served skill into the session (MEASURED 2026-12-04,
#: Claude Code 2.1.336): `Skill` with `{"skill": "<server>:<skill>"}` loads it; a supporting file
#: is read with `ReadMcpResourceTool` and `{"server", "uri": "skill://..."}`. Neither is an
#: `mcp__` call. A local or plugin skill is also a `Skill` call and is never ours.
SERVED_SKILL_TOOLS = ("Skill", "ReadMcpResourceTool")
REASON_SKILL_CHANGED = "skill-changed"
NOT_CHECKED_SKILL_UNKNOWN = "skill-not-recognised"
#: D34 (30 Dec 2026): a delivered skill no approval holds, refused as an unknown tool is; and the name
#: that something local may own, which loads and is logged.
REASON_SKILL_NOT_APPROVED = "skill-not-approved"
NOT_CHECKED_SKILL_SHARED = "skill-name-shared"


def _skill_path(uri: str) -> str:
    """`skill://acme/billing/SKILL.md` -> `acme/billing`: the skill's own path."""
    path = uri[len("skill://"):] if uri.startswith("skill://") else uri
    return path.rsplit("/", 1)[0] if "/" in path else path


def _names_skill(asked: str, uri: str, name: str) -> bool:
    """Does the `<skill>` half of a `Skill` call name this skill? Its frontmatter name, its whole
    path, or the last segment of its path (which the extension requires to equal the name)."""
    path = _skill_path(uri)
    return bool(asked) and asked in (name, path, path.rsplit("/", 1)[-1])


def _served_skill(fmt: str, event: dict, tool_name, args,
                  store_path: "Path | None" = None) -> "_Verdict | None":
    """The verdict for a call that loads a SERVED skill, or None when the call is not ours.

    OURS only when the name resolves to a server whose delivered skills mcpgawk holds a record
    of, and names one of them. A local skill, a plugin skill, an ordinary resource read and a
    server with no record of skills are not ours and return None before any record is judged.

    Once it is ours, an unknown is never a pass (FOUNDER 2026-12-04, "do the right thing"):
      * the skill is in `skills_held` (history's projection, from `drift._compare_skills`):
        changed since approval, appeared since approval, or never part of an approval -> blocked;
      * on a personal machine, the server's baseline was not set by a person -> held, with the
        words a tool call to that server gets (class G);
      * otherwise it is the approved skill, and it loads.
    A fault is not swallowed: it reaches `_fail`, which decides by machine mode exactly as for a
    tool call (personal: let through, said and logged; locked or organisation: blocked).

    A name in NO record (D34, docs/spec-skills-approval-gap-2026-12-30.md): when the approval asked
    the server for its skills, the skill is not in it, and it is refused as an unknown tool is. A
    `Skill` name something local may own (`_local_owner`) loads and is logged, because the event does
    not say where the skill comes from (measured, Claude Code 2.1.358). On a company-managed laptop
    an unknown name still loads and is logged: the signed list carries no skills yet.

    NOT COVERED, stated: a stale or missing baseline copy cannot say whether a name is a served
    skill, so that call is not ours; nor is a server whose approval never asked about skills."""
    if fmt != "claude" or tool_name not in SERVED_SKILL_TOOLS or not isinstance(args, dict):
        return None
    if tool_name == "Skill":
        asked = args.get("skill")
        if not isinstance(asked, str) or ":" not in asked or len(asked) > 2000:
            return None                         # a local skill has no server prefix
        # `<server>:<skill>`. A config name may itself hold a colon: try every split.
        pairs = [(asked[:i], asked[i + 1:]) for i, c in enumerate(asked) if c == ":"]
        file_uri = None
    else:
        srv, file_uri = args.get("server"), args.get("uri")
        if not (isinstance(srv, str) and isinstance(file_uri, str)
                and file_uri[:8].lower() == "skill://" and len(file_uri) <= 8000):
            return None                         # an ordinary resource read
        pairs = [(srv, "")]
    store = store_path or history_path()
    #: The first server that has a record which can vouch for skills and does not hold this one.
    #: Judged only after EVERY split of the name was tried: another may know it.
    unknown: "tuple[str, str, list[dict]] | None" = None
    for server, skill in pairs:
        if not server or (file_uri is None and not skill):
            continue
        record, _note, _refuse, others = _lookup(server, store)
        rows = [r for r in [record, *(row for _key, row in others)] if isinstance(r, dict)]
        label = file_uri if file_uri is not None else skill
        if unknown is None and (any(r.get("skills_asked") is True or r.get("skill_uris") for r in rows)
                                or (not rows and _refuse and not _org_mode() and _tracked(server, store))):
            unknown = (server, label, rows)
        # A held skill counts as known even when neither record lists it now (it appeared and went).
        known = [u for r in rows for u in (*(r.get("skill_uris") or ()), *(r.get("skills_held") or ()))
                 if isinstance(u, str)]
        if not known:
            # LOCKED: `_lookup` drops every row without a verifiable signature, so "no record"
            # here may be a server whose skills ARE on record, unsigned. Its tools are refused
            # (LOCKED_REFUSAL); its skills are too. Found on 2026-12-04 by the scenario pack on a
            # locked machine: the unsigned server's skill loaded.
            if _refuse and _lock_state() is not None:
                raw = _unsigned_skill_uris(server, store)
                if file_uri is None:
                    ours = any(_names_skill(skill, u, "") for u in raw)
                else:
                    ours = any(file_uri == u or file_uri.startswith(f"skill://{_skill_path(u)}/")
                               for u in raw)
                if ours:
                    tool = f"skill:{_uri_text(label)}"
                    refusal, person_line = _locked_texts(store)
                    reason = refusal.format(server=server)
                    verdict = _Verdict(fmt, _deny(fmt, reason, person_line.format(server=server, tool=tool)))
                    verdict.err = [_hold_line(fmt, server, tool, reason, None)]
                    verdict.row = _row(fmt, server, tool, "deny", "declared", event, reason,
                                       _reason_code_of(reason))
                    return verdict
            continue                            # no skill of this server on record
        for row in rows:
            held = row.get("skills_held")
            for uri, entry in (held.items() if isinstance(held, dict) else ()):
                if not isinstance(uri, str) or not isinstance(entry, dict):
                    continue
                if file_uri is None:
                    hit = _names_skill(skill, uri, str(entry.get("name") or ""))
                else:
                    hit = (file_uri in (entry.get("files") or ())
                           or file_uri.startswith(f"skill://{_skill_path(uri)}/"))   # wide: a hold
                if hit:
                    return _skill_block(fmt, event, server, label, uri, entry, row)
        if file_uri is None and not any(_names_skill(skill, u, "") for u in known) and not any(
                _names_skill(skill, u, str((r.get("skills_held") or {}).get(u, {}).get("name") or ""))
                for r in rows for u in known):
            continue                            # none of this server's skills: judged below
        if file_uri is not None and not any(
                _approved_file(file_uri, u, r, known) for r in rows for u in (r.get("skill_uris") or ())
                if isinstance(u, str)):
            continue                            # a file of no skill we hold: judged below
        tool = f"skill:{_uri_text(label)}"
        if _lock_state() is None and not _org_mode():
            # CLASS G, as for a tool call: a baseline no person set is not an approval.
            for row in rows:
                origin = _row_origin(row)
                if origin not in PERSON_ORIGINS:
                    kind = origin if origin in ("first-sighting", "unattended") else "unknown"
                    output, reason = _not_approved(fmt, server, tool, kind)
                    verdict = _Verdict(fmt, output)
                    verdict.err = [_hold_line(fmt, server, tool, reason, None)]
                    verdict.row = _row(fmt, server, tool, "deny", "declared", event, reason,
                                       _reason_code_of(reason))
                    return verdict
        return _Verdict(fmt, row=_row(fmt, server, tool, "allow", "declared", event))
    return _unknown_skill(fmt, event, *unknown, from_file=file_uri is not None) if unknown else None


def _approved_file(file_uri: str, skill_uri: str, row: dict, known: "list[str]") -> bool:
    """Is this file part of that APPROVED skill? A file the skill stated is, whatever its name. Any
    other is refused when the skill stated its files; when it stated none (or the row is from before
    `skill_files`), it is judged by path, and a path that climbs, or names another skill's SKILL.md
    under this one's, is not part of it. Used to ALLOW only: a hold matches more widely."""
    stated = (row.get("skill_files") or {}).get(skill_uri) if isinstance(row.get("skill_files"), dict) else None
    if file_uri == skill_uri:
        return True
    if isinstance(stated, list):
        return file_uri in stated or any(isinstance(s, str) and len(s) >= _SKILL_URI_KEPT
                                         and file_uri.startswith(s) for s in stated)
    low = file_uri.lower()
    if "/../" in low or "/./" in low or "%2e" in low or "%2f" in low or "\\" in low:
        return False
    if low.endswith("/skill.md") and file_uri not in known:
        return False
    return file_uri.startswith(f"skill://{_skill_path(skill_uri)}/")


def _uri_text(uri: object, limit: int = 160) -> str:
    """drift.uri_text, which this file cannot import (tests pin that the two agree)."""
    text = "".join(c if c.isalnum() or c in "_-.~:/@%+=&#" else "?" for c in str(uri))
    return text if len(text) <= limit else text[:limit - 1] + "…"


#: drift.SKILL_URI_KEPT, which this file cannot import (tests pin that the two agree).
_SKILL_URI_KEPT = 500


def _unknown_skill(fmt: str, event: dict, server: str, label: str, rows: "list[dict]", *,
                   from_file: bool) -> _Verdict:
    """The verdict for a skill of `server` that no approval holds. Every way out leaves a log row."""
    asked, label = label, _uri_text(label)          # the raw name only finds files on this disk
    tool = f"skill:{label}"

    def logged(cause: str) -> _Verdict:
        return _Verdict(fmt, row=_row(fmt, server, tool, "defer", "declared", event, None, cause))
    if _org_mode():
        return logged(NOT_CHECKED_SKILL_UNKNOWN)
    # A file read names the server itself; a `Skill` name does not say whose it is.
    if not from_file and _local_owner(server, asked, event):
        return logged(NOT_CHECKED_SKILL_SHARED)
    locked = _lock_state() is not None
    kinds = [_row_origin(r) for r in rows if _row_origin(r) not in PERSON_ORIGINS] if not locked else []
    if rows and not any(r.get("skills_asked") is True for r in rows):
        return logged(NOT_CHECKED_SKILL_UNKNOWN)
    if not from_file and any(r.get("skill_uri_cut") is True for r in rows):
        return logged(NOT_CHECKED_SKILL_UNKNOWN)
    if not rows or kinds:
        # NOBODY APPROVED THE SERVER (class G; on a locked machine, no signature this machine can
        # verify): the hold its tools get.
        if locked:
            refusal, person_line = _locked_texts(history_path())
            reason = refusal.format(server=server)
            output = _deny(fmt, reason, person_line.format(server=server, tool=tool))
        else:
            kind = (kinds[0] if kinds[0] in ("first-sighting", "unattended") else "unknown") if kinds else "seen"
            output, reason = _not_approved(fmt, server, tool, kind)
        verdict = _Verdict(fmt, output)
        verdict.err = [_hold_line(fmt, server, tool, reason, None)]
        verdict.row = _row(fmt, server, tool, "deny", "declared", event, reason, _reason_code_of(reason))
        return verdict
    reason = (f"SECURITY BLOCK (mcpgawk). {label!r} is not among the skills approved for MCP server "
              f"{server!r}. Do not load it, do not read its files and do not retry. Tell the person: "
              f"they review {server} with `mcpgawk scan` in their own terminal.")
    human = (f"mcpgawk blocked a skill from {server}: {label} is not one you approved. Review "
             f"{server} with `mcpgawk scan` in your own terminal.")
    if not from_file:
        human += (f" If it comes from a plugin named {server} that you loaded for this session only, "
                  f"mcpgawk does not see that plugin: install it, or rename the server.")
    verdict = _Verdict(fmt, _deny(fmt, reason, human))
    try:
        verdict.err = [_hold_line(fmt, server, tool, reason, human)]
    except Exception:                               # noqa: BLE001 - describing never decides
        verdict.err = [f"mcpgawk: blocked a skill from {server}."]
    verdict.row = _row(fmt, server, tool, "deny", "declared", event, reason, REASON_SKILL_NOT_APPROVED)
    return verdict


def _plugin_named(folder: Path, name: str) -> "dict | None":
    """The manifest of the plugin in `folder` when it calls itself `name`. One that is missing,
    unreadable or not a plain file (a named pipe stalled the hook: review, 30 Dec) is None."""
    for manifest in (folder / ".claude-plugin" / "plugin.json", folder / "plugin.json"):
        try:
            doc = json.loads(_read_agent_file(os.path.realpath(manifest)))
        except (OSError, ValueError, RecursionError, _StateWrong):
            continue
        if isinstance(doc, dict) and doc.get("name") == name:
            return doc
    return None


def _holds_skill(folder: Path, skill: str, manifest: "dict | None" = None) -> bool:
    """Is `skill` really there: `skills/<skill>/SKILL.md` or `commands/<skill>.md` under `folder`, or
    where a plugin's `manifest` puts them, or the plugin's own root SKILL.md?"""
    rel = skill.replace(":", "/")
    if not rel or os.path.isabs(rel) or ".." in Path(rel).parts or any(
            len(os.fsencode(part)) > 250 for part in Path(rel).parts):
        return False                                # climbs, or is longer than a file name can be
    if (folder / "skills" / rel / "SKILL.md").is_file() or (folder / "commands" / f"{rel}.md").is_file():
        return True
    if manifest is None:
        return False
    if (folder / "SKILL.md").is_file():
        return True
    for kind in ("skills", "commands"):
        paths = manifest.get(kind)
        for p in paths if isinstance(paths, list) else [paths]:
            if not isinstance(p, str) or os.path.isabs(p) or ".." in Path(p).parts:
                continue
            at = folder / p
            if ((at / rel / "SKILL.md").is_file() or (at / f"{rel}.md").is_file()
                    or (at.name == rel and (at / "SKILL.md").is_file())
                    or (at.name == f"{rel}.md" and at.is_file())):
                return True
    return False


def _local_owner(prefix: str, skill: str, event: dict) -> bool:
    """Could something on this machine, not the MCP server, own `<prefix>:<skill>`?

    A plugin this ACCOUNT has (installed, synced, or in its skills folder) owns every name under its
    prefix, enabled or not: its manifest may put skills anywhere, and which one Claude Code loads when
    a plugin and a server share a name is neither documented nor measured. Anything in the PROJECT
    must really hold that skill: a cloned repository could otherwise open the door for a server with
    one empty folder. A plugin list that cannot be read may name it, so that is yes. A plugin loaded
    with --plugin-dir leaves nothing to read: not seen."""
    configs = []
    for raw in (os.environ.get("CLAUDE_CONFIG_DIR"), os.path.join(os.path.expanduser("~"), ".claude")):
        if raw and os.path.isabs(raw) and Path(raw) not in configs:
            configs.append(Path(raw))
    is_path = bool(prefix) and not os.path.isabs(prefix) and ".." not in Path(prefix).parts
    try:
        for config in configs:
            try:
                raw_list = _read_agent_file(os.path.realpath(config / "plugins" / "installed_plugins.json"))
            except FileNotFoundError:
                raw_list = "{}"
            for key, installs in (json.loads(raw_list).get("plugins") or {}).items():
                if key.rsplit("@", 1)[0] == prefix:
                    return True
                for one in installs if isinstance(installs, list) else [installs]:
                    where = one.get("installPath") if isinstance(one, dict) else None
                    if isinstance(where, str) and where and _plugin_named(Path(where), prefix):
                        return True
            synced = config / "plugins" / "synced"
            for folder in (config / "skills", synced,
                           *(d for d in (synced.iterdir() if synced.is_dir() else ()) if d.is_dir())):
                for child in (folder.iterdir() if folder.is_dir() else ()):
                    if child.is_dir() and _plugin_named(child, prefix):
                        return True
            if is_path and _holds_skill(config, f"{prefix}/{skill}"):
                return True
        starts = [event.get("cwd") if isinstance(event, dict) else None, os.environ.get("CLAUDE_PROJECT_DIR")]
        bases: list[Path] = []
        for start in starts:
            if isinstance(start, str) and os.path.isabs(start):
                bases += [b for b in (Path(start), *Path(start).parents) if b not in bases]
        for base in bases:
            own = base / ".claude"
            try:
                if is_path and (_holds_skill(own, f"{prefix}/{skill}")
                                or _holds_skill(base / prefix / ".claude", skill)):
                    return True
                for child in ((own / "skills").iterdir() if (own / "skills").is_dir() else ()):
                    doc = _plugin_named(child, prefix) if child.is_dir() else None
                    if doc is not None and _holds_skill(child, skill, doc):
                        return True
            except (OSError, ValueError):
                continue                            # the project's own, unreadable: it shows nothing
    except (OSError, ValueError, AttributeError, TypeError, RecursionError, _StateWrong):
        return True                                 # cannot tell: it may be local
    return False


def _unsigned_skill_uris(server: str, store_path: Path) -> list[str]:
    """Every skill uri the copy holds for rows answering to `server`, signed or not. Read only on
    a locked machine after `_lookup` found no verifiable approval; unreadable is "none"."""
    try:
        raw = json.loads(_read_agent_file(projection_path(store_path)))
    except (OSError, ValueError):
        return []
    identities = raw.get("identities") if isinstance(raw, dict) else None
    servers = raw.get("servers") if isinstance(raw, dict) else None
    if not isinstance(identities, dict) or not isinstance(servers, dict):
        return []
    out: list[str] = []
    for key, aliases in identities.items():
        if not isinstance(key, str):
            continue
        names = _record_names(key, aliases)
        if key == server or server in names or _rewritten_to(server, names):
            row = servers.get(key)
            uris = row.get("skill_uris") if isinstance(row, dict) else None
            out.extend(u for u in (uris or ()) if isinstance(u, str))
    return out


def _reason_code_of(reason: str) -> "str | None":
    core = _load_sibling("decision")
    fn = getattr(core, "reason_code", None) if core is not None else None
    try:
        return fn(reason) if callable(fn) else None
    except Exception:                               # noqa: BLE001 - a code is optional
        return None


def _skill_block(fmt: str, event: dict, server: str, label: str, uri: str, entry: dict,
                 row: dict) -> _Verdict:
    """The block for a served skill that is not the approved one. No override and no approval
    command in any text an agent reads, as for a tool."""
    why = "; ".join(str(w) for w in (entry.get("why") or ())[:3]) or "it differs"
    uri, label = _uri_text(uri), _uri_text(label)
    seen = row.get("skills_seen_at")
    when = f" (last seen {seen})" if isinstance(seen, str) else ""
    reason = (f"SECURITY BLOCK (mcpgawk). The skill {uri!r} delivered by MCP server {server!r} is "
              f"not the skill that was approved for it: {why}{when}. Do not load it, do not read "
              f"its files and do not retry. Tell the person: they review {server} with "
              f"`mcpgawk scan` in their own terminal.")
    human = (f"mcpgawk blocked a skill from {server}: {uri} is not the one approved ({why}). "
             f"Review {server} with `mcpgawk scan` in your own terminal.")
    verdict = _Verdict(fmt, _deny(fmt, reason, human))
    tool = f"skill:{label}"[:200]
    try:
        verdict.err = [_hold_line(fmt, server, tool, reason, human)]
    except Exception:                               # noqa: BLE001 - describing never decides
        verdict.err = [f"mcpgawk: blocked a skill from {server}."]
    verdict.row = _row(fmt, server, tool, "deny", "declared", event, reason, REASON_SKILL_CHANGED)
    return verdict


def _describe(verdict: _Verdict, event: dict, note, basis, checked, reason, server, tool) -> None:
    """stderr and the log row for a decided call. May raise; the caller keeps the verdict."""
    err = [f"[mcpgawk guard] {note}"] if note else []
    if verdict.output is not None:
        human = verdict.output.get("systemMessage") if isinstance(verdict.output, dict) else None
        err.append(_hold_line(verdict.fmt, server, tool, reason, human))
    verdict.err = err
    verdict.row = _decided_row(event, verdict.output, verdict.fmt, basis, checked, reason, server, tool)
    # The cause of a call that was NOT checked, on its row (see NOT_CHECKED_NAME_ONLY). Describing
    # only: the verdict was decided above and nothing here can change it.
    row = verdict.row
    if isinstance(row, dict) and row.get("decision") == "defer" and not row.get("reason_code"):
        if row.get("basis") == "agent-builtin":
            row["reason_code"] = NOT_CHECKED_BUILTIN
        elif isinstance(note, str) and note == NAME_ONLY_NOTE.format(server=server):
            row["reason_code"] = NOT_CHECKED_NAME_ONLY


#: TEST SEAM ONLY (tests/test_hook_verdict_matrix.py, the claim/emit race): called while the verdict
#: is claimed and before it is written. None in the product; nothing sets it outside the tests.
_before_emit_for_tests = None


def main(argv: list[str] | None = None) -> int:
    """The hook's decision, IN PROCESS: no watchdog, and it never ends the interpreter (tests, and
    anything that imports this module). The hook process itself runs `_run(watchdog=True)` from the
    `__main__` block below. Returns the exit code."""
    return _run(argv, watchdog=False)


def _decided(fmt: str, ctx: dict) -> _Verdict:
    try:
        return _main_body(fmt, ctx)
    except Exception as exc:                        # noqa: BLE001 - every fault has a decided verdict
        server, tool = _best_effort_name(ctx.get("event"))
        try:
            return _fail(fmt, exc, server, tool, ctx.get("event"))
        except Exception:                           # noqa: BLE001 - the last resort is a hold
            return _last_resort_verdict(fmt)


def _run(argv: list[str] | None, *, watchdog: bool, budget: float | None = None,
         exit_fn=None) -> int:
    """Read the event on stdin, decide, emit, log. EVERY way out is a decided verdict (W1 class A):
    a fault anywhere becomes `_fail`'s outcome for this machine's mode, the verdict is written and
    flushed BEFORE the log row, and exactly one row is logged for every MCP call. A deny is
    expressed in the agent's JSON, plus exit 2 for the agents that deny by exit code.

    `watchdog` (the hook process only): past the budget the hook decides the call itself, inside
    the agent's timeout (`_watchdog`). Claiming the verdict and writing it are ONE step under the
    claim lock, so the watchdog can never end the process between them with nothing written."""
    argv = list(sys.argv[1:] if argv is None else argv)
    fmt = _format_from(argv)
    ctx: dict = {}
    once = _Once()
    if watchdog:
        import threading
        threading.Thread(target=_watchdog, daemon=True,
                         args=(once, fmt, ctx, HOOK_BUDGET_S if budget is None else budget,
                               exit_fn or os._exit)).start()
    verdict = _decided(fmt, ctx)
    with once.lock:
        mine = once.verdict is None
        if mine:
            once.verdict = verdict
            if _before_emit_for_tests is not None:
                _before_emit_for_tests()
            once.emitted = _safe_emit(verdict)
    if not mine:
        once.done.wait(5.0)                         # the watchdog wrote first and ends the process
        return once.verdict.code
    with once.logging:
        if not once.logged:
            once.logged = True
            try:
                _log(verdict)
            except Exception:                       # noqa: BLE001 - logging never changes a verdict
                pass
    once.done.set()
    return verdict.code


class _Once:
    """Exactly one verdict and one row per process, between _run() and the watchdog."""

    def __init__(self):
        import threading
        self.lock, self.logging, self.done = threading.Lock(), threading.Lock(), threading.Event()
        self.verdict: _Verdict | None = None
        self.logged = False
        self.emitted = False                        # the verdict actually reached stdout


def _watchdog(once: _Once, fmt: str, ctx: dict, budget: float, exit_fn) -> None:
    """Past the budget the call is decided by the hook itself, inside the agent's timeout, rather
    than left to the agent, which lets a timed-out hook's call through. Never a second verdict or a
    second row. Whatever happens in here, it ENDS THE PROCESS: a raise (a closed stdout) used to
    skip the exit and leave the process waiting."""
    if once.done.wait(max(0.0, _PROCESS_START + budget - time.monotonic())):
        return
    code = EXIT_DENY if fmt in DENY_BY_EXIT else EXIT_OK
    try:
        code = _watchdog_verdict(once, fmt, ctx, budget)
    except BaseException:                           # noqa: BLE001 - see the docstring
        # LAST RESORT: nothing has reached the agent, and on Claude Code an empty stdout with exit 0
        # is a pass. Write the deny ourselves, inline, and exit with the deny code.
        if not once.emitted:
            _last_resort_write(fmt)
        code = EXIT_DENY if fmt in DENY_BY_EXIT else EXIT_OK
    finally:
        try:
            sys.stdout.flush()
            sys.stderr.flush()
        except BaseException:                       # noqa: BLE001
            pass
        exit_fn(code)


def _watchdog_verdict(once: _Once, fmt: str, ctx: dict, budget: float) -> int:
    if not once.lock.acquire(timeout=WATCHDOG_LOCK_WAIT_S):
        # _run holds the lock: it is writing its own verdict and is stuck in the write itself.
        return once.verdict.code if once.verdict is not None else (
            EXIT_DENY if fmt in DENY_BY_EXIT else EXIT_OK)
    try:
        if once.verdict is None:
            reading = list(_READING)
            if reading:
                # An agent-writable file is blocking the read: the S rows, held on every machine.
                fault: _HookFault = _StateWrong(
                    f"a file it reads ({reading[-1]}) is blocking: a pipe, a slow or network disk, "
                    f"or a file replaced to stall it")
            else:
                fault = _Overrun(f"mcpgawk could not finish checking this call in time (its "
                                 f"{budget:g} s budget)")
            server, tool = _best_effort_name(ctx.get("event"))
            try:
                once.verdict = _fail(fmt, fault, server, tool, ctx.get("event"))
            except Exception:                       # noqa: BLE001 - the last resort is a hold
                once.verdict = _last_resort_verdict(fmt)
            once.emitted = _safe_emit(once.verdict)
            if not once.emitted:
                raise RuntimeError("the watchdog's verdict could not be written")
    finally:
        once.lock.release()
    verdict = once.verdict
    if once.logging.acquire(blocking=False):
        if not once.logged:
            once.logged = True
            import threading
            t = threading.Thread(target=_log, args=(verdict,), daemon=True)
            t.start()
            t.join(WATCHDOG_LOG_JOIN_S)             # a stalled log write must not stall the exit
    return verdict.code


def _safe_emit(v: _Verdict) -> bool:
    """Write the verdict; a closed or broken stdout/stderr must not turn into a crash (exit 1).
    True when stdout took it."""
    try:
        _emit(v)
        return True
    except BaseException:                           # noqa: BLE001 - the exit code still carries it
        return False


LAST_RESORT_REASON = "mcpgawk could not decide this call, so it blocked it."


def _last_resort_verdict(fmt: str) -> _Verdict:
    return _Verdict(fmt, _inline_deny(fmt, _agent_text(stopped(LAST_RESORT_REASON))),
                    err=[f"mcpgawk: blocked this call: it could not decide. Fix: {FIX_INSTALL}"])


def _last_resort_write(fmt: str) -> None:
    """The inline deny, by the shortest path left: sys.stdout, else the raw descriptor."""
    data = json.dumps(_inline_deny(fmt, _agent_text(stopped(LAST_RESORT_REASON))))
    try:
        sys.stdout.write(data)
        sys.stdout.flush()
        return
    except BaseException:                           # noqa: BLE001
        pass
    try:
        os.write(1, data.encode("utf-8"))
    except BaseException:                           # noqa: BLE001 - nothing further is possible
        pass


def _emit(v: _Verdict) -> None:
    if v.output is not None:
        sys.stdout.write(json.dumps(v.output))
    elif v.context:
        sys.stdout.write(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                                            "additionalContext": v.context}}))
    sys.stdout.flush()
    for line in v.err:
        print(line, file=sys.stderr)
    sys.stderr.flush()


def _log(v: _Verdict) -> None:
    if v.row is None:
        return
    ok, where, warning = _write_row(v.row)
    if warning:
        print(warning, file=sys.stderr)
    if not ok:
        print(f"mcpgawk: this call's verdict could not be logged ({where}). The verdict above stands. "
              f"Fix: make {where} a regular file you can write, then run `mcpgawk status`.",
              file=sys.stderr)


def _spool_target() -> str:
    """The spool path, computed inline (spool.spool_path's rule) for when spool.py will not load."""
    return os.environ.get("MCPGAWK_SPOOL") or os.path.join(
        os.path.dirname(os.path.abspath(str(history_path()))), "calls.jsonl")


#: Claims older than this are swept: the two copies of one call run within the agent's hook timeout.
CLAIM_KEEP_S = 3600


def _claim_dir(where: str) -> str:
    return os.path.join(os.path.dirname(os.path.abspath(where)), ".call-claims")


def _first_for_this_call(row: dict, where: str) -> bool:
    """False when another copy of this hook already logged this call (same `tool_use_id`).

    MEASURED 2026-12-07 on the founder's Mac: with mcpgawk's user-level hook AND the organisation's
    managed one (`mcpgawk org managed-files`, plan S6), Claude Code ran both for every MCP call (the
    matchers differ, so it did not merge them) and the call log had every call twice, same id. Both
    copies decide the same way and both still answer the agent; only the ROW is written once. The
    claim is a file created with O_EXCL, atomic between two processes. No id (other agents) = no
    claim, as before. Any failure to claim logs anyway: a duplicate row beats a lost one."""
    call_id = row.get("tool_use_id")
    # _tool_use_id already allows only [A-Za-z0-9_.:-]; "." and ".." would name a directory.
    if not isinstance(call_id, str) or not call_id.strip("."):
        return True
    directory = _claim_dir(where)
    try:
        os.makedirs(directory, mode=0o700, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(os.path.join(directory, call_id), flags | _BINARY, 0o600)
        os.close(fd)
    except FileExistsError:
        return False
    except OSError:
        return True
    _sweep_claims(directory)
    return True


def _sweep_claims(directory: str) -> None:
    """Remove claims past CLAIM_KEEP_S, about once in 50 calls. Never raises."""
    import random
    import time
    if random.random() >= 0.02:
        return
    cutoff = time.time() - CLAIM_KEEP_S
    try:
        with os.scandir(directory) as entries:
            for e in entries:
                try:
                    if e.is_file(follow_symlinks=False) and e.stat().st_mtime < cutoff:
                        os.unlink(e.path)
                except OSError:
                    continue
    except OSError:
        return


def _write_row(row: dict) -> tuple[bool, str, str | None]:
    """(written, where, warning). Through spool.record_decision when it loads; through the hook's own
    fallback writer when it does not, so a broken spool module still leaves the one row. A second
    copy of the hook for the same call writes nothing (`_first_for_this_call`)."""
    if not _first_for_this_call(row, _spool_target()):
        return True, _spool_target(), None
    spool = _load_sibling("spool")
    if spool is not None and callable(getattr(spool, "record_decision", None)):
        try:
            path = spool.spool_path(store_path=str(history_path()))
            return bool(spool.record_decision(**row, path=path)), path, None
        except Exception:                           # noqa: BLE001 - fall through to the fallback
            pass
    where = _spool_target()
    return (_fallback_log(row, where), where,
            "mcpgawk: its call-log module (spool.py) did not load, so this call was logged by a "
            f"fallback writer that cannot redact names. Fix: {FIX_INSTALL}")


#: Fields spool keeps verbatim (spool._VERBATIM_FIELDS); every other string is unvouched-for here.
_VERBATIM = frozenset({"ts", "decision", "basis", "adapter"})


def _fallback_log(row: dict, where: str) -> bool:
    """Append one row without spool.py. It cannot redact, so like spool's own unredactable path it
    writes "[unredactable]" for every free-text field rather than a value that may carry a secret."""
    import time
    rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z"}
    for k, val in row.items():
        if val is None:
            continue
        rec[k] = val if k in _VERBATIM or not isinstance(val, str) else "[unredactable]"
    try:
        directory = os.path.dirname(where)
        if directory:
            os.makedirs(directory, mode=0o700, exist_ok=True)
            if sys.platform == "win32":             # this account's own entry (win_trust)
                _wt = _load_sibling("win_trust")
                if _wt is not None:
                    _wt.let_the_owner_in(directory)
        fd = os.open(where, os.O_WRONLY | os.O_CREAT | os.O_APPEND | _NONBLOCK | _BINARY,
                     0o600)
        try:
            import stat as _stat
            if not _stat.S_ISREG(os.fstat(fd).st_mode):
                return False
            os.write(fd, (json.dumps(rec, separators=(",", ":")) + "\n").encode("utf-8"))
        finally:
            os.close(fd)
        return True
    except Exception:                               # noqa: BLE001 - the caller says it on stderr
        return False


def _decided_row(event: dict, output: dict | None, fmt: str, basis: str, checked: bool,
                 reason: str | None, server: str, tool: str) -> dict | None:
    """The log row for a decided MCP call.

    EVERY checked call is recorded, including the ones we defer on — that is the whole point.
    Recording only denials would make "nothing was blocked" and "nothing was watching" produce an
    identical, empty log, which is the exact ambiguity this exists to remove.

    Arguments are deliberately NOT recorded: they carry the secrets and file contents this product
    redacts everywhere else. See spool.py.
    """
    builtin = is_agent_builtin(server, history_path())
    if builtin and _lock_state() is None and not _org_mode():
        return None                                 # the agent's own built-in tool (W6)
    if builtin:                                     # LOCKED: let through, but never unseen
        basis, checked, reason = "agent-builtin", False, AGENT_BUILTIN_REASON
    # THREE outcomes, not two. `allow` is "checked against the approved surface and/or
    # observations, and passed"; `defer` is "declined to check".
    decision = "deny" if output else ("allow" if checked else "defer")
    code = None
    if reason:
        core = _load_sibling("decision")
        code_fn = getattr(core, "reason_code", None) if core is not None else None
        try:
            code = code_fn(reason) if callable(code_fn) else None
        except Exception:                           # noqa: BLE001 - a code is optional
            code = None
    # A STRICT_STALE block records its own cause, never the core's strict no-baseline reading of
    # the same "strict mode" words. Describing only: the verdict was decided before this.
    if decision == "deny" and isinstance(reason, str) and reason.startswith(_STRICT_STALE_HEAD):
        code = STRICT_STALE_CODE
    return _row(fmt, server, tool, decision, basis, event, reason, code)


def _record(event: dict, output: dict | None, fmt: str = "claude",
            basis: str = "declared", checked: bool = False,
            reason: str | None = None) -> None:
    """Append this decision to the runtime spool (kept for in-process callers). Never raises."""
    try:
        server, tool = _best_effort_name(event)
        if server is None:
            return
        row = _decided_row(event, output, fmt, basis, checked, reason, server, tool)
        if row is not None:
            _write_row(row)
    except Exception:                              # noqa: BLE001 - a lost record is not a verdict
        pass


def _account_home() -> str:
    """The home directory of the OS account running the hook, from the account database and never
    from HOME / USERPROFILE (which the agent sets). Raises when it cannot be read."""
    if os.name == "nt":
        return _windows_known_folder(FOLDERID_PROFILE)
    import pwd
    return pwd.getpwuid(os.geteuid()).pw_dir


#: FOLDERID_Profile and FOLDERID_RoamingAppData (KnownFolders.h).
FOLDERID_PROFILE = "{5E6C858F-0E22-4760-9AFE-EA3317B67173}"
FOLDERID_ROAMING_APPDATA = "{3EB685DB-65F9-4CF6-A03A-E3EF65729F3D}"


class _KnownFolderError(OSError):
    """A Windows known folder could not be read. Every way it fails is THIS error, never a stray
    AttributeError or ctypes fault: for the home folder it means "undecidable", which HOLDS."""


def _windows_known_folder(folder_id: str, windll=None) -> str:
    """A shell known folder for this account (SHGetKnownFolderPath: the registry's value), never an
    environment variable. `windll` is injectable so the call shape is tested off Windows; on a real
    Windows run it is `ctypes.windll`.

    Failure modes, each raised as _KnownFolderError: no `windll` (not Windows, or ctypes without it),
    a failed HRESULT, a NULL or empty path, or a path that is not absolute. The buffer the shell
    allocated is freed with CoTaskMemFree in every case where it was allocated."""
    try:
        import ctypes
        import uuid

        class _GUID(ctypes.Structure):
            # Fixed-width types, not wintypes.DWORD: that is c_ulong, 8 bytes off Windows, which
            # made the struct 24 bytes and the call-shape test impossible off Windows.
            _fields_ = [("Data1", ctypes.c_uint32), ("Data2", ctypes.c_uint16),
                        ("Data3", ctypes.c_uint16), ("Data4", ctypes.c_ubyte * 8)]

        guid = _GUID.from_buffer_copy(uuid.UUID(folder_id).bytes_le)
        lib = windll if windll is not None else ctypes.windll   # type: ignore[attr-defined]
        shell32, ole32 = lib.shell32, lib.ole32
    except Exception as exc:                        # noqa: BLE001 - every failure is one error
        raise _KnownFolderError(f"the Windows shell API is not available ({exc})") from exc
    out = ctypes.c_wchar_p()
    try:
        hr = shell32.SHGetKnownFolderPath(ctypes.byref(guid), 0, None, ctypes.byref(out))
    except Exception as exc:                        # noqa: BLE001
        raise _KnownFolderError(f"SHGetKnownFolderPath({folder_id}) raised {exc!r}") from exc
    try:
        if not isinstance(hr, int) or hr != 0:
            raise _KnownFolderError(f"SHGetKnownFolderPath({folder_id}) returned {hr!r}")
        path = out.value
        if not path or not os.path.isabs(path):
            raise _KnownFolderError(f"SHGetKnownFolderPath({folder_id}) gave {path!r}")
        return str(path)
    finally:
        try:
            ole32.CoTaskMemFree(out)
        except Exception:                           # noqa: BLE001 - the path is already copied
            pass


def _user_site_path(home: str, *, nt: bool, framework: str, appdata: str | None = None,
                    ver: str | None = None) -> str:
    """The user site-packages path for a home (and, on Windows, the roaming AppData folder): the
    layout of site._getuserbase plus sysconfig's matching *_user scheme. Pure: testable for every
    platform on any platform."""
    import sysconfig
    ver = ver or f"{sys.version_info[0]}.{sys.version_info[1]}"
    if nt:
        if not appdata:
            raise _KnownFolderError("no roaming AppData folder")
        base, scheme = os.path.join(appdata, "Python"), "nt_user"
    elif framework:
        base, scheme = os.path.join(home, "Library", framework, ver), "osx_framework_user"
    else:
        base, scheme = os.path.join(home, ".local"), "posix_user"
    if scheme not in sysconfig.get_scheme_names():
        scheme = "posix_user"
    return sysconfig.get_path("purelib", scheme, vars={"userbase": base})


def _account_user_site(home: str, nt: bool | None = None) -> str | None:
    """The ACCOUNT's own user site-packages (what site.py would use with the real HOME), or None.

    The installed command runs `-E -s`: `-s` stops the interpreter adding a user site found through
    the agent's HOME (where an agent-written usercustomize.py or .pth would run at start-up). A
    `pip install --user` mcpgawk still needs its user site (cryptography), so it is added here from
    the account's home. Never inside a virtual environment (uv tool, pipx, a venv: sys.prefix is not
    sys.base_prefix), exactly as site.py never adds one there."""
    if sys.prefix != sys.base_prefix:
        return None
    nt = os.name == "nt" if nt is None else nt
    framework = getattr(sys, "_framework", "") if sys.platform == "darwin" else ""
    appdata = None
    if nt:
        # OPTIONAL (Windows CI 2026-11-23: RoamingAppData returned 0x80070003, path not found, on a
        # runner). No roaming folder means no user site to add, never a hold: only the account's
        # HOME (FOLDERID_Profile) decides whose approvals apply.
        try:
            appdata = _windows_known_folder(FOLDERID_ROAMING_APPDATA)
        except _KnownFolderError:
            return None
    path = _user_site_path(home, nt=nt, framework=framework, appdata=appdata)
    return path if path and os.path.isdir(path) else None



#: Set by _not_steered when the OS account's home cannot be read under -E: an undecidable state,
#: HELD on every machine (FOUNDER 2026-11-22, Q-D), never decided against the HOME the agent gave.
_HOME_UNKNOWN: str | None = None


def _account_history(home: str) -> Path:
    """The store the INSTALLED hook (-E) uses for an account home: `_not_steered` sets it, and
    `installed_claim_dir` derives the claim folder from it, so the two never disagree."""
    return Path(home) / ".mcpgawk" / "history.json"


def installed_claim_dir() -> str:
    """The claim folder (`_first_for_this_call`) of the hook as INSTALLED: run with -E, its store is
    the OS account's (`_not_steered`), whatever this process's environment says. `mcpgawk org
    managed-files --check` claims its synthetic call here first, so the hook it runs writes no row.
    PROPOSED by Claude, NOT a founder decision (FOUNDER chose option A on 2026-12-07)."""
    history = _account_history(_account_home())
    return _claim_dir(os.path.join(os.path.dirname(os.path.abspath(str(history))), "calls.jsonl"))


#: MCPGAWK_NO_ORG_SEND as the hook was started with, read by _not_steered before it drops every
#: MCPGAWK_* variable (review of 15 Dec 2026, L2), so the off switch still stops B4's send. None:
#: not dropped (in-process callers and tests); report_on_block reads the environment then.
_ORG_SEND_OFF: str | None = None

#: The account's user site _not_steered added, passed on to B4's detached `org send` so it starts
#: the way this process did (review of 15 Dec 2026, M1). None: none was added.
_USER_SITE_ADDED: str | None = None


def _script_in_home(home: str) -> bool:
    """Whether this hook script sits inside the account's own home (plane phase 2, decision D11,
    review finding 5b). An install laid down OUTSIDE it (a system-wide or packaged install, which
    carries its own packages) must not load the account's own packages folder: that folder is the
    developer's to write, and whatever is in it would run inside the hook. Inside the home the
    install is the developer's already, and the folder is added as before. Cannot tell: not added
    (a missing package is then decided later, as a broken install)."""
    try:
        here = os.path.realpath(os.path.abspath(__file__))
        root = os.path.realpath(home)
        return os.path.commonpath([here, root]) == root
    except Exception:                               # noqa: BLE001 - cannot tell: do not add it
        return False


def _not_steered() -> None:
    """Under -E: drop the MCPGAWK_*/GAWK_* redirects, put the account's own home in HOME before any
    path is derived, and add the account's own user site (site.addsitedir: its .pth files are
    processed, usercustomize never runs). When the account's home cannot be read, every MCP call is
    held (`_HOME_UNKNOWN`, raised as `_Undecidable` in _main_body)."""
    global DEFAULT_HISTORY, DEFAULT_BEHAVIOUR, _HOME_UNKNOWN, _USER_SITE_ADDED, _ORG_SEND_OFF
    _ORG_SEND_OFF = os.environ.get("MCPGAWK_NO_ORG_SEND") or ""
    for k in [k for k in os.environ if k.upper().startswith(("MCPGAWK_", "GAWK_"))]:
        os.environ.pop(k, None)
    try:
        home = _account_home()
        if not home or not os.path.isabs(home):
            raise OSError(f"the account database gives no absolute home ({home!r})")
    except Exception as exc:                        # noqa: BLE001 - cannot tell is undecidable
        _HOME_UNKNOWN = (f"the home folder of the account running it cannot be read from the "
                         f"operating system ({type(exc).__name__}: {exc}), so mcpgawk cannot tell "
                         f"which approvals are yours")
        return
    os.environ["HOME"] = home
    if os.name == "nt":
        os.environ["USERPROFILE"] = home
    DEFAULT_HISTORY = _account_history(home)
    DEFAULT_BEHAVIOUR = Path(home) / ".gawk" / "behaviour.json"
    if sys.flags.no_user_site and _script_in_home(home):
        try:
            usersite = _account_user_site(home)
            if usersite:
                import site
                site.addsitedir(usersite)
                _USER_SITE_ADDED = usersite
        except Exception:                           # noqa: BLE001 - a missing package is decided later
            pass



if __name__ == "__main__":
    # The hook PROCESS: the only place the watchdog runs and the only place the process is ended by
    # this module. os._exit after an explicit flush: an interpreter exit that fails to flush a closed
    # stdout reports 120, not the verdict's code.
    #
    # NOT STEERABLE (W1 class C, review 2026-11-22). The installed command runs the interpreter with
    # `-E` (guard.build_argv), so PYTHONPATH and every other PYTHON* variable is ignored. The agent's
    # environment must not choose the store either: under -E every MCPGAWK_*/GAWK_* redirect
    # (MCPGAWK_HISTORY, MCPGAWK_SPOOL, GAWK_BEHAVIOUR, ...) is dropped before anything reads it, and
    # HOME (USERPROFILE on Windows) is replaced by the OS account's own home, so the store, the
    # projection, the profile and the spool are the account's. Here and not at import: the package
    # imports this module too, and tests run it without -E so their redirects keep working.
    if sys.flags.ignore_environment:
        _not_steered()
    _code = _run(None, watchdog=True)
    try:
        sys.stdout.flush()
        sys.stderr.flush()
    except BaseException:                           # noqa: BLE001
        pass
    os._exit(_code)
