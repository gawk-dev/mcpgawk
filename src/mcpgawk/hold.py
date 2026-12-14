"""Does this change block: the ONE answer every page words a changed server from (F1; W1, X1).

The guard hook never holds a changed server as a whole. It blocks per TOOL: one whose description
changed, one added or removed, one whose permissions widened, one that changed and changed back.
Every other approved tool passes. A whole server is blocked only by who set its baseline: nobody a
person stands behind on a personal machine, or no signature this machine can verify on a locked
one. A tool that is not in the approved baseline is always blocked. Measured against the real hook,
49 cases: reviews/2026-11-27-x1-hook-per-tool-repro/.

NOTHING HERE DECIDES. `blocked_tools` reads the row the hook reads (the projection
`history._write_projection` wrote beside the store) through the hook's own reader
(`guard_hook._lookup`), takes each tool's evidence from it with the hook's own functions
(`_row_evidence`, `_tool_removed`, `_row_origin`) and asks the hook's own predicate
(`decision.declared_verdict`). The whole-server causes are the hook's own facts too
(`_machine_mode_detail`, `_lock_state`, `PERSON_ORIGINS`). ONE condition is restated, because the
hook holds it inline (guard_hook._decide, the class G `if`): not locked, and the row's origin is not
in `PERSON_ORIGINS`. tests/test_a_changed_server_has_three_states.py asks the real hook about every
tool in every measured state and fails when this module and the hook part.

WHAT IT DOES NOT COVER, and says as `unknown` instead of guessing: organisation mode, an agent
other than Claude, two records under one alias, a stale or missing projection (ledger X1, "NOT
measured"). Two things depend on the CALL, not on the state, and are outside any answer given
here: a call that fills a credential-shaped parameter the baseline never had, and the observed
(behavioural) tier.

The words are the FOUNDER's (29 Nov 2026) and are not varied. A call is "allowed", "blocked" or
"not checked", on every screen.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from . import decision, guard_hook, history

# ── the four states ─────────────────────────────────────────────────────────────────────────────
HELD = "held"            # every call is blocked
PARTLY = "partly"        # N tools blocked, the rest pass
PASSING = "passing"      # nothing the store names is blocked
UNKNOWN = "unknown"      # a state nobody measured: no claim

# ── why ONE tool is blocked ─────────────────────────────────────────────────────────────────────
NOT_IN_BASELINE = "not-in-baseline"   # added since approval, or never in the approved list
REMOVED = "removed"                   # approved, and the last sighting no longer lists it
DESCRIPTION = "description"           # same name, different content
PERMISSIONS = "permissions"           # it can now do more than was approved
SAFER = "safer"                       # its annotations now claim it is safer (FOUNDER, 6 Dec 2026)
REVERTED = "reverted"                 # changed at an earlier sighting, back to approved now
UNATTRIBUTED = "blocked"              # the hook's predicate blocks it; none of the above alone does

# ── why EVERY call is blocked ───────────────────────────────────────────────────────────────────
ORIGIN = "origin"                     # personal machine: no person stands behind the baseline
SIGNATURE = "signature"               # locked machine: no approval it can verify
NO_BASELINE = "no-baseline"           # personal machine: the server has no baseline at all
BASELINE_UNREADABLE = "baseline-unreadable"   # personal machine: written by a newer build

# ── why nothing is claimed ──────────────────────────────────────────────────────────────────────
UNKNOWN_ORGANISATION = "organisation"       # the signed list decides, not this store
UNKNOWN_MACHINE = "machine-mode"            # locked or managed cannot be told
UNKNOWN_AGENT = "agent"                     # measured for Claude only
UNKNOWN_ALIAS = "alias"                     # two records answer to one name the agent calls
UNKNOWN_PROJECTION = "projection"           # the hook's copy is stale, missing or unreadable
UNKNOWN_NO_RECORD = "no-record"             # the store has no such server

#: The only agent the per-tool behaviour was measured for.
MEASURED_AGENT = "claude"

# ── the words (FOUNDER, 29 Nov 2026). Do not vary them. ─────────────────────────────────────────
HELD_WORDS = "Held: every call is blocked until you approve it"
PARTLY_WORDS = "Changed: {n} tools blocked, the rest still pass"
PARTLY_WORDS_ONE = "Changed: 1 tool blocked, the rest still pass"
PASSING_WORDS = "Changed, still passing"
STANDING_LINE = "A tool that is not in the approved baseline is blocked."
#: PROPOSED by Claude, NOT a founder decision: the sentence for a state nobody measured. It names
#: no state.
UNKNOWN_WORDS = "Changed: mcpgawk cannot say here which of its calls are blocked"


@dataclass(frozen=True)
class Hold:
    """What the hook does to one server's calls, as far as the store can name them.

    `blocked` is `{tool: why}` over the tools the approved baseline or the last sighting names;
    `passing` is the rest of them. A name in NEITHER is not in the approved baseline, and is
    blocked (`is_blocked`, `STANDING_LINE`): that set is open, so it is never listed.
    """
    key: str
    blocked: Mapping[str, str] = field(default_factory=dict)
    passing: frozenset = frozenset()
    whole_server_cause: str | None = None
    unknown_cause: str | None = None
    #: `{tool: "destructiveHint: true → false, ..."}` for each tool blocked as SAFER.
    safer: Mapping[str, str] = field(default_factory=dict)

    @property
    def whole_server(self) -> bool:
        """Every call is blocked because of who set the baseline, whatever changed."""
        return self.whole_server_cause is not None

    @property
    def unknown(self) -> bool:
        return self.unknown_cause is not None

    def is_blocked(self, tool: str) -> bool | None:
        """Would the hook block a call to `tool`? None when the state is `unknown`."""
        if self.unknown:
            return None
        return self.whole_server or tool not in self.passing


def _unknown(key: str, cause: str) -> Hold:
    return Hold(key=key, unknown_cause=cause)


def _why(server: str, tool: str, record: dict) -> str | None:
    """Why the hook's predicate blocks `tool` on this row, or None when it does not.

    The verdict is `decision.declared_verdict` over the row's evidence. The cause is found by
    asking the same predicate again with ONE piece of evidence at a time, in the order it reads
    them, so no rule is written down here a second time."""
    approved, props, seen_hash, seen_at, grown, reverted = guard_hook._row_evidence(record, tool)
    origin = guard_hook._row_origin(record)
    removed = guard_hook._tool_removed(record, tool)
    # The full-strength check, read from the row exactly as the hook reads it (spec 2026-12-12):
    # a description changed beyond the short hash, or a surface nothing vouches for.
    approved2, seen2, unverified = guard_hook._strong_evidence(record, tool)
    if approved2 and seen2 and isinstance(approved, dict) and tool in approved:
        approved = dict(approved)
        approved[tool], seen_hash = guard_hook._shown_pair(approved2, seen2)

    def blocks(**evidence: Any) -> bool:
        verdict, _basis, _reason = decision.declared_verdict(
            server, tool, approved, approved_props=props, seen_at=seen_at, origin=origin,
            **evidence)
        return verdict == decision.DENY

    if not blocks(live_hash=seen_hash, permission_changes=grown, reverted=reverted,
                  removed=removed, unverified=unverified):
        return None
    safer = decision.safer_claims_in(grown)
    for cause, evidence in ((NOT_IN_BASELINE, {}),
                            (REMOVED, {"removed": removed}),
                            (DESCRIPTION, {"live_hash": seen_hash}),
                            (PERMISSIONS, {"permission_changes": grown}),
                            (REVERTED, {"reverted": reverted})):
        if blocks(**evidence):
            # The predicate's own split (`decision.safer_claims_in`): only safer claims, no growth.
            if cause == PERMISSIONS and safer and len(safer) == len(grown or []):
                return SAFER
            return cause
    return UNATTRIBUTED


def _safer_detail(record: dict, blocked: Mapping[str, str]) -> dict[str, str]:
    """The moved hints of each tool blocked as SAFER, as the denial lists them."""
    out = {}
    for tool, why in blocked.items():
        if why == SAFER:
            grown = guard_hook._row_evidence(record, tool)[4]
            out[tool] = ", ".join(decision.safer_claims_in(grown))
    return out


def _names(store: dict[str, Any], key: str) -> set[str]:
    """Every tool name the store can give for this server: the approved baseline's and the last
    sighting's. Names only; nothing here is compared."""
    names: set[str] = set()
    for source in (history.approved(store, key), history.last(store, key)):
        tools = source.get("tools") if isinstance(source, dict) else None
        if isinstance(tools, dict):
            names.update(str(t) for t in tools)
    return names


def blocked_tools(store: dict[str, Any], key: str, *, path: str | os.PathLike | None = None,
                  agent: str = MEASURED_AGENT) -> Hold:
    """Which of `key`'s tools a guard hook WOULD block, where one is installed in the agent.

    Whether a hook is installed at all is not answered here (`status.hold_cover_here` answers it).
    With none installed nothing is blocked, and a page must not say these words: the caller gates
    them on that.

    `store` is the loaded history store, `path` the file it was loaded from (default: the store's
    own default path). The answer is read from the projection beside that file, which is what the
    hook enforces. The store supplies tool names only and is NOT compared with the file: a store
    that never went through `history.save` gets `unknown`, or the answer for what is on disk.
    Never raises for a state it cannot read: that is `unknown`, with the cause.
    """
    if agent != MEASURED_AGENT:
        return _unknown(key, UNKNOWN_AGENT)
    try:
        mode, _why_not = guard_hook._machine_mode_detail()
    except Exception:                               # noqa: BLE001 - cannot tell is not "personal"
        mode = "undecidable"
    if mode == "organisation":
        return _unknown(key, UNKNOWN_ORGANISATION)
    if mode not in ("personal", "locked"):
        return _unknown(key, UNKNOWN_MACHINE)

    entry = (store.get("servers") or {}).get(key) if isinstance(store, dict) else None
    if not isinstance(entry, dict):
        return _unknown(key, UNKNOWN_NO_RECORD)
    store_path = Path(path if path is not None else history.default_path())
    if not store_path.exists():
        return _unknown(key, UNKNOWN_PROJECTION)    # this store is not one the hook can be reading

    try:
        record, note, _refuse, _others = guard_hook._lookup(key, store_path, rewritten=False)
        if guard_hook._unreadable_cause(note):
            return _unknown(key, UNKNOWN_PROJECTION)
        # THE NAMES THE AGENT CALLS IT BY must all land on this same row and on no other: two
        # records under one alias is not measured.
        called = [n for n in guard_hook._record_names(key, entry.get("aliases"))
                  if isinstance(n, str) and n]
        for name in called:
            rec, _note, _r, others = guard_hook._lookup(guard_hook.agent_server_name(name),
                                                        store_path, rewritten=True)
            if others or rec != record:
                return _unknown(key, UNKNOWN_ALIAS)
        locked = guard_hook._lock_state() is not None
    except (guard_hook._HookFault, OSError, ValueError):
        return _unknown(key, UNKNOWN_PROJECTION)
    if locked != (mode == "locked"):
        return _unknown(key, UNKNOWN_MACHINE)       # the lock changed between the two reads

    names = _names(store, key)
    server = called[0] if called else key

    if record is None:
        # No row the hook will enforce. Locked: no approval it can verify. Personal: no baseline,
        # or one this build cannot read (the lookup's note says which).
        cause = SIGNATURE if locked else (BASELINE_UNREADABLE if note else NO_BASELINE)
        return Hold(key=key, blocked={t: cause for t in sorted(names)}, whole_server_cause=cause)

    why = {tool: _why(server, tool, record) for tool in sorted(names)}
    # CLASS G, the one condition restated from guard_hook._decide: on a machine that is not locked,
    # a baseline whose origin is not a person's blocks every call. A tool the predicate already
    # blocks keeps its own, closer reason, as the hook's own words do.
    if not locked and guard_hook._row_origin(record) not in guard_hook.PERSON_ORIGINS:
        blocked = {t: w or ORIGIN for t, w in why.items()}
        return Hold(key=key, blocked=blocked, whole_server_cause=ORIGIN,
                    safer=_safer_detail(record, blocked))
    blocked = {t: w for t, w in why.items() if w}
    return Hold(key=key, blocked=blocked, passing=frozenset(t for t, w in why.items() if not w),
                safer=_safer_detail(record, blocked))


def hold_state(result: Hold) -> str:
    """`held`, `partly`, `passing` or `unknown`. With no tool left to pass the state is `held`:
    "the rest still pass" would be false."""
    if result.unknown:
        return UNKNOWN
    if result.whole_server or not result.passing:
        return HELD
    return PARTLY if result.blocked else PASSING


def hold_words(result: Hold) -> str:
    """The one sentence for a changed server, in the founder's words."""
    state = hold_state(result)
    if state == UNKNOWN:
        return UNKNOWN_WORDS
    if state == HELD:
        return HELD_WORDS
    if state == PARTLY:
        n = len(result.blocked)
        return PARTLY_WORDS_ONE if n == 1 else PARTLY_WORDS.format(n=n)
    return PASSING_WORDS


# ── on a page: the state, and whether a guard hook is there to enforce it ───────────────────────
# `blocked_tools` says what a hook WOULD block. A page also knows whether one is installed
# (`status.hook_cover`: "all", "some" or "none" of the agents here). With none installed nothing is
# blocked, and no page may say "held". The per-tool behaviour was measured through Claude Code's
# hook only: where that one is missing and another agent's is installed, nothing is claimed.
NO_HOOK = "no-hook"       # no guard hook is installed here: nothing is blocked

COVER_ALL, COVER_SOME, COVER_NONE = "all", "some", "none"
COVER_OTHER = "other"     # a guard hook is installed, but not in the agent this was measured for
#: Every agent's hook runs, and the measured one is set up for a personal machine on an
#: organisation machine (guard.STALE): calls ARE blocked, and a hook that fails to start lets the
#: call run. Only `status.org_cover` gives it, for the organisation's sentences (org_ticks,
#: org_send); every other page reads it as COVER_ALL. FOUNDER 8 Dec 2026.
COVER_PERSONAL = "personal-hook"
#: The measured agent's calls all meet a machine-wide guard hook this account cannot run
#: (guard.BLOCKED, measured 2026-12-10): every call is BLOCKED, whatever the per-tool answer says.
COVER_BLOCKED = "blocked-all"
#: The state a changed server is in under COVER_BLOCKED.
ALL_BLOCKED = "all-blocked"
#: PROPOSED by Claude, NOT founder decisions (2026-12-10).
ALL_BLOCKED_WORDS = ("Changed: every call is blocked, because the machine-wide guard hook here "
                     "cannot run for this account")
ALL_BLOCKED_COUNT_WORDS = ("every call to them is blocked, because the machine-wide guard hook "
                           "here cannot run for this account")

#: APPROVED (FOUNDER 8 Dec 2026, verbatim): said for a hook that runs but is set up for a personal
#: machine, where "no guard hook is installed here" or "installed but cannot run" stood.
STALE_HOOK_WORDS = ("the guard hook here is set up for a personal machine: it checks calls, but if "
                    "it fails to start the call runs. `mcpgawk guard install` sets it up for your "
                    "organisation.")

#: The hooks the per-tool behaviour was measured through (agents.ADAPTERS keys).
MEASURED_CLIENTS = ("claude-code",)
#: Hook health values that RUN and check calls (guard.hook_health_for).
RUNS = ("ok", "stale")

#: PROPOSED by Claude, NOT founder decisions: no hook at all; a hook in some agents only; the
#: parts of a count over several changed servers; what "not yet" leaves behind.
NO_HOOK_WORDS = "Changed: none of its calls are blocked, no guard hook is installed here"
SOME_HOOKED_WORDS = "Only an agent with the guard hook installed is checked"
NO_HOOK_COUNT_WORDS = "none of their calls are blocked, no guard hook is installed here"
COUNT_WORDS = ((HELD, "{n} held"), (PARTLY, "{n} with some tools blocked"),
               (PASSING, "{n} still passing"), (UNKNOWN, "{n} where mcpgawk cannot say which calls are blocked"))
KEEP_PREFIX = "Left waiting."


def cover_here(hook_cover: str | None, hook_health: Mapping[str, str] | None) -> str:
    """`status.hook_cover`'s answer, narrowed for the agent this module was measured for.

    "none" stays "none". A hook that is installed somewhere, and not in any measured agent, is
    `COVER_OTHER`: unknown, never held. A health map that could not be read keeps "some"."""
    if hook_health and any(hook_health.get(c) == "blocked" for c in MEASURED_CLIENTS):
        return COVER_BLOCKED
    if hook_cover == COVER_NONE:
        return COVER_NONE
    if hook_health and not any(hook_health.get(c) in RUNS for c in MEASURED_CLIENTS):
        return COVER_OTHER
    return COVER_ALL if hook_cover == COVER_ALL else COVER_SOME


def for_keys(store: dict[str, Any], keys: Any, *, path: str | os.PathLike | None) -> dict[str, Hold]:
    """`blocked_tools` for each of `keys` (pass PENDING servers only: an unchanged one would read
    "Changed, still passing"). `path` is the file `store` was loaded from. With none, the store is
    not one a hook can be reading, and every answer is `unknown`: never the default store's."""
    out: dict[str, Hold] = {}
    for key in keys or ():
        if path is None:
            out[str(key)] = _unknown(str(key), UNKNOWN_PROJECTION)
            continue
        try:
            out[str(key)] = blocked_tools(store, str(key), path=path)
        except Exception:                           # noqa: BLE001 - cannot tell is not a state
            out[str(key)] = _unknown(str(key), UNKNOWN_PROJECTION)
    return out


def state_here(result: Hold | None, cover: str) -> str:
    """`hold_state`, on a machine whose hook cover is `cover`: `no-hook` where none is installed,
    `unknown` where the answer is missing or the hook is not the measured agent's."""
    if cover == COVER_NONE:
        return NO_HOOK
    if cover == COVER_BLOCKED:
        return ALL_BLOCKED
    if result is None or cover == COVER_OTHER:
        return UNKNOWN
    return hold_state(result)


def words_here(result: Hold | None, cover: str, *, qualify: bool = True) -> str:
    """The one sentence a page prints for a changed server, with no full stop at its end. The
    founder's words where a guard hook enforces them; where only some agents have the hook, a
    second sentence says so."""
    state = state_here(result, cover)
    if state == NO_HOOK:
        return NO_HOOK_WORDS
    if state == ALL_BLOCKED:
        return ALL_BLOCKED_WORDS
    if state == UNKNOWN:
        return UNKNOWN_WORDS
    words = hold_words(result)                      # type: ignore[arg-type]
    if qualify and cover != COVER_ALL and state in (HELD, PARTLY):
        return f"{words}. {SOME_HOOKED_WORDS}"
    return words


def count_states(results: Any, cover: str) -> dict[str, int]:
    """How many of `results` are in each state here. Never one word over all of them."""
    out: dict[str, int] = {}
    for result in results:
        state = state_here(result, cover)
        out[state] = out.get(state, 0) + 1
    return out


def count_words(results: Any, cover: str) -> str:
    """Several changed servers in one clause, each state counted apart: "2 held, 1 with some
    tools blocked, 3 still passing". With no hook: nothing is blocked, said once."""
    counts = count_states(list(results), cover)
    if not counts:
        return ""
    if NO_HOOK in counts:
        return NO_HOOK_COUNT_WORDS
    if ALL_BLOCKED in counts:
        return ALL_BLOCKED_COUNT_WORDS
    words = ", ".join(text.format(n=counts[state]) for state, text in COUNT_WORDS
                      if counts.get(state))
    if cover != COVER_ALL and (counts.get(HELD) or counts.get(PARTLY)):
        words += f". {SOME_HOOKED_WORDS}"
    return words


def keep_words(result: Hold | None, cover: str) -> str:
    """What "not yet" leaves behind for one server: nothing changes, and the state is said again."""
    return f"{KEEP_PREFIX} {words_here(result, cover)}."


#: PROPOSED by Claude, NOT founder decisions: the cause, said beside the state.
WHOLE_SERVER_WHY = {
    ORIGIN: "no person approved its baseline",
    SIGNATURE: "this machine is locked and its approval is not signed",
    NO_BASELINE: "it has no approved baseline",
    BASELINE_UNREADABLE: "its baseline was written by a newer mcpgawk",
}
TOOL_WHY = {
    NOT_IN_BASELINE: "not in the approved baseline",
    REMOVED: "no longer listed",
    DESCRIPTION: "description changed",
    PERMISSIONS: "can now do more than was approved",
    SAFER: "now claims to be safer than when it was approved",
    REVERTED: "changed and changed back",
    UNATTRIBUTED: "blocked",
}


def tool_why(result: Hold, tool: str) -> str:
    """Why ONE blocked tool is blocked, in TOOL_WHY's words; a safer claim names its hints
    (`decision.SAFER_WORDS`, the hook's own)."""
    cause = result.blocked.get(tool)
    if cause == SAFER and result.safer.get(tool):
        return decision.SAFER_WORDS.format(what=result.safer[tool])
    return TOOL_WHY.get(cause, TOOL_WHY[UNATTRIBUTED])


def why_words(result: Hold | None, cover: str, limit: int = 6) -> str:
    """Why this server is held, or which tools are blocked and why. Empty where nothing is
    blocked here, or nothing is known."""
    if state_here(result, cover) not in (HELD, PARTLY) or result is None:
        return ""
    if result.whole_server:
        return WHOLE_SERVER_WHY.get(str(result.whole_server_cause), "")
    tools = sorted(result.blocked)
    said = "; ".join(f"{t}: {tool_why(result, t)}" for t in tools[:limit])
    return said + (f"; and {len(tools) - limit} more" if len(tools) > limit else "")


#: PROPOSED by Claude, NOT founder decisions: several servers a locked machine blocks as a whole
#: for want of a signature, as a clause ("... so {words}").
UNSIGNED_WORDS = {
    COVER_ALL: "every call to them is blocked",
    COVER_SOME: "every call to them is blocked where the guard hook is installed",
    COVER_NONE: ("no call to them is blocked, because no guard hook is installed here (run "
                 "`mcpgawk` to add it)"),
    COVER_OTHER: "mcpgawk cannot say here which calls to them are blocked",
    COVER_BLOCKED: ALL_BLOCKED_COUNT_WORDS,
}


def unsigned_words(cover: str) -> str:
    """What happens to calls to servers whose baseline carries no valid signature on a locked
    machine (cause `SIGNATURE`: every call), by whether a guard hook is installed here."""
    return UNSIGNED_WORDS.get(cover, UNSIGNED_WORDS[COVER_SOME])


# ── any other sentence that says calls ARE blocked (FOUNDER, 6 Dec 2026, "Ok") ──────────────────
# Every agent hooked: the sentence as it stands. Some: `WHERE_HOOKED` right after its blocking
# clause (the words `approve --help` already says). None: no call is blocked, said in hold.py's
# own words. A hook only in an agent this module was not measured through (`COVER_OTHER`), and a
# cover nobody passed, keep "cannot say" and "where the guard hook is installed" respectively.
WHERE_HOOKED = "where the guard hook is installed"
#: NO_HOOK_WORDS / NO_HOOK_COUNT_WORDS without the state's label, for one server and for several.
NO_HOOK_IT = NO_HOOK_WORDS[len("Changed: "):]
NO_HOOK_THEM = NO_HOOK_COUNT_WORDS
#: UNSIGNED_WORDS[COVER_OTHER], for several servers and for one.
CANNOT_SAY_THEM = UNSIGNED_WORDS[COVER_OTHER]
CANNOT_SAY_IT = "mcpgawk cannot say here which calls to it are blocked"


def blocked_here(words: str, cover: str | None, *, at: str, none: str, other: str) -> str:
    """`words`, a sentence that says calls ARE blocked, on a machine whose cover is `cover`:
    unchanged where every agent is hooked, `WHERE_HOOKED` inserted right after `at` (its blocking
    clause) where only some are or nobody said, `none` where no hook is installed, `other` where
    the only hook is in an agent the per-tool behaviour was not measured through. COVER_PERSONAL:
    the sentence stands (the hook runs and blocks), and STALE_HOOK_WORDS follow it after "; "."""
    if cover in (COVER_ALL, COVER_BLOCKED):
        return words
    if cover == COVER_PERSONAL:
        return f"{words.rstrip('.')}; {STALE_HOOK_WORDS}"
    if cover == COVER_NONE:
        return none
    if cover == COVER_OTHER:
        return other
    if at not in words:                             # a caller's bug: never print an unqualified claim
        raise ValueError(f"blocking clause {at!r} not in {words!r}")
    return words.replace(at, f"{at} {WHERE_HOOKED}", 1)
