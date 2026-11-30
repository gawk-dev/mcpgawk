"""`mcpgawk` with no arguments — the whole journey, one command.

WHY THIS EXISTS. Every protection in this product worked and none of them were ON. The author's
own machine, 2026-07-27: eleven MCP servers across six agents, the guard hook not installed, and
`mcpgawk scan` returning a wall of SKIPPED with zero findings. The capabilities were never the
problem; the user having to know `scan` then `approve` then `guard install` was.

So the front door does the whole thing: find the fleet, ask once, scan, let the baseline settle,
turn runtime checking on, and say plainly what is covered and what is not.

THREE RULES, each one a correction of something this product got wrong:

1. **Ask once, remember.** The consent decision is stored (`~/.mcpgawk/consent.json`, 0600). A
   security tool that re-interrogates you every run trains you to stop reading it.

2. **Say what will change BEFORE asking, and name the undo.** The rustup-init pattern. Modifying
   config that is not ours without disclosure is the thing clig.dev tells you not to do.

3. **Never let absence read as safety.** Servers that could not be checked are named with the
   reason, every run, beneath the findings — never folded into a coverage percentage and never
   silently dropped. "Nothing was found" and "nothing was looked at" must never render alike.

Idempotent by construction: re-running is how you check on things. The second run reports what
changed, not the whole world again.
"""
from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from . import terminal

from . import history, state, state_home

#: Where the fleet-launch decision is remembered. Beside the other local state, owner-only.
CONSENT_PATH = Path.home() / ".mcpgawk" / "consent.json"
_CONSENT_DEFAULT = CONSENT_PATH


def consent_path() -> Path:
    """Where the decision is kept NOW. `CONSENT_PATH` is fixed when this module is imported, so
    on its own it could not follow MCPGAWK_STATE_HOME; a test that replaces it still wins."""
    if CONSENT_PATH != _CONSENT_DEFAULT:
        return CONSENT_PATH
    return state_home.mcpgawk_dir() / "consent.json"

#: Bumped when the QUESTION changes materially. A stored answer only carries forward while it is
#: an answer to the same question — silently reusing consent given for narrower terms would be
#: exactly the kind of quiet scope creep this product exists to catch elsewhere.
CONSENT_VERSION = 1

LAUNCH_ALL = "launch"
REMOTE_ONLY = "remote-only"


def load_consent() -> str | None:
    """The remembered fleet-launch decision, or None if never asked (or asked differently)."""
    try:
        data = json.loads(consent_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("version") != CONSENT_VERSION:
        return None
    choice = data.get("scan_local")
    return choice if choice in (LAUNCH_ALL, REMOTE_ONLY) else None


def save_consent(choice: str) -> None:
    """Remember the decision. A failure here is reported, never fatal: not being able to REMEMBER
    an answer must not stop us acting on the answer we were just given."""
    try:
        target = consent_path()
        state.secure_dir(target.parent)
        target.write_text(
            json.dumps({"version": CONSENT_VERSION, "scan_local": choice}, indent=2),
            encoding="utf-8")
        state.harden(str(target))
    except OSError as exc:
        print(f"mcpgawk: couldn't save your choice ({exc}) — you'll be asked again next time.",
              file=sys.stderr)


def consent_prompt(local_count: int, agents: list[str]) -> str:
    """The one question, with full disclosure of what changes and how to undo it.

    The framing matters and is the honest one: these servers are ALREADY in your agent's config,
    which means that agent starts them every session. Scanning them runs the same code that
    already runs — it is not new exposure. Default-denying them (the old behaviour) protected
    nobody from anything and returned a wall of SKIPPED instead of findings.
    """
    where = ", ".join(agents) if agents else "your agents"
    # Said per platform (row 6, FOUNDER 2026-11-27): promised only where it will be added. On
    # Windows mcpgawk adds the task itself ("go with a") and refuses from an administrator window,
    # so that window is told so here, before anything runs.
    from . import hook_job
    short = hook_job.setup_words_short()
    if short is None:
        job = ("    a background check     every 15 minutes, in your own account: puts the hook back\n"
               "                           if something other than you removes it\n")
    elif hook_job._platform().startswith("win"):
        job = (f"    a background check     NOT added here: {short}\n"
               "                           (I print how to add it from an ordinary window)\n")
    else:
        job = ("    a background check     NOT added automatically here yet: I print the one\n"
               "                           command that adds it (every 15 minutes, your account)\n")
    return (
        f"\n  To check a local server I have to start it — the same way {where} already\n"
        f"  starts it every session. Scanning {local_count} of them runs code that already runs\n"
        f"  on this machine; it is not new exposure.\n"
        f"\n  What I will change:\n"
        f"    ~/.mcpgawk/            your approved baseline and this answer\n"
        f"    your agent settings    one hook that checks each MCP call (existing hooks kept)\n"
        + job +
        "  Undo any time:  mcpgawk guard uninstall\n"
        "\n    [1] Check everything          (recommended — asked once, then remembered)\n"
        "    [2] Remote servers only        (local servers stay unchecked)\n"
        "\n  > "
    )


def ask_consent(local_count: int, agents: list[str], *,
                stdin_isatty: bool | None = None, ask=input, err=None) -> str | None:
    """Ask the one question. Returns the choice, or None when we cannot ask (non-interactive).

    Returning None rather than defaulting is deliberate: a non-interactive run must not INVENT a
    consent decision in either direction. The caller degrades to remote-only and says so, which is
    a stated limitation rather than a silent one.
    """
    err = sys.stderr if err is None else err
    isatty = terminal.stdin_is_terminal() if stdin_isatty is None else stdin_isatty
    if not isatty:
        return None
    err.write(consent_prompt(local_count, agents))
    err.flush()
    try:
        reply = (ask() or "").strip().lower()
    except (EOFError, KeyboardInterrupt):
        err.write("\n")
        return None
    # Default (bare Enter) is the recommended option, matching what the prompt marks. Anything
    # unrecognised is NOT treated as agreement.
    if reply in ("", "1", "y", "yes"):
        return LAUNCH_ALL
    if reply in ("2", "n", "no"):
        return REMOTE_ONLY
    return None


def at_approved_baseline(store: dict[str, Any],
                         pending: "list[str] | None" = None) -> list[str]:
    """Keys "at an approved baseline": an approved record, and no pending drift from it.

    ONE rule for the bare run's "Protected", `status`'s count and the panel's See step. The panel
    counted every approved record, pending or not, so during a rug pull it read "1 at an approved
    baseline" beside the CLI's and status's 0 (e2e flow 5, 2026-10-05). `pending` may be passed by
    a caller that already computed `history.pending(store)`; it is not a second rule."""
    servers = store.get("servers") or {}
    waiting = set(history.pending(store) if pending is None else pending)
    return [k for k in servers
            if k not in waiting and history.approved(store, k) is not None]


@dataclass(frozen=True)
class BaselineFacts:
    """The sets a surface may count, each under its own name (`baseline_facts`)."""
    #: THE count the noun "baseline" carries: `at_approved_baseline`. Store-wide, so a server
    #: with an approved record that no agent config declares any more is in it, as `status` counts.
    at_baseline: list[str]
    #: An approved record whose newest sighting differs from it: waiting on a decision.
    changed_waiting: list[str]
    #: Configured servers (one per config name), and how many of them have an approved record
    #: for the guard hook to compare a call against, changed ones included. None when the caller
    #: gave no fleet.
    configured: "int | None"
    configured_with_record: "int | None"
    _store: dict[str, Any]

    def words(self, *, plural: bool = False) -> str:
        """The words after the count of `at_baseline` (history.at_baseline_words_for)."""
        return history.at_baseline_words_for(self._store, self.at_baseline, plural=plural)


def baseline_facts(store: dict[str, Any],
                   configured: "Iterable[str | None] | None" = None,
                   pending: "list[str] | None" = None) -> BaselineFacts:
    """What counts as a baseline, answered ONCE for every surface (release walk W16, 2026-11-27).

    One machine showed "18 baseline(s)" (Trust: every approved record), "14 of 20 servers have a
    baseline" (Activity and /next: configured servers, changed ones included), "14 servers at a
    baseline — 13 you approved, 1 …" (/next) and "11 at a baseline — 8 you approved, 3 …"
    (status, Today). THE RULE FOR WORDS: the noun "baseline" with a count means `at_baseline` and
    nothing else. A sentence that needs another set says that set's own words ("N of M configured
    servers have a record to compare a call against", "N changed since their baseline and waiting
    on you"), so two different numbers never carry one noun.

    `configured` is the store key of each configured server, one per config name, None for a
    server with no record; `pending` may be passed by a caller that already has
    `history.pending(store)`."""
    waiting = list(history.pending(store) if pending is None else pending)
    at = at_approved_baseline(store, waiting)
    rows = None if configured is None else list(configured)
    return BaselineFacts(
        at_baseline=at,
        changed_waiting=[k for k in waiting if history.approved(store, k) is not None],
        configured=None if rows is None else len(rows),
        configured_with_record=None if rows is None else sum(
            1 for k in rows if k and history.approved(store, k) is not None),
        _store=store)


def protection_report(store: dict[str, Any], guard_line: str,
                      unchecked: list[tuple[str, str]]) -> str:
    """What the user is left with: what is covered, what needs them, what was not checked.

    Ordered by what the reader must DO — a change waiting on a decision first, because that is the
    only part that is blocking, then the state of protection, then the honest coverage gaps. The
    'not checked' block is never omitted and never summarised into a number."""
    waiting = history.pending(store)
    appeared = history.held(store)
    # Only a server with an approved record is covered. Counting every row put a planted server
    # that appeared after the fleet approval under "Protected" (0.1.68, 2026-10-04).
    facts = baseline_facts(store, pending=waiting)
    covered = facts.at_baseline

    out: list[str] = [""]
    if waiting:
        # From the one origin rule: "since you approved them" only when a person approved every
        # one; otherwise "since their baseline", as `status` says it (e2e, 2026-10-05).
        out.append(f"  {len(waiting)} server(s) changed "
                   f"{history.changed_since(store, waiting, plural=True)} — your agents are")
        out.append("  blocked from calling them until you decide:")
        for key in waiting:
            out.append(f"      {history.display_name(store, key)}")
        out.append("    See what moved:  mcpgawk scan")
        out.append("    Accept it:       mcpgawk approve <name>")
        out.append("")

    out.append(f"  Protected: {len(covered)} server(s) "
               f"{facts.words(plural=True)}.")
    out.append(f"  {guard_line}")

    if appeared:
        fleet = history.fleet_baseline(store) or {}
        since = str(fleet.get("approved_at") or "")[:10] or "an earlier date"
        out.append("")
        out.append(f"  Appeared ({len(appeared)}) — in an agent config since your fleet approval on "
                   f"{since}, and given no baseline:")
        for key in appeared:
            out.append(f"      {history.display_name(store, key)}")
        out.append("    Review it with `mcpgawk scan`, then accept it: mcpgawk approve <name>")

    if unchecked:
        out.append("")
        out.append(f"  Not checked ({len(unchecked)}) — absence of a finding here is not a clean bill:")
        for name, why in unchecked:
            out.append(f"      {name:<28} {why}")
    return "\n".join(out) + "\n"
