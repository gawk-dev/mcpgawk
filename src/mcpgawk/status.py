"""`mcpgawk status` — one answer to "is anything watching, and what is it watching against?"

WHY. The answer used to be spread across three commands a user had to know existed and then
correlate themselves (`guard status`, `enforce status`, `monitor status`). On the author's own
machine the true answer was "nothing is watching", and nobody knew — because finding out required
already suspecting it.

THE RULE THIS FILE EXISTS TO KEEP: **coverage is stated per agent, never in aggregate.** The guard
hook installs into Claude Code's settings only. A user running Cursor or Codex who sees a cheerful
"Protected ✓" would be actively misled — the most dangerous output this product could produce,
because it converts a gap into a belief of safety. So every agent found on this machine is listed
with its own state, and an agent we cannot cover says so.

Read-only by construction: it opens stores, never writes them, and never starts anything.
"""
from __future__ import annotations

import os
import shlex
from pathlib import Path
from collections.abc import Iterable
from typing import Any

from .outcome import BLOCKED, outcome_word  # noqa: F401 - the one source of the outcome word
# A managed hook this account cannot run (guard.BLOCKED): one place for its words.
from .guard import BLOCKED_HOOK_FIX, BLOCKED_HOOK_WORDS  # noqa: F401


def connector_words(n: int) -> str:
    """An agent's claude.ai connectors, said as status and the panel's Agents tab both say them
    (N10, re-walk 2026-11-30: status named them and the Agents tab did not). "" for none."""
    if not n:
        return ""
    return (f"plus {_num(n)} claude.ai connector(s) in your Anthropic account: named, not "
            f"measured (no local endpoint to scan)")


#: The first mcpgawk that keeps full-length evidence with an approval. TO CONFIRM at release.
STRONG_CHECK_SINCE = "0.1.105"


def weak_words(n: int) -> str | None:
    """PROPOSED (spec 2026-12-12 section 10; remedy changed in the second review of 12 Dec 2026,
    awaiting approval): how many approvals rest on the older evidence. None for none. What is
    counted is `history.weak_baselines`: approvals with no full-length evidence this machine
    trusts, whenever they were made. The remedy is the approval itself, which shows what it
    approves before it asks, or `--stronger` for the unchanged ones."""
    if not n:
        return None
    if n == 1:
        # PROPOSED (wording pass W43): one remedy; --stronger names any server it cannot move.
        return ("1 approved server is on the older check: its approval keeps no full-length "
                "record of its tools. To move it to the stronger check: `mcpgawk approve "
                "--stronger` (it shows the server first, and says if you must approve it on its "
                "own).")
    # PROPOSED (wording pass W44): one remedy, one entry point.
    return (f"{n} approved servers are on the older check: their approvals keep no full-length "
            f"record of their tools. To move them to the stronger check: `mcpgawk approve "
            f"--stronger` (it shows each server first, and names any you must approve on its own).")


def unprotected_words(names: "list[str]") -> str | None:
    """PROPOSED (second review of 12 Dec 2026, awaiting approval): the servers whose approval has
    no pin under today's rule (`history.unprotected_baselines`), by name. Since the short-check
    pass was removed they are held (spec S4, as S3) until one approval, which is the remedy."""
    if not names:
        return None
    one = len(names) == 1
    them = "1 of them is" if one else f"{len(names)} of them are"
    return (f"{them} blocked until you approve {'it' if one else 'each'} again, because "
            f"{'its' if one else 'their'} approval cannot tell an unchanged server from one "
            f"rewritten to look unchanged: {', '.join(names)}. In your own terminal: `mcpgawk "
            f"approve --stronger` (it shows each one and asks before it approves).")


#: PROPOSED (second review of 12 Dec 2026, finding 7, awaiting approval): an enrolled laptop
#: whose organisation holds a strong list (it was sent one, or has a file for it) and whose own
#: copy is missing or does not verify beside the approved list.
STRONG_LIST_MISSING = ("Your organisation keeps a full-length record of its approved tools, but the "
                       "copy on this machine is missing or does not verify, so servers on the "
                       "approved list are on the older check here. The next report fetches it "
                       "again; to fetch it now: `mcpgawk org send`.")


def strong_list_missing() -> bool:
    """Enrolled, the plane has sent a strong list before (any outcome) or a file for one is here,
    and no strong list this laptop would use is held now. Never raises."""
    try:
        from pathlib import Path as _Path

        from . import history, org_catalogue, org_mode, org_send
        if org_send._stored_token() is None:
            return False
        had = isinstance(org_send.state().get("strong_list"), dict)
        there = org_mode.strong_path(_Path(history.default_path())).exists()
        return (had or there) and org_catalogue.stored_strong_version() is None
    except Exception:                              # noqa: BLE001 - a missing line, never a crash
        return False


def org_list_words(version: int, *, strong: bool) -> str:
    """A3 (W10, demo fix batch 15 Dec 2026; APPROVED wording, FOUNDER 15 Dec 2026): on an
    organisation machine, which approved list decides its calls and which check it gives. No screen
    said the stronger list was in use; `org inventory` on the approver's machine was the only place
    that counted it."""
    if strong:
        # Not "each approved tool": a list can carry a full-length record for some servers only.
        return (f"Your organisation's approved list (version {version}) decides calls on this "
                f"machine, with the stronger check for the servers it fully records.")
    return (f"Your organisation's approved list (version {version}) decides calls on this machine, "
            f"on the older check. Your security team moves it to the stronger check by signing the "
            f"list again.")


def org_list_state() -> "dict | None":
    """{"version": n, "strong": bool} for the organisation list this machine holds and would use,
    or None (not managed, or no list held that verifies). Never raises."""
    try:
        from . import history, org_catalogue
        if not history.org_managed():
            return None
        version = org_catalogue.stored_catalogue_version()
        if version is None:
            return None
        return {"version": version, "strong": org_catalogue.stored_strong_version() is not None}
    except Exception:                              # noqa: BLE001 - a missing line, never a crash
        return None


def org_older_writer_words(path: str | None) -> str | None:
    """A10 (PROPOSED wording): an organisation machine whose list carries a full-length record and
    whose guard file an older mcpgawk wrote. That file has no full-length digests, so
    org_guard.decide holds every server the record covers as "not checked yet" (`last2` absent)
    until this build scans. Without a full-length record the older check allows as before, and
    nothing is said (the list line says it is on the older check)."""
    if not path:
        return None
    return (f"An older mcpgawk on this machine wrote the guard file ({path}), so calls to servers "
            f"your organisation approved with the stronger check are blocked until this mcpgawk "
            f"scans them. Update every mcpgawk installed on this machine, then run `mcpgawk scan`.")


def older_writer_words(path: str | None) -> str | None:
    """Spec case 17 (PROPOSED, final review round 3): an older mcpgawk on this machine wrote the
    guard file, so its servers are held. None when this build wrote it. The guard file does not
    record which install wrote it, so no install path is named."""
    if not path:
        return None
    return (f"An older mcpgawk on this machine wrote the guard file ({path}), so mcpgawk cannot "
            f"use the stronger check on your servers and blocks their calls. Update every mcpgawk "
            f"installed on this machine, then run `mcpgawk scan`.")


def _one_line_name(name: object) -> str:
    """A server's name as one printable line of at most 80 characters (the name is the server's
    own text)."""
    text = "".join(ch if ch.isprintable() else " " for ch in str(name))
    return text if len(text) <= 80 else text[:79] + "…"


def _num(value: object) -> str:
    """One number format, the panel's (`panel._num`): thousands separated (N9)."""
    return f"{value:,}" if isinstance(value, int) and not isinstance(value, bool) else str(value)


#: Agents whose MCP calls the guard hook can currently intercept. Claude Code exposes PreToolUse
#: hooks; the others have no equivalent interception point wired yet, so they are covered only by
#: the enforce proxy (which routes the server itself, not the agent).
def _hook_capable() -> set[str]:
    """Sourced from the adapter registry, never a hand-kept list — adding an agent must not
    require remembering to update the thing that reports coverage."""
    try:
        from .agents import ADAPTERS
        return set(ADAPTERS)
    except Exception:                              # noqa: BLE001
        return {"claude-code"}


HOOK_CAPABLE = _hook_capable()

#: Display names for the client ids `discover` attributes servers to.
CLIENT_LABELS = {
    "antigravity": "Antigravity",
    "claude-code": "Claude Code",
    "claude-desktop": "Claude Desktop",
    "claude-desktop-extension": "Claude Desktop extension",
    "cursor": "Cursor",
    "codex": "Codex",
    "gemini-cli": "Gemini CLI",
    "kimi": "Kimi CLI",
    "kiro": "Kiro",
    "windsurf": "Windsurf",
    "zed": "Zed",
    "vscode": "VS Code",
    "amp": "Amp",
    "cline": "Cline",
    "continue": "Continue",
    "goose": "Goose",
    "junie": "Junie",
    "lmstudio": "LM Studio",
    "opencode": "opencode",
    "roo": "Roo Code",
    "warp": "Warp",
}


def _label(client: str) -> str:
    return CLIENT_LABELS.get(client, client)


def agents_on_this_machine(entries: dict[str, Any] | None) -> dict[str, int]:
    """{client_id: server_count} across everything discovery found."""
    counts: dict[str, int] = {}
    for entry in (entries or {}).values():
        if not isinstance(entry, dict):
            continue
        for client in entry.get("_clients") or []:
            counts[str(client)] = counts.get(str(client), 0) + 1
    return counts


def account_connectors(home=None, exclude=None) -> dict[str, int]:
    """{client: count} of claude.ai account connectors (discover.detect_unscannable): no local
    endpoint, so never scanned, but Claude Code's hook sees their calls. Without them a
    connectors-only Claude Code user was told "No MCP-using agents found" (W14, 2026-11-21)."""
    from .discover import detect_unscannable
    n = sum(1 for f in detect_unscannable(home, exclude=exclude) if f.get("kind") == "account-hosted")
    return {"claude-code": n} if n else {}


def undeclared_servers(home=None, exclude=None) -> dict[str, int]:
    """{client: count} of servers Claude Code knows by name that are NOT claude.ai connectors and
    that no config file mcpgawk reads here declares (discover.NOT_DECLARED_HERE). They were counted
    as connectors until 2026-12-10 (claude-artifacts, a second macOS account), which put the row on
    the connectors-only words. The hook holds a call to one as a server it has no record of."""
    from .discover import NOT_DECLARED_HERE, detect_unscannable
    n = sum(1 for f in detect_unscannable(home, exclude=exclude) if f.get("kind") == NOT_DECLARED_HERE)
    return {"claude-code": n} if n else {}


def known_names(entries: dict | None) -> set[str]:
    """Every name a configured server goes by (cli._known_names without the skipped list): the scan
    and the panel exclude these from the unscannable list, and status excluded only the keys."""
    names: set[str] = set()
    for n, e in (entries or {}).items():
        names.add(str(n))
        if isinstance(e, dict):
            names.update(str(v) for v in (e.get("_names") or {}).values())
            names.update(str(a) for a in (e.get("_aliases") or ()))
    return names


def hook_health_by_client() -> dict[str, str]:
    """{client id: "absent"|"broken"|"ok"} — asked of EACH agent's own config.

    One global "the guard is installed" boolean used to be applied to every hook-capable client, so
    installing into Claude Code alone printed Cursor and Gemini CLI as ON — "every MCP call
    checked" — for agents that had never been wired. Protection is per-agent because the config
    file is per-agent; there is no machine-wide answer to give.
    """
    try:
        from . import guard
        from .agents import ADAPTERS
    except Exception:                              # noqa: BLE001
        return {}
    out: dict[str, str] = {}
    for key, adapter in ADAPTERS.items():
        try:
            out[key] = guard.hook_health_for(adapter)
        except Exception:                          # noqa: BLE001
            # An unreadable config is not "protected". Degrade THAT agent, never the whole answer.
            out[key] = "absent"
    return out


#: WHETHER A GUARD HOOK IS HERE TO BLOCK ANYTHING (0.1.90 walk, 2026-11-16). Every surface said
#: "blocked until you decide" on a machine with no guard hook installed, where nothing blocks
#: anything. `hook_cover` answers it: "all" = every agent here has a working hook, "some" = some
#: do (or it could not be told), "none" = no agent has one. Only a hook that can RUN counts
#: ("broken" blocks nothing). The WORDS for a changed server are hold.py's (F1): the founder's
#: three states, gated on this answer. This module keeps no hold words of its own.


def on_words(*, mode: str | None, mode_why: str | None, servers: int, connectors: int,
             others: int = 0,
             approved: int, by_name: int = 0, error: str | None = None,
             copy: str | None = None, org_untrusted: str | None = None, no_key: bool = False,
             builtins: bool = False) -> str:
    """What a running guard hook DOES with this agent's MCP calls, in the hook's own terms.

    THE ROW FOLLOWS THE HOOK, NOT THE STORE. Until 0.1.95 this row was worded from the store alone
    ("no server has an approved baseline yet, so calls are seen and logged, not checked") while the
    hook, since W1 class G, HOLDS every call to a server no person approved, and every claude.ai
    connector not allowed by name. Measured 2026-11-26 on the 0.1.95 candidate: the hook denied the
    call and this row said it was not checked; with a verify profile and nothing approved, it said
    "every MCP call checked against your baseline" when there was no baseline. Each wording below is
    the hook's own outcome for that state, and tests/test_status_says_what_the_hook_does.py runs the
    real hook in each one.

    `mode` is guard_hook's own answer (`_machine_mode_detail`); None is read as personal (callers
    that render without collecting). `approved` counts only servers whose approval the hook accepts
    (on a locked machine, signed ones). `by_name` counts servers allowed by name only, which pass
    with their tools not checked. `copy` is the hook's own cause when its copy of the approvals is
    stale or unreadable (every server is then held); `org_untrusted` why an organisation anchor
    cannot be trusted (everything held). `builtins`: this agent's hook also sees Claude Desktop's
    own tools (guard_hook.AGENT_BUILTIN_SERVERS), which pass and are not MCP servers, so a "blocked"
    claim names them as the exception. No approval command is named: an agent can read this screen,
    and the hook's own message to the person names the step."""
    if error:
        return (f"hook running; status could not read what the hook checks here ({error}), so it "
                f"cannot say which calls pass")
    if mode == "organisation":
        if org_untrusted:
            return (f"hook running; this machine's organisation anchor cannot be trusted "
                    f"({org_untrusted}), so every call to an MCP server is blocked until your "
                    f"administrator repairs it")
        # guard_hook._decide_org: the signed list decides; a developer cannot approve here.
        return ("hook running; this machine follows your organisation's signed list: every call "
                "to a server not on it is blocked until your security team approves it")
    if mode == "undecidable":
        why = f" ({mode_why})" if mode_why else ""
        return (f"hook running; it cannot tell how this machine is set up{why}, so every MCP call "
                f"is blocked until your administrator repairs it")
    if copy:
        # NOT_APPROVED_PERSON["copy"]: every server is held, built-ins too (they need a fresh copy).
        return (f"hook running; {copy}, so every call to an MCP server is blocked until you run "
                f"`mcpgawk scan` in your own terminal to rebuild it (that approves nothing)")
    named = (f"; {by_name} server(s) allowed by name pass, their tools not checked"
             if by_name else "")
    held = ("every call to an MCP server is blocked"
            + (" (Claude Desktop's own tools are not)" if builtins else ""))
    # LOCKED, AND THIS ACCOUNT HAS NO APPROVAL KEY (approval_lock.no_key_here): "approve one in
    # your own terminal" is false here, `approve` can only refuse. The guard's own fact
    # (guard_hook.LOCKED_HUMAN_NO_KEY), and like it no remedy and no command.
    no_key = bool(no_key) and mode == "locked"
    if no_key:
        from .approval_lock import NO_KEY_WORDS
    # LOCKED, NO SERVER COUNTED, CONNECTORS NAMED (Mac mini second account, 2026-12-10): the row
    # said "a call to a claude.ai connector is blocked until you allow that connector by name",
    # while the guard refused claude-artifacts, a local server, with LOCKED_REFUSAL. Locked, the
    # hook has ONE rule for every name (guard_hook._decide: `strict_refuse` before any connector
    # branch): no approval signed with the approval passphrase = refused. The connector rule
    # (NOT_APPROVED_PERSON["connector"]) fires only unlocked, and only for a `claude_ai_` name;
    # and the connector count can name servers that are not claude.ai connectors at all (Claude
    # Code's needs-auth cache, discover.detect_unscannable), so the row may not lean on it here.
    locked_held = ("this machine is locked, so a call to any MCP server or claude.ai connector "
                   "that has no approval signed with the approval passphrase is blocked"
                   + (" (Claude Desktop's own tools are not)" if builtins else ""))
    if mode == "locked" and servers == 0 and (connectors or others):
        if no_key:
            return "hook running; " + locked_held + "; " + NO_KEY_WORDS + named
        return ("hook running; " + locked_held + " until the person at this machine reviews it "
                "and approves it in their own terminal" + named)
    if servers == 0 and connectors:
        # Unlocked (personal): a `claude_ai_` name is held until allowed by name; any other name
        # mcpgawk has no record of is held as "unseen" (guard_hook._decide, class G).
        return ("hook running; a call to a claude.ai connector is blocked until you allow that "
                "connector by name in your own terminal (its tools are then not checked); a call "
                "to any other MCP server is blocked"
                + (" (Claude Desktop's own tools are not)" if builtins else "")
                + " until you run `mcpgawk` in your own terminal to scan your servers and approve "
                "them" + named)
    if servers == 0 and others:
        # Names Claude Code knows that no config file here declares and that are not claude.ai
        # connectors (status.undeclared_servers): the hook has no record of them (class G, unseen).
        return (f"hook running; mcpgawk has no record of {_num(others)} MCP server(s) this agent "
                "knows by name (no config file mcpgawk reads here declares them), so a call to one "
                "is blocked" + (" (Claude Desktop's own tools are not)" if builtins else "") + named)
    if servers == 0:
        return "hook running; no MCP server is configured for this agent yet" + named
    if approved == 0:
        if no_key:
            return ("hook running; this machine is locked and no server has an approval signed "
                    f"with the approval passphrase, so {held}; " + NO_KEY_WORDS + named)
        if mode == "locked":
            return ("hook running; this machine is locked and no server has an approval signed "
                    f"with your passphrase, so {held} until you approve one in your own "
                    "terminal" + named)
        return (f"hook running; no server is approved yet, so {held} until you run `mcpgawk` in "
                "your own terminal to scan your servers and approve them" + named)
    # Since B4 the hook checks the DECLARED surface and, where verify has recorded observations,
    # OBSERVED behaviour: say both, or the stronger free tier reads as if it did not exist.
    return ("every call to an MCP server checked against your baseline + observed behaviour "
            "(where recorded)" + named)


def hook_words(client: str, *, servers: int, connectors: int, facts: dict,
               approved: int | None = None, others: int = 0) -> str:
    """What a running guard hook does with ONE agent's MCP calls: `on_words`, fed from
    `runtime_facts`. `mcpgawk status` and the panel's Agents tab both call THIS (release walk W5:
    the tab built its own arguments, passed no connectors, and threw the words away whenever a
    server was approved, so "N server(s) allowed by name pass, their tools not checked" was on
    one screen and missing from the other)."""
    facts = facts if isinstance(facts, dict) else {}
    usable = facts.get("usable_total")
    return on_words(mode=facts.get("machine_mode"), mode_why=facts.get("machine_mode_why"),
                    servers=servers, connectors=connectors, others=others,
                    approved=(approved or 0) if usable is None else usable,
                    by_name=facts.get("name_only_total") or 0, error=facts.get("facts_error"),
                    copy=facts.get("copy_problem"), org_untrusted=facts.get("org_untrusted"),
                    builtins=client == "claude-code", no_key=bool(facts.get("no_key")))


def runtime_facts(store: dict | None, covered: "Iterable[str]" = (),
                  store_path: "str | Path | None" = None) -> dict:
    """The facts `on_words` needs, read by the hook's own rules:
      * the machine's mode: `guard_hook._machine_mode_detail`, the hook's own answer;
      * the approved servers the hook will ACCEPT. Personal: a baseline a person stands behind
        (history.VOUCHED_ORIGINS, which the hook mirrors as PERSON_ORIGINS); a first sighting is
        held (class G) even though `at_approved_baseline` lists it. Locked: a valid signature
        (`history.signature_state`); an approval from before the lock is refused;
      * the servers allowed by name only, which pass unchecked (locked: signed ones only).
    If any of it cannot be read, `facts_error` says so and the row claims neither "held" nor
    "checked": a swallowed error must never read as a plausible answer (cross-check 2026-11-27:
    a NameError here rendered "0 allowed by name" beside a name-only server the hook passed).

    STATED LIMIT: the hook's store is `guard_hook.history_path()` as THIS process resolves it. The
    installed hook, under -E, drops every MCPGAWK_*/GAWK_* variable and takes HOME from the account
    database (guard_hook.py, the isolated start). The two agree in every documented case (a normal
    HOME, with or without MCPGAWK_STATE_HOME, which the hook never reads). They differ only under
    the undocumented MCPGAWK_HISTORY override or a HOME that is not the account's own; there the row
    describes the overridden store. The test suite models the hook with that very override."""
    from . import history
    covered = list(covered)
    facts: dict = {"machine_mode": None, "machine_mode_why": None, "name_only_total": 0,
                   "usable_total": 0, "facts_error": None, "copy_problem": None,
                   "org_untrusted": None, "no_key": False}
    try:
        from . import guard_hook
        mode, why = guard_hook._machine_mode_detail()
        facts["machine_mode"], facts["machine_mode_why"] = mode, why
        if mode == "organisation":
            from . import org_trust
            anchor = org_trust.read_org_anchor()
            if anchor.status != "trusted":         # guard_hook: an untrusted one holds everything
                facts["org_untrusted"] = anchor.why or anchor.status
            return facts
        if mode != "personal" and mode != "locked":
            return facts
        # THE STORE THE HOOK READS, which is not always the one this screen shows: the hook never
        # follows MCPGAWK_STATE_HOME (round 10, 2026-11-26), so with it set the row must describe
        # the approvals in the person's own home, where the hook checks every call.
        hook_path = Path(guard_hook.history_path())
        if store_path is not None and hook_path != Path(store_path):
            from .protect import at_approved_baseline
            store, problem = history.load_checked(str(hook_path))
            if problem:
                raise RuntimeError("the hook's own store cannot be read")
            covered = at_approved_baseline(store)
        # The hook's own verdict on its copy of the approvals: stale or unreadable holds every
        # server (NOT_APPROVED_PERSON["copy"]). Asked through the hook's reader, never re-derived.
        _rec, note, _refuse, _others = guard_hook._lookup("mcpgawk-status-probe", hook_path)
        facts["copy_problem"] = guard_hook._unreadable_cause(note)
        if mode == "locked":
            # Whether THIS account can approve at all: the key beside the store the hook reads.
            from . import approval_lock as al
            facts["no_key"] = al.no_key_here(hook_path)
        if store is None:
            return facts
        # The names the hook accepts: on a locked machine, only a signature this lock's key
        # verifies (history.name_only_in_force, the rule every listing reads).
        by_name, _not_in_force = history.name_only_in_force(store)
        if mode == "locked":
            # A VALID signature, not "not listed by needs_signature": that lists only entries with
            # an approved record, so a first sighting (refused when locked) slipped through it.
            usable = [k for k in covered if history.signature_state(store, k) == "valid"]
        else:
            usable = [k for k in covered
                      if history.baseline_origin(store, k) in history.VOUCHED_ORIGINS]
        facts["usable_total"], facts["name_only_total"] = len(usable), len(by_name)
    except Exception as exc:                       # noqa: BLE001 - said, never a plausible number
        facts["facts_error"] = type(exc).__name__
    return facts


def hook_cover(hook_health: dict[str, str] | None,
               agents: Iterable[str] | None = None) -> str:
    """"all", "some" or "none": how many of the agents here have a working guard hook (the
    gate hold.py's words are read through). `hook_health` None = could not be read, which
    claims neither a hold nor its absence; so does an EMPTY map, which is what the probe hands
    back when it failed (every install has adapters to ask). `agents` None = which agents are here
    is not known, so a working hook somewhere only earns "some".

    Judged over the agents PRESENT, as scan's nudge (`cli._hook_coverage`) judges them: a Claude
    Code hook on a machine whose only agent is Cursor holds nothing that reaches a server here.
    With no agent found, a working hook stands for them, as it does there."""
    if not hook_health:
        return "some"
    # A hook set up for a personal machine (guard.STALE) runs and checks: cover, never "none".
    # ...and so does one that blocks every call (guard.BLOCKED): a hook is there and acting.
    on = {c for c, h in hook_health.items() if h in ("ok", "stale", "blocked")}
    if not on:
        return "none"
    if agents is None:
        return "some"
    present = set(agents)
    # A hook that blocks every call (guard.BLOCKED) is not "all checked": "some" claims neither,
    # and the words about a changed server say BLOCKED through hold.cover_here.
    blocked = {c for c, h in hook_health.items() if h == "blocked"}
    if not present:
        return "some" if blocked else "all"
    if not present & on:
        return "none"
    return "all" if present <= on and not present & blocked else "some"


def hold_cover(hook_health: dict[str, str] | None,
               agents: Iterable[str] | None = None) -> str:
    """`hook_cover`, narrowed for the words about a changed server (`hold.cover_here`): where the
    only working hook is in an agent the per-tool behaviour was not measured for, nothing is
    claimed about which calls are blocked."""
    from . import hold
    return hold.cover_here(hook_cover(hook_health, agents), hook_health)


def _present_here() -> "list[str] | None":
    try:
        from .discover import discover_servers
        found = discover_servers()
        entries = found[0] if isinstance(found, tuple) else found
        return list(agents_on_this_machine(entries))
    except Exception:                               # noqa: BLE001
        return None


def hold_cover_here() -> str:
    """`hold_cover` for this machine. Cannot tell is "some", which claims neither."""
    present = _present_here()
    try:
        return hold_cover(hook_health_by_client(), present)
    except Exception:                               # noqa: BLE001
        return "some"


def org_cover_here() -> str:
    """For the organisation's sentences (org_ticks, org_send): `hold_cover_here`, narrowed to
    `hold.COVER_PERSONAL` where every agent is covered and the measured agent's hook is set up for
    a personal machine (guard.STALE), so the founder's words for it are said (FOUNDER 8 Dec 2026)."""
    from . import hold
    cover = hold_cover_here()
    if cover != hold.COVER_ALL:
        return cover
    try:
        health = hook_health_by_client()
    except Exception:                               # noqa: BLE001 - cannot tell keeps the cover
        return cover
    if any(health.get(c) == "stale" for c in hold.MEASURED_CLIENTS):
        return hold.COVER_PERSONAL
    return cover


def queued_keys(store: dict, path: "str | os.PathLike | None" = None) -> set[str]:
    """Pending servers that changed and whose calls all still pass, by the ONE answer every page
    reads (`hold.blocked_tools`, the hook's own predicates over the copy it enforces). `path` is
    the file `store` was loaded from. Empty on any failure, and a server the answer cannot place
    is in neither set: a caller words it as unknown, never as blocked and never as passing."""
    try:
        from . import history, hold
        holds = hold.for_keys(store, history.pending(store), path=path)
        return {k for k, h in holds.items() if hold.hold_state(h) == hold.PASSING}
    except Exception:                               # noqa: BLE001
        return set()


#: More rows than the call log can hold (it is rotated by size): "read all of it".
WHOLE_LOG = 10_000_000


def log_activity() -> dict:
    """The call log's totals, over the WHOLE log: the one count `status` and the panel print as
    "calls seen". `spool.summarise()` reads its newest 5,000 rows by default, and that cap was
    printed as the total: "5000 MCP call(s) seen across 468 agent session(s), 12 server(s)" of a
    log holding 14,041 rows, 574 sessions and 16 servers (X17, 2026-11-27)."""
    from . import spool
    return spool.summarise(limit=WHOLE_LOG)


#: How status names a Claude Code hook that is the organisation's managed one (plan S6).
#: FOUNDER "go" 7 Dec 2026 (0.1.98 changelog and its new words).
MANAGED_HOOK_WORDS = "your organisation's managed hook"
#: A managed hook this account cannot run (guard.BLOCKED). PROPOSED by Claude, NOT founder
#: decisions (2026-12-10).
MANAGED_UNREADABLE_WORDS = ("a machine-wide settings file is here that this account cannot read; "
                            "Claude Code cannot load it either, so it does not apply to this "
                            "account. Ask whoever manages this machine")


def managed_hook_where() -> str | None:
    """Where the organisation's managed hook that covers Claude Code sits (the file found, else the
    admin source's name, else the drop-in path), or None when no managed hook covers it. Status
    names this, not the user-level settings file, when it is what covers Claude Code."""
    try:
        from . import guard, managed_policy, org_managed
        if not guard.managed_hook_covers_claude():
            return None
        found = managed_policy.our_hook_where()
        return found[0] if found else str(org_managed.drop_in_path())
    except Exception:                              # noqa: BLE001 - the user-level line still prints
        return None


def codex_managed_hook_where() -> str | None:
    """The Codex counterpart: the requirements.toml whose hook covers Codex, or None."""
    try:
        from . import guard, managed_policy
        if not guard.managed_hook_covers_codex():
            return None
        found = managed_policy.codex_our_hook_where()
        return found[0] if found else None
    except Exception:                              # noqa: BLE001 - the user-level line still prints
        return None


def _managed_by_client(managed_hook: str | None, managed_hooks: dict | None) -> dict[str, str]:
    """client -> where the organisation's managed hook that covers it sits. `managed_hook` is the
    Claude Code one (kept for callers written before Codex was covered)."""
    out = {k: v for k, v in (managed_hooks or {}).items() if v}
    if managed_hook:
        out.setdefault("claude-code", managed_hook)
    return out


def render(*, hook_health: dict[str, str], guard_path: "dict[str, Path] | Path | None",
           agents: dict[str, int], baseline_total: int, pending: list[str],
           baseline_words: str | None = None,
           pending_keys: list[str] | None = None,
           pending_queued: list[str] | None = None,
           pending_hold: dict | None = None,
           behaviour_tools: int | None, enforce_available: bool,
           last_activity: str | None, activity: dict | None = None,
           muted_total: int = 0, behavioural_unavailable: str | None = None,
           behavioural_note: str | None = None,
           monitor_open: int | None = None, baseline_error: str | None = None,
           agents_error: str | None = None, unprotected: str | None = None,
           appeared: dict | None = None, appeared_since: str | None = None,
           appeared_states: dict | None = None, appeared_error: str | None = None,
           hook_problems: dict | None = None, connectors: dict | None = None,
           undeclared: dict | None = None,
           machine_mode: str | None = None, machine_mode_why: str | None = None,
           name_only_total: int = 0, usable_total: int | None = None,
           facts_error: str | None = None, copy_problem: str | None = None,
           org_untrusted: str | None = None, no_key: bool = False,
           gateway: dict | None = None, monitor: dict | None = None,
           managed_hook: str | None = None, managed_hooks: dict | None = None,
           managed_unreadable: list | None = None,
           weak_total: int = 0, older_writer: str | None = None,
           weak_names: list | None = None, unprotected_names: list | None = None,
           strong_list_gone: bool = False, org_managed: bool = False,
           org_list: dict | None = None,
           rescan_said: "list[str] | None" = None) -> str:
    """The whole picture, ordered by what the reader must act on.

    `behaviour_tools is None` means "no profile" — distinct from 0, which would mean a profile that
    observed nothing. The two justify very different levels of confidence and must not render the
    same way.

    `gateway` is `liveness.gateway_facts()`: whether an enforce gateway is live on this machine
    and whether the trial has lapsed. The words are `liveness.gateway_state`'s, the panel's own:
    a LIVE gateway on a lapsed trial passes every call through, and this screen says so loudly;
    a lapsed trial with no gateway running is said as that. `unprotected` is the lapse alone
    ("grace" / "ended"), kept for the JSON face; it prints nothing here, because the lapse alone
    printed "PASSING EVERY CALL THROUGH … they are not protected" on a machine with no gateway
    running and the guard hook on 3 of 5 agents (W4, 2026-11-27).

    `monitor` is `liveness.monitor_running()`: running, not running, or cannot tell.

    `pending_hold` is `hold.for_keys` over `pending_keys`: what the guard hook does to each changed
    server's calls. A server it does not name is said as not known, never as blocked or passing.
    `pending_queued` (the names whose calls all still pass) is the JSON face's and prints nothing.
    """
    out: list[str] = ["", "  RUNTIME CHECKING"]
    # Round 10 on the Windows laptop (2026-11-26): with MCPGAWK_STATE_HOME set this screen showed
    # the moved store ("no server has an approved baseline yet") while the installed hook, which
    # ignores the variable by design, went on checking against the real one. Say which is which.
    root = os.environ.get("MCPGAWK_STATE_HOME")
    if root:
        out.append(f"      ⚠ MCPGAWK_STATE_HOME is set: this shows the state under {os.path.abspath(root)}.")
        out.append("      Your agents' hook does not follow it: it checks every call against the "
                   "approvals in your own home.")
    from .liveness import CANNOT_TELL, NOT_RUNNING, gateway_state, monitor_word
    gs = gateway_state(gateway, hook_cover(hook_health, agents)) if gateway is not None else None
    # An unreadable run registry is said only where a gateway can exist or a trial has lapsed.
    if gs is not None and gs.title and (enforce_available or gs.lapse):
        _title = gs.title + (" " if gs.body.startswith("(") else " — ")
        out.append(f"      ⚠ {_title}{gs.body}" + ("" if gs.body.endswith(".") else "."))
        if gs.hook and gs.running != CANNOT_TELL:
            out.append(f"      {gs.hook}")
        if gs.offers_subscription:
            # FOUNDER "yes" 8 Dec 2026 (lapse words); the link is PROPOSED (one destination, 11 Dec).
            _by = gs.renew_by
            from .liveness import RENEW_URL, SUBSCRIBE_URL
            _url = RENEW_URL if gs.lapse == "lapsed" else SUBSCRIBE_URL
            out.append("      " + ("Renew" if gs.lapse == "lapsed" else "Subscribe")
                       + (f" at {_url} before {_by} to keep the paid features." if _by else
                          f" at {_url} to use the paid features again."))

    connectors = {c: n for c, n in (connectors or {}).items() if isinstance(n, int) and n > 0}
    undeclared = {c: n for c, n in (undeclared or {}).items() if isinstance(n, int) and n > 0}
    if (connectors or undeclared) and not agents_error:
        agents = {**{c: 0 for c in (*connectors, *undeclared)}, **agents}
    if not agents:
        if agents_error:
            out.append(f"      Agent discovery FAILED ({agents_error}) — whether anything on this")
            out.append("      machine calls MCP servers is UNKNOWN, not none.")
        else:
            out.append("      No MCP-using agents found on this machine.")
    # Width from the longest label present, so a long client id cannot shunt the state column out
    # of alignment — the state is the part being scanned for.
    width = max((len(_label(c)) for c in agents), default=0)
    for client, count in sorted(agents.items(), key=lambda kv: -kv[1]):
        name = _label(client)
        health = hook_health.get(client, "absent")
        if client in HOOK_CAPABLE and health == "ok" and baseline_error:
            # The store cannot be read (laptop, 2026-11-26: an elevated run had left it closed to
            # the user). The hook then HOLDS: it cannot show that a server is approved. Saying
            # "seen and logged, not checked" here contradicted the deny the agent had just got.
            out.append(f"      {name:<{width}}  ON   hook running; your approved baseline cannot be "
                       f"read here, so this cannot say what is checked. The hook blocks every "
                       f"call to a server it cannot show is approved")
        elif client in HOOK_CAPABLE and health == "ok":
            # What the hook DOES with this agent's calls (on_words). W18 (2026-11-22) stopped this
            # row claiming "checked" with nothing approved; its replacement, "seen and logged, not
            # checked", became false when class G made the hook hold those calls.
            words = hook_words(client, servers=count, connectors=connectors.get(client, 0),
                               others=undeclared.get(client, 0),
                               approved=baseline_total,
                               facts={"machine_mode": machine_mode,
                                      "machine_mode_why": machine_mode_why,
                                      "usable_total": usable_total,
                                      "name_only_total": name_only_total,
                                      "facts_error": facts_error, "copy_problem": copy_problem,
                                      "org_untrusted": org_untrusted, "no_key": no_key})
            out.append(f"      {name:<{width}}  ON   {words}")
        elif client in HOOK_CAPABLE and health == "blocked":
            # A machine-wide (managed) guard hook this account cannot run (Mac mini, 2026-12-10):
            # the agent runs it, it fails, and fail-closed denies the call. Never "not installed",
            # never "unchecked": every call is BLOCKED. PROPOSED by Claude, NOT a founder decision.
            why = (hook_problems or {}).get(f"{client}:blocked") or ""
            out.append(f"      {name:<{width}}  BLOCKED  {BLOCKED_HOOK_WORDS}"
                       + (f" ({why})" if why else "") + f". {BLOCKED_HOOK_FIX}")
        elif client in HOOK_CAPABLE and (health == "stale" or (
                health == "broken" and (hook_problems or {}).get(f"{client}:stale"))):
            # Runs and checks, but its fail-closed setting or launcher is not what this machine's
            # mode needs, or it predates `-I` (W1 class C). Not "cannot run", not "unchecked".
            why = ((hook_problems or {}).get(f"{client}:stale")
                   or "`mcpgawk guard install` rewrites it.")
            out.append(f"      {name:<{width}}  BROKEN  hook runs but is not set up for this "
                       f"machine; {why}")
        elif client in HOOK_CAPABLE and health == "broken" and (hook_problems or {}).get(client):
            # Runnable, but the organisation's managed settings tell the agent to ignore it
            # (2026-11-21). Not "repair it": `guard install` cannot change an admin's policy.
            out.append(f"      {name:<{width}}  BROKEN  hook installed but not run — {count} "
                       f"server(s) going UNCHECKED; {hook_problems[client]}")
        elif client in HOOK_CAPABLE and health == "broken":
            # Configured but unrunnable. This must NOT read as ON (nothing is checked) and must
            # NOT read as OFF (the user did install it, and `run mcpgawk` is not the fix).
            out.append(f"      {name:<{width}}  BROKEN  hook installed but cannot run — "
                       f"{count} server(s) going UNCHECKED; `mcpgawk guard install` repairs it")
        elif client in HOOK_CAPABLE:
            out.append(f"      {name:<{width}}  OFF  " + (f"{count} server(s) unchecked" if count
                                                             else "hook not installed")
                       + " — run `mcpgawk`")
        else:
            # The honest one. Saying nothing here is how a gap becomes a belief of safety.
            out.append(f"      {name:<{width}}  --   no hook point; {count} server(s) reachable "
                       f"without a check")
        if connectors.get(client):
            out.append(f"      {'':<{width}}  {connector_words(connectors[client])}")
    for unreadable in managed_unreadable or []:
        # Claude Code runs as this account, so it cannot load the file either: never BLOCKED on
        # its account, and the account's own hook (above) is what runs.
        out.append(f"      ! {MANAGED_UNREADABLE_WORDS}: {unreadable}")
    # EACH AGENT'S OWN HOOK FILE, and only where that agent has one. One path — Claude Code's
    # settings.json — was printed whenever ANY agent had a hook, so a Cursor-only machine read
    # "hook: ~/.claude/settings.json", a file that did not exist (e2e, 2026-10-05). A bare Path is
    # Claude Code's, as it always was.
    paths = guard_path if isinstance(guard_path, dict) else (
        {"claude-code": guard_path} if guard_path else {})
    for client in sorted(hook_health):
        managed_where = _managed_by_client(managed_hook, managed_hooks).get(client)
        if managed_where and hook_health[client] == "ok":
            out.append(f"      {_label(client)} hook: {MANAGED_HOOK_WORDS}, {managed_where}")
        elif hook_health[client] == "blocked":
            where = (hook_problems or {}).get(f"{client}:blocked-where")
            if where:
                out.append(f"      {_label(client)} hook: {MANAGED_HOOK_WORDS}, {where}")
        elif hook_health[client] != "absent" and paths.get(client):
            out.append(f"      {_label(client)} hook: {paths[client]}")

    out += ["", "  EXPECTED BEHAVIOUR"]
    if baseline_error:
        # Say it INSTEAD of the count, not beside it: printing "0 server(s)" next to a warning
        # still invites the reader to take the 0 at face value, and 0 is not what we know.
        out.append(f"      ⚠ could not read your approved baseline ({baseline_error}) — the "
                   f"number of approved servers is UNKNOWN, not zero.")
    else:
        out.append(f"      {baseline_total} server(s) "
                   f"{baseline_words or 'at a baseline'} (what they may expose)")
    if behavioural_unavailable:
        # B5 — never a silent fallback: the missing dependency is named BEFORE any name-only
        # posture is described, and no dead command (`mcpgawk verify` cannot run here) is offered.
        out.append(f"      ⚠ {behavioural_unavailable}")
        if behaviour_tools:
            out.append(f"      ({behaviour_tools} tool(s) have recorded observations from an "
                       f"earlier verify; new observations cannot be made until the above is fixed)")
    elif behaviour_tools is None:
        out.append("      no observed-behaviour profile — checks are by NAME only, which the")
        out.append("      server author chooses.            mcpgawk verify  (records what they DO)")
    else:
        out.append(f"      {behaviour_tools} tool(s) with observed behaviour from verify")
    if behavioural_note and not behavioural_unavailable:
        # No warning mark: the proxy sandbox is the default, working as designed (FOUNDER
        # 2026-09-16). What it does not contain is still said.
        out.append(f"      {behavioural_note}")
    if org_managed:
        # AN ORGANISATION MACHINE (demo fix batch, 15 Dec 2026): its own approvals decide no call
        # (guard_hook._decide_org), so their older-check remedy is not offered (W9: `approve
        # --stronger` refuses here), and the older-writer hold never applies after the list's
        # allow (W3). What is said instead is the list that decides, and its check (W10).
        org_said = [org_list_words(org_list["version"], strong=bool(org_list.get("strong")))
                    if org_list and not (strong_list_gone and not org_list.get("strong")) else None,
                    org_older_writer_words(older_writer)
                    if org_list and org_list.get("strong") else None,
                    STRONG_LIST_MISSING if strong_list_gone else None]
        # S31 (plane phase 2, item B): servers the 15-minute job will not start by itself.
        org_said += list(rescan_said or [])
    else:
        org_said = [weak_words(weak_total), unprotected_words(unprotected_names or []),
                    older_writer_words(older_writer),
                    STRONG_LIST_MISSING if strong_list_gone else None]
    for said in org_said:
        if said:
            out.append(f"      {said}")
    if muted_total:
        # Suppression must stay a countable, visible decision — a mute the user forgot about is a
        # blind spot they chose once and inherit forever unless something keeps saying so.
        out.append(f"      {muted_total} finding(s) muted by you as false positives "
                   f"(mcpgawk wrong — still listed on scans, never hidden)")
    if pending:
        # ONE ANSWER PER SERVER (F1; W1, X1): the hook blocks per tool, so each changed server
        # carries its own state, in the founder's words (hold.py), and the count names each state
        # apart. "held" over all of them was false for a change that widens nothing; "calls still
        # pass" was false for a baseline nobody approved. With no hook installed nothing is
        # blocked, and no hold word is printed.
        from . import hold as _hold
        cover = hold_cover(hook_health, agents)
        holds = pending_hold or {}
        by_name = [holds.get(key) for key in (list(pending_keys or []) + [None] * len(pending))]
        by_name = by_name[:len(pending)]
        out.append("")
        out.append(f"      {len(pending)} server(s) changed since their baseline: "
                   f"{_hold.count_words(by_name, cover)}.")
        if cover == _hold.COVER_NONE:
            out.append("      Run `mcpgawk` to add the guard hook.")
        for name, result in list(zip(pending, by_name))[:10]:
            out.append(f"          {name}" if cover == _hold.COVER_NONE else
                       f"          {name}: {_hold.words_here(result, cover, qualify=False)}")
        if cover != _hold.COVER_NONE:
            out.append(f"      {_hold.STANDING_LINE}")
        out.append("      Review: mcpgawk scan")
        # The exact command per server, by key: a display name can be a whole command line with
        # spaces, which `approve <name>` cannot take unquoted (new-developer walk, 2026-09-26).
        keys = list(pending_keys or [])
        if keys:
            out.append("      Accept:")
            for key in keys[:10]:
                # The key as it is SHOWN (X6), quoted AFTER masking: a bare `***` is a glob, and
                # zsh refuses the whole line ("no matches found") before mcpgawk starts.
                from .redact import redact_urls_in_text as _shown
                out.append(f"          mcpgawk approve {shlex.quote(_shown(key) or key)}")
        else:
            out.append("      Accept: mcpgawk approve <name>")
    if appeared_error:
        # Said, never an empty block: "nothing appeared" and "could not look" must not read alike.
        out += ["", f"      ⚠ the fleet check could not run ({appeared_error}) — a server that "
                    f"appeared since your fleet approval would NOT be named here."]
    elif appeared and appeared_since:
        # THE SAME WORDS the scan prints, from the same function: one rule, one wording.
        from .cli import appeared_lines
        out.append("")
        out += ["    " + line for line in appeared_lines(appeared, appeared_since,
                                                         appeared_states or {},
                                                         "no baseline recorded")]

    out += ["", "  DEEP MONITORING (arguments, responses, toxic flow, hash-chained log)"]
    if enforce_available:
        out.append("      available — mcpgawk enforce install")
    else:
        out.append("      not installed in this environment (part of mcpgawk Platform)")
    # Monitor de-duplicates alerts, so "0 new" is not "nothing wrong". An UNACKNOWLEDGED alert is
    # an open question about a server you trusted, and it belongs on the screen that answers
    # "am I protected?" — this surface did not read monitor at all.
    #
    # Whether it is RUNNING is its own fact (liveness.monitor_word, the panel's answer): a store
    # with no open alert says nothing of whether anything is still checking, and "no record" is
    # "nothing is re-checking" only when the monitor is known to be stopped (W3, 2026-11-27).
    mw = monitor_word(monitor) if monitor is not None else None
    _mon_now = ("" if mw is None
                else f"{mw.short} — nothing is re-checking your servers between scans"
                if mw.state == NOT_RUNNING
                else f"{mw.short} — the run registry is unreadable" if mw.state == CANNOT_TELL
                else mw.short)
    if monitor_open is None:
        if enforce_available:
            out.append("      monitor: no record on this machine"
                       + (" — nothing is re-checking your servers between scans"
                          if mw is not None and mw.state == NOT_RUNNING
                          else f" — {_mon_now}" if mw is not None else ""))
    elif monitor_open:
        out.append(f"      ⚠ {monitor_open} OPEN monitor alert(s) — a watched server changed or "
                   f"stopped answering and nobody has accepted it")
        out.append("        `mcpgawk monitor status` lists them")
        if _mon_now:
            out.append(f"      {_mon_now}")
    else:
        out.append("      monitor: no open alerts")
        if _mon_now:
            out.append(f"      {_mon_now}")

    out += ["", "  WHAT IT HAS ACTUALLY SEEN"]
    if activity and activity.get("calls"):
        # SEEN and CHECKED are different numbers. Reporting the total as "checked" is what let a
        # machine with 801 declines and one deny announce "802 MCP call(s) checked" at exit 0.
        # `checked` is absent from rows written before the distinction existed — say so rather
        # than inferring it, since inferring it either way restates the same false claim.
        checked = activity.get("checked")
        deferred = activity.get("deferred") or 0
        # ONE NUMBER FORMAT (N9, re-walk 2026-11-30): thousands separated, as the causes beside
        # these counts are (not_checked.breakdown): "13848 … (13,533)" read two ways in one line.
        out.append(f"      {_num(activity['calls'])} MCP call(s) seen across "
                   f"{_num(activity['sessions'])} agent session(s), "
                   f"{_num(activity['servers'])} server(s)")
        if checked is None:
            out.append("      how many were actually CHECKED is not recorded in this log "
                       "(written before the distinction existed)")
        else:
            out.append(f"      {_num(checked)} actually checked against a baseline")
        if deferred:
            # WHY, from the causes the hook recorded on those rows (not_checked.py, release walk
            # W6). This line used to state a cause of its own ("a server not approved on this
            # machine, or a baseline copy that was out of date") and advise a scan for it, while
            # the panel gave three others for the same calls. Lifetime count kept, with what is
            # true NOW beside it, never instead of it (spool.read summary).
            from . import not_checked as _nc
            nc = activity.get("not_checked")
            nc = nc if isinstance(nc, dict) else {}
            why = nc.get("all_words") or ""
            out.append(f"      ⚠ {_num(deferred)} call(s) NOT checked" + (f": {why}" if why else "")
                       + ". They went through.")
            w = activity.get("window_deferred")
            if isinstance(w, int):
                days = activity.get("window_days") or 7
                lines = _nc.server_lines(nc.get("window_by_server"), top=5)
                if w and lines:
                    out.append(f"        {_num(w)} in the last {days} days:")
                    out += [f"          {ln}" for ln in lines]
                else:
                    by = activity.get("window_deferred_by_server") or {}
                    top = ", ".join(f"{k} ({_num(v)})" for k, v in list(by.items())[:5])
                    out.append(f"        {_num(w)} in the last {days} days"
                               + (f": {top}" if w and top else ""))
        # The panel's word for the same rows (outcome.py): "38 denied" here beside the panel's
        # "blocked" was one outcome under two names (release walk W8, 2026-11-27).
        denied = activity.get("denied") or 0
        out.append(f"      {_num(denied)} {BLOCKED}" if denied else f"      none {BLOCKED}")
        no_session = activity.get("no_session") or 0
        if no_session:
            out.append(f"      {_num(no_session)} call(s) carried no session identity — the"
                       " session-sequence check cannot protect those")
        out.append(f"      last: {activity.get('last_seen')}                 mcpgawk runs")
    else:
        # The distinction that motivates the whole spool: configuration is not observation.
        out.append("      nothing recorded yet — so 'nothing was blocked' cannot yet be")
        out.append("      distinguished from 'nothing was watched'. Use your agent once.")
    try:
        from . import spool as _spool
        recorder = _spool.recorder_health()
    except Exception:                              # noqa: BLE001 - status must always render
        recorder = None
    if recorder:
        # The recorder's own honesty: a failure note means the counts above may be incomplete,
        # and an absence of rows may be the recorder failing rather than a quiet machine.
        out.append(f"      ⚠ RECORDER FAILURE at {recorder.get('ts')}: {recorder.get('reason')}")
        out.append("        the counts above may be incomplete — absence of rows is not quiet")

    out += ["", f"  Last run: {last_activity or 'nothing recorded yet'}", ""]
    # SHOWN, NOT STORED (ledger X6): a server's key, alias or recorded target keeps its URL path
    # in the store, and a path can carry a secret. Masked as the panel masks it; `approve` leads
    # the shown form back to the stored key (cli._typed_server), so the commands above still run.
    from .redact import redact_urls_in_text
    return redact_urls_in_text("\n".join(out)) or ""


def collect() -> dict:
    """Gather from every store and render. Each probe is independently guarded: one unreadable
    store must degrade THAT LINE, never blank the whole answer — a status command that dies is a
    status command that gets replaced by guessing."""
    from . import history

    try:
        from .agents import ADAPTERS
        # Per-agent, and asked of each agent's own config — not one boolean sniffed out of the
        # prose of `guard status` ("NOT installed" not in text), which could not distinguish a
        # broken hook from a working one and knew nothing about any agent but Claude Code.
        hook_health = hook_health_by_client()
        # The file each agent's hook lives in — the one `hook_health_for` read.
        guard_path: dict[str, Path] | None = {k: a.config for k, a in ADAPTERS.items()}
    except Exception:                              # noqa: BLE001
        hook_health, guard_path = {}, None
    managed_hook = managed_hook_where()
    managed_hooks = {"codex": codex_managed_hook_where()}

    agents_error: str | None
    try:
        from .discover import discover_servers
        found = discover_servers()
        entries = found[0] if isinstance(found, tuple) else found
        agents = agents_on_this_machine(entries)
    except Exception as exc:                       # noqa: BLE001
        # NOT `agents = {}`. Discovery failing and this machine having no agents produced the same
        # value, and therefore the same sentence — "No MCP-using agents found on this machine." —
        # on the one screen that answers "am I protected?". The marker travels with the result so
        # the renderer can tell the two apart, the same fix `load_checked` made for the store.
        agents, agents_error = {}, f"{type(exc).__name__}: {exc}"
    else:
        agents_error = None

    try:
        # load_checked, not load: `load` degrades an unreadable store to {"servers": {}}, which is
        # byte-for-byte the answer a fresh machine gives — so a CORRUPT trust store rendered as a
        # calm "0 server(s) at an approved baseline" while status still reported protection ON.
        # Nothing raised, so the except below never fired either. Eval Tier 4; the panel's copy of
        # this defect was fixed separately, and this is the same store read from the other surface.
        store, baseline_error = history.load_checked(history.default_path())
        servers = store.get("servers") or {}
        pending_keys = history.pending(store)
        # APPROVED, not merely "not pending". `pending()` skips every entry with no approved record,
        # so a held sighting — a server that appeared after the fleet approval and that nobody has
        # approved — was counted here as "at an approved baseline" (walk, 2026-10-05). The panel's
        # policy row and protect's "Protected" count already asked this question.
        from .protect import baseline_facts
        _bf = baseline_facts(store, pending=pending_keys)
        _covered = _bf.at_baseline
        baseline_total = len(_covered)
        # What the hook will do with a call, by its own rules (on_words reads these).
        runtime = runtime_facts(None if baseline_error else store, _covered,
                                store_path=history.default_path())
        # The words follow the records' origins — history's one rule, shared with the bare
        # run's Protected line and the panel's See step (2026-10-09).
        baseline_words = _bf.words()
        # Resolve to what the USER calls each server, not our internal identity key.
        pending = [history.display_name(store, k) for k in pending_keys]
        # What the hook does to each changed server's calls: the one answer (hold.py), read from
        # the copy the hook enforces. Failure leaves a server unnamed, which prints as not known.
        try:
            from . import hold as _hold
            pending_hold = _hold.for_keys(store, pending_keys, path=history.default_path())
        except Exception:                          # noqa: BLE001
            pending_hold = {}
        pending_queued = [history.display_name(store, k) for k in pending_keys
                          if k in pending_hold
                          and _hold.hold_state(pending_hold[k]) == _hold.PASSING]
        muted_total = history.muted_total(store)
    except Exception as exc:                       # noqa: BLE001
        pending, pending_keys, baseline_total, muted_total = [], [], 0, 0
        pending_queued, pending_hold = [], {}
        baseline_words = None
        baseline_error = f"{type(exc).__name__}: {exc}"
        store = None
        runtime = runtime_facts(None)

    # APPEARED — the one helper the scan and the panel use, over the same store and discovery.
    appeared: dict = {}
    appeared_since: str | None = None
    appeared_states: dict[str, str] = {}
    appeared_error: str | None = None
    try:
        # An unreadable store is already said, louder, by the baseline line ("UNKNOWN, not
        # zero"); a second warning would only repeat it. Discovery failing is NOT said anywhere
        # else on a machine with a fleet approved, so it is said here.
        if store is not None and not baseline_error:
            if agents_error and (history.fleet_baseline(store) or history.held(store)):
                raise RuntimeError(f"discovery failed: {agents_error}")
            if not agents_error:
                appeared, appeared_since = history.appeared_now(store, entries)
        for _name in appeared:
            _key = next((k for k, v in servers.items()
                         if _name in ((v or {}).get("aliases") or [])), None)
            if _key and store is not None and history.approved(store, _key) is not None:
                appeared_states[_name] = ("the server it reaches already had a baseline, and "
                                          "changes are measured from that")
    except Exception as exc:                       # noqa: BLE001 - say it, never go quiet
        appeared, appeared_since = {}, None
        appeared_error = f"{type(exc).__name__}: {exc}"

    behaviour_tools: int | None = None
    try:
        # THROUGH behaviour_profile_path, never a hardcoded ~/.gawk — panel.py states that rule and
        # decide.py copies it; this line was the copy that never got made. Measured 2026-09-18: with
        # GAWK_BEHAVIOUR_PROFILE pointing at a profile holding 2 tools, `mcpgawk status` reported 29
        # from ~/.gawk, because it read a file the rest of the product was not using. status is the
        # screen that states what IS and is NOT protected, so it is the worst one to read the wrong
        # file. Imported lazily, like cli.py and report.py do, and inside this try: if panel cannot
        # be imported the count degrades to None ("no profile"), which is the contract already.
        from .panel import behaviour_profile_path
        profile = behaviour_profile_path()
        if profile.is_file():
            import json
            data = json.loads(profile.read_text(encoding="utf-8"))
            behaviour_tools = sum(len(v) for v in (data.get("servers") or {}).values()
                                  if isinstance(v, dict))
    except Exception:                              # noqa: BLE001
        behaviour_tools = None

    try:
        import importlib.util
        enforce_available = importlib.util.find_spec("gawk_platform") is not None
    except Exception:                              # noqa: BLE001
        enforce_available = False

    # Is a gateway live here, has the trial lapsed, is the monitor running: the panel's own reads
    # (liveness), so the two screens cannot disagree. This derived the lapse a second time, with
    # no liveness, and swallowed a licence check that raised. Visibility only: never break status
    # if a read fails.
    gateway: dict | None = None
    monitor: dict | None = None
    try:
        from .liveness import gateway_facts, monitor_running
        gateway = gateway_facts()
        monitor = monitor_running()
    except Exception:                              # noqa: BLE001
        gateway, monitor = None, None
    unprotected: str | None = (gateway or {}).get("unprotected")

    # OPEN alerts, not new ones. Monitor de-duplicates, so a permanently dead or drifted server
    # raises its alert once and reports "0 new" for ever after; `mcpgawk status` did not read
    # monitor at all, so an unacknowledged alert was invisible on the one screen that claims to
    # answer "am I protected?". None = we could not look (monitor absent or unreadable), which is
    # rendered differently from zero.
    monitor_open: int | None = None
    try:
        from pathlib import Path as _P

        import sqlite3
        from . import state_home as _state_home
        db = os.environ.get("GAWK_MONITOR_DB") or str(_state_home.gawk_dir() / "monitor.db")
        if _P(db).is_file():
            # READ-ONLY, deliberately, and NOT through SqliteMonitorStore. This module's contract
            # is that it opens stores and never writes them; the store class applies schema
            # migrations and enables WAL on open, which would have `mcpgawk status` — a query —
            # modifying the operator's monitoring database as a side effect of being run.
            conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
            try:
                row = conn.execute("SELECT COUNT(*) FROM open_alerts").fetchone()
                monitor_open = int(row[0]) if row else 0
            finally:
                conn.close()
    except Exception:                              # noqa: BLE001
        monitor_open = None

    last_activity = None
    try:
        from . import runlog
        # The newest run that DID something: a `scan --help` row printed help and scanned
        # nothing, and "Last run: scan — ok" over one read as a scan (W20, 2026-11-27).
        rows = [r for r in runlog.list_runs(limit=50) if not runlog.is_help_run(r)]
        if rows:
            r = rows[0]
            last_activity = f"{runlog.display_kind(r)} — {r.status} at {r.started_at}"
    except Exception:                              # noqa: BLE001
        last_activity = None

    try:
        from . import spool
        activity = log_activity()
        if isinstance(activity, dict):
            # The causes beside the counts, over the same rows by the same window rule.
            from . import not_checked as _nc
            activity["not_checked"] = _nc.summary(spool.read(limit=WHOLE_LOG),
                                                  activity.get("window_days") or 7)
    except Exception:                              # noqa: BLE001
        activity = None

    try:
        from .capability import containment_note, unavailable_line
        behavioural_unavailable = unavailable_line()
        behavioural_note = containment_note()
    except Exception:                              # noqa: BLE001
        behavioural_unavailable = None
        behavioural_note = None

    hook_problems: dict[str, str] = {}
    try:
        from . import guard as _guard
        from .agents import ADAPTERS as _ADAPTERS
        for _k, _a in _ADAPTERS.items():
            if hook_health.get(_k) == _guard.BLOCKED:
                _blk = _guard.managed_hook_unrunnable(_a.fmt)
                if _blk:
                    hook_problems[f"{_k}:blocked-where"], hook_problems[f"{_k}:blocked"] = _blk
            if hook_health.get(_k) in ("broken", "stale"):
                _why = _guard.hook_problem_for(_a)
                if _why:
                    hook_problems[_k] = _why
                elif _guard.configured_commands(_a) and all(
                        _guard._still_runs(c) for c in _guard.configured_commands(_a)):
                    # Runs, but not as this machine's mode needs (W1 class C): never "cannot run".
                    _stale = _guard.stale_problem_for(_a)
                    if _stale:
                        hook_problems[f"{_k}:stale"] = _stale
    except Exception:                              # noqa: BLE001
        hook_problems = {}
    try:
        connectors = account_connectors(exclude=known_names(entries)) if not agents_error else {}
    except Exception:                              # noqa: BLE001 - a missing extra line, not a verdict
        connectors = {}
    try:
        undeclared = undeclared_servers(exclude=known_names(entries)) if not agents_error else {}
    except Exception:                              # noqa: BLE001 - a missing extra line, not a verdict
        undeclared = {}
    try:
        from . import managed_policy as _mp
        managed_unreadable = _mp.unreadable_files()
    except Exception:                              # noqa: BLE001 - a missing extra line, not a verdict
        managed_unreadable = []
    try:
        def _names(keys: list) -> list:
            return [_one_line_name(history.display_name(store, k)) for k in keys]
        weak_keys = history.weak_baselines(store) if isinstance(store, dict) else []
        weak_total, weak_names = len(weak_keys), _names(weak_keys)
        unprotected_names = (_names(history.unprotected_baselines(store))
                             if isinstance(store, dict) else [])
        older_writer = history.guard_file_from_an_older_build()
    except Exception:                              # noqa: BLE001 - a missing extra line, not a verdict
        weak_total, older_writer, weak_names, unprotected_names = 0, None, [], []
    try:
        org_managed = history.org_managed()
    except Exception:                              # noqa: BLE001 - a missing line, not a verdict
        org_managed = False
    rescan_said: list[str] = []
    if org_managed:
        try:
            from . import org_rescan
            rescan_said = org_rescan.status_lines()
        except Exception:                          # noqa: BLE001 - a missing line, not a verdict
            rescan_said = []
    return dict(weak_total=weak_total, older_writer=older_writer, rescan_said=rescan_said,
                strong_list_gone=strong_list_missing(),
                org_managed=org_managed, org_list=org_list_state() if org_managed else None,
                weak_names=weak_names, unprotected_names=unprotected_names,
                hook_health=hook_health, hook_problems=hook_problems, guard_path=guard_path,
                managed_hook=managed_hook, managed_hooks=managed_hooks,
                managed_unreadable=managed_unreadable, agents=agents,
                connectors=connectors, undeclared=undeclared,
                  agents_error=agents_error,
                  baseline_total=baseline_total, baseline_words=baseline_words,
                  pending=pending, pending_keys=pending_keys, pending_queued=pending_queued,
                  pending_hold=pending_hold,
                  baseline_error=baseline_error,
                  behaviour_tools=behaviour_tools, enforce_available=enforce_available,
                  last_activity=last_activity, activity=activity, muted_total=muted_total,
                  behavioural_unavailable=behavioural_unavailable,
                  behavioural_note=behavioural_note,
                  monitor_open=monitor_open, unprotected=unprotected,
                  gateway=gateway, monitor=monitor,
                  appeared=appeared, appeared_since=appeared_since,
                  appeared_states=appeared_states, appeared_error=appeared_error,
                  **runtime)


def collect_and_render() -> str:
    """Gather from every store and render — the text face of `collect()`."""
    # BEFORE collecting: a hook a person installed and something else removed is put back first,
    # so the lines below describe the machine as it now is, and the put-back is said (hook_watch).
    notes: list[str] = []
    try:
        from . import hook_watch
        notes = [w["message"] for w in hook_watch.watch_all()]
        if notes:
            from . import hook_job
            job = hook_job.status()
            windows = hook_job._platform().startswith("win")
            if job == "absent":
                # The command that adds it. On Windows mcpgawk adds the task itself (FOUNDER
                # 2026-11-27 "go with a") and refuses from an administrator window, so the window
                # is named here too. Said once (round 11 found the instruction said twice).
                manual = hook_job.setup_words()
                notes.append("This is checked only when you run `mcpgawk status` or have the panel "
                             "open. " + (WINDOWS_ADD if windows else
                                         f"To check every 15 minutes: {manual}" if manual else
                                         "To check every 15 minutes, run `mcpgawk guard watch "
                                         "--install`."))
            elif job == "broken":
                failing = hook_job.windows_failing_words() if windows else None
                notes.append(("Background check: " + failing) if failing else
                             "The 15-minute background check points at a Python that no longer "
                             "exists. Run `mcpgawk guard watch --install` to fix it.")
    except Exception:                              # noqa: BLE001 - status must still print
        notes = []
    try:
        from . import org_send
        said = org_send.notice(cover=org_cover_here())
        if said:
            notes.append(said)
    except Exception:                              # noqa: BLE001 - status must still print
        pass
    # W1 class H, H1 (FOUNDER 2026-11-24): a personal machine is pointed at `approvals lock`.
    from .lock_hint import lock_hint
    hint = lock_hint()
    if hint:
        notes.append(hint)
    collected = collect()
    # NO CHECK SET UP (row 6, FOUNDER 2026-11-27): said whenever a hook is installed and no check
    # is, where mcpgawk cannot add one here, and always on Windows: there the person may have said
    # yes from an administrator window, where it is refused, and then run status from another.
    try:
        from . import hook_job
        manual = hook_job.setup_words()
        windows = hook_job._platform().startswith("win")
        installed = any(h in ("ok", "broken", "stale") for h in (collected.get("hook_health") or {}).values())
        said = any(hook_job.WINDOWS_TASK in n or "background check" in n for n in notes)
        if (manual or windows) and installed and not said:
            state = hook_job.status()
            if state == "absent":
                notes.append("No background check is set up, so a hook something else removes is "
                             "put back only when you run `mcpgawk status` or have the panel open. "
                             + (WINDOWS_ADD if windows else manual))
            elif state == "broken" and windows:
                # Round 11: the task existed and failed on every run, and status said nothing.
                failing = hook_job.windows_failing_words()
                if failing:
                    notes.append("Background check: " + failing)
    except Exception:                              # noqa: BLE001 - status must still print
        pass
    text = render(**collected)
    return text + ("\n\n" + "\n".join(f"  ! {n}" for n in notes) if notes else "")


#: How a missing check is added on Windows: mcpgawk adds the task itself, from an ordinary window.
WINDOWS_ADD = ("To check every 15 minutes, run `mcpgawk guard watch --install` in an ordinary window "
               "(not Run as administrator).")

STATUS_SCHEMA = "gawk.status/1"


def to_json(collected: dict, panel_data: dict | None = None) -> dict:
    """The machine face of `mcpgawk status` (slice 4, 2026-09-05): the same facts the text renders,
    plus the per-server rows a supervising agent — or a client with no hook (VS Code, Claude
    Desktop) — needs to compose a confidence line. Server rows are `panel.state()`'s (its first
    caller: ledger 117) merged with `/api/state`'s per-key provenance, last sighting and verify
    facts, from ONE `panel.collect()`. Absent is `null`; a store that could not be read is an
    `errors` entry, never a calm empty list."""
    import json as _json
    from datetime import datetime, timezone

    hook_health = collected.get("hook_health") or {}
    capable = _hook_capable()
    paths = collected.get("guard_path")
    paths = paths if isinstance(paths, dict) else ({"claude-code": paths} if paths else {})
    managed_by = _managed_by_client(collected.get("managed_hook"), collected.get("managed_hooks"))
    agents_rows = []
    for client, n in sorted((collected.get("agents") or {}).items()):
        hook = hook_health.get(client)
        # The JSON keeps its three values (schema unchanged): a hook set up for a personal machine
        # on an organisation machine (guard.STALE) is "broken" here, as it was before 8 Dec 2026.
        if hook == "stale":
            hook = "broken"
        # A managed hook this account cannot run (guard.BLOCKED) refuses every call: "blocked", as
        # the text says (wording review 11 Dec, I-8: "broken" read as checking nothing). The
        # additive `hook_blocks_all` stays true for readers that predate the value.
        blocks_all = hook == "blocked"
        if hook is None:
            hook = "off" if client in capable else "unsupported"
        # Additive (S6): the file the hook that covers this agent lives in, and whose it is: the
        # organisation's managed hook for Claude Code where it covers, never then the user-level
        # settings file. FOUNDER "go" 7 Dec 2026 (0.1.98 changelog and its new words).
        # Codex likewise from its system requirements.toml (PROPOSED by Claude, NOT a founder
        # decision).
        if managed_by.get(client) and hook == "ok":
            hook_file, hook_from = managed_by[client], "managed"
        elif blocks_all:
            hook_file = (collected.get("hook_problems") or {}).get(f"{client}:blocked-where")
            hook_from = "managed"
        elif hook not in ("off", "absent", "unsupported") and paths.get(client):
            hook_file, hook_from = str(paths[client]), "user"
        else:
            hook_file, hook_from = None, None
        agents_rows.append({"client": client, "label": _label(client), "servers": int(n),
                            "hook": hook, "hook_file": hook_file, "hook_from": hook_from,
                            "hook_blocks_all": blocks_all})

    out: dict = {
        "schema": STATUS_SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "agents": agents_rows,
        "servers": None,
        "activity": collected.get("activity"),
        "pending": list(collected.get("pending") or []),
        # Additive: the pending servers whose change is only queued (calls still pass).
        "pending_queued": list(collected.get("pending_queued") or []),
        # Additive (F1): each pending server's state here, by name, from the one answer every page
        # reads (hold.py): held, partly, passing, unknown, or no-hook where no guard hook is
        # installed. `hook_cover` is the gate those were read through.
        "pending_hold": None,
        "hook_cover": None,
        "baseline_total": collected.get("baseline_total"),
        # Servers in an agent config since the fleet approval, by the scan's own rule. A consumer
        # reading `baseline_total` alone could not learn that anything had appeared.
        "appeared": sorted(collected.get("appeared") or {}),
        "appeared_since": collected.get("appeared_since"),
        "muted_total": collected.get("muted_total"),
        "behaviour_tools": collected.get("behaviour_tools"),
        "behavioural_unavailable": collected.get("behavioural_unavailable"),
        "enforce_available": bool(collected.get("enforce_available")),
        "unprotected": collected.get("unprotected"),
        # Additive (12 Dec 2026): approvals on the older check, by name, the ones among them a
        # prepared rewrite is not caught on, and the guard file an older mcpgawk wrote (or null).
        "older_check": {"servers": collected.get("weak_total") or 0,
                        "names": list(collected.get("weak_names") or []),
                        "servers_on_older_check": list(collected.get("unprotected_names") or [])},
        "older_writer": collected.get("older_writer"),
        # Additive (second review 12 Dec 2026, finding 7): enrolled, and the organisation's strong
        # list is missing or invalid here, so the approved list alone decides on this machine.
        "full_length_record_missing": bool(collected.get("strong_list_gone")),
        # Additive (wording review 11 Dec): "lapsed" above with a date here is the founder's
        # "renewal due" (everything keeps working until that date); with none, it has lapsed.
        "licence_renew_by": ((collected.get("gateway") or {}).get("renew_by")
                             if isinstance(collected.get("gateway"), dict) else None),
        "monitor_open": collected.get("monitor_open"),
        "last_activity": collected.get("last_activity"),
        "errors": {k: v for k, v in (("agents", collected.get("agents_error")),
                                     ("baseline", collected.get("baseline_error")),
                                     ("appeared", collected.get("appeared_error"))) if v},
    }
    try:
        from . import hold as _hold
        cover = hold_cover(hook_health, collected.get("agents"))
        holds = collected.get("pending_hold") or {}
        keys = list(collected.get("pending_keys") or [])
        out["hook_cover"] = cover
        out["pending_hold"] = {name: _hold.state_here(holds.get(key), cover)
                               for name, key in zip(out["pending"], keys)}
    except Exception as exc:                       # noqa: BLE001 - said, never a plausible state
        out["errors"]["pending_hold"] = f"{type(exc).__name__}: {exc}"
    try:
        from . import panel
        d = panel_data if panel_data is not None else panel.collect()
        rows = panel.state(d)["servers"]
        by_key = panel._api_store(d.get("store") or {}, d)["servers"]
        for row in rows:
            extra = by_key.get(row.get("key") or "") or {}
            row["approved"] = extra.get("approved")
            row["seen_at"] = extra.get("seen_at")
            row["seen_pin"] = extra.get("seen_pin")
            row["pending"] = extra.get("pending", False)
            row["hold"] = extra.get("hold")              # the state every page shows (F1)
            row["hold_words"] = extra.get("hold_words")
            row["verified"] = extra.get("verified")
            row["sandbox"] = extra.get("sandbox")
            row["hosts_seen"] = extra.get("hosts_seen")
        out["servers"] = panel._api_jsonable(rows)
    except Exception as exc:                       # noqa: BLE001 — status never dies; it says so
        out["errors"]["servers"] = f"{type(exc).__name__}: {exc}"
    try:
        from . import panel as _panel
        out = _panel._shown_json(out)              # shown, not stored (X6): keys, aliases, targets
    except Exception as exc:                       # noqa: BLE001 — unmasked rows are not printed
        out["servers"] = None
        out["errors"]["servers"] = f"{type(exc).__name__}: {exc}"
    _json.dumps(out)                               # serialisable, or raise HERE not at the printer
    return out
