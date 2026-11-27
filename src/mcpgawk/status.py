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


#: WHO HOLDS A CHANGED SERVER (0.1.90 walk, 2026-11-16). Every surface said "blocked until you
#: decide" on a machine with no guard hook installed, where nothing blocks anything. The hold is
#: the hook's, so the words follow the hook: "all" = every agent here has a working hook, "some" =
#: some do (or it could not be told), "none" = no agent has one. Only a hook that can RUN counts
#: ("broken" holds nothing). Said of the hook ALONE, in every state: the paid gateway refuses what
#: the hook refuses, so "nothing holds it" would be false on a machine running the gateway.
HOLD_WORDS = {
    "all": "held by the guard hook until you decide",
    "some": "held where the guard hook is installed, until you decide",
    "none": "not held: no guard hook is installed here; run `mcpgawk` to add it",
}

#: The same three states, for a server whose baseline is unsigned on a locked machine.
REFUSE_WORDS = {
    "all": "the guard hook refuses calls to them",
    "some": "the guard hook refuses calls to them where it is installed",
    "none": "no guard hook is installed here to refuse calls to them (run `mcpgawk` to add it)",
}


def on_words(*, mode: str | None, mode_why: str | None, servers: int, connectors: int,
             approved: int, by_name: int = 0, error: str | None = None,
             copy: str | None = None, org_untrusted: str | None = None,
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
    own tools (guard_hook.AGENT_BUILTIN_SERVERS), which pass and are not MCP servers, so a "held"
    claim names them as the exception. No approval command is named: an agent can read this screen,
    and the hook's own message to the person names the step."""
    if error:
        return (f"hook running; status could not read what the hook checks here ({error}), so it "
                f"cannot say which calls pass")
    if mode == "organisation":
        if org_untrusted:
            return (f"hook running; this machine's organisation anchor cannot be trusted "
                    f"({org_untrusted}), so every call to an MCP server is held until your "
                    f"administrator repairs it")
        # guard_hook._decide_org: the signed list decides; a developer cannot approve here.
        return ("hook running; this machine follows your organisation's signed list: a server not "
                "on it is held until your administrator approves it")
    if mode == "undecidable":
        why = f" ({mode_why})" if mode_why else ""
        return (f"hook running; it cannot tell how this machine is set up{why}, so every MCP call "
                f"is held until your administrator repairs it")
    if copy:
        # NOT_APPROVED_PERSON["copy"]: every server is held, built-ins too (they need a fresh copy).
        return (f"hook running; {copy}, so every call to an MCP server is held until you run "
                f"`mcpgawk scan` in your own terminal to rebuild it (that approves nothing)")
    named = (f"; {by_name} server(s) allowed by name pass, their tools not checked"
             if by_name else "")
    held = ("every call to an MCP server is held"
            + (" (Claude Desktop's own tools are not)" if builtins else ""))
    if servers == 0 and connectors:
        return ("hook running; a call to a claude.ai connector is held until you allow that "
                "connector by name in your own terminal (its tools are then not checked)" + named)
    if servers == 0:
        return "hook running; no MCP server is configured for this agent yet" + named
    if approved == 0:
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
                   "org_untrusted": None}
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
        if store is None:
            return facts
        by_name = history.name_only_approvals(store)
        if mode == "locked":
            # A VALID signature, not "not listed by needs_signature": that lists only entries with
            # an approved record, so a first sighting (refused when locked) slipped through it.
            from . import approval_lock as al
            usable = [k for k in covered if history.signature_state(store, k) == "valid"]
            pub = al.trusted_public_key()
            by_name = {n: v for n, v in by_name.items()
                       if pub and al.verify(pub, al.name_only_payload(n, v.get("approved_at")),
                                            v.get("sig"))}
        else:
            usable = [k for k in covered
                      if history.baseline_origin(store, k) in history.VOUCHED_ORIGINS]
        facts["usable_total"], facts["name_only_total"] = len(usable), len(by_name)
    except Exception as exc:                       # noqa: BLE001 - said, never a plausible number
        facts["facts_error"] = type(exc).__name__
    return facts


#: What "keep" / "not yet" leaves behind, said by the same three states.
KEEP_WORDS = {
    "all": "Left blocked. Your agents still cannot call it.",
    "some": "Left waiting. Agents with the guard hook still cannot call it.",
    "none": "Left waiting. No guard hook is installed here to hold it — run `mcpgawk` to add one.",
}


def hold_state(hook_health: dict[str, str] | None,
               agents: Iterable[str] | None = None) -> str:
    """"all", "some" or "none" — see HOLD_WORDS. `hook_health` None = could not be read, which
    claims neither a hold nor its absence; so does an EMPTY map, which is what the probe hands
    back when it failed (every install has adapters to ask). `agents` None = which agents are here
    is not known, so a working hook somewhere only earns "some".

    Judged over the agents PRESENT, as scan's nudge (`cli._hook_coverage`) judges them: a Claude
    Code hook on a machine whose only agent is Cursor holds nothing that reaches a server here.
    With no agent found, a working hook stands for them, as it does there."""
    if not hook_health:
        return "some"
    on = {c for c, h in hook_health.items() if h == "ok"}
    if not on:
        return "none"
    if agents is None:
        return "some"
    present = set(agents)
    if not present:
        return "all"
    if not present & on:
        return "none"
    return "all" if present <= on else "some"


def hold_state_here() -> str:
    """hold_state for this machine: the agents discovery finds, and each one's own hook."""
    try:
        from .discover import discover_servers
        found = discover_servers()
        entries = found[0] if isinstance(found, tuple) else found
        present = list(agents_on_this_machine(entries))
    except Exception:                               # noqa: BLE001
        present = None
    try:
        health = hook_health_by_client()
    except Exception:                               # noqa: BLE001
        return "some"
    return hold_state(health, present)


def queued_keys(store: dict) -> set[str]:
    """Pending servers whose change the guard only QUEUES (calls still pass), by `decide`'s own
    rule — the panel's chip and /next use the same one. Empty on any failure: the caller then says
    blocked, the safer error."""
    try:
        from .decide import _blocks_calls, pending_decisions
        return {it["key"] for it in pending_decisions(store) if not _blocks_calls(it["report"])}
    except Exception:                               # noqa: BLE001
        return set()


def render(*, hook_health: dict[str, str], guard_path: "dict[str, Path] | Path | None",
           agents: dict[str, int], baseline_total: int, pending: list[str],
           baseline_words: str | None = None,
           pending_keys: list[str] | None = None,
           pending_queued: list[str] | None = None,
           behaviour_tools: int | None, enforce_available: bool,
           last_activity: str | None, activity: dict | None = None,
           muted_total: int = 0, behavioural_unavailable: str | None = None,
           behavioural_note: str | None = None,
           monitor_open: int | None = None, baseline_error: str | None = None,
           agents_error: str | None = None, unprotected: str | None = None,
           appeared: dict | None = None, appeared_since: str | None = None,
           appeared_states: dict | None = None, appeared_error: str | None = None,
           hook_problems: dict | None = None, connectors: dict | None = None,
           machine_mode: str | None = None, machine_mode_why: str | None = None,
           name_only_total: int = 0, usable_total: int | None = None,
           facts_error: str | None = None, copy_problem: str | None = None,
           org_untrusted: str | None = None) -> str:
    """The whole picture, ordered by what the reader must act on.

    `behaviour_tools is None` means "no profile" — distinct from 0, which would mean a profile that
    observed nothing. The two justify very different levels of confidence and must not render the
    same way.

    `unprotected` is "grace" or "ended" when a beta trial has lapsed: the enforce gateway is still
    running but PASSING CALLS THROUGH without enforcing, so the one screen that answers "am I
    protected?" must say NO, loudly, rather than showing the hooks as if they still guarded.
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
    if unprotected:
        out.append("      ⚠ UNPROTECTED — your trial has "
                   + ("ended" if unprotected == "ended" else "ended (the grant is still valid)")
                   + ". The enforce gateway is PASSING EVERY CALL THROUGH and enforcing NOTHING.")
        out.append("      Your agents still work; they are not protected. Subscribe at "
                   "https://mcp.gawk.dev/pricing.html, or `mcpgawk enforce uninstall` to remove it.")

    connectors = {c: n for c, n in (connectors or {}).items() if isinstance(n, int) and n > 0}
    if connectors and not agents_error:
        agents = {**{c: 0 for c in connectors}, **agents}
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
                       f"read here, so this cannot say what is checked. The hook holds any "
                       f"server it cannot show is approved")
        elif client in HOOK_CAPABLE and health == "ok":
            # What the hook DOES with this agent's calls (on_words). W18 (2026-11-22) stopped this
            # row claiming "checked" with nothing approved; its replacement, "seen and logged, not
            # checked", became false when class G made the hook hold those calls.
            words = on_words(mode=machine_mode, mode_why=machine_mode_why, servers=count,
                             connectors=connectors.get(client, 0),
                             approved=baseline_total if usable_total is None else usable_total,
                             by_name=name_only_total, error=facts_error, copy=copy_problem,
                             org_untrusted=org_untrusted, builtins=client == "claude-code")
            out.append(f"      {name:<{width}}  ON   {words}")
        elif client in HOOK_CAPABLE and health == "broken" and (hook_problems or {}).get(
                f"{client}:stale"):
            # Runs and checks, but its fail-closed setting or launcher is not what this machine's
            # mode needs, or it predates `-I` (W1 class C). Not "cannot run", not "unchecked".
            out.append(f"      {name:<{width}}  BROKEN  hook runs but is not set up for this "
                       f"machine; {hook_problems[f'{client}:stale']}")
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
            n = connectors[client]
            out.append(f"      {'':<{width}}  plus {n} claude.ai connector(s) in your Anthropic "
                       f"account: named, not measured (no local endpoint to scan)")
    # EACH AGENT'S OWN HOOK FILE, and only where that agent has one. One path — Claude Code's
    # settings.json — was printed whenever ANY agent had a hook, so a Cursor-only machine read
    # "hook: ~/.claude/settings.json", a file that did not exist (e2e, 2026-10-05). A bare Path is
    # Claude Code's, as it always was.
    paths = guard_path if isinstance(guard_path, dict) else (
        {"claude-code": guard_path} if guard_path else {})
    for client in sorted(hook_health):
        if hook_health[client] != "absent" and paths.get(client):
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
    if muted_total:
        # Suppression must stay a countable, visible decision — a mute the user forgot about is a
        # blind spot they chose once and inherit forever unless something keeps saying so.
        out.append(f"      {muted_total} finding(s) muted by you as false positives "
                   f"(mcpgawk wrong — still listed on scans, never hidden)")
    if pending:
        # BLOCKED vs QUEUED, said apart (audit 2026-11-10, item E): a shape-only change with no new
        # permission is queued and calls still pass (decide._blocks_calls). With no split known,
        # every server reads blocked: calling a blocked change harmless is the worse error.
        queued = [n for n in pending if n in set(pending_queued or ())]
        blocked = [n for n in pending if n not in set(queued)]
        out.append("")
        if blocked:
            # Held only where a guard hook can run (HOLD_WORDS): "blocked" on a machine with no
            # hook claimed a block nothing was enforcing (0.1.90 walk, 2026-11-16).
            out.append(f"      {len(blocked)} server(s) changed since their baseline —")
            out.append(f"      {HOLD_WORDS[hold_state(hook_health, agents)]}:")
            for name in blocked[:10]:
                out.append(f"          {name}")
        if queued:
            out.append(f"      {len(queued)} server(s) changed only the shape of a tool — calls still "
                       f"pass until you decide:")
            for name in queued[:10]:
                out.append(f"          {name}")
        out.append("      Review: mcpgawk scan")
        # The exact command per server, by key: a display name can be a whole command line with
        # spaces, which `approve <name>` cannot take unquoted (new-developer walk, 2026-09-26).
        keys = list(pending_keys or [])
        if keys:
            out.append("      Accept:")
            for key in keys[:10]:
                out.append(f"          mcpgawk approve {shlex.quote(key)}")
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
    if monitor_open is None:
        if enforce_available:
            out.append("      monitor: no record on this machine — nothing is re-checking your "
                       "servers between scans")
    elif monitor_open:
        out.append(f"      ⚠ {monitor_open} OPEN monitor alert(s) — a watched server changed or "
                   f"stopped answering and nobody has accepted it")
        out.append("        `mcpgawk monitor status` lists them")
    else:
        out.append("      monitor: no open alerts")

    out += ["", "  WHAT IT HAS ACTUALLY SEEN"]
    if activity and activity.get("calls"):
        # SEEN and CHECKED are different numbers. Reporting the total as "checked" is what let a
        # machine with 801 declines and one deny announce "802 MCP call(s) checked" at exit 0.
        # `checked` is absent from rows written before the distinction existed — say so rather
        # than inferring it, since inferring it either way restates the same false claim.
        checked = activity.get("checked")
        deferred = activity.get("deferred") or 0
        out.append(f"      {activity['calls']} MCP call(s) seen across "
                   f"{activity['sessions']} agent session(s), {activity['servers']} server(s)")
        if checked is None:
            out.append("      how many were actually CHECKED is not recorded in this log "
                       "(written before the distinction existed)")
        else:
            out.append(f"      {checked} actually checked against a baseline")
        by_all = activity.get("window_deferred_by_server") or {}
        to_connectors = sum(v for k, v in by_all.items()
                            if isinstance(k, str) and k.startswith("claude_ai_") and isinstance(v, int))
        try:
            from .guard_hook import AGENT_BUILTIN_SERVERS as _builtins
        except Exception:                          # noqa: BLE001 - a missing line, not a verdict
            _builtins = frozenset()
        # Claude Desktop's own tools: logged by builds before the hook stopped treating them as
        # servers (W6), and still logged on locked machines. No scan covers them either.
        to_builtins = sum(v for k, v in by_all.items() if k in _builtins and isinstance(v, int))
        # The scan advice only where a scan could help (laptop round 4, 2026-11-22).
        only_connectors = bool(by_all) and to_connectors + to_builtins == sum(
            v for v in by_all.values() if isinstance(v, int))
        if deferred:
            # The usual cause is a server never approved on this machine; a stale copy of the
            # baselines is the rarer one (audit 2026-11-10, item I). Lifetime count kept, with
            # what is true NOW beside it — never instead of it (spool.read summary).
            out.append(f"      ⚠ {deferred} call(s) NOT checked — the guard had nothing to check "
                       f"them against (a server not approved on this machine, or a baseline copy "
                       f"that was out of date) and let them through."
                       + ("" if only_connectors else " Run `mcpgawk scan`."))
            w = activity.get("window_deferred")
            if isinstance(w, int):
                days = activity.get("window_days") or 7
                by = activity.get("window_deferred_by_server") or {}
                top = ", ".join(f"{k} ({v})" for k, v in list(by.items())[:5])
                out.append(f"        {w} in the last {days} days"
                           + (f": {top}" if w and top else ""))
                if to_builtins:
                    out.append(f"        {to_builtins} of them were Claude Desktop's own built-in "
                               f"tools, which are not MCP servers you configured")
                if to_connectors:
                    # claude.ai connectors run in the person's Anthropic account: scan lists them
                    # as not scannable, so no scan will ever check these (laptop, 2026-11-22).
                    out.append(f"        {to_connectors} of them went to claude.ai connectors, which "
                               f"run in your Anthropic account and cannot be scanned or checked")
        denied = activity.get("denied") or 0
        out.append(f"      {denied} denied" if denied else "      none denied")
        no_session = activity.get("no_session") or 0
        if no_session:
            out.append(f"      {no_session} call(s) carried no session identity — the"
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
    return "\n".join(out)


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
        from .protect import at_approved_baseline
        _covered = at_approved_baseline(store, pending_keys)
        baseline_total = len(_covered)
        # What the hook will do with a call, by its own rules (on_words reads these).
        runtime = runtime_facts(None if baseline_error else store, _covered,
                                store_path=history.default_path())
        # The words follow the records' origins — history's one rule, shared with the bare
        # run's Protected line and the panel's See step (2026-10-09).
        baseline_words = history.at_baseline_words_for(store, _covered)
        # Resolve to what the USER calls each server, not our internal identity key.
        pending = [history.display_name(store, k) for k in pending_keys]
        _queued = queued_keys(store)
        pending_queued = [history.display_name(store, k) for k in pending_keys if k in _queued]
        muted_total = history.muted_total(store)
    except Exception as exc:                       # noqa: BLE001
        pending, pending_keys, baseline_total, muted_total = [], [], 0, 0
        pending_queued = []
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

    # A lapsed trial: the gateway still runs but no longer enforces. "am I protected?" must answer
    # NO on this screen, not show the hooks as if they still guarded. Visibility only — never break
    # status if the paid engine cannot be consulted.
    unprotected: str | None = None
    if enforce_available:
        try:
            from gawk_platform.cli import ENDED, GRACE, license_state
            _lstate, _ = license_state()
            if _lstate in (GRACE, ENDED):
                unprotected = _lstate
        except Exception:                          # noqa: BLE001
            unprotected = None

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
        rows = runlog.list_runs(limit=1)
        if rows:
            r = rows[0]
            last_activity = f"{r.kind} — {r.status} at {r.started_at}"
    except Exception:                              # noqa: BLE001
        last_activity = None

    try:
        from . import spool
        activity = spool.summarise()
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
            if hook_health.get(_k) == "broken":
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
        connectors = account_connectors(exclude={str(k) for k in (entries or {})}) if not agents_error else {}
    except Exception:                              # noqa: BLE001 - a missing extra line, not a verdict
        connectors = {}
    return dict(hook_health=hook_health, hook_problems=hook_problems, guard_path=guard_path, agents=agents,
                connectors=connectors,
                  agents_error=agents_error,
                  baseline_total=baseline_total, baseline_words=baseline_words,
                  pending=pending, pending_keys=pending_keys, pending_queued=pending_queued,
                  baseline_error=baseline_error,
                  behaviour_tools=behaviour_tools, enforce_available=enforce_available,
                  last_activity=last_activity, activity=activity, muted_total=muted_total,
                  behavioural_unavailable=behavioural_unavailable,
                  behavioural_note=behavioural_note,
                  monitor_open=monitor_open, unprotected=unprotected,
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
        said = org_send.notice()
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
        installed = any(h in ("ok", "broken") for h in (collected.get("hook_health") or {}).values())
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
    agents_rows = []
    for client, n in sorted((collected.get("agents") or {}).items()):
        hook = hook_health.get(client)
        if hook is None:
            hook = "off" if client in capable else "unsupported"
        agents_rows.append({"client": client, "label": _label(client), "servers": int(n),
                            "hook": hook})

    out: dict = {
        "schema": STATUS_SCHEMA,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "agents": agents_rows,
        "servers": None,
        "activity": collected.get("activity"),
        "pending": list(collected.get("pending") or []),
        # Additive: the pending servers whose change is only queued (calls still pass).
        "pending_queued": list(collected.get("pending_queued") or []),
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
        "monitor_open": collected.get("monitor_open"),
        "last_activity": collected.get("last_activity"),
        "errors": {k: v for k, v in (("agents", collected.get("agents_error")),
                                     ("baseline", collected.get("baseline_error")),
                                     ("appeared", collected.get("appeared_error"))) if v},
    }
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
            row["verified"] = extra.get("verified")
            row["sandbox"] = extra.get("sandbox")
            row["hosts_seen"] = extra.get("hosts_seen")
        out["servers"] = panel._api_jsonable(rows)
    except Exception as exc:                       # noqa: BLE001 — status never dies; it says so
        out["errors"]["servers"] = f"{type(exc).__name__}: {exc}"
    _json.dumps(out)                               # serialisable, or raise HERE not at the printer
    return out
