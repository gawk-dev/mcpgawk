"""The fleet view — one screen for every MCP server on the machine.

MCP is a fleet technology: a developer doesn't have "a server", they have seven, spread across
Claude Desktop, Cursor, VS Code and whatever they tried once and forgot. The per-server narrative
report is the right thing to read about ONE server and the wrong thing to be handed seven times in
a row — by the third screenful nobody is reading, which is the same as not scanning.

So: a compact status line per server, sorted so the ones needing you come first, and ONE batched
credential step at the end instead of an interrogation per server. The founder's rejection of
sequential prompts is the design constraint here, not an afterthought.

Pure rendering + pure state derivation. The CLI owns the I/O and the OAuth lifecycle; everything
here is a function of the labels, so the states a user sees are directly testable.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any

from . import configcheck
from .signals import is_instruction_finding
from .ambient import detect_ambient, summarize
from .redact import redact_url
from .probe import _missing_program
from .program_name import program_name

#: Query-param names whose VALUE is a credential — masked before a URL is ever displayed. A security
#: tool that renders a live API key in its own fleet view (screenshots, screen-shares) is the wrong
#: look; the real URL still lives in the server's launch spec (server-side) for verify/auth.


#: The states a server can be in, in the order a human should deal with them. Ordering is a product
#: decision, not cosmetics: the things that BLOCK a scan (needs credentials, unreachable) come before
#: findings, because an unscanned server is an unknown, and an unknown outranks a known risk.
#: FAILED sits above UNREACHABLE on purpose: both block a scan, but a server that ran and printed
#: a reason has a fix the user can act on today, while "nothing answered" still needs diagnosing.
#: NOT-MCP (2026-09-26, FOUNDER "add NOT-MCP"): something answered, and it is not MCP — a docs page,
#: a package URL, a firewall's refusal. It sat under UNREACHABLE, the word `scan` dropped in T1 because
#: it is false when the endpoint answered. It follows UNREACHABLE: both block a scan, and the fix here
#: (point the entry at the real endpoint) is one the user can make without diagnosing anything.
STATES = ("AUTH", "FAILED", "TIMED-OUT", "UNREACHABLE", "NOT-MCP", "SKIPPED", "NOT-SCANNABLE",
          "REVIEW", "INCOMPLETE", "CLEAN")

_MARK = {
    "AUTH": "●", "FAILED": "●", "TIMED-OUT": "●", "UNREACHABLE": "●", "NOT-MCP": "●",
    "SKIPPED": "○",
    "NOT-SCANNABLE": "◌", "REVIEW": "●", "INCOMPLETE": "●", "CLEAN": "●",
}


@dataclass
class FleetRow:
    name: str
    state: str
    detail: str
    url: str | None = None          # set for remote servers, so the auth step knows where to go
    clients: tuple[str, ...] = ()   # which IDE / AI tool(s) this server is configured in
    # What each of those clients CALLS it. One server can be configured under a different name in
    # every client, and `name` above can only be one of them — so a group rendered the first-seen
    # name under clients that use a different one, and the user could not find it or `--only` it.
    names: dict[str, str] = field(default_factory=dict)
    # The launch spec (command/args/env, or url/headers) a front-end needs to VERIFY this server by
    # click. Populated ONLY when the caller asks (build_rows(with_spec=True)); it can carry secrets
    # from the user's own config (an `env` API key), so it is never in the default fleet-json — see
    # `--with-spec`, which only the local web UI requests, in-process, over loopback.
    spec: dict[str, Any] | None = None
    # SKIPPED by refusal (the registry says its package does not exist), not by withheld consent —
    # so the "re-run with --yes" next step, which would not launch it, is never offered for it.
    # Terminal-only: not part of the fleet-json payload (its `detail` already says why).
    refused: bool = False
    # The server changed since its baseline (drift, a change it made and reverted, or a new
    # identity). Additive in the fleet-json payload — no new STATE, which would break installed IDE
    # extensions (see FLEET_SCHEMA) — so a front-end can mark the row without re-deriving drift.
    changed: bool = False
    # --supply-chain outcome for this row, so the summary can count what was flagged and what could not
    # be checked. None = the check was not asked for. Additive in fleet-json (summary.supply_chain).
    supply_chain: str | None = None   # "flagged" | "not-checkable" | "checked"

    @property
    def needs_auth(self) -> bool:
        return self.state == "AUTH" and bool(self.url)


def _spec_of(entry: dict[str, Any]) -> dict[str, Any] | None:
    """The launch spec a front-end needs to verify this server by click — command/args/env for a
    local stdio server, url/headers for a remote one. Internal bookkeeping keys (anything starting
    with `_`, e.g. `_clients`) are stripped. None when the entry can launch nothing."""
    if not (entry.get("command") or entry.get("url")):
        return None
    return {k: v for k, v in entry.items() if not k.startswith("_")}


_REGISTRY_NAME = {"npm": "npm", "pypi": "PyPI"}


def _supply_chain_bits(sc: dict[str, Any] | None) -> tuple[list[str], bool]:
    """`--supply-chain`'s answer as row text, and whether it is a finding.

    Until 2026-11-10 the fleet rows never read it: a multi-server scan asked npm about every stdio
    server, got "deprecated" back, and showed it nowhere (docs/audit-computed-never-shown-2026-11-10.md).

    A finding flips CLEAN to REVIEW. That is right only because the check is OPT-IN: whoever passed
    the flag asked "is this package still maintained, is this name old enough to trust?", and a "no"
    must not sit on a CLEAN row. Could-not-check is detail only — not checked is not clean, but it is
    not a finding either. MISSING never reaches here as a finding: that server was not launched and
    has its own state (see the not-launched branch of `_measured_state`)."""
    if not sc or sc.get("missing"):
        return [], False
    if sc.get("checked") is False:
        # Partial pictures label themselves: a wrapper (`node path`, `python3 script`, a shell script)
        # has no registry package to ask about, and a silent row read the same as "checked, fine".
        return ["supply-chain: not checkable (no registry package in the launch command)"], False
    registry = _REGISTRY_NAME.get(sc.get("ecosystem"), sc.get("ecosystem") or "its registry")
    if sc.get("error"):
        return [f"supply-chain not checked ({registry} did not answer)"], False
    bits: list[str] = []
    if sc.get("deprecated"):
        # Say exactly what the registry said: npm deprecates a package, PyPI yanks a version or marks
        # a whole project archived / deprecated / quarantined (PEP 792, `status`).
        what = sc.get("status") or ("yanked" if sc.get("ecosystem") == "pypi" else "deprecated")
        why = (sc.get("detail") or "").strip()
        # npm's message often trails into a URL; the first sentence is the part a row can carry.
        first = why.split(". ", 1)[0].rstrip(".")
        why = first + "." if first and first != why.rstrip(".") else why
        if len(why) > 90:
            why = why[:89].rstrip() + "…"
        bits.append(f"⚠ {what} on {registry}" + (f": {why}" if why else ""))
    if sc.get("young"):
        age, n = sc.get("age_days"), sc.get("release_count")
        bits.append("⚠ young package name" + (f", first published {age} day{'' if age == 1 else 's'} ago"
                                               if isinstance(age, int) else "")
                    + (f", {n} release{'' if n == 1 else 's'}" if isinstance(n, int) else ""))
    return bits, bool(bits)


def _supply_chain_outcome(sc: dict[str, Any] | None) -> str | None:
    """The row's --supply-chain outcome for the summary count; None when the check was not asked for."""
    if not sc:
        return None
    if sc.get("checked") is False:
        return "not-checkable"
    if sc.get("error"):
        return "not-checkable"
    return "flagged" if _supply_chain_bits(sc)[1] else "checked"


def _approved_findings(x: dict[str, Any], findings: list[dict]) -> list[dict]:
    """The findings in text the person already approved, from this row's drift record alone.

    The founder's fleet, 7 Dec 2026: youspot's row said "⚠ 3 injection findings" beside a drift
    block saying nothing in what changed matched a known injection pattern. Both were true: the
    three sit in text approved a day earlier. A finding counts as approved only when the server's
    baseline is an approval, this run compared against it, and its tool is neither newly ADDED nor
    one whose changed text GAINED an injection kind (`drift.injected`). Anything else, including a
    server never approved or a comparison that failed, returns nothing: the row says no more than
    the bare count."""
    d = x.get("drift")
    if not d or d.get("baseline_origin") != "approve" or d.get("compared") is False:
        return []
    # drift keys items as "tool.<name>" (drift.py:1066); a finding names the bare tool.
    new = set(d.get("added") or ()) | set(d.get("injected") or ())
    return [s for s in findings if s.get("tool") and f"tool.{s['tool']}" not in new]


def _change_bits(x: dict[str, Any]) -> tuple[list[str], list[str], bool]:
    """Drift and its relatives, as (lead bits, trailing bits, is-a-change).

    THE PRODUCT'S OWN FINDING was missing from the fleet rows until 2026-11-10: cli.py writes drift,
    held_change, reidentified_from and pin_not_compared onto the label, and nothing here read them —
    so the VS Code extension, which renders these rows, showed CLEAN during a rug pull whose new
    surface was otherwise benign, while the exit code said 1. Change LEADS the row, as it leads the
    terminal view: inventory and cost are commodities, "this changed after you approved it" is the
    product."""
    lead: list[str] = []
    tail: list[str] = []
    d = x.get("drift")
    if d:
        since = "since approval" if d.get("baseline_origin") == "approve" else "since first seen"
        if d.get("compared") is False:
            lead.append("⚠ baseline could not be compared — treat as unreviewed")
        else:
            parts = []
            for key, word in (("added", "added"), ("removed", "removed"), ("changed", "rewritten")):
                if d.get(key):
                    parts.append(f"{len(d[key])} {word}")
            # EVERY change scan fails on (review N5, 2026-11-12). Schema-only and annotation-only
            # changes, and the server-level ones below, left this row CLEAN while scan exited 1.
            if d.get("schema_changed"):
                parts.append(f"{len(d['schema_changed'])} input schema(s) changed")
            if d.get("annotation_changed"):
                parts.append(f"{len(d['annotation_changed'])} annotation(s) changed")
            if not parts and d.get("pin_changed"):
                parts.append("definitions differ")
            if d.get("login_changed"):
                parts.append("measured through a different sign-in")
            tc = d.get("transport_changed")
            if tc:
                parts.append(f"transport {tc[0]} → {tc[1]}")
            pc = d.get("protocol_changed")
            if pc and not d.get("protocol_migration"):
                parts.append(f"MCP protocol {pc[0]} → {pc[1]}")
            ec = d.get("extensions_changed")
            if ec:
                # Same words as drift.DriftReport.extension_words (the JSON carries the pair only).
                before, after = set(ec[0] or ()), set(ec[1] or ())
                parts += [f"now advertises {x}" for x in sorted(after - before)]
                parts += [f"no longer advertises {x}" for x in sorted(before - after)]
            if parts:
                lead.append(f"⚠ CHANGED {since}: " + ", ".join(parts)
                            + (" — injection or escalation" if d.get("hostile") else ""))
    if x.get("held_change"):
        lead.append("⚠ changed and changed back since approval, waiting for your review")
    if x.get("reidentified_from"):
        lead.append(f"⚠ now identifies as a different server (was {x['reidentified_from']}) — "
                    f"not compared; treat as unreviewed")
    if x.get("pin_not_compared"):
        tail.append(f"pin not compared this run ({x['pin_not_compared']})")
    return lead, tail, bool(lead)


def _exit_reason_bits(x: dict[str, Any]) -> list[str]:
    """What fails the scan (cli._scan_failed) that the measured row does not already say: a live
    signal of another kind (tool-name shadowing, a server-card mismatch, hidden characters) or a
    caveat on a server that answered (a corrected transport). The terminal printed these under the
    table (cli._unshown_exit_reasons); `--fleet-json`, which the IDE renders, read CLEAN with exit 1."""
    if x.get("is_failure"):
        return []
    from .label import signal_lead
    out = []
    for sgn in x.get("bounded_signals") or []:
        kind = sgn.get("kind") or ""
        if (sgn.get("muted") or kind.startswith(("config:", "secret:", "dispatch:"))
                or is_instruction_finding(kind)):
            continue
        out.append(f"⚠ {signal_lead(kind)} {sgn.get('tool', '?')}")
    out += [f"⚠ {c}" for c in (x.get("caveats") or [])]
    # A caveat can carry the resolved URL (a corrected transport). `to_json` redacts `url`, the
    # field; this is free text in `detail`, so it is redacted here, before it reaches any output.
    from .redact import redact_urls_in_text
    return list(dict.fromkeys(redact_urls_in_text(b) or b for b in out))


def state_of(label: dict[str, Any]) -> tuple[str, str]:
    """(state, one-line detail) for a scanned server: what was measured, plus every opt-in or
    after-the-fact finding the label carries. Each such finding must reach this row — the fleet row
    is what a multi-server scan and the IDE show, so a finding missing here is missing for them."""
    state, detail = _measured_state(label)
    x = label["x-mcpgawk"]
    lead, tail, changed = _change_bits(x)
    bits, finding = _supply_chain_bits(x.get("supply_chain"))
    exit_bits = _exit_reason_bits(x)
    bits = exit_bits + bits
    finding = finding or bool(exit_bits)
    if (x.get("oauth_scopes") or {}).get("expired"):
        # Detail only: an expired token explains a failed sign-in; it is not a finding about the server.
        bits.append("⚠ token expired")
    detail = " · ".join([*lead, detail, *tail, *bits])
    # REVIEW, not a new state: STATES is pinned by the IDE extension (FLEET_SCHEMA).
    if (finding or changed) and state == "CLEAN":
        state = "REVIEW"
    return state, detail


def _measured_state(label: dict[str, Any]) -> tuple[str, str]:
    """(state, one-line detail) for a scanned server, derived from the SAME typed fields the
    per-server report uses — never by parsing its prose. A fleet view that disagreed with the
    detailed report would be worse than no fleet view."""
    x = label["x-mcpgawk"]
    n, cost = x["tool_count"], x["cost_index_tokens"]

    if x.get("is_failure"):
        if x.get("error_kind") == "auth-required":
            return "AUTH", "needs credentials — not scanned"
        if x.get("error_kind") == "sign-in-failed":
            # Not the server's fault until shown otherwise (RCA RC3): say so, and where to look.
            return "AUTH", "sign-in failed — may be mcpgawk's fault; `mcpgawk report` has the details"
        if x.get("error_kind") == "access-denied":
            return "AUTH", "signed in, but the server refused this account (HTTP 403) — see its reason"
        if x.get("error_kind") == "server-error":
            # An existing state on purpose: the VS Code FleetState union is closed.
            return "UNREACHABLE", "the server is answering with errors (HTTP 5xx) — try later"
        if x.get("error_kind") == "sign-in-incomplete":
            return "AUTH", "sign-in not completed — run it again and approve in the browser"
        if x.get("error_kind") == "login-unreadable":
            return "AUTH", "stored sign-in can't be decrypted (its key changed) — sign in again"
        if x.get("error_kind") == "registration-refused":
            return "AUTH", "refuses automatic registration — sign in with --oauth-client-id"
        if x.get("error_kind") == "not-launched":
            # SKIPPED, not a new state: STATES is pinned by the IDE extension (FLEET_SCHEMA). It WAS
            # skipped — deliberately — and the detail says why, which --yes does not change.
            sc = x.get("supply_chain") or {}
            registry = {"npm": "npm", "pypi": "PyPI"}.get(sc.get("ecosystem"), "its registry")
            return "SKIPPED", (f"not launched — `{sc.get('package', '?')}` is not on {registry} "
                               f"(hallucinated or not yet registered)")
        if x.get("error_kind") == "misconfigured":
            return "UNREACHABLE", "config entry is not usable"
        if x.get("error_kind") == "not-an-mcp-endpoint":
            return "NOT-MCP", "responds, but does not speak MCP"
        if x.get("error_kind") == "timed-out":
            # The beta page's "sits there doing nothing", named. It is NOT "no endpoint found":
            # the server is there, it took the connection, and it never spoke.
            # A local server that hung names the step it stopped at (probe.HUNG_AT_*, FOUNDER
            # 6 Dec 2026). The founder's dadan (mcp-remote through wrap) printed the line below on
            # 7 Dec although probe had recorded "it never answered initialize" and what mcp-remote
            # printed: this row read error_kind only. What the server printed stays off the row
            # (backed out 2026-07-28, see below); the row points at it, as the FAILED row does.
            from .probe import HUNG_AT_INITIALIZE, HUNG_AT_TOOLS_LIST
            # The label keeps the probe's error as a caveat, "probe error: <error>" (label.py).
            errs = [str(c)[len("probe error: "):] for c in (x.get("caveats") or [])
                    if str(c).startswith("probe error: ")]
            err = errs[0] if errs else ""
            for hung in (HUNG_AT_TOOLS_LIST, HUNG_AT_INITIALIZE):
                if err.startswith(hung):
                    said = " — the server said: " in err
                    return "TIMED-OUT", hung + (" — see its own message with --detail" if said else "")
            return "TIMED-OUT", "accepted the connection, then never answered"
        if x.get("error_kind") == "server-failed":
            # Deliberately NOT the server's own text — see the note below about the 2026-07-28
            # attempt that had to be backed out. The row's job is to separate "it ran and failed"
            # from "nothing answered", which are different user actions; the message itself is one
            # flag away and stays where redaction and trimming cannot make it read worse.
            return "FAILED", "started, then failed — see its own message with --detail"
        if x.get("error_kind") == "command-missing":
            # Deliberately NOT phrased as "dead". The entry is still configured and still approved,
            # so anything that later appears at that path is executed without being asked about
            # again. That is a standing invitation, not a dead link.
            return "UNREACHABLE", "its program no longer exists — still configured, so anything at that path would run"
        if x.get("error_kind") == "host-not-found":
            return "UNREACHABLE", "its host name does not resolve — check the spelling, DNS or VPN"
        if x.get("error_kind") == "nothing-listening":
            # The loopback twin of command-missing, and the worse one: a missing program needs a
            # file planted at a known path before anything runs; a free loopback port needs only a
            # process that binds it. Same standing invitation, no planting required.
            return "UNREACHABLE", ("nothing is listening at its loopback address — still "
                                   "configured, so whatever binds that port next answers as this "
                                   "server")
        # NOT YET: surfacing the server's own reason here is worth doing — a config pointing at a
        # deleted file reads only as "no MCP endpoint found" while the server's stderr named the
        # missing path. Attempted 2026-07-28 and backed out: redact() mangles ordinary paths
        # (`python@3.14` -> `[REDACTED]`) and the useful clause sits at the END of a long
        # interpreter path, so the row read worse than this. Needs a trimmer that keeps the
        # message and a redactor that does not fire on paths. probe.py already CAPTURES it.
        return "UNREACHABLE", "no MCP endpoint found"

    if n == 0 and not x.get("prompt_count") and not x.get("resource_count"):
        # Zoho, 2026-09-24: signed in, exposed nothing, rendered CLEAN. Nothing measured is not a
        # clean bill of health; the usual cause is the server's own settings (no tools enabled).
        return "REVIEW", "exposes no tools — nothing to measure; check the server's own settings"

    flags = x.get("risk_flags") or {}
    ts = x.get("trust_surface") or {}
    bits = [f"{n} tool{'s' if n != 1 else ''}", f"{cost:,} tok"]
    exfil, write = ts.get("exfil_count", 0), ts.get("write_count", 0)
    if exfil:
        bits.append(f"{exfil} can leak")
    elif write:
        bits.append(f"{write} can change data")

    has_dispatch = any((s.get("kind") or "").startswith("dispatch:")
                       for s in (x.get("bounded_signals") or []))
    injections = [s for s in (x.get("bounded_signals") or [])
                  if is_instruction_finding(s.get("kind"))]
    if injections:
        word = f"⚠ {len(injections)} injection finding{'s' if len(injections) != 1 else ''}"
        old = len(_approved_findings(x, injections))
        # FOUNDER 7 Dec 2026 "yes": the words for a finding in approved text.
        if old and old == len(injections):
            word += " (already there when you approved it)"
        elif old:
            word += f" ({old} already there when you approved it)"
        bits.append(word)
    secrets = [s for s in (x.get("bounded_signals") or [])
               if (s.get("kind") or "").startswith("secret:")]
    if secrets:
        bits.append(f"⚠ {len(secrets)} hardcoded secret{'s' if len(secrets) != 1 else ''}")
    config = [s for s in (x.get("bounded_signals") or [])
              if (s.get("kind") or "").startswith("config:")]
    risky_config = [s for s in config if (s.get("kind") or "") in configcheck.RISKY_KINDS]
    if config:
        # Counted with a warning only when a kind is REVIEW-worthy on its own; an unpinned
        # version is the ecosystem default and must inform, not shout (see configcheck.RISKY_KINDS).
        mark = "⚠ " if risky_config else ""
        bits.append(f"{mark}{len(config)} config finding{'s' if len(config) != 1 else ''}")

    under = x.get("underdocumented") or []
    if under:
        # Detail only, never a state change: a terse tool is badly documented, not an attack
        # (grade._is_underdocumented), and a REVIEW that fires on hygiene teaches people to ignore REVIEW.
        bits.append(f"{len(under)} write tool{'s' if len(under) != 1 else ''} "
                    f"{'says' if len(under) == 1 else 'say'} almost nothing about "
                    f"{'itself' if len(under) == 1 else 'themselves'}")
    detail = " · ".join(bits)
    if has_dispatch:
        return "INCOMPLETE", detail + " · hides its real catalog"
    # `heavy` alone is a raw size fact; a REVIEW needs the cost to be a concern (D9, 2026-09-25).
    from .label import is_cost_concern
    if injections or secrets or risky_config or flags.get("high_reach") or is_cost_concern(x):
        return "REVIEW", detail
    return "CLEAN", detail


def skipped_row(name: str, entry: dict[str, Any]) -> FleetRow:
    """A server we deliberately did NOT scan (consent withheld) must still be VISIBLE. Dropping it
    silently would let the fleet view imply full coverage it doesn't have — the same class of lie as
    a failed probe reading CLEAN."""
    # Show the command's BASENAME only: an absolute path to an app bundle's binary is 90 characters
    # of noise that wraps the row and tells the reader nothing they don't know.
    # program_name, not rsplit("/"): a Windows path has the other separator, and the whole path showed.
    cmd = program_name(entry.get("command") or "?")
    # Whether the program EXISTS is answerable without launching anything — it is a stat, not an
    # execution — so it is answered even here, where consent to run the server was withheld. This
    # was the whole point: a dangling entry is most likely to be found in a default scan, and
    # reporting it only when the user opts into launching would hide it exactly where it matters.
    if _missing_program(entry.get("command") or ""):
        # THE CONFIG FINDINGS BELONG HERE TOO — they were dropped until 2026-09-02, and this row
        # is the one that says "anything at that path would run" while declining to say WHAT it
        # would do. `--allow-build`, TLS verification off, a plaintext credential: all read from
        # the entry text, none of which depends on the program existing. A reinstall, or anything
        # else landing at that path, runs under exactly this configuration.
        #
        # Found by the release gate, not by us: the four `test_configcheck` tests passed on macOS
        # only because `pnpm` happened to be installed there, and failed on Linux CI where it is
        # not — the same fixture became UNREACHABLE and its findings vanished.
        detail = f"`{cmd}` no longer exists — still configured, so anything at that path would run"
        summary = configcheck.summarize(configcheck.check(name, entry))
        if summary:
            detail += f" · {summary}"
        detail = " · ".join([detail, *_supply_chain_bits(entry.get("_supply_chain"))[0]])
        return FleetRow(
            name=name, state="UNREACHABLE", detail=detail,
            clients=tuple(entry.get("_clients") or ()), names=dict(entry.get("_names") or {}))
    # Config-only findings answer WITHOUT launching — and the declined server is exactly where
    # they matter most: the tester whose first run declined every local server saw "Findings 0"
    # because nothing was scanned, not because nothing was wrong. Zero execution, so consent to
    # launch was never needed for this part of the answer.
    detail = f"local `{cmd}` — not launched (needs --yes)"
    summary = configcheck.summarize(configcheck.check(name, entry))
    if summary:
        detail += f" · {summary}"
    # The registry was asked BEFORE the consent prompt (cli._registry_gate), so the answer exists for
    # a server the person then declined — and a declined server is exactly where "this package is
    # deprecated" decides whether to launch it at all. Dropping it here was the 2026-11-10 bug.
    detail = " · ".join([detail, *_supply_chain_bits(entry.get("_supply_chain"))[0]])
    return FleetRow(name=name, state="SKIPPED", detail=detail,
                    clients=tuple(entry.get("_clients") or ()), names=dict(entry.get("_names") or {}))


def unscannable_row(item: dict[str, str]) -> FleetRow:
    """A capability that exists but that no local scan can reach. Listed, never silently omitted —
    and never offered an auth action we cannot actually perform: an account-hosted connector is
    authorised inside Claude's own UI, so a button here would be a dead end pretending to be a fix."""
    clients = {"account-hosted": ("claude.ai",), "browser-host": ("chrome",)}
    return FleetRow(name=item["name"], state="NOT-SCANNABLE", detail=item["why"],
                    clients=clients.get(item["kind"], ("claude-code",)))


def build_rows(labels: list[dict[str, Any]], entries: dict[str, dict[str, Any]] | None = None,
               skipped: list[tuple[str, dict[str, Any]]] | None = None,
               unscannable: list[dict[str, str]] | None = None,
               with_spec: bool = False) -> list[FleetRow]:
    """`entries` carries the config each server came from — the auth step needs the URL and the row
    needs the client attribution; the label holds neither (it's a measurement, not a connection
    record). `with_spec` additionally attaches each server's launch spec (a front-end verifies by
    click) — off by default because the spec can carry secrets; see `_spec_of` / `--with-spec`."""
    entries = entries or {}
    rows = []
    for lab in labels:
        state, detail = state_of(lab)
        entry = entries.get(lab["name"]) or {}
        rows.append(FleetRow(name=lab["name"], state=state, detail=detail, url=entry.get("url"),
                             clients=tuple(entry.get("_clients") or ()), names=dict(entry.get("_names") or {}),
                             spec=_spec_of(entry) if with_spec else None,
                             refused=lab["x-mcpgawk"].get("error_kind") == "not-launched",
                             changed=_change_bits(lab["x-mcpgawk"])[2],
                             supply_chain=_supply_chain_outcome(lab["x-mcpgawk"].get("supply_chain"))))
    for n, e in (skipped or []):
        row = skipped_row(n, e)
        row.supply_chain = _supply_chain_outcome(e.get("_supply_chain"))
        if with_spec:
            # A SKIPPED local server is the prime click-to-verify target — it was found but not
            # launched. Carry its spec so the front-end can run it on the user's explicit click.
            row.spec = _spec_of(e)
        rows.append(row)
    rows += [unscannable_row(u) for u in (unscannable or [])]
    return sort_rows(rows)


def sort_rows(rows: list[FleetRow]) -> list[FleetRow]:
    """Needs-you-first, then alphabetical. A stable, meaningful order matters more than it sounds:
    this list is read at a glance, and a fleet that reshuffles between runs cannot be scanned by eye."""
    order = {s: i for i, s in enumerate(STATES)}
    return sorted(rows, key=lambda r: (order.get(r.state, 99), r.name))


#: Section headings — the tool a developer actually recognises, not our internal client id.
_CLIENT_TITLE = {
    "claude-desktop": "CLAUDE DESKTOP",
    "claude-desktop-extension": "CLAUDE DESKTOP — extensions",
    "claude-code": "CLAUDE CODE",
    "cursor": "CURSOR",
    "vscode": "VS CODE",
    "windsurf": "WINDSURF",
    "gemini-cli": "GEMINI CLI",
    "antigravity": "ANTIGRAVITY",
    "kiro": "KIRO",
    "codex": "CODEX",
    "claude.ai": "CLAUDE.AI — account connectors (cannot be scanned)",
    "chrome": "CHROME — browser capability (not an MCP server)",
    "": "UNATTRIBUTED",
}


def _group_by_client(rows: list[FleetRow],
                     localise: bool = True) -> list[tuple[str, list[FleetRow]]]:
    """(client, rows) sections. A server present in several tools is listed under EACH — it really
    is configured in each, and hiding it from all but one would send the reader to the wrong config
    file when they try to remove it. Sections are ordered by their most urgent row, so the tool that
    needs attention is at the top of the screen."""
    groups: dict[str, list[FleetRow]] = {}
    for r in rows:
        for client in (r.clients or ("",)):
            # Under each client, call it what THAT client calls it. One server can be configured
            # under a different name in every tool, and `r.name` can only be one of them — printing
            # it everywhere sent the reader to a config file to look for a name that is not in it.
            # Substituted here rather than in the renderer: the section already knows the client,
            # and every caller of _group_by_client gets the fix for free.
            # `localise` is False for the JSON, and that is load-bearing: `groups[].servers` is a
            # JOIN KEY into the top-level `servers` array, which is keyed by the canonical name.
            # Substituting there made the key miss, and the extension's `byName.get(n)` returns
            # nothing on a miss — so a client's tree silently omitted a server it does contain,
            # which is exactly the "renders like it isn't there" failure this rename set out to fix.
            # The front-end gets the local label from each server's `names` map instead.
            local = r.names.get(client) if localise else None
            groups.setdefault(client, []).append(
                replace(r, name=local) if local and local != r.name else r)
    order = {s: i for i, s in enumerate(STATES)}
    return sorted(
        ((c, sort_rows(g)) for c, g in groups.items()),
        key=lambda kv: (min(order.get(r.state, 99) for r in kv[1]), kv[0] or "zz"))


def render_fleet(rows: list[FleetRow], scanned_at: str | None = None) -> str:
    if not rows:
        return "no MCP servers found."
    # Grouped BY THE TOOL IT LIVES IN. A developer thinks "what has Cursor got?", not "give me a
    # flat list" — and to remove or change a server they have to know which tool's config to open.
    # A server configured in three tools is SCANNED once (dedup by launch identity) but LISTED under
    # each, because it is genuinely present in each.
    out = []
    for client, group in _group_by_client(rows):
        # Column width is PER SECTION: sizing it globally let one 42-character connector name
        # stretch every other section into empty space.
        width = max(len(r.name) for r in group)
        out += [f"  {_CLIENT_TITLE.get(client, client.upper())}  ({len(group)})"]
        for r in group:
            out.append(f"    {_MARK[r.state]} {r.state:<13} {r.name:<{width}}  {r.detail}")
        out.append("")

    counts = {s: sum(1 for r in rows if r.state == s) for s in STATES}
    summary = " · ".join(f"{counts[s]} {s.lower()}" for s in STATES if counts[s])
    # "16 servers" would be a lie when 6 of them are connectors and browser capabilities we can
    # never scan. Count what was actually scannable, and name the rest separately.
    scannable = len(rows) - counts["NOT-SCANNABLE"]
    head = f"  {scannable} server{'s' if scannable != 1 else ''}"
    # A name Claude Code knows that no config here declares (discover.NOT_DECLARED_HERE) may well
    # run on this machine: it is not "beyond" it (claude-artifacts, 2026-12-10).
    undeclared = sum(1 for r in rows if r.state == "NOT-SCANNABLE" and r.clients == ("claude-code",))
    beyond = counts["NOT-SCANNABLE"] - undeclared
    if beyond:
        head += f" + {beyond} beyond this machine"
    if undeclared:
        head += f" + {undeclared} not declared in any config here"
    out += ["", f"{head} — {summary}"]
    flagged = sum(1 for r in rows if r.supply_chain == "flagged")
    unchecked = sum(1 for r in rows if r.supply_chain == "not-checkable")
    if flagged or unchecked:
        # The rows carry each answer; this line is the count, so six deprecated packages are not
        # left for the reader to spot one row at a time ("10 servers — 10 skipped" said nothing).
        parts = []
        if flagged:
            parts.append(f"{flagged} server{'s' if flagged != 1 else ''} flagged by --supply-chain")
        if unchecked:
            parts.append(f"{unchecked} not checkable")
        out.append(f"  {'⚠ ' if flagged else ''}{' · '.join(parts)}")
    if counts["NOT-SCANNABLE"]:
        # Say plainly that this part of the list is evidence-based and incomplete. These connectors
        # live in the user's Anthropic account, so one they added and never re-authorised leaves no
        # trace on disk — claiming a complete picture here would repeat the overclaim we just fixed.
        out.append("  ◌ not-scannable = runs outside this machine"
                   + (", or no config file mcpgawk reads here declares it" if undeclared else "")
                   + "; listed from local traces only, so the set may be incomplete.")

    # What every local server inherits the moment it starts, that no MCP config declares. Printed
    # in the DEFAULT view deliberately: a warning that only appears in a detail mode nobody opens
    # is the same as no warning. Counts servers that are merely CONFIGURED as well as launched ones
    # — the credentials are inherited by whatever starts them, whenever that happens.
    # A local server is one with no URL that we could in principle run: skipped, measured, or
    # dangling. NOT-SCANNABLE rows are excluded — they run in someone else's account, so they
    # inherit nothing from this machine.
    local = sum(1 for r in rows if r.url is None and r.state != "NOT-SCANNABLE")
    ambient_lines = summarize(detect_ambient(), local, 0)
    if ambient_lines:
        out.append(f"  ⚑ {ambient_lines[0]}")
        out += [f"  {ln}" for ln in ambient_lines[1:]]

    # Exactly one next step, chosen by what is actually blocking. Listing every possible flag is how
    # the old report buried the thing that mattered.
    if counts["AUTH"]:
        n_auth = counts["AUTH"]
        # Deliberately does NOT promise "authenticate below": whether a sign-in step follows depends
        # on there being a terminal, which this pure renderer cannot know. The caller prints the
        # follow-up that is actually true for the run it's in.
        out.append(f"  {n_auth} {'needs' if n_auth == 1 else 'need'} credentials before "
                   f"{'it' if n_auth == 1 else 'they'} can be scanned.")
    elif any(r.state == "SKIPPED" and not r.refused for r in rows):
        out.append("  Local servers were not launched. Re-run with --yes to scan them too.")
    elif counts["SKIPPED"]:
        # Only refusals are skipped: --yes would not launch them, so never suggest it.
        out.append("  A server names a package its registry does not have — it was not launched. "
                   "Check the name before you trust it.")
    elif counts["REVIEW"] or counts["INCOMPLETE"]:
        out.append("  Look closer at one:  mcpgawk scan --only <name> --detail")
    return "\n".join(out)


#: Bumped only on a BREAKING change to the payload below. The IDE extension pins it, so an older
#: extension talking to a newer CLI fails loudly instead of silently mis-rendering someone's fleet.
#: Bumped to /2 on 2026-08-09 when FAILED and TIMED-OUT joined STATES. Adding a state IS a breaking
#: payload change for an already-installed client: the extension types STATE_ICON as
#: `Record<FleetState, …>` and destructures the lookup, so an unknown state threw
#: `Cannot destructure property 'icon' of undefined` and killed the WHOLE tree, not just that row.
#: The pin exists precisely to turn that into the loud "update one side or the other" refusal, and
#: shipping new states under the old number walked around it. Bump whenever the payload gains
#: anything an older client would have to understand — a new state, a renamed field, a changed
#: meaning. Purely additive fields a client can ignore (`names`) do not need it.
#: Bumped to /3 on 2026-09-26 when NOT-MCP joined STATES.
FLEET_SCHEMA = "mcpgawk.fleet/3"


def to_json(rows: list[FleetRow]) -> dict[str, Any]:
    """The fleet as DATA, for the IDE extension and any other front-end.

    The state and the one-line detail are computed HERE, in the same functions the terminal view
    uses, and shipped ready-rendered. A front-end that re-derived "is this clean?" from raw labels
    would be a second, drifting definition of the verdict — the exact class of bug the canary exists
    to prevent, except across a language boundary where no test would catch it.
    """
    counts = {s: sum(1 for r in rows if r.state == s) for s in STATES}
    return {
        "schema": FLEET_SCHEMA,
        "servers": [
            {"name": r.name, "state": r.state, "detail": r.detail, "url": redact_url(r.url),
             "clients": list(r.clients), "can_authenticate": r.needs_auth,
             # What each client calls it, so a front-end can label a row the way the reader's own
             # config does without the name ceasing to work as the join key. Omitted when empty.
             **({"names": dict(r.names)} if r.names else {}),
             # Additive (no schema bump): present only when the server changed since its baseline.
             **({"changed": True} if r.changed else {}),
             # `spec` present only under --with-spec; `scannable` is the safe, secret-free signal a
             # front-end uses to decide whether to offer a "verify by click" action.
             **({"spec": r.spec, "scannable": True} if r.spec else {})}
            for r in sort_rows(rows)
        ],
        "groups": [{"client": c, "title": _CLIENT_TITLE.get(c, c.upper()),
                    "servers": [r.name for r in g]}
                   # localise=False: these names are the join key into `servers[]` above.
                   for c, g in _group_by_client(rows, localise=False)],
        "summary": {
            "counts": {s: n for s, n in counts.items() if n},
            "scannable": len(rows) - counts["NOT-SCANNABLE"],
            "unscannable": counts["NOT-SCANNABLE"],
            # Carried explicitly so a front-end cannot quietly present this list as complete.
            "unscannable_may_be_incomplete": bool(counts["NOT-SCANNABLE"]),
            # Additive: present only when --supply-chain ran.
            **({"supply_chain": {
                "flagged": sorted(r.name for r in rows if r.supply_chain == "flagged"),
                "not_checkable": sorted(r.name for r in rows if r.supply_chain == "not-checkable")}}
               if any(r.supply_chain for r in rows) else {}),
            # Additive: the servers that changed since their baseline, so a front-end can lead with
            # them the way the terminal does, without re-deriving drift from labels.
            **({"changed": sorted(r.name for r in rows if r.changed)}
               if any(r.changed for r in rows) else {}),
        },
    }


def parse_auth_selection(reply: str, count: int) -> list[int]:
    """Parse the batched auth answer into 0-based indices. Accepts 'all', 'a', blank/'n' for none,
    or a list like '1,3'. Anything unparseable selects NOTHING — the same default-deny posture as
    the consent gate, because this step opens a browser and hands over a credential."""
    reply = (reply or "").strip().lower()
    if reply in ("a", "all", "y", "yes"):
        return list(range(count))
    if reply in ("", "n", "no"):
        return []
    picked = []
    for part in reply.replace(" ", ",").split(","):
        if not part:
            continue
        if not part.isdigit():
            return []                      # one bad token invalidates the whole answer
        i = int(part) - 1
        if not 0 <= i < count:
            return []
        picked.append(i)
    return sorted(set(picked))
