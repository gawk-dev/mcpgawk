"""mcpgawk CLI — one command, zero config.

    mcpgawk scan <mcp.json> [--only a,b] [--json]
    mcpgawk scan --stdio "npx -y @modelcontextprotocol/server-filesystem /tmp"
    mcpgawk scan --http https://host/mcp [--header "Authorization: Bearer ..."]
    mcpgawk scan --sse  https://host/sse

Local-first: the only network is the SDK talking to the server you point it at.
"""
from __future__ import annotations

import argparse
import asyncio
import concurrent.futures as _futures
import contextlib
import json
import os
import re
import shlex
import sys
import time
from dataclasses import asdict
from datetime import datetime, timezone
from typing import Any, NamedTuple, NoReturn

from . import terminal

from . import cmdline, configcheck, drift, fleet, history, runlog
from .fleet import FleetRow
from .consent import gate_stdio_consent
from .discover import detect_unscannable, discover_report
from .label import (build_label, build_narrative, display_name, lead_concern, render_cli,
                    render_summary, standing_lines,
                    signal_lead)
from .measure import measure
from .oauth_scopes import inspect as inspect_oauth_scopes
from .probe import ServerSnapshot, probe, probe_stdio, probe_url
from .signals import (as_dicts, detect, detect_card_mismatch, detect_cross_server_reference,
                      detect_dynamic_dispatch, detect_shadowing, is_instruction_finding)
from .supplychain import check as check_supply_chain


def _load_config(path: str) -> dict:
    """The servers in a config FILE the person named. One shape is read: JSON with a top-level
    `mcpServers` (or a bare object of servers). Anything else ends in a sentence and the usage
    exit code: until 2026-11-15 a TOML or YAML agent config, or a path that does not exist, ended
    in a JSONDecodeError / FileNotFoundError traceback, and our own docs sent people there."""
    def refuse(why: str) -> NoReturn:
        print(f"mcpgawk scan: {path} {why}.\n"
              "  `scan <file>` reads a JSON config with a top-level `mcpServers`. To read every "
              "agent's own config on this machine, whatever its format, run `mcpgawk scan` with "
              "no file.", file=sys.stderr)
        raise SystemExit(2)

    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        refuse("does not exist")
    except IsADirectoryError:
        refuse("is a folder, not a config file")
    except OSError as exc:
        refuse(f"could not be read ({exc.strerror or type(exc).__name__})")
    except ValueError:                             # JSONDecodeError and bad UTF-8 are both ValueError
        refuse("is not JSON")
    if not isinstance(data, dict):
        refuse("is not a JSON object")
    if "mcpServers" in data:
        if not isinstance(data["mcpServers"], dict):
            refuse("has a `mcpServers` that is not an object")
        return data["mcpServers"]
    # No `mcpServers`: the file may be a bare object of servers, each one an object. If it is
    # anything else (Claude Code's ~/.claude.json with only project servers, a settings file),
    # its keys are not servers; reading them as servers ended in an AttributeError.
    if not data or not all(isinstance(v, dict) for v in data.values()):
        refuse("has no top-level `mcpServers`")
    return data


def _consent_agents(entries: dict | None) -> list[str]:
    """The client names behind the discovered fleet, for the consent question. Reads `_clients`
    (plural, a list) — the key discovery actually emits. This read `_client` for weeks: the
    consent prompt's "which of your tools" detail rendered empty on every machine while every
    test stayed green, because the tests supplied the inputs production never did."""
    return sorted({str(c).strip()
                   for e in (entries or {}).values() if isinstance(e, dict)
                   for c in (e.get("_clients") or [])} - {""})


def _discovery_problems(sources: list[dict]) -> list[str]:
    """Delegates to discover.problem_lines — one renderer for the CLI and the panel, so the two
    surfaces cannot drift apart on what counts as a reportable shortfall."""
    from .discover import problem_lines
    return problem_lines(sources)


def _headers(pairs: list[str] | None) -> dict[str, str]:
    out = {}
    for p in pairs or []:
        k, _, v = p.partition(":")
        out[k.strip()] = v.strip()
    return out


class _StopRun(Exception):
    """`_run` stopped on a usage problem it has already explained on stderr. Raised, never returned:
    `_run`'s contract is a 3-tuple its caller unpacks, and an int there crashed the CLI (--only in
    2026-08, --oauth-client-secret-env until 2026-09-25, found by mypy). The caller exits 2."""


class _NoMatchingServers(_StopRun):
    """`--only` named nothing that exists. Carries no message: `_run` has already told the user
    what it looked for and what was there. Exists so that outcome can leave `_run` without
    violating its 3-tuple return contract."""


def _known_names(entries: dict, skipped: list) -> set[str]:
    """Every name this scan accounted for — probed or declined — under every client's spelling.
    A server configured HERE is never "beyond this machine": `robinhood-trading` was listed twice,
    once as a Claude Code server needing credentials and once as an account-hosted connector that
    "cannot be scanned", because Claude Code's needs-auth cache names both kinds (2026-09-03)."""
    names: set[str] = set()
    for n, e in list(entries.items()) + list(skipped):
        names.add(n)
        names.update((e.get("_names") or {}).values())
        names.update(e.get("_aliases") or ())
    return names


def _configured_as_command(parts: list[str], args) -> str | None:
    """The config name for an ad-hoc `--stdio` command — `_configured_as` for the stdio twin.

    Plain equality on command AND args, no normalisation, one match or none: the same rules and
    the same reasons. `--only` given means the caller already said what they mean."""
    if not parts or getattr(args, "only", None):
        return None
    try:
        from .discover import discover_servers
        cfg = _load_config(args.config) if getattr(args, "config", None) else discover_servers()
    except Exception:                              # noqa: BLE001 — routing is an optimisation
        return None
    matches = [n for n, e in cfg.items() if isinstance(e, dict)
               and e.get("command") == parts[0] and list(e.get("args") or []) == parts[1:]]
    return matches[0] if len(matches) == 1 else None


def _typed_server(store: dict, typed: str) -> str:
    """The stored key or name a typed one stands for. `status` and the panel print a key as it is
    SHOWN — a secret-shaped part of a URL path masked `***` (ledger X6) — and the `approve`
    command they print carries that form. It is led back to the ONE stored server shown that way;
    when two are shown alike nothing is guessed, and the name is returned as typed."""
    if "***" not in typed:
        return typed
    from . import panel
    return panel.resolve_shown(typed, panel.known_idents({"store": store}))


def _adhoc_name(label: str, entry: dict | None) -> str | None:
    """The name an AD-HOC target answers to, for its record's alias: the URL for `--http/--sse`,
    the command string for `--stdio`. The placeholder labels (`cli-http`, …) are refused by the
    store — see `history.SYNTHETIC_NAMES` — so until 2026-09-03 an unknown URL scanned ad hoc was
    recorded under a key with NO alias at all: a record nothing could `resolve`, `approve` or
    `wrong`. "A name a server answers to" (`51a0068`) is the URL you typed."""
    if label not in history.SYNTHETIC_NAMES or not isinstance(entry, dict):
        return None
    if entry.get("url"):
        return str(entry["url"])
    if entry.get("command"):
        return shlex.join([str(entry["command"]), *(str(a) for a in (entry.get("args") or []))])
    return None


def _configured_as(url: str, args) -> str | None:
    """The config name for an ad-hoc `--http/--sse` URL, when scanning it AS that server is safe.

    WHY ROUTE RATHER THAN RELABEL (2026-08-27). `mcpgawk scan --http <url>` against a URL the machine
    already has configured used to produce a SECOND record for one server — that is how
    `mcp:Notion MCP` (aliases `['cli-http']`, no config name) came to exist beside the real one, and
    it took a hand repair of the founder's trust store to undo.

    The tempting fix — stamp the config NAME onto the ad-hoc record as an alias — recreates the bug
    for every credentialled server. An ad-hoc probe carries no credential discriminator, so it keys
    bare `mcp:<asserted>` while the config record sits at `mcp:<asserted>#<fingerprint>`; one alias
    on two records makes `resolve` return None, and `approve <name>` stops landing anywhere. That is
    byte-for-byte the state that was repaired by hand, minted fresh by its own fix.

    So the scan is ROUTED down the config path instead: same entry dict, same `with_stored_login`,
    same inputs to `key_for`. The key is identical by construction and there is no relabelling logic
    to get wrong.

    Returns None — falling through to the ad-hoc path, the safe direction — when:
      * the caller passed `--header`: they are deliberately probing with DIFFERENT credentials, and
        silently swapping in the configured ones would answer a question nobody asked;
      * the caller passed `--login`: they explicitly want the browser flow against this URL;
      * `--only` was given too, so the caller has already said what they mean;
      * the URL matches no entry, or MORE THAN ONE. Ambiguity is refused rather than guessed, the
        same rule `resolve` and `_shed_credential_keys` follow — picking one would attach this scan
        to whichever entry happened to sort first.

    Matching is plain equality. Deliberately no normalisation: a near-miss falling through costs one
    extra record, while a wrong match writes a sighting into another server's history.
    """
    if getattr(args, "header", None) or getattr(args, "login", False) or getattr(args, "only", None):
        return None
    try:
        from .discover import discover_servers
        cfg = _load_config(args.config) if getattr(args, "config", None) else discover_servers()
    except Exception:                              # noqa: BLE001 — routing is an optimisation
        return None
    matches = [n for n, e in cfg.items() if isinstance(e, dict) and e.get("url") == url]
    return matches[0] if len(matches) == 1 else None


#: {settings name: history.launch_digest of its row as configured} for the scan now running.
_CONFIGURED_LAUNCH: dict[str, str | None] = {}


async def _run(args) -> tuple[list[ServerSnapshot], dict[str, dict], list[tuple[str, dict]]]:
    """Returns snapshots, the raw entry (command/args/headers) each came from, and the targets we
    deliberately did NOT scan (consent withheld). The entries feed the opt-in supply-chain/
    oauth-scopes checks and the fleet view's auth step; the skipped list keeps unscanned servers
    VISIBLE, so the summary can never imply coverage it doesn't have.

    It also leaves `args._rescan`: for each server it measured, how to measure it AGAIN with the
    same options, for the "try again" answer when it could not be scanned. A server with no entry
    there (a browser sign-in, a held session, a registry refusal) is never offered a retry."""
    args._rescan = {}
    if args.stdio and (routed := _configured_as_command(cmdline.split(args.stdio), args)):
        # The stdio twin of the URL routing below: a configured command scanned ad hoc used to
        # mint a nameless orphan record beside the real one (the config entry carries env —
        # credentials — so the two even key differently). Same entry, same path, same record.
        print(f"mcpgawk: `{args.stdio}` is configured here as `{routed}` — scanning it as that "
              f"server, so the result lands on its existing record.", file=sys.stderr)
        args.only = routed
        args.stdio = None
        # Typing `--stdio <command>` IS the consent to launch it: an explicit `--stdio` never
        # reached the consent gate before routing existed, and routing must not take that away.
        # Without this, a non-interactive run with no --yes was DECLINED at the gate and rendered
        # as a skipped row — a CI script that scanned a command which happened to be configured
        # silently stopped measuring (review, 2026-09-03).
        args.yes = True
    if args.stdio:
        parts = cmdline.split(args.stdio)
        # An mcp.json entry is heterogeneous by definition — a command string beside an args list,
        # or a url beside a headers mapping. Declared once here so the http branch below is the same
        # variable and the same shape, rather than mypy inferring `Sequence[str]` from whichever
        # branch it saw first and then rejecting the other one's headers dict.
        entry: dict[str, Any] = {"command": parts[0], "args": parts[1:]}
        if getattr(args, "supply_chain", False):
            # The "check a server before you add it" flow the empty-fleet message recommends:
            # the same pre-launch registry gate as the config path below, not a label added after
            # the server already ran.
            entry, refused_snap = _registry_gate("cli-stdio", entry)
            if refused_snap is not None:
                return [refused_snap], {"cli-stdio": entry}, []
        args._rescan["cli-stdio"] = lambda: probe_stdio("cli-stdio", parts[0], parts[1:])
        return [_with_org_ref(await probe_stdio("cli-stdio", parts[0], parts[1:]), entry)], \
            {"cli-stdio": entry}, []
    if (args.http or args.sse) and (routed := _configured_as(args.http or args.sse, args)):
        # Scanning a configured server BY URL is still scanning that server. Say so, then let the
        # config path below do it — see _configured_as for why relabelling would split the record.
        print(f"mcpgawk: {args.http or args.sse} is configured here as `{routed}` — scanning it as "
              f"that server, so the result lands on its existing record.", file=sys.stderr)
        args.only = routed
        args.http = args.sse = None
    if args.http or args.sse:
        url = args.http or args.sse
        transport = "http" if args.http else "sse"
        entry = {"url": url, "headers": _headers(args.header)}
        auth = server = None
        # A remote endpoint that isn't MCP (a pasted docs/repo URL) must fail fast, not hang — so
        # the default here is the short HTTP budget, not the 90s stdio one. --login is the one case
        # that legitimately waits: the user has 5 min to approve the OAuth flow in the browser.
        from .probe import HTTP_TIMEOUT
        timeout = HTTP_TIMEOUT
        if getattr(args, "login", False):
            from .oauth_login import build_login_provider, store_preregistered_client
            if getattr(args, "oauth_client_id", None):
                _secret = (os.environ.get(args.oauth_client_secret_env)
                           if getattr(args, "oauth_client_secret_env", None) else None)
                if getattr(args, "oauth_client_secret_env", None) and not _secret:
                    print(f"mcpgawk scan: --oauth-client-secret-env "
                          f"{args.oauth_client_secret_env} is not set in the environment",
                          file=sys.stderr)
                    raise _StopRun
                _ruri = store_preregistered_client(
                    url, args.oauth_client_id, _secret,
                    getattr(args, "oauth_redirect_uri", None))
                print(f"  Using your pre-registered OAuth client. The provider must have "
                      f"this EXACT redirect URI registered: {_ruri}", file=sys.stderr)
            auth, server = build_login_provider(url)
            timeout = 330.0
        if auth is None and not entry["headers"]:
            # K3 (2026-09-25): a URL in no agent config, signed in earlier with --login, was scanned
            # WITHOUT the stored sign-in and read "AUTH REQUIRED" — the 2026-08-27 fix wired it for
            # the config path only. Same entry shape, same `with_stored_login`, same `probe()` as
            # that path, so the record key and alias are identical by construction; `probe()` uses
            # the refresh-only provider and never permutes (no token offered to guessed paths). An
            # explicit --header still wins: the caller asked a different question.
            signed = with_stored_login({"url": url, "transport": transport, "headers": {}})
            if "_refreshable_login" in signed:
                args._rescan[f"cli-{transport}"] = lambda: probe(signed, f"cli-{transport}")
                return [await probe(signed, f"cli-{transport}")], {f"cli-{transport}": signed}, []
        # `--http`/`--sse` orders the attempts; it does not decide what we believe. The one case we
        # do NOT permute is --login: an OAuth provider would re-run its browser flow per candidate
        # and offer the token to URLs the user never named (see probe_url).
        try:
            snap = await probe_url(f"cli-{transport}", url, entry["headers"], timeout, auth,
                                   declared=transport, permute=auth is None)
        finally:
            if server is not None:
                server.shutdown()
        if auth is None:
            # Not with --login: its provider and callback server are gone once this returns, and
            # the sign-in itself is the retry.
            args._rescan[f"cli-{transport}"] = lambda: probe_url(
                f"cli-{transport}", url, entry["headers"], timeout, None, declared=transport,
                permute=True)
        if auth is not None and snap.error:
            # `--login` IS the retry, so the scan-path advice "retry with `--login`" is circular
            # here, and a registration refusal must name the way through. `_signin_failure_line`
            # did exactly that — for the FLEET path only; this single-URL flow, the one the
            # panel's "Sign in now" button runs, printed the circle until 2026-09-03 (founder's
            # panel: "sign-in for figma did not complete — Scanned locally — your server
            # inventory never left this machine.").
            from .oauth_login import last_flow_error
            snap.error = _honest_login_error(url, snap.error, last_flow_error())
        return [_with_org_ref(snap, entry)], {f"cli-{transport}": entry}, []
    only = set(args.only.split(",")) if args.only else None
    # Zero-config: with no path given, DISCOVER every MCP server configured across the machine's IDE
    # clients (Claude Desktop/Code, Cursor, VS Code, Windsurf, …), deduped. `mcpgawk scan` just works.
    is_discovery = not args.config
    sources: list[dict] = []
    if args.config:
        cfg = _load_config(args.config)
    else:
        # Module-level name on purpose: tests stub `cli.discover_report` to inject a fleet, the
        # same seam they used on discover_servers before the report existed.
        cfg, sources = discover_report()
    def _selected(name: str, entry: dict) -> bool:
        # Match the display name OR any name a client actually uses for this server. After dedup the
        # display name is one client's; asking for the name YOUR client shows you matched nothing at
        # all — not even an "unknown server" — so the server was unreachable by the only name you had.
        if not only:
            return True
        return bool(only & ({name} | set((entry.get("_names") or {}).values())
                            | set(entry.get("_aliases") or ())))

    targets = [(n, e) for n, e in cfg.items() if _selected(n, e)]
    if only and not targets:
        # "Nothing matched what you asked for" and "you have nothing" are different answers, and
        # printing the empty-fleet copy for the first one told a user with 30 servers that they had
        # none. Name what was actually there so a typo is obvious.
        print(f"mcpgawk: no server matches --only {','.join(sorted(only))}.", file=sys.stderr)
        if cfg:
            print(f"  configured here: {', '.join(sorted(cfg))}", file=sys.stderr)
        # RAISE, never `return 2`: this function's contract is a 3-tuple and its caller unpacks it
        # unconditionally, so returning an int crashed the CLI on any --only typo. The caller turns
        # this into exit 2, which also keeps it out of main()'s catch-all — a typo is a normal
        # outcome, not a tool ERROR to be recorded in the run log as one.
        raise _NoMatchingServers
    if is_discovery and not targets:
        # "Nothing was found" and "nothing was looked at" must never render alike: say what WAS
        # examined, and name every source that existed but yielded nothing readable — an empty
        # fleet asserted over a config we failed to parse is the false all-clear this product
        # exists to prevent.
        print(f"mcpgawk: no scannable MCP servers found — looked in {len(sources)} config "
              f"location(s) across {len({s['client'] for s in sources})} client(s).",
              file=sys.stderr)
        for line in _discovery_problems(sources):
            print(f"  ⚠ {line}", file=sys.stderr)
        # Lead with "check before you add": a new user with no servers is usually about to add one
        # (new-developer walk, 2026-09-26), and this is the only place that says how.
        print("  Check a server before you add it:\n"
              "    mcpgawk scan --http <url>\n"
              "    mcpgawk scan --stdio \"npx -y <server>\"\n"
              "  Or point it at a config:  mcpgawk scan path/to/mcp.json",
              file=sys.stderr)
        # Review N1: a config that exists but could not be read means there WAS something to
        # measure. The exit code must say so; the lines above go to stderr, which CI never reads.
        args._unreadable_sources = list(_discovery_problems(sources))
        return [], {}, []
    if is_discovery:
        for line in _discovery_problems(sources):
            print(f"mcpgawk: ⚠ {line}", file=sys.stderr)
    # THE REGISTRY CHECK GATES THE LAUNCH. It ran in `_label_for`, AFTER probe() had started the
    # server — so `npx -y <a hallucinated name>` fetched and ran whatever squatted that name, then
    # printed "Do not launch it." Asked first, and a name the registry says does not exist is never
    # launched, never even offered at the consent prompt: there is nothing to consent to. Only with
    # --supply-chain (opt-in egress; name + pinned version only). Could-not-check and young names
    # go on to consent exactly as before — the check only moved earlier. The answer rides on the
    # entry so `_label_for` reuses it instead of asking the registry twice.
    refused: dict[str, tuple[ServerSnapshot, dict]] = {}
    if getattr(args, "supply_chain", False):
        checked_targets = []
        for n, e in targets:
            if e.get("command"):
                e, refused_snap = _registry_gate(n, e)
                if refused_snap is not None:
                    refused[n] = (refused_snap, e)
                    continue
            checked_targets.append((n, e))
        targets = checked_targets
    # Default-deny consent before LAUNCHING any discovered/configured stdio server (spawning runs its
    # code). Explicit --stdio never reaches here; remote servers aren't spawned so they always pass.
    approved = gate_stdio_consent(targets, assume_yes=getattr(args, "yes", False))
    # A server we chose NOT to launch must stay VISIBLE in the fleet view. Dropping it silently
    # would let the summary imply coverage we don't have.
    ok_names = {n for n, _ in approved}
    skipped = [(n, e) for n, e in targets if n not in ok_names]
    # USE THE LOGIN THE USER ALREADY COMPLETED. `as_authenticated_remote` existed, was tested, and
    # was called by NOTHING — so signing in stored a token that no scan ever picked up, and the
    # next run still reported "needs credentials". Measured on notion 2026-08-27: sign-in
    # succeeded, the token worked when passed by hand with --header, and the scan refused anyway.
    # Attaching it here is not new consent: the browser sign-in WAS the consent, and a scan only
    # lists what the server exposes.
    # The digest a scan keeps is of each row AS CONFIGURED, taken before a stored sign-in is
    # attached: that is the row the 15-minute job reads and compares (plane phase 2, item B;
    # review 25 Dec 2026). Taken after, a signed-in remote server never matched.
    _CONFIGURED_LAUNCH.clear()
    _CONFIGURED_LAUNCH.update({n: history.launch_digest(e) for n, e in approved})
    approved = [(n, with_stored_login(e)) for n, e in approved]
    held_snaps: dict[str, ServerSnapshot] = {}
    if getattr(args, "sign_in", False):
        held_snaps = _measure_through_signin(approved)
    snaps = await asyncio.gather(*(probe(e, n) for n, e in approved if n not in held_snaps))
    # `probe` by name at call time, so a retry goes through exactly what the first attempt did.
    args._rescan.update({n: (lambda n=n, e=e: probe(e, n))
                         for n, e in approved if n not in held_snaps})
    out = list(snaps) + [held_snaps[n] for n, _ in approved if n in held_snaps]
    out += [snap for snap, _ in refused.values()]
    return out, {**{n: e for n, e in approved}, **{n: e for n, (_, e) in refused.items()}}, skipped


def _registry_gate(name: str, entry: dict) -> tuple[dict, ServerSnapshot | None]:
    """Ask the registry about a stdio entry BEFORE it is launched — ONE gate for the config path
    and `--stdio`. Returns the entry carrying the answer (so `_label_for` reuses it rather than
    asking twice) and, when the registry says the package does not exist, the not-launched
    snapshot that replaces the launch. Could-not-check, young and thin names return None: they go
    on to launch (and, on the config path, to consent) exactly as before."""
    finding = check_supply_chain(entry["command"], entry.get("args") or [])
    entry = {**entry, "_supply_chain": _supply_chain_record(finding)}
    if finding is not None and finding.missing:
        return entry, _not_launched_snapshot(name, finding)
    return entry, None


def _supply_chain_record(finding) -> dict:
    """The supply-chain field as the label carries it — ONE definition for the pre-launch gate and
    `_label_for`, so the reused answer and a fresh one cannot drift apart."""
    return (asdict(finding) if finding else
            {"checked": False, "reason": "package not recognised from the launch command"})


def _not_launched_snapshot(name: str, finding) -> ServerSnapshot:
    """A server we REFUSED to launch because its registry says the package does not exist. A
    failure snapshot (never CLEAN, never recorded as a baseline) with its own kind, so no renderer
    calls it "could not scan" or "launch failed": nothing was run, by design."""
    registry = {"npm": "npm", "pypi": "PyPI"}.get(finding.ecosystem, finding.ecosystem)
    return ServerSnapshot(
        name=name, transport="stdio", protocol_version=None, tools=[],
        error=f"not launched — `{finding.package}` is not on {registry}",
        error_kind="not-launched")


def _measure_through_signin(approved: list[tuple[str, dict]]) -> dict[str, ServerSnapshot]:
    """Hold ONE session open across a human sign-in, then measure the server through it.

    WHY THIS PATH EXISTS. kite binds a login to the single MCP session that asked for it (measured
    twice, 2026-08-27: a brand new session is "Please log in first" hours after a successful
    browser login). Every other measuring path opens its own session, so the SIGNED-IN state of an
    in-band-auth server has never been observed by this product — the sign-in button held a
    session, handed out a link, and let the session sleep and close having measured nothing.

    REFUSALS, deliberate, each because guessing would produce a reassuring answer that is not
    true:
      * more than one server selected — the flow needs a human at a browser, one server at a
        time; which one they signed into is not something to infer;
      * no terminal to ask on — with nobody to wait for, this would measure an UNAUTHENTICATED
        session and record it as signed-in, which is this product's failure mode exactly;
      * the server offers no in-band login tool, or the sign-in did not go through — the ordinary
        probe still runs, so the scan reports what it always would, and says why.
    """
    from . import remote_login
    if len(approved) != 1:
        print("mcpgawk scan --sign-in: name ONE server (--only <name>) — a sign-in needs a person "
              "at a browser, and which server they signed into is not something to infer.",
              file=sys.stderr)
        return {}
    # A pipe is allowed to stand in for the terminal ONLY when the caller says a person is behind
    # it: the panel sets MCPGAWK_SIGNIN_WAIT=stdin, shows the link, and writes one newline when the
    # human clicks "I have signed in". Bare non-TTY still refuses — nobody to wait for.
    piped_person = os.environ.get("MCPGAWK_SIGNIN_WAIT") == "stdin"
    if not terminal.stdin_is_terminal() and not piped_person:
        print("mcpgawk scan --sign-in: needs a terminal to wait on. Without one it would measure "
              "a session nobody signed into and record it as signed-in.", file=sys.stderr)
        return {}
    name, entry = approved[0]
    launch = entry
    if entry.get("command"):
        # A Desktop-extension entry launches through placeholders (`${__dirname}`); `probe`
        # resolves them before launching and this path must launch the SAME thing, or the
        # literal string fails to start and the user is told the server "does not sign in
        # through a login tool of its own" — a wrong reason for a launch that never happened.
        from . import dxt as _dxt
        launch = _dxt.resolve_for_launch(entry) or entry
    held = remote_login.held_session(launch.get("url"), command=launch.get("command"),
                                     args=launch.get("args"), env=launch.get("env"),
                                     headers=launch.get("headers"))
    if held is None:
        print(f"mcpgawk scan --sign-in: {name} does not sign in through a login tool of its own — "
              f"scanning it the ordinary way.", file=sys.stderr)
        return {}
    try:
        print(f"\n{name} says:\n{held.notice}\n", file=sys.stderr)
        print(f"Open this and sign in. It is bound to the session kept open for the sign-in:\n\n"
              f"  {held.auth_url}\n", file=sys.stderr)
        # The SAME phrase the OAuth flow prints, so the panel's one link-finder serves both.
        print(f"  If it doesn't open, paste this into a browser:\n    {held.auth_url}\n",
              file=sys.stderr, flush=True)
        # The prompt goes to STDERR like every other line of this conversation: `input()` writes
        # its prompt to stdout, which under `--json` put "Press Enter once…" inside the document.
        print("Press Enter once the browser says you are signed in... ", end="", file=sys.stderr,
              flush=True)
        try:
            input()
        except EOFError:
            # The pipe closed with no newline: the panel (or terminal) went away before anyone
            # said "signed in". Nobody answered, so nothing is measured as signed-in.
            print(f"mcpgawk scan --sign-in: {name}: nobody confirmed the sign-in (input closed) — "
                  f"scanning it the ordinary way instead.", file=sys.stderr)
            return {}
        try:
            authorised, words = held.authorisation()
            if not authorised:
                print(f"mcpgawk scan --sign-in: {name} does not consider this session signed in "
                      f"({words.strip()[:200]}) — scanning it the ordinary way instead.",
                      file=sys.stderr)
                return {}
            print(f"  signed in — {words.strip()[:200]}", file=sys.stderr)
            snap = held.measure(entry, name)
            # Leave the durable mark of THIS completed sign-in, and stamp the measurement with it,
            # so the record says which sign-in it was measured through and the panel's tile stops
            # asking for one that already happened. In-band servers have no token to store; the
            # mark is the only evidence there is.
            _login_url = remote_login.login_url(entry, name)
            if _login_url:
                try:
                    from .oauth_login import mark_inband_login
                    snap.login_id = mark_inband_login(_login_url)
                except Exception as exc:           # noqa: BLE001 — a lost mark is not a lost scan
                    print(f"mcpgawk scan --sign-in: could not record the sign-in mark: {exc}",
                          file=sys.stderr)
            print(f"  measured {name} through the signed-in session: {len(snap.tools or [])} "
                  f"tools", file=sys.stderr, flush=True)
            return {name: snap}
        except (remote_login.HeldSessionEnded, TimeoutError, _futures.TimeoutError) as e:
            # The hold is five minutes from connect; a person can take longer. An expired or
            # dropped session is a reason to scan the ordinary way and say why — not a traceback
            # in place of the report.
            print(f"mcpgawk scan --sign-in: {name}: {e} — scanning it the ordinary way instead.",
                  file=sys.stderr)
            return {}
    finally:
        held.close()


def bounded_signals_for(sn: ServerSnapshot, entry: dict, shadow: dict | None = None) -> list[dict]:
    """Every bounded signal for one server: what its tools say, what its config entry says, and
    what the whole inventory says about it (`shadow`, from `inventory_shadowing`).

    ONE definition for the CLI and the MCP tools. Until 2026-11-10 `mcp_server._label_of` built its
    own list without the config checks or shadowing, so the same fleet got a different verdict
    through `scan_mcp_fleet` than through `mcpgawk scan`. Config-only findings ride the same carrier
    as bounded signals so every renderer keyed on the kind prefix carries them — but they come from
    the ENTRY, not the snapshot, so a server also gets them when probing found nothing to say."""
    return (as_dicts(detect(sn)) + as_dicts((shadow or {}).get(sn.name, []))
            + as_dicts(detect_card_mismatch(sn)) + as_dicts(detect_dynamic_dispatch(sn))
            + as_dicts(configcheck.check(sn.name, entry)))


#: Launchers that proxy a remote server, by their package name (`mcp-remote`, `mcp-remote@0.1.29`).
_REMOTE_WRAPPERS = ("mcp-remote", "mcp_remote")


def _same_upstream(entry: dict) -> tuple | None:
    """WHAT a config entry reaches, for telling one server under several names from two servers
    (FOUNDER 6 Dec 2026: kite configured three ways is not shadowing itself). The remote URL, from
    `url` or from a remote wrapper's argument; else the exact command and arguments. Never the host
    alone, and env is left out on purpose: the same command with another account's credentials is
    still the same server software. A wrapper counts only by its package name as a whole argument
    (`remote_login.wrapped_remote_url` matches the name anywhere in any argument, too loose to mute
    a finding). None when the entry says neither."""
    def _url(u: object) -> str | None:
        return str(u).rstrip("/") if isinstance(u, str) and u.startswith(("http://", "https://")) \
            else None
    if not isinstance(entry, dict):
        return None
    direct = _url(entry.get("url"))
    if direct:
        return ("url", direct)
    command, args = entry.get("command"), entry.get("args") or []
    if not isinstance(command, str) or not command or not isinstance(args, list):
        return None
    words = [str(a) for a in args]
    if any(w.split("@", 1)[0] in _REMOTE_WRAPPERS or os.path.basename(w) in _REMOTE_WRAPPERS
           for w in [command, *words]):
        url = next((u for u in map(_url, words) if u), None)
        if url:
            return ("url", url)
    return ("command", command, tuple(words))


def inventory_shadowing(snaps: list[ServerSnapshot], entries: dict) -> dict:
    """Findings that need the whole inventory. Two DISTINCT techniques:
      name-collision   — two servers expose the same tool name (one shadows the other)
      cross-server-ref — a server's description instructs the agent about ANOTHER server's tool
                         (Invariant E002): server A rewriting how the agent uses server B's tool.
    Scoped to servers that share a client (discover's `_clients`): the same server in two agents is
    not shadowing itself (kite / kite#2, 2026-10-09)."""
    shadow = detect_shadowing(snaps, clients={n: (e or {}).get("_clients") or ()
                                              for n, e in entries.items()},
                              upstream={n: _same_upstream(e or {}) for n, e in entries.items()})
    for srv, fs in detect_cross_server_reference(snaps).items():
        shadow.setdefault(srv, []).extend(fs)
    return shadow


def _label_for(sn: ServerSnapshot, m, entry: dict, args, shadow: dict | None = None) -> dict:
    """Build one server's label. Extracted so the post-sign-in re-scan produces an IDENTICAL label
    to the original pass — a second, drifting definition of "what a label is" is exactly how the
    refreshed row would start disagreeing with the row it replaced."""
    sigs = None if args.no_signals else bounded_signals_for(sn, entry, shadow)
    label = build_label(sn, m, bounded_signals=(sigs or None))
    # Both opt-in: supply-chain hits a public registry (egress), oauth-scopes reads a credential the
    # user already supplied (no egress, but still consent-gated).
    if args.supply_chain and entry.get("command"):
        # Already asked before the launch (see `_run`) on the config path: reuse that answer — one
        # registry call per server. The explicit --stdio path and the sign-in re-scan still ask here.
        label["x-mcpgawk"]["supply_chain"] = (
            entry["_supply_chain"] if "_supply_chain" in entry else
            _supply_chain_record(check_supply_chain(entry["command"], entry.get("args") or [])))
    if args.oauth_scopes:
        scopes = inspect_oauth_scopes(entry.get("headers"))
        exp = scopes.get("exp") if isinstance(scopes, dict) else None
        if isinstance(exp, (int, float)) and not isinstance(exp, bool):
            # The renderers never read the clock; the scan does, once, here.
            scopes["expired"] = exp < datetime.now(timezone.utc).timestamp()
        label["x-mcpgawk"]["oauth_scopes"] = scopes
    if args.supply_chain:
        # The narrative was written inside build_label, before the registry's answer was attached.
        # Re-derive it so the report's headline and the fleet row agree (a deprecated package must
        # not head a CLEAN report while its row says REVIEW).
        label["x-mcpgawk"]["narrative"] = build_narrative(label)
    return label


def _not_an_organisation_key(value: str) -> str:
    """`org`'s second word: never an organisation key, which is never echoed back either."""
    if "gawkorg." in value.lower():
        # PROPOSED wording
        raise argparse.ArgumentTypeError("an organisation key is never taken on the command line "
                                         "(`org join` asks for it, hidden, or reads --stdin)")
    return value


def build_parser() -> argparse.ArgumentParser:
    """The CLI surface, separated from `main` so the argument CONTRACT can be tested directly.

    Whether tracking defaults on is a product invariant (ADR-0012 N2), not a detail — asserting it
    needs a parser you can build without running a scan."""
    p = argparse.ArgumentParser(
        prog="mcpgawk",
        description="gawk at an MCP server before you trust it",
        epilog=(
            "Free, and included here:\n"
            "  guard     the agent hook: checks each MCP call against the baseline you approved\n"
            "  verify    run a server in a sandbox and watch what it actually does\n"
            "  decide    review and approve servers that changed since you trusted them\n\n"
            "mcpgawk Platform — continuous protection (https://mcp.gawk.dev/pricing.html):\n"
            + "".join(f"  {c:<9} {d}\n" for c, d in PLATFORM_CAPABILITIES.items())
            + "Run `mcpgawk <capability>` once subscribed. Scanning, behavioural verification\n"
            + "and the guard hook stay free and open-source.\n\n"
            + "Your subscription:\n"
            + "".join(f"  {c:<9} {d}\n" for c, d in ACCOUNT_COMMANDS.items())
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    # `--version` is the first thing anyone types when something is wrong, and its ABSENCE is not
    # cosmetic: this CLI shipped without it, so a seven-release-stale install stayed invisible for
    # six days while every "verified live" claim was checked against the repo instead of the
    # binary. A tool that cannot state its own version cannot be supported.
    # ...and it must answer the question a person is ACTUALLY asking. A tester ran this, read
    # `mcpgawk 0.1.29`, and reported it as a problem — because the number alone cannot tell you
    # whether it is the current build. Settling that took eight checks across three registries
    # (2026-08-19). The staleness check already fetches PyPI on ordinary runs; --version now says
    # what it found. Line one is unchanged, byte for byte, because install.sh and every human habit
    # depend on it.
    #
    # A CUSTOM ACTION, not `action="version"`: the latter needs its string at parser-BUILD time,
    # which would put a network call in front of `--help` and every subcommand.
    class _Version(argparse.Action):
        def __init__(self, option_strings, dest, **kw):
            super().__init__(option_strings, dest, nargs=0, **kw)

        def __call__(self, parser_, namespace, values, option_string=None):
            print(f"mcpgawk {_installed_version()}")
            try:
                from .staleness import currency_line
                # An out-of-date Platform build answers in several lines; each is indented.
                for said in currency_line(live=True, several_lines=True).split("\n"):
                    print(f"  {said}")
            except Exception:                      # noqa: BLE001 — never fail the one command
                pass                               # that people run when something is wrong
            parser_.exit()

    p.add_argument("--version", action=_Version)
    sub = p.add_subparsers(dest="cmd", required=True)
    n = sub.add_parser("install-node",
                       help="fetch the Node runtime `verify` needs (26 MB download, no admin rights)",
                       description="Download the Node runtime that `verify` uses to run a server "
                                   "in a sandbox. About 26 MB, into mcpgawk's own directory: no "
                                   "admin rights, and nothing on the system is changed.")
    n.add_argument("--yes", "-y", action="store_true",
                   help="skip the confirmation — required in a non-interactive session, because "
                        "this downloads and then RUNS third-party code")
    s = sub.add_parser("scan", help="measure MCP server(s) locally",
                       description="Measure MCP servers on this machine: every tool they expose, "
                                   "what each one costs your context window, and what it can "
                                   "reach. With no argument it reads every agent config it can "
                                   "find. Give it a config path to scan only that client. Local "
                                   "servers are launched only after you say yes, because scanning "
                                   "one means running its code.")
    s.add_argument("config", nargs="?", help="path to an mcp.json config")
    s.add_argument("--stdio", help='one stdio server, e.g. "npx -y @modelcontextprotocol/server-filesystem /tmp"')
    s.add_argument("--http", help="one streamable-HTTP server URL")
    s.add_argument("--sse", help="one SSE server URL")
    s.add_argument("--header", action="append", help='HTTP header, e.g. "Authorization: Bearer XYZ" (repeatable)')
    s.add_argument("--login", action="store_true",
                   help="for a remote --http/--sse server that needs OAuth: open the browser, sign "
                        "in once, and scan (token stored locally in ~/.gawk/oauth)")
    s.add_argument("--oauth-client-id",
                   help="with --login, for a server that REFUSES automatic client registration "
                        "(figma, Slack — enterprise posture): use this pre-registered OAuth "
                        "client id. Register the pinned redirect URI mcpgawk prints with the "
                        "provider first")
    s.add_argument("--oauth-client-secret-env", metavar="VAR",
                   help="environment variable that contains the pre-registered client's secret "
                        "(never passed on the command line; omit for a public client + PKCE)")
    s.add_argument("--oauth-redirect-uri",
                   help="override the pinned redirect URI (must match the provider's "
                        "registration EXACTLY)")
    s.add_argument("--sign-in", dest="sign_in", action="store_true",
                   help="for a server that signs in through its OWN login tool (kite): hold one "
                        "session open, wait while you sign in, then measure THROUGH that session")
    s.add_argument("--only", help="comma-separated server names to scan from the config")
    s.add_argument("--yes", "-y", action="store_true",
                   help="launch discovered/configured local (stdio) servers WITHOUT the consent "
                        "prompt (scanning a stdio server runs its code) — for CI / non-interactive use")
    s.add_argument("--no-signals", action="store_true", help="skip BOUNDED heuristic signals (facts only)")
    # ON BY DEFAULT (ADR-0012 N2). As an opt-in flag this produced no state for the users who never
    # thought to pass it — and drift is the one capability a general-purpose agent cannot reproduce,
    # precisely because it needs state captured before the question was asked. A moat you have to
    # remember to switch on is not a moat.
    s.add_argument("--no-track", dest="track", action="store_false",
                   help="do NOT record this scan locally (drift/rug-pull detection is on by default; "
                        "history stays on this machine, at ~/.mcpgawk/history.json)")
    s.add_argument("--track", dest="track", action="store_true",
                   help=argparse.SUPPRESS)   # kept so existing scripts and CI jobs keep working
    s.set_defaults(track=True)
    s.add_argument("--json", action="store_true", help="emit JSON labels instead of a table")
    s.add_argument("--fleet-json", action="store_true",
                   help="emit the FLEET STATUS as JSON (one row per server, grouped by the tool it "
                        "lives in) — what the IDE extension renders, so state is computed once here")
    s.add_argument("--with-spec", action="store_true",
                   help="with --fleet-json, include each server's launch spec (command/args/env or "
                        "url) so a local front-end can verify it by click — MAY carry secrets from "
                        "your config; kept off by default and never printed without this flag")
    s.add_argument("--verbose", action="store_true", help="show the full per-tool table, not just flagged tools")
    s.add_argument("--full", action="store_true",
                   help="print the full per-server surface even when a baseline makes "
                        "what-changed the default view")
    s.add_argument("--detail", action="store_true",
                   help="print the full narrative report for EVERY server instead of the fleet "
                        "status list (the list is the default when more than one server is scanned)")
    s.add_argument("--supply-chain", action="store_true",
                   help="opt-in: looks up the package name (and pinned version) of every stdio "
                        "server on npm/PyPI before anything launches — including servers you then "
                        "decline — so a made-up or brand-new name is caught, and one the registry "
                        "does not have is never launched; nothing else is sent")
    s.add_argument("--oauth-scopes", action="store_true",
                   help="opt-in: locally decode a supplied Bearer JWT's scope claim "
                        "(reads a credential you already provided)")

    # The other half of a sticky alarm. Drift now re-reports on every scan until acknowledged
    # (ADR-0012 N1), so there MUST be an obvious way to acknowledge it — an alarm a user cannot
    # clear is one they will silence with --no-track, which costs them the baseline entirely.
    b = sub.add_parser(
        "baseline",
        help="print the approved baseline — what you have agreed to trust, per server",
        description=(
            "The shared baseline every pillar compares against. `verify` and `monitor` read this "
            "so that approving a server once is approving it everywhere, instead of each keeping "
            "its own memory and contradicting the others."
        ),
    )
    b.add_argument("--json", action="store_true", help="machine-readable (the cross-runtime shape)")
    b.add_argument("--server", metavar="NAME", help="one server (name or alias) instead of all")

    ch = sub.add_parser(
        "changes",
        help="what a server's tools did over time — the changelog no vendor publishes",
        description=(
            "Every change to a server's tool surface between consecutive recorded snapshots: "
            "tools added and removed, input schemas widened, descriptions and annotations "
            "rewritten. Read from the local history, so it works for servers you have already "
            "approved — `decide` shows only what you have not yet said yes to. Same comparison "
            "as the scan's DRIFT block."
        ),
    )
    ch.add_argument("server", nargs="?", metavar="NAME",
                    help="one server (name or alias); omit for every server")
    ch.add_argument("--since", default="30d", metavar="WHEN",
                    help="window start: 30d, 7d, 2026-08-01, or a full timestamp (default 30d)")
    ch.add_argument("--json", action="store_true", help="one entry per change")

    a = sub.add_parser("approve",
                       help="accept a server's current tools as the trusted baseline (clears DRIFT)",
                       description="Accept a server's current tools as the baseline you trust. "
                                   "Until you do, a tool that appeared after the last baseline is "
                                   "treated as drift, and calls to it are blocked where the guard "
                                   "hook is installed. Run it with no "
                                   "server name to see what is waiting.")
    a.add_argument("server", nargs="?",
                   help="the server name as it appears in your config, or its asserted identity")
    a.add_argument("--all", action="store_true", help="approve every server with pending drift")
    a.add_argument("--list", action="store_true",
                   help="show which servers have changes you have not approved, and change nothing")
    a.add_argument("--stronger", action="store_true",
                   help="approve again every server that has not changed since you approved it "
                        "with an older mcpgawk, so it moves to the stronger check; one it cannot "
                        "show unchanged is shown and asked about, one at a time")
    a.add_argument("--fleet", action="store_true",
                   help="accept every server now in your agent configs as your fleet; a server "
                        "that appears later is named instead of trusted")
    a.add_argument("--reason", metavar="TEXT",
                   help="why you are accepting this change; kept on the approval record")
    a.add_argument("--name-only", action="store_true", dest="name_only",
                   help="locked machines: allow a server mcpgawk has never seen (one built into "
                        "your agent) by its name alone; its tools are not checked")

    al_p = sub.add_parser(
        "approvals",
        help="lock approvals behind a passphrase only you know",
        description="Lock approving on this machine behind an approval passphrase. Once locked, "
                    "every approval is signed with a key only your passphrase unlocks, and the "
                    "public key that checks those signatures is placed where only an admin can "
                    "change it (one administrator step: sudo on macOS and Linux). Not available on "
                    "Windows yet. An agent running as you cannot type a passphrase it was never "
                    "told. `status` says whether this machine is locked; `unlock` removes the "
                    "lock, with the passphrase and the same admin step.")
    al_p.add_argument("action", choices=["lock", "status", "unlock"],
                      help="lock: set the passphrase and place the public key; status: show it; "
                           "unlock: remove the lock (needs the passphrase and the admin step)")

    w = sub.add_parser(
        "wrong",
        help="mark a finding as a false positive — it stays listed as 'muted by you', never hidden",
        description=(
            "The false-positive affordance. `mcpgawk wrong <server> <tool>/<kind>` records that "
            "YOU judged that finding wrong. It keeps appearing, labelled 'muted by you', because "
            "a mistake you silenced must stay reviewable — absence of a finding is never safety, "
            "including absence you asked for."))
    w.add_argument("server", help="the server name as it appears in your config")
    w.add_argument("finding_id", metavar="finding-id",
                   help="the finding as the report prints it: <tool>/<kind>, "
                        "e.g. read_note/injection:reader-directed")
    w.add_argument("--undo", action="store_true", help="withdraw the mute")

    g = sub.add_parser(
        "guard",
        help="install a Claude Code hook that checks MCP tool calls against your approved baseline",
        description=(
            "Puts the approved baseline in Claude Code's loop. A single PreToolUse hook, installed "
            "once, checks each MCP tool call before it runs — no per-server rewiring and no proxy. "
            "The decision is made on your machine, and there is nothing to sign in to. For all six "
            "agents with a hook point, run `mcpgawk` with no arguments."
        ),
    )
    g.add_argument("action", nargs="?", default="status",
                   choices=["status", "install", "uninstall", "watch"],
                   help="default: status. watch: put back a hook you installed that something "
                        "else removed")
    g.add_argument("--settings", metavar="PATH",
                   help="settings file to edit (default: ~/.claude/settings.json)")
    g.add_argument("--strict", action="store_true",
                   help="with install: block calls to any server with no baseline on this machine")
    g.add_argument("--no-strict", action="store_true",
                   help="with install: switch strict mode off (run it in your own terminal)")
    g.add_argument("--install", dest="watch_install", action="store_true",
                   help="with watch: add a job in your own account that checks every 15 minutes "
                        "(no admin password)")
    g.add_argument("--remove", dest="watch_remove", action="store_true",
                   help="with watch: remove that job (run it in your own terminal)")
    g.add_argument("--agent", metavar="NAME",
                   help="with uninstall: remove the hook from this one agent only (default: every "
                        "agent on this machine); mcpgawk will not put it back")

    k = sub.add_parser(
        "skills",
        help="scan agent SKILLS (SKILL.md trees) for injection, hidden text and risky content",
        description=(
            "Discovers agent skills across every supported host (Claude Code, Codex, Cursor, "
            "Copilot, Windsurf, Antigravity, Kiro, Gemini, opencode, Amp) and scans their content "
            "locally. Give paths to scan a specific skill dir, a "
            "skills root, or a project instead of the whole machine."
        ),
    )
    k.add_argument("paths", nargs="*",
                   help="skill dir / skills root / project root (default: discover all hosts)")
    k.add_argument("--json", action="store_true", help="machine-readable output")
    k.add_argument("--fail-on-findings", action="store_true",
                   help="exit 1 if any finding fires (CI gate) — default reports and exits 0, "
                        "because a signal is a signal, not a verdict")

    pn = sub.add_parser(
        "panel",
        help="the control panel — every agent, server, call and decision on this machine",
        description="One window over the whole machine: which agents are covered, every MCP "
                    "server and its state, what the runtime guard has actually seen, and anything "
                    "waiting on you. A control surface, not a viewer: re-scan, verify, sign-in, "
                    "approve and protect all live here — but only on the tokened URL this command "
                    "prints. Every page needs the code in that link (from 2026-11-22): a bare "
                    "127.0.0.1:7718 (bookmark, restored tab) shows nothing until you open the "
                    "printed link, which the browser then remembers for that session. Approve, mute, pin and protect also ask for an "
                    "approval code that this command prints in this terminal only — it is on no "
                    "page and in no file — and a correct code unlocks them for 15 minutes. Drift "
                    "decisions also live in `mcpgawk decide`.")
    pn.add_argument("--port", type=int, default=7718, help="local port (default: 7718)")
    pn.add_argument("--no-open", action="store_true", help="print the URL, do not open a browser")

    wr = sub.add_parser(
        "wrap",
        help="run a server through mcpgawk, inside the agent's own session",
        description="Put mcpgawk in the pipe the client already opens, instead of asking for "
                    "access of its own. The client's config launches `mcpgawk wrap -- <the "
                    "server's own command>`, so the real server starts in the client's "
                    "environment with the client's credentials, and every message passes through: "
                    "the tool surface it declares becomes its baseline with no scan and no "
                    "sign-in, and every tools/call is checked against that baseline as it "
                    "happens. Client-agnostic by construction — it is a config edit, so Claude "
                    "Code, Codex, Cursor, Claude Desktop and the rest are covered by the same "
                    "mechanism. This slice OBSERVES: a call that would be blocked is said on "
                    "stderr and recorded, never dropped.")
    wr.add_argument("--name", default=None,
                    help="the config name of this server, so records carry the name you know it "
                         "by (default: whatever the server calls itself)")
    wr.add_argument("--install", metavar="SERVER", nargs="?", const=_WRAP_NO_SERVER, default=None,
                    help="edit every config file that names SERVER so its client launches it "
                         "through mcpgawk (the original command is kept inside the new args, and "
                         "a backup beside each file). With --all in place of SERVER: every local "
                         "server on this machine")
    wr.add_argument("--uninstall", metavar="SERVER", nargs="?", const=_WRAP_NO_SERVER, default=None,
                    help="undo --install: the original command is read back out of the wrapper's "
                         "own arguments, so nothing depends on a backup being current. With --all "
                         "in place of SERVER: every server mcpgawk wrapped")
    wr.add_argument("--all", action="store_true", dest="all_servers",
                    help="with --install/--uninstall and no SERVER: every local server in every "
                         "config file mcpgawk can edit. Remote servers and mcpgawk's own server "
                         "are left as they are, and each one skipped is named with its reason")
    wr.add_argument("--client", default=None, metavar="CLIENT",
                    help="with --install/--uninstall: only this client's config files "
                         "(e.g. claude-code), leaving every other client untouched")
    wr.add_argument("--dry-run", action="store_true",
                    help="with --install/--uninstall: say what would change, write nothing")
    wr.add_argument("command", nargs=argparse.REMAINDER,
                    help="-- followed by the server's own launch command")

    d = sub.add_parser(
        "decide",
        help="review and decide on servers that changed after you approved them (opens locally)",
        description="The one screen a human is required for. Opens a LOCAL page showing each "
                    "server that changed since you trusted it, what changed, and lets you approve "
                    "or keep it waiting (the page says which of its calls are blocked "
                    "meanwhile). "
                    "Read-only over your state until you click; approval needs "
                    "the token printed here, and mcpgawk refuses an approval when it can see "
                    "an agent running it.")
    d.add_argument("--port", type=int, default=7717, help="local port (default: 7717)")
    d.add_argument("--no-open", action="store_true", help="print the URL, do not open a browser")

    st = sub.add_parser(
        "status",
        help="is anything watching, against what, and when did it last see something",
        description="One answer to 'am I protected'. Read-only — opens nothing, starts nothing. "
                    "Coverage is reported PER AGENT, never in aggregate: only some agents have a "
                    "hook point, so a single cheerful tick would tell the user of an agent "
                    "without one that they are covered when they are not.")
    st.add_argument("--json", action="store_true",
                    help="the same facts as JSON (schema gawk.status/1), plus one row per server "
                         "with approval provenance, last sighting, tier and verify facts — for "
                         "a supervising agent or a client with no hook")
    cu = sub.add_parser(
        "checkup",
        help="run the WHOLE product on this machine and capture what happened — start here",
        description=(
            "Exercises every surface in turn — version, status, scan, verify, the run history "
            "and every panel tab — then writes one file with what each step did. A step that "
            "fails is kept, not hidden: that is the point. Steps that would launch your local "
            "servers ask once and can be declined without stopping the rest. "
            "Stop it at any time with Ctrl-C and the bundle is still written."
        ),
    )
    cu.add_argument("--output", metavar="PATH",
                    help="write here instead of ./mcpgawk-checkup-<timestamp>.zip")
    cu.add_argument("--note", metavar="TEXT",
                    help="what you were trying to do — travels in the bundle")
    cu.add_argument("--yes", "-y", action="store_true",
                    help="do not ask before launching local servers (for a non-interactive run)")
    cu.add_argument("--strict", action="store_true",
                    help="remove hostnames, package names and command arguments as well")

    rp = sub.add_parser(
        "report",
        help="write ONE file we can diagnose from — send it when something goes wrong",
        description=(
            "Collects everything about this machine into a single redacted zip: version and "
            "how mcpgawk was installed, per-agent hook state, the entire run history, the "
            "entire call log, every verify run, open drift alerts, and an inventory of both "
            "state directories. The command prints a path and stops. "
            "Server responses are removed by field name, home directories become ~, and every "
            "URL keeps its parameter names and loses their values. A store that could not be "
            "read is listed as 'unavailable', which means nobody looked — never 'nothing there'."
        ),
    )
    rp.add_argument("--output", metavar="PATH",
                    help="write here instead of ./mcpgawk-report-<timestamp>.zip")
    rp.add_argument("--strict", action="store_true",
                    help="also remove hostnames, package names and command arguments — for a "
                         "machine whose owner will not let internal infrastructure leave it "
                         "(credentials, server responses and env values are always removed)")
    rp.add_argument("--note", metavar="TEXT",
                    help="what you were doing when it went wrong — travels in the bundle")

    og = sub.add_parser(
        "org",
        help="what this machine would report to your organisation",
        description=(
            "For teams. `mcpgawk org report --print` shows the exact report this machine would "
            "send to your organisation's page: its agents and whether the guard hook is on, its "
            # APPROVED wording (FOUNDER 8 Dec 2026): "and, by name only, the ones its agents are set up to use
            # that mcpgawk has not checked".
            "MCP servers and whether each still matches its baseline (and, by name only, the ones "
            "its agents are set up to use that mcpgawk has not checked), changes waiting for a "
            "person, and four checks on whether the guard hook is set up and working (`org status` "
            "shows them). It never contains tool descriptions, arguments, environment values, "
            "credentials or file paths. A managed laptop sends it to the organisation plane its "
            "administrator set up. Approvers use `org key create`, `org sign` and `org machines` "
            "on their own machine."
        ),
    )
    # APPROVED wording (FOUNDER 8 Dec 2026): the "inventory:" sentence of this help
    og.add_argument("action", choices=["report", "join", "leave", "status", "send", "key", "sign",
                                       "machines", "inventory", "managed-files", "member",
                                       "login", "logout"],
                    help="report: build this machine's report. join: start reporting to your "
                         "organisation (asks first). leave: stop. status: is this machine "
                         "joined. send: send one report now. key create: make your approver key. "
                         "sign: approve what the organisation's machines ask for. machines: what "
                         "each machine last reported. inventory: every MCP server across the "
                         "machines, by state, then machines without a working guard hook or "
                         "silent for a day. managed-files --print: the Claude Code "
                         "managed settings file that makes the guard hook the organisation's (--agent "
                         "codex: the Codex requirements.toml lines)"
                         # PROPOSED wording (FOUNDER 9 Dec 2026 "1 yes": the command)
                         ". member LABEL: set or change your label on a joined machine, no key "
                         "needed (asks first; --clear removes it)"
                         # APPROVED wording (FOUNDER 11 Dec 2026)
                         ". login --plane URL: as an approver, sign in through your company's "
                         "identity provider in a browser on this machine (the machine needs a "
                         "browser). logout --plane URL: end that sign-in")
    # `create` after key, the label after member, nothing else (_dispatch says so). Never an
    # organisation key: a free-text positional would take `org join <key>` and put the key on the
    # command line, where any process can read it (test_the_key_cannot_be_given_...).
    og.add_argument("org_sub", nargs="?", default=None, type=_not_an_organisation_key,
                    # PROPOSED wording: "with member: your label"
                    help="with key: create. with member: your label (an email or a name)")
    og.add_argument("--clear", dest="org_clear", action="store_true",
                    help="with member: remove your label")                   # PROPOSED wording
    og.add_argument("--id", dest="org_key_id", metavar="KEY_ID",
                    help="with key create: the id your administrator lists your key under")
    og.add_argument("--plane", dest="org_plane", metavar="URL",
                    # APPROVED wording (FOUNDER 8 Dec 2026): "machines or inventory"
                    help="with sign, machines or inventory: your organisation's plane")
    # APPROVED wording (FOUNDER 8 Dec 2026): the --json/--csv/--anchor help mentioning inventory
    og.add_argument("--json", dest="org_json", action="store_true",
                    help="with machines, inventory or status: print JSON")
    og.add_argument("--csv", dest="org_csv", action="store_true",
                    help="with inventory: print CSV, one row per server and state")
    og.add_argument("--status", dest="org_login_status", action="store_true",
                    # APPROVED wording (FOUNDER 11 Dec 2026)
                    help="with login: show which planes this machine is signed in to, and until when "
                         "(each plane is asked whether the sign-in is still open)")
    og.add_argument("--renew", dest="org_renew", action="store_true",
                    help="with sign: re-sign the current list as the next version even when nothing "
                         "new is approved (lists expire)")
    og.add_argument("--withdraw", dest="org_withdraw", metavar="SERVER", action="append", default=None,
                    # Wording approved 24 Dec 2026 (the founder's "continue", plan D28) (phase 1, item 1b)
                    help="with sign: withdraw the organisation's approval of this server (give it "
                         "once per server). Nothing new is approved in the same run")
    og.add_argument("--anchor", dest="org_anchor", metavar="FILE",
                    # APPROVED wording (FOUNDER 8 Dec 2026)
                    help="with sign or inventory: the organisation's anchor document, to check a "
                         "list another approver signed")
    og.add_argument("--stdin", dest="org_stdin", action="store_true",
                    help="with join: read the organisation key from standard input "
                         "(otherwise it is asked for, hidden)")
    og.add_argument("--member", metavar="LABEL", default="",
                    help="with join: a label for you (an email or a name), for organisations "
                         "that count people; off by default")
    og.add_argument("--print", dest="org_print", action="store_true",
                    help="show the report and send nothing")
    og.add_argument("--check", dest="org_check", action="store_true",
                    help="with managed-files: run the hook command of the file placed on this "
                         "machine once, for a server nobody can have approved, and say whether it "
                         "blocked (no call-log row is written)")
    og.add_argument("--agent", dest="org_agent", choices=["claude-code", "codex"],
                    default="claude-code",
                    help="with managed-files: which agent's file (default claude-code; codex "
                         "prints requirements.toml lines)")
    og.add_argument("--form", dest="org_form",
                    choices=["file", "profile", "profile-keys", "registry", "server"],
                    default=None,
                    # Approved 26 Dec 2026 (the founder's "Yes")
                    help="with managed-files --print: the form to print the Claude Code hook "
                         "settings in. file (the default): a managed settings file. profile: a "
                         "complete macOS device-management profile. profile-keys: the keys to "
                         "add to a profile you already have. registry: the Windows policy key, "
                         "as .reg text. server: the JSON for server-managed settings. mcpgawk "
                         "only prints; an administrator delivers it. Claude Code only")
    og.add_argument("--tool-names", action="store_true",
                    help="include the names of changed tools (off by default)")
    og.add_argument("--hostname", action="store_true",
                    help="include this machine's hostname (off by default)")

    r = sub.add_parser(
        "runs",
        help="what has run on this machine, and how it went",
        description=(
            "Your local run history — scans and verify runs, and (with mcpgawk Platform) enforce "
            "and monitor runs, newest first. Read from ~/.mcpgawk/runs.db, on your machine. "
            "A run that never closed shows as RUNNING, and as INCOMPLETE once its process is gone "
            "— it is never reported as success."
        ),
    )
    r.add_argument("--kind", choices=runlog.KINDS, help="only this kind of run")
    r.add_argument("--limit", type=int, default=20, help="how many to show (default 20)")
    r.add_argument("--json", action="store_true", help="machine-readable output")
    r.add_argument("--prune", action="store_true",
                   help="drop finished runs older than 90 days, then report what is left")

    d = sub.add_parser(
        "demo",
        help="watch the whole story in a throwaway sandbox — scan, approve, a rug-pull, a block",
        description="A self-contained walkthrough: mcpgawk plants a deliberately-bad MCP server "
                    "in a temporary sandbox, measures it, you approve it, the server turns "
                    "hostile, and the guard blocks the tool that appeared afterwards. Nothing "
                    "touches your real fleet, agents, or state. It takes a few seconds.")
    d.add_argument("--sandbox", metavar="DIR",
                   help="use this directory for the sandbox instead of a fresh temp one")
    d.add_argument("--clean", action="store_true",
                   help="delete the sandbox on exit (default: keep it so you can inspect it)")

    # The same server `mcpgawk-mcp` runs, reachable through the one binary so a registry entry or
    # a client config can say `uvx mcpgawk mcp` without a second console script. Routed AFTER
    # argparse on purpose: the server ignores argv and blocks on stdin, so an early intercept
    # (as `verify` has) would turn `mcpgawk mcp --help` — which the doc build runs for every
    # listed command — into a hang.
    sub.add_parser(
        "mcp",
        help="run mcpgawk as an MCP server over stdio (what `mcpgawk-mcp` runs)",
        description="Run mcpgawk as an MCP server over stdio — the same server the `mcpgawk-mcp` "
                    "console script starts. Two tools (scan_mcp_fleet, scan_mcp_server); they can "
                    "launch local servers when asked to, so they are not declared read-only. "
                    "No flags. Example client entry: `uvx mcpgawk mcp`.")

    # DISCOVERY ONLY — these never reach argparse at runtime. `_dispatch` intercepts `verify` and
    # the account commands before the parser is built, because each owns its own flags and the free
    # parser must not try to validate them. That interception also made them INVISIBLE: they were
    # absent from the `{scan,baseline,...}` list `--help` prints, so the beta guide ended up telling
    # testers "`verify` isn't in this build" about a working, free, flagship capability.
    # `add_argument` is deliberately absent: these parsers exist to be LISTED, and a flag written
    # here would be a second, silently-wrong copy of a contract the engine already owns.
    sub.add_parser(
        "verify",
        help="run a server in a sandbox and watch what it actually does",
        description="Run the server and observe it — the behavioural check. FREE. Its flags belong "
                    "to the verify engine, so run `mcpgawk verify` with no arguments to see them.")
    for _name, _help in ACCOUNT_COMMANDS.items():
        sub.add_parser(_name, help=_help)
    for _name, _help in PLATFORM_COMMANDS.items():
        sub.add_parser(_name, help=_help)
    return p


_SKILLS_NOT_CHECKED = (
    "not checked (needs semantic analysis, not attempted): intent vs stated purpose, "
    "financial-capability, third-party-content-exposure, system-service classification"
)


#: How each status reads in the terminal. RUNNING/INCOMPLETE deliberately do NOT look like success:
#: the whole point of the run log is that an unfinished run is visibly unfinished.
_RUN_MARK = {
    runlog.OK: "ok      ",
    runlog.FINDINGS: "findings",
    runlog.ERROR: "ERROR   ",
    runlog.RUNNING: "running…",
    runlog.INCOMPLETE: "INCOMPL.",
}


def _runs(args) -> int:
    """Local run history. Reconciles first, so a crashed run is shown as incomplete rather than
    eternally in progress."""
    runlog.reconcile_stale()
    if args.prune:
        dropped = runlog.prune()
        print(f"pruned {dropped} finished run(s) older than 90 days")

    runs = runlog.list_runs(kind=args.kind, limit=args.limit)

    if args.json:
        print(json.dumps([{
            "run_id": r.run_id, "kind": r.kind, "target": r.target,
            "started_at": r.started_at, "ended_at": r.ended_at,
            "status": r.status, "summary": r.summary,
        } for r in runs], indent=2))
        return 0

    if not runs:
        print("No runs recorded yet. Run `mcpgawk scan` and it will appear here.")
        return 0

    for r in runs:
        when = r.started_at[:19].replace("T", " ")
        target = r.target or "(fleet)"
        print(f"{when}  {_RUN_MARK.get(r.status, r.status):8}  {runlog.display_kind(r):8}  {target}")

    unfinished = [r for r in runs if not r.finished]
    if unfinished:
        print(f"\n{len(unfinished)} run(s) still open. They are not results — a run only counts "
              f"once it closes.")
    return 0


def _skills(args) -> int:
    """Scan agent skills. Local-only by construction: skills.py has no network imports at all —
    the differentiator against agent-scan, whose client uploads raw skill content for analysis."""
    from pathlib import Path

    from .signals import as_dicts
    from .skills import discover_skills

    snaps = discover_skills(explicit_paths=[Path(p) for p in args.paths] or None)
    total_findings = sum(len(s.findings) for s in snaps)

    if args.json:
        print(json.dumps({
            "skills": [{
                "name": s.name, "root": s.root, "hosts": s.hosts,
                "description": s.description,
                "files_scanned": len(s.files), "files_seen": s.files_seen, "capped": s.capped,
                "findings": as_dicts(s.findings),
            } for s in snaps],
            "not_checked": _SKILLS_NOT_CHECKED,
        }, indent=2))
    else:
        if not snaps:
            where = "the given path(s)" if args.paths else "any supported host on this machine"
            print(f"mcpgawk skills: no skills found under {where}.")
        for s in snaps:
            hosts = ", ".join(s.hosts)
            print(f"\n  {s.name}  ({s.root}; loaded by: {hosts})")
            # "scanned" meant "recorded", and a binary file is recorded with a hash and never
            # content-scanned — so a skill shipping a .bin/.pdf payload reported "12 file(s)
            # scanned … clean". Say how many were actually READ.
            read_n = sum(1 for f in s.files if getattr(f, "kind", "") not in ("binary", "oversize"))
            scope = f"    {read_n} file(s) content-scanned of {len(s.files)} recorded"
            if s.capped:
                scope += f" ({s.files_seen} seen — CAPPED, the remainder was not examined)"
            print(scope)
            if s.skipped:
                # The file cap already announced itself and these did not. A payload at depth 11,
                # behind a symlink, or in an unreadable directory left no trace at all.
                print(f"    {len(s.skipped)} path(s) NOT examined — absence of a finding does not "
                      f"cover them:")
                for rel, why in s.skipped[:8]:
                    print(f"      {rel} — {why}")
                if len(s.skipped) > 8:
                    print(f"      …and {len(s.skipped) - 8} more")
            if not s.findings:
                unread = (len(s.files) - read_n) + len(s.skipped)
                print("    clean under the local detectors" if not unread else
                      f"    no findings in what was read — {unread} file(s)/path(s) were not "
                      f"content-scanned, so this is not a clean bill")
            for f in s.findings:
                print(f"    ⚠ [{f.kind}] {f.tool}: {f.evidence}")
        if snaps:
            print(f"\n  {len(snaps)} skill(s), {total_findings} finding(s). "
                  f"All analysis LOCAL — no skill content left this machine.")
            print(f"  {_SKILLS_NOT_CHECKED}.")

    return 1 if (args.fail_on_findings and total_findings) else 0


def _baseline(args) -> int:
    """Print what the operator has agreed to trust — the spine other pillars read.

    Only approved state is exported. A sighting is not a baseline: printing the last thing seen
    would hand verify and monitor the poisoned surface as though it were trusted, which is the
    exact failure ADR-0012 exists to prevent.
    """
    from . import baseline as _baseline_mod

    # Third surface of the same defect: `baseline.export` reads through history.load, so an
    # unreadable store exported as "Nothing approved yet" — indistinguishable from a fresh machine
    # on the command whose entire job is showing what you agreed to trust.
    _, _store_err = _store_or_say_why(getattr(args, "history", None))
    _warn_if_store_unreadable(_store_err)
    # --json returned the empty export with exit 0 BEFORE this check ran, so an unreadable store
    # emitted `{"servers": {}}` and exit 0 — a CI gate parsing that reads "nothing approved" as a
    # FACT when nobody could read the file. "It ran but could not finish" is INCOMPLETE = exit 4
    # (the documented vocabulary: never 0), for the machine surface as much as the human one.
    if _store_err and args.json:
        print(json.dumps({"error": "the approval store is unreadable; what you approved is UNKNOWN",
                          "servers": {}}, indent=2, sort_keys=True))
        return 4
    data = _baseline_mod.export(getattr(args, "history", None))
    servers = data["servers"]

    if args.server:
        key = _baseline_mod.resolve(args.server, getattr(args, "history", None))
        if key is None or key not in servers:
            print(f"mcpgawk: nothing approved for '{args.server}'. "
                  f"Run `mcpgawk scan`, then `mcpgawk approve {args.server}`.", file=sys.stderr)
            return 2
        servers = {key: servers[key]}
        data = {**data, "servers": servers}

    if args.json:
        print(json.dumps(data, indent=2, sort_keys=True))
        return 0

    if not servers:
        if _store_err:
            print("Nothing can be shown — the approval store is unreadable, so what you approved "
                  "is UNKNOWN. See the warning above.")
            return 4       # INCOMPLETE: ran but could not finish. 1 means findings; this is neither.
        print("Nothing approved yet. Run `mcpgawk scan`, then `mcpgawk approve <server>` to set "
              "the baseline that verify and monitor will compare against.")
        return 0

    print(f"Baseline — {len(servers)} server(s). "
          f"verify and monitor compare against exactly this.\n")
    # Read once: a fleet-accepted baseline is dated by the fleet approval, not by itself.
    fleet = history.fleet_baseline(history.load()) or {}
    for key in sorted(servers):
        rec = servers[key]
        alias = f" ({', '.join(rec['aliases'])})" if rec.get("aliases") else ""
        print(f"  {key}{alias}")
        print(f"    pin        {rec.get('pin') or '—'}")
        print(f"    tools      {len(rec.get('tools') or {})}")
        if rec.get("baseline_origin") == "unattended":
            # An approval nobody was present for (slice 1, FOUNDER 2026-10-05 "Block + name it"): never
            # "by <user>", which reads as that person's decision.
            print(f"    approved   {rec.get('approved_at') or '—'} · "
                  f"{rec.get('unattended_reason') or 'approved without a person present'}")
        elif rec.get("approved_at"):
            print(f"    approved   {rec['approved_at']}"
                  f"{' by ' + rec['approved_by'] if rec.get('approved_by') else ''}")
        elif rec.get("baseline_origin") == "fleet":
            # First seen, then accepted by `approve --fleet`: a person's approval, of the fleet.
            print(f"    approved   with your fleet {fleet.get('approved_at') or '—'}"
                  f"{' by ' + str(fleet['approved_by']) if fleet.get('approved_by') else ''}"
                  f" · first seen {rec.get('measured_at') or '—'}")
        elif rec.get("baseline_origin") == "first-sighting":
            # Trust on first use: nobody approved it, so say that, and when it was first seen.
            print(f"    approved   not yet by you · trusted on first scan "
                  f"{rec.get('measured_at') or '—'}")
        else:
            # Before 2026-09-03 the sighting's time was printed under "approved": a borrowed date.
            print(f"    approved   time and actor not recorded · baseline measured "
                  f"{rec.get('measured_at') or '—'}")
        # WHAT that approval accepted and WHY (absent on approvals older than the field).
        change = history.change_words(rec.get("approved_change"))
        if change:
            print(f"    change     {change}")
        if rec.get("approved_reason"):
            print(f"    reason     {rec['approved_reason']}")
    return 0


def _parse_since(text: str, now: datetime | None = None) -> datetime | None:
    """`30d`, `7d`, `2026-08-01`, or a full ISO timestamp → an aware UTC datetime. None = unparseable."""
    now = now or datetime.now(timezone.utc)
    t = (text or "").strip()
    if t.endswith("d") and t[:-1].isdigit():
        from datetime import timedelta
        return now - timedelta(days=int(t[:-1]))
    try:
        dt = datetime.fromisoformat(t.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _record_time(rec: dict) -> datetime | None:
    try:
        dt = datetime.fromisoformat(str(rec.get("measured_at") or "").replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _changes(args) -> int:
    """What each server's surface did over time, read back from the local history.

    Measured on the founder's real store 2026-09-12: five third-party servers changed nineteen
    times in six weeks and no surface could show it afterwards — every change had been approved,
    `decide` shows only unapproved change, and `baseline` only the current state. The history was
    write-only once you said yes. This reads it.

    Consecutive snapshots are compared with `drift.compare`, the scan's own rule, never by pin: the
    pin covers tools only, and a resource or prompt that appears with no tool change is exactly the
    class the dadan false alarm came from. `comparable_kinds` inside `compare` keeps a partial
    snapshot from accusing the server of removing what it was never asked for.
    """
    path = getattr(args, "history", None)
    store, store_err = _store_or_say_why(path)
    _warn_if_store_unreadable(store_err)
    if store_err:
        if args.json:
            print(json.dumps({"error": "the history store is unreadable; what changed is UNKNOWN",
                              "changes": []}, indent=2, sort_keys=True))
        return 4

    since = _parse_since(args.since)
    if since is None:
        print(f"mcpgawk: cannot read --since {args.since!r}. Use 30d, 7d, a date, or a timestamp.",
              file=sys.stderr)
        return 2

    servers = store.get("servers") or {}
    if args.server:
        key = history.resolve(store, args.server)
        if key is None or key not in servers:
            print(f"mcpgawk: no history for '{args.server}'. Run `mcpgawk scan` first.",
                  file=sys.stderr)
            return 2
        keys = [key]
    else:
        keys = sorted(servers)

    def _speaks_for_kinds(rec: dict) -> bool:
        # One reader of `enumerated` (`drift.kinds_spoken_for`); this is only the policy on None.
        # A record without a usable stamp may be a `tools/list`-only sighting, and diffing its
        # prompts/resources against a full probe's is how dadan read as gaining and losing one
        # resource eleven times on 2026-09-09.
        return drift.kinds_spoken_for(rec) is not None

    found: list[dict] = []
    snapshots: dict[str, int] = {}
    tools_only = 0
    for key in keys:
        recs = [r for r in (servers[key].get("history") or []) if isinstance(r, dict)]
        recs.sort(key=lambda r: str(r.get("measured_at") or ""))
        snapshots[key] = len(recs)
        # The last record BEFORE the window is the base for the first change inside it; without
        # it the first in-window change is invisible.
        prev: dict | None = None
        for rec in recs:
            at = _record_time(rec)
            if at is not None and at < since:
                prev = rec
                continue
            if prev is not None:
                a, b = prev, rec
                if not (_speaks_for_kinds(a) and _speaks_for_kinds(b)):
                    # Restrict BOTH sides to tools through `comparable_kinds`' own rule, in
                    # memory — the store is never rewritten by a read.
                    a, b = {**a, "enumerated": ["tool"]}, {**b, "enumerated": ["tool"]}
                    tools_only += 1
                r = drift.compare(a, b)
                if r is not None and r.surface_changed():
                    found.append({"key": key, "name": history.display_name(store, key),
                                  "prev": prev, "curr": rec, "report": r})
            prev = rec

    if args.json:
        out = {"since": since.isoformat(), "snapshots": snapshots, "tools_only_comparisons": tools_only,
               "changes": [
            {"server": f["key"], "name": f["name"], "at": f["curr"].get("measured_at"),
             "prev_at": f["prev"].get("measured_at"),
             "added": f["report"].added, "removed": f["report"].removed,
             "changed": f["report"].changed, "schema_changed": f["report"].schema_changed,
             "annotation_changed": f["report"].annotation_changed,
             "token_delta": f["report"].token_delta,
             "transport_changed": f["report"].transport_changed,
             "protocol_changed": f["report"].protocol_changed,
             "login_changed": bool(f["report"].login_changed)}
            for f in found]}
        print(json.dumps(out, indent=2, sort_keys=True))
        return 0

    label = since.date().isoformat()
    footer = ("" if not tools_only else
              f"\n  {tools_only} comparison{'s' if tools_only != 1 else ''} covered tools only: one "
              f"snapshot did not record which kinds it enumerated (written by wrap before 0.1.41 "
              f"or a scan before 0.1.40), so prompts and resources were not compared there.")
    if not found:
        n = sum(snapshots.values())
        if not keys or n == 0:
            # A fresh install. "No change recorded for 0 servers (0 snapshots)" is true and reads
            # as nonsense; say what is actually missing and the one command that starts it.
            print("No history yet. Run `mcpgawk scan` — every scan records a snapshot, and this "
                  "screen compares them. Changes appear once a server's tools move between two "
                  "snapshots.")
            return 0
        which = history.display_name(store, keys[0]) if len(keys) == 1 else f"{len(keys)} servers"
        print(f"No change recorded for {which} since {label} ({n} snapshot{'s' if n != 1 else ''})."
              + footer)
        return 0

    print(f"{len(found)} change{'s' if len(found) != 1 else ''} since {label}"
          f" across {len({f['key'] for f in found})} server"
          f"{'s' if len({f['key'] for f in found}) != 1 else ''}:")
    changes_cover = _lazy_cover()           # for drift.render's "calls are blocked" line
    for f in found:
        when = str(f["curr"].get("measured_at") or "?")[:16].replace("T", " ")
        before = str(f["prev"].get("measured_at") or "?")[:16].replace("T", " ")
        # The blank line is printed HERE, not carried in `head`: render passes every line through
        # the one-line sanitiser, which shows a newline as `?` (0.1.90 walk, 2026-11-16).
        head = f"    ⟳ {when}  {f['name']} changed  (previous snapshot {before}):"
        # Each tools-only block already carries its own "(prompts/resources were not
        # fingerprinted in the earlier snapshot)" line from `render`; the footer is for the
        # no-change path, where there is no block to carry it.
        print()
        print(drift.render(f["name"], f["report"], head=head, cover=changes_cover()))
    return 0


def _store_or_say_why(path: str | None = None) -> "tuple[dict, str | None]":
    """Read the trust store, and hand back WHY it came back empty.

    `history.load()` throws away the reason `load_checked()` was built to return, and every CLI
    surface used it. Proven 2026-08-18 with a truncated history.json — the file holding every
    approval — where `mcpgawk approve --list` answered "Nothing to approve — every tracked server
    matches its approved baseline." An unreadable store rendered as a clean bill of health on the
    command a user runs to ask exactly that question.

    panel.py and status.py were fixed for this; the CLI was not. Degrading rather than raising is
    still right — a security tool that refuses to start because its own store is damaged does more
    harm than the drift it was watching — but the reason has to travel with the result.
    """
    store, err = history.load_checked(path or history.default_path())
    return store, err


def _warn_if_store_unreadable(err: "str | None") -> None:
    if err:
        print(f"mcpgawk: WARNING — the approval store could not be read ({err}).\n"
              f"         What follows is NOT a clean result; it is no result. Nothing below can "
              f"be trusted as 'unchanged' until this file is readable again:\n"
              f"         {history.default_path()}", file=sys.stderr)


def _approve_on_a_managed_laptop(args) -> int:
    """NON-NEGOTIABLE #7: a developer cannot approve for the organisation. Nothing local moves (the
    writers refuse too, history.ORG_MANAGED); what is held is already asked for in the report, so this
    sends one now and says what is true about who has been told."""
    print(f"mcpgawk approve: {history.ORG_MANAGED}")
    from . import org, org_send
    joined = org.joined()
    if not joined or not joined.get("machine_token"):
        print("  This laptop is not reporting to its organisation, so your security team has not "
              "been told. Ask them to approve what it blocks.")
        return 1
    out = org_send.send(force=True)
    if out["result"] == "sent":
        print("  What this laptop blocks is listed for your security team; mcpgawk sent a report now.")
    else:
        print("  What this laptop blocks is listed for your security team in its next report.")
    return 1


def _approve(args) -> int:
    """`mcpgawk approve` — move the trusted baseline forward, deliberately."""
    # THE HUMAN GATE. Approval is the moment trust moves, and a blocked call is precisely when an
    # agent would be asked to approve its way past one. See baseline.approval_blocked_reason.
    from .baseline import approval_blocked_reason
    blocked = approval_blocked_reason()
    if blocked and (getattr(args, "fleet", False) or getattr(args, "stronger", False)
                    or not (args.list or (not args.server and not args.all))):
        print(f"mcpgawk: refusing to approve — {blocked}", file=sys.stderr)
        return 4
    if history.org_managed() and not args.list:
        return _approve_on_a_managed_laptop(args)
    if getattr(args, "fleet", False):
        return _approve_fleet()
    if getattr(args, "stronger", False):
        return _approve_stronger(args)
    if getattr(args, "name_only", False):
        return _approve_name_only(args.server)
    path = history.default_path()
    store, _store_err = _store_or_say_why(path)
    _warn_if_store_unreadable(_store_err)
    if args.server:
        args.server = _typed_server(store, args.server)
    waiting = history.pending(store)
    # LOCKED (approval_lock): a baseline no valid signature vouches for waits for the person too —
    # an approval from before the lock, a first sighting, or a record written into the store by
    # hand. Measured 2026-11-05 (run 3): unlocked, a hand-edited store read "every server matches".
    unsigned = [k for k in history.needs_signature(store) if k not in waiting]

    if args.list or (not args.server and not args.all):
        from . import approval_lock
        # A locked machine in an account with no approval key: nothing here can be approved, so
        # no line below tells the person to approve (approval_lock.no_key_here, one check).
        no_key = approval_lock.no_key_here(path)
        # WHAT THE HOOK ACCEPTS, not what is on file (founder's re-lock, 5 Dec 2026: a name allowed
        # under the old key was listed here as allowed while the hook blocked it).
        by_name, not_in_force = history.name_only_in_force(store)
        if by_name:
            print(f"{len(by_name)} server(s) allowed by name only — mcpgawk has never seen their "
                  f"tools, so none of their calls are checked:\n")
            for name in sorted(by_name):
                print(f"    {name}  (allowed {by_name[name].get('approved_at') or 'at an unrecorded time'})")
            print()
        if not_in_force:
            _rw = _unsigned_words()
            print(f"{len(not_in_force)} server(s) listed as allowed by name only are NOT in force "
                  f"on this locked machine: the record of each has no signature this lock's key "
                  f"verifies, as happens when it was allowed before this lock (with a different "
                  f"key, or with none). {_rw[0].upper()}{_rw[1:]}:\n")
            for name in sorted(not_in_force):
                print(f"    {name}")
            # The command is named to the PERSON only: never when an agent runs this (the rule the
            # name-only hint below keeps), and never where it could only refuse.
            if no_key:
                print(f"\n{approval_lock.NO_KEY_WORDS[0].upper()}{approval_lock.NO_KEY_WORDS[1:]}.")
            elif approval_blocked_reason() is None:
                print("\nTo allow one again, allow it the same way you allowed it:")
                for name in sorted(not_in_force):
                    print(f"    mcpgawk approve {shlex.quote(name)} --name-only")
            else:
                print("\nTo allow one again, allow it the same way you allowed it, in your own "
                      "terminal.")
            print()
        if unsigned and no_key:
            print(f"{len(unsigned)} server(s) hold a baseline this machine cannot verify — no valid "
                  f"approval signature. {approval_lock.NO_KEY_WORDS[0].upper()}"
                  f"{approval_lock.NO_KEY_WORDS[1:]}:\n")
            for key in unsigned:
                print(f"    {history.display_name(store, key)}  ({key})")
            print()
        elif unsigned:
            print(f"{len(unsigned)} server(s) hold a baseline this machine cannot verify — no valid "
                  f"approval signature. Approve each with your passphrase once you have reviewed "
                  f"it:\n")
            for key in unsigned:
                print(f"    mcpgawk approve {shlex.quote(key)}")
            print()
        appeared = history.held(store)
        if appeared:
            print(f"{len(appeared)} server(s) appeared after your fleet approval and have no "
                  f"baseline:\n")
            for key in appeared:
                print(f"    {history.display_name(store, key)}  ({key})")
            if no_key:
                print(f"\n{approval_lock.NO_KEY_WORDS[0].upper()}{approval_lock.NO_KEY_WORDS[1:]}.")
            else:
                print("\nReview it first — `mcpgawk scan` names it. Then accept it:")
                for key in appeared:
                    print(f"    mcpgawk approve {shlex.quote(key)}")
            print()
        if not waiting and (appeared or unsigned or not_in_force):
            return 0   # bare `approve` lists, as `--list` does: listing is not a failure
        if not waiting:
            if _store_err:
                print("Nothing to compare — the approval store is unreadable, so whether anything "
                      "changed is UNKNOWN. See the warning above.")
                return 4   # INCOMPLETE: ran but could not finish. 1 means findings; this is neither.
            print("Nothing to approve — every tracked server matches its baseline.")
            return 0
        print(f"{len(waiting)} server(s) changed since their baseline:\n")
        for key in waiting:
            entry = store["servers"][key]
            names = ", ".join(entry.get("aliases", [])) or key
            print(f"    {names}  ({key})")
        if no_key:                                  # no command that could only refuse
            print(f"\n{approval_lock.NO_KEY_WORDS[0].upper()}{approval_lock.NO_KEY_WORDS[1:]}.")
            return 0
        print("\nReview the change first — `mcpgawk scan` shows what moved. Then accept it:")
        # The exact command per server. The key always resolves; the name the user sees may be a
        # whole command line with spaces, or shared by two servers (new-developer walk, 2026-09-26).
        for key in waiting:
            print(f"    mcpgawk approve {shlex.quote(key)}")
        if len(waiting) > 1:
            print("    or all of them: mcpgawk approve --all")
        return 0   # same exit as `--list` (0.1.90 walk, 2026-11-16)

    targets = (waiting + unsigned) if args.all else [k for k in [history.resolve(store, args.server)]
                                                     if k]
    if not targets:
        # Ambiguity gets its own message. "No tracked server matches" would be a lie when the
        # problem is that SEVERAL do, and approving the wrong one moves a baseline the operator
        # never looked at.
        candidates = history.resolve_all(store, args.server)
        if len(candidates) > 1:
            print(f"{args.server!r} matches {len(candidates)} tracked servers — refusing to guess "
                  f"which baseline to move. Approve one by its own key:", file=sys.stderr)
            for key in candidates:
                print(f"    mcpgawk approve {key}", file=sys.stderr)
            return 2
        print(f"No tracked server matches {args.server!r}. "
              f"Try `mcpgawk approve --list`.", file=sys.stderr)
        # A server the agent was handed in a file mcpgawk does not look in (`claude --mcp-config
        # FILE`) is blocked by the guard and invisible to a plain scan (measured 5 Dec 2026). The
        # way in is the file, and it comes before "by name only", which checks no tools at all.
        print(f"If {args.server!r} is defined in a config file you pass to your agent (for "
              f"example `claude --mcp-config FILE`), mcpgawk has not read that file. Run "
              f"`mcpgawk scan FILE`, review what it shows, then approve again.", file=sys.stderr)
        # Personal machines too, since W1 class G (history.approve_name_only). Never to an agent
        # (review 2026-11-23): no agent-readable text names an approval command.
        if approval_blocked_reason() is None:
            print(f"If your agent calls {args.server!r} but mcpgawk has never seen it (a server "
                  f"built into the agent, or a claude.ai connector), you can allow it by name only "
                  f"— its tools will not be checked: mcpgawk approve {shlex.quote(args.server)} "
                  f"--name-only", file=sys.stderr)
        return 2

    # SAY WHAT IS ABOUT TO BE APPROVED, before the passphrase is asked for and before anything
    # moves (rehearsal, 5 Dec 2026: a person signed a planted description believing it was the
    # restored original, because approve adopts the last sighting and named nothing).
    shown = {key: history.last(store, key) for key in targets}
    said = (_approval_summary(store, targets) if args.all
            else _approval_preview(store, targets[0]))
    for line in said:
        print(line)
    sys.stdout.flush()                              # on screen before the terminal prompt
    _on_the_prompt_terminal(said)
    signer, refused = _approval_signer(path)
    if refused is not None:
        return refused
    for key in targets:
        before = (store["servers"].get(key) or {}).get("approved")
        # WHAT WAS SHOWN IS WHAT IS SIGNED: a sighting recorded while the preview or the passphrase
        # prompt was on screen is not adopted (history.approve, `expect_pin`).
        pin = history.review_pin(shown[key]) if shown[key] is not None else None
        if shown[key] is None:
            # Nothing was shown for it, so nothing is adopted: a first sighting that landed while
            # the passphrase was typed would otherwise be approved unseen (audit, 6 Dec 2026).
            print(f"Nothing recorded for {key} yet — scan it first.", file=sys.stderr)
            return 2
        rec = history.approve(key, path=path, reason=getattr(args, "reason", None), signer=signer,
                              expect_pin=pin or None)
        if rec is None and pin:
            print(f"Nothing approved for {key}: mcpgawk saw this server again while the approval "
                  f"was on screen, and what it offers is no longer what was shown above. Run the "
                  f"same command again to see what it offers now.", file=sys.stderr)
            return 2
        if rec is None:
            print(f"Nothing recorded for {key} yet — scan it first.", file=sys.stderr)
            return 2
        # The server's NAME, as every other surface shows it (W13, 14 Dec 2026): the raw aliases
        # carried the launch command line, home folder path and all.
        names = history.display_name(store, key)
        for line in _approved_lines(names, before, rec):
            print(line)
    return 0


def _unseen_split(store: dict, unseen: list[str]) -> "tuple[list[str], list[str]] | None":
    """(did not answer, no settings reach it) for approvals with no full-length record, or None
    when the agent settings cannot be read (the caller then says the older, general sentence).

    A record that names a URL is reached when that URL is in the settings now, as a server's url
    or in its launch line (mcp-remote, wrap): zoho-mail-hello now points at a different URL, so
    the record of the old URL is reached by nothing, though the name is still listed. A record
    with no URL is reached when one of its settings names is listed. A second record answering to
    the same name proves nothing (MEASURED 14 Dec 2026: kite answered as Kite MCP Server in one
    scan and as its own stdio record in the next), so it never makes a listed server "gone".
    Reached and still without a full-length record means the last scan got no answer from it."""
    try:
        from .discover import discover_servers
        found = discover_servers()
        entries = found[0] if isinstance(found, tuple) else found
    except Exception:                              # noqa: BLE001 - fall back, never guess
        return None
    listed_names: set[str] = set()
    listed_urls: set[str] = set()
    for disp, e in (entries or {}).items():
        listed_names.add(str(disp))
        e = e if isinstance(e, dict) else {}
        for part in [e.get("url")] + list(e.get("args") or []):
            if isinstance(part, str) and "://" in part:
                listed_urls.add(part)
    servers = store.get("servers") or {}
    silent, gone = [], []
    for key in unseen:
        aliases = [str(a) for a in ((servers.get(key) or {}).get("aliases") or [])]
        urls = {a for a in aliases if "://" in a}
        reached = bool(urls & listed_urls) if urls else bool(set(aliases) & listed_names)
        (silent if reached else gone).append(key)
    return silent, gone


def _approve_stronger(args) -> int:
    """`mcpgawk approve --stronger` (FOUNDER, 12 Dec 2026): approve again, exactly as last seen,
    every server that has NOT changed since an approval made on the older check. The same
    gate, the same preview and the same passphrase as `approve`; a changed server is left for
    `approve SERVER`. Its sentences were approved by the founder on 14 Dec 2026."""
    path = history.default_path()
    store, _store_err = _store_or_say_why(path)
    _warn_if_store_unreadable(_store_err)
    targets = history.strengthenable(store)
    left = [k for k in history.weak_baselines(store) if k not in targets]

    def name(key: str) -> str:
        return _cut(drift._one_line(history.display_name(store, key)), 80)
    if not targets and not left:
        print("Nothing to move: every approved server is already on the stronger check.")
        return 0
    if left:
        from . import surface_judge
        unseen = [k for k in left if surface_judge.strong_of(history.last(store, k) or {}) is None]
        changed = [k for k in left if k not in unseen]
        if changed:
            print(f"Not moved ({len(changed)}), because mcpgawk cannot confirm they are unchanged: "
                  f"{', '.join(name(k) for k in changed)}. Approve each one on its own: "
                  f"`mcpgawk approve SERVER` (it shows what changed first).")
        split = _unseen_split(store, unseen) if unseen else None
        if split is None and unseen:
            print(f"Not moved ({len(unseen)}), because this version of mcpgawk has not scanned them "
                  f"yet: {', '.join(name(k) for k in unseen)}. Run `mcpgawk scan`, then "
                  f"`mcpgawk approve --stronger` again.")
        elif split is not None:
            silent, gone = split
            # FOUNDER 14 Dec 2026 ("yes"): the founder had just scanned, and the one sentence
            # above told him to scan again for servers a scan cannot reach. Two cases, two answers.
            if silent:
                print(f"Not moved ({len(silent)}), because they did not answer the last scan: "
                      f"{', '.join(name(k) for k in silent)}. When they are reachable, run "
                      f"`mcpgawk scan`, then `mcpgawk approve --stronger` again.")
            if gone:
                print(f"Nothing to do for {len(gone)} that no agent's settings reach any more: "
                      f"{', '.join(name(k) for k in gone)}. If you add one back, run "
                      f"`mcpgawk scan`, then `mcpgawk approve --stronger`.")
    if not targets:
        return 0
    shown = {key: history.last(store, key) for key in targets}
    # Third review, 13 Dec 2026 (DECIDED): a server that is not PROVABLY unchanged (its approval's
    # pin is from an older rule, or none: held as S4) is never moved on a summary, and never said
    # to be unchanged. Each is shown tool by tool, with what its approval kept beside what it
    # serves now, and moved only on the person's own "y" at a terminal. The provably unchanged
    # (S1) ones stay one group. Every sentence here is PROPOSED, awaiting approval.
    held = [k for k in history.held_strengthenable(store) if k in targets]
    group = [k for k in targets if k not in held]
    said: list[str] = []
    if group:
        said += [f"Moving {len(group)} unchanged server(s) to the stronger check. Each is approved "
                 f"again exactly as mcpgawk last saw it:"] + _approval_summary(store, group)
    interactive = history._stdin_is_tty()
    if held:
        said += ["", f"Cannot be shown unchanged ({len(held)}): mcpgawk cannot tell "
                     f"{'this server' if len(held) == 1 else 'these servers'} from one rewritten "
                     f"to look unchanged, so each is approved only if you read it below and "
                     f"answer y."]
        unshown = []
        for key in held:
            lines, ok = _held_tool_lines(store, key, name(key))
            said += lines
            if not ok:
                unshown.append(key)
        held = [k for k in held if k not in unshown]
        if not interactive and held:
            said.append(f"Not moved ({len(held)}): {', '.join(name(k) for k in held)}. Each needs "
                        f"your y at a terminal: run `mcpgawk approve --stronger` in your own "
                        f"terminal.")
    for line in said:
        print(line)
    sys.stdout.flush()
    _on_the_prompt_terminal(said)
    if not group and (not interactive or not held):
        return 2
    signer, refused = _approval_signer(path)
    if refused is not None:
        return refused
    moved, wanted = 0, list(group)
    for key in held if interactive else []:
        print(f"Approve {name(key)} as shown above? [y/N] ", end="", file=sys.stderr, flush=True)
        try:
            answer = input().strip().lower()
        except EOFError:
            answer = ""
        if answer in ("y", "yes"):
            wanted.append(key)
        else:
            print(f"Not moved: {name(key)}.", file=sys.stderr)
    for key in wanted:
        pin = history.review_pin(shown[key])
        rec = history.approve(key, path=path, reason=getattr(args, "reason", None), signer=signer,
                              expect_pin=pin or None)
        if rec is None:
            print(f"Not moved: {name(key)}. A newer scan of it arrived while this was on screen, so "
                  f"what you saw may be out of date. Run `mcpgawk approve --stronger` again.",
                  file=sys.stderr)
            continue
        moved += 1
    print(f"✓ {moved} server(s) moved to the stronger check.")
    return 0 if moved == len(targets) else 2


#: Characters of the shared text shown before a difference, so the reader sees where it sits.
DIFF_CONTEXT = 40


def _kept_whole(text: object) -> bool:
    """Whether a text the store kept is the whole description: not cut at drift.MAX_TEXT (or at
    600, the cut before 12 Sep 2026) and with nothing masked. Only then do two equal kept texts
    mean two equal descriptions."""
    from .redact import PLACEHOLDER
    return (isinstance(text, str) and len(text) < drift.MAX_TEXT and len(text) != 600
            and PLACEHOLDER not in text)


def _difference(was: str, now: str) -> tuple[int, str, str]:
    """`(index of the first differing character, approved part, new part)`: each part runs from
    DIFF_CONTEXT characters before the first difference to the end of the difference (the shared
    tail is left out), and is NEVER cut: the difference is what the person is about to sign.
    Printable characters only (`drift._one_line`, one character for one, so the index holds)."""
    a, b = drift._one_line(was), drift._one_line(now)
    n = min(len(a), len(b))
    p = 0
    while p < n and a[p] == b[p]:
        p += 1
    tail = 0
    while tail < n - p and a[len(a) - 1 - tail] == b[len(b) - 1 - tail]:
        tail += 1
    start = max(0, p - DIFF_CONTEXT)
    lead, end = ("…" if start else ""), ("…" if tail else "")
    # LOOKALIKES (final review, round 3): inside the differing span every non-ASCII character is
    # written as its code point, so a Cyrillic "а" never reads as the Latin "a" it imitates.
    da, db = _code_points(a[p:len(a) - tail]), _code_points(b[p:len(b) - tail])
    return (p, lead + a[start:p] + da + end, lead + b[start:p] + db + end)


#: PROPOSED (final review, round 3, 13 Dec 2026): said once, above the first difference that has one.
CODE_POINT_NOTE = ("    (characters outside plain ASCII are written as U+XXXX codes, so a lookalike "
                   "letter cannot pass for the real one)")


def _code_points(text: str) -> str:
    """`text` with every non-ASCII character written as U+XXXX (ASCII kept as it is)."""
    return "".join(c if ord(c) < 128 else f"U+{ord(c):04X}" for c in text)


def _tool_difference_lines(tool: str, was: object, now: object, differs: "bool | None",
                           noted: "list[bool] | None" = None) -> tuple[list[str], bool]:
    """One tool's lines for a preview, and whether its difference could be shown. `differs`: what
    the hashes prove (True, False) or None when they cannot tell (an approval with no full-length
    record and equal short hashes). PROPOSED wording (third review, round 2, 13 Dec 2026)."""
    name = _cut(drift._one_line(tool), 80)
    if differs is False:
        return [], True
    if isinstance(was, str) and isinstance(now, str) and was != now:
        p, a, b = _difference(was, now)
        drift_a, drift_b = drift._one_line(was), drift._one_line(now)
        coded = any(ord(c) >= 128 for c in drift_a[p:] + drift_b[p:])
        note = []
        if coded and noted is not None and not noted[0]:
            noted[0] = True
            note = [CODE_POINT_NOTE]
        return note + [f"    tool {name}: differs from character {p + 1}",
                f"      approved: {a}",
                f"      now:      {b}"], True
    if differs is None and was == now and _kept_whole(was):
        return [], True                             # the whole text, unchanged
    return [f"    tool {name}: it differs, or may differ, after the first {drift.MAX_TEXT} "
            f"characters (the part of a description mcpgawk keeps, with secrets masked), so "
            f"mcpgawk cannot show the difference here."], False


def _held_tool_lines(store: dict, key: str, shown_name: str) -> tuple[list[str], bool]:
    """Each tool of a held server as `--stronger` would approve it, and whether every difference
    could be shown. Where the approval kept a text that differs, the difference is printed from
    its first character to its end, never cut (third review, round 2): a rewrite placed after the
    line width read as two identical lines. A difference the store cannot show (cut at
    drift.MAX_TEXT, or masked) is said, and the server is not offered here. PROPOSED wording."""
    from . import surface_judge
    latest = history.last(store, key) or {}
    before = (store.get("servers", {}).get(key) or {}).get("approved") or {}
    now_t = latest.get("texts") if isinstance(latest.get("texts"), dict) else {}
    was_t = before.get("texts") if isinstance(before.get("texts"), dict) else {}
    items = latest.get("items") if isinstance(latest.get("items"), dict) else {}
    was_items = before.get("items") if isinstance(before.get("items"), dict) else {}
    strong = surface_judge.valid_strong(before)
    was2 = strong["items2"] if strong is not None else {}
    now2 = latest.get("items2") if isinstance(latest.get("items2"), dict) else {}
    keys = sorted(k for k in items if str(k).startswith("tool."))
    out = [f"  {shown_name}: {len(keys)} tool(s), as mcpgawk last saw them:"]
    unchanged: list[str] = []
    showable = True
    noted = [False]
    # INPUT SCHEMAS AND BEHAVIOUR HINTS (second review, 13 Dec 2026, M1): the descriptions alone
    # were compared, so a flipped `destructiveHint` or a widened schema was approved as "the same
    # description text" and became the signed baseline. They are compared with what the approval
    # kept; an approval that kept neither cannot say, and the server is not offered here.
    was_s, now_s = before.get("schemas"), latest.get("schemas")
    was_a, now_a = before.get("annotations"), latest.get("annotations")
    was_p = before.get("props") if isinstance(before.get("props"), dict) else {}
    now_p = latest.get("props") if isinstance(latest.get("props"), dict) else {}
    if not (isinstance(was_s, dict) and isinstance(now_s, dict)
            and isinstance(was_a, dict) and isinstance(now_a, dict)):
        # Wording pass W84 (13 Dec 2026): say WHICH record kept none. PROPOSED: the last-scan and
        # the both-kept-none sentences.
        approval_kept = isinstance(was_s, dict) and isinstance(was_a, dict)
        scan_kept = isinstance(now_s, dict) and isinstance(now_a, dict)
        out.append("    mcpgawk cannot compare this server's input schemas or behaviour hints "
                   "with the "
                   + ("approval, because the last scan kept no record of them." if approval_kept
                      else "approval, because neither the approval nor the last scan kept a record "
                           "of them." if not scan_kept
                      else "approval, because the approval kept no record of them."))
        showable = False
        was_s = now_s = was_a = now_a = {}
    for k in keys:
        name = _cut(drift._one_line(k[len("tool."):]), 80)
        other: list[str] = []
        if k in was_items and was_s.get(k) != now_s.get(k):
            gone = sorted(set(was_p.get(k) or []) - set(now_p.get(k) or []))
            new = sorted(set(now_p.get(k) or []) - set(was_p.get(k) or []))
            said = "; ".join(x for x in (f"new parameters: {', '.join(new)}" if new else "",
                                         f"parameters removed: {', '.join(gone)}" if gone else "") if x)
            other.append(f"    tool {name}: its input schema differs from the approval"
                         + (f" ({drift._one_line(said)})" if said else ""))
        if k in was_items and (was_a.get(k) or {}) != (now_a.get(k) or {}):
            other.append(f"    tool {name}: its behaviour hints differ from the approval "
                         f"(approved: {drift._one_line(json.dumps(was_a.get(k) or {}, sort_keys=True))}; "
                         f"now: {drift._one_line(json.dumps(now_a.get(k) or {}, sort_keys=True))})")
        out += other
        if k not in was_items:
            differs: "bool | None" = True
        elif was2.get(k) and now2.get(k):
            differs = was2[k] != now2[k]
        elif was_items.get(k) != items.get(k):
            differs = True
        else:
            differs = None
        lines, ok = _tool_difference_lines(k[len("tool."):], was_t.get(k), now_t.get(k), differs,
                                           noted)
        showable = showable and ok
        if lines:
            out += lines
        elif not other:
            unchanged.append(k[len("tool."):])
    if unchanged:
        out.append("    the same description text as the approval kept:")
        out += _safe_lines(unchanged, indent="      ", cap=APPROVAL_PREVIEW_LINES)
    if not showable:
        out.append(f"  {shown_name} is not offered here, because mcpgawk cannot show everything "
                   f"that differs. Read its full current text with "
                   f"`mcpgawk scan --detail`, then approve it with `mcpgawk approve {shown_name}`.")
    return out, showable


#: PROPOSED (5 Dec 2026, not yet a founder decision): a sighting older than this many seconds is
#: said to be possibly out of date before it is approved. A warning, never a refusal.
APPROVAL_SIGHTING_STALE_AFTER = 600
#: How many names a first approval lists before "and N more".
APPROVAL_NAMES_SHOWN = 12
#: The cap on any block of server-supplied lines `approve` prints: how many, and how long each.
APPROVAL_LINES_SHOWN = 20
APPROVAL_LINE_WIDTH = 300
#: The preview's own, larger line cap: the differences are what the person is about to sign, and a
#: server that changes many tools at once must not push the one that matters past the cut.
APPROVAL_PREVIEW_LINES = 60


def _cut(text: str, width: int = APPROVAL_LINE_WIDTH) -> str:
    """`text` within `width`, ending in the scan's own mark ("…", drift._excerpt) when shortened:
    a line cut without a mark reads as the whole of what the server said."""
    return text if len(text) <= width else text[:width - 1] + "…"


def _on_the_prompt_terminal(lines: list[str]) -> None:
    """Write `lines` where the passphrase prompt goes (approval_lock._open_tty), when this machine
    is locked and stdout is not that terminal. With stdout piped or redirected the preview went
    into the pipe and the person typing the passphrase saw only the prompt. Stdout still gets
    every line. No terminal: nothing is written, and the signer refuses in its own words."""
    if not lines or not approval_lock_trusted():
        return
    try:
        if sys.stdout.isatty():
            return
    except (AttributeError, ValueError):
        pass
    from . import approval_lock
    try:
        tty = approval_lock._open_tty()
    except OSError:
        return
    with tty:
        tty.write("\n".join(lines) + "\n")
        tty.flush()


def _safe_lines(words: list[str], indent: str = "    ",
                cap: int = APPROVAL_LINES_SHOWN,
                more: str = "`mcpgawk scan` shows them all") -> list[str]:
    """Server-supplied lines as `approve` prints them: printable characters only (the scan's own
    rule, `drift._one_line`), each cut to a width, and a capped count with the rest counted. A
    server chooses its names, descriptions and URIs; none of it may steer or flood the terminal."""
    out = [indent + _cut(drift._one_line(w)) for w in words[:cap]]
    if len(words) > cap:
        out.append(f"{indent}and {len(words) - cap} more ({more})")
    return out


def _approval_report(store: dict, key: str) -> "tuple[dict | None, dict | None, Any]":
    """(baseline, the sighting `approve` would adopt, their comparison by the scan's rule)."""
    latest = history.last(store, key)
    before = (store.get("servers", {}).get(key) or {}).get("approved")
    before = before if isinstance(before, dict) else None
    report = None
    if before is not None and latest is not None:
        report = drift.compare(before, latest)
        if report is not None:
            report.baseline_origin = history.baseline_origin(store, key)
    return before, latest, report


def _tool_names(rec: dict) -> list[str]:
    items = rec.get("items")
    if isinstance(items, dict) and items:
        return sorted(str(k)[len("tool."):] for k in items if str(k).startswith("tool."))
    tools = rec.get("tools")
    return sorted(str(k) for k in tools) if isinstance(tools, dict) else []


def _named(what: str, names: list[str]) -> list[str]:
    """"3 tools: a, b, c", capped at APPROVAL_NAMES_SHOWN names with the rest counted."""
    if not names:
        return []
    more = len(names) - APPROVAL_NAMES_SHOWN
    listed = ", ".join(names[:APPROVAL_NAMES_SHOWN]) + (f", and {more} more" if more > 0 else "")
    return [f"{len(names)} {what}{'' if len(names) == 1 else 's'}: {listed}"]


def _sighting_age_lines(stamps: "list[str | None]", lead: str,
                        now: "datetime | None" = None) -> list[str]:
    """When the picture was taken, for the OLDEST of `stamps`, and one plain line when it is old
    enough that the server may offer something else now. An age that cannot be read is treated
    as old: saying nothing would read as "fresh"."""
    known = []
    for s in stamps:
        try:
            known.append((datetime.fromisoformat(str(s)), str(s)))
        except (TypeError, ValueError):
            pass
    unknown = len(known) < len(stamps) or not stamps
    age = None
    if known:
        try:
            then, stamp = min(known)
        except TypeError:                           # naive and aware stamps cannot be ordered
            then, stamp = known[0]
            unknown = True
        age = drift.ago(stamp, now)
        try:
            secs = ((now or datetime.now(then.tzinfo)) - then).total_seconds()
        except TypeError:
            secs = None
        lines = [f"  {lead} on {drift._one_line(stamp)[:40]}" + (f", {age}." if age else ".")]
    else:
        secs = None
        lines = [f"  {lead} at a time that was not recorded."]
    if unknown or age is None or secs is None or secs > APPROVAL_SIGHTING_STALE_AFTER:
        lines.append("  That may not be what the server offers now. `mcpgawk scan` looks again "
                     "(`mcpgawk scan FILE` for a server passed in a config file).")
    return lines


def _approval_preview(store: dict, key: str, now: "datetime | None" = None) -> list[str]:
    """What `mcpgawk approve SERVER` is about to approve, printed before anything is signed or
    moved. `approve` adopts the LAST SIGHTING, which need not be what the server offers now, or
    what the person believes they are approving: on 5 Dec 2026 a planted description was signed
    by someone who had already restored the original on disk, and nothing on screen said so.
    The differences are the scan's own words (`drift.compare`, `drift.render`). Names no command
    that approves anything."""
    before, latest, report = _approval_report(store, key)
    if latest is None:
        return []                                   # the caller says "nothing recorded"
    name = drift._one_line(history.display_name(store, key))[:APPROVAL_LINE_WIDTH]
    origin = history.baseline_origin(store, key)
    lines = [f"About to approve {name}:"]
    skills = latest.get("skills")
    contents = (_named("tool", _tool_names(latest))
                + _named("delivered skill", sorted(skills) if isinstance(skills, dict) else []))
    if before is None:
        lines.append("  First approval: this server has no approved baseline yet.")
        lines += _safe_lines(contents or ["no tools"])
    elif report is not None and report.any:
        lines += _safe_lines(drift.render(name, report, cover=_cover_here()).splitlines(), indent="",
                             cap=APPROVAL_PREVIEW_LINES)
        lines += _differences_in_full(report)
    elif _unconfirmed(store, key, latest):
        # Second review, 12 Dec 2026: the short record calls it unchanged and cannot prove it
        # (an approval with an older-rule pin, or a pin that moved). "The same as what you
        # approved" would be the false reassurance. PROPOSED wording, awaiting approval.
        lines.append("  mcpgawk cannot confirm this is the same as what you approved: that "
                     "approval's record cannot tell an unchanged server from one rewritten to look "
                     "unchanged. This approves these tools as mcpgawk last saw them:")
        lines += _safe_lines(contents or ["no tools"])
    elif origin in history.VOUCHED_ORIGINS:
        entry = store["servers"][key]
        when = drift._one_line(entry.get("approved_at") or "an unrecorded date")[:40]
        lines.append(f"  The same as what you approved on {when}.")
        lines += _changed_and_back_lines(store, key, name, before)
    else:
        # A baseline no person stands behind (first sighting, unknown origin, unattended, or
        # unsigned on a locked machine): "what you approved" would claim a decision nobody made.
        lines.append("  The same as its current baseline, which mcpgawk does not hold as "
                     "approved by you.")
        lines += _safe_lines(contents or ["no tools"])
    return lines + _sighting_age_lines([latest.get("measured_at")], "As mcpgawk last saw it", now)


def _differences_in_full(report) -> list[str]:
    """Each changed description of `report` from its first differing character to the end of the
    difference, never cut: the scan's own lines above quote a change in excerpts and are cut at
    the line width, so a rewrite placed late read as no change (third review, round 2, 13 Dec
    2026). Where the stored texts cannot show it, that is said. PROPOSED wording."""
    out: list[str] = []
    noted = [False]
    for k in sorted(getattr(report, "changed", None) or []):
        kind, _, tool = str(k).partition(".")
        was, now = (getattr(report, "texts", None) or {}).get(k, (None, None))
        shown, _ok = _tool_difference_lines(f"{tool}" if kind == "tool" else str(k), was, now, True,
                                            noted)
        out += shown
    return (["  The differences in full:"] + out) if out else []


def _unconfirmed(store: dict, key: str, latest: dict) -> bool:
    """The one judge cannot prove the last sighting equal to the approval (a tool is
    `unverified`): the preview must not call it the same."""
    from . import surface_judge
    j = history.judgement(store["servers"].get(key), key, latest)
    return j is not None and not j.verified and surface_judge.UNVERIFIED in j.keys.values()


def _changed_and_back_lines(store: dict, key: str, name: str, before: dict) -> list[str]:
    """For a server held because it changed since the approval and changed back
    (`history.held_sighting`, the state the scan reports as "matches your baseline now, but it
    CHANGED on <date> and changed back since"): say so, show what it changed to in the scan's own
    words, and that approving ends the hold. "The same as what you approved" alone hid it."""
    held = history.held_sighting(store, key)
    if not isinstance(held, dict):
        return []
    at = drift._one_line(str(held.get("measured_at") or "")[:10]) or "an earlier scan"
    # The scan's own sentence for this state (`_print_held_change`), gated on the guard hook
    # being installed here (hold.words_here): HELD_WORDS was printed on machines with none.
    lines = [f"  But it CHANGED on {at} and changed back since. {_hold_words(key)}. "
             f"What it changed to:"]
    try:
        report = drift.compare(before, held)
        if report is not None:
            report.baseline_origin = history.baseline_origin(store, key)
        shown = (drift.render(name, report, cover=_cover_here()).splitlines()
                 if report is not None and report.any else [])
    except Exception:                               # noqa: BLE001 - said below, never skipped
        shown = []
    if not shown:
        return [lines[0][:-len(" What it changed to:")] + " `mcpgawk scan` shows what it changed to."]
    return lines + _safe_lines(shown, indent="", cap=APPROVAL_PREVIEW_LINES)


def _approval_summary(store: dict, keys: list[str], now: "datetime | None" = None) -> list[str]:
    """One line per server for an approval of several (`--all`, `--fleet`): unchanged, how much
    changed, or a first approval. The detail is `mcpgawk scan`'s; this says what is in the batch."""
    if not keys:
        return []
    lines, stamps = [f"About to approve {len(keys)} server{'' if len(keys) == 1 else 's'}:"], []
    words = []
    for key in keys:
        before, latest, report = _approval_report(store, key)
        if latest is None:
            words.append(f"{history.display_name(store, key)}: nothing recorded")
            continue
        stamps.append(latest.get("measured_at"))
        n = len(_tool_names(latest))
        if before is None:
            said = f"first approval, {n} tool{'' if n == 1 else 's'}"
        elif report is not None and report.any:
            moved = sorted({k for k in (*report.added, *report.removed, *report.changed,
                                        *report.schema_changed, *report.annotation_changed)
                            if str(k).startswith("tool.")})
            said = (f"{len(moved)} tool{'' if len(moved) == 1 else 's'} changed" if moved
                    else "changed, though not in its tools")
            if report.skill_words():
                said += ", delivered skills changed"
            if report.hostile:
                said += ", with a signature mcpgawk flags"
        elif isinstance(history.held_sighting(store, key), dict):
            said = "unchanged now, but it changed and changed back since you approved it"
        else:
            said = "unchanged"
        words.append(f"{history.display_name(store, key)}: {said}")
    lines += _safe_lines(words, indent="  ")
    if stamps:
        lines += _sighting_age_lines(stamps, "The oldest of these is as mcpgawk last saw it", now)
    return lines


#: This build's own wording (spec 2026-12-12 section 4, awaiting approval): the approval adopted a
#: sighting made by an older mcpgawk, which has no full-length evidence to keep.
WEAK_APPROVAL = ("  This approval keeps no full-length record of the server's tools, so it "
                 "stays on the older check. To move it to the stronger check: run "
                 "`mcpgawk scan`, then `mcpgawk approve SERVER` again.")


def _approved_lines(names: str, before: "dict | None", rec: dict) -> list[str]:
    """What `approve` says it approved. "Approved." alone leaves a user unsure WHAT they just
    trusted, and so did "0 tools" for a server that delivers skills: on 2026-12-04 the founder
    approved a changed skill twice and was told only "0 tools" (round 16). The skills in the
    record are counted, and every skill difference from the approval before this one is named,
    by the report's own rule (`drift.compare`)."""
    skills = rec.get("skills")
    count = len(skills) if isinstance(skills, dict) else 0
    what = f"{rec.get('tool_count', '?')} tools"
    if count:
        what += f" and {count} delivered skill{'' if count == 1 else 's'}"
    lines = [f"✓ approved {names} — {what}, as seen {rec.get('measured_at') or 'just now'}. "
             f"Future drift is measured from here."]
    words: list[str] = []
    if isinstance(before, dict) and before is not rec:
        try:
            words = drift.compare(before, rec).skill_words()
        except Exception:                           # noqa: BLE001 - the approval already stands
            words = []
    if words:
        lines.append("  Skills in this approval that differ from the one before:")
        # Printable characters only: the words carry URIs the server chose.
        lines += _safe_lines(words)
    tools = _tool_change_lines(before, rec)
    if tools:
        lines.append("  Tools in this approval that differ from the one before:")
        lines += _safe_lines(tools, indent="")
    from . import surface_judge
    # `rec` is the adopted sighting (history.approve returns it) or the approval kept from it.
    if surface_judge.valid_strong(rec) is None and surface_judge.strong_of(rec) is None:
        lines.append(WEAK_APPROVAL)
    return lines


def _tool_change_lines(before: "dict | None", rec: dict) -> list[str]:
    """The scan's own lines (`drift.render`) for what differs between two approvals, without the
    skill lines `_approved_lines` already prints. Empty when the tools, prompts, resources and
    advertised extensions are the same, or on a first approval."""
    if not isinstance(before, dict) or before is rec:
        return []
    try:
        r = drift.compare(before, rec)
        if r is None or r.unreadable or not (
                r.added or r.removed or r.changed or r.schema_changed or r.annotation_changed
                or r.extensions_changed is not None):
            return []
        # A head of our own: these are two approvals, not "your approval" and "now", so the scan's
        # past-tense wording is used ("not proof it was safe", never "before approving").
        body = drift.render("", r, head="", cover=_cover_here()).splitlines()[1:]
        skills = {f"! {drift._one_line(w)}" for w in r.skill_words()}
        return [line[4:] if line.startswith("    ") else line
                for line in body if line.strip() not in skills]
    except Exception:                               # noqa: BLE001 - the approval already stands
        return []


def _approval_signer(path: str | None) -> "tuple[Any, int | None]":
    """(signer, None) to go ahead — signer is None on an unlocked machine — or (None, exit code)
    after saying why. On a LOCKED machine the passphrase is read from the terminal, never stdin or
    the environment (approval_lock); nothing moves until it unlocks the key the anchor trusts."""
    from .approval_lock import signer_for
    signer, say, refused = signer_for(path)
    for line in say:
        print(f"mcpgawk approve: {line}", file=sys.stderr)
    return (None, 4) if refused else (signer, None)


def _unsigned_words() -> str:
    """What happens to calls to an unsigned server on a locked machine, by whether a guard hook
    is installed here (hold.unsigned_words). "The agent hook refuses" was printed on machines
    with no hook; a call is "blocked", never "refused" (FOUNDER, 27 Nov 2026)."""
    from . import hold
    from .status import hold_cover_here
    return hold.unsigned_words(hold_cover_here())


def _cover_here() -> str:
    """`status.hold_cover_here`, read when a sentence that says calls ARE blocked is printed
    (hold.blocked_here): after the first run's hook install, never before it. Never raises."""
    try:
        from .status import hold_cover_here
        return hold_cover_here()
    except Exception:                               # noqa: BLE001 - cannot tell claims neither
        from . import hold
        return hold.COVER_SOME


def _org_cover_here() -> str:
    """`_cover_here`, for the organisation's sentences (`org status|send|join`): every agent
    covered and the measured agent's hook set up for a personal machine (guard.STALE) is
    `hold.COVER_PERSONAL`, so the founder's words for it are said (status.org_cover). Never raises."""
    from . import hold
    cover = _cover_here()
    if cover != hold.COVER_ALL:
        return cover
    try:
        from .status import hook_health_by_client
        health = hook_health_by_client()
    except Exception:                               # noqa: BLE001 - cannot tell keeps the cover
        return cover
    if any(health.get(c) == "stale" for c in hold.MEASURED_CLIENTS):
        return hold.COVER_PERSONAL
    return cover


def _lazy_cover():
    """`_cover_here`, read at most once for one command, and only if something asks."""
    said: list[str] = []

    def cover() -> str:
        if not said:
            said.append(_cover_here())
        return said[0]
    return cover


def _hold_words(key: str) -> str:
    """What the guard hook does to `key`'s calls, in the one sentence every page prints
    (hold.words_here): the founder's words, gated on whether a hook is installed here."""
    from . import hold
    from .status import hold_cover_here
    if history.org_managed():
        # A1 (PROPOSED wording): the laptop's own holds ("until you approve it") decide nothing
        # here; the organisation's list does (guard_hook._decide_org).
        return ORG_HOLD_WORDS
    try:
        path = history.default_path()
        result = hold.for_keys(history.load(path), [key], path=path).get(key)
    except Exception:                               # noqa: BLE001 - not known is said as that
        result = None
    return hold.words_here(result, hold_cover_here())


def _approvals(args) -> int:
    """`mcpgawk approvals lock|status|unlock` — the approval passphrase and the root-owned anchor."""
    from . import approval_lock as al
    anchor = al.read_anchor()
    path = history.default_path()

    if args.action == "unlock":
        from .approval_unlock import unlock_command
        return unlock_command(path)

    if args.action == "status":
        if anchor.status == "trusted":
            store, _err = _store_or_say_why(path)
            unsigned = history.needs_signature(store)
            no_key = al.no_key_here(path)
            if no_key:
                print(f"LOCKED — this machine is locked (anchor: {anchor.path}), and "
                      f"{al.NO_KEY_WORDS}.")
            else:
                print(f"LOCKED — approvals on this machine need your passphrase (anchor: {anchor.path}).")
            if unsigned:
                print(f"{len(unsigned)} server(s) hold a baseline with no valid signature, so "
                      f"{_unsigned_words()}; `mcpgawk approve --list` names them.")
            # What the hook accepts under THIS lock's key, apart from what it does not.
            by_name, not_in_force = history.name_only_in_force(store)
            if by_name:
                print(f"{len(by_name)} server(s) allowed by name only, their tools NOT checked: "
                      f"{', '.join(sorted(by_name))}.")
            if not_in_force:
                print(f"{len(not_in_force)} server(s) listed as allowed by name only are NOT in "
                      f"force on this locked machine (no signature this lock's key verifies), so "
                      f"{_unsigned_words()}: {', '.join(sorted(not_in_force))}."
                      + ("" if no_key else " `mcpgawk approve --list` says how to allow them "
                                           "again."))
            return 0
        if anchor.status == "unsupported":
            print(f"NOT LOCKED — {anchor.why}. Approvals rely on the agent checks only.")
            return 0
        if anchor.status == "untrusted":
            print(f"NOT LOCKED — a file at {anchor.path} is ignored: {anchor.why}.")
            return 1
        print("NOT LOCKED — `mcpgawk approvals lock` sets an approval passphrase.")
        return 0

    # lock
    from .baseline import approval_blocked_reason
    blocked = approval_blocked_reason()
    if blocked:
        print(f"mcpgawk approvals lock: refusing — {blocked}", file=sys.stderr)
        return 4
    if anchor.status == "trusted":
        print(f"Already locked (anchor: {anchor.path}). Nothing changed.")
        return 0
    if anchor.status == "unsupported":
        print(f"mcpgawk approvals lock: {anchor.why}.", file=sys.stderr)
        return 2
    if anchor.status == "untrusted":
        print(f"mcpgawk approvals lock: a file already sits at {anchor.path} and is not trusted "
              f"({anchor.why}). Look at it and remove it yourself before locking.", file=sys.stderr)
        return 2

    kp = al.key_path(path)
    try:
        if kp.exists() and al.ask(f"An approval key already exists at {kp} but no anchor trusts "
                                  f"it. Replace it? [y/N] ").lower() not in ("y", "yes"):
            print("Nothing changed.")
            return 1
        # Whether a call IS blocked is the guard hook's to say (FOUNDER, 6 Dec 2026, "Ok"). With
        # none installed, both sentences were false; the none and other wording, built from
        # hold.unsigned_words, is PROPOSED by Claude, NOT a founder decision.
        from . import hold
        cover = _cover_here()
        unsigned = (f"Until you sign the servers approved before the lock (offered at the end), "
                    f"{hold.unsigned_words(cover)}.")
        print(hold.blocked_here(
            "Once this machine is locked, your agents can call a server only after you approve "
            "it with your passphrase. Every call to a server approved before the lock is blocked "
            "until you sign it (offered at the end).", cover,
            at="approved before the lock is blocked", none=unsigned, other=unsigned) + "\n")
        print(f"Choose an approval passphrase (at least {al.MIN_PASSPHRASE} characters). Only "
              f"you should know it: never type it into an agent's chat.")
        first = al.read_passphrase("Approval passphrase: ")
        if len(first) < al.MIN_PASSPHRASE:          # say it before asking a second time
            print(f"mcpgawk approvals lock: the passphrase must be at least {al.MIN_PASSPHRASE} "
                  f"characters. Nothing changed.", file=sys.stderr)
            return 1
        if al.read_passphrase("Again: ") != first:
            print("mcpgawk approvals lock: the two passphrases differ. Nothing changed.",
                  file=sys.stderr)
            return 1
    except al.NoTerminal:
        print("mcpgawk approvals lock: there is no terminal to type the passphrase in. Run it "
              "yourself, in your own terminal.", file=sys.stderr)
        return 4
    try:
        doc, pub = al.create_key(first)
    except ValueError as exc:
        print(f"mcpgawk approvals lock: {exc}. Nothing changed.", file=sys.stderr)
        return 1
    al.write_key(doc, kp)
    print(f"\nKey written to {kp} (encrypted with your passphrase). Now the one admin step: the "
          f"public key goes to {al.anchor_path()}, where only an admin can change it. Your "
          f"computer's password is asked for next.")
    result = al.install_anchor(pub)
    if result.status != "trusted" or result.public_key != pub:
        why = result.why or result.status
        print(f"mcpgawk approvals lock: NOT locked — {why}. Run `mcpgawk approvals lock` again.",
              file=sys.stderr)
        return 4
    print("✓ locked — every approval on this machine now needs your passphrase.")

    store, _err = _store_or_say_why(path)
    pending = history.needs_signature(store)
    # Only a PERSON'S approval can be signed as it stands (history.sign_approvals). A baseline taken
    # at first sighting was never approved by anyone: say so, and name the command, rather than
    # offer it for signing and then sign fewer than offered (founder's first lock, 2026-11-06:
    # offered 17, signed 5, the other 12 unexplained).
    servers = store.get("servers") or {}
    unsigned = [k for k in pending if (servers.get(k) or {}).get("approved_at")]
    never = [k for k in pending if k not in unsigned]
    if never:
        print(f"\n{len(never)} server(s) were never approved — mcpgawk took their baseline when it "
              f"first saw them. Until you approve them, {_unsigned_words()}. Review each, then "
              f"`mcpgawk approve <server>`:")
        # A server chooses its own name: printable, one line, capped, as every approve line.
        for line in _safe_lines([f"{history.display_name(store, key)} ({key})" for key in never],
                                more="`mcpgawk approve --list` names them all"):
            print(line)
    # NAME-ONLY approvals this lock's key does not verify: allowed under an earlier lock (another
    # key) or with no lock (unsigned). The hook blocks them from now on. Founder's re-lock, 5 Dec
    # 2026: these were not offered, and nothing said the name was blocked again.
    by_name = sorted(history.name_only_in_force(store)[1])
    if not unsigned and not by_name:
        return 0
    # WHAT IS ABOUT TO BE SIGNED, before the yes/no and before the passphrase (audit, 6 Dec 2026:
    # the offer named the servers and nothing else, and signed whatever the record then held).
    offer, expect, expect_names = _lock_offer(store, unsigned, by_name)
    for line in offer:
        print(line)
    sys.stdout.flush()
    _on_the_prompt_terminal(offer)
    try:
        if al.ask("Sign these approvals now, as they stand? [y/N] ").lower() not in ("y", "yes"):
            print(f"Left unsigned — {_unsigned_words()}. `mcpgawk approve --list` names them.")
            return 0
        signer = al.unlock(al.read_passphrase("Approval passphrase: "), path)
    except al.NoTerminal:
        print(f"Left unsigned (no terminal) — {_unsigned_words()}. `mcpgawk approve --list` "
              "names them.")
        return 0
    except (al.WrongPassphrase, al.NotTheAnchoredKey) as exc:
        _rw = _unsigned_words()
        print(f"Left unsigned — {exc}. {_rw[0].upper()}{_rw[1:]}; "
              f"`mcpgawk approve --list` names them.", file=sys.stderr)
        return 1
    # WHAT WAS LISTED IS WHAT IS SIGNED: an approval that is no longer the one listed is left
    # unsigned and named (history.sign_approvals / sign_name_only, `expect`).
    missed: list[str] = []
    if unsigned:
        signed = history.sign_approvals(unsigned, signer, path, expect=expect)
        missed += [history.display_name(store, k) for k in unsigned if k not in signed]
        if signed:
            print(f"✓ signed {len(signed)} approval{'s' if len(signed) != 1 else ''}.")
    if by_name:
        named = history.sign_name_only(by_name, signer, path, expect=expect_names)
        missed += [n for n in by_name if n not in named]
        if named:
            print(f"✓ signed {len(named)} name-only approval{'s' if len(named) != 1 else ''}.")
    if missed:
        one = len(missed) == 1
        names = ", ".join(_cut(drift._one_line(n), 80) for n in missed[:APPROVAL_NAMES_SHOWN])
        if len(missed) > APPROVAL_NAMES_SHOWN:
            names += f", and {len(missed) - APPROVAL_NAMES_SHOWN} more"
        print(f"Not signed: {len(missed)} approval{'' if one else 's'} changed after "
              f"{'it was' if one else 'they were'} listed above ({names}). "
              f"`mcpgawk approve --list` names {'it' if one else 'them'}.", file=sys.stderr)
        return 1
    return 0


#: PROPOSED (6 Dec 2026). Said in the `approvals lock` offer, before the yes/no and the passphrase.
SIGNS_AS_RECORDED = ("Signing does not look at the servers again: it signs these approvals as "
                     "they are recorded on this machine now.")
#: Where an approval was made, from the evidence recorded beside it (history.approval_evidence).
_APPROVAL_ROUTES = {"cli": "at a terminal", "panel": "from the panel",
                    "decide": "from the decide screen"}


def _lock_offer(store: dict, unsigned: list[str],
                by_name: list[str]) -> "tuple[list[str], dict[str, str], dict[str, Any]]":
    """What `approvals lock` offers to sign as it stands: (the lines, key -> `history.approval_mark`
    for each approval listed, name -> `approved_at` for each name-only row listed). One line per
    approval, from the APPROVED record (what is signed), never from the last sighting: its tool
    count, when it was approved, and by which route when that was recorded."""
    servers = store.get("servers") or {}
    lines: list[str] = []
    more = "`mcpgawk approve --list` names them all"
    if unsigned:
        lines += ["", f"{len(unsigned)} server(s) you approved before the lock. Until they are "
                      f"signed, {_unsigned_words()}:"]
        words = []
        for key in unsigned:
            entry = servers.get(key) or {}
            rec = entry.get("approved") if isinstance(entry.get("approved"), dict) else {}
            n = len(_tool_names(rec))
            what = f"{n} tool{'' if n == 1 else 's'}"
            skills = rec.get("skills")
            if isinstance(skills, dict) and skills:
                what += f" and {len(skills)} delivered skill{'' if len(skills) == 1 else 's'}"
            ev = entry.get("approved_evidence")
            # "approved <when>, without a person present — <why>": the evidence sentence opens
            # with "approved", which the row has already said.
            route = ((history.evidence_words(ev) or "").removeprefix("approved ")
                     or _APPROVAL_ROUTES.get(str(ev.get("source")) if isinstance(ev, dict) else ""))
            words.append(f"{history.display_name(store, key)} ({key}): {what}, approved "
                         f"{str(entry.get('approved_at'))[:40]}" + (f", {route}" if route else ""))
        lines += _safe_lines(words, more=more)
    rows = history.name_only_approvals(store)
    if by_name:
        lines += ["", f"{len(by_name)} server(s) you allowed by name only before the lock. Until "
                      f"they are signed, {_unsigned_words()} (signed or not, their tools are not "
                      f"checked):"]
        lines += _safe_lines(
            [f"{n}: allowed {str(rows[n].get('approved_at') or 'at an unrecorded time')[:40]}"
             for n in by_name], more=more)
    lines += ["", SIGNS_AS_RECORDED]
    return (lines, {k: history.approval_mark(servers.get(k)) for k in unsigned},
            {n: rows[n].get("approved_at") for n in by_name})


def approval_lock_trusted() -> bool:
    from . import approval_lock
    return approval_lock.read_anchor().status == "trusted"


def _approve_name_only(name: str | None) -> int:
    """`mcpgawk approve <name> --name-only` — see history.approve_name_only."""
    if not name:
        print("mcpgawk approve --name-only: name the server, as your agent calls it.",
              file=sys.stderr)
        return 2
    path = history.default_path()
    store, _err = _store_or_say_why(path)
    if history.resolve(store, name) or history.resolve_all(store, name):
        print(f"mcpgawk approve --name-only: mcpgawk has seen {name!r}, so it is approved with its "
              f"tools, not by name: `mcpgawk approve --list` names the command. Nothing changed.",
              file=sys.stderr)
        return 2
    signer, refused = _approval_signer(path)
    if refused is not None:
        return refused
    try:
        history.approve_name_only(name, signer, path)
    except history.ApprovalBlocked as exc:
        print(f"mcpgawk: refusing to approve — {exc}", file=sys.stderr)
        return 4
    print(f"✓ allowed {name} by name only — mcpgawk has never seen its tools, so none of its calls "
          f"are checked for drift."
          + (" Your passphrase signed it." if signer is not None else ""))
    return 0


def _fleet_preview() -> "tuple[dict, list[str], Any] | int":
    """What `approve --fleet` is about to approve: (found, the lines to show, the binding), or an
    exit code once the reason is said. Shared by `approve --fleet` and the first run's question,
    so the first run can show it BEFORE the person answers (6 Dec 2026: it came after the yes)."""
    try:
        found, _sources = discover_report()
    except Exception as exc:                        # noqa: BLE001 - say it, never record half
        print(f"mcpgawk approve --fleet: could not read your agent configs ({exc}).",
              file=sys.stderr)
        return 4
    try:
        _store = history.load()
        _adopt, _stamp, _expect = history.fleet_shown(_store, found,
                                                      signed=approval_lock_trusted())
        _said = _approval_summary(_store, _adopt)
        if _stamp:
            _said.append(f"Also about to be approved as yours, each at its baseline as it stands "
                         f"(not its last sighting): {len(_stamp)} "
                         f"server{'' if len(_stamp) == 1 else 's'}.")
            _said += _safe_lines(sorted(history.display_name(_store, k) for k in _stamp), "  ")
    except Exception as exc:                        # noqa: BLE001 - said, never silently skipped
        # What cannot be shown is not approved (audit, 6 Dec 2026: this went on to approve).
        print(f"mcpgawk could not list what this is about to approve "
              f"({drift._one_line(exc)[:APPROVAL_LINE_WIDTH]}). Nothing approved.",
              file=sys.stderr)
        return 4
    return found, _said, _expect


def _approve_fleet(prepared: "tuple[dict, list[str], Any] | None" = None) -> int:
    """`mcpgawk approve --fleet` — accept the servers in your agent configs today as your fleet.
    `prepared`: a preview the caller has ALREADY shown (the first run's question); it is the one
    that is bound and signed, and it is not printed again."""
    if prepared is None:
        got = _fleet_preview()
        if isinstance(got, int):
            return got
        found, _said, _expect = got
        # Said before the passphrase is asked for and before anything moves, as `approve SERVER`.
        for line in _said:
            print(line)
        sys.stdout.flush()
        _on_the_prompt_terminal(_said)
    else:
        found, _said, _expect = prepared
    signer, refused = _approval_signer(None)
    if refused is not None:
        return refused
    try:
        # WHAT WAS SHOWN IS WHAT IS SIGNED, as `approve SERVER` (history.approve_fleet, `expect`).
        n, adopted = history.approve_fleet(found, signer=signer, expect=_expect)
    except history.ApprovalBlocked as exc:
        print(f"mcpgawk: refusing to approve — {exc}", file=sys.stderr)
        return 4
    except history.ShownIsStale as exc:
        _now = history.load()
        names = ", ".join(_cut(drift._one_line(history.display_name(_now, k)), 80)
                          for k in exc.keys[:APPROVAL_NAMES_SHOWN])
        if len(exc.keys) > APPROVAL_NAMES_SHOWN:
            names += f", and {len(exc.keys) - APPROVAL_NAMES_SHOWN} more"
        print(f"Nothing approved: mcpgawk saw {names} again while the approval was on screen, and "
              f"what this would approve is no longer what was shown above. Run the same command "
              f"again to see what it would approve now.", file=sys.stderr)
        return 2
    clients = {k.split("/", 1)[0] for k in history.fleet_targets(found)}
    print(f"✓ fleet approved — {n} entr{'y' if n == 1 else 'ies'} across {len(clients)} agent "
          f"config{'s' if len(clients) != 1 else ''}. A server that appears after this is named "
          f"the next time you run `mcpgawk`, and gets no baseline until you approve it.")
    store = history.load()
    if adopted:
        print(f"  Also approved, now as yours (they had appeared after the fleet, or had a "
              f"baseline no person stood behind): "
              f"{', '.join(history.display_name(store, k) for k in adopted)}.")
    outside = history.outside_config(store, found)
    if outside:
        print(f"  Not approved — seen by a scan but not in any agent config; approve each by name "
              f"if you mean it (`mcpgawk approve <name>`): "
              f"{', '.join(sorted(history.display_name(store, k) for k in outside))}.")
    return 0


def _wrong(args) -> int:
    """`mcpgawk wrong` — design-contract item 4, the false-positive affordance.

    Same human gate as `approve`: silencing a security finding is a trust decision, and a blocked
    or flagged call is exactly when an agent would be asked to mute its way past one."""
    from .baseline import approval_blocked_reason

    blocked = approval_blocked_reason()
    if blocked:
        print(f"mcpgawk wrong: refusing — {blocked}", file=sys.stderr)
        return 4
    key = history.mute_finding(args.server, args.finding_id, undo=args.undo)
    if key is None:
        print(f"No tracked server matches {args.server!r}. Scan it first: mcpgawk scan",
              file=sys.stderr)
        return 2
    if args.undo:
        print(f"✓ unmuted {args.finding_id} on {args.server} — it reports normally again.")
    else:
        print(f"✓ muted {args.finding_id} on {args.server} as a false positive, on your judgement.")
        print("  It stays LISTED as 'muted by you' — never hidden — so a wrong mute stays "
              "reviewable. Undo: mcpgawk wrong "
              f"{args.server} {args.finding_id} --undo")
    return 0


# The paid capabilities, reachable as `mcpgawk <capability>` when mcpgawk Platform is installed.
#
# ONE BINARY, on purpose (2026-07-26). Two reasons, both load-bearing:
#   1. `gawk` cannot be an executable name. It is GNU AWK — it owns /usr/bin/gawk across the
#      Debian family and supplies /usr/bin/awk there through the alternatives system, so our own
#      `gawk` on PATH risks breaking a machine's `awk`. Debian Policy §10.1 requires one of two
#      colliding programs to be renamed; Homebrew's `gawk` formula is GNU awk, so the name is
#      simply unavailable. Everyone who tried this retreated: ast-grep deprecated `sg`, fd ships
#      as `fdfind`, bat as `batcat`.
#   2. A second binary for the paid tier is against convention anyway. Semgrep, Snyk, GitLab and
#      Terraform all keep ONE command and unlock with a licence/login. A separate binary is only
#      conventional when the paid thing is a different artefact (Docker Desktop). Ours isn't — it
#      is more analysis on the same inputs.
#
# They are listed in `--help` even when unavailable: a free user should be able to SEE what the
# subscription adds without installing anything, and get one honest line if they try it.
def _installed_version() -> str:
    """The version of the code that is RUNNING. One definition, imported — see `mcpgawk.__init__`.

    This used to read package metadata itself, which answers a DIFFERENT question: what
    distribution is installed, not which copy got imported. With this repo's `src/` ahead of an
    older install, `--version` printed "0.1.34 — OUT OF DATE" while executing 0.1.40 (2026-09-09).
    That was the fourth separate answer to "what version am I" in this codebase; there is now one,
    and every surface asks it rather than re-deriving it. A version banner that lies erodes trust
    in a measurement tool faster than any missing feature.
    """
    from . import __version__
    return __version__ if __version__ != "0+unknown" else "0+unknown (not installed as a distribution)"


#: ACCOUNT commands — about the subscription, not about a server. Separate from the capabilities
#: because they are never licence-gated: `login` is how a customer obtains a working licence, so
#: gating it behind one would be a locked door with the key inside.
#:
#: These shipped BROKEN. When `gawk` was retired (GNU-awk collision) and the paid capabilities
#: became subcommands of `mcpgawk`, the pillars were carried over and these were not — while
#: activate.html, the page every paying customer is sent to, instructed them to run
#: `mcpgawk login <key>`. It exited 2 with `invalid choice` on every install. Nobody could activate.
ACCOUNT_COMMANDS = {
    "login": "save your licence key so the paid capabilities unlock",
    "logout": "remove the saved licence key from this machine",
}

#: What a FREE install says for an account command. Deliberately not the capability message: the
#: user has (probably) just paid and is following instructions from their purchase email, so the
#: reply must confirm they are in the right place and name the ONE missing step — never read as
#: "you typed something wrong".
_ACCOUNT_NEEDS_PLATFORM = (
    "mcpgawk {cmd}: the paid engine is not in this environment yet.\n"
    "Your licence key is the one thing that adds it: run `mcpgawk login '<licence-key>'` and the\n"
    "engine is fetched, checksum-verified and put beside the free scanner in one step. The\n"
    "quotes matter: they let your shell pass the key through whole.\n"
    "Lost the key? It is in your subscription or trial email; reply to that email, or see\n"
    "https://mcp.gawk.dev/activate.html.\n"
    "The free scanner (`mcpgawk scan`) keeps working either way."
)


def _absent_help(command: str, rest: list[str], refusal: str) -> bool:
    """`<paid command> --help` on a free install: usage and the same explanation, on STDOUT, exit
    0. Help is help even where the command is absent; a real invocation still gets the refusal
    and exit 3 (0.1.90 walk, 2026-11-16: `logout --help` and `push --help` exited 3)."""
    head = rest[:rest.index("--")] if "--" in rest else rest
    if "-h" not in head and "--help" not in head:
        return False
    print(f"usage: mcpgawk {command} ...\n\n{refusal}")
    return True


def _run_account_command(command: str, rest: list[str]) -> int:
    """Delegate an account command to mcpgawk Platform, or explain honestly that it isn't here.

    Same optional-local-import shape as the capabilities: the free scanner is published to PyPI on
    its own and must never depend on, or ship, the paid engine.
    """
    try:
        from gawk_platform.cli import run_account
    except ImportError:
        if command == "login":
            # ONE path [FOUNDER 2026-09-12]: `mcpgawk login KEY` on a free install fetches the
            # paid engine itself (token-gated, checksum-verified, installed where this
            # interpreter lives) and re-runs login from the binary that now has it. `-h` prints
            # the same usage the paid `login` prints; no key at all falls through to the message
            # below, which is also what every other account command gets.
            from . import engine_fetch
            if rest and rest[0] in ("-h", "--help"):
                print(engine_fetch.USAGE)
                return 0
            if rest and rest[0].startswith("-") and rest[0] != "--stdin":
                pass                                  # an unknown flag: the message below
            else:
                key, rc = engine_fetch.read_key_from(rest)
                if key is not None:
                    return engine_fetch.login_with_fetch(key)
                if rc != -1:
                    return rc
        if _absent_help(command, rest, _ACCOUNT_NEEDS_PLATFORM.format(cmd=command)):
            return 0
        print(_ACCOUNT_NEEDS_PLATFORM.format(cmd=command), file=sys.stderr)
        return 3
    return run_account(command, rest)


#: Platform commands that are neither pillars nor account commands. `push` was STRANDED when the
#: paid `gawk` binary was retired (GNU-awk collision): the pillars and the account commands were
#: carried into this dispatch and `push` was not — so the dashboard referenced a command that no
#: install, free or paid, could actually run. Same optional-import delegation as everything paid.
PLATFORM_COMMANDS = {
    "push": "send a scan receipt to your hosted fleet view (mcpgawk Platform)",
}

_PLATFORM_COMMAND_UNAVAILABLE = (
    "mcpgawk {cmd}: {desc}.\n"
    "This is a mcpgawk Platform command and the Platform isn't installed in this environment.\n"
    "  7-day free trial — https://mcp.gawk.dev/pricing.html\n"
    "The free scanner (`mcpgawk scan`) stays free and open-source either way."
)


def _run_platform_command(command: str, rest: list[str]) -> int:
    """Delegate a non-pillar Platform command, or explain honestly that it isn't here.

    Delegation goes through gawk_platform's own `main` so `push` keeps its deliberate routing
    there: top-level, NOT licence-pre-checked — the ingest endpoint is the authority on whether
    a receipt is accepted, and a Lemon Squeezy pre-check would block the request before it left.
    """
    try:
        from gawk_platform.cli import main as platform_main
    except ImportError:
        _msg = _PLATFORM_COMMAND_UNAVAILABLE.format(cmd=command, desc=PLATFORM_COMMANDS[command])
        if _absent_help(command, rest, _msg):
            return 0
        print(_msg, file=sys.stderr)
        return 3
    return platform_main([command, *rest])


#: `verify` is NOT here any more. Task 0 (2026-07-28) made behavioural verification free, and
#: leaving it on this list meant the engine shipped in the wheel behind a paywall the copy still
#: advertised — the code moved and the gate did not.
PLATFORM_CAPABILITIES = {
    "enforce": "the gateway in front of a live server: arguments, responses, a hash-chained log",
    "monitor": "watch a server for drift after you approved it",
    "plane": "the organisation plane your managed laptops report to",
}

#: Not offered at present (FOUNDER 2026-11-14: "remove it but try to fix it"). `build` is out of
#: the help and out of the capability list; typing it says it is withdrawn, in one line. With the
#: Platform installed the answer comes from there, which also holds the developer switch.
WITHDRAWN_CAPABILITIES = {
    "build": "generating an MCP server from an OpenAPI spec is withdrawn while it is being fixed. "
             "It will return in a later release; nothing else in mcpgawk is affected.",
}


_PLATFORM_UNAVAILABLE = (
    "mcpgawk {cap}: {desc}.\n"
    "This is a mcpgawk Platform capability and it isn't installed in this environment.\n"
    "  7-day free trial — https://mcp.gawk.dev/pricing.html\n"
    "  Already have a key? It is in your subscription or trial email.\n"
    "The free scanner (`mcpgawk scan`) stays free and open-source either way."
)


# Approved 29 Dec 2026 (the founder's "yes")
#: `mcpgawk login` on the free build fetches and installs the Platform build (the ImportError
#: branch of `_run_account_command` below; engine_fetch.login_with_fetch). Read from the code, not
#: run for a plane's host, and not on Windows. The wheel command is the guide's own
#: (docs/plane-self-hosting.md, "Upgrade a plane installed straight from the wheel", step 4).
#: Several lines since 28 Dec 2026: it goes to a person's terminal on stderr and nothing parses it.
PLANE_DATA_HERE_NO_PLATFORM = (
    "mcpgawk {command}: not run. This machine has a plane's data at {path}, but the mcpgawk "
    "Platform build that runs the plane is not installed here: this is the free build. To put it "
    "back:\n"
    "- With a licence key: run `mcpgawk login` and give it. That fetches the Platform build and "
    "installs it here.\n"
    "- With a Platform wheel and a licence file: install the wheel again, naming the wheel file. "
    "For an install made with `uv tool`: "
    "`uv tool install --force path/to/mcpgawk-<version>-py3-none-any.whl`. If you no longer have "
    "the wheel, ask whoever sent it to you. The guide: docs/plane-self-hosting.md, section "
    "\"Upgrade\".\n"
    "Then run this command again. This command changed nothing in that folder.")


def plane_not_here_words(command: str, *, paid: bool, data: str | None = None) -> str:
    """A8 (W12, demo dry run 14 Dec 2026): a `plane` command on a machine with no plane. It was
    offered a "7-day free trial"; the plane runs on the machine that hosts it, so say that it is not
    here and where it runs: the plane this laptop reports to, when the organisation anchor names
    one. PROPOSED wording (docs/words-demo-fix-batch-2026-12-15.md).

    25 Dec 2026: the free build said "this laptop reports to the plane at ..." on the machine that
    HOSTS that plane, after an upgrade from PyPI had replaced its Platform build. `data` is a
    folder on this machine that holds a plane's database (plane_host.data_folder): then the answer
    says what is seen and how to put the plane back, and says nothing of why the build is free."""
    if data and not paid:
        from . import plane_host
        return PLANE_DATA_HERE_NO_PLATFORM.format(command=command, path=plane_host.shown(data))
    try:
        from . import org_send
        url = org_send.plane()
    except Exception:                               # noqa: BLE001 - where it runs is a nicety
        url = None
    where = (f"This laptop reports to the plane at {url}; run plane commands on the machine that "
             f"hosts it." if url else
             "It runs on the server your organisation set up for it; run plane commands there.")
    if paid:
        # The paid build may BE the plane's host: all that is known is that no folder was named.
        hosted = (f"this laptop reports to the plane at {url}" if url else
                  "your organisation's plane runs on the server set up for it")
        return (f"mcpgawk {command}: not run. No plane data folder was named. If this machine runs "
                f"the plane, name its data folder with --data DIR; otherwise {hosted}, so run plane "
                f"commands there.")
    then = ("To run a plane for your organisation you need mcpgawk Platform: "
            "https://mcp.gawk.dev/pricing.html")
    return f"mcpgawk {command}: not run. The plane is not installed on this machine. {where} {then}"


def _run_platform_capability(capability: str, rest: list[str]) -> int:
    """Delegate to mcpgawk Platform if it is installed, else say so honestly and exit 3.

    The import is deliberately OPTIONAL and local: the free scanner is published to PyPI on its
    own and must never depend on, or ship, the paid engine. A paid install supersedes the free
    distribution in place (same distribution name), which is the GitLab CE→EE shape.
    """
    try:
        from gawk_platform.cli import run_pillar
    except ImportError:
        if capability in WITHDRAWN_CAPABILITIES:
            # Not something a licence would unlock: say what it is, not where to buy.
            print(f"mcpgawk {capability}: {WITHDRAWN_CAPABILITIES[capability]}", file=sys.stderr)
            return 3
        _data = None
        if capability == "plane":
            from . import plane_host
            _data = plane_host.data_folder(rest)
        _msg = (plane_not_here_words("plane", paid=False, data=_data) if capability == "plane" else
                _PLATFORM_UNAVAILABLE.format(capability=capability, cap=capability,
                                             desc=PLATFORM_CAPABILITIES[capability]))
        if _absent_help(capability, rest, _msg):
            return 0
        print(_msg, file=sys.stderr)
        return 3  # the same "not licensed / not available" code every paid entry point returns
    return run_pillar(capability, rest)


def _offer_wrap() -> None:
    """After the hooks are on: offer to run the local servers through mcpgawk, as its own question.

    The hook judges a call on the last sighting of its server. Wrapped, that sighting is the list
    the agent itself just received; not wrapped, it is the last scan. Asked only of a person at a
    terminal, never assumed, never asked when there is nothing the command could wrap (all
    wrapped already, or only files mcpgawk cannot edit), and never asked again after a "no"
    (protect.wrap_declined; `mcpgawk wrap --install --all` is how it is turned on later). A failure here never loses the report
    printed above."""
    try:
        from . import protect
        from . import wrap as _wrap
        if not _wrap.wrappable():
            return                                  # nothing the command could wrap: not offered
        if protect.wrap_declined():
            # They said no. Not asked again; the one line, once, and the command stays theirs.
            print(f"\n  {protect.WRAP_NOT_ON_LINE}")
            return
        answer = protect.ask_wrap()
        if answer:
            print()
            _wrap.install_all()
            return
        if answer is False:
            protect.save_wrap_declined()
        print(f"\n  {protect.WRAP_NOT_ON_LINE}")
    except Exception as exc:                        # noqa: BLE001
        print(f"  Could not offer to run your servers through mcpgawk ({type(exc).__name__}: "
              f"{exc}).", file=sys.stderr)


#: `wrap --install` / `--uninstall` given with no SERVER (the --all form).
_WRAP_NO_SERVER = "\x00all"


def _protect() -> int:
    """Bare `mcpgawk` — find the fleet, ask once, scan, turn runtime checking on, report.

    Deliberately an ORCHESTRATOR, not a second scanner: it drives the existing scan path (so there
    is exactly one scan implementation) and reads its result out of the history store, which is
    already the shared expectation store every other consumer reads. Adding a parallel scan here is
    how this codebase has previously grown two of something that later disagreed.
    """
    from . import history, protect

    print("mcpgawk — checking what your agents can call, and turning protection on.\n")

    # Discover local servers ONCE, before any branch. The consent question needs the count, and the
    # end-of-run coverage report needs the NAMES on every REMOTE_ONLY path — including a SAVED
    # consent, which skips the question entirely. Binding local_servers only inside `if choice is
    # None` left the coverage report reading an empty list on a saved consent (or the saved-launch
    # downgrade below), reporting "nothing skipped" while local servers went unchecked — the exact
    # omission ea82ea1 fixed, reintroduced for the saved-consent case.
    try:
        from .discover import discover_servers
        found = discover_servers()
        entries = found[0] if isinstance(found, tuple) else found
        local_servers = [n for n, e in (entries or {}).items()
                         if isinstance(e, dict) and e.get("command")]
        agents = _consent_agents(entries)
    except Exception:                              # noqa: BLE001 - discovery is best-effort here
        local_servers, agents = [], []
    local = len(local_servers)

    choice = protect.load_consent()

    # A SAVED consent is not a human. `launch` means "start every local stdio server", which puts
    # that server's live credentials on the process table of whatever machine this runs on. The
    # non-interactive fallback below was written to degrade to remote-only in exactly that case —
    # and a saved `launch` skipped straight past it, because the whole block is guarded on
    # `choice is None`. So CI, a piped run and an agent session all launched the fleet with real
    # keys, which is the one thing that branch exists to prevent (found 2026-08-02).
    #
    # Deliberately the SAME human-presence test the trust-store writes use: one definition of "is
    # a person here", not a second one that can disagree with the first.
    if choice == protect.LAUNCH_ALL and history.approval_blocked_reason() is not None:
        print("  A saved 'launch' consent does not carry to a non-interactive run — checking "
              "remote servers only.\n  Run this in your own terminal to include local servers.\n",
              file=sys.stderr)
        choice = protect.REMOTE_ONLY

    scan_args = ["scan", "--track"]
    if choice is None:
        if local:
            choice = protect.ask_consent(local, agents)
            if choice is None:
                print("  Not asking in a non-interactive run — checking remote servers only.\n"
                      "  Run this in a terminal to include local servers.\n", file=sys.stderr)
                choice = protect.REMOTE_ONLY
            else:
                protect.save_consent(choice)
        else:
            # No local servers, so there is nothing to ask about — but the answer must still be
            # SAID. Leaving it None let a "no consent recorded" value flow into code that only ever
            # compares against LAUNCH_ALL: it happens to behave like remote-only today, and would
            # diverge silently the moment anything compared against REMOTE_ONLY instead.
            choice = protect.REMOTE_ONLY
    # We just asked, with more detail than the scan's own gate gives. Tell it not to ask again —
    # through a process-local flag around the one dispatch below, NOT --yes and NOT the env.
    # --yes also means "never prompt" to the scan's batched OAuth offer, so the bare command
    # silently dropped the sign-in step for every server that needed one and then printed
    # "re-run in a terminal without --yes" to a user who had typed neither (2026-10-09).
    # Consent to launch local code and consent to open a browser are two questions; the flag
    # was answering both. And an env would be inherited by the panel this process may serve.
    _consented = choice == protect.LAUNCH_ALL

    # This run turns checking on and reports it below, agent by agent. The scan's own "not
    # checking yet — run `mcpgawk`" nudge would tell the user to run what they just ran, and on a
    # first run it fires before the hooks exist, contradicting "Protected: N" a few lines down.
    global _IN_PROTECT_RUN
    _IN_PROTECT_RUN = True
    # The consent the person just gave covers THIS scan and nothing after it.
    from . import consent as _consent
    try:
        with (_consent.front_door_consent() if _consented else contextlib.nullcontext()):
            rc = _tracked_scan(scan_args)        # recorded, like `mcpgawk scan` (W25)
    finally:
        _IN_PROTECT_RUN = False

    # Runtime checking on. `guard.install` is idempotent and preserves foreign hooks, so re-running
    # `mcpgawk` is safe — which is the point of a front door you are meant to type again.
    # Every agent on this machine that HAS an interception point, not just Claude Code. status
    # reported six agents uncovered; five of them were only uncovered by our implementation.
    lines: list[str] = []
    try:
        from . import agents as agent_mod
        from .hook_watch import install_and_record
        for adapter in agent_mod.ADAPTERS.values():
            if not agent_mod.installed_here(adapter):
                continue                            # that agent is not on this machine
            try:
                # Recorded as protected by a person, so a hook removed later is put back
                # (hook_watch, 2026-11-20).
                lines.append(install_and_record(adapter))
            except Exception as exc:                # noqa: BLE001 - one agent must not stop the rest
                lines.append(f"  {adapter.label}: NOT enabled ({type(exc).__name__}: {exc})")
    except Exception as exc:                        # noqa: BLE001 - never lose the scan result
        lines.append(f"  Runtime checking NOT enabled ({type(exc).__name__}: {exc})")
    if lines:
        # The 15-minute check that puts a removed hook back, added with the hooks and said on
        # the consent screen (FOUNDER 2026-11-20). Quiet when it is already there.
        from . import hook_job
        job_line = hook_job.ensure()
        if job_line:
            lines.append(job_line)
    guard_line = "\n".join(lines) if lines else "  No agent with a hook point found."

    # ONLY where someone can watch it and stop it. This is a multi-minute fleet verify — every
    # discovered server launched in a fresh container doing a cold `npx …@latest` — and it ran
    # unconditionally on a bare `mcpgawk`. Off a TTY that means: no visible progress (stdout is
    # block-buffered, so the scan table that DID complete sits unflushed), no Ctrl-C, and a
    # process that looks hung for ten minutes and then dies with zero output. Which is exactly
    # what `test_bare_invocation_does_something_useful` was reporting, and could never pass:
    # its 300s harness budget is half the code's own 600s.
    #
    # The scan result above is already printed and is the useful answer. Behavioural verification
    # is the expensive, deliberate step: it is OFFERED after the closing report, never run before
    # it (see _offer_verify).

    store, _store_err = _store_or_say_why()
    _warn_if_store_unreadable(_store_err)
    # `unchecked=[]` was hardcoded here — the ONLY production caller — while
    # protection_report's docstring promises "The 'not checked' block is never omitted and never
    # summarised into a number". It was omitted on every real run, because nothing ever passed a
    # value; only tests did. On a REMOTE_ONLY pass every local stdio server is skipped by design
    # (we refuse to launch their code without consent) and "Protected: N server(s)" printed with
    # no mention of the ones nobody looked at.
    _unchecked = ([(n, "not launched — this run checked remote servers only")
                   for n in sorted(local_servers)]
                  if choice == protect.REMOTE_ONLY else [])
    # ON EVERY CONSENT CHOICE, the servers this run could not measure for want of a sign-in: the
    # scan records them (remote_login.record_auth_needed) and nothing here read that record, so
    # four credential-blocked servers fell out of the closing report entirely (2026-10-09).
    from . import remote_login as _rl
    _aside = _rl.signin_aside()
    for _n in sorted(_rl.auth_needed()):
        _unchecked.append((_n, "set aside by you — not measured" if _n in _aside
                           else "needs your sign-in — not measured this run"))
    # Read after the hook install above, which can fail per agent and still reach here.
    print(protect.protection_report(store, guard_line, unchecked=_unchecked, cover=_cover_here()))
    _offer_wrap()
    _offer_approve_all()
    _say_lock_hint()
    _offer_verify(choice)
    # ONBOARDING STAGE 5 ([FOUNDER] 2026-08-15: onboarding ends at protect + PANEL, and the
    # first run offers the bridge): until now the flow finished and the control surface was
    # never mentioned — a user completed the scan and had no idea a panel existed. TTY only,
    # a real question (the answer IS the consent), default yes; off a TTY, one honest hint
    # line and no prompt — a pipe must never hang on input().
    if terminal.stdin_is_terminal() and sys.stdout.isatty():
        try:
            ans = input("\n  See all of this live — servers, decisions, evidence — in the "
                        "control panel? [Y/n] ")
        except (EOFError, KeyboardInterrupt):
            ans = "n"
        if ans.strip().lower() in ("", "y", "yes"):
            from .panel import serve as panel_serve
            panel_serve(port=7718, open_browser=True)
    else:
        print("\n  The control panel shows all of this live: mcpgawk panel")
    return rc


def _say_lock_hint() -> None:
    """W1 class H, H1 (FOUNDER 2026-11-24): on a personal macOS or Linux machine, recommend
    `mcpgawk approvals lock` (src/mcpgawk/lock_hint.py). Its own step, after the approve step:
    `_offer_approve_all` returns early when nothing is unapproved."""
    from .lock_hint import lock_hint
    hint = lock_hint()
    if hint:
        print(f"\n  {hint}")


def _org_login(args) -> int:
    """`mcpgawk org login|logout --plane URL` (oidc spec slice c). A person's: the caller already
    refused when it can see an agent or no terminal."""
    from . import approval_lock as al
    from . import org_approver as oa
    from . import org_login, org_plane, org_trust
    from .safe_http import RedirectRefused
    path = history.default_path()
    if not args.org_plane:
        print(f"mcpgawk org {args.action}: name your organisation's plane with --plane URL.", file=sys.stderr)
        return 2

    def unlock():
        return oa.unlock(path, al.read_passphrase("Approver passphrase: "))
    try:
        if args.action == "logout":
            signer, key_id = unlock()
            ended = org_login.logout(args.org_plane, path, signer, key_id)
            # APPROVED wording (FOUNDER 11 Dec 2026) (both)
            print("Signed out: the plane ended your sign-in." if ended else
                  "You were not signed in to that plane. Nothing changed.")
            return 0
        anchor = org_trust.read_org_anchor()
        # An anchor this machine does not trust is not "no anchor": sign-in is refused on it, never
        # sent on to "ask the person which provider" (a tampered anchor must not widen the choice).
        block = (anchor.oidc if anchor.status == "trusted" else
                 {"problem": anchor.why or "this machine does not trust it"} if anchor.status == "untrusted"
                 else None)
        got = org_login.login(args.org_plane, path, unlock=unlock, ask=al.ask, say=print, anchor_oidc=block)
        until = org_plane.local_time(float(got.get("expires") or 0))
        # APPROVED wording (FOUNDER 11 Dec 2026) (every line below)
        print(f"Signed in as {got.get('email') or 'an approver'} until {until}. You still need your "
              f"approver key and passphrase for every approval.")
        if got.get("moved_from"):
            print(f"Your sign-in now belongs to this approver key; it no longer works with key "
                  f"{got['moved_from']}.")
        return 0
    except al.NoTerminal:
        print(f"mcpgawk org {args.action}: there is no terminal to type the passphrase in. Run it "
              f"yourself, in your own terminal.", file=sys.stderr)
        return 4
    except org_login.LoginError as exc:
        print(f"mcpgawk org {args.action}: {exc}", file=sys.stderr)
        return 1
    except (oa.ApproverError, ValueError) as exc:
        print(f"mcpgawk org {args.action}: {exc}", file=sys.stderr)
        return 1
    except org_plane.PlaneError as exc:
        if exc.code == "sign-in-not-accepted":
            # Spec case 16: one sentence; the reason is in the plane's log. APPROVED wording (FOUNDER 11 Dec 2026)
            print(f"mcpgawk org login: sign-in was not accepted ({exc.detail}). Nothing changed. "
                  f"Your administrator can read the reason in the plane's log.", file=sys.stderr)
            return 1
        if exc.code == "sign-in-required":
            print(org_plane.sign_in_words(args.org_plane), file=sys.stderr)     # the one instruction, alone
            return 1
        print(f"mcpgawk org {args.action}: the plane refused ({exc.code}{': ' + exc.detail if exc.detail else ''}).",
              file=sys.stderr)
        return 1
    except RedirectRefused as exc:
        print(f"mcpgawk org {args.action}: {exc}.", file=sys.stderr)
        return 1
    except OSError as exc:
        # APPROVED wording (FOUNDER 11 Dec 2026)
        print(f"mcpgawk org {args.action}: could not reach the plane or the identity provider ({exc}). "
              f"Check your connection and the plane's address, then try again.", file=sys.stderr)
        return 1


def signed_list_line(out: dict) -> str:
    """What `org sign` says once the plane took the list. A renewal that approved nothing new says
    what it did (A9, demo fix batch 15 Dec 2026: it read "0 server(s) approved"), in the renewal
    words FOUNDER approved 15 Dec 2026: "renewed list version N with no new approvals"."""
    n = len(out.get("signed") or [])
    until = out.get("expires_at")
    if not n:
        return (f"✓ renewed list version {out.get('version')} with no new approvals. Valid until "
                f"{until}; machines take it with their next report.")
    return (f"✓ signed list version {out.get('version')}: {n} server{'' if n == 1 else 's'} "
            f"approved, valid until {until}. Machines take it with their next report.")


def _anchored_planes(anchor_file: str | None) -> set[str]:
    """The planes a trusted anchor names (B5 binding, review of 15 Dec 2026, M2): this machine's
    root-owned organisation anchor when it is trusted, and the "plane" of the --anchor document the
    approver named on the command line. Without a slash at the end; empty when neither names one."""
    planes: set[str] = set()
    try:
        from . import org_trust
        anchor = org_trust.read_org_anchor()
        if anchor.status == "trusted" and isinstance(anchor.plane, str) and anchor.plane:
            planes.add(anchor.plane.rstrip("/"))
    except Exception:                               # noqa: BLE001 - no anchor names no plane
        pass
    if anchor_file:
        try:
            import json as _json
            from pathlib import Path as _P
            doc = _json.loads(_P(anchor_file).read_text(encoding="utf-8"))
            plane = doc.get("plane") if isinstance(doc, dict) else None
            if isinstance(plane, str) and plane:
                planes.add(plane.rstrip("/"))
        except (OSError, ValueError):
            pass
    return planes


def _org_approver(args) -> int:
    """`mcpgawk org key create|sign|machines|inventory` — the approver's own machine (W5a; D2). A person's: the
    caller already refused when it can see an agent."""
    import json as _json
    from datetime import datetime, timezone
    from . import approval_lock as al
    from . import org_approver as oa
    from . import org_plane
    from .safe_http import RedirectRefused
    path = history.default_path()
    try:
        if args.action == "key":
            if args.org_sub != "create" or not args.org_key_id:
                print("mcpgawk org key: use `mcpgawk org key create --id <id>`.", file=sys.stderr)
                return 2
            # STDOUT IS THE JSON LINE ONLY: `org key create --id X > entry.json` is the documented
            # hand-over (docs/plane-self-hosting.md). Everything a person reads goes to stderr; the
            # passphrase itself is typed on the terminal (8 Dec 2026: three prose lines landed in
            # the file ahead of the JSON).
            print("Choose the passphrase that unlocks your approver key (at least "
                  f"{al.MIN_PASSPHRASE} characters). Never type it into an agent's chat.",
                  file=sys.stderr)
            first = al.read_passphrase("Approver passphrase: ")
            if al.read_passphrase("Again: ") != first:
                print("mcpgawk org key: the two passphrases differ. Nothing changed.", file=sys.stderr)
                return 1
            entry = oa.create(path, args.org_key_id, first, now=datetime.now(timezone.utc))
            print(f"Approver key written to {oa.approver_dir(path)} (encrypted with your passphrase).\n"
                  "Give your administrator this entry for the organisation anchor's \"keys\":",
                  file=sys.stderr)
            print(_json.dumps(entry))
            return 0
        if not args.org_plane and args.action in ("inventory", "machines"):
            # B5 (demo fix batch, 15 Dec 2026): the plane named last time, said out loud. Read-only
            # commands only, and (review of 15 Dec, M2) only when it is the plane a trusted anchor
            # names: this machine's root-owned organisation anchor, or the --anchor document the
            # approver named. plane.json sits where an agent could write it, and the requests carry
            # the approver's signature, which a planted plane could replay or answer with a made-up
            # fleet. `org sign` never uses it (that still needs --plane every time).
            remembered = oa.remembered_plane(path)
            if remembered:
                if remembered.rstrip("/") in _anchored_planes(args.org_anchor):
                    args.org_plane = remembered
                    print(f"Using the plane at {remembered} (named last time).", file=sys.stderr)
                else:
                    print(f"mcpgawk org {args.action}: name your organisation's plane with --plane "
                          f"URL. The plane named last time ({remembered}) is not the plane your "
                          f"organisation's anchor names, so it is not used.", file=sys.stderr)
                    return 2
        if not args.org_plane:
            print(f"mcpgawk org {args.action}: name your organisation's plane with --plane URL.",
                  file=sys.stderr)
            return 2
        signer, key_id = oa.unlock(path, al.read_passphrase("Approver passphrase: "))
        if args.action == "machines":
            ms = oa.machines(args.org_plane, signer, key_id)
            oa.remember_plane(path, args.org_plane)
            if args.org_json:
                print(_json.dumps({"machines": ms}))
                return 0
            for m in ms:
                changed = len(m.get("changes") or [])
                print(f"  {m.get('member') or m.get('hostname') or m.get('install_id', '')[:12]}  "
                      f"{m.get('os', '')} {m.get('version', '')}  list v{m.get('catalogue_version') or '-'}"
                      f"  {changed} changed")
            if not ms:
                print("  no machine has reported yet.")
            return 0
        anchor_doc = None
        if args.org_anchor:
            from pathlib import Path as _P
            anchor_doc = _json.loads(_P(args.org_anchor).read_text(encoding="utf-8"))
        if args.action == "inventory":
            from . import org_inventory
            inv = oa.inventory(args.org_plane, path, signer, key_id, anchor_doc=anchor_doc)
            oa.remember_plane(path, args.org_plane)
            if args.org_json:
                print(_json.dumps({k: inv[k] for k in ("servers", "unprotected_machines",
                                                       "silent_machines", "list_version",
                                                       "list_note", "machines")}, sort_keys=True))
            elif getattr(args, "org_csv", False):
                if inv["list_note"]:
                    print(inv["list_note"], file=sys.stderr)     # APPROVED wording (FOUNDER 8 Dec 2026) (org_approver)
                sys.stdout.write(org_inventory.csv_text(inv))
            else:
                for line in org_inventory.text_lines(inv):
                    print(line)
            return 0
        out = oa.sign(args.org_plane, path, signer, key_id, ask=al.ask, say=print,
                      renew=args.org_renew, anchor_doc=anchor_doc,
                      withdraw=getattr(args, "org_withdraw", None))
        oa.remember_plane(path, args.org_plane)
        if out.get("withdrawn"):
            names = ", ".join(out["withdrawn"])
            print("\n" + oa.WITHDRAWN.format(names=names, n=out["version"]))
        elif out["signed"] or (args.org_renew and out.get("expires_at") and out["version"]):
            print("\n" + signed_list_line(out))
        else:
            until = f" It is valid until {out['expires_at']}; `--renew` re-signs it." \
                if out.get("expires_at") else ""
            print(f"\nNothing was signed; the list is unchanged.{until}")
        return 0
    except al.NoTerminal:
        print(f"mcpgawk org {args.action}: there is no terminal to type the passphrase in. Run it "
              f"yourself, in your own terminal.", file=sys.stderr)
        return 4
    except (oa.ApproverError, ValueError) as exc:
        print(f"mcpgawk org {args.action}: {exc}", file=sys.stderr)
        return 1
    except org_plane.PlaneError as exc:
        if exc.code == "sign-in-required":
            print(org_plane.sign_in_words(args.org_plane), file=sys.stderr)     # the one instruction, alone
            return 1
        print(f"mcpgawk org {args.action}: the plane refused ({exc.code}{': ' + exc.detail if exc.detail else ''}).",
              file=sys.stderr)
        return 1
    except RedirectRefused as exc:
        # S3: before OSError, which it is. The plane answered, with a redirect we do not follow:
        # neither "could not reach" nor the plane's refusal.
        print(f"mcpgawk org {args.action}: {exc}.", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"mcpgawk org {args.action}: could not reach the plane ({exc}).", file=sys.stderr)
        return 1


#: A7 (demo fix batch, 15 Dec 2026; PROPOSED wording): configured servers no scan has measured.
#: Their calls are blocked like any unapproved server's, and `approve --fleet` alone does not
#: unblock them (a fleet entry with no baseline stays held), so the remedy is a scan first.
NOT_SCANNED_YET = ("Not scanned yet, so calls to these stay blocked until a scan measures them and "
                   "you approve them: {names}.")
NOT_SCANNED_YET_HOW = ("Run `mcpgawk scan` in your own terminal so it can measure them, then "
                       "`mcpgawk approve --fleet`.")


def _offer_approve_all() -> None:
    """Ask, after the scan result, whether to approve every server it found (W1 class G, §5 Q-A,
    FOUNDER 2026-11-22).

    With class G a server nobody approved is HELD on a personal machine, and a scan's first sighting
    is not an approval, so without this a developer who runs `mcpgawk` and opens their agent finds
    every MCP tool held. The scan result printed just above is what makes "yes" an informed
    approval rather than trust on first use. Yes runs `approve --fleet` (the same gated writer);
    default Yes. Asked on every bare run that leaves servers held, not only the first: a "no" is
    asked again next time, never turned into an approval.

    Run by an agent it is never asked and nothing is approved (`approval_blocked_reason`, the gate
    `approve` already uses); the agent reads what is printed, so it names no approval command and
    sends the person to their own terminal. Approving is not verifying: `_offer_verify` follows."""
    # PERSONAL machines only: class G holds there. A locked machine approves with the passphrase and
    # signs (`approve --list` names each); an organisation's approvals are its administrator's.
    from .guard_hook import _machine_mode
    if _machine_mode() != "personal":
        return
    store, err = _store_or_say_why()
    if err:
        return                                      # said already by the report's own warning
    try:
        found, _sources = discover_report()
    except Exception:                               # noqa: BLE001 - nothing configured is known
        found = {}
    # ONLY WHAT AN AGENT CONFIG NAMES (review 2026-11-23): `approve --fleet` covers those alone, so
    # one keypress never approves a sighting from an ad-hoc scan (which an agent can run).
    outside = set(history.outside_config(store, found))
    keys = [k for k in history.unapproved(store) if k not in outside]
    others = ", ".join(sorted(history.display_name(store, k) for k in outside))
    # A7: configured, and no scan has recorded them (not launched on a remote-only run, or waiting
    # on a sign-in). Nothing below named them, though their calls are blocked too.
    tracked = {str(a) for e in (store.get("servers") or {}).values() if isinstance(e, dict)
               for a in (e.get("aliases") or [])}
    unscanned = sorted(n for n in (found or {}) if n not in tracked)
    if not keys and not outside and not unscanned:
        return
    n = len(keys)
    names = ", ".join(history.display_name(store, k) for k in keys)
    servers = f"{n} server{'s' if n != 1 else ''}"
    blocked = history.approval_blocked_reason()
    # Read by an agent when one runs this: names no approval command (decision.py's rule).
    aside = (f"\n  Seen by a scan but not in any agent config — approve each by name if you mean "
             f"it: {others}." if outside else "")
    # WHETHER THEIR CALLS ARE BLOCKED is the guard hook's to say, read NOW: the hook install above
    # can fail for one agent, or all, and still reach here (FOUNDER, 6 Dec 2026, "Ok"; hold.py).
    # Where none is installed the sentences say hold.py's none-words; their composition around
    # the names is PROPOSED by Claude, NOT a founder decision.
    from . import hold
    cover = _cover_here()
    them = {hold.COVER_NONE: hold.NO_HOOK_THEM, hold.COVER_OTHER: hold.CANNOT_SAY_THEM}.get(cover)
    if unscanned:
        listed = ", ".join(unscanned)
        said = hold.blocked_here(NOT_SCANNED_YET.format(names=listed), cover,
                                 at="calls to these stay blocked",
                                 none=f"Not scanned yet: {listed}; {them}.",
                                 other=f"Not scanned yet: {listed}; {them}.")
        # Read by an agent when one runs this: no approval command then (decision.py's rule).
        print(f"\n  {said}" + ("" if blocked else f" {NOT_SCANNED_YET_HOW}"))
    if not keys and not outside:
        return
    if blocked or not (terminal.stdin_is_terminal() and sys.stdout.isatty()):
        if keys and blocked:
            said = hold.blocked_here(
                f"{servers} found ({names}). mcpgawk blocks their calls until the person at "
                f"this machine approves them, and approving is refused here: {blocked}",
                cover, at="mcpgawk blocks their calls",
                none=f"{servers} found ({names}); {them}. Approving is refused here: {blocked}",
                other=f"{servers} found ({names}); {them}. Approving is refused here: {blocked}")
            print(f"\n  {said}\n  Run `mcpgawk` in your own terminal to approve them.")
        elif keys:
            said = hold.blocked_here(
                f"{servers} found ({names}); their calls are blocked until you approve them.",
                cover, at="their calls are blocked",
                none=f"{servers} found ({names}); {them}.",
                other=f"{servers} found ({names}); {them}.")
            # A7: the one command, for the person at this machine (no agent reaches this branch).
            print(f"\n  {said} Run `mcpgawk approve --fleet` in your own terminal to approve them.")
        if aside:
            print(aside)
        return
    if outside:
        print(f"\n  Seen by a scan but not in any agent config — approve each by name if you mean "
              f"it (`mcpgawk approve <name>`): {others}.")
    if not keys:
        return
    said = hold.blocked_here(f"Every call to these is blocked until you approve them: {names}.",
                             cover, at="Every call to these is blocked",
                             none=f"{names}: {them}.", other=f"{names}: {them}.")
    print(f"\n  {said}\n"
          f"  claude.ai connectors are not included: allow each one by one with "
          f"`mcpgawk approve <name> --name-only`.")
    # WHAT A YES WOULD APPROVE, said BEFORE the question (6 Dec 2026: it came after the yes).
    prepared = _fleet_preview()
    if isinstance(prepared, int):
        return                                      # the reason is said; nothing is asked
    for line in prepared[1]:
        print(line)
    sys.stdout.flush()
    try:
        ans = input(f"  {servers} found. Approve all {n} now? [Y/n] ")
    except (EOFError, KeyboardInterrupt):
        ans = "n"
    if ans.strip().lower() not in ("", "y", "yes"):
        how = ("`mcpgawk approve --fleet` in your own terminal, or `mcpgawk approve <name>` for "
               "one.")
        print("  " + hold.blocked_here(
            f"Not approved. Calls to these {servers} are blocked until you approve them: run {how}",
            cover, at=f"Calls to these {servers} are blocked",
            none=f"Not approved; {them}. Run {how}", other=f"Not approved; {them}. Run {how}"))
        return
    if _approve_fleet(prepared) != 0:
        return                                      # refused, in its own words: nothing to add
    # SAY WHAT WAS APPROVED, not what was asked about. A configured server no scan has recorded
    # (not launched, or waiting on a sign-in) gets a fleet entry and no baseline: it stays held.
    after, _err = _store_or_say_why()
    left = [k for k in history.unapproved(after) if k not in outside]
    tracked_names = {str(a) for e in (after.get("servers") or {}).values() if isinstance(e, dict)
                     for a in (e.get("aliases") or [])}
    unmeasured = sorted(n for n in (found or {}) if n not in tracked_names)
    again = "run `mcpgawk` again once it can be scanned."
    if unmeasured:
        listed = ", ".join(unmeasured)
        print("  " + hold.blocked_here(
            f"Calls to these are still blocked, not measured by a scan yet: {listed}.",
            cover, at="Calls to these are still blocked",
            none=f"Not measured by a scan yet: {listed}; {them}.",
            other=f"Not measured by a scan yet: {listed}; {them}.")
            + f" There is nothing to approve until a scan records it; {again}")
    if left:
        listed = ", ".join(sorted(history.display_name(after, k) for k in left))
        print("  " + hold.blocked_here(
            f"Calls to these are still blocked: {listed}", cover,
            at="Calls to these are still blocked",
            none=f"{listed}: {them}", other=f"{listed}: {them}")
            + f" — a scan named it but recorded no tools to approve; {again}")


def _offer_verify(choice: str) -> None:
    """Ask, after the closing report, whether to watch what the servers actually do.

    [FOUNDER] 2026-10-20 ("ask after the aha"): verify ran unconditionally here since 0.1.14, and
    on a machine without Docker the first run's last word became a minute's wait and "this run is
    INCOMPLETE, not clean" (measured: the scan result lands at ~8 s, verify then times out at
    ~60 s). The first run now ends on protection being on; verify is one keypress away. Default
    is No, and No is SAID: checks stay on what servers declare until a verify run completes, the
    same posture `status` reports, so an absent verify never reads as a clean one.
    """
    if os.environ.get("MCPGAWK_NO_VERIFY") == "1":
        return
    if not (terminal.stdin_is_terminal() and sys.stdout.isatty()):
        print("  Behavioural verification SKIPPED — it launches every server and takes minutes, "
              "so it needs a terminal you can watch and interrupt.\n"
              "  Run `mcpgawk verify` to do it deliberately. This is not a clean result; it is "
              "no result.\n", file=sys.stderr)
        return
    try:
        ans = input("\n  Watch what they actually do? Each server runs in a sandbox, a few "
                    "minutes. [y/N] ")
    except (EOFError, KeyboardInterrupt):
        ans = ""
    if ans.strip().lower() in ("y", "yes"):
        _front_door_verify(choice)
    else:
        print("  Not now. Until `mcpgawk verify` finishes a run, checks cover what servers "
              "declare, not what they do.")


def _behaviour_tool_count() -> int:
    """Tools with observed behaviour in the profile, 0 on any failure — never raises."""
    try:
        from .guard_hook import behaviour_path
        raw = json.loads(behaviour_path().read_text(encoding="utf-8"))
        servers = raw.get("servers") if isinstance(raw, dict) else None
        if not isinstance(servers, dict):
            return 0
        return sum(len(v) for v in servers.values() if isinstance(v, dict))
    except Exception:  # noqa: BLE001 — a count, not a verdict
        return 0


def _front_door_verify(choice: str) -> None:
    """Behavioural verification as part of the default flow — the free tier's promise is what
    servers DO, and that must not require a second command (the product sentence says "on by
    default"). Never blocks protection: every failure here degrades to the name-only posture
    that `status` already reports honestly, and an incomplete run is recorded as INCOMPLETE,
    never as clean.

    Consent is the front door's own answer: local (stdio) servers are launched in the sandbox
    only under LAUNCH_ALL — the same yes that let the scan launch them. REMOTE_ONLY verifies
    remote servers only, which runs no code on this machine.
    """
    if os.environ.get("MCPGAWK_NO_VERIFY") == "1":
        return
    from . import verify as verify_mod
    reason = verify_mod.unavailable_reason()
    if reason is not None:
        print(f"\n  Behavioural verification skipped: {reason}")
        return
    run_id = None
    try:
        import json as _json
        import tempfile

        from . import discover, protect, runlog
        entries = discover.discover_servers()
        allowed: dict[str, dict[str, Any]] = {}
        for name, e in (entries or {}).items():
            if not isinstance(e, dict):
                continue
            if e.get("command"):
                if choice == protect.LAUNCH_ALL:
                    allowed[name] = {k: e[k] for k in ("command", "args", "env") if k in e}
            elif e.get("url"):
                allowed[name] = {k: e[k] for k in ("url", "headers") if k in e}
        if not allowed:
            print("\n  Behavioural verification: nothing verifiable under the current consent —"
                  "\n  local servers are only launched after your yes. Re-run `mcpgawk` in a"
                  "\n  terminal to include them.")
            return
        # "in the sandbox" was printed here for weeks while nothing requested one (HANDOFF 38c).
        # --isolate is passed below; the engine itself announces, per server, when it has to
        # degrade (no Docker / uncontainerizable command) — so this line can promise the REQUEST
        # and let the engine report what actually ran.
        print(f"\n  Verifying what {len(allowed)} server(s) actually DO — container isolation is"
              f"\n  requested, and the engine reports per server if it must run without it"
              f"\n  (observed behaviour, not declared — a few minutes; Ctrl-C skips)…")
        run_id = runlog.start_run("verify", target="fleet")
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False,
                                         prefix="mcpgawk-frontdoor-") as fh:
            _json.dump({"mcpServers": allowed}, fh)
            cfg = fh.name
        try:
            # 60s, not 600. This is the FRONT DOOR: a budget it cannot honestly promise turns a
            # slow fleet into a ten-minute silence. Overrunning is already handled honestly —
            # verify_mod.run returns 4 and the run is recorded INCOMPLETE below — so a short
            # budget costs a truthful "did not finish", while a long one costs the user ten
            # minutes and still tells them nothing. `mcpgawk verify` is where you ask for the
            # long run; MCPGAWK_VERIFY_TIMEOUT still overrides for anyone who wants it here.
            timeout = float(os.environ.get("MCPGAWK_VERIFY_TIMEOUT", "60"))
            # Same evidence contract as the panel (see run_verify_fleet): every run archives the
            # engine's per-attempt audit stream in its own directory, never overwritten.
            from time import gmtime, strftime

            from .panel import behaviour_profile_path
            audit_args: list[str] = []
            try:
                run_dir = (behaviour_profile_path().parent / "verify-runs"
                           / strftime("%Y-%m-%dT%H-%M-%SZ", gmtime()))
                # secure_dir, not mkdir: this directory holds every reproduction attempt's audit
                # log. Plain mkdir left it 0755 (28 of them on the founder's machine, measured
                # 2026-08-13) while `~/.mcpgawk` and `~/.gawk` are both 0700.
                from .state import secure_dir
                secure_dir(run_dir.parent)   # mkdir(parents=True) leaves PARENTS at the default mode
                secure_dir(run_dir)
                audit_args = ["--audit-log", str(run_dir / "audit.jsonl")]
            except OSError:
                audit_args = []  # read-only HOME: run without the archive rather than not at all
            rc = verify_mod.run([cfg, "--isolate", *audit_args], timeout=timeout)
        finally:
            try:
                os.unlink(cfg)
            except OSError:
                pass
        if rc in (0, 1, 2):
            # Report what the profile actually CONTAINS, not that the run finished: a run that
            # completed against auth walls records nothing, and "recorded" with an empty profile
            # is exactly the swallowed-ambiguity this codebase forbids everywhere else.
            # rc 2 is the engine's completed-but-partial code (its exitCode contract: a server
            # error, a check that never finished, or an unenumerated dynamic-dispatch catalog),
            # not a crash — the engine has already named each unverified server just above.
            # Branding the whole run "did NOT complete" discarded behaviour that WAS recorded,
            # and one dead endpoint in any agent's config made every scan on that machine
            # read as an error forever.
            observed_tools = _behaviour_tool_count()
            runlog.finish_run(run_id,
                              runlog.INCOMPLETE if rc == 2
                              else runlog.FINDINGS if rc == 1 else runlog.OK,
                              {"servers": len(allowed), "observed_tools": observed_tools,
                               "front_door": True})
            partial = ("\n  PARTIAL — some server(s)/check(s) could not be verified (named"
                       "\n  above); their checks stay name-only." if rc == 2 else "")
            if observed_tools:
                print(f"  Observed behaviour recorded for {observed_tools} tool(s) — decisions"
                      f"\n  now rest on what servers DO. See `mcpgawk status`.{partial}")
            else:
                print("  The run completed but OBSERVED NOTHING (commonly auth walls or servers"
                      "\n  that would not exercise). Checks stay name-only, and `mcpgawk status`"
                      f"\n  says so honestly.{partial}")
        elif rc in (4, 130):
            runlog.finish_run(run_id, runlog.INCOMPLETE, {"rc": rc, "front_door": True})
            why = "skipped by you" if rc == 130 else "timed out"
            print(f"  Behavioural verification {why} — INCOMPLETE, so checks stay name-only"
                  "\n  until `mcpgawk verify` finishes a run. `mcpgawk status` says so honestly.")
        else:
            runlog.finish_run(run_id, runlog.ERROR, {"rc": rc, "front_door": True})
            print("  Behavioural verification did NOT complete — checks stay name-only."
                  "\n  That posture is reported honestly in `mcpgawk status`.")
    except Exception as exc:  # noqa: BLE001 — verification must never break protection
        # CLOSE THE RUN. An exception here left it "running…" in `mcpgawk runs` and status for ever
        # (W45, Windows laptop 2026-11-22). The error is recorded with its type and message.
        try:
            if run_id is not None:
                runlog.finish_run(run_id, runlog.ERROR,
                                  {"error": f"{type(exc).__name__}: {exc}"[:400], "front_door": True})
        except Exception:                          # noqa: BLE001 - never mask the original failure
            pass
        print(f"\n  Behavioural verification errored ({type(exc).__name__}) — checks stay"
              "\n  name-only; protection is unaffected.")


class _Sighting(NamedTuple):
    """What recording one measured server produced. Returned so a caller can RENDER what it wrote —
    a sighting that lands silently is indistinguishable from one that never landed."""
    key: str
    previous: dict | None
    report: Any
    reidentified_from: str | None
    #: True when this server appeared after the fleet approval and its sighting was kept WITHOUT
    #: becoming a baseline. `previous is None` alone cannot tell that from a first sighting.
    appeared: bool = False


def _with_org_ref(snap, entry: dict[str, Any]):
    """An AD-HOC scan (`--http`/`--sse`/`--stdio`) measured without `probe.probe`: stamp the
    nameless server's organisation identity from what was typed, as `probe` does for a config entry,
    so an approver who scans ad hoc matches a laptop's config entry for the same server."""
    from dataclasses import is_dataclass, replace
    from .probe import _org_ref
    if not is_dataclass(snap):
        return snap
    return replace(snap, org_ref=_org_ref(snap, entry))


def _collisions(snaps, configured=()) -> set[str]:
    """The identity keys that more than one recordable server asserts — ONE rule for every
    recording path. Two config entries asserting the same name would otherwise overwrite each
    other's history every scan (drift flaps forever); where a scan sees a collision, those entries
    stay distinct by their config identity (`legacy_key_for`). The sign-in re-probe used to skip
    this and key by the asserted name alone, so two auth-gated servers sharing a name keyed
    differently depending on which path measured them (recorded 2026-08-27, fixed 2026-09-03).

    A configured sibling that did NOT answer this time still counts, by what the store says it
    asserts (`history.stored_assertions`): counting only the siblings that answered put an entry
    on `mcp:<name>` whenever its twin failed and on its config identity whenever both answered,
    three records for one server on the founder's machine (spec-stable-entry-key C3, 14 Dec 2026).
    `configured`: every configured entry name, beyond the snapshots given."""
    seen: dict[str, int] = {}
    answered: set[str] = set()
    for sn in snaps:
        if history.should_record(sn):
            k = history.key_for(sn)
            seen[k] = seen.get(k, 0) + 1
            answered.add(sn.name)
    quiet = ({sn.name for sn in snaps} | set(configured or ())) - answered
    if quiet and seen:
        try:
            servers = history.load(history.default_path()).get("servers") or {}
        except Exception:                           # noqa: BLE001 - this scan's siblings still count
            servers = {}
        for name in quiet:
            for k in history.stored_assertions(servers, name):
                if k in seen:
                    seen[k] += 1
    return {k for k, n in seen.items() if n > 1}


#: PROPOSED (third review, 13 Dec 2026): one server whose sighting cannot be recorded.
RECORD_FAILED_WORDS = ("mcpgawk: could not record {name} ({why}); the other servers were "
                       "recorded. mcpgawk blocks every call to {name} until a scan records it: "
                       "run `mcpgawk scan` again, and if it fails again, check that {name} starts "
                       "and answers.")


#: PROPOSED (third review, round 2, 13 Dec 2026): `--no-track` records nothing, so nothing is held.
MEASURE_FAILED_WORDS = ("mcpgawk: could not check {name} ({why}); the other servers were "
                        "scanned.")


def _measure_each(snaps: list, *, track: bool, now: str, alias_of=None,
                  configured=()) -> tuple[list, list]:
    """`(snaps, measurements)` with every server that could not be measured left out, said, and
    (when the scan records) marked as a failed record, so its guard row goes unverified until a
    scan records it (third review, round 2, 13 Dec 2026). The measuring step sat outside the
    per-server catch: one raise there ended the scan for every server."""
    kept, measured = [], []
    for sn in snaps:
        try:
            m = measure(sn)
        except Exception as e:                      # noqa: BLE001 - one server, never the scan
            if track:
                try:
                    alias = alias_of(sn) if alias_of is not None else None
                    # The key the scan would have recorded it under: the same collision set.
                    history.mark_record_failed(
                        history.entry_key(history.load(history.default_path()), sn, alias,
                                          _collisions(snaps, configured=configured)),
                        history.default_path(), now)
                except Exception:                   # noqa: BLE001 - the words still say it
                    pass
            words = RECORD_FAILED_WORDS if track else MEASURE_FAILED_WORDS
            print(words.format(name=_cut(drift._one_line(str(sn.name)), 80),
                               why=_cut(drift._one_line(type(e).__name__), 60)),
                  file=sys.stderr)
            continue
        kept.append(sn)
        measured.append(m)
    return kept, measured


def _record_sighting(sn, m, *, now: str, collided=frozenset(),
                     alias: str | None = None, hold: bool = False,
                     launch: str | None = None) -> "_Sighting | None":
    """One server's recording, never the scan's end (third review, 13 Dec 2026): a sighting that
    cannot be recorded leaves that server's guard row unverified and the scan goes on with the
    others. Until then one raise stopped the recording of every later server, and the failed
    server's row kept saying ok. See `_record_sighting_unguarded` for the writer itself.

    `launch`: `history.launch_digest` of the entry a PERSON's scan started (plane phase 2, item
    B). The 15-minute job passes none, so it never refreshes the digest it is compared against."""
    try:
        return _record_sighting_unguarded(sn, m, now=now, collided=collided, alias=alias, hold=hold,
                                          launch=launch)
    except Exception as e:                          # noqa: BLE001 - one server, never the scan
        try:
            key = history.entry_key(history.load(history.default_path()), sn, alias, collided)
            history.mark_record_failed(key, history.default_path(), now)
        except Exception:                           # noqa: BLE001 - the words still say it
            pass
        print(RECORD_FAILED_WORDS.format(name=_cut(drift._one_line(str(sn.name)), 80),
                                         why=_cut(drift._one_line(type(e).__name__), 60)),
              file=sys.stderr)
        return None


def _record_sighting_unguarded(sn, m, *, now: str, collided=frozenset(),
                               alias: str | None = None, hold: bool = False,
                               launch: str | None = None) -> "_Sighting | None":
    """THE single writer for a measured server. Every path that MEASURES must come through here.

    WHY IT IS A FUNCTION AND NOT A LOOP BODY (found 2026-08-27, on the founder's own machine). The
    scan had two places that produce a Measurement: the main pass, and the re-probe after a batched
    sign-in. Only the first recorded. So a server behind OAuth — measured for 22 seconds, 28 tools,
    19 leak paths, rendered as REVIEW — wrote NOTHING, and the next run reported "no drift" because
    no comparison had happened. The measurement existed; nobody's job was to persist it.

    Note what did NOT catch it: every invariant in this repo guards a WRITE — `approve`, `record`,
    and the assignment that moves an approved baseline. A path that never calls the writer is
    invisible to a write-side gate; you cannot enumerate a missing call by scanning for the call.
    (Do not spell that assignment literally anywhere in this file: the writer-gate invariant matches
    raw lines, so quoting its marker in prose reports this function as a baseline writer. It caught
    exactly that on 2026-08-27 — a false positive, and the safe direction for it to fail in.)
    Hence its mirror,
    `tests/test_every_measurement_is_recorded.py`, and hence one recorder rather than two loops.

    Returns None when the probe errored — recording an errored probe would write an empty tool list
    as the truth.
    """
    if not history.should_record(sn):
        return None
    # Read-the-baseline and write-the-current under ONE lock (history.record). Split across a
    # load()/save() pair, two concurrent scans each diff against a baseline the other has already
    # replaced, and one server's drift history is silently lost.
    current = drift.build_record(sn, m, measured_at=now)
    store, _store_err = history.load_checked(history.default_path())
    if _store_err and os.path.exists(history.default_path()):
        # Every recording path comes through here (the main pass and the batched sign-in pass):
        # never record over a store that exists and cannot be read (review I2). The main pass
        # says so once and fails the scan.
        return None
    # ONE key rule for every writer (spec-stable-entry-key, 14 Dec 2026): the entry and the store
    # decide, not which siblings answered this scan nor whether a scan or wrap is writing.
    asserted = history.key_for(sn, target=alias)
    key = history.entry_key(store, sn, alias, collided)
    # `migrate_from` carries every key this server could already be recorded under — the legacy
    # `transport:name` variants (B3), the un-discriminated `mcp:<asserted>` from before the login
    # joined the identity, and `credential_shed_keys` for the reverse move made on 2026-08-27, when
    # a machine-attached OAuth token stopped counting as identity. The fix for silent baseline
    # resets must not itself cause one, in any direction.
    migrate_keys = tuple(history.legacy_identity_keys(sn)) + history.credential_shed_keys(
        store, key, sn.name)
    if key != asserted and (alias or sn.name) in (
            ((store.get("servers") or {}).get(asserted) or {}).get("aliases") or []):
        # KEPT APART FROM A RECORD THIS ENTRY WAS JUDGED BY (review M2b): OUR key changed, the
        # server did not, so the entry takes that record's approval with it (copied while the
        # record still serves other names) and any change is drift against it, never a first
        # sighting.
        migrate_keys = migrate_keys + (asserted,)
    # C2 — a server that changes the name it ASSERTS gets a new key, and a new key is a first
    # sighting, which is silence. Check before recording, or the entry we would be comparing
    # against is the one we just created.
    was = history.identity_change(store, key, sn.name)
    if was in migrate_keys:
        # OUR key scheme changed, the server did not. `record` adopts that exact record below, so
        # the baseline DOES carry over — announcing "identifies itself as a DIFFERENT server … its
        # baseline does not carry over" would be a false alarm that fires once for every
        # credentialled server on upgrade, and it would be untrue.
        was = None
    elif was is not None and history.same_surface(store, was, current):
        # AUTH STATE IS NOT A RENAME (measured on the founder's kite, 2026-09-15). A remote not
        # signed in advertises no `serverInfo.name`, so it keys by config name (`stdio:kite`)
        # rather than its asserted name (`mcp:Kite MCP Server`) and `identity_change` sees a "new"
        # server. But the tool surface is identical to the approved baseline (same pin), so nothing
        # was rug-pulled behind the changed name. Carry the baseline over and stay silent about
        # identity. A rename WITH a changed surface (a different pin) is NOT caught here and still
        # fires the alarm below — the pin equality is the whole discriminator.
        migrate_keys = migrate_keys + (was,)
        was = None
    # `alias` names the record for an AD-HOC target (`_adhoc_name`); a config scan's label IS
    # the config name, so the default stands there.
    # `org`: a nameless server's organisation identity (URL or package digest; FOUNDER 9 Dec 2026),
    # only for a key that is not the server's own asserted name.
    previous = history.record(key, current, migrate_from=migrate_keys, alias=alias or sn.name,
                              adopt_first=not hold,
                              org=None if key.startswith("mcp:") else getattr(sn, "org_ref", None),
                              split_of=asserted if key != asserted else None, converge=True,
                              judged_by=asserted if key != asserted else None, launch=launch)
    # Held: kept, not adopted. Read back rather than inferred from `hold`, because `record` also
    # holds a server that was ALREADY awaiting approval whatever this caller passed.
    held_now = previous is None and key in history.held(history.load())
    report = drift.compare(previous, current)
    if report is not None:
        # The store read above already holds this key's approval, unless `record` just adopted it
        # from a migrated key; only then is a second read needed.
        known = key in (store.get("servers") or {})
        _st = store if known else history.load()
        # ONE rule, in history: it decides "fleet" for a first sighting a later fleet approval
        # accepted, for every surface at once (e2e, 2026-10-05).
        report.baseline_origin = history.baseline_origin(_st, key)
    return _Sighting(key=key, previous=previous, report=report, reidentified_from=was,
                     appeared=held_now)


def with_stored_login(entry: dict) -> dict:
    """The same entry, carrying the bearer token this machine already holds for it.

    Module-level and named so it can be tested against the shape a config actually produces. It
    was previously a closure that did not exist at all: `as_authenticated_remote` was written and
    unit-tested and called by NOTHING, so a completed sign-in stored a token no scan ever read.

    A local server is returned untouched — there is nothing to attach and nothing to leak.
    """
    try:
        from . import credentials as _credentials
        from . import remote_login as _rl
        if entry.get("command") and not _rl.wrapped_remote_url(entry):
            return entry
        cfg = _rl.as_authenticated_remote(entry)
        if not cfg:
            return entry
        merged = dict(entry)
        merged.update(cfg)
        merged["headers"] = {**(entry.get("headers") or {}), **cfg["headers"]}
        # A STRING marker, not the provider object: entries are copied and compared. The probe
        # builds the refresh-only provider from it, so an expired access token is refreshed
        # with the stored refresh token instead of being sent stale (notion, 2026-09-03).
        merged["_refreshable_login"] = cfg["url"]
        # The attached token must NOT become part of this server's identity. The store key carries
        # `credentials.fingerprint`, which hashes `headers` — so without this line an OAuth refresh
        # re-keys the server, and a re-keyed server is a first sighting, which is silence. Measured
        # on notion 2026-08-27: dc5a20f0a98b -> 479090bf5998 across one refresh. Pin what the CONFIG
        # declares; a token this machine fetched for itself says nothing about which account the
        # config points at.
        merged[_credentials.IDENTITY_AS_DECLARED] = _credentials.material(entry)
        # WHICH sign-in this token came from. Deliberately NOT part of the identity the key is
        # built from — see ServerSnapshot.login_id — but recorded, so a scan taken through a
        # DIFFERENT sign-in than the approved baseline says so instead of silently reusing it.
        from .probe import LOGIN_ID_KEY as _lid
        merged[_lid] = _rl.stored_login_id(cfg["url"])
        return merged
    except Exception:                              # noqa: BLE001 — a scan must survive this
        return entry


def _scan_target(raw: list[str]) -> str | None:
    """What this scan was pointed at, for the run log's `target` column. A fleet scan (no explicit
    transport flag) legitimately has no single target and records None rather than inventing one."""
    for flag in ("--stdio", "--http", "--sse", "--only"):
        if flag in raw:
            i = raw.index(flag)
            if i + 1 < len(raw):
                return f"{flag.lstrip('-')}:{raw[i + 1]}"
    # A config path is a target too: `scan nc.json` is not a fleet-wide scan of this machine.
    # (`--only kite` was recorded as "fleet-wide" on the Evidence page, 2026-09-03.)
    skip = False
    for a in raw[1:]:
        if skip:
            skip = False
            continue
        if a in _SCAN_TAKES_VALUE:
            skip = True                       # a --header value can contain `/` — never a target
            continue
        if not a.startswith("-") and (a.endswith(".json") or a.endswith(".toml") or "/" in a):
            return f"config:{a}"
    return None


_SCAN_TAKES_VALUE = {"--header", "--only", "--oauth-client-id", "--oauth-client-secret-env",
                     "--oauth-redirect-uri", "--stdio", "--http", "--sse", "--timeout"}


#: Set by the scan body when it measured nothing although there was something to measure (no
#: consent, or the only config unreadable). Exit 1 carries that to CI; this carries it to the run
#: log, which otherwise reads a non-zero exit as `findings` (0.1.90 walk, 2026-11-16).
_SCAN_MEASURED_NOTHING: list[bool] = []


def _org_member(args) -> int:
    """`mcpgawk org member LABEL | --clear` (FOUNDER 9 Dec 2026 "1 yes"): set, change or clear the
    label on a machine that already joined, without the enrolment key. What leaves the machine
    changes, so it is the person's decision exactly as the join is: no agent session, a question on
    the terminal only, and the screen says what is sent and to which plane first."""
    from . import history, org, org_send
    err = "mcpgawk org member:"
    label = args.org_sub
    if (label is None) == (not args.org_clear):
        # PROPOSED wording
        print(f"{err} give the label (an email or a name), or --clear to remove it.", file=sys.stderr)
        return 2
    if label is not None:
        why = org.member_problem(label)
        if why:
            # PROPOSED wording
            print(f"{err} {why}. Nothing changed.", file=sys.stderr)
            return 2
        label = label.strip()
    new = "" if args.org_clear else label
    # PROPOSED wording
    blocked = history.approval_blocked_reason("Changing the label your organisation sees")
    if blocked:
        # PROPOSED wording
        print(f"{err} refusing — {blocked}", file=sys.stderr)
        return 4
    doc = org.joined()
    if doc is None:
        # PROPOSED wording
        print(f"{err} this machine has not joined an organisation, so there is no label to "
              "change. `mcpgawk org join --member LABEL` joins with one.", file=sys.stderr)
        return 1
    managed = org_send.managed_member()
    if managed:
        # PROPOSED wording
        print(f"{err} your organisation sets the label on this laptop ({managed}) through its "
              "device management, so it cannot be changed here. Your IT team changes it.",
              file=sys.stderr)
        return 1
    plane = org_send.plane()
    if plane is None:
        # PROPOSED wording
        print(f"{err} {org_send.NO_PLANE} Nothing changed.", file=sys.stderr)
        return 3
    now = str(doc.get("member") or "")
    if new == now:
        # PROPOSED wording
        print(f"  the label is already {now or 'not set'}. Nothing changed.")
        return 0
    # PROPOSED wording
    print(f"\n  Your label in this machine's reports to your organisation's plane, {plane}:\n"
          f"    now:   {now or 'none'}\n"
          f"    after: {new or 'none'}\n"
          "\n  Everything else in the report stays as it is. See it any time:  "
          "mcpgawk org report --print\n")
    # PROPOSED wording
    question = "  Clear the label? [y/N] " if not new else "  Send this label from now on? [y/N] "
    if not org._confirm(question):
        # PROPOSED wording
        print("  label not changed. Nothing was stored.")
        return 1
    org.set_member(new)
    if new:
        # PROPOSED wording
        print(f"  label set to {new}. The next report carries it (within 15 minutes; "
              "`mcpgawk org send` sends one now).")
    else:
        # PROPOSED wording
        print("  label cleared. Reports carry no label from the next one on.")
    return 0


def _org(args) -> int:
    """`mcpgawk org join | leave | status | send`, and the approver's key, sign and machines."""
    from . import history, org
    if args.action == "status":
        # The four checks (org_ticks, FOUNDER 2026-12-07 "1 and 2", item 2) are said whether or
        # not this machine joined: a and b are about this machine's agents. PROPOSED by Claude,
        # NOT a founder decision: their place here and the --json shape.
        from . import org_send, org_ticks
        doc = org.joined()
        when = org_ticks.now()                      # one injected clock for every check (lapse N8)
        checks = org_ticks.ticks(now=when)
        # Licence lapse slice 4: the last reply's unsigned `expired` and the stored list's dates.
        # Said, never acted on (N6). FOUNDER "yes" 8 Dec 2026 (lapse words):
        # the --json keys licence_lapsed, renews_at and list_expiry.
        st = org_send.state() if doc is not None else {}
        lapsed = (st.get("expired") is True) if "expired" in st else None
        expiry = org_ticks.list_expiry(now=when)
        if args.org_json:
            import json as _json
            print(_json.dumps({"joined": doc is not None, "ticks": checks, "licence_lapsed": lapsed,
                               "renews_at": st.get("renews_at") or None, "list_expiry": expiry},
                              sort_keys=True))
            return 0
        if doc is None:
            print("  organisation: not joined. This machine reports to nobody.")
            if org_send.off_ignored():
                print(f"    {org_send.OFF_IGNORED_WORDS}")       # plane phase 2, D8 (S11)
            print("\n".join(org_ticks.lines(checks)))
            return 0
        last = (time.strftime("%Y-%m-%d %H:%M", time.localtime(float(st["last_sent"])))
                if st.get("last_sent") else "never")
        print(f"  organisation: joined {doc.get('joined_at', '')} with key {doc.get('key_id')}\n"
              f"    names of changed tools: {'yes' if doc.get('tool_names') else 'no'} · "
              f"hostname: {'yes' if doc.get('hostname') else 'no'} · "
              f"label: {org_send.member_label(doc) or 'no'}\n"
              f"    last report sent: {last}")
        if org_send.off_ignored():
            print(f"    {org_send.OFF_IGNORED_WORDS}")           # plane phase 2, D8 (S11)
        cover = _org_cover_here()
        said = org_send.notice(always=True, cover=cover)
        if said:
            print(f"    {said}")
        if lapsed and expiry is not None:
            print(f"    {org_ticks.LAPSED_PAST_THE_GRACE if expiry['state'] == 'past-grace' else org_ticks.LAPSED_KEEPS_THE_LIST}")
        # Past the grace, notice() may already say every call is blocked (in place of "Protection
        # here is unchanged"): said once.
        if expiry is not None and not (expiry["state"] == "past-grace"
                                       and org_ticks.past_grace_words(cover, now=when) in said):
            print(f"    {org_ticks.expiry_words(expiry, cover)}")
        if not org.sends_checks(doc):
            # Joined before the report carried the checks: said here, and sent from the next
            # report once a PERSON has seen it (FOUNDER 2026-12-07, option "a"). Not from an agent
            # session: seeing it there is not the person seeing it.
            print(f"    {org.CHECKS_NOTICE}")
            if history.approval_blocked_reason("Agreeing to send the checks") is None:
                org.remember(checks=True,
                             checks_seen_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
            else:
                print("    They start once you run `mcpgawk org status` yourself, in your own "
                      "terminal.")
        if not org.unchecked_notice_seen(doc):
            # Joined before the screen named the servers never checked: the same rule as the
            # checks above (FOUNDER 8 Dec 2026, 1b). A managed join made before is told here too,
            # when a person runs this on it; it already sends them (org.sends_unchecked, FOUNDER
            # 9 Dec 2026 "b"), so it is never told they wait for the person.
            print(f"    {org.UNCHECKED_NOTICE}")
            if history.approval_blocked_reason("Agreeing to send the servers not checked") is None:
                org.remember(unchecked=True,
                             unchecked_seen_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
            elif not org.sends_unchecked(doc):
                print("    They start once you run `mcpgawk org status` yourself, in your own "
                      "terminal.")
        print("\n".join(org_ticks.lines(checks)))
        return 0
    if args.action == "send":
        from . import org_send
        out = org_send.send(force=True)
        words = {"sent": "  report sent to your organisation.",
                 "not-joined": "  not joined: nothing was sent. `mcpgawk org join` starts it.",
                 "off": "  sending is switched off (MCPGAWK_NO_ORG_SEND): nothing was sent.",
                 "too-soon": "  a report was sent less than a minute ago; nothing more was sent.",
                 "another-copy": "  the report was not accepted.",
                 "refused": "  the report was not accepted.", "failed": "  the report could not be sent.",
                 "no-plane": f"  {org_send.NO_PLANE} Nothing was sent."}
        if out.get("off_ignored"):
            print(f"  {org_send.OFF_IGNORED_WORDS}")             # plane phase 2, D8 (S11)
        print(words.get(out["result"], "  the report could not be sent."))
        for line in out.get("hooks_set_up") or []:
            print(f"  {line}")
        said = org_send.notice(always=True, cover=_org_cover_here())
        if said and out["result"] != "sent":
            print(f"  {said}")
        return 0 if out["result"] in ("sent", "too-soon") else 1
    if args.action == "member":
        return _org_member(args)
    if args.action == "login" and getattr(args, "org_login_status", False):
        # A read: no key, no passphrase, no browser. Each plane is asked whether the session this
        # machine keeps a handle for is still open.
        from . import org_login
        for line in org_login.status_lines(history.default_path(), check=org_login.plane_says_live):
            print(line)
        return 0
    # Joining decides what leaves this machine; leaving removes oversight. Both are a person's.
    blocked = history.approval_blocked_reason({
        "join": "Joining an organisation", "leave": "Leaving your organisation",
        "key": "Making an approver key", "sign": "Signing your organisation's list",
        "machines": "Managing your organisation's machines",
        "inventory": "Managing your organisation's machines",
        # APPROVED wording (FOUNDER 11 Dec 2026) (both): oidc spec N7, case 14: before any browser opens.
        "login": "Signing in as an approver", "logout": "Signing out as an approver",
    }.get(args.action, history.MOVING_THE_BASELINE))
    if blocked:
        # "sign in" / "sign out" for these two only: the other actions keep their own word.
        doing = {"login": "sign in", "logout": "sign out"}.get(args.action, args.action)
        print(f"mcpgawk org: refusing to {doing} — {blocked}", file=sys.stderr)
        return 4
    if args.action in ("login", "logout"):
        return _org_login(args)
    if args.action in ("key", "sign", "machines", "inventory"):
        return _org_approver(args)
    if args.action == "leave":
        from . import org_send as _os_
        if _os_.managed_enrolment_key():
            # D3: device management enrolled this laptop; leaving here would be undone by the next
            # report, so it is refused and the person told who decides.
            print("mcpgawk org leave: this laptop was enrolled by your organisation's device "
                  "management, so it reports while it stays enrolled. Your IT team removes it.",
                  file=sys.stderr)
            return 1
        # Spec slice e, J1 (PROPOSED wording): the row stays, and keeps counting, until the admin removes it.
        print("  left the organisation: this machine reports to nobody now. Its last report stays on "
              "your organisation's page until the admin removes it." if org.leave()
              else "  organisation: not joined, nothing to leave.")
        return 0
    from .terminal import clean_secret
    if args.org_stdin:
        key = clean_secret(sys.stdin.readline())
    else:
        from . import approval_lock
        try:
            key = clean_secret(approval_lock.read_passphrase("Organisation key (hidden): "))
        except approval_lock.NoTerminal:
            print("mcpgawk org: there is no terminal to type the key into. Pipe it with "
                  "`--stdin` from your own terminal.", file=sys.stderr)
            return 4
    if org.key_id(key) is None:
        print("mcpgawk org: that is not an organisation key (it should start with gawkorg.). "
              "Nothing was stored.", file=sys.stderr)
        return 2
    from . import org_send as _os
    if _os.endpoint() is None:
        print(f"mcpgawk org: {_os.NO_PLANE} Nothing was stored and nothing was sent.",
              file=sys.stderr)
        return 3
    # The screen names the label the reports will carry: the anchor's when it sets one
    # (org_send.member_label), never a --member the reports would not send.
    member = _os.managed_member() or args.member
    print(org.what_is_sent(tool_names=args.tool_names, hostname=args.hostname, member=member))
    if not org._confirm("  Join and report to this organisation? [y/N] "):
        print("  not joined. Nothing was stored and nothing was sent.")
        return 1
    doc = org.join(key, tool_names=args.tool_names, hostname=args.hostname, member=member)
    from . import org_send
    first = org_send.send(force=True)
    if first["result"] == "sent":
        print(f"  joined with key {doc['key_id']}: connected. This machine now reports every 15 "
              "minutes while the background check runs.")
    elif first["result"] == "off":
        print(f"  joined with key {doc['key_id']}. Sending is switched off on this machine "
              "(MCPGAWK_NO_ORG_SEND), so nothing was sent.")
    else:
        print(f"  joined with key {doc['key_id']}, but the first report did not go through.")
    # The first check set this machine's own hook up for the organisation, if it needed it.
    for line in first.get("hooks_set_up") or []:
        print(f"  {line}")
    if first.get("refusal") == "machine-removed":
        # Spec slice e, J5: joining again does not undo the admin's removal.
        print(f"  {org_send.REJOIN_REMOVED_WORDS.replace('{id12}', org_send._id12())}")
    elif first["result"] not in ("sent", "off") or first.get("joined_as_new"):
        said = org_send.notice(always=True, cover=_org_cover_here())
        if said:
            print(f"  {said}")
    return 0


def main(argv: list[str] | None = None) -> int:
    """Entry point. Wraps the real dispatch in a run-log record so `mcpgawk runs` can answer "what
    did I scan, when, and how did it go" — see runlog.py for why that record has to exist here in
    the free layer rather than in the paid pillars.

    Wrapping at the boundary rather than at each `return` is deliberate: the scan path has four
    exit points plus exceptions, and threading a close call through all of them is exactly how a
    history ends up with runs that silently never closed.
    """
    from . import console as _console
    _console.utf8_streams()   # W3: UTF-8 and plain \n on every system (mcpgawk/console.py)
    # Line-buffer stdout even when it is a pipe. Python block-buffers off a TTY, so a run that is
    # killed — by a timeout, by Ctrl-C, by CI — discards everything it had already produced. That
    # is how a bare `mcpgawk` came to look like it hung in total silence while it had in fact
    # printed the banner and the entire scan table: 3376 bytes, sitting in an 8 KiB buffer that
    # was never flushed. Work done but not shown is indistinguishable from work not done.
    # `reconfigure` is TextIOWrapper-only: a replaced or detached stdout (tests, embedding) may not
    # have it at all. Asked for by name rather than caught after the fact, so the absence is a
    # branch the reader and the type checker can both see.
    reconfigure = getattr(sys.stdout, "reconfigure", None)
    if callable(reconfigure):
        try:
            reconfigure(line_buffering=True)
        except ValueError:                # a detached buffer — nothing to line-buffer
            pass

    # The MCP SDK logs child-cleanup warnings WITH exc_info (terminate_posix_process_tree's
    # killpg can hit EPERM on macOS process groups), and this CLI configures no handlers, so
    # Python's last-resort handler printed the full traceback into the founder's first-run
    # banner — twice, 2026-08-15. The one-line fact stays ("No permission to signal …; waiting
    # for it to exit anyway" is honest and complete); the stack frames are for us, not the
    # operator's terminal. Filter on the handler, not the logger: the record is emitted by a
    # CHILD logger and propagated records skip ancestor loggers' filters.
    import logging as _logging
    if _logging.lastResort is not None and not any(
            type(f).__name__ == "_SdkCleanupNoise" for f in _logging.lastResort.filters):
        class _SdkCleanupNoise(_logging.Filter):
            def filter(self, record: _logging.LogRecord) -> bool:
                if record.name.startswith("mcp"):
                    record.exc_info = None
                    record.exc_text = None
                    # D15 (2026-09-25): the SDK also logs ADVICE written for SDK users — "Redirect
                    # to <url> not followed; use that URL as the endpoint if it is the intended
                    # server" — and on svelte that URL was a docs page. Our reader is not an SDK
                    # user: say what happened in mcpgawk's words, never the SDK's instruction.
                    msg = record.getMessage()
                    moved = re.search(r"Redirect to (\S+) not followed", msg)
                    if moved:
                        record.msg = ("mcpgawk: the server redirected its event stream to %s — "
                                      "not followed; the scan result below says what was measured")
                        record.args = (moved.group(1).rstrip(";,."),)
                    elif msg.startswith(("Encountered SSE exception", "Unexpected content type")):
                        # The failed attempt is already named in the scan result — the content
                        # type included (T1, 2026-09-25: one stray line per tried path, after it).
                        return False
                    elif msg.startswith("Session termination failed"):
                        # The server declined our session-close DELETE after the scan finished
                        # (coingecko, 404). Nothing was lost and nothing is for the reader to do.
                        return False
                return True
        _logging.lastResort.addFilter(_SdkCleanupNoise())

    try:
        try:
            return _main_body(argv)
        finally:
            # Flush INSIDE the guard: the broken pipe usually surfaces at the final flush, which
            # otherwise happens at interpreter exit where nothing can catch it. This also runs
            # for argparse's SystemExit (`--version`, `--help`), the two commands most piped.
            # Under pythonw (the Windows 15-minute task) there is NO stdout: sys.stdout is None,
            # and this flush made every run exit 1 after its work was done (laptop round 11,
            # 2026-11-27: Task Scheduler "Last Result 1" on every tick).
            if sys.stdout is not None:
                sys.stdout.flush()
    except BrokenPipeError:
        # `mcpgawk --version | head -1` closed the pipe after one line; the second line raised
        # here and the interpreter's exit flush raised AGAIN as "Exception ignored … Broken pipe".
        # A closed reader is the reader's business: point stdout at nowhere and leave quietly.
        try:
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        except OSError:
            pass
        return 0


def _main_body(argv: list[str] | None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    if not raw or raw[0] != "scan":
        code = _dispatch(argv)
        if not _prints_only(raw):
            _staleness_advisory()
        return code

    # `--no-track` means "measure but write nothing" — the run log included. It is the flag the
    # registry crawl runs under, on a read-only rootfs, where opening the run log produced
    # "run log close failed (OperationalError: disk I/O error)" beside the server's own stderr
    # and was once read as an instrument crash ([FOUNDER 2026-09-05] ledger 113, brief §1d).
    # Reading help stays a run, labelled as help ([FOUNDER 2026-09-25] "keep the row, label it", D18).
    if "--no-track" in raw:
        code = _dispatch(argv)
        _staleness_advisory()
        return code

    code = _tracked_scan(raw, argv)
    _staleness_advisory()
    return code


def _tracked_scan(raw: list[str], argv: list[str] | None = None) -> int:
    """Run `scan` with `raw` and RECORD it in the run log. Used by `mcpgawk scan` and by the scan
    bare `mcpgawk` performs: that one bypassed main() and was never recorded, so `status` showed an
    older run as the last one (W25, Windows laptop 2026-11-22)."""
    argv = raw if argv is None else argv
    # Cheap, and it keeps the timeline honest: a scan killed by Ctrl-C last week should not still
    # read as "in progress" today.
    runlog.reconcile_stale()
    run_id = runlog.start_run("scan", _scan_target(raw))
    # WHO RAN THIS. Twenty `scan` runs exiting via SystemExit in two days sat in the founder's
    # real registry with no way to tell a person's `scan --help` from a process spawning the
    # binary (2026-09-03). The parent pid and the first argv tokens (redacted, values of
    # value-taking flags never included) answer that from the record itself.
    from .redact import redact as _redact
    _who = {"ppid": os.getppid(),
            "argv": _redact(" ".join(a for a in raw[:4] if not a.startswith("http"))) or ""}
    _SCAN_MEASURED_NOTHING.clear()
    try:
        code = _dispatch(argv)
    except SystemExit as exc:
        # `scan --help` / an argparse refusal exit through here. Code 0 is not an error — it was
        # recorded as `error · SystemExit: 0` on the Evidence page (2026-09-03) — and a usage
        # error is the caller's, not the tool's.
        _code = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 2)
        runlog.finish_run(run_id, runlog.OK if _code == 0 else runlog.INCOMPLETE,
                          {"exit_code": _code, "usage": _code != 0,
                           "help": _code == 0 and bool({"-h", "--help"} & set(raw)), **_who})
        raise
    except BaseException as exc:                       # noqa: BLE001 - recorded, then re-raised
        runlog.finish_run(run_id, runlog.ERROR,
                          {"error": f"{type(exc).__name__}: {exc}", **_who})
        raise
    # Non-zero here means the scan RAN and something wants attention (findings, a caveat, drift) —
    # a crash would have raised. Calling that `error` would make every drift detection look like a
    # tool failure in the timeline.
    # A scan that measured nothing found nothing because it looked at nothing: incomplete, never
    # `findings`, whatever else the exit code carries.
    if code and _SCAN_MEASURED_NOTHING:
        runlog.finish_run(run_id, runlog.INCOMPLETE,
                          {"exit_code": code, "measured_nothing": True, **_who})
    else:
        runlog.finish_run(run_id, runlog.FINDINGS if code else runlog.OK,
                          {"exit_code": code, **_who})
    return code


def _write_bytes_to_stdout(data: bytes) -> None:
    """The bytes as they are. A text stream on Windows would turn CRLF into CR CR LF, and an ASCII
    one would fail on a path outside ASCII. A stream with no byte layer gets the text."""
    sys.stdout.flush()
    raw = getattr(sys.stdout, "buffer", None)
    if raw is None:
        sys.stdout.write(data.decode("utf-8"))
        return
    raw.write(data)
    raw.flush()


def _prints_only(raw: list[str]) -> bool:
    """`org managed-files --print`: its output is a payload an administrator saves or pipes on, so
    the run asks the network nothing and writes no file (phase 3, item A)."""
    return raw[:2] == ["org", "managed-files"] and "--print" in raw


def _staleness_advisory() -> None:
    """One stderr line when this install is stale (journey plan: every run, cached, never
    load-bearing). Belt and braces around a module that already swallows everything: the hint
    must never cost the run it rides on."""
    try:
        from . import staleness

        line = staleness.advisory()
        if line:
            print(line, file=sys.stderr)
    except Exception:  # noqa: BLE001
        pass


def _print_held_change(shown: str, key: str, held: dict, report) -> None:
    """A server back to its approved form after a change since approval: say so, show the change it
    made, and how to accept it. What the guard does to its calls meanwhile is hold.py's answer."""
    at = str(held.get("measured_at") or "")[:10] or "an earlier scan"
    print(f"\n  ⚠ {shown}: matches your baseline now, but it CHANGED on {at} and changed back "
          f"since. {_hold_words(key)}. What it changed to:")
    print(drift.render(shown, report, cover=_cover_here()))
    _print_accept(key)


#: The could-not-scan failures a second try can change: nothing answered, it answered too late,
#: or it started and failed. Not a sign-in (the sign-in offer asks about those), and not a stale
#: entry, a refused launch or a URL that is not MCP: trying again finds the same thing.
ASK_WHAT_NEXT_KINDS = frozenset({"unreachable", "timed-out", "connect-failed", "nothing-listening",
                                 "host-not-found", "server-error", "server-failed"})


def _a_person_to_ask(args) -> bool:
    """True only when a person at a terminal can answer a question.

    Nobody to ask: `--json` / `--fleet-json` (stdout is for a program), `--yes` (non-interactive,
    the same meaning the sign-in offer gives it), stdin or stderr not a terminal, or an agent
    session — the markers and the process-ancestry check the approval gate uses, through
    `history.approval_evidence`. The CI hatch is not read here: it waives approvals, not this."""
    if getattr(args, "json", False) or getattr(args, "fleet_json", False) \
            or getattr(args, "yes", False):
        return False
    try:
        if not (terminal.stdin_is_terminal() and sys.stderr.isatty()):
            return False
    except (AttributeError, ValueError, OSError):
        return False
    return bool(history.approval_evidence("cli").get("person_present"))


def _shown(text: str | None) -> str:
    from .redact import redact, redact_urls_in_text
    return redact(redact_urls_in_text(text)) or ""


def _could_not_scan_reason(snap: ServerSnapshot) -> str:
    """The short reason on the prompt's first line, from what the probe already said."""
    if snap.error_kind == "timed-out":
        m = re.search(r"within (\d+)s", snap.error or "")
        return f"no answer within {m.group(1)}s" if m else "no answer within the time budget"
    first = (snap.error or "").splitlines()[0] if snap.error else ""
    return _shown(first.rstrip(":").split(" — ")[0].strip()) or "it did not answer"


def _prompt_name(name: str, entry: dict) -> str:
    """A configured server by its name; an ad-hoc one (`cli-http`) by what was typed, redacted."""
    if not name.startswith("cli-"):
        return name
    from .redact import redact_url_for_display
    if entry.get("url"):
        return _shown(redact_url_for_display(str(entry["url"])))
    if entry.get("command"):
        return _shown(shlex.join([str(entry["command"]), *(str(a) for a in entry.get("args") or [])]))
    return name


def _could_not_scan_details(snap: ServerSnapshot, entry: dict) -> list[str]:
    """What is already known about the failure. Never the entry itself: it holds headers, env
    and stored sign-ins. Everything printed goes through the redactor."""
    from .redact import redact_url_for_display
    lines = [f"    kind:       {snap.error_kind}", f"    transport:  {snap.transport}"]
    if entry.get("url"):
        lines.append(f"    url:        {_shown(redact_url_for_display(str(entry['url'])))}")
    if entry.get("command"):
        argv = [str(entry["command"]), *(str(a) for a in entry.get("args") or [])]
        lines.append(f"    command:    {_shown(shlex.join(argv))}")
    lines.append("    error:")
    lines += [f"      {ln}" for ln in (_shown(snap.error) or "no detail").splitlines()]
    return lines


def _what_next() -> str:
    """Ask once. EOF, Ctrl-C or an unreadable stdin is [s]: never hang, never crash."""
    print("\n  What next?\n"
          "    [r] try again\n"
          "    [s] skip it and finish the scan\n"
          "    [d] show why it failed\n"
          "  > ", end="", file=sys.stderr, flush=True)
    try:
        return input().strip().lower()
    except (EOFError, KeyboardInterrupt, OSError):
        print(file=sys.stderr)
        return "s"


def _ask_what_next(snaps: list, entries: dict, args) -> list:
    """FOUNDER 2026-11-16: a server that could not be scanned, with a person at the terminal,
    stops the scan and asks retry / skip / details. Nobody to ask: `snaps` back untouched, which
    is exactly the scan before this existed. Skipping keeps the failure, so the exit code is 1 as
    it always was — skipping never turns it into a pass."""
    rescan = getattr(args, "_rescan", None) or {}

    def stuck(sn: ServerSnapshot) -> bool:
        return sn.is_failure and sn.error_kind in ASK_WHAT_NEXT_KINDS and sn.name in rescan

    todo = [i for i, sn in enumerate(snaps) if stuck(sn)]
    if not todo or not _a_person_to_ask(args):
        return snaps
    snaps = list(snaps)
    for i in todo:
        name = snaps[i].name
        shown = _prompt_name(name, entries.get(name) or {})
        print(f"\n  {shown}   could not scan — {_could_not_scan_reason(snaps[i])}",
              file=sys.stderr)
        while True:
            answer = _what_next()
            if answer == "s":
                break
            if answer == "d":
                print("\n".join(_could_not_scan_details(snaps[i], entries.get(name) or {})),
                      file=sys.stderr)
                continue
            if answer != "r":
                print("  Type r, s or d.", file=sys.stderr)
                continue
            print(f"  Trying {shown} again…", file=sys.stderr, flush=True)
            try:
                snaps[i] = asyncio.run(rescan[name]())
            except KeyboardInterrupt:
                # Ctrl-C while it waits is [s]: keep the first failure and finish the scan.
                print(f"\n  Stopped. {shown} stays not scanned.", file=sys.stderr)
                break
            if not stuck(snaps[i]):
                if not snaps[i].is_failure:
                    print(f"  {shown} answered this time.", file=sys.stderr)
                break
            print(f"\n  {shown}   could not scan — {_could_not_scan_reason(snaps[i])}",
                  file=sys.stderr)
    return snaps


def _scan_failed(labels: list, drift_reports: dict, reidentified: dict) -> bool:
    """The scan's exit-code decision — one answer for --json, --fleet-json and the terminal view.

    A CI gate reads this exit code, so the decision was under test only by a source grep for a
    substring of this file, which passes even when the logic is deleted. Extracted so a test can
    DRIVE it with real labels.

    Exit non-zero on any of: a live (un-muted) bounded_signal on any server — the injection-finding
    case that used to exit 0 and pass every gate built on it; a probe caveat; drift; or a
    re-identified server (which produces no DriftReport — "nothing to compare" is not "nothing
    wrong", the exact evasion a renamed server uses). A finding the user explicitly MUTED is
    excluded: that is their decision, not ours."""
    def _live(lab: dict) -> bool:
        # config:* findings are deliberately excluded from the exit decision: unpinned is the
        # ecosystem's README default, so failing CI on it would train people onto --no-signals —
        # which silences the injection findings this exit exists for (configcheck.py's contract).
        return any(not s.get("muted")
                   for s in (lab["x-mcpgawk"].get("bounded_signals") or [])
                   if not (s.get("kind") or "").startswith("config:"))

    return (any(lab["x-mcpgawk"].get("caveats") for lab in labels)
            or any(_live(lab) for lab in labels)
            or bool(drift_reports) or bool(reidentified))


def _unshown_exit_reasons(labels: list, shown: dict[str, str]) -> list[str]:
    """What sets the exit code, named as the exit reason under the fleet table.

    Since 2026-11-10 the rows carry these too (fleet._exit_reason_bits), so `--fleet-json` and the
    IDE see them; this line stays because it says why the exit code is 1 and where to look next.

    A row names a probe failure (its state), injection and secret findings (counted on the row),
    and a dynamic catalog (INCOMPLETE). Everything else `_scan_failed` counts — a live signal of any
    other kind (tool-name shadowing, a server-card mismatch, hidden characters) or a caveat on a
    server that answered (a corrected transport) — left the row reading CLEAN while the scan exited
    1: "2 servers — 2 clean", exit 1, the cause only under --detail (walk, 2026-10-05).
    Returns one "<servers>: <reason>" per distinct reason, servers sharing a reason grouped."""
    by_reason: dict[str, list[str]] = {}
    for lab in labels:
        x = lab["x-mcpgawk"]
        if x.get("is_failure"):
            continue
        name = shown.get(lab["name"], lab["name"])
        reasons = list(x.get("caveats") or [])
        for s in x.get("bounded_signals") or []:
            kind = s.get("kind") or ""
            if (s.get("muted") or kind.startswith(("config:", "secret:", "dispatch:"))
                    or is_instruction_finding(kind)):
                continue
            reasons.append(f"{signal_lead(kind)} {s.get('tool', '?')}")
        for r in dict.fromkeys(reasons):
            by_reason.setdefault(r, []).append(name)
    return [f"{', '.join(sorted(set(names)))}: {r}" for r, names in by_reason.items()]


def _dispatch(argv: list[str] | None = None) -> int:
    # Intercept the paid capabilities BEFORE argparse: their arguments are the pillar's own, and
    # the free parser must not try to validate them.
    raw = list(sys.argv[1:] if argv is None else argv)
    # FREE, and dispatched before argparse for the same reason the paid capabilities are: the
    # engine owns its own flags and the free parser must not try to validate them.
    if raw and raw[0] == "verify":
        from .verify import run as run_verify
        return run_verify(raw[1:])
    if raw and raw[0] in PLATFORM_CAPABILITIES:
        return _run_platform_capability(raw[0], raw[1:])
    if raw and raw[0] in WITHDRAWN_CAPABILITIES:
        # The same hand-over as a paid capability (one import across the licence wall, not a
        # second): with the Platform installed the answer comes from there.
        return _run_platform_capability(raw[0], raw[1:])
    if raw and raw[0] in ACCOUNT_COMMANDS:
        return _run_account_command(raw[0], raw[1:])
    if raw and raw[0] in PLATFORM_COMMANDS:
        return _run_platform_command(raw[0], raw[1:])
    # THE FRONT DOOR. Typing the tool's own name used to print a usage block and exit 2 — an error
    # message as the first thing a new user sees. A usage block is what you print when you cannot
    # tell what someone wants; here we can: they want to be protected. See protect.py.
    if not raw:
        return _protect()

    p = build_parser()
    args = p.parse_args(argv)

    if args.cmd == "org" and args.org_sub is not None:
        # The second word is `create` after `key` and the label after `member`; nowhere else.
        if args.action == "key" and args.org_sub != "create":
            p.error("org key: the only sub-command is create")              # PROPOSED wording
        if args.action not in ("key", "member"):
            p.error(f"org {args.action} takes no further word")              # PROPOSED wording

    if args.cmd == "baseline":
        return _baseline(args)

    if args.cmd == "changes":
        return _changes(args)

    if args.cmd == "approve":
        return _approve(args)

    if args.cmd == "approvals":
        return _approvals(args)

    if args.cmd == "wrong":
        return _wrong(args)

    if args.cmd == "skills":
        return _skills(args)

    if args.cmd == "demo":
        from .demo import run_demo
        return run_demo(sandbox=args.sandbox, clean=args.clean)

    if args.cmd == "mcp":
        from .mcp_server import main as mcp_main
        return mcp_main([])

    if args.cmd == "panel":
        from .panel import serve as panel_serve
        return panel_serve(port=args.port, open_browser=not args.no_open)

    if args.cmd == "decide":
        from .decide import serve
        return serve(port=args.port, open_browser=not args.no_open)

    if args.cmd == "wrap":
        _named = [v for v in (args.install, args.uninstall) if v not in (None, _WRAP_NO_SERVER)]
        _asked = args.install is not None or args.uninstall is not None
        if args.all_servers or (_asked and not _named):
            if args.install is not None and args.uninstall is not None:
                print("mcpgawk wrap: choose --install or --uninstall, not both", file=sys.stderr)
                return 2
            if not _asked:
                print("mcpgawk wrap: --all goes with --install or --uninstall", file=sys.stderr)
                return 2
            if _named:
                print(f"mcpgawk wrap: name one server ({_named[0]}) or pass --all, not both",
                      file=sys.stderr)
                return 2
            if not args.all_servers:
                print("mcpgawk wrap: name the server, or pass --all for every local server",
                      file=sys.stderr)
                return 2
            from .wrap import install_all as _wrap_install_all
            _code = _wrap_install_all(undo=args.uninstall is not None, dry_run=args.dry_run,
                                      client=args.client).code
            if args.install is not None and not args.dry_run and _code == 0:
                # Turned on by the person's own command: an earlier "no" at the first run no
                # longer stands.
                from . import protect as _protect_mod
                _protect_mod.clear_wrap_declined()
            return _code
        if args.install or args.uninstall:
            from .wrap import install as _wrap_install
            return _wrap_install(args.install or args.uninstall,
                                 undo=bool(args.uninstall), dry_run=args.dry_run,
                                 client=args.client)
        from .wrap import run as _wrap_run
        _argv = list(getattr(args, "command", None) or [])
        if _argv and _argv[0] == "--":
            _argv = _argv[1:]
        return _wrap_run(_argv, name=args.name)

    if args.cmd == "status":
        from .status import collect, collect_and_render, to_json
        if getattr(args, "json", False):
            import json as _json
            print(_json.dumps(to_json(collect()), indent=2, sort_keys=True))
        else:
            print(collect_and_render())
        return 0

    if args.cmd == "checkup":
        from .checkup import run as _checkup
        return _checkup(output=args.output, note=args.note, assume_yes=args.yes,
                        strict=args.strict)

    if args.cmd == "report":
        from .report import run as _report
        return _report(output=args.output, note=args.note, strict=args.strict)

    if args.cmd == "runs":
        return _runs(args)

    if args.cmd == "org" and args.action == "managed-files":
        # Printing only: placing it under the system folder is an administrator's step (S6).
        from . import org_managed
        if args.org_check and args.org_print:
            print("mcpgawk org managed-files: use --print or --check, not both.", file=sys.stderr)
            return 2
        form = args.org_form or "file"
        if args.org_form and (args.org_check or not args.org_print):
            # Approved 26 Dec 2026 (the founder's "Yes")
            print("mcpgawk org managed-files: --form goes with --print. Nothing was printed.",
                  file=sys.stderr)
            return 2
        if args.org_agent == "codex" and form != "file":
            print(org_managed.CODEX_HAS_NO_FORM_WORDS.format(form=form), file=sys.stderr)
            return 2
        if args.org_check:
            # Runs the PLACED file's hook once (org_check, FOUNDER 2026-12-07 option A).
            from . import org_check
            return org_check.check(args.org_agent)
        if not args.org_print:
            print("mcpgawk org managed-files: add --print to see the file, or --check to test the "
                  "one placed on this machine. Nothing is written.", file=sys.stderr)
            return 2
        # A machine-wide file naming a Python another account cannot run blocks every MCP call
        # there with a bare "Permission denied" (measured 2026-12-10): refused, exit 3 ("could
        # not"), as --check says for a hook that cannot run.
        refused = org_managed.refusal(args.org_agent, form=form)
        if refused:
            print(refused, file=sys.stderr)
            return 3
        if args.org_agent == "codex":
            sys.stdout.write(org_managed.codex_text())
            print(org_managed.codex_notes(), file=sys.stderr)
            return 0
        if form != "file":
            # Phase 3, item A: the same settings in a higher-ranked source's own form. Built in
            # full before a byte is printed, so a form that cannot be built prints nothing.
            try:
                payload = org_managed.form_bytes(form)
            except ValueError as exc:
                print(org_managed.form_refusal(form, str(exc)), file=sys.stderr)
                return 3
            _write_bytes_to_stdout(payload)
            print(org_managed.form_notes(form), file=sys.stderr)
            return 0
        sys.stdout.write(org_managed.text())
        print(org_managed.notes(), file=sys.stderr)
        return 0
    if args.cmd == "org" and args.action != "report":
        return _org(args)

    if args.cmd == "org":
        if not args.org_print:
            print("mcpgawk org report: add --print to see the report this machine sends. "
                  "`mcpgawk org send` sends one now.", file=sys.stderr)
            return 2
        import json as _json

        from . import org, org_report, org_send
        # A joined machine prints what IT would send: the options chosen at join, plus any flag
        # given now. The key is never part of the report.
        chosen = org.joined() or {}
        print("This is what this machine would report. Nothing was sent.\n")
        print(_json.dumps(org_report.build(
            tool_names=args.tool_names or bool(chosen.get("tool_names")),
            hostname=args.hostname or bool(chosen.get("hostname")),
            # The anchor's label wins over the flag too: it is what would be sent.
            member=org_send.managed_member() or args.member or org_send.member_label(chosen),
            member_source=org_send.member_source({"member": args.member} if args.member else chosen),
            # Not joined: a join now shows the checks, so they would be sent.
            checks=org.sends_checks(chosen) if chosen else True,
            # ...and the servers never checked, once the plane's last reply said it takes them.
            unchecked=(org.sends_unchecked(chosen) and org_send.plane_accepts("unchecked"))
            if chosen else True), indent=2, sort_keys=True))
        return 0

    if args.cmd == "install-node":
        from .node_runtime import install_node

        path, message = install_node(assume_yes=args.yes)
        print(("✓ " if path else "mcpgawk install-node: ") + message,
              file=sys.stdout if path else sys.stderr)
        # 3, not 1: "could not install" must never share an exit code with "installed, and
        # something about it was wrong". Same vocabulary as verify's could-not-run.
        return 0 if path else 3

    if args.cmd == "guard":
        from .guard import main as guard_main

        rest = [args.action]
        if args.settings:
            rest += ["--settings", args.settings]
        if args.strict:
            rest.append("--strict")
        if args.no_strict:
            rest.append("--no-strict")
        if args.agent:
            rest += ["--agent", args.agent]
        if args.watch_install:
            rest.append("--install")
        if args.watch_remove:
            rest.append("--remove")
        return guard_main(rest)

    # No args at all is VALID: it means "discover and scan everything on this machine". _run handles
    # the nothing-found message and default-deny consent before launching any discovered stdio server.
    try:
        snaps, entries, skipped = asyncio.run(_run(args))
    except _StopRun:
        return 2        # a usage problem (--only typo, unset secret env), already explained on stderr
    # FOUNDER 2026-11-16: a server that could not be scanned stops the scan and asks the person
    # what next — retry, skip or details — before anything is measured, recorded or printed.
    snaps = _ask_what_next(snaps, entries, args)
    snaps, measurements = _measure_each(
        snaps, track=bool(getattr(args, "track", False)),
        now=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        alias_of=lambda sn: _adhoc_name(sn.name, entries.get(sn.name)), configured=entries)
    # Cross-server signals need all snapshots together; merge into each involved server's signals.
    # Two DISTINCT techniques, both requiring the whole inventory:
    #   name-collision      — two servers expose the same tool name (one shadows the other)
    #   cross-server-ref    — a server's description instructs the agent about ANOTHER server's tool
    #                         (Invariant E002). The names differ; the danger is server A rewriting how
    #                         the agent uses server B's trusted tool.
    shadow: dict = {} if args.no_signals else inventory_shadowing(snaps, entries)
    labels = [_label_for(sn, m, entries.get(sn.name) or {}, args, shadow)
              for sn, m in zip(snaps, measurements)]

    # WHICH SERVERS ARE REFUSING US FOR CREDENTIALS. A failed probe never reaches history
    # (should_record drops it), so without this the one fact a UI needs to offer a sign-in —
    # the server answered 401/403 — dies with the scan. Rewritten wholesale so an offer never
    # outlives the problem it was made about.
    try:
        from . import remote_login as _rl
        _needs = {}
        for _sn, _lab in zip(snaps, labels):
            if (_lab.get("x-mcpgawk") or {}).get("error_kind") == "auth-required":
                _url = str((entries.get(_sn.name) or {}).get("url") or "")
                if _url:
                    _needs[_sn.name] = _url
        # Bound the clearing to what this run actually probed. A one-URL scan must not speak for
        # servers it never looked at.
        _rl.record_auth_needed(_needs, scanned={_sn.name for _sn in snaps})
    except Exception:                               # noqa: BLE001 — bookkeeping never costs a scan
        pass

    # Findings the human marked wrong (`mcpgawk wrong`): mark them muted — NEVER remove them —
    # so every renderer, JSON included, shows them as 'muted by you' rather than absent.
    try:
        _mark_muted_findings(labels)
    except Exception:                               # noqa: BLE001 — display state, never costs a scan
        pass

    # --track: record locally and diff against the last sighting (rug-pull detection).
    drift_reports: dict[str, drift.DriftReport] = {}
    scan_cover = _lazy_cover()              # for drift.render's "calls are blocked" line
    # name -> the store key, so a drift block can print the exact `approve` command: the name shown
    # for an ad-hoc scan ("cli-stdio") is deliberately not resolvable (new-developer walk, 2026-09-26).
    drift_keys: dict[str, str] = {}
    seen_keys: dict[str, str] = {}          # every server recorded this run -> its store key
    pin_notes: dict[str, str] = {}          # servers whose pin this build cannot compare
    new_baselines: list[str] = []
    reidentified: dict[str, str] = {}
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    # THE FLEET CHECK. Only on a discovery run — an explicit config or URL is not "your fleet".
    appeared, fleet_since = _appeared_this_run(args, entries, skipped)
    held_names: dict[str, str] = {}          # appeared name -> what happened to its baseline
    store_unreadable: str | None = None      # review I2: set when the store exists but cannot be read
    if args.track:
        # Keying on the server's asserted identity (so a rename can't orphan a baseline) means two
        # config entries for the SAME server collapse onto one key. Left alone they overwrite each
        # other's history every scan and drift flaps forever — and a false alarm that fires every
        # run trains the user to ignore the one signal that matters. Where a scan sees a collision,
        # keep those entries distinct by their config identity instead.
        collided = _collisions(snaps, configured=entries)
        # AN UNREADABLE STORE IS NOT AN EMPTY ONE (review I2, 2026-11-12). `record` loads through
        # `history.load`, which reads a corrupt file as {}: every server then looked like a first
        # sighting, its CURRENT tools became the approved baseline, drift was never reported and
        # the scan exited 0. Checked once, before anything is written: nothing is recorded over a
        # store that exists and cannot be read, and the scan fails.
        _store_path = history.default_path()
        _store_err = (history.load_checked(_store_path)[1]
                      if os.path.exists(_store_path) else None)
        if _store_err:
            store_unreadable = _store_err
            print(f"mcpgawk: the baseline store could not be read ({_store_err}). Nothing was "
                  f"recorded: recording over it would make every server's current tools its new "
                  f"baseline, and a change since your approval would never be reported."
                  + ("" if history.WINDOWS_ELEVATED_HINT in _store_err else
                     f" Restore {_store_path} from its backup or .corrupt-* copy, then scan again."),
                  file=sys.stderr)
        for sn, m in (() if _store_err else zip(snaps, measurements)):
            seen_now = _record_sighting(sn, m, now=now, collided=collided,
                                        alias=_adhoc_name(sn.name, entries.get(sn.name)),
                                        hold=sn.name in appeared,
                                        # the launch line as this scan started it (item B, Q14)
                                        launch=_CONFIGURED_LAUNCH.get(sn.name))
            if seen_now is None:
                continue          # an errored probe would record an empty tool list as the truth
            if seen_now.reidentified_from:
                reidentified[sn.name] = seen_now.reidentified_from
            if sn.name in appeared:
                # A changed target can reach a server whose asserted identity already HAS a
                # baseline; that record stays and drift is measured from it. Say which.
                held_names[sn.name] = ("no baseline recorded" if seen_now.appeared else
                                       "the server it reaches already had a baseline, and "
                                       "changes are measured from that")
            if seen_now.previous is None and not seen_now.appeared:
                new_baselines.append(sn.name)
            seen_keys[sn.name] = seen_now.key
            if seen_now.report and seen_now.report.any:
                drift_reports[sn.name] = seen_now.report
                drift_keys[sn.name] = seen_now.key
            if seen_now.report and seen_now.report.pin_not_compared:
                # Kept OUTSIDE drift_reports on purpose: a pin that could not be compared is not
                # drift, and putting it there would restore the false alarm being removed. But it
                # must not vanish either — `no change since your baseline` would then cover a run
                # that skipped the exact anchor, which is this product's failure mode.
                pin_notes[sn.name] = seen_now.report.pin_not_compared

    # THE LATCH, said where a person looks. A server back to its approved form after a change since
    # approval matches its baseline now, so it has no drift report, but the guard still holds the
    # tools that changed and `status`/`approve --list` list it. Without this, scan printed
    # "✓ no change since your baseline" under status's "changed — blocked; Review: mcpgawk scan"
    # (measured 2026-10-08). Same exit as drift: an unanswered change is not a clean run.
    held_changes: dict[str, tuple] = {}
    to_review: int | None = None             # of drift_reports, what `approve --list` lists
    if seen_keys:
        _st = history.load()
        if drift_reports:
            _pending = set(history.pending(_st))
            to_review = sum(1 for _nm in drift_reports if drift_keys.get(_nm) in _pending)
        for _nm, _k in seen_keys.items():
            if _nm in drift_reports:
                continue
            _held = history.held_sighting(_st, _k)
            if _held is None or history.sighting_to_review(_st, _k) is not _held:
                continue
            _rep = drift.compare(history.approved(_st, _k), _held)
            if _rep is not None and _rep.any:
                held_changes[_nm] = (_k, _held, _rep)
    # Drift must reach the MACHINE-READABLE output and the exit code, not only the pretty print.
    # A rug-pull that a CI job can't see is a rug-pull that ships: `--json` consumers and pipeline
    # gates were previously blind to it.
    for lab in labels:
        rep = drift_reports.get(lab["name"])
        if rep:
            d = asdict(rep)
            d["rug_pull"] = bool(rep.changed)   # same item, rewritten description — the signature
            d["hostile"] = rep.hostile          # injection signature or capability escalation
            # A refused baseline has EMPTY diff lists, so `rug_pull`/`hostile` both read false —
            # calm, for a server nothing was compared against. A CI gate keying on those fields
            # would pass while the exit code says otherwise. Say plainly that no comparison
            # happened, so a consumer can distinguish "checked, clean" from "not checked".
            d["compared"] = rep.unreadable is None
            # A forward MCP revision is a migration, not drift (DriftReport.protocol_migration);
            # the fleet row needs the same answer the exit code used (review N5).
            d["protocol_migration"] = rep.protocol_migration
            lab["x-mcpgawk"]["drift"] = d
        if lab["name"] in pin_notes:
            # The terminal says "nothing itemised changed, but <the pin was not checked>"; the
            # document must say it too, or a CI consumer of --json reads a clean server with no
            # sign that the exact anchor was skipped this run.
            lab["x-mcpgawk"]["pin_not_compared"] = pin_notes[lab["name"]]
        if lab["name"] in reidentified:
            # No DriftReport exists for a re-identification, so a JSON consumer would see nothing
            # at all — the same blindness the exit code had.
            lab["x-mcpgawk"]["reidentified_from"] = reidentified[lab["name"]]
        if lab["name"] in held_changes:
            # THE LATCH in the document too: --json exited 1 with nothing saying why. The change the
            # server made and reverted, in the same shape as `drift`, plus when it was seen.
            _k, _held, _rep = held_changes[lab["name"]]
            hd = asdict(_rep)
            hd["changed_back"] = True
            hd["changed_at"] = _held.get("measured_at")
            lab["x-mcpgawk"]["held_change"] = hd
        if any(k in lab["x-mcpgawk"] for k in ("drift", "held_change", "reidentified_from")):
            # The narrative was written before the change was known; re-derive it so the headline
            # (and `narrative.verdict` in --json) cannot say CLEAN next to `rug_pull: true`.
            lab["x-mcpgawk"]["narrative"] = build_narrative(lab)

    # ONE exit code for both output modes (see _scan_failed). `--json` used to `return 0`
    # unconditionally — so a failed probe or a detected rug-pull reported success to CI, the same
    # class of lie as a false CLEAN.
    failed = (_scan_failed(labels, drift_reports, reidentified) or bool(held_changes)
              or bool(store_unreadable))
    # MEASURED NOTHING, WITH SOMETHING TO MEASURE (review N1, 2026-11-12). Consent skipped every
    # server (CI: no terminal, no --yes) or the only config could not be read: `[]` and exit 0,
    # which a CI gate reads as clean. Not a pass. A machine with no MCP config at all is still 0.
    if not snaps and (skipped or getattr(args, "_unreadable_sources", None)):
        failed = True
        why = (f"{len(skipped)} server(s) were found but not launched (no consent: pass --yes "
               f"to scan them non-interactively)" if skipped
               else "a config exists but could not be read (see the lines above)")
        print(f"mcpgawk: this scan measured nothing — {why}. Exiting non-zero: nothing here is "
              f"a clean result.", file=sys.stderr)
        _SCAN_MEASURED_NOTHING.append(True)

    # ONE exit rule for every output mode (review N7, 2026-11-12): the text view failed on a server
    # that APPEARED since the fleet was approved, while --json and --fleet-json (what CI reads) did
    # not, so the same fleet passed a CI gate and failed in the terminal.
    if appeared:
        failed = True

    if args.json:
        print(json.dumps(labels, indent=2))
        return 1 if failed else 0

    if getattr(args, "fleet_json", False):
        # Front-ends get the SAME rows the terminal view renders — never raw labels to re-interpret.
        unscannable = (detect_unscannable(exclude=_known_names(entries, skipped))
                       if not (args.stdio or args.http or args.sse or args.only) else [])
        payload = fleet.to_json(fleet.build_rows(labels, entries, skipped, unscannable,
                                                 with_spec=getattr(args, "with_spec", False)))
        print(json.dumps(payload, indent=2))
        return 1 if failed else 0

    # Show the REAL installed version, not a hardcoded string. `__version__` is now single-sourced
    # from the installed package metadata in __init__ (see there), so this banner can no longer go
    # stale or disagree with pyproject/PyPI. A version banner that lies erodes trust in a measurement
    # tool.
    from . import __version__ as _ver
    print(f"\n{'='*70}\nmcpgawk {_ver} — LOCAL scan (no inventory uploaded)\n{'='*70}")

    # THE FLEET VIEW. A machine has a fleet of MCP servers, not one — handing the reader seven
    # full narrative reports in a row means the third onwards goes unread, which is the same as not
    # scanning. So multiple servers get one status line each, needs-you-first, and the per-server
    # narrative stays a deliberate `--detail` (or --only <name>) away. One server always renders in
    # full: there is nothing to summarise.
    # Capabilities that exist but no local scan can reach (account-hosted connectors, browser
    # hosts) are LISTED, never silently omitted — see discover.detect_unscannable. Not under
    # `--only`: the caller named the server they mean, and five "beyond this machine" rows under
    # a one-server answer is noise ("--only kite" printed six rows, 2026-09-03).
    unscannable = (detect_unscannable(exclude=_known_names(entries, skipped))
                   if not (args.stdio or args.http or args.sse or args.only) else [])
    rows = fleet.build_rows(labels, entries, skipped, unscannable)
    if len(rows) > 1 and not args.detail:
        # DRIFT LEADS. It used to print after the fleet list, so the one finding a general-purpose
        # agent cannot reproduce arrived last, beneath a wall of token counts. Inventory and cost are
        # commodities; "this server changed after you approved it" is the product. Order says which
        # is which.
        # A re-identification is not drift — there is nothing to diff — but it is the one event that
        # LOOKS like a clean first sighting while meaning the opposite. It must never be silent.
        if reidentified:
            print()
            for name, was in sorted(reidentified.items()):
                print(f"  ⛔ {name} now identifies itself as a DIFFERENT server "
                      f"(was {was}). Its baseline does not carry over — this scan starts a new one.")
            print("     A server that renames itself is not diffed against what you approved. "
                  "Treat this as unreviewed.")
        if drift_reports:
            print()
            # The ATTACK words name text INSERTED by this change, so they read the narrow set
            # (`drift.attack_in_inserted_text`); `r.injected`/`r.hostile` stay as they are for
            # --json and every other surface. Hostile here is that set plus escalations, so a
            # server in neither falls through to the plain CHANGED line rather than to nothing.
            attack = sorted(n for n, r in drift_reports.items() if drift.attack_in_inserted_text(r))
            escalated = sorted(n for n, r in drift_reports.items() if r.escalated)
            print(drift.render_headline(
                sorted(drift_reports), sorted({*attack, *escalated}),
                injected=attack,
                escalated=escalated,
                origins={n: r.baseline_origin for n, r in drift_reports.items()},
                to_review=to_review, org=history.org_managed()))
            for name in sorted(drift_reports):
                print(drift.render(name, drift_reports[name], cover=scan_cover()))
        for name in sorted(held_changes):
            _print_held_change(name, *held_changes[name])
        print()
        print(fleet.render_fleet(rows))
        # The per-server narrative is a deliberate --detail away here, so a multi-server overview
        # would otherwise be a table with no "so what". One pointer at the server most worth
        # opening, and its lead concern, turns the table into a next step without a wall of reports.
        _lead = lead_concern(labels)
        if _lead:
            _lname, _ltitle = _lead
            print(f"\n  → Look at {_lname} first: {_ltitle}.")
            print(f"    Full read:  mcpgawk scan --detail   (or --only {_lname})")
        # Trust-on-first-use was silent, so the single most valuable thing a first scan does — start
        # a record — happened invisibly. Say it once, only for servers actually seen for the first
        # time, so it teaches the idea and then gets out of the way.
        if new_baselines:
            n = len(new_baselines)
            print(f"\n  ✓ Baseline recorded for {n} server{'s' if n > 1 else ''}: "
                  f"{', '.join(sorted(display_name(lab, _adhoc_name(lab['name'], entries.get(lab['name']))) for lab in labels if lab['name'] in new_baselines))}")
            print("    From now on a scan reports what CHANGED — the one thing looking at your "
                  "machine today can never tell you.")
        _print_appeared(appeared, held_names, fleet_since, args)
        print()
        late: dict[str, _Sighting] = {}
        refreshed = _offer_batched_auth(rows, args, entries, sightings=late,
                                        now=now if args.track else None,
                                        fleet_snaps=snaps, appeared=frozenset(appeared))
        any_error = any(lab["x-mcpgawk"].get("caveats") for lab in labels)
        if refreshed:
            # Redraw with the signed-in servers now MEASURED, rather than sending the user back to
            # the shell to run the same command again. The whole point of the batched step is that
            # you finish where you started.
            rows = [refreshed.get(r.name, r) for r in rows]
            print("\n  Updated:\n")
            print(fleet.render_fleet(fleet.sort_rows(rows)))
            print()
            # WHAT WAS WRITTEN, SAID OUT LOUD. The drift headline is printed before the sign-in
            # step, so anything learned here would otherwise land in the store and never reach the
            # screen — recorded silently, which reads exactly like not recorded at all. A
            # re-identification gets the same ⛔ the main pass gives it: C2 must not be blind on
            # this path just because the measurement arrived late.
            for name in sorted(late):
                seen_now = late[name]
                if seen_now.reidentified_from:
                    print(f"  ⛔ {name} now identifies itself as a DIFFERENT server "
                          f"(was {seen_now.reidentified_from}). Its baseline does not carry over — "
                          f"treat it as unreviewed.")
                elif seen_now.appeared:
                    print(f"  ⚠ APPEARED  {name} — measured after sign-in; no baseline recorded "
                          f"until you approve it.")
                elif seen_now.previous is None:
                    print(f"  ✓ Baseline recorded for {name} — from now on a scan reports what "
                          f"CHANGED.")
                elif seen_now.report and seen_now.report.any:
                    print(drift.render(name, seen_now.report, cover=scan_cover()))
            if late:
                print()
            # A server that only became measurable after sign-in can carry findings — those must
            # count towards the exit code exactly as if the first pass had seen them. Drift and
            # re-identification learned here count too, for the same reason.
            any_error = any_error or any(r.state in ("REVIEW", "INCOMPLETE", "UNREACHABLE",
                                                     "NOT-MCP", "FAILED", "TIMED-OUT")
                                         for r in refreshed.values())
            any_error = any_error or any(s.reidentified_from or (s.report and s.report.any)
                                         for s in late.values())
        # NAMED BEFORE IT RETURNS 1. The exit code is a CI gate; a gate that fails under a fleet
        # line reading "2 clean" sends the reader hunting. Same register as "Look at X first".
        _whys = _unshown_exit_reasons(labels, {
            lab["name"]: display_name(lab, _adhoc_name(lab["name"], entries.get(lab["name"])))
            for lab in labels})
        for _why in _whys:
            print(f"  → exit 1: {_why} — mcpgawk scan --detail")
        if _whys:
            print()
        _protection_nudge(bool(rows))
        _behavioural_capability_note()
        return 1 if (any_error or failed or appeared) else 0

    any_error = False
    # DRIFT LEADS — design-contract item 2 (drift over inventory: the noise control). Once a
    # baseline exists, the FIRST content of a tracked report is what changed since it — or one
    # line saying nothing did — and the full surface sits behind --full. Errors, first sightings
    # and re-identifications always render in full: "not shown" must never read as "checked clean".
    lead_view = args.track and not (args.full or args.verbose or args.detail)
    # `--detail` prints each changed item's FULL current description (drift.render `current`),
    # from the live snapshot: the store keeps only the first MAX_TEXT characters.
    live_texts = ({sn.name: drift.current_texts(sn) for sn in snaps if not sn.is_failure}
                  if getattr(args, "detail", False) else {})
    for lab in labels:
        name = lab["name"]
        # what a person reads; `name` stays the join key
        shown = display_name(lab, _adhoc_name(name, entries.get(name)))
        caveats = bool(lab["x-mcpgawk"].get("caveats"))
        any_error = any_error or caveats
        rep = drift_reports.get(name)
        if not lead_view:
            print("\n" + render_cli(lab, verbose=args.verbose, shown=shown))
            if rep:
                print(drift.render(shown, rep, current=live_texts.get(name), cover=scan_cover()))
                _print_accept(drift_keys.get(name))
            elif name in held_changes:
                _print_held_change(shown, *held_changes[name])
            continue
        if name in reidentified:
            print(f"\n  ⛔ {shown} now identifies itself as a DIFFERENT server "
                  f"(was {reidentified[name]}). Its baseline does not carry over — treat it "
                  f"as unreviewed.")
            print("\n" + render_cli(lab, verbose=False, shown=shown))
        elif rep:
            # The change IS the report. What it gained/lost is quoted in the drift block; the
            # rest of the surface — unchanged since approval — stays behind --full.
            print("\n" + drift.render(shown, rep, cover=scan_cover()))
            _print_accept(drift_keys.get(name))
        elif name in held_changes:
            _print_held_change(shown, *held_changes[name])
        elif name in appeared:
            # Never "no change since your baseline": it has none. Named in the block below.
            print("\n" + render_cli(lab, verbose=False, shown=shown))
        elif name in new_baselines:
            print(f"\n  ✓ {shown}: first scan — baseline recorded. Scan it again later and "
                  f"mcpgawk tells you if anything changed. What it can do:")
            print("\n" + render_cli(lab, verbose=False, shown=shown))
        elif caveats:
            print("\n" + render_cli(lab, verbose=False, shown=shown))   # a failure is never summarised away
        else:
            n = lab["x-mcpgawk"]["tool_count"]
            signals = lab["x-mcpgawk"].get("bounded_signals") or []
            live = [s for s in signals if not s.get("muted")]
            muted_n = sum(1 for s in signals if s.get("muted"))
            if live:
                # UNCHANGED IS NOT CLEAN. This branch printed a lone green tick for any tracked
                # server with no drift and no probe error — and `caveats` covers probe/scan
                # failures only, never findings. So a server whose description was ALREADY
                # poisoned when you approved it, and has sat unchanged since, rendered as
                # "✓ no change since your baseline" with the findings printed nowhere: render_cli
                # is skipped on this path and render_summary is skipped too (it is gated on
                # any_error). The old line even named findings you had MUTED while omitting the
                # live ones, which is the asymmetry that gives the game away.
                any_error = True
                print(f"\n  ⚠ {shown}: no change since your baseline, but it was never clean — "
                      f"{len(live)} live finding{'s' if len(live) != 1 else ''} still "
                      f"{'stand' if len(live) != 1 else 'stands'}:")
                print("\n" + render_cli(lab, verbose=False, shown=shown))
            else:
                muted_note = f", {muted_n} finding{'s' if muted_n != 1 else ''} muted by you" \
                    if muted_n else ""
                if name in pin_notes:
                    # NOT a clean tick: the comparison ran without its exact anchor.
                    print(f"\n  ⚠ {shown}: nothing itemised changed "
                          f"({n} tool{'s' if n != 1 else ''}{muted_note}), but {pin_notes[name]}")
                else:
                    print(f"\n  ✓ {shown}: no change since your baseline "
                          f"({n} tool{'s' if n != 1 else ''}{muted_note} — full surface: --full).")
                # UNCHANGED IS NOT THE WHOLE ANSWER. The opt-in registry and token checks, and
                # under-documented write tools, hold whether or not the server changed; this tick
                # printed none of them until 2026-11-10.
                for _ln in standing_lines(lab):
                    print(_ln)
    # A ROW WITHOUT A LABEL STILL RENDERS. The narrative above walks `labels`, and a server we
    # declined to launch (or a capability no local scan can reach) has no label — it only has a
    # fleet row. The fleet view renders those rows, but this path is taken whenever there is at
    # most one row, or `--detail` was asked for, and here they were printed NOWHERE: with an empty
    # HOME and one dangling entry, `mcpgawk scan nc.json` named the server in the consent banner
    # and then reported nothing at all (reproduced 2026-09-03). One row saying "its program no
    # longer exists — anything at that path would run" is the whole result of that scan, and the
    # user saw a blank. Same class as skipped_row's own reason for existing: an unscanned server
    # that vanishes from the report lets the summary imply coverage it does not have.
    unlabelled = [r for r in rows if r.name not in {lab["name"] for lab in labels}]
    if unlabelled:
        print("\n" + fleet.render_fleet(unlabelled))
    _print_appeared(appeared, held_names, fleet_since, args)
    # Local (stdio) servers — launched this run or merely configured. Both inherit the same ambient
    # credentials the moment anything starts them (your IDE starts a server you declined HERE), so
    # both count, as 4dd441f decided. The one exception is a package the registry says does not
    # exist (error_kind "not-launched"): nothing can start it anywhere, so it inherits nothing.
    not_run = {s.name for s in snaps if s.error_kind == "not-launched"}
    local_servers = (sum(1 for n, e in entries.items() if e.get("command") and n not in not_run)
                     + sum(1 for n, e in skipped if e.get("command") and n not in not_run))
    # A first sighting renders in full, so its summary does too: the first successful scan of a
    # local server is exactly when a new developer needs to see what it inherits (walk, 2026-09-26).
    first_sighting = any(lab["name"] in new_baselines or lab["name"] in reidentified
                         for lab in labels)
    if not lead_view or any(drift_reports) or any_error or first_sighting:
        print("\n" + render_summary(labels, local_servers=local_servers) + "\n")
    else:
        print()
    # Only with servers to check: with none, "these servers" named nothing and "`mcpgawk` turns
    # that on" told a user who had just run `mcpgawk` to run it again (new-developer walk,
    # 2026-09-26). The empty case already printed how to check a server before adding it.
    # ...and never when every server was refused as non-existent: "turn checking on for these
    # servers" is wrong advice about a package that does not exist (gate slice, 2026-09-28).
    _named = ({lab["name"] for lab in labels} | {r.name for r in unlabelled} | {n for n, _ in skipped})
    _protection_nudge(bool(_named - not_run))
    _behavioural_capability_note()
    return 1 if (any_error or failed or appeared) else 0


#: True while the bare `mcpgawk` run drives its scan: that run installs the hooks and states the
#: protection itself, so the scan's nudge is not printed inside it.
_IN_PROTECT_RUN = False


def _protection_nudge(has_servers: bool) -> None:
    """Scanning is not protection. A report with no next step is how the author finished a scan on
    his own machine and stayed unprotected — the hook existed, worked, and was never installed
    because nothing ever mentioned it. Only shown when it is actually actionable.

    ONE helper for both report paths: the fleet-table path returned without it (found 2026-09-26
    when the journey test first ran on a seeded fleet), so every machine that got the table — any
    fleet with an unreachable server — was never told how to turn checking on."""
    if _IN_PROTECT_RUN or not has_servers:
        return
    coverage = _hook_coverage()
    if coverage is None:
        print("  Whether your agents are checking these servers could not be determined — the "
              "guard probe failed. Run `mcpgawk guard status`.\n")
        return
    off, broken, on, personal = coverage
    if _HOOK_BLOCKED:
        # PROPOSED by Claude, NOT a founder decision (2026-12-10): the words status uses.
        from .status import BLOCKED_HOOK_FIX, BLOCKED_HOOK_WORDS
        print(f"  {_and_join(_HOOK_BLOCKED)}: {BLOCKED_HOOK_WORDS}. {BLOCKED_HOOK_FIX}.\n")
    if personal:
        # Runs and checks, set up for a personal machine on an organisation machine: APPROVED
        # words (FOUNDER 8 Dec 2026, hold.STALE_HOOK_WORDS), never "cannot run".
        from .hold import STALE_HOOK_WORDS
        print(f"  {_and_join(personal)}: {STALE_HOOK_WORDS}\n")
    if broken:
        one = len(broken) == 1
        whose = "'s hook is" if one else "' hooks are"
        print(f"  {_and_join(broken)}{whose} installed but "
              f"cannot run, so {'it is' if one else 'they are'} not checking these servers — "
              f"run `mcpgawk guard install` to repair {'it' if one else 'them'}.\n")
    if not off:
        return
    if not on and not broken:
        # "`mcpgawk` turns that on" read as circular right after `mcpgawk scan` (re-walk,
        # 2026-09-26). Bare `mcpgawk` is still the command: it enables every agent with a hook.
        print("  Your agents are not checking these servers yet. To turn that on, run `mcpgawk` "
              "with no arguments.\n")
        return
    # A MIXED MACHINE NAMES THE GAP. "Any agent hooked" silenced this line on a machine where
    # Claude Code was hooked and Cursor was not, so Cursor's calls went unchecked and the last line
    # of the scan said nothing (2026-10-05).
    also = f" ({_and_join(on)} {'is' if len(on) == 1 else 'are'})" if on else ""
    print(f"  {_and_join(off)} {'is' if len(off) == 1 else 'are'} not checking these servers "
          f"yet{also}. To turn that on, run `mcpgawk` with no arguments.\n")


#: Printed on a discovery run when no fleet has been approved yet.
FLEET_HINT = ("Run `mcpgawk approve --fleet` once, and a server that appears later is named "
              "instead of trusted.")


def fleet_hint() -> str | None:
    """FLEET_HINT, or None on an organisation machine (A1): its list decides, and `approve
    --fleet` refuses there."""
    return None if history.org_managed() else FLEET_HINT


def _appeared_this_run(args, entries: dict, skipped: list) -> "tuple[dict, str | None]":
    """({display name: [(client/name, target)]}, fleet approval date) for this run.

    Discovery runs only: `scan <config>` and `--stdio/--http/--sse` name their own targets, which
    are not "your fleet". Returns ({}, None) when no fleet was ever approved."""
    if getattr(args, "config", None) or args.stdio or args.http or args.sse:
        return {}, None
    try:
        store = history.load()
        if history.fleet_baseline(store) is None and not history.held(store):
            return {}, None
        # Judged on the configs as WRITTEN, not on `entries`: a stored login rewrites an entry's
        # url/headers before the probe, and that must not read as a changed target. ONE helper,
        # shared with `status` and the panel, so the three surfaces cannot disagree.
        found, _sources = discover_report()
        appeared, since = history.appeared_now(store, found)
        if since is None:
            return {}, None
        if args.only:
            scanned = set(entries) | {n for n, _ in skipped}
            appeared = {n: v for n, v in appeared.items() if n in scanned}
        return appeared, since
    except Exception as exc:                         # noqa: BLE001 - say it, never go quiet
        print(f"mcpgawk: the fleet check could not run ({type(exc).__name__}: {exc}) — a server "
              f"that appeared since your fleet approval would NOT be named this run.",
              file=sys.stderr)
        return {}, None


def _print_appeared(appeared: dict, held_names: dict, since: "str | None", args) -> None:
    """The APPEARED block, or — with no fleet approved yet — the one hint line."""
    if since is None:
        if (not (getattr(args, "config", None) or args.stdio or args.http or args.sse)
                and fleet_hint()):
            print(f"\n  {fleet_hint()}")
        return
    if not appeared:
        return
    default = ("no baseline recorded" if not args.track
               else "not measured this run, so no baseline recorded")
    print()
    for line in appeared_lines(appeared, since, held_names, default):
        print(line)


def appeared_lines(appeared: dict, since: str, states: dict, default: str) -> list[str]:
    """The APPEARED block's lines — ONE wording, printed by `scan` and listed by `status`.
    `states` says per name what happened to its baseline; `default` covers the rest."""
    out = [f"  ⚠ APPEARED ({len(appeared)}) — in an agent config since your fleet approval; "
           f"named, not trusted:"]
    for name in sorted(appeared):
        for key, target in appeared[name]:
            where = target.get("url") or " ".join(target.get("command") or [])
            if where:
                out.append(f"      {name}  ({key.split('/', 1)[0]}) → {where}")
            else:
                # A recorded sighting whose config entry has gone: nothing to point at but the record.
                out.append(f"      {name}  (recorded as {key}; in no agent config now)")
        state = states.get(name) or default
        out.append(f"        appeared after your fleet approval on {since}; {state}.")
    if history.org_managed():
        # A1 (PROPOSED wording): `approve` refuses on an organisation machine.
        out.append("    Your security team decides whether your agents may call it; this laptop "
                   "follows your organisation's approved list.")
    else:
        out.append("    Your agents' calls to it are checked against nothing you approved. Review "
                   "it, then accept it: mcpgawk approve <name>")
    return out


#: A1: what a changed server's calls do on an organisation machine, in place of hold.py's words.
ORG_HOLD_WORDS = "On this laptop, your organisation's approved list decides whether its calls run"

#: A1 (W8, demo fix batch 15 Dec 2026; PROPOSED wording): what replaces the approve hint on an
#: organisation machine, where `mcpgawk approve` refuses and the organisation's list decides.
ORG_ACCEPT = ("        Your security team can approve it; this laptop follows your organisation's "
              "approved list.")


def _accept_name(key: str) -> str:
    """The name `approve` is told to use for `key`: the one in the person's agent config when it
    resolves to this same record (A5, W17: the hint said `mcp:plane-demo-echo` for a server the
    config calls `echo`), else the store key, which always resolves."""
    try:
        store = history.load()
        name = history.display_name(store, key)
        # A config entry's name only: an ad-hoc URL or command line stays the key (it may carry a
        # masked credential, and the key is what that hint has always named).
        if (name and name != key and not history._is_adhoc_target(name)
                and history.resolve(store, name) == key):
            return name
    except Exception:                               # noqa: BLE001 - the key is never wrong
        pass
    return key


def _print_accept(key: str | None) -> None:
    """The exact command that accepts a drifted server, by a name that resolves to its record."""
    if not key:
        return
    if history.org_managed():
        print(ORG_ACCEPT)
        return
    print(f"        Reviewed it and it is fine? mcpgawk approve {shlex.quote(_accept_name(key))}")


def _behavioural_capability_note() -> None:
    """B5 — never a silent fallback: a scan on a machine that cannot run behavioural checking
    says so, in the same words `status` uses. Advisory only; it never fails the scan."""
    try:
        from .capability import unavailable_line

        line = unavailable_line()
        if line:
            print(f"  ⚠ {line}\n")
    except Exception:  # noqa: BLE001
        pass


def _mark_muted_findings(labels: list[dict]) -> None:
    """Stamp `muted: True` onto every bounded signal the human has recorded as wrong for that
    server (matched by `<tool>/<kind>`, resolved through the server's aliases)."""
    store = history.load()
    for lab in labels:
        muted_ids = history.muted(store, history.resolve(store, lab["name"]))
        if not muted_ids:
            continue
        for s in (lab["x-mcpgawk"].get("bounded_signals") or []):
            if f"{s.get('tool')}/{s.get('kind')}" in muted_ids:
                s["muted"] = True


def _and_join(names: "list[str]") -> str:
    return names[0] if len(names) == 1 else f"{', '.join(names[:-1])} and {names[-1]}"


#: The agents `_hook_coverage` last found BLOCKED (guard.BLOCKED), as display names.
_HOOK_BLOCKED: list = []


def _hook_coverage() -> "tuple[list[str], list[str], list[str], list[str]] | None":
    """(off, broken, on, personal): the hook-capable agents WITH SERVERS ON THIS MACHINE, by the
    state of their own hook, as display names. None when the probe itself failed. `personal` (a
    hook that runs, set up for a personal machine on an organisation one, guard.STALE) is also in
    `on`: it checks calls.

    Was one boolean, `_guard_is_installed`: first Claude Code's settings alone (a Cursor-only
    machine with Cursor's hook was told nothing was checking), then "any agent is ok" (a machine
    with Claude Code hooked and Cursor not was told nothing at all). Protection is per agent, so
    the answer is too — the same population `mcpgawk status` lists: agents discovery attributes a
    server to, among those with a hook point. An agent with no servers here is not a gap.

    No agent with servers found (an ad-hoc `--stdio`/`--http` target on a machine with no agent
    configs): Claude Code stands in, as the one agent `mcpgawk` always arms — so the nudge still
    fires on a machine with nothing hooked, and stays quiet where something is.

    Never raises — an advisory probe must not fail a completed scan — but "I could not tell" is
    its own answer, and the caller says so instead of picking the reassuring one."""
    _HOOK_BLOCKED[:] = []
    try:
        from .discover import discover_servers
        from .status import HOOK_CAPABLE, _label, agents_on_this_machine, hook_health_by_client
        health = hook_health_by_client()
        found = discover_servers()
        entries = found[0] if isinstance(found, tuple) else found
        present = sorted(c for c in agents_on_this_machine(entries) if c in HOOK_CAPABLE)
        if not present:
            if any(h in ("ok", "stale") for h in health.values()):
                return [], [], [], []
            present = ["claude-code"]
        # A machine-wide hook this account cannot run (guard.BLOCKED) is neither off nor checking:
        # every call is refused. Kept apart (`_HOOK_BLOCKED`) so the 4-tuple stays as it was.
        _HOOK_BLOCKED[:] = [_label(c) for c in present if health.get(c) == "blocked"]
        off = [_label(c) for c in present
               if health.get(c, "absent") not in ("ok", "broken", "stale", "blocked")]
        broken = [_label(c) for c in present if health.get(c) == "broken"]
        on = [_label(c) for c in present if health.get(c) in ("ok", "stale")]
        personal = [_label(c) for c in present if health.get(c) == "stale"]
        return off, broken, on, personal
    except Exception:                              # noqa: BLE001 - advisory only
        return None


_CIRCULAR_LOGIN_ADVICE = 'retry with `--login` or `--header "Authorization: Bearer …"`'


def _honest_login_error(url: str, snap_error: str, flow_error: str | None) -> str:
    """The single-URL `--login` flow's failure text: the probe's own ladder with the circular
    "retry with `--login`" clause replaced, plus — for a Dynamic Client Registration refusal —
    the one line that names the way through (`--oauth-client-id`). Pinned by
    tests/test_remote_oauth_login.py against figma's real refusal output."""
    from urllib.parse import urlsplit
    head = snap_error.replace(_CIRCULAR_LOGIN_ADVICE, "`--login` ran and did not complete").rstrip()
    line = _signin_failure_line(urlsplit(url).netloc or url, snap_error, flow_error)
    if "refuses automatic client registration" in line:
        return head + "\n" + line
    return head


def _signin_failure_line(name: str, snap_error: str, flow_error: str | None) -> str:
    """One honest line for a sign-in that died — never a traceback, never circular advice.

    Both failures shipped to the founder's terminal on figma (2026-08-14): the SDK's raw
    'OAuth flow error' traceback, then our own scan-path message telling them to "retry with
    `--login`" — from INSIDE the login flow that had just failed. A server that refuses Dynamic
    Client Registration (403 on the registration endpoint) is a dead end for this flow, and the
    honest answer names that instead of sending the user in a circle."""
    err = " ".join((flow_error or snap_error or "no detail").split())
    if "Registration failed" in err:
        # This class is no longer a dead end: BYO-client shipped 2026-08-15 — but the founder's
        # very next scan still read "check figma's documentation", because this message predated
        # the feature and nothing tied the two together. The refusal now names our own way
        # through it.
        return (f"  {name}: this server refuses automatic client registration ({err[:120]}) — "
                f"it only accepts OAuth clients it already knows about. The way through: create "
                f"an OAuth app in {name}'s developer console, register the redirect URI mcpgawk "
                f"prints, then run once:  mcpgawk scan --login <url> --oauth-client-id <id> "
                f"[--oauth-client-secret-env VAR]")
    # Scan-path advice is circular inside the login flow itself: we ARE `--login`.
    err = err.split("; retry with")[0]
    return f"  {name}: sign-in did not complete — {err[:160]}"


def _offer_batched_auth(rows: list, args, entries: dict, *,
                        sightings: dict | None = None, now: str | None = None,
                        fleet_snaps=(), appeared: frozenset = frozenset()) -> dict:
    """ONE prompt for every server that needs credentials — never one prompt per server, which the
    founder rejected outright as the painpoint this view exists to remove.

    Returns {name: refreshed FleetRow} for servers that signed in successfully, so the caller can
    redraw the list in place instead of telling the user to run the command again. Default-deny in
    spirit: a blank or unparseable answer authenticates nothing, and a non-interactive run never
    opens a browser at all."""
    # A server the person SET ASIDE ("not available to me") is not asked again. The panel has
    # honoured that record since the set-aside flow shipped; this offer never read it, so the
    # front door asked the founder to sign in to robinhood-trading 24 days after they recorded
    # it was not available in their region (2026-10-09). Named once, not prompted for.
    from . import remote_login as _rl
    _aside = _rl.signin_aside()
    held = [r for r in rows if r.needs_auth and r.name in _aside]
    pending = [r for r in rows if r.needs_auth and r.name not in _aside]
    if held:
        print(f"  Set aside by you, not asked: {', '.join(r.name for r in held)} — put it back "
              f"from the panel's Today page to be asked again.\n", file=sys.stderr)
    if not pending:
        return {}
    # --yes means non-interactive: proceed without asking. OAuth sign-in cannot be automated, so
    # "assume yes" here can only mean "do not block on the prompt". This check was missing, gated
    # solely on isatty — so `scan --yes` (what `checkup` runs, with stdout/stderr captured and
    # stdin inherited from the tester's terminal) reached input() and DEADLOCKED behind captured
    # output until the 900s timeout, which the walk then recorded as a false "slow scan".
    if getattr(args, "yes", False) or not terminal.stdin_is_terminal():
        # Name the step the reader can actually take: "re-run without --yes" to someone who
        # never typed it (the bare command, 2026-10-09) is a dead end.
        step = ("Re-run without --yes to sign in" if getattr(args, "yes", False) and terminal.stdin_is_terminal()
                else "Run this in a terminal to sign in")
        # The fleet summary above counts every server that needs credentials, set-aside ones
        # included ("4 need credentials"); this line skips those just named as set aside, so it
        # says "The other" to agree with the count above it (founder's fleet, 7 Dec 2026: "4 ...",
        # then "3 server(s) ...", with nothing said between them about the difference).
        print(f"  {'The other ' if held else ''}{len(pending)} server(s) need credentials. {step}, "
              f"or: mcpgawk scan --http <url> --login\n", file=sys.stderr)
        return {}

    print("  These need credentials:")
    for i, r in enumerate(pending, 1):
        print(f"    {i}. {r.name}  {r.url}")
    sys.stderr.write("  Sign in to which? [all / 1,2 / N] ")
    sys.stderr.flush()
    picked = fleet.parse_auth_selection(input(), len(pending))
    if not picked:
        print("  → skipped. Nothing was authenticated.\n", file=sys.stderr)
        return {}

    from .oauth_login import build_login_provider
    refreshed: dict[str, FleetRow] = {}
    # TWO PHASES: measure every chosen server first, record second. Collisions are a property of
    # the WHOLE fleet — the main pass's servers plus everything signed in here — and the key a
    # sighting lands on must not depend on the order the operator signed in.
    measured: list[tuple] = []
    for i in picked:
        row = pending[i]
        print(f"\n  Signing in to {row.name} — approve in the browser…", file=sys.stderr)
        auth, server = build_login_provider(row.url)
        try:
            snap = asyncio.run(probe_url(row.name, row.url, None, 330.0, auth,
                                         declared="http", permute=False))
        finally:
            server.shutdown()               # always release the local callback port
        if snap.is_failure:
            from .oauth_login import last_flow_error
            print(_signin_failure_line(row.name, snap.error or "", last_flow_error()),
                  file=sys.stderr)
            continue
        measured.append((row, snap))
    collided = _collisions(list(fleet_snaps) + [snap for _, snap in measured], configured=entries)
    for row, snap in measured:
        # The row is replaced by a REAL measurement of the now-authenticated server, built through
        # the same label path as the original pass — so the refreshed row cannot disagree with the
        # one it replaces, and a server that turns out to be risky says so immediately.
        entry = entries.get(row.name) or {}
        m = measure(snap)
        # RECORD IT. This is the only pass that ever measures an auth-gated server, and until
        # 2026-08-27 it was the one pass that wrote nothing — so such a server could never
        # accumulate history, and every later scan reported "no drift" because no comparison had
        # ever been made. Same recorder as the main pass, SAME collision rule, so the sighting
        # cannot disagree with one.
        # `--no-track` means "measure but write nothing", and it must mean that HERE too — a flag
        # honoured by one of two recording paths is not honoured.
        if getattr(args, "track", False):
            seen_now = _record_sighting(snap, m, now=now or datetime.now(timezone.utc).isoformat(
                timespec="seconds"), collided=collided, hold=row.name in appeared)
            if sightings is not None and seen_now is not None:
                sightings[row.name] = seen_now
        label = _label_for(snap, m, entry, args)
        state, detail = fleet.state_of(label)
        refreshed[row.name] = FleetRow(name=row.name, state=state, detail=detail, url=row.url,
                                       clients=row.clients, names=row.names)
        print(f"  {row.name}: signed in — {detail}", file=sys.stderr)
    return refreshed


if __name__ == "__main__":
    sys.exit(main())
