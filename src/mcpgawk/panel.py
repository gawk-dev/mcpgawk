"""`mcpgawk panel` — the local control panel.

WHAT THIS IS. One window over everything the tool knows about this machine: which agents are
covered and which are not, every MCP server and its state, what the runtime guard has actually
seen, what verify observed, and anything waiting on a decision. Tabs, tiles, live parameters —
read from the real stores, never from a fixture.

WHY IT EXISTS SEPARATELY FROM `decide`. `decide` answers one question at one moment ("this server
changed — yes or no"). The panel answers "what is the state of my machine", which is a different
job and a different frequency. Keeping them apart means the blocking question never has to compete
for attention with a dashboard.

THREE RULES IT KEEPS, all learned the hard way in this codebase:

1. **It computes nothing.** Every number comes from the module that owns it — `history.pending`,
   `spool.summarise`, `guard.is_installed_for`, `runlog.list_runs`. A panel that derives its own
   figures is a second opinion, and this repo has paid for several.
2. **Absence is never coverage.** An agent with no interception point says so; a store that cannot
   be read says so. A tile must never show a confident zero for something it failed to look at.
3. **No script, no network.** CSP is `default-src 'none'` and the tabs are pure CSS, because this
   page renders prose written by potentially hostile servers.

Read-only. Every mutating action lives in `decide`, behind its token.
"""
from __future__ import annotations

import html
import json
import time
import re
import os
import pathlib
from pathlib import Path
from typing import TYPE_CHECKING, Any, Iterable, NamedTuple

if TYPE_CHECKING:                     # `_ago`'s annotation only; every runtime use imports locally
    from datetime import datetime

from . import dxt, state_home
from . import blocked_cause, not_checked
from .outcome import ALLOWED, BLOCKED, NOT_CHECKED, _OUTCOME_WORDS, outcome_word  # noqa: F401

TABS = ("fleet", "runtime", "evidence", "decisions")

#: Windows opens a file in TEXT mode unless asked: os.write then turns every "\n" byte into "\r\n".
_BINARY = getattr(os, "O_BINARY", 0)


def _dict_at(d: Any, key: str, default: dict[str, Any] | None = None) -> dict[str, Any]:
    """`d[key]` when it is a dict, else a FRESH default (`{}` unless given). Reads the key once — the
    inline `d.get(k) if isinstance(d.get(k), dict) else {}` it replaces was correct at runtime but
    left the type checker unable to see the narrowing (26 mypy errors in this file, 2026-09-25)."""
    v = d.get(key) if isinstance(d, dict) else None
    return v if isinstance(v, dict) else ({} if default is None else default)

def _run_kind(r) -> str:
    """runlog.display_kind, imported lazily like every other runlog use in this module (D18)."""
    from . import runlog as _runlog_mod
    return _runlog_mod.display_kind(r)

def _esc(v: object) -> str:
    """HTML-escape a value — and render a missing one as nothing.

    `str(None)` is "None", and that is how the word reached the founder's screen: a row whose keys
    this renderer did not have printed "None · None" above every line (2026-09-08). A missing
    value has nothing to say; it must not say "None".
    """
    return "" if v is None else html.escape(str(v), quote=True)


def _config_finding_rows(entries: dict[str, Any]) -> list[dict[str, Any]]:
    """Config-only findings shaped as panel finding rows. A pure function of the entries dict so
    it is testable without discovery; guarded by the caller like every other collect() probe.
    Severity: RISKY_KINDS carry "medium" (they flip a fleet row to REVIEW on their own); the
    rest "low" — informational, sorted after every verify conviction, never above one."""
    from .configcheck import RISKY_KINDS, check

    rows: list[dict[str, Any]] = []
    for name, entry in entries.items():
        try:
            found = check(name, entry)
        except Exception:                          # noqa: BLE001 — one bad entry must not blank the rest
            continue
        for f in found:
            rows.append({
                "server": name,
                "verified_at": "",                 # nothing ran — that is the point of this class
                "tool": "—",
                "code": f.kind,
                "class": "config",
                "severity": "medium" if f.kind in RISKY_KINDS else "low",
                "repro": "—",
                "suppressed": False,
                "evidence": _clip(f.evidence),
                "evidence_full": str(f.evidence or ""),
                "first_party": False,
            })
    return rows


def collect() -> dict[str, Any]:
    """Everything the panel shows, gathered from the owning modules.

    Each probe is independently guarded and records its own failure: one unreadable store must
    degrade ITS tile, never blank the page and never render as a confident zero."""
    from . import agents as agent_mod
    from . import guard, history, runlog, spool

    data: dict[str, Any] = {"errors": {}}

    try:
        from .discover import discover_report, problem_lines
        found, sources = discover_report()
        data["entries"] = found or {}
        # The sweep's own shortfalls (unparsable config, unreadable file, unrecognised entry
        # shapes, disabled servers) — rendered on the Servers tab so a partial fleet can never
        # present as a complete one. Same lines the CLI prints.
        data["discovery_problems"] = problem_lines(sources)
        # Which file each client's fleet was read from — so a config finding can say WHERE to
        # fix it instead of "fix it in the config" (founder's read of the gitnexus item, 2026-09-07).
        data["sources"] = [{"client": str(r.get("client") or ""), "path": str(r.get("path") or ""),
                            "status": str(r.get("status") or "")}
                           for r in (sources or []) if isinstance(r, dict)]
    except Exception as exc:                       # noqa: BLE001
        data["entries"], data["discovery_problems"] = {}, []
        data["errors"]["fleet"] = f"{type(exc).__name__}: {exc}"

    try:
        # Capabilities that exist for this user but that NO local scan can reach — account-hosted
        # connectors and browser native-messaging hosts. The CLI has always listed these; the
        # panel did not, so on the screen the operator actually uses they were simply absent,
        # which is the one rendering a discovery tool must never produce.
        from .discover import detect_unscannable
        from .cli import _known_names
        # A server configured on this machine is never "beyond this machine" — robinhood-trading
        # was listed once as a Claude Code server needing sign-in and once as an account-hosted
        # connector that cannot be scanned, on the same page (2026-09-03).
        data["unscannable"] = detect_unscannable(exclude=_known_names(data.get("entries") or {},
                                                                     []))
    except Exception as exc:                       # noqa: BLE001
        data["unscannable"] = []
        data["errors"]["unscannable"] = f"{type(exc).__name__}: {exc}"

    try:
        # load_checked, not load: `load` degrades an unreadable store to an empty one, and an
        # empty store renders as a calm, confident "nothing approved, nothing wrong" panel that is
        # byte-identical to a fresh machine. The corruption never raised, so this except never
        # fired and the error tile never appeared. The reason has to travel WITH the result.
        store, load_error = history.load_checked(history.default_path())
        data["store"] = store
        data["store_path"] = str(history.default_path())
        data["pending"] = history.pending(store)
        # What the guard hook does to each changed server's calls, read ONCE per refresh from the
        # hook's copy beside the store (hold.py, F1): every tab words a changed server from this.
        try:
            from . import hold as _hold
            data["holds"] = _hold.for_keys(store, data["pending"], path=data["store_path"])
        except Exception:                          # noqa: BLE001 - no answer is said as not known
            data["holds"] = {}
        if load_error:
            data["errors"]["baseline"] = load_error
        # What the hook will do with a call, by its own rules: status's facts, so the Agents tab
        # and `mcpgawk status` cannot word the same machine two ways (status.on_words).
        try:
            from .protect import at_approved_baseline
            from .status import runtime_facts
            data["runtime"] = runtime_facts(None if load_error else store,
                                            at_approved_baseline(store, data["pending"]),
                                            store_path=history.default_path())
        except Exception as exc:                   # noqa: BLE001 - said, never a plausible answer
            data["runtime"] = {"facts_error": type(exc).__name__}
        # claude.ai connectors per agent, as status counts them (W5: the Agents tab passed 0, so
        # an agent with only connectors had no row and the connector sentence could never show).
        try:
            from . import status as _status
            data["connectors"] = _status.account_connectors(
                exclude=_status.known_names(data.get("entries")))
        except Exception:                          # noqa: BLE001 - no count, never a made-up one
            data["connectors"] = {}
        try:
            from . import status as _status
            data["undeclared"] = _status.undeclared_servers(
                exclude=_status.known_names(data.get("entries")))
        except Exception:                          # noqa: BLE001 - no count, never a made-up one
            data["undeclared"] = {}
    except Exception as exc:                       # noqa: BLE001
        data["store"], data["pending"] = {"servers": {}}, []
        data["errors"]["baseline"] = f"{type(exc).__name__}: {exc}"

    # APPEARED — the scan's and status's ONE helper, over the same store and the configs as
    # written. Failure is an error tile, never an empty set: "nothing appeared" and "could not
    # look" must not render alike.
    data["appeared"], data["appeared_since"] = {}, None
    try:
        if "fleet" in data["errors"] and (history.fleet_baseline(data["store"])
                                          or history.held(data["store"])):
            raise RuntimeError(f"discovery failed: {data['errors']['fleet']}")
        _app, _since = history.appeared_now(data["store"], data.get("entries") or {})
        data["appeared"] = {str(n): [[str(k), dict(t)] for k, t in v] for n, v in _app.items()}
        data["appeared_since"] = _since
    except Exception as exc:                       # noqa: BLE001
        data["errors"]["appeared"] = (f"the fleet check could not run ({type(exc).__name__}: "
                                      f"{exc}) — a server that appeared since your fleet approval "
                                      f"would NOT be named")

    try:
        # The whole log, as `status` counts it (status.log_activity): never the reader's cap.
        from . import status as _status_log
        data["activity"] = _status_log.log_activity()
        data["recent_calls"] = spool.read(limit=40)
        # DENIALS ARE NOT A RECENT-EVENTS QUESTION. `recent_calls` is a 40-row display window, and
        # classification used it — so a server the guard blocked 100 calls ago silently lost its
        # "Blocked" tier while the banner (which reads full state) still said a server was blocked
        # right now. Reproduced on the founder's fleet 2026-08-14: the Blocked filter returned
        # "0 of 17" beside 10 rendered `deny` chips. The tier now asks the whole session window.
        # ONE wide read, shared by everything that needs more than the display tile. It used to be
        # two separate scans of the same file; `read` returns most-recent-first, so the narrower
        # windows are slices of the wide one and stay exactly what they were.
        # THE WHOLE LOG, not its newest 5,000 rows: the agent map printed that cap's share as
        # each agent's calls, with no window said (X17, 2026-11-27).
        _wide = spool.read(limit=_status_log.WHOLE_LOG)
        data["denied_servers"] = {r.get("server") for r in _wide
                                  if r.get("decision") == "deny" and r.get("server")}
        # A wider window than the recent-calls tile: sessions are the unit an operator reviews
        # ("what did my agent do in that run"), and a 40-row window would show fragments of one.
        data["session_calls"] = _wide[:1000]
        # The agent x server tree counts against the widest window the panel holds: a pair that
        # went quiet last week is still a pair the operator governs, and a narrow window would
        # drop it from the fleet entirely rather than show it as idle.
        data["fleet_calls"] = _wide
        # WHY the calls that were not checked were not: the causes the hook recorded on those
        # rows, tallied beside the counts (not_checked.py; one source for every tab, W6).
        if isinstance(data["activity"], dict):
            data["activity"]["not_checked"] = not_checked.summary(
                _wide, data["activity"].get("window_days") or 7)
    except Exception as exc:                       # noqa: BLE001
        data["activity"], data["recent_calls"] = None, []
        data["denied_servers"] = set()
        data["session_calls"] = []
        data["fleet_calls"] = []
        data["errors"]["runtime"] = f"{type(exc).__name__}: {exc}"

    try:
        # `is_installed_for` answers "is our marker in this config?" — true for a hook whose
        # interpreter or script has since gone, which checks nothing. The panel's rule is that
        # unenforceable is never rendered as checked, so it asks whether the hook can actually RUN.
        # Before reading hook health: put back a hook a person installed and something else
        # removed, so the health below is the machine as it now is (hook_watch, 2026-11-20).
        from . import hook_watch
        data["hook_watch"] = hook_watch.watch_all()
        # An agent with no config file of its own is still covered (or blocked, guard.BLOCKED)
        # by the organisation's managed hook: asked too, and kept only when that is so.
        _health = {k: h for k, h in ((a.key, guard.hook_health_for(a))
                                     for a in agent_mod.ADAPTERS.values())
                   if agent_mod.ADAPTERS[k].config.is_file() or h in ("ok", guard.BLOCKED)}
        data["hooks"] = {k: v == "ok" for k, v in _health.items()}
        data["hook_health"] = _health
        data["adapters"] = agent_mod.ADAPTERS
        data["no_hook"] = agent_mod.NO_HOOK_POINT
    except Exception as exc:                       # noqa: BLE001
        data["hooks"], data["adapters"], data["no_hook"] = {}, {}, {}
        data["errors"]["hooks"] = f"{type(exc).__name__}: {exc}"

    try:
        data["runs"] = runlog.list_runs(limit=12)
        # The newest verify RUN, from the same registry Evidence lists: the header and /next say
        # when it ran and how it ended, so it matches a listed row (W20, 2026-11-27).
        _v = runlog.list_runs(kind="verify", limit=50)
        data["last_verify_run"] = _v[0] if _v else None
        # Every recent verify run, newest first: /next names the run behind each report entry by
        # its own start, the time Evidence lists (N6).
        data["verify_runs"] = _v
    except Exception as exc:                       # noqa: BLE001
        data["runs"] = []
        data["last_verify_run"] = None
        data["verify_runs"] = []
        data["errors"]["runs"] = f"{type(exc).__name__}: {exc}"

    data["observed"] = {}
    #: Which servers were actually LOOKED AT, whatever the verdict. `observed` (the profile's
    #: `servers`) only ever contains CONVICTIONS, so using it to answer "was this verified?" reads
    #: a clean server as one that was never run — the cleaner the fleet, the emptier the evidence.
    #: Measured 2026-07-30: engine verified five servers, `servers` held two, tiles said
    #: "Unverified 9" straight after a successful run. `verified` is the observation record.
    data["verified_runs"] = {}
    try:
        prof = behaviour_profile_path()
        if prof.is_file():
            _doc = json.loads(prof.read_text(encoding="utf-8"))
            data["observed"] = _doc.get("servers") or {}
            data["verified_runs"] = _doc.get("verified") or {}
    except Exception as exc:                       # noqa: BLE001
        data["errors"]["observed"] = f"{type(exc).__name__}: {exc}"

    # ONE RECORD, ONE WATCH STATE (X14, 2026-11-27). The profile and the verify report key a
    # server by the config name the run used; a record answering to two names (kite, kite#2)
    # read "5 watched · proxy" under one and "0 · none" under the other. Each name of a record
    # that has no entry of its own is given the record's, when its names agree on one.
    #: WHICH TOOLS a run watched, by name (N1): `tools_watched` counts from this, never from the
    #: profile's count alone.
    try:
        data["tool_watch"] = tool_watch_index()
    except Exception as exc:                       # noqa: BLE001 - absent evidence is said, below
        data["tool_watch"] = {}
        data["errors"]["tool_watch"] = f"{type(exc).__name__}: {exc}"
    try:
        _st_names = _dict_at(data, "store", {"servers": {}}).get("servers") or {}
        for _field in ("verified_runs", "observed", "tool_watch"):
            data[_field] = _spread_by_record(data.get(_field) or {}, _st_names)
    except Exception:                              # noqa: BLE001 — the per-name reads still stand
        pass

    #: The last verify's FULL report — the findings themselves, not a count of them. Kept so the
    #: rest of the panel can respond to a verify at all; before this the convictions lived only in
    #: the subprocess's stdout and vanished on restart.
    data["findings"] = []
    data["verify_at"] = ""
    # EVERY verified server, not only those with findings (slice 3, 2026-09-05): a clean server's
    # `verifiedAt` and sandbox backend never left the report file, so the API could not say
    # "verified in a sandbox on <date>" for exactly the servers that earned it.
    data["verified"] = {}
    try:
        rep = behaviour_profile_path().parent / "last-verify.json"
        if rep.is_file():
            _r = json.loads(rep.read_text(encoding="utf-8"))
            data["verify_at"] = _r.get("generatedAt") or _r.get("at") or ""
            for s in (_r.get("servers") or []):
                if isinstance(s, dict) and s.get("server"):
                    data["verified"][str(s["server"])] = {
                        "at": s.get("verifiedAt") or data["verify_at"] or None,
                        "backend": s.get("sandboxBackend"),
                        "degraded": s.get("sandboxDegradedReason"),
                        "status": s.get("status"),
                        "transport": s.get("transport"),
                        "tools_checked": s.get("toolsChecked"),
                        "checks_planned": s.get("checksPlanned"),
                        "checks_completed": s.get("checksCompleted"),
                        "complete": s.get("complete"),
                        "incomplete_reasons": [str(x) for x in (s.get("incompleteReasons") or [])][:4],
                    }
                for f in (s.get("findings") or []):
                    # The written report is FLAT (code/class/severity/tool at top level). The first
                    # version of this read f["candidate"]["toolName"] — the shape of the in-memory
                    # candidate, which is what the TS test double used — and would have rendered 21
                    # rows of "?" against the founder's real file. `candidate` is kept only as a
                    # fallback so an older report still parses.
                    cand = f.get("candidate") or {}
                    ev = _dict_at(f, "evidence")
                    where = [str(x) for x in (ev.get("egress") or ev.get("hosts") or [])][:4]
                    _hosts = [str(x) for x in ((f.get("evidence") or {}).get("egress")
                                               or (f.get("evidence") or {}).get("hosts") or [])]
                    data["findings"].append({
                        "server": s.get("server"),
                        # When this server was last actually verified. The report can now carry
                        # servers from EARLIER runs (a single-server verify no longer deletes the
                        # rest), so a finding must be able to say how old it is instead of
                        # inheriting the run timestamp of a run that never touched it.
                        "verified_at": s.get("verifiedAt") or data["verify_at"],
                        "tool": f.get("tool") or cand.get("toolName"),
                        "code": f.get("code") or cand.get("code"),
                        "class": f.get("class") or cand.get("findingClass"),
                        "severity": f.get("severity") or cand.get("severity"),
                        "repro": f"{f.get('reproOk', '?')}/{f.get('reproTotal', '?')}",
                        "suppressed": bool(f.get("suppressed")),
                        # WHAT IT ACTUALLY DID. A class name is a label; the hosts it contacted are
                        # the evidence, and the whole product rests on showing evidence not labels.
                        "evidence": _clip(", ".join(where) or str(ev.get("note") or "")),
                        # Every host it reached is this machine's own loopback: it never left.
                        "loopback": bool(_hosts) and all(_is_loopback_host(h) for h in _hosts),
                        # Classified, never dropped: a first-party finding stays listed and says why.
                        "first_party": first_party(str(s.get("server") or ""), _hosts,
                                                   (data.get("entries") or {}).get(s.get("server"))),
                    })
    except Exception as exc:                       # noqa: BLE001
        # Named separately from `observed`: "we could not read the findings" and "we could not read
        # the behaviour profile" send the user to different files.
        data["errors"]["findings"] = f"{type(exc).__name__}: {exc}"

    # OBSERVED (wrap) — what `wrap` watched inside the client's already-authenticated pipe, for the
    # servers `verify` can NEVER reach: a session-bound-auth server binds its login to the one live
    # MCP session, so verify's own session times out and reports INCOMPLETE forever. This is a
    # WEAKER claim than verified and keeps its own key. It must never be merged into `verified` or
    # `verified_runs` — membership there is read as verified across this file (observed.py's
    # honesty line), and observation is not reproduction.
    data["wrap_observed"] = {}
    try:
        from . import observed as observed_mod
        # ONE wide spool read decides whether any of this work is needed. On a machine without
        # wrap — every machine, until someone installs it — the set is empty and the loop below
        # never runs, so the common case costs one read rather than one read per server.
        _wrapped_names = {str(r.get("server")) for r in spool.read(limit=100000)
                          if r.get("adapter") == "wrap" and r.get("server")}
        _store_w = _dict_at(data, "store", {"servers": {}})
        for _k in (_store_w.get("servers") or {}) if _wrapped_names else ():
            try:
                _names_k = {str(_k), history.display_name(_store_w, str(_k))} | {
                    str(a) for a in ((_store_w.get("servers") or {}).get(_k) or {}).get("aliases") or []}
            except Exception:                      # noqa: BLE001
                _names_k = {str(_k)}
            if not (_names_k & _wrapped_names):
                continue                           # wrap never watched this one — no second read
            _ob = observed_mod.observe(_store_w, str(_k))
            if _ob is None:
                continue
            # Keyed by BOTH the display name (what a rendered row carries) and the store key,
            # because callers hold whichever one they happen to have.
            data["wrap_observed"][_ob.server] = _ob.to_dict()
            data["wrap_observed"][str(_k)] = _ob.to_dict()
    except Exception as exc:                       # noqa: BLE001
        data["wrap_observed"] = {}
        data["errors"]["wrap_observed"] = f"{type(exc).__name__}: {exc}"

    # Config-only findings (configcheck.py), recomputed from the entries just discovered — never
    # persisted, so they can't go stale and they exist on the machine that has never run a verify.
    # This is the beta-tester-1 fix reaching the panel: her Findings tab said 0 because verify had
    # never run, while her config alone carried four findings. Merged into the same list so the
    # count and table treat them as first-class; class "config" says where they came from.
    try:
        data["findings"].extend(_config_finding_rows(data.get("entries") or {}))
    except Exception as exc:                       # noqa: BLE001
        data["errors"]["configcheck"] = f"{type(exc).__name__}: {exc}"

    # THE PERSON'S MUTE (`mcpgawk wrong`, or Mute on /next), stamped ONCE over every finding from
    # every producer — verify's report above and configcheck's rows just appended — the way
    # first_party is a fact on the record. Every reader then asks `muted_by_you`. Until
    # 2026-09-07 the dashboard read only the engine's `suppressed` flag and /next read only the
    # store: a mute from /next left the Findings tab unchanged.
    try:
        _st = _dict_at(data, "store", {"servers": {}})
        for _rec in data["findings"]:
            _rec["muted"] = finding_id(_rec) in history.muted(
                _st, history.resolve(_st, str(_rec.get("server") or "")))
    except Exception as exc:                       # noqa: BLE001 — an unreadable mute list is said
        data["errors"]["muted"] = f"{type(exc).__name__}: {exc}"

    try:
        from .verify import unavailable_reason
        data["verify_blocked"] = unavailable_reason()
    except Exception:                              # noqa: BLE001
        data["verify_blocked"] = "verification engine not available in this install"

    try:
        data["monitor"] = monitor_status()
    except Exception as exc:                       # noqa: BLE001 — degrade the tile, not the page
        data["monitor"] = {"installed": False, "db_present": False, "error": str(exc)}

    try:
        data["gateway"] = gateway_status()
    except Exception as exc:                       # noqa: BLE001 — degrade the tile, not the page
        data["gateway"] = {"installed": False, "audit_present": False, "error": str(exc)}

    return data


def _agent_rows(d: dict[str, Any]) -> list[tuple[str, str, str, int, str]]:
    """(client_key, label, state, server_count, detail) per agent found on this machine.
    The client key is what a Protect action must carry — labels are display-only."""
    from .status import CLIENT_LABELS

    counts: dict[str, int] = {}
    for entry in (d.get("entries") or {}).values():
        if isinstance(entry, dict):
            for c in entry.get("_clients") or []:
                counts[str(c)] = counts.get(str(c), 0) + 1
    # An agent with only claude.ai connectors has a row too, as in `mcpgawk status` (W5).
    connectors = {str(c): n for c, n in (d.get("connectors") or {}).items()
                  if isinstance(n, int) and n > 0} if isinstance(d.get("connectors"), dict) else {}
    for c in connectors:
        counts.setdefault(c, 0)
    undeclared = {str(c): n for c, n in (d.get("undeclared") or {}).items()
                  if isinstance(n, int) and n > 0} if isinstance(d.get("undeclared"), dict) else {}
    for c in undeclared:
        counts.setdefault(c, 0)

    rows = []
    for client, n in sorted(counts.items(), key=lambda kv: -kv[1]):
        label = CLIENT_LABELS.get(client, client)
        if client in (d.get("adapters") or {}):
            on = (d.get("hooks") or {}).get(client)
            if on:
                # "every MCP call checked against your baseline" was rendered from `on` alone —
                # which only says the hook RUNS. On the founder's machine (2026-08-18) that line
                # sat beside a green chip while `mcpgawk status`, from the same spool, reported
                # 1513 calls seen, 57 checked and 1456 NOT checked: the guard declined for want of
                # a baseline projection and let them through. A 26x overstatement of protection, on
                # the screen a beta tester screenshots. `_activity_headline` had already been fixed
                # for exactly this and its docstring says so; the Agents tab kept the old claim.
                #
                # THE CALL COUNTS ARE MACHINE-WIDE, said ONCE above the table (`agents_call_words`):
                # this row repeated "74 of 1312" on every hooked agent, Cursor and Codex included
                # (W14, 2026-11-27). The row says what the hook does for THIS agent.
                rt = d.get("runtime")
                words = None
                if isinstance(rt, dict):
                    from . import status as _status
                    words = _status.hook_words(client, servers=n,
                                               connectors=connectors.get(client, 0), facts=rt,
                                               others=undeclared.get(client, 0))
                det = ("hook installed — " + words.removeprefix("hook running; ") if words
                       else "hook installed")
                rows.append((client, label, "on", n, det))
            else:
                rows.append((client, label, "off", n,
                             "hook point exists but is not installed"))
        else:
            why = (d.get("no_hook") or {}).get(client, "no pre-execution hook point")
            rows.append((client, label, "none", n, why))
    # THE CONNECTORS, on every agent's row, as status names them (N10, re-walk 2026-11-30):
    # `on_words` mentions them only for an agent with no other server, so the Agents tab dropped
    # them for every agent status still named them under.
    from . import status as _st
    return [(c, lbl, st, n, f"{det}; {_st.connector_words(connectors[c])}"
             if connectors.get(c) and "connector" not in det else det)
            for c, lbl, st, n, det in rows]


def agents_call_words(d: dict[str, Any]) -> str:
    """The call log's counts for every agent on this machine together, said once on the Agents
    tab. MACHINE-WIDE: the counts are not split by agent, so they are never printed on an
    agent's row (W14). Never claims a call was checked that the log does not count as checked."""
    act = _dict_at(d, "activity")
    seen = act.get("calls") or 0
    checked, deferred = act.get("checked"), act.get("deferred") or 0
    # NOT CHECKING AGAINST A BASELINE (2026-11-27): spool counts a HELD call as checked,
    # so with nothing approved this row read "every MCP call checked against your
    # baseline (5 on this machine)" for five calls held for want of one. Where the hook
    # is not checking against approvals, the row says what it does (status.on_words).
    # WHAT THE HOOK DOES is always said, in status's own words through status's own
    # function (W5, 0.1.95 walk: with a server approved this row dropped them, so "N
    # server(s) allowed by name pass, their tools not checked" was in `mcpgawk status`
    # and missing here, beside a cause this tab had worked out for itself).
    nc = _not_checked_summary(d)
    if checked is None:
        log = "this log does not record how many calls were checked"
    elif not seen:
        log = "no MCP calls seen yet, so nothing has been checked"
    elif deferred:
        # THE WINDOW, NOT THE LIFETIME. This read "113 of 2206 call(s) were checked"
        # — six weeks of history, in which every kite deferral happened in July and
        # kite has been checked since 9 August. What a person needs is what is true
        # now, and WHICH servers are uncovered (founder, 2026-09-08).
        _wd = act.get("window_days") or 7
        _wc, _wk = act.get("window_calls"), act.get("window_checked")
        _wdef = act.get("window_deferred") or 0
        _who = [str(x) for x in (act.get("window_deferred_servers") or [])][:3]
        if _wc is None or _wk is None:
            _why = nc.get("all_words") or ""
            log = (f"on this machine {_num(checked)} of {_num(seen)} call(s) were checked; "
                   f"{_num(deferred)} were NOT" + (f": {_why}" if _why else ""))
        elif not _wc:
            log = (f"no MCP calls in the last {_wd} days "
                   f"({_num(checked)} of {_num(seen)} checked since "
                   f"{_local_stamp(act.get('first_seen'))[:10] if act.get('first_seen') else ''})")
        elif not _wdef:
            log = (f"every MCP call checked against your baseline "
                   f"({_num(_wk)} in the last {_wd} days on this machine)")
        else:
            # ONE LINE PER SERVER, each with the cause the hook RECORDED for its calls
            # (not_checked.py). This tab used to work a cause out from the server's
            # name and today's configs: "no config on this machine declares it, so
            # nothing can measure it" for calls the hook had passed by name (W6).
            _bits = not_checked.server_lines(nc.get("window_by_server"), top=3)
            log = (f"in the last {_wd} days {_num(_wk)} of {_num(_wc)} call(s) on "
                   f"this machine were checked. {_num(_wdef)} were NOT"
                   + (": " + "; ".join(_bits) if _bits else
                      (f", all to {', '.join(_who)}" if _who else ""))
                   # Said of THESE calls, never as the rule: since W1 class G a server
                   # no person approved is blocked, so "a server with no baseline is
                   # let through" stopped being true (status.on_words, 2026-11-27).
                   # One register with Activity and status (N7-N11 batch): "They went through."
                   + ". They went through.")
    else:
        log = (f"every MCP call checked against your baseline "
               f"({_num(checked)} on this machine)")
    # spool counts a BLOCKED call as checked, so where no hooked agent's hook is checking against
    # approvals "every MCP call checked against your baseline" would be false (2026-11-27): only
    # the count is said. The agents' rows say what their hook does (status.hook_words).
    rt = d.get("runtime")
    if log.startswith("every MCP call checked") and isinstance(rt, dict):
        from . import status as _status
        hooked = [c for c in (d.get("hooks") or {}) if (d.get("hooks") or {}).get(c)
                  and c in (d.get("adapters") or {})]
        _n = {c: sum(1 for e in (d.get("entries") or {}).values()
                     if isinstance(e, dict) and c in (e.get("_clients") or [])) for c in hooked}
        if not any(str(_status.hook_words(
                c, servers=_n[c], facts=rt,
                connectors=_n_conn if isinstance(_n_conn := _dict_at(d, "connectors").get(c), int) else 0) or "")
                   .startswith("every call to an MCP server checked") for c in hooked):
            log = f"{count_noun(int(seen), 'MCP call')} seen on this machine"
    return log


#: The severity vocabulary — FOUR tiers, fixed, used everywhere including the sort order and the
#: coverage bar. Snyk uses critical/high/medium/low, Stainless fatal/error/warning/note; the point
#: is not which words but that there is exactly one set. Ours is stated in terms of what is true of
#: a server rather than borrowed from vulnerability scanning, because "medium severity MCP server"
#: means nothing.
#:
#: UNVERIFIED is the important one and the reason this list is not three long: a server nothing has
#: ever watched is not clean, and every other surface in this product already refuses to let absence
#: read as safety. It is the "Not Scanned" segment Snyk puts in its coverage bar.
#: FINDINGS exists because "At baseline" was counting servers we had CONVICTED. On 2026-07-30 the
#: result banner read "21 tool(s) with findings on 2 server(s): browserstack, vault-rag" while the
#: coverage bar two inches below counted both of them, in green, as At baseline. `_classify` asked
#: only "was it observed?" — so watching a server and catching it misbehaving moved it into the
#: SAFE segment. A server we convicted is not at its baseline; it is the most important thing on
#: the page.
TIERS = (
    # HELD, FROM THE HOLD SOURCE (hold.py), in its word. This tier was "Blocked: a call was
    # blocked", read from the call log: it listed a server for one blocked call in its past and
    # took a changed server out of Changed for the same reason, so neither filter showed what
    # status prints (X5, 2026-11-27). The id stays "blocked" for the Held filter's links and the
    # row's own chip; /api/state and status --json give such a record tier "changed" with its
    # `hold` state (shown_tier), because Held is a count of the Changed servers.
    ("blocked", "Held", "changed since its baseline, and every call is blocked until you "
                        "approve it"),
    # APPEARED: in an agent config since `approve --fleet`, never approved by anyone. The scan has
    # named these since 0.1.68; the panel counted them as Unverified (or, held, nowhere) until
    # 2026-10-05, so one HOME read "1 appeared" in the terminal and nothing at all here.
    ("appeared", "Appeared", "in an agent config since your fleet approval — named, not trusted; "
                             "nothing you approved to check its calls against"),
    # CHANGED COUNTS EVERY CHANGED SERVER, the held ones included (X5): status's "N server(s)
    # changed since their baseline" is this chip's number, and Held is a count of them.
    ("changed", "Changed", "changed since its baseline and waiting on your decision; Decisions "
                           "says which of its calls are blocked"),
    # "With findings", not "Findings": every tier counts SERVERS, and the Findings tab's badge
    # counts FINDINGS. One page read "5 Findings" in the radar and "6" on the Findings tab —
    # the same word, two units (live 2026-09-03). The label now carries its unit.
    ("findings", "With findings", "verification caught it doing something — exfiltration, SSRF "
                                  "or injected output"),
    # NOT "never watched": a server verify exercised but nobody approved lands here too (A,
    # 2026-10-05) — it was watched, and there was no approval to verify it against.
    ("unverified", "Unverified", "not verified against a baseline — absence of a finding, "
                                 "not safety"),
    # OBSERVED IS NOT VERIFIED, AND SAYS SO IN ITS OWN NAME. A session-bound-auth server can never
    # be verified here: the login belongs to the client's live session and verify's own session
    # times out. `wrap` rides that authenticated pipe and watches the real calls — real evidence,
    # weaker than reproduction. Without this tier such a server sat in "Unverified" beside servers
    # nothing had ever looked at, so the one thing we DID know about it was invisible; the only
    # alternative on offer — letting it reach "At baseline" — would have sold observation as
    # verification, which is the mistake observed.py exists to make impossible.
    ("observed", "Observed (wrap)", "watched in your client's real traffic — observation, not "
                                    "reproduction: the sandbox checks were not run"),
    # "VERIFIED", NOT "AT BASELINE" — the label only; the key stays "baseline" so URLs, filters
    # and stored state keep working. The journey says "N at an approved baseline" (approved, as
    # `mcpgawk status` counts it); this tier also needs behaviour observed. One page read "1 at an
    # approved baseline" beside "At baseline 0" (walk, 2026-10-05): one word, two facts. The
    # tier's own name is now the pair of "Unverified".
    # "its baseline", not "what you approved": the record may be a first sighting (2026-10-09).
    ("baseline", "Verified", "matches its baseline, and behaviour was observed"),
)


#: What is true of a held sighting whose config entry has gone — never "approved".
_HELD_GONE = "appeared, then removed from every config — never approved"


def _classify(name: str, key: str | None, d: dict) -> str:
    """One server's tier. Ordered worst-first: the first thing that is true wins."""
    # A BLOCKED CALL IN THE LOG IS NOT A TIER (X5): it is a fact about a call, which Today's row
    # and the agent map still state (`had_blocked_call`). The tier says what is true of the
    # server NOW, and "held" comes from the one hold source below.
    # APPEARED outranks everything a baseline answers: there is no approved surface to have
    # changed from, and a finding on a server nobody accepted is still, first, a server nobody
    # accepted.
    # DELIBERATELY ABOVE "changed", including the one case where it costs a count: a config entry
    # now pointing at a target the fleet never approved, reaching a server identity that HAS a
    # baseline and has drifted from it. That server is pending AND appeared; it shows as Appeared,
    # so the Changed chip can read lower than the pending count. The drift is measured from a
    # baseline this config entry was never vouched for — the first question is whether the entry
    # belongs at all, and approving it (which admits the entry) puts the drift back in front.
    # Pinned by test_approve_ends_appeared::test_a_changed_target_with_pending_drift_….
    if name in (d.get("appeared") or {}):
        return "appeared"
    # Convictions outrank "changed" and "unverified": a server verification CAUGHT doing something
    # is a stronger statement than one whose declared surface moved, and it must never fall through
    # to "baseline" just because it was observed.
    # CHANGED OUTRANKS FINDINGS. The briefing's own rule: "a server waiting on a decision is
    # BLOCKED right now; findings are evidence already in hand". Ordering findings first put
    # browserstack, gitnexus and resend — all changed, all blocked — under the Findings chip, so
    # one page said "1 Changed" in the radar, "4 servers changed" in the ask card and "4
    # approval(s) waiting" in the strip (2026-09-03). Three numbers for one fact.
    _waiting = pending_keys_for(name, key, d)
    if _waiting:
        # HELD OR CHANGED: what the guard hook does to its calls, the answer status prints
        # (hold.state_here over collect()'s `holds`). With no hook nothing is held.
        from . import hold as _hold
        _hl, _cover = _holds(d), _hold_cover(d)
        if any(_hold.state_here(_hl.get(k), _cover) == _hold.HELD for k in _waiting):
            return "blocked"
        return "changed"
    real = [f for f in (d.get("findings") or [])
            if f.get("server") == name and not f.get("first_party") and not muted_by_you(f)]
    if real:
        return "findings"
    # OBSERVED means "a run exercised it", not "a run convicted it". Testing membership of the
    # convictions map made every clean server permanently "unverified", so the coverage bar could
    # only ever improve by finding something WRONG. A run that exercised nothing (toolsChecked 0 —
    # e.g. an OAuth server that never listed its tools) is correctly still unverified.
    ran = (d.get("verified_runs") or {}).get(name)
    # A run that proved nothing (its sign-in never completed, or it saw another surface) did not
    # exercise this server, whatever its count says (N1).
    exercised = run_watched_something(d, name)
    if not exercised and name not in (d.get("observed") or {}):
        # Nothing verified it — but wrap may have WATCHED it. That is a real, weaker fact, and it
        # is checked only here, after every stronger tier has declined: an observed server with
        # findings is still a server with findings.
        _obs = d.get("wrap_observed") or {}
        if name in _obs or (key and str(key) in _obs):
            return "observed"
        return "unverified"
    # VERIFIED MEANS "AGAINST WHAT YOU APPROVED". An exercised run on a server with no approved
    # record — no store entry, or one with no sighting — put it here (property suite, 2026-10-05).
    # With nothing approved there is nothing to have matched: it is Unverified, the pair of this
    # tier. Not Observed: that tier says the sandbox checks were NOT run, and here they were.
    if not _has_approval(d, key):
        return "unverified"
    # A RUN THAT DID NOT COMPLETE IS NOT A VERIFICATION (review H6, 2026-11-12): checks that never
    # completed prove nothing, and verify_verdict already calls such a run "incomplete — not
    # clean". It stays Unverified, the pair of this tier, until a run completes.
    if isinstance(ran, dict) and (ran.get("checkErrors") or 0) > 0:
        return "unverified"
    return "baseline"


def pending_keys_for(name: str, key: str | None, d: dict) -> list[str]:
    """The records waiting on a decision that one table row stands for: its own key, and any
    other pending record answering to the same config name (two records under one alias)."""
    pending = d.get("pending") or []
    if not pending:
        return []
    servers = (d.get("store") or {}).get("servers") if isinstance(d.get("store"), dict) else None
    servers = servers if isinstance(servers, dict) else {}
    return [k for k in pending
            if k == key or (isinstance(servers.get(k), dict)
                            and name in (servers[k].get("aliases") or []))]


def had_blocked_call(name: str, d: dict) -> bool:
    """Did the call log record a blocked call to this server (the whole log, or the display
    window a hand-built `d` supplies). A fact about calls, shown beside the server's state."""
    return name in (d.get("denied_servers") or set()) or any(
        c.get("decision") == "deny" for c in (d.get("recent_calls") or [])
        if isinstance(c, dict) and c.get("server") == name)


def tier_servers(rows: "Iterable[tuple[str, dict, str | None, str]]", d: dict) -> dict[str, set[str]]:
    """{tier: the SERVERS under it}, for a chip's count: a record is counted once however many
    config names reach it, and each record waiting on a decision is counted as status counts it.
    The chips counted table rows, so one changed record configured as `kite` and `kite#2` was
    two Changed servers beside status's one (X5, 2026-11-27).
    HELD IS A COUNT OF THE CHANGED ONES, as status says it ("5 changed since their baseline: 1
    held, …"): "changed" holds every server waiting on a decision, held ones included, and
    "blocked" the records among them the hold source calls held. The chips read "1 Held" and
    "4 Changed" beside status's "5 changed: 1 held" until 2026-11-29."""
    from . import hold as _hold
    out: dict[str, set[str]] = {t: set() for t, _, _ in TIERS}
    _hl, _cover = _holds(d), _hold_cover(d)
    for name, _entry, key, tier in rows:
        if tier in ("blocked", "changed"):
            _ks = pending_keys_for(name, key, d) or [key or name]
            out["changed"].update(_ks)
            out["blocked"].update(k for k in _ks
                                  if _hold.state_here(_hl.get(k), _cover) == _hold.HELD)
        else:
            out.setdefault(tier, set()).add(key or name)
    return out


#: Held is a count of the Changed servers (X5), so wherever tiers are counted side by side it is
#: shown after Changed and says so: "5 Changed · 1 of them Held", never "1 Held · 5 Changed".
HELD_OF_CHANGED = "of them Held"


def _shown_tiers(rows: "Iterable[tuple[str, str, str]]") -> list[tuple[str, str, str]]:
    """TIERS in the order a count of them is read: Held after Changed, as a part of it."""
    rows = list(rows)
    held = [(t, HELD_OF_CHANGED, why) for t, _l, why in rows if t == "blocked"]
    out: list[tuple[str, str, str]] = []
    for row in rows:
        if row[0] == "blocked":
            continue
        out.append(row)
        if row[0] == "changed":
            out += held
    return out


def shown_tier(tier: str) -> str:
    """The tier a machine reader is given: a held server is a changed one (X5). "blocked" is the
    Held filter's id and the row's own chip, never a tier apart from Changed."""
    return "changed" if tier == "blocked" else tier


def _hold_of(key: str | None, d: dict) -> str | None:
    """hold.state_here for a record waiting on a decision; None for any other."""
    if not key or key not in (d.get("pending") or []):
        return None
    from . import hold as _hold
    return _hold.state_here(_holds(d).get(key), _hold_cover(d))


def _has_approval(d: dict, key: str | None) -> bool:
    """`history.approved(store, key) is not None` — the rule `status` and `protect` count by —
    guarded for a key with no store entry and for a damaged entry that is not an object."""
    if not key:
        return False
    servers = (d.get("store") or {}).get("servers") if isinstance(d.get("store"), dict) else None
    if not isinstance(servers, dict) or not isinstance(servers.get(key), dict):
        return False
    from . import history as _h
    return _h.approved({"servers": servers}, key) is not None




def policy_rows(d: dict[str, Any]) -> list[tuple[str, str, str, str]]:
    """(policy, enforced by, state on this machine now, chip class) — five statements an
    enterprise reviewer maps to controls (founder, 2026-09-03: "Server approval required · Least
    privilege · Continuously verify integrity · Detect & respond to change · Audit everything").
    mcpgawk enforced most of these and stated none as policy. The state column is READ, never
    asserted: a control that is off says off, and no row is ever a percentage.
    """
    from . import history as _h
    store = _dict_at(d, "store", {"servers": {}})
    agents = _agent_rows(d)
    covered = sum(1 for _k, _l, st, _n, _det in agents if st == "on")
    pending = len(d.get("pending") or [])
    # ONE count carries the noun "baseline" (protect.baseline_facts). This row said "18
    # baseline(s)" of every approved record, changed ones included, beside status's 11 (W16).
    from .protect import baseline_facts
    _bf = baseline_facts(store if isinstance(store.get("servers"), dict) else {"servers": {}},
                         pending=d.get("pending"))
    _at_n, _waiting_n = len(_bf.at_baseline), len(_bf.changed_waiting)
    _unwatched = (f"{_at_n} server(s) {_bf.words()}, re-checked only when someone scans"
                  + (f" · {_waiting_n} changed since their baseline and waiting on you"
                     if _waiting_n else ""))
    rows: list[tuple[str, str, str, str]] = []
    # 1
    # EACH STATE COUNTED APART (F1, W1): "7 changed server(s) held where the guard hook is
    # installed" stood over two whose calls all still passed. The count is hold.count_words over
    # the one per-server answer; with no hook it says nothing is blocked.
    _changed = f": {_hold_counts(d)}" if pending else ""
    st = (f"guard in {covered} of {len(agents)} agent(s) · {pending} changed server(s){_changed}"
          if agents else "no agents found on this machine")
    rows.append(("Server approval required",
                 "a baseline is trusted only after `mcpgawk approve`; the guard hook blocks "
                 "a tool that is not in the approved baseline",
                 st, "ok" if covered and covered == len(agents) else "warn"))
    # 2
    # ONE answer to "is a gateway running, and is it enforcing" (liveness.gateway_state), the
    # Gateway tab's and status's. This row tested the listen address, so a stdio gateway (live,
    # no address) read "gateway not running", and a live gateway on a lapsed licence read
    # "allowlists enforced" under the Gateway tab's alarm (W4, 2026-11-27).
    from .liveness import CANNOT_TELL, gateway_state, gateway_trail_words, monitor_word
    gw = d.get("gateway") or {}
    _gs = gateway_state(gw, _hook_cover(d))
    rows.append(("Least privilege",
                 "per-principal tool allowlists at the gateway; the scan names every tool that "
                 "can write or send data and says when a read-only token would do",
                 _gs.short, _gs.chip))
    # 3
    # ONE answer to "is the monitor running" (liveness.monitor_word). `watched` tested
    # isinstance(dict) on a LIST, so a running monitor always read "0 server(s)"; and "cannot
    # tell" read "NOT running" (W3).
    mon = d.get("monitor") or {}
    _mw = monitor_word(mon)
    watched = monitor_watched_live(mon)             # the Monitor tab's own "watched live"
    rows.append(("Continuously verify integrity",
                 "every scan compares the exact surface pin against the approved one; the "
                 "monitor re-checks on a schedule",
                 (f"{_mw.short} · {watched} server(s) re-checked on a schedule"
                  if _mw.running and watched is not None
                  else f"{_mw.short} · which servers it is re-checking could not be read"
                  if _mw.running
                  else f"{_mw.short} (the run registry is unreadable) · {_at_n} server(s) "
                       f"{_bf.words()}" if _mw.state == CANNOT_TELL
                  else f"{_mw.short} — {_unwatched}"),
                 _mw.chip))
    # 4
    moved = _h.changed_within(store, days=7)
    rows.append(("Detect and respond to change",
                 "drift is itemised per tool, and Decisions says which calls are blocked "
                 "until a person decides; verify reproduces behaviour in a sandbox",
                 f"{len(moved)} server(s) moved off their baseline in the last 7 days · {pending} awaiting a "
                 f"decision · {last_verify_words(d)}",
                 "warn" if pending else "ok"))
    # 5
    act = _dict_at(d, "activity")
    calls = act.get("calls") or 0
    # An absent gateway trail is not a pass and not a fault by itself: with no gateway running
    # there is nothing to trail; under a running gateway it is a warning. The green chip read
    # "gateway trail absent" (W17, 2026-11-27).
    _trail, _trail_warn = gateway_trail_words(_gs, bool(gw.get("audit_present")))
    rows.append(("Audit everything",
                 "every hooked call lands in the spool (arguments never recorded); every gateway "
                 "decision in a hash-chained trail; every run in the run registry",
                 f"{_num(calls)} call(s) recorded · {_trail} · "
                 f"{len(d.get('runs') or [])} recent run(s)",
                 "ok" if calls and not _trail_warn else "warn"))
    return rows


def _servers_of_this_run(rep_doc: dict, targets: dict) -> list[dict]:
    """The report entries THIS run produced — never the ones `_merge_verify_report` carried
    forward from earlier runs. The banner for a one-server verify of resend read "20 first-party
    finding(s) folded" (2026-09-03): browserstack's, from the fleet run four minutes earlier,
    counted off the merged file. A banner describes its own run, or it is the stale-verify
    banner in a new coat."""
    out = []
    for s in (rep_doc.get("servers") or []):
        if not isinstance(s, dict):
            continue
        sname = str(s.get("server") or "")
        if not sname or (targets and sname not in targets):
            continue
        out.append(s)
    return out


def _merge_verify_report(report_path: Path | str, prev_report: dict) -> None:
    """Preserve servers the latest run did not cover, instead of deleting their results.

    `gawk-verify --out` writes the report for the run it just did. The panel verifies ONE server
    at a time by design (a fleet run costs minutes), so every row-level verify replaced the file
    with a single-server report and silently erased every other server's reproduced findings: the
    pill flipped red -> green "At baseline" and the Findings tab claimed "No verify has run yet"
    seconds after one had.

    What is deliberately NOT done here: recomputing the top-level `summary`. That value is derived
    by the engine's status algebra over the servers IT verified, and synthesising a merged one in
    Python would be a fourth implementation of the algebra we just finished consolidating. The
    summary therefore keeps describing THIS run, `merged` says the server list is wider than it,
    and every server entry carries `verifiedAt` so a preserved result can be shown with its age
    rather than passed off as current.
    """
    try:
        fresh = json.loads(Path(report_path).read_text(encoding="utf-8")) or {}
    except (OSError, ValueError):
        return                       # nothing written (engine failed) — leave the previous file be

    now = fresh.get("generatedAt") or ""
    fresh_servers = [s for s in (fresh.get("servers") or []) if isinstance(s, dict)]
    covered = {s.get("server") for s in fresh_servers}
    for s in fresh_servers:
        s.setdefault("verifiedAt", now)

    kept = []
    for s in (prev_report.get("servers") or []):
        if not isinstance(s, dict) or s.get("server") in covered:
            continue                 # this run has a newer answer for it
        s.setdefault("verifiedAt", prev_report.get("generatedAt") or "")
        kept.append(s)

    if not kept:
        return                       # the run covered everything we had — the file is already right

    fresh["servers"] = fresh_servers + kept
    fresh["merged"] = True
    # Same treatment for run-level errors, so a server that failed to start does not vanish either.
    fresh_errors = [e for e in (fresh.get("errors") or []) if isinstance(e, dict)]
    fresh["errors"] = fresh_errors + [
        e for e in (prev_report.get("errors") or [])
        if isinstance(e, dict) and e.get("server") not in covered
    ]
    try:
        tmp = f"{report_path}.{os.getpid()}.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(fresh, fh, indent=2, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, report_path)
    except OSError:
        pass                         # a read-only HOME must not fail an otherwise-good run


def verify_verdict(*, checked: int, skipped: list, errors: int, hits: int,
                   folded: int = 0, backend: str | None = None,
                   degraded: str | None = None,
                   label_noise: str | None = None,
                   rejected: list | None = None) -> tuple[str, str, str]:
    """(outcome, level, detail) for one server a verify run touched.

    "observed" is NOT a verdict — it says we managed to run, which is a fact about US. The founder
    watched this page award `browserstack` a green `observed` chip while the grey text beside it
    read "20 with findings": the chip said good news, the sentence said his most-used server was
    convicted on every tool checked.

    Order matters and is deliberate — the first thing that is true wins:
      convictions > checks that never completed > checks never attempted > NOTHING CHECKED > clean.
    """
    bits = [f"{checked or hits} tool(s) watched"]
    if skipped:            # never let an untested tool read as a clean one
        bits.append(f"{len(skipped)} not invoked — absence there proves nothing")
    if errors:
        bits.append(f"{errors} check(s) never completed")
    if rejected:           # J1 narrowed (FOUNDER 2026-11-15): judged on the rest, these LISTED
        bits.append(f"{len(rejected)} answered the test input with an error, not judged: "
                    + ", ".join(str(t) for t in rejected[:8])
                    + (f", +{len(rejected) - 8} more" if len(rejected) > 8 else ""))
    if backend:            # the truth about isolation, per server, instead of a claim
        bits.append(f"isolation: {backend}")
    if degraded:           # container isolation was requested and did NOT run — say why
        bits.append(f"ran WITHOUT container isolation — {degraded.split('—')[0].strip()}")
    if folded:             # classified, never dropped — the list is on the Findings screen
        bits.append(f"{folded} first-party finding(s) folded (the vendor's own traffic)")
    if label_noise:        # the server's own labels were noise and were ignored — SAY so here,
        # not only in the JSON. Kite sat "verified-looking" for two weeks behind blanket labels
        # because no human surface ever printed the reason ([FOUNDER] 2026-08-14). The note's
        # first clause already reads as a sentence; prefixing "ignored as uninformative" again
        # printed the phrase twice on the founder's row.
        bits.append(f"its own {label_noise.split('—')[0].strip()}")
    detail = " · ".join(bits)

    if hits:               # convictions outrank everything: this is the headline, not an aside
        return (f"{hits} tool(s) with findings", "bad", detail)
    if errors:             # nothing proven wrong AND some checks never ran => not clean
        return ("incomplete — not clean", "warn", detail)
    if skipped:
        return (f"partial — {checked} of {checked + len(skipped)} checked", "warn", detail)
    if not checked:
        # ZERO checked is not a clean pass, it is the absence of one. This used to fall through to
        # the green badge, so a server with 85 declared tools and a 0/85 coverage bar on the same
        # page was awarded "clean - 0 tool(s)" AND counted into the headline "1 clean".
        return ("not verified — 0 tool(s) checked", "warn", detail)
    return (f"clean — {checked} tool(s)", "ok", detail)


def classified_servers(d: dict[str, Any]) -> list[tuple[str, dict, str | None, str]]:
    """(name, entry, store_key, tier) for every discovered server, sorted worst-first.
    One classification, shared by the page and the CSV export — two copies would be two answers."""
    entries = d.get("entries") or {}
    servers = (d.get("store") or {}).get("servers") or {}
    out: list[tuple[str, dict, str | None, str]] = []
    for name, entry in entries.items():
        if not isinstance(entry, dict):
            continue
        key = next((k for k, v in servers.items()
                    if name in ((v or {}).get("aliases") or [])), None)
        out.append((name, entry, key, _classify(name, key, d)))

    # FALL BACK TO THE APPROVED BASELINE. This list used to be purely discovery-driven, so when
    # discovery came back short the panel reported "0 of 0 server(s)" while the CLI, at the same
    # instant on the same HOME, listed 15. Worse than a wrong number: a server you approved and
    # which then vanished from every config is exactly the one worth seeing, and it was the one
    # guaranteed to be missing. Anything in the trust store that discovery did not account for is
    # added here and marked, so the row can say it is not currently configured.
    seen_names = {n for n, _, _, _ in out}
    seen_keys = {k for _, _, k, _ in out if k}
    for key, rec in servers.items():
        aliases = [a for a in ((rec or {}).get("aliases") or []) if a]
        label = aliases[0] if aliases else key
        already = key in seen_keys or label in seen_names or any(a in seen_names for a in aliases)
        if already:
            continue
        out.append((label, {"_baseline_only": True}, key, _classify(label, key, d)))

    order = {t: i for i, (t, _, _) in enumerate(TIERS)}
    out.sort(key=lambda r: (order.get(r[3], 9), r[0]))
    return out


def _esc_attr(v: object) -> str:
    return html.escape(str(v), quote=True)


# --------------------------------------------------------------------------------------------- #
# WHAT IS SHOWN IS NOT WHAT IS STORED (ledger X6, 0.1.95 walk). The store keeps a target's PATH on
# purpose (`history.adhoc_target`: masking it there would re-key servers and could merge two whose
# paths differ only by a token), so a path secret is whole in an alias, in the KEY of a server
# that asserts no name, in the fleet's recorded targets and in an `mcp-remote <url>` argument. The
# detail page joined the aliases straight into the markup. No second masker: every helper below
# is `redact.redact_url_for_display`, applied where a response leaves this module.
# --------------------------------------------------------------------------------------------- #

def shown(value: object) -> str:
    """An alias, key, target or command line as it is SHOWN: every URL in it through the display
    masker, the host, package and flag names kept. Idempotent."""
    from .redact import redact_urls_in_text
    text = str(value)
    return redact_urls_in_text(text) or text


def resolve_shown(value: str, known: "Iterable[str]") -> str:
    """The stored identifier a shown one stands for. A link, a form field and a printed command
    carry the SHOWN form, so the way back is here: the value itself when it is stored as given,
    else the ONE stored identifier that is shown as it. Two servers whose keys differ only by the
    masked part are shown alike; then nothing is guessed and the value comes back unchanged."""
    known = list(dict.fromkeys(str(k) for k in known))
    if not value or value in known:
        return value
    hits = [k for k in known if shown(k) == value]
    return hits[0] if len(hits) == 1 else value


def stored_key(posted: str) -> str:
    """The stored key or name a POSTED one stands for. A page's hidden `key` field carries the
    shown form; it is led back to the one server shown that way before any action reads it. When
    two are shown alike, or the store cannot be read, it stays as posted and the action finds no
    such server, which it says."""
    if "***" not in posted:
        return posted
    try:
        from . import history as _hist
        return resolve_shown(posted, known_idents({"store": _hist.load()}))
    except Exception:                              # noqa: BLE001 — never a guess
        return posted


def known_idents(d: dict[str, Any]) -> list[str]:
    """Every identifier a page can link to or post: store keys, aliases, config names."""
    servers = (d.get("store") or {}).get("servers") or {}
    out = [str(k) for k in servers]
    for rec in servers.values():
        out += [str(a) for a in ((rec or {}).get("aliases") or []) if a]
    return out + [str(n) for n in (d.get("entries") or {})]


def _path_secrets(d: dict[str, Any]) -> list[str]:
    """The path segments the display masker would mask, in every target this machine's store and
    agent configs carry. Longest first, so one that contains another is replaced whole."""
    from .redact import _URL_IN_TEXT, redact_url_for_display
    from urllib.parse import parse_qsl, urlsplit
    store = d.get("store") or {}
    servers = store.get("servers") or {}
    found: set[str] = set()

    def _walk(v: Any) -> None:
        if isinstance(v, dict):
            for k, x in v.items():
                _walk(k)
                _walk(x)
        elif isinstance(v, (list, tuple, set, frozenset)):
            for x in v:
                _walk(x)
        elif isinstance(v, str) and "://" in v:
            for m in _URL_IN_TEXT.finditer(v):
                try:
                    raw = urlsplit(m.group(0)).path.split("/")
                    kept = urlsplit(redact_url_for_display(m.group(0)) or "").path.split("/")
                except ValueError:
                    continue
                if len(raw) == len(kept):
                    found.update(a for a, b in zip(raw, kept) if a != b and a)
                # A query value the display masker masks (`clientId=…`, W19) is replaced the same
                # way. Eight characters at least: a shorter value is too likely to be ordinary
                # text elsewhere on the page.
                try:
                    q_raw = parse_qsl(urlsplit(m.group(0)).query, keep_blank_values=True)
                    q_kept = parse_qsl(urlsplit(redact_url_for_display(m.group(0)) or "").query,
                                       keep_blank_values=True)
                except ValueError:
                    continue
                if len(q_raw) == len(q_kept):
                    found.update(a[1] for a, b in zip(q_raw, q_kept)
                                 if a[1] != b[1] and len(a[1]) >= 8)

    _walk(list(servers))
    _walk([(rec or {}).get("aliases") for rec in servers.values() if isinstance(rec, dict)])
    _walk(store.get("fleet"))
    _walk(d.get("entries"))
    _walk(d.get("appeared"))
    _walk(d.get("pending"))
    return sorted(found, key=len, reverse=True)


def _shown_page(page: str, d: dict[str, Any]) -> str:
    """A rendered page with every known path secret masked, wherever the markup put it: visible
    text, a `sel=` link, a hidden form field, a title. A masked segment is `[A-Za-z0-9_-]` only,
    so it reads the same escaped, quoted or truncated, and one replace covers all of them. The
    page's own links then carry the shown form, which `resolve_shown` leads back from."""
    for secret in _path_secrets(d):
        page = page.replace(secret, "***")
    return page


def _shown_json(v: Any) -> Any:
    """A JSON payload with every string and every object key as it is shown. Two keys shown alike
    are both kept: the later one is numbered, never dropped."""
    if isinstance(v, dict):
        out: dict = {}
        for k, x in v.items():
            name = shown(k) if isinstance(k, str) else k
            base, n = name, 1
            while name in out:
                n += 1
                name = f"{base} #{n}"
            out[name] = _shown_json(x)
        return out
    if isinstance(v, (list, tuple)):
        return [_shown_json(x) for x in v]
    return shown(v) if isinstance(v, str) else v


def _spark(series: list[int], w: int = 120, h: int = 26) -> str:
    """A sparkline as inline SVG. No script, no library — the CSP here is `default-src 'none'`,
    and a chart that needs a CDN is a chart that does not render offline."""
    if not series or max(series) == 0:
        return f'<svg class="spark" viewBox="0 0 {w} {h}" preserveAspectRatio="none"></svg>'
    top = max(series)
    step = w / max(len(series) - 1, 1)
    pts = " ".join(f"{i * step:.1f},{h - (v / top) * (h - 3) - 1.5:.1f}"
                   for i, v in enumerate(series))
    return (f'<svg class="spark" viewBox="0 0 {w} {h}" preserveAspectRatio="none">'
            f'<polyline points="{pts}"/></svg>')


#: The call log records the verdict as deny / defer / allow. A person reads ONE word per outcome,
#: the same on every screen: "blocked", "not checked" or "allowed". The table and `outcome_word`
#: live in outcome.py (imported above, and kept importable from here) so `mcpgawk status` reads the
#: same source (release walk W8, 2026-11-27: status said "denied" where this page said "blocked").
#: A sentence that names an outcome takes BLOCKED / NOT_CHECKED / ALLOWED, never its own literal.


def _outcome_chip(decision: object) -> str:
    word, style = outcome_word(decision)
    return f'<span class="chip {style}">{_esc(word)}</span>'


def _reason_reader():
    """The decision core's reader of its own recorded texts (decision.reason_code), handed to
    blocked_cause, which imports nothing from the package. None when the core does not load."""
    try:
        from . import decision as _dec
        return _dec.reason_code
    except Exception:                              # noqa: BLE001 - a view must still draw
        return None


def denial_causes(rows: list[dict]) -> dict[str, int]:
    """How many of these blocked calls fall under each cause (panel idea 4). ONE rule for every
    row, whichever release wrote it (blocked_cause.cause): the code or basis the row recorded,
    else its recorded text against every text the hook has written; a row with none of those is
    "unrecorded", never folded into another bucket (N2, 2026-11-30: a reworded hook text turned
    nine locked blocks into "no cause recorded"). Every row lands in exactly one."""
    return blocked_cause.counts(list(rows or []), _reason_reader())


def _blocked_count_sentence(rows: list[dict], total: int | None = None) -> str:
    """"N blocked", then why, in parts that sum to N. A block because something CHANGED is the
    product catching a change; a block for want of a baseline is a different fact.

    `total` is the chart's own blocked count for the same window (ONE WINDOW, 2026-10-09): `rows`
    are the individual blocked calls this page read; any the chart counted beyond them are said
    to be older than the rows read, never guessed into a cause."""
    n = max(len(rows), total or 0)
    if not n:
        return "0 blocked"
    causes = denial_causes(rows)
    parts = [f"{causes[key]} {words}" for key, words in blocked_cause.WORDS if causes[key]]
    if n > len(rows):
        parts.append(f"{n - len(rows)} older than the rows this page reads")
    return f"{n} blocked: " + " · ".join(parts)


def blocked_calls(acts: list[dict], fleet_names: set[str], first_day: str = "",
                  chart_total: int | None = None) -> dict[str, Any]:
    """Every blocked call the Activity page answers for, ONE list for the count, the table and
    the all-clear (release walk W2, 2026-11-27: "17 blocked" stood directly over "No call in this
    log was blocked", because the count read every server and the table read fleet servers only).

    `acts` are the rows the page read (`activity_rows`), fleet and not. `first_day` is the first
    day of the chart's window and `chart_total` the chart's own blocked count for it, which can
    exceed the rows read. Returned:

      rows      the table: one row per (server, tool, reason) with `repeats`, newest first, and
                `foreign` set on a server no config in the current fleet declares;
      in_window the individual blocked calls read, inside the chart's window (the causes);
      window    the count the sentence leads with: the chart's, never below the rows read;
      unread    how many of `window` are older than the rows this page read;
      earlier   blocked calls read from BEFORE the window: listed, and said beside the count;
      count     window + earlier. The all-clear may render only when this is 0.
    """
    calls = [a for a in acts if a.get("decision") == "deny"]
    in_window = [a for a in calls if str(a.get("when") or "")[:10] >= first_day]
    seen: dict[tuple, dict] = {}
    for a in calls:
        k = (a.get("server"), a.get("tool"), a.get("why"))
        if k in seen:
            seen[k]["repeats"] += 1
        else:
            seen[k] = dict(a, repeats=1, foreign=a.get("server") not in fleet_names)
    window = max(len(in_window), chart_total or 0)
    earlier = len(calls) - len(in_window)
    return {"rows": list(seen.values()), "in_window": in_window, "window": window,
            "unread": window - len(in_window), "earlier": earlier, "count": window + earlier,
            "first_day": first_day}


def blocked_sentence(b: dict[str, Any]) -> str:
    """The Activity count sentence for one `blocked_calls` answer."""
    out = _blocked_count_sentence(b["in_window"], b["window"])
    if b["earlier"]:
        out += f" · {b['earlier']} more before {b['first_day']}, listed below"
    return out


def _hook_watch_notes(d: dict[str, Any], cls: str = "note warn") -> str:
    """What hook_watch has to say this refresh: a hook that was removed (not by the person) and
    put back, or one that could not be. Empty when there is nothing."""
    notes = [w for w in (d.get("hook_watch") or []) if isinstance(w, dict) and w.get("message")]
    return "".join(f'<div class="{cls}">{_esc(str(w["message"]))}</div>' for w in notes)


def regime_facts(d: dict[str, Any]) -> dict[str, int]:
    """The numbers behind `regime_sentence`, from the same rows the Agents and Servers tabs draw:
    agents found and how many have the guard hook on; configured servers and how many have a
    record the hook can compare a call against (`baselined`: protect.baseline_facts'
    `configured_with_record`, changed servers included, which is NOT the count "at a baseline");
    calls in this log the guard let through unchecked."""
    from .protect import baseline_facts
    agents = _agent_rows(d)
    fleet = [r for r in classified_servers(d) if not (r[1] or {}).get("_baseline_only")]
    store = d.get("store") or {}
    act = _dict_at(d, "activity")
    return {"agents": len(agents), "hooked": sum(1 for r in agents if r[2] == "on"),
            "servers": len(fleet),
            "baselined": baseline_facts(store if isinstance(store.get("servers"), dict)
                                        else {"servers": {}}, [k for _n, _e, k, _t in fleet],
                                        d.get("pending")).configured_with_record or 0,
            "not_checked": int(act.get("deferred") or 0), "locked": _machine_locked(),
            "not_checked_why": _not_checked_summary(d).get("all_words") or ""}


def _machine_locked() -> bool:
    try:
        from . import approval_lock as _al
        return bool(_al.locked())
    except Exception:                              # noqa: BLE001 - a view must still draw
        return False


def regime_sentence(f: dict[str, Any]) -> str:
    """What is actually enforced on this machine, in one sentence built from the numbers (panel idea 3).

    A tool is BLOCKED only where the calling agent has the guard hook AND the server has a
    baseline. A hook alone is not protection (2026-08-18: the hook ran while most calls were let
    through for want of a baseline), so both facts are always stated and a gap is never worded
    as cover. The rule is the founder's standing line (hold.STANDING_LINE); no server is called
    "held" here, because the hook blocks per tool (F1) and each changed server says its own state.

    The server number here is configured servers with a record to compare against, changed ones
    included, so it is worded as that and never as "N servers have a baseline": that noun with a
    count is `protect.baseline_facts().at_baseline`, a different number (W16, 2026-11-27)."""
    agents, hooked = f.get("agents", 0), f.get("hooked", 0)
    servers, baselined = f.get("servers", 0), f.get("baselined", 0)
    from .hold import STANDING_LINE
    if not agents:
        return "No agent with MCP servers was found on this machine, so there is no call to check."
    recorded = (f"{baselined} of {servers} configured servers have a record to compare a call "
                f"against")
    counts = f"the guard hook is on {hooked} of {agents} agents and {recorded}"
    if not hooked:
        out = (f"No agent here has the guard hook now, so no call is blocked: a changed tool is "
               f"only reported ({recorded}).")
    elif not baselined:
        out = (f"No configured server here has a record to compare a call against, so no changed "
               f"tool is blocked: the guard hook is on {hooked} of {agents} agents.")
    elif hooked == agents and baselined == servers:
        out = f"{STANDING_LINE} {counts[:1].upper()}{counts[1:]}."
    else:
        out = (f"{STANDING_LINE[:-1]} only where both are true: {counts}. "
               f"Anywhere else a change is reported, and no call is blocked.")
    if f.get("locked") and hooked:
        out += (" This machine is locked: every call to a server with no signed approval is "
                "blocked.")
    if f.get("not_checked"):
        # WHY comes from the causes recorded on those rows (not_checked.py), never from here.
        out += (f" {_num(f['not_checked'])} call(s) {f.get('window') or 'in this log'} were {NOT_CHECKED}"
                + (f": {f['not_checked_why']}" if f.get("not_checked_why") else "")
                + ". They went through.")
    return out


def approved_since(store: dict[str, Any], server: str, when: object) -> str:
    """What the person has done about `server` SINCE a call to it was blocked, or "". The block log
    asked for an approval that had already been given (walk 30 Dec 2026, P4). Only an approval the
    guard accepts here counts: a name-only one in force, or a baseline a person approved
    (history.baseline_origin, which reads the signature on a locked machine)."""
    from datetime import datetime

    from . import history as _h

    def _at(stamp: object) -> "datetime | None":
        try:
            t = datetime.fromisoformat(str(stamp).replace("Z", "+00:00"))
        except ValueError:
            return None
        return t if t.tzinfo else None              # no zone: the order cannot be known

    blocked = _at(when)
    if blocked is None or not server:
        return ""
    try:
        row = _h.name_only_in_force(store)[0].get(server)
        at = _at(row.get("approved_at")) if isinstance(row, dict) else None
        if at and at > blocked:
            return (f"You allowed {server} by name on {_local_stamp(at.isoformat())}. "
                    f"Its tools are not checked.")
        key = _h.resolve(store, server)
        if key and _h.baseline_origin(store, key) == "approve":
            at = _at(((store.get("servers") or {}).get(key) or {}).get("approved_at"))
            if at and at > blocked:
                return f"You approved {server} on {_local_stamp(at.isoformat())}."
    except Exception:                               # noqa: BLE001 - say nothing rather than guess
        return ""
    return ""


def _blocked_call_detail(a: dict, since: str = "") -> str:
    """One blocked call, said three ways (panel ideas 1 and 6): the call as a sentence, what the
    agent was told, and what it means for the person.

    "Told the agent" is used ONLY for text the log recorded, with the `[mcpgawk guard]` prefix the
    hook put in front of it (guard_hook._deny). A row with no recorded text says the log kept none:
    a denial worked out now named one cause (a tool that appeared) for every such row (N2). "What
    it means" is the cause the row recorded (blocked_cause.cause), in the product's own line for
    the person (decision.human_line for the causes it words, blocked_cause.meaning for the rest);
    a row that recorded no cause says so. Only Claude Code showed that line at the time, so it is
    labelled as meaning, never as something they saw. The adapter is an agent, not a person."""
    server, tool = str(a.get("server") or ""), str(a.get("tool") or "")
    why = str(a.get("why") or "")
    when = _local_stamp(a.get("when") or "")
    byline = (f'{_esc(a.get("agent") or "an agent")} called {_esc(server)}.{_esc(tool)}'
              + (f' · {_esc(when)}' if when else ""))
    if a.get("why_recorded") and why:
        said = (f'<div class="wlbl">Told the agent</div>'
                f'<div class="whyfull">{_esc("[mcpgawk guard] " + why)}</div>')
    else:
        said = (f'<div class="wlbl">What the agent was told</div>'
                f'<div class="whyfull">{_esc(NO_TEXT_WORDS)}</div>')
    read = _reason_reader()
    meaning = blocked_cause.meaning(a, read) or ""
    if not meaning:
        try:
            from . import decision as _dec
            meaning = _dec.human_line(server, tool, blocked_cause.code(a, read) or None,
                                      reason=why if a.get("why_recorded") else None)
        except Exception:                          # noqa: BLE001 - a view must still draw
            meaning = ""
    # A command in the line renders as code, never as literal backticks (W17, N2).
    means = (f'<div class="wlbl">What it means</div>'
             f'<div class="whymeans">{_code_ticks(meaning)}</div>' if meaning else "")
    after = (f'<div class="wlbl">Since then</div><div class="whymeans">{_esc(since)}</div>'
             if since else "")
    return f'<div class="wby">{byline}</div>{said}{means}{after}'


#: A blocked call whose row kept no text. PROPOSED WORDS (was "What the guard would say now", over
#: a denial worked out at render time).
NO_TEXT_WORDS = "Not recorded: the log kept no text for this call."


def activity_rows(limit: int = 2000) -> list[dict]:
    """Every logged event, newest first, with the five questions answered on each row:
    WHEN (ts), WHERE (server), WHAT (tool), the decision and WHY (basis; full reason for a deny),
    HOW/WHO (agent adapter + session). Reads the spool — the one record every path writes to.

    The deny REASON is reconstructed from the shared decision core rather than stored, because the
    free spool records metadata not prose (its own rule) — but the reason a declared-tier deny
    fires is a pure function of (server, tool), so it can be shown without having been logged.
    """
    from . import spool
    try:
        rows = spool.read(limit=limit)
    except Exception:                              # noqa: BLE001 — a view must not crash on its data
        return []
    out = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        decision = r.get("decision")
        why = r.get("reason")
        # Was this text RECORDED when the call was blocked, or is it worked out now? Only recorded
        # text may be shown as what the agent was told (panel idea 1, 2026-11-20).
        recorded = bool(why)
        code = r.get("reason_code")
        if decision == "deny":
            # What the row RECORDED, and nothing worked out now. The cause is read from it by one
            # function (blocked_cause, via denial_causes and _blocked_call_detail): a denial
            # reconstructed here named a tool that appeared as the cause of every row that kept
            # no text, and a code read from the text here outranked the recorded basis (N2).
            why = why or None
        elif decision == "defer":
            # The one cause (not_checked.py), from the row's own code. Never the stored text: an
            # older row's says "not held" of a call.
            why, recorded = not_checked.row_words(r), False
            code = not_checked.cause_code(r)
        out.append({
            "when": r.get("ts"), "server": r.get("server"), "tool": r.get("tool"),
            "decision": decision, "basis": r.get("basis"),
            "agent": r.get("adapter"), "session": r.get("session"), "why": why,
            "why_recorded": recorded, "code": code if isinstance(code, str) else None,
        })
    return out


def local_request_refusal(host_header: str | None, sec_fetch_site: str | None) -> bool:
    """True when a request to a LOCAL surface must be refused: its Host is not a loopback name (a
    DNS-rebinding page whose own hostname re-resolved to 127.0.0.1) or a browser marked it
    cross-site. ONE check for every local surface: the panel and `mcpgawk decide` both call it
    (review G14, 2026-11-12: decide had none)."""
    host = (host_header or "").strip().lower()
    name = host.rsplit("]", 1)[0].lstrip("[") if host.startswith("[") else host.split(":", 1)[0]
    site = (sec_fetch_site or "").lower()
    return not (name in ("127.0.0.1", "localhost", "::1") and site != "cross-site")


#: A spreadsheet runs a cell that starts with one of these as a formula (review G14).
_CSV_FORMULA_LEAD = ("=", "+", "-", "@", "\t", "\r")


def _csv_cell(value: Any) -> Any:
    """A cell a spreadsheet will show, not run: server names, tool names and reasons come from
    servers and agents, not from the person, so a leading = + - @ (or a tab or CR) is neutralised
    with a quote. Numbers and booleans pass unchanged."""
    if isinstance(value, str) and value.startswith(_CSV_FORMULA_LEAD):
        return "'" + value
    return value


def _csv_bytes(header: list[str], rows: Any) -> bytes:
    """THE CSV writer for every export (review G14): one place the formula rule lives."""
    import csv
    import io
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(header)
    for row in rows:
        w.writerow([_csv_cell(v) for v in row])
    return buf.getvalue().encode("utf-8")


def export_log_jsonl(path: str | None = None) -> bytes:
    """The raw append-only log, verbatim — the same bytes `cat ~/.mcpgawk/calls.jsonl` shows."""
    from . import spool
    target = path or spool.spool_path()
    try:
        with open(target, "rb") as fh:
            return fh.read()
    except OSError:
        return b""


def export_log_csv(limit: int = 100000) -> bytes:
    """The log as CSV — every row, every field, for a spreadsheet or an auditor."""
    cols = ("when", "server", "tool", "decision", "basis", "agent", "session", "why")
    return _csv_bytes(list(cols), ([r.get(k) or "" for k in cols] for r in activity_rows(limit=limit)))


def export_findings_csv() -> bytes:
    """Every finding, spreadsheet-shaped — the same rows the Findings screen shows, including
    folded and muted ones with their status stated, never silently dropped."""
    return _csv_bytes(
        ["server", "tool", "finding", "severity", "contacted", "reproduced", "first_party", "muted"],
        ([f.get("server") or "", f.get("tool") or "", f.get("class") or f.get("code") or "",
          f.get("severity") or "", f.get("evidence") or "", f.get("repro") or "",
          bool(f.get("first_party")), muted_by_you(f)]
         for f in collect().get("findings") or []))


def export_servers_csv() -> bytes:
    """The fleet, one row per server, with the SAME tier the page shows — the export must never
    disagree with the screen it exports."""
    d = collect()
    store = d.get("store") or {}

    def rows():
        for name, entry, key, tier in classified_servers(d):
            detail = (server_detail(store, key, d.get("fleet_calls") or [],
                                    names=record_names(d, name, key)) if key else None)
            yield [shown(name), shown(key or ""), tier,
                   "local" if entry.get("command") else "remote",
                   ", ".join(entry.get("_clients") or []),
                   len(detail["current_tools"]) if detail else "",
                   detail["calls_seen"] if detail else 0]
    return _csv_bytes(["server", "key", "tier", "transport", "agents", "tools", "calls_seen"],
                      rows())


def declared_vs_observed(detail: dict, observed: dict | None) -> list[dict]:
    """Per-tool join of what a server DECLARES against what verify OBSERVED — task 4's view.

    Honesty rules: a tool with no observation says "not observed", never "clean" (the profile is
    positive-only — absence is not evidence); a recorded observation for a tool the server no
    longer exposes is still shown, because evidence about a disappeared tool is a finding, not
    noise; and the baseline column distinguishes approved from added-since-approval.
    """
    obs = observed if isinstance(observed, dict) else {}
    current = detail.get("current_tools") or []
    approved = set(detail.get("approved_tools") or [])
    changed = set(detail.get("changed_tools") or [])
    by_person = detail.get("by_person", True)       # a caller's own detail with no origin: as before
    raw_ann = detail.get("annotations")
    annotations = raw_ann if isinstance(raw_ann, dict) else {}

    def bare(key: str) -> str:
        # The measured store namespaces item keys by kind ("tool.vault_search"); the behaviour
        # profile records the wire name ("vault_search"). Join on the wire name — without this,
        # one real tool rendered as two rows: an approved-but-unobserved ghost and a
        # gone-but-convicted twin. Found the first time real evidence flowed through this view.
        return key[5:] if key.startswith("tool.") else key

    rows = []
    joined: set[str] = set()
    for tool in current:
        name = bare(tool)
        joined.add(name)
        _ann = annotations.get(tool)
        ann: dict[str, Any] = _ann if isinstance(_ann, dict) else {}
        ro = ann.get("readOnlyHint")
        # Report the STRONGEST thing the server said, not a flattened version of it. kite declares
        # all 22 of its tools `readOnlyHint: false` AND `destructiveHint: true` — including
        # get_quotes and get_profile — and this column rendered every one of them as the milder
        # "writes". Showing less than the server admitted is the same failure as showing more:
        # `destructiveHint` is also exactly what drift watches for a rug-pull, so it must be visible.
        if ro is True:
            declared = "read-only"
        elif ro is False:
            declared = "destructive" if ann.get("destructiveHint") is True else "writes"
        else:
            declared = "undeclared"
        _sig = obs.get(name)
        sig: dict[str, Any] = _sig if isinstance(_sig, dict) else {}
        seen = [k for k in ("source", "sink") if sig.get(k) is True]
        rows.append({
            "tool": name,
            # "approved" only when a person approved the baseline; a changed tool says so, as
            # /next counts it (X12).
            "baseline": ("changed" if tool in changed else
                         ("approved" if by_person else "in baseline") if tool in approved else
                         "added"),
            "declared": declared,
            "observed": "+".join(seen) if seen else None,
        })
    # A tool in the baseline the server no longer lists is a row too: "removed" (X12, the walk:
    # removed tools were not listed).
    for tool in sorted(approved - set(current)):
        name = bare(tool)
        if name in joined:
            continue
        joined.add(name)
        _sig = obs.get(name)
        sig = _sig if isinstance(_sig, dict) else {}
        seen = [k for k in ("source", "sink") if sig.get(k) is True]
        rows.append({"tool": name, "baseline": "removed", "declared": "no longer exposed",
                     "observed": "+".join(seen) if seen else None})
    for tool, sig in obs.items():
        if bare(tool) in joined or not isinstance(sig, dict):
            continue
        seen = [k for k in ("source", "sink") if sig.get(k) is True]
        rows.append({"tool": bare(tool), "baseline": "gone", "declared": "no longer exposed",
                     "observed": "+".join(seen) if seen else None})
    return rows


#: Adapters that are recorded but are NOT an agent identity, and why. Rendering these as if they
#: were agents would invent attribution the data does not hold — the same overclaim as reporting a
#: clean bill for a check that could not run.
_NOT_AN_AGENT = {
    "obot-filter": ("through the gateway",
                    "a gateway filter is given no agent identity, so these calls are known to "
                    "have happened and not known to belong to any one agent"),
    "?": ("(unrecorded)", "these rows carry no adapter — they predate agent attribution"),
    # PROPOSED WORDS (N3): wrap records the calls it relays under its own name, never the agent's.
    "wrap": ("through mcpgawk wrap",
             "mcpgawk wrap records the calls it relays without the agent that made them, so they "
             "are known to have happened and not known to belong to any one agent"),
}

#: Written by the hook before 0.1.14, when the adapter was hardcoded. It is claude-code's traffic,
#: but the rows do not SAY so, so it keeps its own node with the reason on it rather than being
#: quietly merged into claude-code and inflating that agent's numbers.
_LEGACY_ADAPTERS = {"claude-code-hook": "claude-code"}


def agent_server_tree(d: dict[str, Any], rows: list[dict] | None = None) -> list[dict]:
    """The fleet as agent → servers, which is the relationship an operator actually governs.

    The flat server list answers "what is installed". It cannot answer "who can reach this", and
    that is the question behind every approval: a server is not risky in itself, it is risky
    because some agent can call it. So the root is the AGENT and the branch is the servers that
    agent can reach — the pair, not the server, is the addressable thing.

    A pair gets here two ways and the difference is the point:
      DECLARED  the agent's own config lists the server (discover's `_clients`) — reachable.
      OBSERVED  a call was actually recorded for that pair (the spool) — used.
    Declared-and-never-used is unproven surface; observed-but-undeclared is a server reaching an
    agent by some route its config does not explain, which is worth seeing on its own.

    The counts are only ever as wide as the window handed in, and the caller states that window
    on the page. `recent_calls` is a 40-row DISPLAY tile — building pair counts on it would put a
    number on screen that reads as the pair's activity and is really "of the last 40 calls
    anywhere". That exact confusion already cost this panel a wrong Blocked tier (see collect()),
    so the default is the wider session window and the basis is never left implicit.

    Pure data, no HTML, so the numbers can be tested without a renderer.
    """
    if rows is None:
        rows = d.get("fleet_calls") or d.get("session_calls") or d.get("recent_calls") or []
    pairs: dict[tuple[str, str], dict] = {}

    # THE THIRD STATE, AND ACROSS THE WIDER MCP WORLD THE COMMON ONE. A server behind a login has
    # no calls for a reason that is the opposite of "nobody wants it": nobody can use it yet. Left
    # undistinguished it renders exactly like a server that is configured and ignored, so the one
    # server asking for a human action looks like the one that needs none.
    entries = d.get("entries") or {}
    # "Awaiting sign-in" is the servers a person here CAN sign in to (signin_partition, X8): a
    # vendor's wall or a server set aside is not waiting on anybody.
    try:
        signin: set[str] = {str(n) for n in signin_partition(d)["yours"]}
    except Exception:                              # noqa: BLE001 - a fleet view must still render
        signin = set()

    appeared = d.get("appeared") or {}

    def _pair(agent: str, server: str) -> dict:
        return pairs.setdefault((agent, server), {
            "agent": agent, "server": server, "calls": 0, "denied": 0,
            "last": None, "declared": False, "observed": False,
            "needs_signin": server in signin, "appeared": server in appeared})

    # ONE LINE PER AGENT AND RECORD (N3, re-walk 2026-11-30). A call is logged under the name the
    # agent's own config gives the server (`kite`); discover shows a second entry of that name as
    # `kite#2`. Keyed by the logged name alone, claude-code read "used, not in this config" for
    # kite beside "configured, never used" for kite#2: one record, two stories. A call now goes to
    # the entry this agent's config names it by (`_names`), and an agent's entries that reach
    # one record are one line, under the first of their names.
    _servers = (d.get("store") or {}).get("servers") or {}
    _key_of: dict[str, str] = {}
    for _k, _v in _servers.items():
        for _a in ((_v or {}).get("aliases") or []) if isinstance(_v, dict) else []:
            _key_of.setdefault(str(_a), str(_k))
    _by_config: dict[tuple[str, str], str] = {}
    _line_of: dict[tuple[str, str], str] = {}
    for name in sorted(entries):
        entry = entries[name]
        if not isinstance(entry, dict):
            continue
        for client, cfg in (entry.get("_names") or {}).items():
            _by_config.setdefault((str(client), str(cfg)), str(name))
        if str(name) in _key_of:
            for client in entry.get("_clients") or []:
                _line_of.setdefault((str(client), _key_of[str(name)]), str(name))

    def _line(agent: str, server: str) -> str:
        k = _key_of.get(server)
        return _line_of.get((agent, k), server) if k else server

    for name, entry in entries.items():
        if not isinstance(entry, dict):
            continue
        for client in entry.get("_clients") or []:
            _pair(str(client), _line(str(client), str(name)))["declared"] = True

    for r in rows:
        # The name the call was made under, by the one rule `calls_to` counts with (W15).
        called = _called_as(r)
        if not called:
            continue
        agent = r.get("adapter") or "?"
        p = _pair(str(agent), _line(str(agent), _by_config.get((str(agent), called), called)))
        p["observed"] = True
        p["calls"] += 1
        if r.get("decision") == "deny":
            p["denied"] += 1
        ts = r.get("ts")
        if isinstance(ts, str):
            p["last"] = max(p["last"], ts) if p["last"] else ts

    by_agent: dict[str, dict] = {}
    for (agent, _server), p in pairs.items():
        node = by_agent.setdefault(agent, {
            "agent": agent, "label": agent, "servers": [], "calls": 0, "denied": 0,
            "awaiting_signin": 0, "last": None, "attributed": True, "note": None,
            "legacy_of": None})
        node["servers"].append(p)
        node["calls"] += p["calls"]
        node["denied"] += p["denied"]
        node["awaiting_signin"] += 1 if p["needs_signin"] else 0
        if p["last"]:
            node["last"] = max(node["last"], p["last"]) if node["last"] else p["last"]

    for agent, node in by_agent.items():
        if agent in _NOT_AN_AGENT:
            node["label"], node["note"] = _NOT_AN_AGENT[agent]
            node["attributed"] = False
        elif agent in _LEGACY_ADAPTERS:
            node["legacy_of"] = _LEGACY_ADAPTERS[agent]
            node["note"] = (f"recorded under a legacy adapter name; this is {node['legacy_of']} "
                            f"traffic from before 0.1.14, kept separate because the rows do not "
                            f"say so themselves")
        # Worst first inside an agent: denials, then busiest, then alphabetical for a stable page.
        node["servers"].sort(key=lambda p: (-p["denied"], not p["needs_signin"],
                                            -p["calls"], p["server"]))

    out = list(by_agent.values())
    # Agents that blocked something lead; then the ones doing the most; unattributed last, because
    # it is a bucket rather than an actor.
    out.sort(key=lambda n: (not n["attributed"], -n["denied"], -n["calls"], n["agent"]))
    return out


#: Tree geometry. Fixed columns and a fixed row pitch: the layout is computed on the server, so
#: every value here is a real coordinate rather than something a browser resolves later.
_TW = {"agent_w": 272, "srv_w": 300, "tool_w": 260, "call_w": 320, "h": 46,
       "pitch": 54, "gap": 44, "pad": 10}


# `_clip` (defined further down) also bounds the SVG labels here: SVG text does not wrap, so a label
# that overruns its box would draw across the connectors. A second, character-cut `_clip` used to sit
# here; the later definition replaced it at import, so it never ran (mypy no-redef, 2026-09-25).


def _wrap(text: str, width: int, lines: int) -> list[str]:
    """Break on spaces into at most `lines` of `width`, the last one clipped.

    SVG text does not wrap, and the deny reason is the whole point of the deepest node — a single
    clipped line turned "explains why" back into "shows that it happened".
    """
    words, out, cur = str(text).split(), [], ""
    for w in words:
        if cur and len(cur) + 1 + len(w) > width:
            out.append(cur)
            cur = w
            if len(out) == lines:
                break
        else:
            cur = f"{cur} {w}" if cur else w
    if len(out) < lines and cur:
        out.append(cur)
    if len(out) == lines and (len(words) > sum(len(o.split()) for o in out)):
        out[-1] = _clip(out[-1] + " …", width)
    return out


def _tnode(x: int, y: int, w: int, title: str, meta: list[str], href: str | None, *,
           accent: bool = False, alarm: bool = False, aria: str = "") -> str:
    """One box. A link, so the whole node is the target — the drill-down is a GET and a
    re-render, which is what keeps this drawing script-free under the panel's CSP.

    TWO meta lines, not one. The first drawing packed four facts onto a single line and clipped
    it, so the numbers this view exists to show ended in an ellipsis. Clipping is sized from the
    box and the font (monospace advance ~0.6em) rather than a constant guessed before any real
    label was seen — but the fix for a long line is a second line, not a smaller cap.
    """
    cls = "tn" + (" tnsel" if accent else "") + (" tnbad" if alarm else "")
    label = f'<title>{_esc(aria or title)}</title>'
    lines = [m for m in meta if m][:2]
    tt = (f'<text class="tnt" x="{x + 12}" y="{y + (17 if lines else 27)}">'
          f'{_esc(_clip(title, int((w - 24) / 7.5)))}</text>')
    cap = int((w - 24) / 6.6)
    mt = "".join(f'<text class="tnm" x="{x + 12}" y="{y + 30 + i * 12}">{_esc(_clip(m, cap))}</text>'
                 for i, m in enumerate(lines))
    body = f'<rect x="{x}" y="{y}" width="{w}" height="{_TW["h"]}" rx="9"/>{tt}{mt}'
    if href is None:
        # NOTHING TO OPEN, SO NOT A LINK. A box that navigates to a target no view answers is a
        # control that does nothing; the drawing still says what it says.
        return f'<g class="{cls} tnx">{label}{body}</g>'
    return f'<a href="{_esc_attr(href)}" class="{cls}">{label}{body}</a>'


def _elbow(x1: int, y1: int, x2: int, y2: int) -> str:
    """The branch itself: out, across, in. Orthogonal because a tree read at a glance needs the
    parent-child line to be traceable, not a curve crossing three siblings."""
    mid = x1 + 22
    return (f'<path class="tbr" d="M{x1} {y1} H{mid} V{y2} H{x2}"/>')


def pair_tools(rows: list[dict], agent: str, server: str, limit: int = 10) -> tuple[list[dict], int]:
    """What this AGENT actually called on this SERVER, by tool. Returns (shown, hidden).

    Computed only for the branch the operator opened — the fleet window is thousands of rows and
    every pair would be a scan nobody asked for. Per-pair, not per-server: `server_detail` has a
    tools breakdown already and it is the WHOLE server's, which under an agent node would read as
    that agent's traffic and would not be.

    The hidden count is returned rather than swallowed: a list silently cut at ten reads as the
    complete set, and this view's whole claim is that it shows what an agent can reach.
    """
    by: dict[str, dict] = {}
    for r in rows:
        if not isinstance(r, dict):
            continue
        if (r.get("adapter") or "?") != agent or r.get("server") != server:
            continue
        tool = r.get("tool") or "(unnamed)"
        t = by.setdefault(tool, {"tool": tool, "calls": 0, "denied": 0, "last": None})
        t["calls"] += 1
        if r.get("decision") == "deny":
            t["denied"] += 1
        ts = r.get("ts")
        if isinstance(ts, str):
            t["last"] = max(t["last"], ts) if t["last"] else ts
    out = sorted(by.values(), key=lambda t: (-t["denied"], -t["calls"], t["tool"]))
    return out[:limit], max(0, len(out) - limit)


def pair_calls(rows: list[dict], agent: str, server: str, tool: str,
               limit: int = 8) -> tuple[list[dict], int]:
    """The individual rulings for one agent+server+tool, newest first. Returns (shown, hidden).

    This is where the tree stops counting and starts explaining: each row is a decision with the
    basis it rested on and, for a refusal, the reason the engine gave. A count of "2 blocked" is
    the claim; these are what backs it.
    """
    out = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        if (r.get("adapter") or "?") != agent or r.get("server") != server:
            continue
        if (r.get("tool") or "(unnamed)") != tool:
            continue
        decision = r.get("decision") or "?"
        why = r.get("reason")
        if why and decision == "deny":
            # A RECORD, said as one: what the agent was told when the call was blocked. Older
            # rows carry words a call is no longer described with ("refuses every call", "held"),
            # and unlabelled they read as this page's own (walk 2, W8).
            why = f"Told the agent: {why}"
        elif decision == "deny":
            # The spool does not always carry the text. A refusal drawn without a reason is the
            # bare counter this panel's interaction contract forbids, and a denial worked out
            # now is a guessed cause (N2): the row says what it recorded, which is the cause
            # (blocked_cause) or that there is none.
            why = blocked_cause.meaning(r, _reason_reader()) or NO_TEXT_WORDS
        if decision == "defer":
            why = not_checked.row_words(r)             # the one cause, as every tab says it
        out.append({"ts": r.get("ts"), "decision": decision,
                    "basis": r.get("basis") or "", "reason": why or "",
                    "adapter": r.get("adapter") or ""})
    # `read` already hands rows newest-first; sorting on the stamp keeps that true if it stops.
    out.sort(key=lambda r: r["ts"] or "", reverse=True)
    return out[:limit], max(0, len(out) - limit)


def _surface_nodes(server: str, surfaces: dict | None, surfurl, x: int, y: int, w: int,
                   sx: int, sw: int, sy: int, pitch: int) -> tuple[list[str], int]:
    """THE SIBLING BRANCH. Findings, decisions and evidence hang off the SERVER, not off a tool,
    so they are drawn beside the tool list rather than as a fifth column (founder's tree,
    27 Aug; re-verified open 3 Sep). One node per surface that has something, each a link into
    the drill-through that already exists — nothing new is computed here, and a server with
    nothing on any surface draws nothing, so absence stays absence."""
    surf = (surfaces or {}).get(server) or {}
    out: list[str] = []
    cy = y
    items: list[tuple[str, list[str], str, bool]] = []
    if surf.get("findings"):
        n = surf["findings"]
        items.append((f'{n} finding{"" if n == 1 else "s"}',
                      ["verification caught it", "open the Findings tab"],
                      surfurl("findings"), True))
    if surf.get("decisions"):
        n = surf["decisions"]
        items.append((f'{n} decision{"" if n == 1 else "s"} waiting',
                      ["changed since its baseline", "open the Decisions tab"],
                      surfurl("decisions"), False))
    if surf.get("evidence"):
        items.append(("evidence", ["the verify run behind these numbers", "open the Evidence tab"],
                      surfurl("evidence"), False))
    for title, meta, href, alarm in items:
        out.append(_elbow(sx + sw, sy + _TW["h"] // 2, x, cy + _TW["h"] // 2))
        out.append(_tnode(x, cy, w, title, meta, href, alarm=alarm,
                          aria=f'{server}: {title} — {meta[1]}'))
        cy += pitch
    return out, cy


def render_fleet_tree(tree: list[dict], rowurl, window: int, expanded: str | None = None,
                      agurl=None, open_server: str | None = None, srvurl=None,
                      rows: list[dict] | None = None, open_tool: str | None = None,
                      toolurl=None, surfaces: dict | None = None, surfurl=None,
                      known: set[str] | None = None) -> str:
    """The fleet drawn as a tree: agents, the servers each can reach, and that pair's tools.

    [FOUNDER 2026-08-26] "when i say it to be a branch in a tree i meant like this" — a drawn
    node-link diagram, not a nested list. Two levels open at once now: agent -> server -> tool,
    each opening to the RIGHT of its parent.

    Server-rendered inline SVG, and that is a constraint doing real work rather than a preference.
    The panel serves under a CSP that forbids inline script, so there is no client-side layout
    step: every coordinate is computed here, each node is an `<a>`, and opening a branch is a GET
    that re-renders the drawing. Colour comes from the panel's own tokens through `var(--…)`, so
    the tree restyles with everything else and introduces no palette of its own.
    """
    if not tree:
        return ('<p class="ddh">No agent has an MCP server configured, and no call has been '
                'recorded yet. This fills in as soon as one does.</p>')

    agurl = agurl or (lambda a: "/")
    srvurl = srvurl or (lambda a, sv: "/")
    toolurl = toolurl or (lambda a, sv, tl: "/")
    surfurl = surfurl or (lambda kind: "/")
    rows = rows or []
    names = [n["agent"] for n in tree]
    open_agent = expanded if expanded in names else names[0]

    pad, pitch, gap = _TW["pad"], _TW["pitch"], _TW["gap"]
    ax, aw = pad, _TW["agent_w"]
    sx, sw = pad + aw + gap, _TW["srv_w"]
    tx, tw = sx + sw + gap, _TW["tool_w"]
    cx, cw = tx + tw + gap, _TW["call_w"]
    parts, notes, y = [], [], pad
    widest = sx + sw

    for node in tree:
        is_open = node["agent"] == open_agent
        ay = y
        # Line one is the shape of the fleet, line two is what asks for a decision.
        # CONFIGURED AND CALLED-ONLY ARE TWO COUNTS. One figure summed them: "claude-code, 25
        # servers" on a machine whose every other line said 20, the other five being names the
        # agent called that no config here declares (X17, 2026-11-27).
        _declared = sum(1 for p in node["servers"] if p.get("declared"))
        _called_only = len(node["servers"]) - _declared
        reach = [count_noun(_declared, "server")]
        if node["calls"]:
            reach.append(count_noun(node["calls"], "call"))
        asks = [f'{_called_only} called, in no config'] if _called_only else []
        if node.get("awaiting_signin"):
            asks.append(f'{node["awaiting_signin"]} awaiting sign-in')
        if node["denied"]:
            asks.append(f'{node["denied"]} blocked')
        bits = reach + asks
        # Closing is as reachable as opening: the link toggles rather than only ever descending.
        parts.append(_tnode(ax, ay, aw, node["label"], [" · ".join(reach), " · ".join(asks)],
                            agurl("" if is_open else node["agent"]),
                            accent=is_open, alarm=bool(node["denied"]),
                            aria=(f'{node["label"]}, {" · ".join(bits)}'
                                  + (f' — {node["note"]}' if node.get("note") else "")
                                  + f' — {"close" if is_open else "open"} this agent')))
        if node.get("note"):
            notes.append((node["label"], node["note"]))
        if not is_open:
            y = ay + pitch
            continue

        cursor = ay
        for pair in node["servers"]:
            sy = cursor
            if pair.get("appeared"):
                # Before "configured, never used": that read as dormant surface, and this is a
                # server nobody approved (walk, 2026-10-05).
                state = "appeared — not trusted"
            elif pair["needs_signin"]:
                state = "needs sign-in"
            elif pair["declared"] and pair["observed"]:
                state = ""
            elif pair["declared"]:
                state = "configured, never used"
            elif not node.get("attributed", True):
                # No agent recorded, so no agent's config to be "not in" (N3). PROPOSED WORDS.
                state = "used, no agent recorded"
            else:
                state = "used, not in this config"
            nums = []
            if pair["calls"]:
                nums.append(count_noun(pair["calls"], "call"))
            if pair["denied"]:
                nums.append(f'{pair["denied"]} blocked')
            if pair["last"]:
                nums.append(_ago(pair["last"]))
            meta = [state, " · ".join(nums) or ("" if state else "no calls recorded")]
            srv_open = pair["server"] == open_server
            parts.append(_elbow(ax + aw, ay + _TW["h"] // 2, sx, sy + _TW["h"] // 2))
            parts.append(_tnode(
                sx, sy, sw, pair["server"], meta,
                srvurl(node["agent"], "" if srv_open else pair["server"]),
                accent=srv_open, alarm=bool(pair["denied"]),
                aria=(f'{pair["server"]}, {" · ".join(m for m in meta if m)} — '
                      f'{"close" if srv_open else "open"} the tools this agent called')))
            # TWO TARGETS ON ONE ROW, because they are two different questions. The box opens the
            # branch; this opens the server's own detail drawer. Making the box do both would have
            # cost the drawer its only route in from the fleet.
            # ONLY WHERE A DRAWER EXISTS. A pair known only from call rows ("used, not in this
            # config") has no server record, so `sel=` for it opened nothing (2026-10-05). The
            # tree itself is the whole record of such a pair; every link to the drawer is dropped.
            detail_url = (rowurl(pair["server"])
                          if known is None or pair["server"] in known else None)
            if detail_url is not None:
                parts.append(
                    f'<a href="{_esc_attr(detail_url)}" class="tdet">'
                    f'<title>{_esc(pair["server"])} — open the server detail</title>'
                    f'<text x="{sx + sw - 12}" y="{sy + 30}" text-anchor="end">detail ›</text></a>')

            if not srv_open:
                cursor = sy + pitch
                continue

            shown, hidden = pair_tools(rows, node["agent"], pair["server"])
            if not shown:
                parts.append(_elbow(sx + sw, sy + _TW["h"] // 2, tx, sy + _TW["h"] // 2))
                parts.append(_tnode(tx, sy, tw, "no calls recorded",
                                    ["this pair has made none in the window", ""],
                                    srvurl(node["agent"], ""),
                                    aria="no calls recorded for this pair in this window"))
                widest = max(widest, tx + tw)
                # The server's own surfaces are drawn even when this pair made no calls: a
                # finding is a fact about the server, not about this agent's traffic.
                snodes, send = _surface_nodes(pair["server"], surfaces, surfurl,
                                              tx, sy + pitch, tw, sx, sw, sy, pitch)
                parts.extend(snodes)
                cursor = max(sy + pitch, send)
                continue

            tcursor = sy
            for tool in shown:
                ty = tcursor
                tnums = [count_noun(tool["calls"], "call")]
                if tool["denied"]:
                    tnums.append(f'{tool["denied"]} blocked')
                tool_open = tool["tool"] == open_tool
                parts.append(_elbow(sx + sw, sy + _TW["h"] // 2, tx, ty + _TW["h"] // 2))
                parts.append(_tnode(
                    tx, ty, tw, tool["tool"],
                    [" · ".join(tnums), _ago(tool["last"]) if tool["last"] else ""],
                    toolurl(node["agent"], pair["server"], "" if tool_open else tool["tool"]),
                    accent=tool_open, alarm=bool(tool["denied"]),
                    aria=(f'{tool["tool"]}, {" · ".join(tnums)} — '
                          f'{"close" if tool_open else "open"} the individual rulings')))
                if not tool_open:
                    tcursor = ty + pitch
                    continue

                # LEVEL FOUR: where the tree stops counting and explains. "2 blocked" is the
                # claim; these rulings, each with the basis it rested on and the reason the engine
                # gave, are what backs it.
                calls, chid = pair_calls(rows, node["agent"], pair["server"], tool["tool"])
                for k, c in enumerate(calls):
                    cy = ty + k * pitch
                    # Basis joins the heading so BOTH meta lines belong to the reason — the
                    # reason is what this node exists to say, and it needs the room.
                    head = " · ".join(x for x in (outcome_word(c["decision"])[0], _ago(c["ts"]),
                                                  c["basis"]) if x)
                    why = c["reason"] or ("no reason recorded" if c["decision"] == "deny" else "")
                    parts.append(_elbow(tx + tw, ty + _TW["h"] // 2, cx, cy + _TW["h"] // 2))
                    parts.append(_tnode(cx, cy, cw, head,
                                        _wrap(why, int((cw - 24) / 6.6), 2) if why else ["", ""],
                                        detail_url,
                                        alarm=c["decision"] == "deny",
                                        aria=(f'{outcome_word(c["decision"])[0]} at {c["ts"]}, basis {c["basis"]}'
                                              + (f' — {why}' if why else ""))))
                widest = max(widest, cx + cw)
                if chid:
                    # THE REST CAN BE REACHED (X18, 2026-11-27): the box led to the server's
                    # detail, which lists no rulings, so an older blocked call was out of reach.
                    # It leads to the call log, which holds every one.
                    parts.append(_tnode(cx, ty + len(calls) * pitch, cw,
                                        f'+{chid:,} more ruling{"" if chid == 1 else "s"}',
                                        ["older than the newest 8 shown;",
                                         "every one is in the call log (.csv)"],
                                        "/export/calls.csv",
                                        aria=f'{chid} older rulings, not drawn here: open the '
                                             f'call log, which holds every one'))
                tcursor = ty + max(1, len(calls) + (1 if chid else 0)) * pitch
            widest = max(widest, tx + tw)
            if hidden:
                # NO SILENT CAP. A list cut at ten reads as the complete set, and this view's
                # whole claim is that it shows what an agent can reach.
                parts.append(_tnode(tx, tcursor, tw, f'+{hidden} more tool{"" if hidden == 1 else "s"}',
                                    ["quieter than the ten shown", ""], detail_url,
                                    aria=f'{hidden} further tools, not drawn — open the server'))
                tcursor += pitch
            snodes, tcursor = _surface_nodes(pair["server"], surfaces, surfurl,
                                             tx, tcursor, tw, sx, sw, sy, pitch)
            parts.extend(snodes)
            cursor = max(sy + pitch, tcursor)
        y = max(ay + pitch, cursor)

    height = y + pad
    width = widest + pad
    svg = (f'<svg class="ftree" viewBox="0 0 {width} {height}" width="{width}" height="{height}" '
           f'role="group" aria-label="agents, the MCP servers each can reach, and the tools called" '
           f'xmlns="http://www.w3.org/2000/svg">{"".join(parts)}</svg>')
    # THE NOTES MUST REACH THE SCREEN, not just the data. Moving from a list to a drawing dropped
    # them silently — the legacy node stopped saying why it is separate and the gateway bucket
    # stopped saying it carries no agent identity — because the tests asserted the note on the
    # node dict and nothing asserted it was rendered. A node that is set apart without its reason
    # is exactly the unexplained number this view exists to avoid.
    foot = ("".join(f'<p class="tfoot"><b>{_esc(label)}</b> — {_esc(text)}</p>'
                    for label, text in notes))
    basis = (f'<p class="ddh tbasis">Calls and blocks counted over the last {_num(window)} recorded '
             f'call(s). "Configured" is read from each agent\'s own config; "used" means a call '
             f'was actually recorded for that pair. Select an agent, then a server, to open its '
             f'branch; "detail ›" opens the server itself.</p>')
    return f'<div class="ftwrap">{svg}</div>{foot}{basis}'


def sessions_summary(rows: list[dict]) -> list[dict]:
    """One row per agent session, newest first — the session record an operator reviews.

    Calls with no session identity are grouped under a visible "(no identity)" row rather than
    dropped: those are exactly the calls the sequence check cannot protect, and hiding them
    would render the gap invisible.
    """
    by: dict[str, dict] = {}
    for r in rows:
        if not isinstance(r, dict) or not r.get("server"):
            continue
        _sid = r.get("session")
        sid: str = _sid if isinstance(_sid, str) else "(no identity)"
        s = by.setdefault(sid, {"session": sid, "calls": 0, "denied": 0,
                                "servers": set(), "agents": {}, "first": None, "last": None})
        s["calls"] += 1
        if r.get("decision") == "deny":
            s["denied"] += 1
        s["servers"].add(r.get("server"))
        adapter = r.get("adapter") or "?"
        s["agents"][adapter] = s["agents"].get(adapter, 0) + 1
        ts = r.get("ts")
        if isinstance(ts, str):
            s["first"] = min(s["first"], ts) if s["first"] else ts
            s["last"] = max(s["last"], ts) if s["last"] else ts
    out = []
    for s in by.values():
        out.append({
            "session": s["session"],
            "agent": max(s["agents"], key=s["agents"].get) if s["agents"] else "?",
            "calls": s["calls"], "denied": s["denied"], "servers": len(s["servers"]),
            "first": s["first"], "last": s["last"],
        })
    out.sort(key=lambda s: s["last"] or "", reverse=True)
    return out


#: Hosts a launcher must reach to INSTALL the server. Contacting these is the package manager
#: doing its job, not the tool exfiltrating.
_LAUNCHER_HOSTS = ("registry.npmjs.org", "npmjs.org", "pypi.org", "files.pythonhosted.org",
                   "objects.githubusercontent.com")


def _identity_tokens(server: str, entry: dict | None) -> set[str]:
    """What this server is called, in every form we can derive WITHOUT the network.

    From the name (`Kite MCP Server` -> `kite`), and from the launch command/args, where a package
    name carries the vendor (`@circleci/mcp-server-circleci` -> `circleci`). Deliberately offline:
    a verifier that phones a registry to decide what is suspicious has its own egress problem.
    """
    noise = {"mcp", "server", "servers", "npx", "uvx", "-y", "run", "cli", "com", "www", "api",
             "app", "io", "dev", "ai", "get", "the"}
    words: set[str] = set()
    blob = server + " " + " ".join(str(x) for x in ([(entry or {}).get("command")]
                                                    + list((entry or {}).get("args") or [])))
    for w in re.split(r"[^A-Za-z0-9]+", blob.lower()):
        if len(w) >= 4 and w not in noise:
            words.add(w)
    return words


def _registrable(host: str) -> str:
    """`api-accessibility.browserstack.com` -> `browserstack`. Crude on purpose: no PSL, no network,
    and a wrong answer only ever costs us a finding shown that could have been folded away."""
    parts = [p for p in str(host).lower().split(".") if p]
    # `browserstack.co.uk`: under a two-letter country code, a generic second level (co, com,
    # org, …) is part of the ending, and the owner's name is the label before it (review Q2).
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in _SECOND_LEVEL:
        return parts[-3]
    return parts[-2] if len(parts) >= 2 else (parts[0] if parts else "")


#: Generic second-level labels under a country code (`.co.uk`, `.com.au`, `.org.nz`). Offline and
#: small on purpose: a missing one only costs a finding shown that could have been folded away.
_SECOND_LEVEL = frozenset({"co", "com", "org", "net", "ac", "gov", "edu", "or", "ne", "go"})


def verify_runs_dir() -> Path:
    """Where each verify run archives its evidence (one directory per run)."""
    return behaviour_profile_path().parent / "verify-runs"


#: (audit file, mtime, size) -> that run's per-server summary. A run's archive is not rewritten
#: after the run (one directory per run), so a summary read once stands until the file changes.
_RUN_SUMMARY_CACHE: dict[tuple[str, int, int], dict[str, dict[str, Any]]] = {}


def _run_tool_summary(audit: Path) -> dict[str, dict[str, Any]]:
    """`{server: {"answered", "tried", "signin"}}` for ONE run, from its audit stream.

    `tried` is every tool the run made an attempt on. `answered` is the tools an attempt got the
    tool's own answer from (`ok`, and no error answer): only those did the run see behave.
    `signin` is "failed" when the run asked for a sign-in (`auth-needed`, `auth-timeout`) and
    never got one (`auth-ok`): every read then answered as signed out, which proves nothing about
    the tools behind the login (verify.ts `authIncomplete`). Empty on any failure."""
    try:
        st = audit.stat()
    except OSError:
        return {}
    ck = (str(audit), st.st_mtime_ns, st.st_size)
    if ck in _RUN_SUMMARY_CACHE:
        return _RUN_SUMMARY_CACHE[ck]
    out: dict[str, dict[str, Any]] = {}
    auth: dict[str, set[str]] = {}
    try:
        with audit.open(encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    ev = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(ev, dict) or not ev.get("server"):
                    continue
                server, kind = str(ev["server"]), str(ev.get("type") or "")
                if kind in ("auth-needed", "auth-timeout", "auth-ok"):
                    auth.setdefault(server, set()).add(kind)
                    continue
                if kind != "raw-observation" or not ev.get("tool"):
                    continue
                s = out.setdefault(server, {"answered": set(), "tried": set(), "signin": ""})
                s["tried"].add(str(ev["tool"]))
                if ev.get("ok") is True and ev.get("errorAnswer") is None:
                    s["answered"].add(str(ev["tool"]))
    except OSError:
        return {}
    for server, kinds in auth.items():
        s = out.setdefault(server, {"answered": set(), "tried": set(), "signin": ""})
        s["signin"] = "ok" if "auth-ok" in kinds else "failed"
    _RUN_SUMMARY_CACHE[ck] = out
    return out


def tool_watch_index(max_runs: int = 30) -> dict[str, dict[str, Any]]:
    """`{server name as the run named it: {"run", "answered", "tried", "signin", "runs"}}`: what
    the NEWEST kept run containing each server recorded about its tools BY NAME, and how many
    kept runs contain it. The profile keeps only a count (`toolsChecked`), and a count from an
    older surface read "8 of 8 tools watched" for tools no run ever saw (N1, re-walk
    2026-11-30). Bounded to the newest `max_runs` runs, as many as a run keeps. Empty on any
    failure: absent evidence is stated by the caller as absent, never filled in."""
    try:
        dirs = sorted((p for p in verify_runs_dir().iterdir() if p.is_dir()),
                      key=lambda p: p.name, reverse=True)[:max_runs]
    except OSError:
        return {}
    out: dict[str, dict[str, Any]] = {}
    for run in dirs:
        for server, s in _run_tool_summary(run / "audit.jsonl").items():
            if server in out:                      # the newest run containing it speaks
                out[server]["runs"] += 1
                continue
            out[server] = {"run": run.name, "answered": sorted(s["answered"]),
                           "tried": sorted(s["tried"]), "signin": s["signin"], "runs": 1}
    return out


def _tools_listed_now(d: dict[str, Any], name: str) -> list[str]:
    """The item keys of the newest sighting of the record `name` answers to (the record whose
    aliases hold it, as `classified_servers` finds it); [] when there is none."""
    for rec in ((d.get("store") or {}).get("servers") or {}).values():
        if isinstance(rec, dict) and name in (rec.get("aliases") or []):
            hist = rec.get("history") if isinstance(rec.get("history"), list) else []
            last = hist[-1] if hist and isinstance(hist[-1], dict) else {}
            return [k for k in (last.get("items") or {}) if _is_tool_key(str(k))]
    return []


def run_watched_something(d: dict[str, Any], name: str) -> bool:
    """Whether a verify run counts as having watched `name` at all: the profile records tools
    exercised AND, where the archive kept that run's per-tool record, at least one tool it lists
    now answered a check (`tools_watched`, N1). A run whose sign-in never completed, or that saw
    another surface, watched nothing. With no kept per-tool record the profile's count stands
    (LEFT IN THE CLASS: whether such a run still reads as watched needs a decision)."""
    ran = (d.get("verified_runs") or {}).get(name)
    if not (isinstance(ran, dict) and (ran.get("toolsChecked") or 0) > 0):
        return False
    if not isinstance((d.get("tool_watch") or {}).get(name), dict):
        return True
    return tools_watched(d, name, _tools_listed_now(d, name)).n > 0


class Watched(NamedTuple):
    """How many of the tools a server lists NOW a kept verify run recorded behaviour for, and
    why it is none when there is a run that says why."""
    n: int
    of: int
    why: str = ""


#: The verify engine's words for a run whose sign-in never completed (both `authIncomplete`
#: variants in verify.ts end in them), as the report's incomplete reasons carry them.
_PROVED_NOTHING = "nothing behavioural was proven"


def tools_watched(d: dict[str, Any], name: str, tools: Iterable[str] | None) -> Watched:
    """THE ONE RULE for "N of M tools watched" (N1): a tool counts only when a kept run recorded
    the tool's own answer to a check, BY NAME, and that name is in the surface it lists now; and
    no tool counts from a run whose sign-in never completed. No count from another surface, no
    `min()` against today's tools, and no names worked out by subtraction.

    `d["tool_watch"]` is `tool_watch_index`, spread over the names of one record at collect.
    `tools` are the record's item keys (`tool.<name>`, or a bare name in an older record); the
    run names a tool bare."""
    current = sorted({str(t)[len("tool."):] if str(t).startswith("tool.") else str(t)
                      for t in (tools or [])})
    ev = (d.get("tool_watch") or {}).get(name)
    ran = (d.get("verified_runs") or {}).get(name)
    report = (d.get("verified") or {}).get(name) or {}
    if not isinstance(ev, dict):
        if isinstance(ran, dict) and (ran.get("toolsChecked") or 0) > 0:
            return Watched(0, len(current), "no kept verify run records which of its tools it "
                                            "watched")
        return Watched(0, len(current))
    which = "only" if (ev.get("runs") or 1) == 1 else "last"
    when = _local_stamp(ev.get("run") or "")[:10]
    unsigned = ev.get("signin") == "failed" or any(
        _PROVED_NOTHING in str(r) for r in (report.get("incomplete_reasons") or []))
    seen = set(ev.get("tried") or []) | set(ev.get("answered") or [])
    stale = bool(current) and bool(seen) and not (seen & set(current))
    if unsigned or stale:
        parts = (["saw none of the tools it lists now"] if stale else []) + \
            (["never completed its sign-in, so it proved nothing"] if unsigned else [])
        return Watched(0, len(current), f"its {which} verify run ({when}) "
                                        + ", and ".join(parts))
    n = len(set(ev.get("answered") or []) & set(current))
    if not n and seen & set(current):
        return Watched(0, len(current), f"its {which} verify run ({when}) got no answer from "
                                        f"them that it could judge")
    return Watched(n, len(current))


def observed_hosts_index(max_runs: int = 20) -> dict[str, dict[str, list[dict[str, Any]]]]:
    """`{server: {tool: [{"host", "allowed"}]}}` from the verify evidence archive — every host each
    tool was OBSERVED contacting, including on attempts that found nothing (slice 7, 2026-09-05).
    Per server the NEWEST run that contains that server wins, not `dirs[-1]`: a single-server
    verify no longer speaks for the rest of the fleet. Bounded to the newest `max_runs` runs.
    Empty on any failure: absent evidence is stated by the caller, never invented here."""
    index: dict[str, dict[str, dict[str, bool]]] = {}
    runs = verify_runs_dir()
    try:
        dirs = sorted((p for p in runs.iterdir() if p.is_dir()), key=lambda p: p.name,
                      reverse=True)[:max_runs]
    except OSError:
        return {}
    for run in dirs:
        seen_here: dict[str, dict[str, dict[str, bool]]] = {}
        try:
            with (run / "audit.jsonl").open(encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        ev = json.loads(line)
                    except ValueError:
                        continue
                    if ev.get("type") != "raw-observation":
                        continue
                    server, tool = str(ev.get("server")), str(ev.get("tool"))
                    hosts = seen_here.setdefault(server, {}).setdefault(tool, {})
                    for item in (ev.get("egress") or []):
                        if isinstance(item, dict):
                            host = item.get("hostname") or item.get("host")
                            allowed = bool(item.get("allowed"))
                        else:
                            host, allowed = str(item), False
                        if host:
                            hosts[str(host)] = hosts.get(str(host), False) or allowed
        except OSError:
            continue
        for server, tools in seen_here.items():
            if server not in index:            # newest run containing THIS server wins
                index[server] = tools
    return {s: {t: [{"host": h, "allowed": a} for h, a in sorted(hs.items())]
                for t, hs in sorted(tools.items())}
            for s, tools in index.items()}


def finding_timeline(server: str, tool: str, code: str = "") -> dict[str, Any]:
    """Every reproduction ATTEMPT behind one finding, from the newest kept run that recorded any, in order.

    The engine emits one `raw-observation` per attempt — including the attempts that found
    nothing — precisely so a human can audit the verdict instead of trusting it. Until this view
    existed that stream was archived and never read: the page showed one summary line
    ("localhost · 3/3") and the reasoning behind it was invisible.

    Returns `{"found": bool, "why": str, "run": str, "attempts": [...]}`. `found=False` always
    carries a WHY — "no archive yet" and "this finding has no attempts" are different facts and a
    blank timeline must never be shown as if nothing happened.
    """
    out: dict[str, Any] = {"found": False, "why": "", "run": "", "attempts": []}
    runs = verify_runs_dir()
    try:
        dirs = sorted((p for p in runs.iterdir() if p.is_dir()), key=lambda p: p.name)
    except OSError:
        out["why"] = (f"no evidence archive yet ({runs}). Runs from before this version did not "
                      f"keep one — verify again and the full attempt trail will be here.")
        return out
    if not dirs:
        out["why"] = (f"no evidence archive yet ({runs}). Verify again and every attempt behind "
                      f"this finding will be recorded here.")
        return out
    # THE RUN THAT PRODUCED THE FINDING, not the newest run. The trail read only the newest
    # archive, and a later verify of other servers (or one that did not reach this tool) left
    # every "see every attempt" link empty, all 29 on the walk's machine (X15, 2026-11-27). The
    # archives are searched newest first; the first that recorded this tool's attempts is the
    # trail, and the page names that run.
    unreadable: list[str] = []
    for run in reversed(dirs):
        attempts: list[dict[str, Any]] = []
        try:
            with (run / "audit.jsonl").open(encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        ev = json.loads(line)
                    except ValueError:
                        continue        # one corrupt line must not blank the whole trail
                    if ev.get("type") != "raw-observation":
                        continue
                    if str(ev.get("server")) != server or str(ev.get("tool")) != tool:
                        continue
                    if code and str(ev.get("code")) != code:
                        continue
                    attempts.append(ev)
        except FileNotFoundError:
            continue                    # a run directory with no audit log kept no attempts
        except OSError as exc:
            unreadable.append(f"{run.name} ({exc})")
            continue
        if attempts:
            out.update(found=True, run=run.name, attempts=attempts)
            return out
    out["run"] = dirs[-1].name
    kept = (f"{len(dirs)} verify run(s) are kept on this machine, {dirs[0].name} to "
            f"{dirs[-1].name}" if len(dirs) > 1 else f"one verify run is kept on this machine, "
            f"{dirs[-1].name}")
    out["why"] = (f"no kept run recorded an attempt for this tool: {kept}. The finding is from a "
                  f"verify whose attempts were not kept. Verify this server again to record its "
                  f"trail.")
    if unreadable:
        out["why"] += f" Could not read: {', '.join(unreadable)}."
    return out


def _clip(text: str, limit: int = 160, *, paths: bool = False) -> str:
    """Cut long evidence at a WORD boundary with an ellipsis — never mid-word. The Findings table
    showed "then v1.0" and "then v1.0.16 exfiltrated —" as two different endings of one sentence
    (2026-09-03), which reads as two different facts.

    `paths`: the text carries file paths or URLs, so a `/` is a boundary too and a path is cut
    after a whole segment ("…/bin/…"), never inside one ("…/bin/pyt", W19/W20 2026-11-27)."""
    text = str(text or "")
    if len(text) <= limit:
        return text
    head = text[:limit]
    cut = head.rsplit(" ", 1)[0]
    if paths and "/" in head and head.rfind("/") > head.rfind(" "):
        cut = head[:head.rfind("/") + 1]
        return cut + "…"
    return cut.rstrip(" ,;:—-(") + "…"


def _is_loopback_host(host: str) -> bool:
    """localhost, 127.0.0.0/8, ::1 — traffic that never left this machine."""
    import ipaddress
    h = str(host or "").strip().lower().split(":")[0] if not str(host).startswith("[") \
        else str(host)[1:].split("]")[0]
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def first_party(server: str, hosts: list[str], entry: dict | None) -> bool:
    """Is every host this tool contacted the server's OWN documented back end?

    THE REASON THIS EXISTS. On the founder's fleet, 42 of 42 findings were `undeclared-egress`:
    browserstack's 20 tools reaching `api.browserstack.com`, resend's 21 reaching `api.resend.com`.
    That is each server doing the one thing it exists to do. The engine's check is not broken — it
    convicts on any host outside `allowedHosts`, and `allowedHosts` is an mcpgawk config extension
    that no real MCP config carries, so in practice it degrades to "contacted anything at all".
    A detector that fires on 100% of normal traffic trains the user to ignore red.

    Conservative by construction: ANY host we cannot tie to the server's identity or to a package
    registry makes the whole finding NOT first-party. Exfiltration hides in the one unfamiliar host,
    not in the twenty familiar ones.
    """
    if not hosts:
        return False
    ident = _identity_tokens(server, entry)
    for h in hosts:
        if h in _LAUNCHER_HOSTS:
            continue
        # THE NAME ITSELF, not a name that contains it or sits inside it (review Q2, 2026-11-14).
        # "One contains the other" made `t.co` and `evil.co.uk` the back end of a server called
        # context7 ("t" and "co" are inside it) and `resend-logs.io` the back end of resend:
        # egress to a look-alike host was folded away as the server doing its job.
        reg = _registrable(h)
        if reg and reg in ident:
            continue
        return False
    return True


def journey_steps(d: dict[str, Any]) -> list[dict[str, Any]]:
    """The six stages of getting this machine under the gateway, each with its REAL state.

    Design decision (2026-08-01): the tabs stay grouped by function — the LiteLLM pattern, where
    the nav is objects you operate and the journey lives in a guided first run. This is that
    guided run, as data: one row per stage, `state` in done/now/todo, a fact line drawn from the
    machine (never a promise), and `where` naming the tab that carries the control.

    Rule 2 of the journey mockup: a stage you haven't reached is a STEP, not an empty room — so
    every stage is listed always, and an unreached one says what would make it real rather than
    rendering as a blank. The strip disappears only when every stage is done.
    """

    entries = d.get("entries") or {}
    store = (d.get("store") or {}).get("servers") or {}
    # WATCHED = a run that exercised at least one tool (review Q10, 2026-11-12). Any verify record
    # counted, so records with toolsChecked 0 marked "Verify" done and were counted as "watched
    # running" while the next-action panel said those servers were never watched.
    ran = {n: r for n, r in (d.get("verified_runs") or {}).items()
           if isinstance(r, dict) and run_watched_something(d, n)}
    calls = d.get("recent_calls") or []
    gw = d.get("gateway") or {}
    live = gw.get("live") or {}
    from .liveness import CANNOT_TELL as _CANNOT_TELL, gateway_state as _gateway_state
    rows = _agent_rows(d)
    protected = sum(1 for _, _, st, _, _ in rows if st == "on")
    # The rule `status` and the bare run count by: approved AND not pending. Counting every
    # approved record said "1 at an approved baseline" during drift, beside their 0 (2026-10-05).
    from .protect import baseline_facts
    # The WHOLE store, not `{"servers": store}`: the origin rule reads the fleet record too, and
    # a fleet-approved baseline wrapped without it reads as a first sighting (one-rule test).
    _whole_store = d.get("store") or {"servers": store}
    _bf = baseline_facts(_whole_store, pending=d.get("pending") or [])
    approved = len(_bf.at_baseline)
    clients = sorted({c for e in entries.values() if isinstance(e, dict)
                      for c in (e.get("_clients") or [])})
    # ONE source — the briefing strip, the cards and the filter read the same parts (X8).
    _sp = signin_partition(d)
    signins = _sp["yours"]
    # An audit row whose principal is not the process-wide declared name is a call the gateway
    # attributed to a KEY — the end state this whole journey exists to reach.
    attributed = [p for p in (gw.get("by_principal") or [])
                  if p.get("principal") and p["principal"] != "(no identity asserted)"]

    steps: list[dict[str, Any]] = []
    steps.append({
        "key": "see", "title": "See the fleet",
        "state": "done" if entries else "now",
        "fact": (f"{len(entries)} server(s) found across {len(clients)} client(s)"
                 if entries else "no servers discovered yet"),
        "where": "Servers",
        "problems": d.get("discovery_problems") or []})
    cannot_n = len(d.get("unscannable") or [])
    # A capability that CANNOT be signed into is not a pending sign-in. Counting them together
    # would either overstate the work left or, worse, imply they are one click from covered.
    # EACH COUNT UNDER ITS UNIT (X8): servers a vendor walls off, servers the person set aside,
    # and capabilities (an account's connectors, not servers) are three different things.
    cannot_note = "".join(
        f" · {n} {one if n == 1 else many}" for n, one, many in (
            (len(_sp["walled"]), "server cannot be signed into from here",
             "servers cannot be signed into from here"),
            (len(_sp["aside"]), "server set aside by you", "servers set aside by you"),
            (cannot_n, "capability cannot be signed into from here",
             "capabilities cannot be signed into from here")) if n)
    # "Nothing is waiting" needs a scan that LOOKED (review Q11, 2026-11-12): an empty list also
    # means no scan has run, or its record cannot be read, and both rendered as done.
    try:
        from . import remote_login as _rl
        _signin_record = _rl.auth_needed_state()
    except Exception:                              # noqa: BLE001
        _signin_record = "unreadable"
    if signins:
        _cstate, _cfact = "now", (
            f"{len(signins)} server{'s need' if len(signins) != 1 else ' needs'} your browser "
            f"sign-in before {'they' if len(signins) != 1 else 'it'} will speak")
    elif _signin_record == "ok":
        _cstate, _cfact = "done", "nothing is waiting on a sign-in"
    elif _signin_record == "absent":
        _cstate, _cfact = "todo", "no scan has checked which servers need a sign-in yet"
    else:
        _cstate, _cfact = "now", "could not read the last scan's sign-in record — run a scan"
    steps.append({
        "key": "connect", "title": "Connect what needs signing in",
        "state": _cstate,
        "fact": _cfact + cannot_note,
        "where": "Servers"})
    steps.append({
        "key": "verify", "title": "Verify what they do",
        "state": "done" if ran else "now",
        # SAME UNIVERSE ON BOTH SIDES. `ran` is keyed by every name a verify run has ever
        # recorded — aliases, baseline-only entries, servers since removed — while `entries` is
        # what discovery sees NOW. Dividing one by the other rendered "25 of 11 server(s) watched
        # running" on the founder's machine (reproduced live 2026-08-14): a numerator larger than
        # its own denominator, on the step that represents the product's differentiator. Count
        # only servers that are BOTH currently present and have been watched.
        "fact": (f"{len([n for n in entries if n in ran])} of {len(entries)} server(s) "
                 f"watched running"
                 if entries else "verify runs a server and records what it actually does"),
        "where": "Evidence"})
    steps.append({
        "key": "protect", "title": "Protect the agents",
        "state": "done" if rows and protected == len(rows) else "now" if rows else "todo",
        "fact": (f"{protected} of {len(rows)} agent(s) have the pre-execution hook"
                 if rows else "no agent with a hook point found on this machine"),
        "where": "Agents"})
    steps.append({
        "key": "gateway", "title": "Put the gateway in the path",
        "state": "done" if live else "now",
        "fact": (f"running at {live.get('listen') or 'stdio'}" if live else
                 _gateway_state(gw).short if _gateway_state(gw).running == _CANNOT_TELL else
                 "no gateway running — one endpoint in front of the fleet is the point"),
        "where": "Gateway"})
    steps.append({
        "key": "keys", "title": "Give each agent its own key",
        "state": "done" if attributed else "todo" if not live else "now",
        "fact": (f"{len(attributed)} principal(s) have calls attributed to them"
                 if attributed else
                 "no call has been attributed to an agent key yet" if live else
                 "needs a running gateway with --principals"),
        "where": "Gateway"})
    # Approvals are the free-tier spine and belong in the fact line of 'see', not a stage of
    # their own — the founder's flow is fleet → trust → gateway, not a checklist of features.
    if approved:
        # The words follow the records' origins (history's one rule): "approved" only when a
        # person stands behind every one. Said "at an approved baseline" of first sightings
        # (walk, 2026-10-09), beside /next's "nobody has approved this server yet".
        steps[0]["fact"] += f" · {approved} {_bf.words()}"
    if calls:
        # SEEN, not "checked" — same defect as the Activity headline, second surface. `calls` here
        # is the raw recent-call list; whether the guard actually checked any of them is a
        # different question this line cannot answer, so it must not imply the answer.
        steps[3]["fact"] += f" · {len(calls)} recent call(s) seen"
    return steps


def next_best_action(d: dict[str, Any]) -> tuple[str, str]:
    """The ONE thing to do now, in priority order — and where it is.

    Every screen in this panel was a report: it stated facts and left the user to work out what they
    implied. The founder's recurring question all through 2026-07-30 was some form of "so what do I
    do with this?" A control surface answers that without being asked.

    Priority is by cost of being wrong: a server waiting on a decision is BLOCKED right now; findings
    are evidence already in hand; an unprotected agent is a gap; an unverified server is an unknown.
    Returns (text, tier) — tier drives the colour, so "nothing needs you" cannot look like an alarm.
    """
    pending = len(d.get("pending") or [])
    if pending:
        # NAME THE FILTER. "blocked right now" is true (the guard refuses a changed server), but
        # a user reading it reaches for the Blocked filter and finds nothing — those servers carry
        # the "Changed" tier. Saying both words is what closes the gap between the alarm and the
        # place the alarm's subject can be found.
        # "since you approved them" only when a person approved every one (history's one rule).
        from .history import changed_since
        since = changed_since(d.get("store") or {}, list(d.get("pending") or []), plural=True)
        # EACH STATE COUNTED APART (F1, W1): "your agents cannot call them right now" stood over
        # servers whose calls all still passed, and on machines with no guard hook.
        from . import hold as _hold
        _cover, _hl = _hold_cover(d), _holds(d)
        _states = _hold.count_states([_hl.get(k) for k in (d.get("pending") or [])], _cover)
        return (f"{pending} server(s) changed {since}: {_hold_counts(d)}. "
                f"Open Decisions, or filter Servers by Changed.",
                # the alarm colour, unless every one of them is known to block nothing
                "warn" if set(_states) <= {_hold.PASSING, _hold.NO_HOOK} else "bad")
    appeared = d.get("appeared") or {}
    if appeared:
        return (f"{len(appeared)} server(s) appeared in an agent config since your fleet approval "
                f"— named, not trusted: {', '.join(sorted(appeared))}. Review, then "
                f"`mcpgawk approve <name>`.", "warn")
    findings = [f for f in (d.get("findings") or [])
                if not muted_by_you(f) and not f.get("first_party")]
    # Low-severity config findings (unpinned versions, install scripts) must not hijack the next
    # best action: unpinned is the ecosystem's README default, so on a fresh install this branch
    # would outrank real onboarding steps with an alarm about normality — the same tone rule the
    # fleet rows and the scan exit code already follow (configcheck.RISKY_KINDS, founder call
    # 2026-08-23). They stay in the count and the table; they just don't get to be "Next:".
    # Alarm unless EXPLICITLY low: a finding with no severity field (older verify reports) must
    # not be silently demoted — ambiguity never reads as safe (availability yes, ambiguity no).
    alarming = [f for f in findings if str(f.get("severity")).lower() != "low"]
    if alarming:
        servers = len({f.get("server") for f in alarming})
        return (f"{len(alarming)} finding(s) across {servers} server(s) — open Findings and decide "
                f"which are real.", "bad")
    # PRESENT on this machine, not the size of the constant. `no_hook` is a static table of agents
    # that HAVE no interception point (VS Code, Claude Desktop) — so `len()` of it is 2 on every
    # machine in the world, and the panel printed "2 agent(s) have no pre-execution hook" as its
    # next best action on a machine whose Agents tab said "No agents found". A number presented as
    # machine state has to come from the machine; this intersects the table with the clients
    # discovery actually saw. Eval Tier 4.
    seen_clients = {c for e in (d.get("entries") or {}).values() if isinstance(e, dict)
                    for c in (e.get("_clients") or [])}
    unprot = sorted(set(d.get("no_hook") or {}) & seen_clients)
    if unprot:
        return (f"{len(unprot)} agent(s) here have no pre-execution hook ({', '.join(unprot)}), so "
                f"their calls are not checked — open Agents.", "warn")
    entries = d.get("entries") or {}
    never = [n for n in entries if not run_watched_something(d, n)]
    if never:
        return (f"{len(never)} server(s) have never been watched running. Absence of a finding is "
                f"not safety — verify one from its row.", "warn")
    return ("Nothing needs you right now.", "ok")


#: A result older than this is history, not news. The banner is the panel's only feedback channel,
#: so a stale one is actively misleading: the founder's real `last-action.json` held a "login ·
#: kite" result from three days earlier, still rendered as the current state of the machine.
_BANNER_MAX_AGE_S = 15 * 60


def _local_stamp(stamp: object) -> str:
    """An ISO timestamp as this machine's local `YYYY-MM-DD HH:MM:SS`; unreadable stamps come
    back trimmed as written. The Evidence page listed runs at `05:05:46` under a header that
    said the panel started at `10:37` (2026-09-03) — UTC and local, neither labelled."""
    import re as _re
    from datetime import datetime, timezone
    s_ = str(stamp or "")
    # A verify-runs directory is named `YYYY-MM-DDTHH-MM-SSZ` (colons are not filename-safe);
    # the Session log listed it as "2026-09-04 05-27-30" — a time nobody reads. Same instant.
    if _re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}Z?", s_):
        s_ = s_[:10] + "T" + s_[11:19].replace("-", ":") + "+00:00"
    try:
        dt = datetime.fromisoformat(s_.replace("Z", "+00:00"))
    except ValueError:
        return s_[:19]
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone().strftime("%Y-%m-%d %H:%M:%S")


def zone_words() -> str:
    """The label for a page whose times are `_local_stamp`'s: which clock they are on (W19,
    2026-11-27: one event read in two unlabelled zones on the Monitor tab)."""
    from datetime import datetime
    z = datetime.now().astimezone().strftime("%z") or "+0000"
    return f"Times on this tab are this machine's local time, UTC{z[:3]}:{z[3:5]}."


def _local_hms(stamp: object) -> str:
    """A spool timestamp (UTC, `Z`) as this machine's wall-clock HH:MM:SS. The call table showed
    05:07:57 under a header saying 10:37 (2026-09-03): UTC in one column, local in the other,
    neither labelled. Unreadable stamps come back as written."""
    from datetime import datetime, timezone
    s_ = str(stamp or "")
    try:
        dt = datetime.strptime(s_[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        return s_[11:19]
    return dt.astimezone().strftime("%H:%M:%S")


def _sentence_case(text: str) -> str:
    """A clause that follows a full stop, as a sentence: its first letter in capitals ("…blocked.
    (this machine is locked…)" read as a fragment: re-walk PROPOSED words, 2026-11-30)."""
    # Only a plain word: a clause that opens with a tool's name ("send_note: description
    # changed") keeps the name exactly as the server spells it.
    return text[:1].upper() + text[1:] if re.match(r"[a-z]+\s", text or "") else text


def _num(value: object) -> str:
    """THE ONE NUMBER FORMAT on the panel: thousands separated, as `count_noun` and
    not_checked's breakdowns print them ("13848 … (13,533)" read two ways in one sentence: N9,
    re-walk 2026-11-30). A value that is not a whole number is printed as it is."""
    return f"{value:,}" if isinstance(value, int) and not isinstance(value, bool) else str(value)


def count_noun(n: int, one: str, many: str | None = None) -> str:
    """THE ONE PLURALISER: "1 call", "2 calls", "1,400 calls". The pages printed "1 calls" and
    "call(s)" (W12, 2026-11-27)."""
    return f"{n:,} {one if n == 1 else (many or one + 's')}"


def _ago(stamp: object, now: "datetime | None" = None) -> str:
    """THE ONE RELATIVE TIME on the panel: "just now" under a minute, then "2 min ago", "3 h ago",
    "17 days ago, 2026-11-12". The unit is a word, because "2m ago" was read as minutes or
    months, and a time that is not today carries its date (this machine's local date), because
    "17d ago" leaves the reader to count back (W12, 2026-11-27). The raw value if unparseable
    (never an empty string — a result with no time is exactly what this is fixing). `now` is for
    tests; it defaults to the clock."""
    from datetime import datetime, timezone
    if not isinstance(stamp, str) or not stamp:
        return "at an unrecorded time"
    try:
        when = datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        # Gateway and session stamps carry offsets or no Z — same fact, other spellings.
        try:
            when = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
            if when.tzinfo is None:
                when = when.replace(tzinfo=timezone.utc)
        except ValueError:
            return stamp
    now = now or datetime.now(timezone.utc)
    secs = max(0, int((now - when).total_seconds()))
    if secs < 60:
        return "just now"
    if secs < 3600:
        words = f"{secs // 60} min ago"
    elif secs < 86400:
        words = f"{secs // 3600} h ago"
    else:
        words = f"{count_noun(secs // 86400, 'day')} ago"
    local = when.astimezone().strftime("%Y-%m-%d")
    return words if local == now.astimezone().strftime("%Y-%m-%d") else f"{words}, {local}"


def _banner_is_stale(action: dict | None, max_age_s: int = _BANNER_MAX_AGE_S) -> bool:
    """True when a COMPLETED action is old enough that showing it would misrepresent now.

    Running actions are never stale — a long verify legitimately shows for minutes.
    """
    if not isinstance(action, dict) or action.get("running"):
        return False
    if action.get("signin_pending") and _signin_child_alive():
        return False                   # a person is mid sign-in; the link and the button must stay
    from datetime import datetime, timezone
    stamp = action.get("at")
    if not isinstance(stamp, str) or not stamp:
        # NOT stale: undated, which is a different thing. Suppressing it would DESTROY a result —
        # and losing a verdict is worse than showing an ambiguous one. `_ago` labels it "at an
        # unrecorded time" so the operator knows exactly what they are and are not being told.
        # (Caught by an existing test when the first version hid a real "rescanned" outcome.)
        return False
    try:
        when = datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return False
    return (datetime.now(timezone.utc) - when).total_seconds() > max_age_s


def _calls_chart(series: list[dict]) -> str:
    """Calls per day as stacked bars — checked and allowed (green), blocked (red), NOT checked (amber).

    FOUNDER 2026-09-28, adopting Opik's volume chart: "very importantly the chart or graph". The series
    comes from spool.calls_by_day, which uses summarise's rule, so the bars always add up to the
    headline beside them. Inline SVG (the panel's CSP allows no script); every segment carries its own
    count in a <title>, and the figure a sentence for screen readers. No calls in the window says so
    in words — an empty grid must never read as "all clear"."""
    if not series:
        return ""
    tot = {k: sum(d[k] for d in series) for k in ("allowed", "blocked", "not_checked", "total")}
    first, last = series[0]["day"], series[-1]["day"]
    if not tot["total"]:
        return (f'<div class="cchart empty">No MCP calls recorded from {_esc(first)} to {_esc(last)} — '
                f'nothing checked and nothing blocked, because nothing was seen.</div>')
    peak = max(d["total"] for d in series)
    step = next(s for s in (1, 2, 5, 10, 20, 25, 50, 100, 200, 250, 500, 1000, 2000, 5000, 10000, 10**9)
                if peak / s <= 4)
    top = step * -(-peak // step)
    W, H, L, B, T = 720, 200, 40, 26, 10
    pw, ph = W - L - 6, H - B - T
    slot = pw / len(series)
    bw = min(slot * 0.62, 36)
    def y(v):
        return T + ph - v / top * ph
    parts = []
    for g in range(0, top + 1, step):
        parts.append(f'<line class="grid" x1="{L}" y1="{y(g):.1f}" x2="{W - 6}" y2="{y(g):.1f}"></line>'
                     f'<text class="ax" x="{L - 6}" y="{y(g) + 4:.1f}" text-anchor="end">{g:,}</text>')
    for i, d in enumerate(series):
        x = L + i * slot + (slot - bw) / 2
        base = 0
        for key, cls, word in (("allowed", "ok", "checked and allowed"), ("blocked", "bad", "blocked"),
                               ("not_checked", "warn", "not checked")):
            v = d[key]
            if v:
                parts.append(f'<rect class="{cls}" x="{x:.1f}" y="{y(base + v):.1f}" width="{bw:.1f}" '
                             f'height="{y(base) - y(base + v):.1f}" rx="2"><title>{_esc(d["day"])}: {v:,} {word}'
                             f'</title></rect>')
                base += v
        parts.append(f'<text class="ax" x="{x + bw / 2:.1f}" y="{H - B + 16}" text-anchor="middle">'
                     f'{_esc(d["day"][8:10])}</text>')
    label = (f'Calls per day, {first} to {last}: {tot["allowed"]:,} checked and allowed, '
             f'{tot["blocked"]:,} blocked, {tot["not_checked"]:,} not checked.')
    return (f'<figure class="cchart"><svg viewBox="0 0 {W} {H}" role="img" aria-label="{_esc(label)}">'
            + "".join(parts) + '</svg><figcaption>'
            f'<span><i class="ok"></i>Checked and allowed ({tot["allowed"]:,})</span>'
            f'<span><i class="bad"></i>Blocked ({tot["blocked"]:,})</span>'
            f'<span><i class="warn"></i>Not checked ({tot["not_checked"]:,})</span>'
            f'<span class="dim">{_esc(first)} → {_esc(last)}, per UTC day</span></figcaption></figure>')


#: The path class every path shown to the person goes through. Module-level so a test on a Mac
#: can render the Windows reading (`PureWindowsPath`); in use it is always the platform's own.
_PATH_TYPE: type = Path


def _native_path(p: object, path_type: type | None = None) -> str:
    """A path as this platform writes it, one separator throughout (W28, Windows laptop
    2026-11-21: `~/.mcpgawk/history.json` expanded to `C:\\Users\\someone/.mcpgawk/history.json`)."""
    return str((path_type or _PATH_TYPE)(str(p)))


#: Claude Code's name prefix for claude.ai account connectors (`claude_ai_Google_Calendar`). The
#: same literal as `guard_hook.CLAUDE_AI_CONNECTOR_PREFIX`; panel may not import the hook module,
#: and tests/test_the_panel_reads_right_on_windows.py holds the two equal.
CLAUDE_AI_CONNECTOR_PREFIX = "claude_ai_"


def _not_checked_summary(d: dict[str, Any]) -> dict[str, Any]:
    """The causes beside the activity counts (`collect` tallies them from the rows it read). A
    `d` built without them is tallied from the rows it carries; never raises."""
    act = d.get("activity") if isinstance(d.get("activity"), dict) else {}
    nc = act.get("not_checked")
    if isinstance(nc, dict):
        return nc
    try:
        return not_checked.summary(d.get("fleet_calls") or [], act.get("window_days") or 7)
    except Exception:                              # noqa: BLE001 - no causes, never a guess
        return {}


def _not_checked_rows(first_day: str) -> list[dict]:
    """The rows not checked on or after `first_day`, over the chart's own read
    (spool.calls_by_day), so a breakdown sums to the chart's number."""
    try:
        from . import spool as _sp
        return [r for r in not_checked.since(_sp.read(limit=200_000), first_day)
                if not_checked.is_not_checked(r)]
    except Exception:                              # noqa: BLE001 - a view must not crash on its data
        return []


def _today_tiles(series: list[dict], unscannable: object = None, changed: int = 0,
                 since: str = "since their baseline", remedy: Any = None,
                 rows: list[dict] | None = None) -> str:
    """Today's at-a-glance tiles (FOUNDER 2026-09-28, adopting Opik's Insights tiles).

    The chart's own series and window, so tiles, chart and Activity headline agree. Colour only for
    status and only when non-zero. "Not checked" names its largest servers, each with the cause
    the hook RECORDED for its calls (not_checked.py): this tile used to work out a remedy from the
    server's name, and said "no scan can baseline it" of calls the hook had passed by name (W6).
    `rows`: the not-checked rows of the series' window (read here when not given). `unscannable`
    and `remedy` are no longer read."""
    if not series:
        return ""
    tot = {k: sum(d[k] for d in series) for k in ("total", "checked", "blocked", "not_checked")}
    notes = []
    if tot["not_checked"]:
        if rows is None:
            rows = _not_checked_rows(series[0]["day"])
        notes = [_esc(ln) for ln in
                 not_checked.server_lines(not_checked.tally_by_server(rows), top=3)]

    def tile(label: str, value: int, cls: str = "", note: str = "", wide: bool = False) -> str:
        c = (f" {cls}" if cls and value else "") + (" wide" if wide else "")
        n = f'<div class="tn">{note}</div>' if note else ""
        return f'<div class="tile{c}"><div class="tl">{label}</div><div class="tv">{value:,}</div>{n}</div>'

    pct = f"{tot['checked'] / tot['total']:.0%} of calls" if tot["total"] else ""
    return ('<div class="ttiles">'
            + tile("Calls seen", tot["total"], note="last 14 days")
            + tile("Checked against your baseline", tot["checked"], "ok", pct)
            + tile("Not checked", tot["not_checked"], "warn", " · ".join(notes), wide=bool(notes))
            # THE UNIT IS IN THE LABEL: this tile counts CALLS, and sat as "Blocked 17" beside
            # a chip counting servers, "2 Blocked" (W9, 2026-11-27).
            + tile("Calls blocked", tot["blocked"], "bad")
            # `since` comes from the one origin rule (history.since_words): "since you approved
            # them" only when a person approved every pending baseline (2026-10-09: this label
            # said "you approved" over two first-sighting fallbacks).
            + tile(f"Changed {since}", changed, "bad")
            + '</div>')


def _summary_from_series(series: list[dict], summary: dict | None = None) -> dict:
    """The headline's numbers from the chart's own series: seen = total, checked = allow + deny,
    deferred = not checked. Empty series → the summary as given (nothing to disagree with)."""
    if not series:
        return dict(summary or {})
    out = dict(summary or {})
    out["calls"] = sum(int(d.get("total") or 0) for d in series)
    out["checked"] = sum(int(d.get("checked") or 0) for d in series)
    out["deferred"] = sum(int(d.get("not_checked") or 0) for d in series)
    return out


def _activity_headline(summary: object) -> str:
    """seen / checked / DECLINED — never a single number labelled "checked".

    The panel rendered `summary["calls"]` (every call RECORDED) under the label "calls checked".
    On the founder's machine that read "860 calls checked" while the CLI, from the same spool,
    reported 41 checked and 832 declined — the guard had no baseline projection and let them
    through. A ~20x overstatement of protection, on the screen a beta tester screenshots.

    The honest numbers were already computed and sitting in the same dict (`checked`, `deferred` —
    spool.summarise), and `spool.py` even documents this exact defect in a comment. The panel
    simply read the wrong key. So this is not new measurement: it is the panel finally saying what
    the engine already knew.

    A declined call is styled as a WARNING and carries its remedy, because "we did not check this"
    must never be able to read as "this was fine" — the product's oldest rule.
    """
    if not isinstance(summary, dict):
        return "<b>—</b> calls seen"
    seen = summary.get("calls") or 0
    checked = summary.get("checked")
    deferred = summary.get("deferred") or 0
    if checked is None:
        # Written before the distinction existed: say so rather than infer a number.
        return (f"<b>{_num(seen)}</b> calls seen · <span class=\"warn\">how many were CHECKED is not "
                f"recorded in this log</span>")
    out = f"<b>{_num(seen)}</b> seen · <b>{_num(checked)}</b> checked against a baseline"
    if deferred:
        # WHY, from the causes recorded on those rows (not_checked.py). This line used to say
        # "the guard had no baseline, or a stale one" and "run a scan" of every one of them (W6).
        why = summary.get("not_checked_words") or ""
        out += (f" · <span class=\"warn\"><b>{_num(deferred)}</b> NOT checked"
                + (f": {_esc(why)}" if why else "") + ". They went through.</span>")
    return out


def _setup_flow_html(setup_text: str) -> str:
    """The guided sign-in, rendered for a HUMAN.

    The server's text is a prompt aimed at an AI client — "Display the public key below…",
    "present ALL of these steps…", "Once the user provides the API key, run 'configure_api_key'".
    Printing that at a person reads as noise ([FOUNDER] 2026-08-14: "there should be a simple and
    better way"). So: the key gets its own block with a Copy button, the machine-directed lines
    are dropped, the user-directed numbered steps survive verbatim, and the paste-form is the
    last step. If nothing parseable is found the raw text still renders — losing information is
    worse than losing polish.
    """
    import re as _re
    pem = _re.search(r"-----BEGIN [A-Z ]*KEY-----[\s\S]*?-----END [A-Z ]*KEY-----", setup_text)
    steps = []
    for line in setup_text.splitlines():
        line = line.strip()
        if not _re.match(r"^\d+\.", line):
            continue
        # machine-directed or replaced-by-UI steps are dropped, not rephrased
        lowered = line.lower()
        if any(m in lowered for m in ("copy the public key", "paste it back here",
                                      "run 'configure_api_key'", "run 'check_auth_status'",
                                      "paste the resulting", "copy the resulting api key")):
            continue
        steps.append(_re.sub(r"^\d+\.\s*", "", line, count=1).strip())
    if not pem:
        return (f'<div style="margin-top:8px;font-family:ui-monospace,monospace;'
                f'font-size:12px;word-break:break-all">'
                f'{_esc(setup_text).replace(chr(10), "<br>")}</div>')
    key_text = pem.group(0)
    steps_html = "".join(f"<li>{_esc(st)}</li>" for st in steps)
    return (
        f'<ol style="margin:10px 0 0 18px;padding:0">'
        f'<li>Copy your public key:'
        f'<div style="margin:6px 0;padding:8px;border:1px solid rgba(0,0,0,.12);'
        f'border-radius:6px;font-family:ui-monospace,monospace;font-size:11.5px;'
        f'word-break:break-all;background:rgba(255,255,255,.5)">{_esc(key_text).replace(chr(10), "<br>")}</div>'
        f'<button type="button" class="gbtn" data-copy="{_esc(key_text)}">Copy key</button></li>'
        f'{steps_html}'
        f'<li>Paste the API key you created:</li></ol>')


def _action_banner(action: dict | None, token: str = "", fresh: bool = False) -> str:
    """The last action's state, full-width under the card header. Shown to EVERYONE — status is
    not an action, and gating it behind the token hid "Running verify…" from the founder's own
    read-only view (2026-07-30)."""
    action = action or {}
    running = action.get("running")
    banner = ""
    if _banner_is_stale(action):
        return ""                      # old news is not feedback; the row pills carry the state
    if running:
        note = action.get("notice") or ""
        note_html = f'<br><b>{_esc(note)}</b>' if note else ""
        # THE LINK, IF THERE IS ONE. An OAuth sign-in cannot finish without a human opening a URL;
        # printing it into a pipe nobody reads is the same as not having the feature.
        link = action.get("login_url") or ""
        link_html = (f'<br><a class="gbtn" href="{_esc(link)}" target="_blank" '
                     f'rel="noopener noreferrer">Open the sign-in page</a>'
                     f'<div class="dim" style="margin-top:6px;word-break:break-all">{_esc(link)}</div>'
                     if link else "")
        # LIVE ELAPSED TIME is the tracer bullet for the progress work (2026-08-24): the first
        # thing a "is it hung?" reader needs is proof the clock is moving. It rides the existing
        # self-refresh, and later slices (per-server tick, cancel) extend this same banner.
        elapsed = _elapsed(action.get("at"))
        _lbl = str(action.get("label") or "")
        cancel_html = ""
        if _lbl.startswith("login · ") and token:
            cancel_html = (f'<form method="POST" action="/" style="margin-top:8px">'
                           f'<input type="hidden" name="token" value="{_esc(token)}">'
                           f'<input type="hidden" name="key" value="{_esc(_lbl[len("login · "):])}">'
                           f'<input type="hidden" name="tab" value="n9">'
                           f'<button class="act-btn" name="act" value="login-cancel">Cancel this '
                           f'sign-in</button></form>')
        banner = (f'<div class="abanner run">Running {_esc(action.get("label"))}… '
                  f'<b>{_esc(elapsed)}</b> so far. A fleet verify runs each server in a sandbox, '
                  f'so this can take several minutes. This page updates itself.'
                  f'{note_html}{link_html}{cancel_html}</div>')
    elif action.get("message"):
        # The RESULT, per server, on the page. A one-line "done" that points at a terminal is the
        # CLI-only habit this surface replaces: the user must be able to see WHICH server produced
        # nothing and what the engine said about it, here.
        rows = action.get("rows") or []
        detail = ""
        if rows:
            detail = ('<table class="arows"><tbody>' + "".join(
                f'<tr><td class="nm">{_esc(r.get("server"))}</td>'
                f'<td><span class="chip {_esc(r.get("level") or "bad")}">'
                f'{_esc(r.get("outcome"))}</span></td>'
                f'<td class="dim">{_esc(r.get("detail")).replace(chr(10), "<br>").replace(" ⏎ ", "<br>")}'
                f'{_fixblock(r)}</td></tr>'
                for r in rows) + "</tbody></table>")
        # THE BANNER TAKES THE WORST ROW'S COLOUR. It used to be green whenever the action
        # COMPLETED — so a run reporting 5 unverified servers and 21 convictions was styled as
        # success, and read as the opposite of what it found. Completing is not a good outcome;
        # finding nothing wrong is.
        worst = ("bad" if any(r.get("level") == "bad" for r in rows)
                 else "warn" if any(r.get("level") == "warn" for r in rows)
                 else (action.get("level") or "ok"))
        # SUBJECT and TIME, always. The banner used to render the bare message — a naked "done"
        # with no answer to "done WHAT, and WHEN", which then survived a panel restart and sat
        # there for days claiming an outcome. Both fields were already stored on the action; they
        # were simply never printed.
        subject = _esc(action.get("label") or "action")
        when = _esc(_ago(action.get("at")))
        setup_text = action.get("setup_text") or ""
        setup_key = action.get("setup_key") or ""
        setup_html = ""
        if setup_text:
            # Deliberately not scrubbed (a PUBLIC key is public by construction; the prose
            # redactor cannot tell it from a secret) but always HTML-escaped, and rendered for a
            # HUMAN — see _setup_flow_html.
            body_html = _setup_flow_html(setup_text)
            form_html = (f'<form method="POST" action="/" style="margin-top:8px">'
                         f'<input type="hidden" name="token" value="{_esc(token)}">'
                         f'<input type="hidden" name="act" value="login-configure"><input type="hidden" name="tab" value="n0">'
                         f'<input type="hidden" name="key" value="{_esc(setup_key)}">'
                         f'<input type="password" name="value" placeholder="paste the API key" '
                         f'style="min-width:280px" autocomplete="off" required> '
                         f'<button class="gbtn" type="submit">Configure &amp; verify</button>'
                         f'</form>' if token else
                         '<div class="dim">open the tokened URL from your terminal to finish</div>')
            setup_html = (f'<div style="margin-top:8px;font-family:ui-monospace,monospace;'
                          f'font-size:12px;word-break:break-all">{body_html}</div>{form_html}')
        done_link = action.get("login_url") or ""
        done_link_html = (f'<br><a class="gbtn" href="{_esc(done_link)}" target="_blank" '
                          f'rel="noopener noreferrer">Open the sign-in page</a>'
                          f'<div class="dim" style="margin-top:6px;word-break:break-all">'
                          f'{_esc(done_link)}</div>' if done_link else "")
        # An in-band sign-in (kite) is measured through the session the link belongs to, and
        # only a person knows when the browser said yes: this button is that "yes". Re-asking
        # the server's login tool would mint a NEW link each time (measured on kite, 2026-09-04),
        # so the panel never polls — it waits for the click, exactly as the CLI waits for Enter.
        _nc = action.get("need_code") or {}
        if _nc and token:
            # The approval code box: the code itself is never on any page — only the terminal.
            done_link_html += (
                f'<form method="POST" action="/" style="margin-top:8px">'
                f'<input type="hidden" name="token" value="{_esc(token)}">'
                f'<input type="hidden" name="act" value="unlock">'
                f'<input type="hidden" name="then" value="{_esc(_nc.get("then"))}">'
                f'<input type="hidden" name="key" value="{_esc(_nc.get("key"))}">'
                f'<input type="hidden" name="pin" value="{_esc(_nc.get("pin") or "")}">'
                f'<input type="hidden" name="finding_id" value="{_esc(_nc.get("finding_id"))}">'
                f'<input type="hidden" name="tab" value="{_esc(_nc.get("tab"))}">'
                f'<input type="hidden" name="back" value="{_esc(_nc.get("back"))}">'
                f'<input type="text" name="code" placeholder="XXXX-XXXX" maxlength="12" '
                f'autocomplete="off" spellcheck="false" required '
                f'style="font-family:ui-monospace,monospace;letter-spacing:1px"> '
                f'<button class="gbtn" type="submit">Confirm {_esc(_nc.get("then"))}</button>'
                f'</form>')
        _pending = action.get("signin_pending") or ""
        if _pending and token:
            done_link_html += (
                f'<form method="POST" action="/" style="margin-top:8px">'
                f'<input type="hidden" name="token" value="{_esc(token)}">'
                f'<input type="hidden" name="key" value="{_esc(_pending)}">'
                f'<input type="hidden" name="tab" value="n0">'
                f'<button class="act-btn" name="act" value="login-done">I have signed in — '
                f'measure {_esc(_pending)} now</button></form>')
        # ROUND 2 (founder-approved 24 Aug), FIXED 24 Aug evening: the popup opens ONCE — on the
        # load that immediately follows completion (`fresh`, from the POST redirect's done=1 or
        # the live-update fragment at the completion moment) — and NEVER re-opens on later loads,
        # where it renders as the slim collapsed record. The first version rendered `open` on
        # every load while the result was recent, and its full-viewport scrim sat over the page
        # swallowing every click — "none of the buttons are working" (founder). The popup also
        # carries NO scrim now: a result should be visible, not block the page.
        # A pending in-band sign-in keeps the record OPEN on every load: the person leaves for the
        # browser and comes back to a self-refreshed page, and the "I have signed in" button must
        # not be folded away behind the summary (advisor, 2026-09-04, before the founder's walk).
        _open = " open" if (fresh or action.get("signin_pending") or action.get("need_code")) else ""
        banner = (f'<details{_open} class="amodal"><summary><b>{subject}</b> — finished {when}'
                  f'<span class="aclose"></span></summary>'
                  f'<div class="abanner done {_esc(worst)}" role="dialog">'
                  f'<b>{subject}</b> — finished {when}<br>'
                  f'{_esc(action.get("message"))}{setup_html}{done_link_html}{detail}</div></details>')
    return banner


def _action_buttons(token: str, action: dict | None, tab: str = "n0") -> str:
    """The buttons that make this a control surface, not a report: run a scan, verify the fleet.
    Pure POST forms (no script — the CSP forbids it), each carrying the session token so an agent
    that opens this page cannot press them. STATUS IS NOT AN ACTION: the token buys these buttons,
    never the banner — a viewer without it sees all state and zero controls."""
    if not token:
        return ""                                # read-only: the state, none of the controls
    dis = " disabled" if (action or {}).get("running") else ""
    tok = _esc(token)
    return f"""<form method="POST" action="/" style="display:inline">
  <input type="hidden" name="token" value="{tok}">
  <input type="hidden" name="tab" value="{tab}">
  <button class="act-btn" name="act" value="verify"{dis}>Verify fleet (run &amp; watch)</button>
</form>
<form method="POST" action="/" style="display:inline">
  <input type="hidden" name="token" value="{tok}">
  <input type="hidden" name="tab" value="{tab}">
  <button class="act-btn" name="act" value="scan"{dis}>Re-scan</button>
</form>"""


def _claude_desktop_config_path(platform: str | None = None) -> str:
    """Claude Desktop's config file as the person on `platform` would type it (W27, Windows laptop
    2026-11-21: the card named the Mac path on every platform). The path itself is discovery's —
    `discover._locations`, the one list the scanner reads — so the card cannot name a file the scan
    never looks at. Windows reads `%APPDATA%\\…`, the others `~/…`."""
    import sys as _sys
    from .discover import _locations
    plat = platform or _sys.platform
    rel = next((p for c, p, _s in _locations(plat) if c == "claude-desktop"),
               "Library/Application Support/Claude/claude_desktop_config.json")
    if plat.startswith("win"):
        roaming = "AppData/Roaming/"
        if rel.startswith(roaming):
            return "%APPDATA%\\" + rel[len(roaming):].replace("/", "\\")
        return "%USERPROFILE%\\" + rel.replace("/", "\\")
    return "~/" + rel


def _connect_card(platform: str | None = None) -> str:
    """The one-paste enrolment moment (founder, 2026-08-07 — Natoma's Get Config, applied
    local-first): hand any MCP client mcpgawk's OWN read-only server as one copied block, so the
    agent can ask this machine's scanner before it trusts a server.

    HONESTY, per the design-integrity rule: this connects the agent to the scanner's ANSWERS.
    It enforces nothing — call-time blocking is the pre-execution hook (Protect) — and the card
    says so in its first breath. Static HTML, no token, no state: `mcpgawk-mcp` is a console
    script in every install, stdio, keyless, read-only by construction (mcp_server.py)."""
    desktop_cfg = _esc(_claude_desktop_config_path(platform))
    return """
<div class="card"><div class="chead"><h1>Connect your agent</h1></div>
  <div class="note">One paste, like adding any MCP server: your agent gets two read-only tools
  (<code>scan_mcp_fleet</code>, <code>scan_mcp_server</code>) and can ask this machine's scanner
  before trusting a server. This does <b>not</b> block anything by itself — call-time blocking is
  the pre-execution hook (the Protect action above).</div>
  <div class="gwrap">
    <input type="radio" name="cfg" id="c0" checked aria-label="Claude Code config"><label class="gl" for="c0">Claude Code</label>
    <input type="radio" name="cfg" id="c1" aria-label="Claude Desktop config"><label class="gl" for="c1">Claude Desktop</label>
    <input type="radio" name="cfg" id="c2" aria-label="Cursor config"><label class="gl" for="c2">Cursor</label>
    <input type="radio" name="cfg" id="c3" aria-label="VS Code config"><label class="gl" for="c3">VS Code</label>
    <div class="cs" id="cs0"><div class="snip">claude mcp add mcpgawk -- mcpgawk-mcp</div>
      <div class="note">Run in any terminal. Remove later with <code>claude mcp remove mcpgawk</code>.</div></div>
    <div class="cs" id="cs1"><div class="snip">{ "mcpServers": { "mcpgawk": { "command": "mcpgawk-mcp" } } }</div>
      <div class="note">Merge into <code>""" + desktop_cfg + """</code>, then restart Claude Desktop.</div></div>
    <div class="cs" id="cs2"><div class="snip">{ "mcpServers": { "mcpgawk": { "command": "mcpgawk-mcp" } } }</div>
      <div class="note">Merge into <code>~/.cursor/mcp.json</code>.</div></div>
    <div class="cs" id="cs3"><div class="snip">{ "servers": { "mcpgawk": { "command": "mcpgawk-mcp" } } }</div>
      <div class="note">Merge into VS Code's <code>mcp.json</code> (Command Palette → "MCP: Open User Configuration").</div></div>
    <div class="note">Any other MCP client: the command is <code>mcpgawk-mcp</code> — stdio, no arguments, no key. It refuses to launch stdio servers unless the caller asks; scanning stays consent-gated.</div>
    <div class="ddh">Or let your agent set itself up — paste this prompt into it</div>
    <div class="snip">Add an MCP server named "mcpgawk" to your own configuration: command "mcpgawk-mcp", stdio transport, no arguments, no environment variables. Then call its scan_mcp_fleet tool and summarise which of my MCP servers are unverified or changed since approval.</div>
  </div>
</div>"""




_TAB_LABELS = (("n9", "Today"), ("n0", "Servers"), ("n1", "Agents"), ("n2", "Evidence"),
               ("n3", "Decisions"), ("n4", "Activity"), ("n5", "Trust"), ("n6", "Findings"),
               ("n7", "Gateway"), ("n8", "Monitor"))

#: One written line per module, rendered under its name in the rail. The nav used to offer ten
#: bare nouns with counts and no story (founder, 24 Aug); these lines make the rail read as
#: what exists → what needs you → what runs → the receipts. Keep each under ~9 words.
_TAB_BLURBS = {
    "n0": "every server your agents can reach, and its state",
    "n6": "what verification caught a server doing",
    "n4": "every call an agent made, and the guard’s decision",
    "n3": "servers that changed since their baseline",
    "n1": "which agents carry the pre‑execution hook",
    "n7": "one endpoint in front of the fleet, a key per agent",
    "n8": "watches running servers for drift between scans",
    "n2": "every artefact recorded, and where it lives on disk",
    "n5": "what this build is and what actually ran",
}


def _radio_tabs(tab: str) -> str:
    """The nav radios, with `checked` following the REQUESTED tab. The radio state is
    client-side only, so every full page load snapped back to Servers — a founder mid-review
    on Findings clicked "see every attempt" and landed on the first tab (2026-08-15). Links
    and forms carry `tab=`; unknown values fall back to Servers."""
    # Today (n9) is the landing view — the reimagined shell (founder-approved 25 Aug): the glance
    # first; the full instrument stays one click away under Detail.
    current = tab if tab in {t for t, _ in _TAB_LABELS} else "n9"
    return "\n".join(
        f'<input type="radio" name="nav" id="{t}"{" checked" if t == current else ""} '
        f'aria-label="{label} tab">' for t, label in _TAB_LABELS)

def monitor_gap_note(d: dict[str, Any]) -> str:
    """What the DRIFT surfaces cannot speak for, as one sentence, or "" when there is nothing.

    The Decisions queue and the blocked-calls table are both built from what THIS machine's scan
    history and guard log contain. Neither reads the monitor. On 2026-08-18 both rendered an
    all-clear while the monitor held SEVEN unaccepted alerts across four servers — one of which
    (`kite`) had stopped answering entirely, three of which the scanner has never even seen.

    The two stores cannot be joined: scan history keys look like `mcp:Kite MCP Server`, the
    monitor's like `kite`, and the overlap on this machine is EXACTLY ZERO. So this does not try to
    merge them — it names the gap and points at the surface that owns it. A count that cannot be
    reconciled is still worth more than a silent zero.

    Returns "" when the monitor was never installed or its DB is absent: "no monitor" is not
    "no alerts", and inventing a reassuring zero here is the bug this function exists to prevent.
    """
    # DEFENSIVE BY DESIGN. This function exists to stop a surface overstating safety; if it can
    # itself raise, it takes the page down and the user sees LESS than before. `d["monitor"]` is
    # whatever collect() managed to produce, including an error shape, so nothing here may assume
    # a type. Caught by test_panel_e2e when the first version assumed a dict (2026-08-18).
    mon = d.get("monitor") if isinstance(d, dict) else None
    if not isinstance(mon, dict) or not mon.get("db_present"):
        return ""
    rows = [r for r in (mon.get("servers") or []) if isinstance(r, dict)]
    hot = [r for r in rows if (r.get("open_alerts") or 0) > 0]
    if not hot:
        return ""
    total = sum(r.get("open_alerts") or 0 for r in hot)
    who = ", ".join(_esc(str(r.get("server_id"))) for r in hot[:6])
    return (f' Monitoring is separately holding <b>{total} unaccepted alert(s)</b> on {who} — '
            f'not covered here. See <b>Monitor</b>.')


#: The JSON face of `collect()` (ledger 108, step 1). AN ALLOW-LIST, NEVER A DUMP: `entries`
#: carry `headers` and `env` — credentials — and a `json.dumps(..., default=str)` over the raw
#: dict is exactly how a secret leaks through a repr. Every top-level key of `collect()` must be
#: named here or in `API_WITHHELD`; `tests/test_panel_api_state.py` fails the moment a new key is
#: added to `collect()` without a decision. Reading is open (the page and the exports are too);
#: the session token buys the buttons, not the state — do not "fix" that in the route.
API_SCHEMA = 1
API_ALLOWED = ("errors", "discovery_problems", "unscannable", "pending", "activity", "connectors", "undeclared",
               "denied_servers", "hooks", "hook_health", "hook_watch", "adapters", "no_hook", "runs",
               "observed", "verified_runs", "findings", "verify_at", "verify_blocked",
               "monitor", "gateway", "recent_calls", "verified",
               # wrap's observation record — deliberately a SEPARATE key from `verified`, so a
               # consumer cannot read observation as reproduction by accident.
               "wrap_observed",
               # which file each client's fleet was read from: client, path, status — no values
               "sources",
               # servers in an agent config since the fleet approval: name -> [client/name,
               # target] (targets are masked as history.json stores them), and that approval's date
               "appeared", "appeared_since",
               # what the hook will do with a call, by its own rules (status.runtime_facts): the
               # machine's mode, the approvals the hook accepts, the name-only count, a stale-copy
               # or untrusted-anchor cause. Counts and fixed words only; the rows are worded from it.
               "runtime",
               # the newest verify run in the registry `runs` lists, as `runs` serves a row
               "last_verify_run")
#: Present in `collect()`, deliberately NOT in the API as-is: the two wide call windows are
#: thousands of rows (a consumer wants the agent→server tree, served as `tree` instead); `entries`
#: and `store` are PROJECTED below rather than copied.
API_WITHHELD = ("session_calls", "fleet_calls", "entries", "store",
                # where the store file is (a path under the home), and the hook's answers read
                # from its copy: each server's state and words are served in `store.servers`
                "store_path", "holds",
                # the archive's per-tool record (N1), read only through `tools_watched`: the pages
                # serve its answer, never the index of every tool name a run tried
                "tool_watch",
                # the registry's verify runs, read through `verify_run_for`; `runs` serves them
                "verify_runs")
#: Entry fields a consumer may see. `headers`/`env` become NAME lists; `_meta` (a plugin's icon
#: paths and tool titles) is dropped.
_API_ENTRY_FIELDS = ("url", "command", "args", "type", "_clients", "_names", "_aliases")


def _api_masked_args(args: list) -> list:
    """Launch args as the fleet record stores them (history._fleet_token, per token), plus the
    value that follows a secret-named flag as its OWN argument (`--token <value>`). The redactor
    decides, not a second list: masked when it masks `flag=value` but not the same value under a
    neutral flag, so it is the flag NAME that makes it secret (`-y pkg@1.2` is not)."""
    from . import history as _hist
    out: list = []
    prev: str | None = None
    for a in args:
        s = str(a)
        masked = _hist._fleet_token(s)
        if (masked == s and prev is not None and prev.startswith("-") and "=" not in prev
                and _hist._fleet_token(f"{prev}={s}") != f"{prev}={s}"
                and _hist._fleet_token(f"--x={s}") == f"--x={s}"):
            masked = "[REDACTED]"
        out.append(masked)
        prev = s
    return out


def _api_entry(entry: dict) -> dict:
    out = {k: entry.get(k) for k in _API_ENTRY_FIELDS if entry.get(k) is not None}
    # VALUES MASKED, IDENTITY KEPT (review Q12, 2026-11-12). This route needs no token, and a
    # `?apiKey=` URL, a userinfo password or a `--token <value>` argument went out verbatim. The
    # fleet record's own rule (history.fleet_targets): host, path, package, version and flag names
    # survive, credential shapes do not.
    from . import history as _hist
    from .redact import redact_url_for_display
    if isinstance(out.get("url"), str):
        # And a key in the PATH (review N19 follow-up, 2026-11-13): adhoc_target is the STORED
        # form and keeps the path on purpose; this route only shows it.
        out["url"] = redact_url_for_display(_hist.adhoc_target(out["url"]))
    if isinstance(out.get("command"), str):
        out["command"] = _hist._fleet_token(out["command"])
    if isinstance(out.get("args"), list):
        out["args"] = _api_masked_args(out["args"])
    headers = entry.get("headers")
    env = entry.get("env")
    out["header_names"] = sorted(str(k) for k in headers) if isinstance(headers, dict) else []
    out["env_names"] = sorted(str(k) for k in env) if isinstance(env, dict) else []
    return out


def _api_store(store: dict, d: dict | None = None) -> dict:
    """The approved surface per server: names, pin, when, tool NAMES. Never the raw record.

    With `d` (the whole `collect()` dict) each server also carries what a machine consumer needs to
    compose a confidence line without a second request: WHO approved and WHEN (absent is `null`,
    never the measurement time), the last sighting, the tier, whether a decision is pending, the
    calls seen, and the verify facts joined from the report by config name. `sandbox` says in
    words what the sandbox could and could not do — "not exercised (remote)" is a statement, not a
    gap to paper over."""
    from . import history as _history
    servers = {}
    entries = (d or {}).get("entries") or {}
    verified_by_name = (d or {}).get("verified") or {}
    hosts_index: dict = {}
    if d is not None:
        try:
            hosts_index = observed_hosts_index()
        except Exception:                          # noqa: BLE001 — evidence absent, not invented
            hosts_index = {}
    pending = set((d or {}).get("pending") or [])
    calls = (d or {}).get("fleet_calls") or (d or {}).get("recent_calls") or []
    from . import hold as _hold
    _hl = _holds(d) if d is not None else {}
    _cover = _hold_cover(d) if d is not None else _hold.COVER_SOME
    for key, se in ((store or {}).get("servers") or {}).items():
        if not isinstance(se, dict):
            continue
        approved = se.get("approved") if isinstance(se.get("approved"), dict) else None
        _hist = se.get("history")
        hist = _hist if isinstance(_hist, list) else []
        last = hist[-1] if hist and isinstance(hist[-1], dict) else None
        def _surface(rec):
            if not rec:
                return None
            tools = rec.get("tools")
            names = sorted(tools) if isinstance(tools, dict) else \
                sorted(str(t.get("name")) for t in tools if isinstance(t, dict)) if isinstance(tools, list) else []
            return {"pin": rec.get("pin"), "measured_at": rec.get("measured_at"),
                    "login_id": rec.get("login_id"), "tools": names}
        row = {"aliases": list(se.get("aliases") or []),
               "approved": _surface(approved), "last": _surface(last),
               "history_len": len(hist), "retired": se.get("retired")}
        at, by = _history.approval_provenance(store or {}, str(key))
        if row["approved"] is not None:
            row["approved"]["at"] = at            # null for a baseline approved before the field
            row["approved"]["by"] = by
        row["seen_at"] = last.get("measured_at") if last else None
        row["seen_pin"] = last.get("pin") if last else None
        if d is not None:
            aliases = [str(a) for a in (se.get("aliases") or [])]
            # The hook records the name the agent CALLED: the config name for a configured server,
            # the bare identity (`fixture` for `mcp:fixture`) for one scanned from the CLI.
            bare = str(key).split(":", 1)[-1]
            names = [n for n in entries if n in aliases] or [bare]
            # A held record is a CHANGED one (X5): its tier is the filter its row is under, and
            # `hold` below says what the hook does to it.
            row["tier"] = shown_tier(_classify(names[0], str(key), d))
            row["pending"] = str(key) in pending
            # What the guard hook does to a changed server's calls (hold.py, F1): the state every
            # tab shows, and its sentence. Null for a server that has not changed.
            row["hold"] = (_hold.state_here(_hl.get(str(key)), _cover)
                           if row["pending"] else None)
            row["hold_words"] = (_hold.words_here(_hl.get(str(key)), _cover)
                                 if row["pending"] else None)
            seen_by = set(names) | set(aliases) | {str(key), bare}
            row["calls_seen"] = len(calls_to(seen_by, calls))
            ver = next((verified_by_name[n] for n in names if n in verified_by_name), None)
            row["verified"] = ver
            # What each tool was OBSERVED contacting, from the evidence archive; None when this
            # server was never in a run (a remote server: "not exercised" lives in `sandbox`).
            row["hosts_seen"] = next((hosts_index[n] for n in names if n in hosts_index), None)
            transport = ((approved or last or {}).get("transport")) or (ver or {}).get("transport")
            if ver and ver.get("backend"):
                row["sandbox"] = str(ver["backend"])
            elif transport in ("http", "sse"):
                row["sandbox"] = "not exercised (remote)"
            else:
                row["sandbox"] = "not verified"
        servers[str(key)] = row
    return {"servers": servers}


def _api_jsonable(v):
    if isinstance(v, dict):
        return {str(k): _api_jsonable(x) for k, x in v.items()}
    if isinstance(v, (set, frozenset)):
        return sorted(_api_jsonable(x) for x in v)
    if isinstance(v, (list, tuple)):
        return [_api_jsonable(x) for x in v]
    if isinstance(v, (str, int, float, bool)) or v is None:
        return v
    return str(type(v).__name__)                   # never repr(): a repr is where secrets hide


def api_state(d: dict[str, Any]) -> dict[str, Any]:
    """`collect()` projected for a machine consumer. COST: `collect()` reads sqlite, a 5000-row
    spool and the verify runs — a consumer polls this on the daemon's cadence (minutes), never
    per second."""
    from datetime import datetime, timezone
    try:
        from . import __version__ as _ver
    except Exception:                              # noqa: BLE001
        _ver = "0+unknown"
    out: dict[str, Any] = {"schema": API_SCHEMA, "mcpgawk": _ver,
                           "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds")}
    for k in API_ALLOWED:
        if k in d:
            out[k] = _api_jsonable(d[k])
    # Why a listed call was not checked, in the words every tab uses (not_checked.py).
    for _r in out.get("recent_calls") or []:
        if not_checked.is_not_checked(_r):
            _r["cause"] = not_checked.row_words(_r)
    out["entries"] = {str(n): _api_entry(e) for n, e in (d.get("entries") or {}).items()
                      if isinstance(e, dict)}
    out["store"] = _api_jsonable(_api_store(d.get("store") or {}, d))
    try:
        out["tree"] = _api_jsonable(agent_server_tree(d))
    except Exception as exc:                       # noqa: BLE001 — the rest of the state still ships
        out["tree"] = None
        out.setdefault("errors", {})["tree"] = f"{type(exc).__name__}: {exc}"
    # Shown, not stored (X6): aliases, store keys, `appeared` targets and a URL argument keep
    # their path in the store; this route needs no token.
    return _shown_json(out)


def render(d: dict[str, Any], token: str = "", action: dict | None = None,
           q: str = "", tier_filter: str = "", sel: str = "", tl: str = "", tab: str = "",
           ag: str = "", br: str = "", tc: str = "", stale_token: bool = False,
           fresh_action: bool = False) -> str:
    """The panel, as it is SHOWN (X6): `_render_stored` builds the page from the stored
    identifiers, and no path secret in one of them leaves here. A row's link carries the shown
    form, so `sel` and `br` are led back to the stored name first."""
    known = known_idents(d)
    return _shown_page(
        _render_stored(d, token=token, action=action, q=q, tier_filter=tier_filter,
                       sel=resolve_shown(sel, known), tl=tl, tab=tab, ag=ag,
                       br=resolve_shown(br, known), tc=tc, stale_token=stale_token,
                       fresh_action=fresh_action), d)


def _render_stored(d: dict[str, Any], token: str = "", action: dict | None = None,
                   q: str = "", tier_filter: str = "", sel: str = "", tl: str = "", tab: str = "",
                   ag: str = "", br: str = "", tc: str = "", stale_token: bool = False,
                   fresh_action: bool = False) -> str:
    """The panel.

    Built against how LiteLLM, OpenRouter, Snyk and Stainless actually present this, not invented:
    a left sidebar of flat nouns; landing on the primary object (servers) rather than a vanity
    overview; metric cards that ARE the drill-down affordance; one `Group by` instead of many chart
    types; a fixed four-tier vocabulary used as the sort key; row detail inline rather than a new
    page; and a coverage bar with an explicit unverified segment.

    Deliberately absent, because they need scale or a second user to mean anything: tenant/org
    scope switchers, teams and seats, spend and budgets, MTTR and period-over-period deltas. A "+12%
    since last week" badge on three findings is not information.
    """
    from . import history as _h
    from . import hold as _hold
    # WHAT THE HOOK DOES TO EACH CHANGED SERVER (F1; W1, X1): one answer per server, from the
    # hook's own predicates (hold.py), worded in the founder's three states and gated on whether
    # a guard hook is installed here. No tab words a changed server any other way.
    _cover = _hold_cover(d)
    _holds_by_key = _holds(d)

    def _hold_state_of(k: "str | None") -> str:
        return _hold.state_here(_holds_by_key.get(str(k)), _cover)

    def _hold_say(k: "str | None", qualify: bool = True) -> str:
        return _hold.words_here(_holds_by_key.get(str(k)), _cover, qualify=qualify)

    def _hold_row(k: "str | None") -> str:
        """A changed server's words on ONE ROW of a list: never the "only an agent with the guard
        hook" sentence, which the list says once (Today's card through `count_words`, the
        Decisions note). It ran as a fragment on every row (re-walk PROPOSED words, 2026-11-30)."""
        return _hold_say(k, qualify=False)

    def _origin_of(keys: "list[str]") -> "list[str | None]":
        """Each key's baseline origin — history's one rule — for the "since you approved" words."""
        return [_h.baseline_origin(store, k) for k in keys]

    def _since_approval(k: str) -> str:
        """A Today row's "changed since …": "approval" only when a person approved the baseline."""
        return ("since approval" if _h.vouched(_origin_of([k]))
                else _h.since_words(_origin_of([k])))

    # NB there is deliberately no `entries` local any more. The row counter was its last consumer,
    # and it was the wrong source for it (see the note at the counter): discovery-only, while the
    # rows come from `classified`. Anything here that needs discovery should say `d["entries"]` at
    # the point of use, so it cannot quietly become the default answer to "how many servers".
    store = d.get("store") or {}
    servers = store.get("servers") or {}
    # NO PER-RENDER MODULE STATE (review Q6, 2026-11-12). This render's data and token were kept
    # in a module global (_D_FOR_ROLES) for the panes below; the server is threaded, so a tokenless
    # render interleaved with a tokened one read the OTHER render's token into its forms. Both now
    # travel as arguments.
    # The silent read-only fallback for a WRONG key bit the founder four times in one night —
    # a present-but-stale key now announces itself as loudly as the dead-panel banner does.
    # Identical for every wrong key: it must teach nothing about the right one.
    stale_banner = ""
    if stale_token:
        stale_banner = ('<div class="stalekey">This link&#39;s session key is STALE — the '
                        'panel restarted after it was printed, so every button is hidden. '
                        'Use the fresh link from the terminal running '
                        '<code>mcpgawk panel</code>.</div>')
    # A walk of an outdated install must announce itself — same class of confusion as the
    # stale key, so it renders in the same place with the same weight.
    stale_banner += _staleness_note()
    # The gateway pane reads this machine unless collect() already did — render(d) with a
    # synthetic d in tests must not require the key.
    gwpane = _gateway_pane(d.get("gateway") or gateway_status(), token, action, d=d)
    monpane = _monitor_pane(d.get("monitor") or {"installed": False, "db_present": False}, token)
    # Seeded server-side so the log is never empty while it waits for its first live event —
    # a sweep is on a 300s cycle, and five minutes of blank "live" pane reads as broken.
    slog = _session_log_html(session_log_lines())
    pending = d.get("pending") or []
    act = d.get("activity") or {}
    calls = d.get("recent_calls") or []
    rows = _agent_rows(d)
    # SERVERS, each once (W14): "18 covered · 2 not" summed each agent's server count, so a server
    # in two agents' configs was two, and the header did not say what it counted.
    _hooked = {c for c, _, s, _, _ in rows if s == "on"}
    _cfg = [e for e in (d.get("entries") or {}).values()
            if isinstance(e, dict) and e.get("_clients") and not e.get("_baseline_only")]
    covered = sum(1 for e in _cfg if _hooked & {str(c) for c in e["_clients"]})
    uncovered = len(_cfg) - covered

    # --- the session record: one row per agent run, newest first -------------------------------
    # ONE folding rule, shared by sessions / activity / evidence / Trust: rows about servers
    # not in the current fleet (removed servers, and pytest/demo residue that leaked into real
    # stores before the write guards) fold into a labelled count. Rendering them unlabelled is
    # what read as "cooked up values" ([FOUNDER] 2026-08-15); dropping them silently would be
    # worse. The stores keep everything; the exports show everything.
    _fleet_names = set((d.get("entries") or {}).keys())
    for _se in ((d.get("store") or {}).get("servers") or {}).values():
        _fleet_names.update((_se or {}).get("aliases") or [])
    # A capability no scan can reach is still part of THIS machine's fleet: claude-in-chrome's
    # 1,323 live calls were folded as "removed servers and old test fixtures" (2026-09-03).
    _fleet_names.update(str(u.get("name")) for u in (d.get("unscannable") or [])
                        if isinstance(u, dict) and u.get("name"))

    sess_parts: list[str] = []
    _sess_calls = d.get("session_calls") or calls
    _in_fleet = [r for r in _sess_calls if isinstance(r, dict)
                 and r.get("server") in _fleet_names]
    _foreign_sessions = {r.get("session") for r in _sess_calls if isinstance(r, dict)} \
        - {r.get("session") for r in _in_fleet}
    _sess_calls = _in_fleet
    all_sessions = sessions_summary(_sess_calls)
    for s in all_sessions[:10]:
        sid = s["session"]
        sid_shown = _esc(sid[:12] + ("…" if len(sid) > 12 else ""))
        denied = (f'<span class="chip bad">{s["denied"]}</span>' if s["denied"] else "0")
        # The bare time-of-day slice interleaved sessions from different DAYS as apparently
        # unsorted times ([FOUNDER] 2026-08-15: "the session information is not correct" — it
        # was sorted correctly and DISPLAYED wrongly). Relative age, full stamp on hover.
        last = (f'<span title="{_esc(str(s["last"]))}">{_esc(_ago(s["last"]) or "—")}</span>'
                if s["last"] else "—")
        # DRILL-DOWN, not a dead row ([FOUNDER] 2026-08-15: "show in the form of a drilldown
        # way"): the session's own calls open in place. <details> — works with JS disabled,
        # nothing for the CSP to allow.
        own = [r for r in _sess_calls
               if isinstance(r, dict) and r.get("session") == sid][-12:]
        drill_rows = "".join(
            f'<tr><td class="dim"><span title="{_esc(str(r.get("ts") or ""))}">'
            f'{_esc(_ago(str(r.get("ts") or "")))}</span></td>'
            f'<td>{_esc(outcome_word(r.get("decision"))[0])}</td>'
            f'<td class="nm">{_esc(str(r.get("tool") or "—"))}</td>'
            f'<td class="dim">{_esc(str(r.get("server") or "—"))}</td></tr>'
            for r in reversed(own)) or \
            '<tr><td colspan="4" class="dim">no calls recorded for this session</td></tr>'
        drill = (f'<details class="sessdrill"><summary class="whysum">'
                 f'{len(own)} recent call(s)</summary>'
                 f'<table class="mini"><thead><tr><th>when</th><th>verdict</th><th>tool</th>'
                 f'<th>server</th></tr></thead><tbody>{drill_rows}</tbody></table></details>')
        sess_parts.append(
            f'<tr><td class="nm" title="{_esc(sid)}">{sid_shown}<br>{drill}</td>'
            f'<td>{_esc(s["agent"])}</td>'
            f'<td class="num">{_num(s["calls"])}</td><td class="num">{_num(denied)}</td>'
            f'<td class="num">{_num(s["servers"])}</td><td class="dim">{last}</td></tr>')
    if len(all_sessions) > 10:
        sess_parts.append(f'<tr><td colspan="6" class="dim">…and {len(all_sessions) - 10} more '
                          f'session(s) — the full record is in the exports above.</td></tr>')
    if _foreign_sessions:
        sess_parts.append(
            f'<tr><td colspan="6" class="dim">{len(_foreign_sessions)} session(s) touched only '
            f'servers not in any agent config mcpgawk read on this machine — '
            f'folded, kept in the exports.</td></tr>')
    sess = "".join(sess_parts) or \
        '<tr><td colspan="6" class="dim">Nothing recorded yet — use your agent once.</td></tr>'

    # --- classify every server once; the tier drives sort, counts and the coverage bar ---------
    classified = classified_servers(d)
    # THE CHIPS COUNT THE FLEET. A record remembered in the trust store but in nobody's config
    # (`_baseline_only`) is shown — under its own band, named once — and must not be counted as a
    # server an agent could call: the radar read "3 Changed · 3 With findings · 8 Unverified ·
    # 2 At baseline" (16) under a headline saying "12 servers · 4 remembered, configured nowhere
    # now" (walk, 2026-09-05). The rail badge already excluded them; these did not.
    _fleet = [r for r in classified if not (r[1] or {}).get("_baseline_only")]
    # A chip counts SERVERS (tier_servers), not table rows: a record reached under two config
    # names is one server, as status counts it (X5).
    _tier_servers = tier_servers(_fleet, d)
    counts = {t: len(_tier_servers[t]) for t, _, _ in TIERS}
    # The bar's segments do not overlap: Held is a part of Changed (X5), so the Changed segment
    # is the changed servers that are not held.
    _seg_n = {**counts, "changed": counts["changed"] - counts["blocked"]}
    total = max(sum(_seg_n.values()), 1)

    # Metric cards were removed with the 2026-07-31 redesign: the approved mockup carries these
    # numbers in the pill rail counts and the filter-row count instead of a card strip.

    # --- coverage bar. The unverified segment is the point --------------------------------------
    segs = "".join(
        f'<span class="seg {t}" style="width:{_seg_n[t] / total * 100:.1f}%" '
        f'title="{_esc_attr(label)}: {counts[t]}"></span>'
        for t, label, _ in _shown_tiers(TIERS) if _seg_n[t])
    # The tier DESCRIPTIONS existed since the TIERS table was written and were discarded by every
    # renderer (24 Aug audit) — they surface here as tooltips, so the legend explains itself.
    # WITH NO GUARD HOOK NOTHING IS HELD, and no hold word is printed (F1): the Held tier is
    # left out of the legend and the filter's list rather than shown as "Held 0".
    from . import hold as _hold_t
    _tiers_here = [row for row in TIERS
                   if row[0] != "blocked" or _hold_cover(d) != _hold_t.COVER_NONE]
    legend = "".join(
        f'<span class="lg" title="{_esc_attr(why)}"><i class="sw {t}"></i>'
        f'{_esc(label)} <b>{counts[t]}</b></span>'
        for t, label, why in _shown_tiers(_tiers_here))
    coverage = f'<div class="bar">{segs}</div><div class="legend">{legend}</div>'

    # --- servers (the landing view) -------------------------------------------------------------
    # The row follows the approved mockup's table grammar (LiteLLM's, per DESIGN.md): icon square +
    # bold name over grey mono id, transport as an outline tag, right-aligned numerics, and the
    # tier as a fully-rounded tinted tag in the shape of their Healthy / Degraded column.
    _tag = {"blocked": "bad", "appeared": "warn", "findings": "bad", "changed": "warn",
            "unverified": "unv", "observed": "obs", "baseline": "ok"}
    _tlabel = {t: lbl for t, lbl, _ in TIERS}
    #: name -> how many tools this server DECLARES destructive; feeds the first-run story with a
    #: real number instead of an invented one.
    _destr: dict[str, int] = {}
    #: name -> Watched (tools watched, tools listed now, why none) for every measured server — the
    #: Coverage bars and the Trust table; `_cov_by_record` holds one per store record, for sums.
    _cov: dict[str, Watched] = {}
    _cov_by_record: dict[str, Watched] = {}

    # ROW DETAIL IS A DRAWER, NOT AN INLINE EXPANSION (plate 4). The old <details> expansion
    # pushed every row below it down the page; with no JavaScript the drawer is a GET link
    # (?sel=<name>) and a re-render: the table collapses to three columns beside a fixed-width
    # aside and never reflows. Clicking the selected row again closes it.
    from urllib.parse import quote as _urlq

    def _rowurl(target: str | None) -> str:
        parts = ([f"t={_urlq(token)}"] if token else []) \
            + ([f"q={_urlq(q)}"] if q else []) \
            + ([f"tier={_urlq(tier_filter)}"] if tier_filter else []) \
            + ([f"sel={_urlq(target)}"] if target else []) + ["tab=n0"]
        return "/?" + "&".join(parts) if parts else "/"

    # THE FLEET ROOT IS THE PAIR, NOT THE SERVER. A server is not risky in itself; it is risky
    # because some agent can reach it, so the agent owns the node and its servers are the branch.
    _fleet_rows = d.get("fleet_calls") or d.get("session_calls") or []

    def _agurl(target: str) -> str:
        """Opening a branch is a GET, like every other drill-down on this page. The other query
        state rides along so opening an agent never silently drops a filter or a selection."""
        parts = ([f"t={_urlq(token)}"] if token else []) \
            + ([f"q={_urlq(q)}"] if q else []) \
            + ([f"tier={_urlq(tier_filter)}"] if tier_filter else []) \
            + ([f"sel={_urlq(sel)}"] if sel else []) \
            + ([f"ag={_urlq(target)}"] if target else []) + ["tab=n0"]
        return "/?" + "&".join(parts)

    def _srvurl(agent: str, target: str) -> str:
        """Opening a server's tools keeps its agent open — a branch that closed its own parent
        would make the second level unreachable in one click."""
        parts = ([f"t={_urlq(token)}"] if token else []) \
            + ([f"q={_urlq(q)}"] if q else []) \
            + ([f"tier={_urlq(tier_filter)}"] if tier_filter else []) \
            + ([f"sel={_urlq(sel)}"] if sel else []) \
            + ([f"ag={_urlq(agent)}"] if agent else []) \
            + ([f"br={_urlq(target)}"] if target else []) + ["tab=n0"]
        return "/?" + "&".join(parts)

    def _toolurl(agent: str, server: str, target: str) -> str:
        """Opening a tool's rulings keeps its agent AND its server open — every ancestor stays
        open, or the branch closes under the thing you just clicked."""
        parts = ([f"t={_urlq(token)}"] if token else []) \
            + ([f"q={_urlq(q)}"] if q else []) \
            + ([f"tier={_urlq(tier_filter)}"] if tier_filter else []) \
            + ([f"sel={_urlq(sel)}"] if sel else []) \
            + ([f"ag={_urlq(agent)}"] if agent else []) \
            + ([f"br={_urlq(server)}"] if server else []) \
            + ([f"tc={_urlq(target)}"] if target else []) + ["tab=n0"]
        return "/?" + "&".join(parts)

    # The server-scoped surfaces for the tree's sibling branch: counts the tabs already hold,
    # keyed by the server's display name — no new truth, only a route to the existing ones.
    _surfaces: dict[str, dict[str, int | bool]] = {}
    _pending_keys = set(d.get("pending") or [])
    for _n, _e, _k, _t in classified:
        _fn = sum(1 for f in (d.get("findings") or [])
                  if isinstance(f, dict) and f.get("server") == _n
                  and not f.get("first_party") and not muted_by_you(f))
        _dn = 1 if (_k and _k in _pending_keys) else 0
        if _fn or _dn:
            _surfaces[_n] = {"findings": _fn, "decisions": _dn, "evidence": bool(_fn)}
    _surf_tab = {"findings": "n6", "decisions": "n3", "evidence": "n2"}

    def _surfurl(kind: str) -> str:
        return "/?" + "&".join(([f"t={_urlq(token)}"] if token else [])
                               + [f"tab={_surf_tab.get(kind, 'n0')}"])

    fleet_tree = render_fleet_tree(agent_server_tree(d), _rowurl, len(_fleet_rows),
                                   expanded=ag, agurl=_agurl, open_server=br, srvurl=_srvurl,
                                   rows=_fleet_rows, open_tool=tc, toolurl=_toolurl,
                                   surfaces=_surfaces, surfurl=_surfurl,
                                   known={n for n, _e, _k, _t in classified})

    sel_active = bool(sel) and any(n == sel for n, _, _, _ in classified)
    # A LINK TO NO SERVER SAYS SO. An unknown `sel=` rendered the whole page with nothing open and
    # no word about it (X18, 2026-11-27).
    _sel_notice = ("" if not sel or sel_active else
                   f'<div class="note warn">No server named {_esc(shown(sel))} is on this '
                   f'machine, so no detail is open. Every server is listed below.</div>')
    drawer = ""
    srows: list[str] = []
    #: Baseline-only servers render grouped under ONE band that states their shared fact once,
    #: instead of repeating it in every row's cells (panel UX pass, 24 Aug).
    bo_rows: list[str] = []
    #: Held sightings whose config entry has gone. NOT under the baseline-only band: that band says
    #: "Approved", and nobody approved these. Kept visible rather than dropped — the record is still
    #: in the store, `approve` would still adopt it, and the scan and status still name it — so
    #: they get their own band stating what is true of them (follow-up walk, 2026-10-05).
    hg_rows: list[str] = []
    #: The fleet rows this render shows, for the filter's own count of servers (X5, X9).
    _shown_fleet: list[tuple[str, dict, str | None, str]] = []
    _held_keys = set(_h.held(store)) if isinstance(store, dict) else set()
    #: Servers whose ONLY blocker is a browser sign-in — the one ask a machine cannot do for the
    #: operator, so the briefing strip names them (founder, 24 Aug: "the only time it should ask
    #: me is when a server needs authentication").
    #: ONE SOURCE OF TRUTH with the Getting-set-up stepper (`journey_steps`): both read
    #: `signin_asks`. The strip used to collect this inside the row loop, AFTER the search
    #: filter's `continue` — so a search narrowed the operator's to-do count, and the stepper
    #: (reading the full fleet) said "1 pending" while the strip said "nothing" (25 Aug, 09-03).
    _auth_asks: list[str] = signin_asks(d.get("entries") or {})
    #: THE STATE, not just the ask. `signin_asks` answers "is there a flow"; `signin_state`
    #: answers "what state is it in and what can the person do" — and two of the founder's three
    #: asks (figma, plugin_figma_figma) are states NOBODY on this machine can advance. Counting
    #: them as things that need you, and painting them amber, is what made the queue feel stuck:
    #: `/next` opened on Figma's wall on every load, forever (2026-09-08).
    _signin_by_name: dict[str, dict] = {}
    for _sn, _se in (d.get("entries") or {}).items():
        if isinstance(_se, dict):
            try:
                _signin_by_name[_sn] = signin_state(_se, _sn, store=store, action=dict(_ACTION),
                                                    calls=d.get("fleet_calls"))
            except Exception:                      # noqa: BLE001 — a state is never a blocker
                pass
    _auth_all: list[str] = list(_auth_asks)
    #: The one partition (X8): the strip, the cards and the `tier=signin*` filters read it.
    _signin_parts = signin_partition(d)
    _auth_blocked: list[str] = _signin_parts["walled"] + _signin_parts["aside"]
    _auth_asks = list(_signin_parts["yours"])
    #: name -> measured tool count, so the sign-in card can say whether the server has been
    #: measured at all (kite: 22 tools signed out) or genuinely stays unmeasured (notion: 401).
    _tools_by_name: dict[str, int] = {}
    _ghosts = 0                      # remembered in the trust store, configured nowhere now
    for name, entry, key, tier in classified:
        detail = (server_detail(store, key, _fleet_rows, names=record_names(d, name, key))
                  if key else None)
        local = "local" if entry.get("command") else "remote"
        # A server present in the trust store but in nobody's config right now. It is shown (its
        # absence from this page was the defect) but must not be presented as something an agent
        # can currently call. THE FACT IS STATED ONCE, by the group band these rows render under —
        # it used to be printed per row in TWO cells on top of the Blocked pill (founder, 24 Aug:
        # one screen carried the same sentence nine times), so the cells go back to being data.
        _baseline_only = bool(entry.get("_baseline_only"))
        if _baseline_only:
            local = "—"
        clients = ", ".join(entry.get("_clients") or []) or "—"
        # Agent names never break mid-word ("claude-\ndesktop" — founder's 24 Aug layout report):
        # each name is its own no-wrap span, so the cell wraps BETWEEN names only.
        _agents_cell = (", ".join(f'<i class="ag">{_esc(c)}</i>'
                                  for c in (entry.get("_clients") or [])) or "—")
        seen = detail["calls_seen"] if detail else 0
        tools = len(detail["current_tools"]) if detail else "—"
        _tools_by_name[name] = tools if isinstance(tools, int) else 0
        _ghosts += 1 if entry.get("_baseline_only") else 0
        # THREE DIFFERENT FACTS WERE BEING SHOWN AS ONE NUMBER. `current_tools` is the latest
        # sighting, `approved_tools` is what the operator agreed to, and the verify line counts
        # against whatever that run saw — so one screen could read "baseline 44", "45" and
        # "20 of 44" and look simply wrong. It was not wrong; it was unlabelled. And the gap
        # between approved and now is DRIFT, which is the single thing this product exists to
        # notice — hiding it inside a bare count is the worst place to lose it.
        tools_approved = len(detail["approved_tools"]) if detail else 0
        drift_note = ""
        _added, _removed = tool_delta(detail) if detail else ([], [])
        if detail and isinstance(tools, int) and tools_approved and (_added or _removed):
            # A NUMERIC COLUMN CARRIES NUMBERS; the annotation gets its own non-breaking line
            # under the number. The old inline parenthetical ("(92 approved, 3 added since)")
            # wrapped across four lines inside the narrow tools column (founder, 24 Aug); the
            # full sentence survives in the tooltip.
            # ADDS AND REMOVES, EACH UNDER ITS OWN WORD (tool_delta). This printed the net of the
            # two counts as one figure: 22 approved, all 22 gone and 8 new read "14 removed
            # since" beside /next's "8 added · 22 removed", and a server that lost eight tools
            # and gained eight showed no note at all (X10, 2026-11-27).
            _since = " and ".join(([f"{len(_added)} added"] if _added else [])
                                  + ([f"{len(_removed)} removed"] if _removed else []))
            _signed = " ".join(([f"+{len(_added)}"] if _added else [])
                               + ([f"−{len(_removed)}"] if _removed else []))
            # "approved" only for a baseline a person approved (X12), as the detail page says.
            _by_person = detail.get("by_person", True)
            drift_note = (f'<span class="dt" title="{tools_approved} '
                          f'{"approved" if _by_person else "in its baseline"}, {_since} since">'
                          f'{_signed} since {"approval" if _by_person else "its baseline"}</span>')
        # BY NAME, IN TODAY'S SURFACE (N1): `min(run's count, tools now)` read "8 of 8 watched"
        # for kite, whose only run checked 15 tools of an older surface and never signed in.
        _watch = tools_watched(d, name, detail["current_tools"] if detail else None)
        checked = _watch.n
        # Two row actions. `approve` is offered only when this server is actually waiting on a
        # decision — a button that is always present teaches the user to press it without reading.
        _acts = ""
        if token and entry.get("command"):
            _acts += ('<button class="act-sm" name="act" value="verify" title="Run this server '
                      'and watch what it contacts">verify</button>')
        if token and key and key in (d.get("pending") or []):
            _acts += ('<button class="act-sm warn" name="act" value="approve" title="Accept this '
                      'server\'s current surface as the trusted baseline">approve</button>')
        # Sign-in posts in its OWN form carrying the fleet NAME — run_login addresses by name,
        # while verify/approve share the store-key form below. Sharing one hidden key gave
        # figma's button the literal string "None" (its store key), a dead button that failed
        # with "no server named 'None'" when clicked.
        # THE ROW'S ACTION MATCHES THE ROW'S STATE. A vendor wall read "Blocked by vendor" and
        # still offered "sign in" beside it — the button opens Figma's page for a refusal the
        # row has just finished explaining. A row that names a state and offers its opposite is
        # the dead end in miniature (2026-09-08).
        _login_form = ""
        _st_act = (_signin_by_name.get(name) or {}).get("state")
        if token and _st_act == "set_aside":
            _login_form = (f'<form method="POST" action="/" class="rowact">'
                           f'<input type="hidden" name="token" value="{_esc(token)}">'
                           f'<input type="hidden" name="key" value="{_esc(name)}">'
                           f'<input type="hidden" name="tab" value="n0">'
                           f'<button class="act-sm" name="act" value="signin-restore" '
                           f'title="You recorded that this server is not available to you — put '
                           f'it back in the queue">put back</button></form>')
        elif token and _st_act != "blocked_vendor" and _login_button_applicable(entry, name):
            _login_form = (f'<form method="POST" action="/" class="rowact">'
                           f'<input type="hidden" name="token" value="{_esc(token)}">'
                           f'<input type="hidden" name="key" value="{_esc(name)}">'
                           f'<input type="hidden" name="tab" value="n0">'
                           f'<button class="act-sm" name="act" value="login" title="Complete '
                           f'this server\'s browser sign-in now — a browser window opens on '
                           f'this machine and the token stays local">sign in</button></form>')
        _forms = (f'<form method="POST" action="/" class="rowact">'
                  f'<input type="hidden" name="token" value="{_esc(token)}">'
                  f'<input type="hidden" name="key" value="{_esc(name if entry.get("command") else key)}">'
                  f'{_review_pin_field(store, key or name)}'
                  f'<input type="hidden" name="tab" value="n0">'
                  f'{_acts}</form>' if _acts else "") + _login_form
        # ONE grid item per cell, always. Two sibling <form>s here became two grid items, so the
        # row's 7-column grid pushed the sign-in button onto a phantom second line below the row
        # (kite, founder's 24 Aug layout report). The wrapper makes the cell a single flex item.
        act_cell = f'<span class="actwrap">{_forms}</span>' if _forms else ""
        if detail:
            # NB `tool_lines`, not `tl` — `tl` is render's finding-timeline parameter, and reusing
            # the name here silently clobbered it: the trail link rendered but never opened.
            tool_lines = "".join(
                f'<tr><td class="nm">{_esc(t)}</td><td class="dim">{n} call(s)</td></tr>'
                for t, n in detail["calls_by_tool"][:8]) or \
                '<tr><td colspan="2" class="dim">no calls recorded for this server</td></tr>'
            dvo_rows = declared_vs_observed(detail, (d.get("observed") or {}).get(name))
            _destr[name] = sum(1 for r in dvo_rows if r["declared"] == "destructive")
            if not entry.get("_baseline_only"):
                # A record for a server no longer configured anywhere is HISTORY: its tools are
                # not "currently exposed", and counting them (18 of "271", 2026-09-03) inflates
                # the fleet the coverage bar claims to describe.
                _cov[name] = _watch
                # ONE RECORD, ONE COUNT (N1): kite and kite#2 are one record, so the sums over
                # the fleet take each record's tools once.
                _cov_by_record.setdefault(key or name, _watch)
            # SAY A SERVER-LEVEL FACT ONCE, AT THE SERVER. When NOTHING on this server was
            # observed, every row used to repeat "not observed — absence is not a claim of safety".
            # On kite that is 22 identical sentences, which reads as filler and buries the fact
            # that actually matters: this server was never observed AT ALL, and (for a browser-auth
            # server) never can be here. The founder pointed at the wall of repeats twice.
            none_observed = bool(dvo_rows) and not any(r["observed"] for r in dvo_rows)
            unobservable = none_observed and _auth_shaped(entry)
            # WRAP SAW IT RUN. "OBSERVED via wrap … N calls seen" above "Nothing here was
            # observed, and cannot be" (X14, 2026-11-27): the verify sentence must not deny what
            # wrap recorded. The record is looked up by its STORE KEY first, so two records under
            # one config name (kite, kite#2) each read their own, never the other's.
            _wo_all = d.get("wrap_observed") or {}
            _wo_here = _wo_all.get(str(key or "")) if key else None
            _wo_here = _wo_here if isinstance(_wo_here, dict) else _wo_all.get(name)
            _wrap_calls = int((_wo_here or {}).get("calls_seen") or 0) \
                if isinstance(_wo_here, dict) else 0
            if none_observed and _wrap_calls:
                why = (f"No verify run recorded behaviour for these tools, so every row below is "
                       f"DECLARED only: the server's own word, unchecked. wrap saw "
                       f"{count_noun(_wrap_calls, 'call')} to it (above); wrap watches calls, it "
                       f"does not verify behaviour.")
            elif unobservable:
                why = ("Nothing here was observed, and cannot be: this server signs in through a "
                       "browser (mcp-remote) before it lists tools, and a verify run has no browser. "
                       "Every row below is DECLARED only — the server's own word, unchecked.")
            elif none_observed:
                why = ("Nothing here was observed — no behaviour was recorded for this server, so "
                       "every row below is DECLARED only: the server's own word, unchecked. "
                       "Absence of observation is not a claim of safety.")
            else:
                why = ""
            dvo_parts = []
            for r in dvo_rows:
                base = {"approved": "ok", "in baseline": "", "changed": "warn", "added": "warn",
                        "removed": "bad", "gone": "bad"}[r["baseline"]]
                if r["observed"]:
                    obs_cell = f'<span class="chip warn">{_esc(r["observed"])}</span>'
                elif r["baseline"] in ("gone", "removed"):
                    obs_cell = '<span class="dim">—</span>'
                elif none_observed:
                    obs_cell = '<span class="dim">—</span>'   # stated once above, not 22 times
                else:
                    # The absence-is-not-safety clause is stated ONCE per drawer (the `why` line
                    # and the table heading carry it) — not appended to every unobserved row.
                    obs_cell = '<span class="dim">not observed</span>'
                dvo_parts.append(
                    f'<tr><td class="nm">{_esc(r["tool"])}</td>'
                    f'<td><span class="chip {base}">{r["baseline"]}</span></td>'
                    f'<td class="dim">{_esc(r["declared"])}</td><td>{obs_cell}</td></tr>')
            dvo = "".join(dvo_parts) or \
                '<tr><td colspan="4" class="dim">no measured surface yet — run mcpgawk</td></tr>'
            if name == sel:
                backend = ((d.get("verified_runs") or {}).get(name) or {}).get("backend")
                never = len(detail["current_tools"]) - checked
                callout = (f'<div class="unobs">{never} tool(s) were never invoked — their rows '
                           'below are declared only.</div>'
                           if checked and never > 0 else
                           f'<div class="unobs">No tool it lists now was watched: '
                           f'{_esc(_watch.why)}.</div>' if _watch.why else '')
                _dw = [w for w in re.split(r"[^0-9A-Za-z]+", name) if w]
                _dmark = ((_dw[0][0] + (_dw[1][0] if len(_dw) > 1 else (_dw[0][1:2] or "")))
                          .upper() if _dw else "?")
                _cost = detail['cost_index']
                # WHAT WRAP WATCHED, stated as observation. The drawer is where a reader asks
                # "what do you actually know about this server?" — for a session-bound server that
                # is the only answer there will ever be, and it has to arrive WITH its limits, not
                # as a quieter kind of verified. `not_tested` is printed in full: those checks need
                # verify's sandbox, and absence of a signal from a check never run is not a clean
                # result.
                _ob = _wo_here                     # by store key first (X14)
                _ob_block = ""
                if isinstance(_ob, dict):
                    _ex = ", ".join(str(t) for t in (_ob.get("tools_exercised") or [])[:8]) or "none"
                    _wb = [str(t) for t in (_ob.get("would_block") or [])]
                    _wb_line = (f'<div class="unobs">{len(_wb)} call(s) your baseline WOULD have '
                                f'blocked were seen: {_esc(", ".join(_wb[:6]))}. wrap observes — '
                                'nothing was stopped.</div>') if _wb else ""
                    _ob_block = (
                        '<div class="ddh">observed by wrap · not verified</div>'
                        f'<div class="unobs">{_esc(_ob.get("summary") or "")}</div>'
                        '<div class="tscroll"><table class="mini"><tbody>'
                        f'<tr><td class="nm">tools declared</td><td>{int(_ob.get("tools_declared") or 0)}</td></tr>'
                        f'<tr><td class="nm">calls seen</td><td>{int(_ob.get("calls_seen") or 0)}</td></tr>'
                        f'<tr><td class="nm">tools exercised</td><td>{_esc(_ex)}</td></tr>'
                        f'<tr><td class="nm">NOT tested</td><td>'
                        f'{_esc(", ".join(str(x) for x in (_ob.get("not_tested") or [])))}</td></tr>'
                        '</tbody></table></div>' + _wb_line)
                drawer = f"""<aside class="side">
  <header class="mhead">
    <span class="mmark {_tag[tier]}">{_esc(_dmark)}</span>
    <div class="mtitle"><h3>{_esc(name)}</h3>
      <span class="id">store key {_esc(key if key else "mcp:" + name)}</span></div>
    <span class="chip {_tag[tier]}"><i></i>{_esc(_tlabel[tier])}</span>
    <a class="mclose" href="{_rowurl(None)}" aria-label="Close" title="Close">&times;</a>
  </header>
  {f'<div class="mactions">{act_cell}</div>' if act_cell else ''}
  <div class="mbody">
  <div class="statgrid">
    <div class="stat"><span class="sl">Transport</span><span class="sv">{_esc(detail['transport'] or local)}</span></div>
    <div class="stat"><span class="sl">Protocol</span><span class="sv">{_esc(detail['protocol'] or '—')}</span></div>
    <div class="stat"><span class="sl">Tools now</span><span class="sv">{len(detail['current_tools'])}</span></div>
    <div class="stat"><span class="sl">{_esc(_baseline_label(detail, entry))}</span><span class="sv">{len(detail['approved_tools'])}</span></div>
    <div class="stat"><span class="sl">Watched</span><span class="sv">{checked}</span></div>
    <div class="stat"><span class="sl">Isolation</span><span class="sv">{_esc(backend or 'none')}</span></div>
    <div class="stat"><span class="sl">Context cost</span><span class="sv">{_cost:,} tok</span></div>
    <div class="stat"><span class="sl">Snapshots</span><span class="sv">{detail['snapshots']}</span></div>
    <div class="stat"><span class="sl">Measured</span><span class="sv">{_esc(detail['measured_at'][:10] or '—')}</span></div>
    <div class="stat"><span class="sl">Also known as</span><span class="sv">{_esc(', '.join(a for a in detail['aliases'] if a != name) or '—')}</span></div>
  </div>
  {callout}
  {(f'<div class="unobs">{_esc(_hold_say(key))}.'
    + (f' ({_esc(_sentence_case(_hold.why_words(_holds_by_key.get(key), _cover)))}.)'
       if _hold.why_words(_holds_by_key.get(key), _cover) else '')
    + ('' if _cover == _hold.COVER_NONE else ' ' + _esc(_hold.STANDING_LINE))
    + '</div>') if key and key in (d.get("pending") or []) else ''}
  {_ob_block}
  <div class="ddh">what the guard has seen{_esc(_seen_source_words(detail))}</div>
  <div class="tscroll"><table class="mini"><tbody>{tool_lines}</tbody></table></div>
  <div class="ddh">declared vs observed · verdicts rest on observation, not names</div>
  {f'<div class="unobs">{_esc(why)}</div>' if why else ''}
  <div class="tscroll"><table class="mini"><thead><tr><th>tool</th><th>baseline</th><th>declared</th>
  <th>observed</th></tr></thead><tbody>{dvo}</tbody></table></div>
  </div>
</aside>"""
        elif name == sel:
            # Selected but never measured: the drawer states that instead of pretending detail.
            _dw = [w for w in re.split(r"[^0-9A-Za-z]+", name) if w]
            _dmark = ((_dw[0][0] + (_dw[1][0] if len(_dw) > 1 else (_dw[0][1:2] or "")))
                      .upper() if _dw else "?")
            drawer = f"""<aside class="side">
  <header class="mhead">
    <span class="mmark {_tag[tier]}">{_esc(_dmark)}</span>
    <div class="mtitle"><h3>{_esc(name)}</h3><span class="id">no record in the store yet</span></div>
    <span class="chip {_tag[tier]}"><i></i>{_esc(_tlabel[tier])}</span>
    <a class="mclose" href="{_rowurl(None)}" aria-label="Close" title="Close">&times;</a>
  </header>
  {f'<div class="mactions">{act_cell}</div>' if act_cell else ''}
  <div class="mbody">
  {_unmeasured_words(_signin_by_name.get(name) or {})}
  </div>
</aside>"""
        # SERVER-SIDE FILTERING. The CSP here is `default-src 'none'` — no script — so a filter is a
        # GET form and a re-render, not a client-side hide. Eleven rows fit on a screen; forty do
        # not, and "scroll and squint" is the friction this removes.
        # `signin` is not a tier — it cuts ACROSS them, which is the whole reason the ask was
        # wrong before: a server waiting on a person can sit in any tier. The briefing strip links
        # here, so the control lands on exactly the servers it just counted instead of on a tier
        # list that does not contain them.
        if tier_filter in SIGNIN_FILTERS:
            # The rows ONE sentence counted (signin_partition): "signin" is the servers a person
            # here can sign in to. It showed every server with a sign-in flow, so "1 sign-in(s)"
            # and "2 server(s) cannot be signed into" both landed on four rows (X8).
            if name not in _signin_parts[SIGNIN_FILTERS[tier_filter]]:
                continue
        elif tier_filter and tier != tier_filter and not (
                tier_filter == "changed" and tier == "blocked"):
            # Changed lists every changed server, the held ones too (X5).
            continue
        # Search the names each CLIENT uses too, not only the display name. One server can be
        # configured under a different name in every tool, so a reader typing the name their own
        # config shows them found NOTHING for a server sitting on the page under another name —
        # the same defect already fixed for `--only` and the terminal fleet view.
        aliases = " ".join((entry.get("_names") or {}).values()) + " " + \
                  " ".join(entry.get("_aliases") or [])
        if q and q.lower() not in f"{name} {key or ''} {clients} {aliases}".lower():
            continue
        words = [w for w in re.split(r"[^0-9A-Za-z]+", name) if w]
        mark = ((words[0][0] + (words[1][0] if len(words) > 1 else (words[0][1:2] or ""))).upper()
                if words else "?")
        _is_sel = sel_active and name == sel
        who = f"""<a class="who" href="{_rowurl(None if _is_sel else name)}">
    <span class="mark">{_esc(mark)}</span><span>
    <span class="nm">{_esc(name)}</span>
    <span class="id">{_esc(key if key else "mcp:" + name)}</span></span></a>"""
        # The state names the missing VERB where one is known: a server whose only blocker is
        # authentication says "Needs sign-in" instead of a generic "Unverified", so the row's
        # state and the row's action always agree (panel UX pass, founder-approved 24 Aug).
        _row_tag, _row_lbl = _tag[tier], _tlabel[tier]
        # THE ROW'S LABEL AND THE OPERATOR'S TO-DO LIST ARE TWO DIFFERENT QUESTIONS, and tying
        # them together is what made the headline lie. Relabelling only makes sense where the tier
        # would otherwise say "Unverified" — a server with findings must keep saying Findings. But
        # the ASK does not belong to a tier: a server waiting on a sign-in is waiting whatever
        # else is true of it. Gating the ask on `tier == "unverified"` meant kite (findings),
        # notion and Revolut X (baseline) all needed a person while the strip said "Needs you:
        # nothing" directly above the list that showed them. Measured on the founder's fleet
        # 2026-08-27. The ask is now collected for every server; only the label is conditional.
        _st_row = _signin_by_name.get(name) or {}
        _sig_used = bool(_st_row.get("chip")) and tier == "unverified"
        if _sig_used:
            # The chip is the STATE's word, so a vendor wall and a set-aside stop wearing the
            # operator's amber for a queue position they can never clear.
            _row_tag, _row_lbl = _st_row.get("tag") or "", _st_row["chip"]
        # A COMPLETED SIGN-IN IS A FACT, NOT AN ABSENCE. Revolut X signed in and every screen
        # looked identical, because the only effect of finishing was that the ASK disappeared
        # ([FOUNDER] 2026-09-08: "in none of the places it is showing as you are saying"). The
        # tier keeps its own answer — "At baseline" and "signed in" are different questions —
        # so the state rides alongside it instead of replacing it.
        _sig_chip = ""
        if _st_row.get("chip") and not _sig_used:
            _sig_chip = (f'<span class="chip {_st_row.get("tag") or ""}" title="sign-in state">'
                         f'<i></i>{_esc(_st_row["chip"])}</span>')
        state_tag = (f'<span><span class="chip {_row_tag}"><i></i>'
                     f'{_esc(_row_lbl)}</span>{_sig_chip}</span>')
        # ROWS KEEP ONE SHAPE. The old split view reshaped every row to three columns whenever a
        # server was selected — the whole table reflowed under the reader. Detail is a MODAL now
        # (round 2, founder-approved): the table never moves; the selected row just highlights.
        if True:
            # "45 / 20 watched" read as forty-five-of-twenty ([FOUNDER] 2026-08-15: "45 of 20
            # what is this ???"). The fraction goes smaller-first, labelled, in brackets.
            watched_s = (f'<span class="wt" title="{checked} of {tools} tools watched by a '
                         f'verify run">{checked}/{tools} watched</span>'
                         if checked and isinstance(tools, int) and checked < tools else '')
            if not _baseline_only:
                _shown_fleet.append((name, entry, key, tier))
            (hg_rows if (_baseline_only and key in _held_keys)
             else bo_rows if _baseline_only else srows).append(f"""<div class="row{' sel' if _is_sel else ''}">
  {who}
  <span><span class="chip mode">{local}</span></span>
  <span class="dim cl-agents">{_agents_cell}</span>
  <span class="n cl-num"><b>{tools}</b>{drift_note}{watched_s}</span>
  <span class="n cl-num"><b>{_num(seen)}</b></span>
  {state_tag}
  {act_cell or '<span></span>'}
</div>""")

    _shown = len(srows) + len(bo_rows) + len(hg_rows)   # the filter count counts ROWS, never a band
    # Leaving a filter keeps the person on this tab: the link dropped `tab=n0` and landed them on
    # Today (X9, 2026-11-27).
    _clearurl = "/?" + "&amp;".join(([f"t={_urlq(token)}"] if token else []) + ["tab=n0"])
    # WHAT THE ROWS ARE, WHERE A ROW IS NOT ONE SERVER (X5, X9). The chip that led here counts
    # servers; a server configured under two names is two rows, two records answering to one
    # name are one row, and a record in no config sits under its own band.
    _shown_servers = len(set().union(*tier_servers(_shown_fleet, d).values())) if _shown_fleet else 0
    _rows_note = ""
    if _shown_servers != len(srows):
        # The reason is the one for THIS direction: more servers than rows is two records
        # answering to one config name; fewer is one server configured under several names.
        _why_rows = ("two records can answer to one config name" if _shown_servers > len(srows)
                     else "a server configured under several names has a row for each")
        _rows_note += (f' · {_shown_servers} server{"s" if _shown_servers != 1 else ""} in '
                       f'{len(srows)} row{"s" if len(srows) != 1 else ""}: {_why_rows}')
    if bo_rows or hg_rows:
        _n_out = len(bo_rows) + len(hg_rows)
        _rows_note += (f' · and {_n_out} record{"s" if _n_out != 1 else ""} in no agent’s '
                       f'config, under {"their" if _n_out != 1 else "its"} own heading')
    if tier_filter == "findings":
        # The chip counts servers whose WORST state is a finding. One that is also held, changed
        # or appeared is under that tier, and is said here: `tier=findings` read 0 beside a
        # Findings tab listing 29 (X9).
        _f_names = {str(f.get("server") or "") for f in (d.get("findings") or [])
                    if isinstance(f, dict) and not f.get("first_party") and not muted_by_you(f)}
        _f_else: dict[str, int] = {}
        for _fn_, _fe_, _fk_, _ft_ in _fleet:
            if _fn_ in _f_names and _ft_ != "findings":
                # A held server is under Changed, the chip that counts it (X5).
                _fl_ = _tlabel[shown_tier(_ft_)]
                _f_else[_fl_] = _f_else.get(_fl_, 0) + 1
        if _f_else:
            _fe_n = sum(_f_else.values())
            _rows_note += (f' · {_fe_n} more server{"s" if _fe_n != 1 else ""} with findings '
                           f'{"are" if _fe_n != 1 else "is"} under '
                           + ", ".join(_l for _t, _l, _w in TIERS if _l in _f_else))
    _band = (f'<div class="grpband">Approved but in no agent’s config ({len(bo_rows)}) '
             f'— nothing can call these right now</div>' if bo_rows else '')
    _hg_band = (f'<div class="grpband">Appeared, then removed from every config — never approved '
                f'({len(hg_rows)})</div>' if hg_rows else '')
    _rows_html = ("".join(srows) + _hg_band + "".join(hg_rows) + _band
                  + "".join(bo_rows)) or (
        '<div class="note" style="margin-top:13px">Nothing matches. '
        f'<a href="{_clearurl}">Clear the filter.</a></div>')
    servers_table = (
        '<div class="thead"><span>server</span><span>transport</span>'
        '<span class="cl-agents">agents</span><span class="n cl-num">tools</span>'
        '<span class="n cl-num">calls</span><span>state</span>'
        # The column head appears only when the controls do (token present): a header naming
        # actions over a tokenless read-only view would promise controls the page refuses.
        + ('<span>actions</span>' if token else '<span></span>') + '</div>'
        + _rows_html)
    if sel_active:
        # ROUND 2 (founder-approved 24 Aug): detail is a centred modal over the dimmed, unmoved
        # table — not a side drawer that reflowed everything. The scrim is a LINK (no script
        # needed to close); Esc closes via panel.js; small screens get a bottom sheet (CSS).
        servers_table += (
            f'<a class="scrim" href="{_rowurl(None)}" aria-label="Close server detail"></a>'
            f'<div class="modal" role="dialog" aria-modal="true">{drawer}</div>')

    # --- Coverage: the mockup's Spend-by-Team bars, measuring watched tools instead of money ----
    # One bar per MEASURED server; the number that matters is the gap. Servers never measured are
    # counted in words, not silently absent — absence from this list must not read as coverage.
    _watched_sum = sum(w.n for w in _cov_by_record.values())
    _tools_sum = sum(w.of for w in _cov_by_record.values())
    _unmeasured = len(classified) - _ghosts - len(_cov)   # ghosts are not 'never measured'
    cov_bars = "".join(
        f'<div class="cbar"><span class="lb">{_esc(n)}</span>'
        f'<div class="track"><div class="fill" style="width:{(c / t * 100) if t else 0:.0f}%">'
        f'</div></div><span class="vl">{_esc(_watched_words(w))}</span></div>'
        for n, w in sorted(_cov.items(), key=lambda kv: (kv[1].n - kv[1].of, kv[0]))
        for c, t in [(w.n, w.of)]) or \
        ('<div class="unobs">No server has been measured yet — nothing to draw a bar from. '
         'An empty chart here is not coverage.</div>')
    cov_count = (f'<b>{_watched_sum}</b> of {_tools_sum} tools <i>currently exposed</i> watched'
                 + (f' · {_unmeasured} server(s) never measured' if _unmeasured else ''))

    # --- THE BRIEFING STRIP (founder, 24 Aug): the first line of the Servers card answers
    # "where does my fleet sit on the radar, and what actually needs ME" — and the only things
    # that ever need the operator are a browser sign-in and a trust decision. Verification is
    # the machine's job; the chips are the radar, worst tier first, each a filter link.
    def _tierurl(t: str) -> str:
        return ("/?" + "&".join(([f"t={_urlq(token)}"] if token else [])
                                + [f"tier={_urlq(t)}", "tab=n0"]))
    _radar = "".join(
        f'<a class="chip {_tag[t]} bchip" href="{_tierurl(t)}"><i></i>{counts[t]} {_esc(lbl)}</a>'
        for t, lbl, _why in _shown_tiers(TIERS) if counts[t])
    if _radar:
        # The chips count SERVERS, and say so where they stand beside counts of calls (W9).
        _radar = '<small class="dim blead">Servers by state:</small> ' + _radar
    # THE CHANGE WINDOW ("Changes (7d)"): how many servers first moved off their approved pin
    # this week — the fleet's change rate, from sightings already in the store. Distinct from
    # the Changed tier, which is what is STILL pending; a server changed and approved on
    # Tuesday counts here and not there.
    from .history import changed_within as _changed_within
    _moved_7d = _changed_within(store, days=7) if isinstance(store, dict) else []
    if _moved_7d:
        # "first seen changed in 7d" collided with "first seen", the product's own term for a
        # sighting baseline (2026-10-09). Say what it counts and how it differs from Changed.
        # NOT A LINK: no filter shows this set. It linked to `tier=changed`, whose rows are what
        # is still waiting, so a chip saying 5 landed on a different number of rows (X9).
        _radar += (f'<span class="chip warn bchip" title="'
                   f'moved off their approved pin in the last 7 days, pending or since approved '
                   f'(the tier chips count only what is still pending): '
                   f'{_esc(", ".join(_h.display_name(store, k) for k, _ in _moved_7d[:8]))}">'
                   f'<i></i>{len(_moved_7d)} changed this week</span>')
    _asks = []
    if _auth_asks:
        _who = ", ".join(_esc(n) for n in _auth_asks[:2]) + \
               (f" +{len(_auth_asks) - 2} more" if len(_auth_asks) > 2 else "")
        _asks.append(f'<a class="bask" href="{_tierurl("signin")}">'
                     f'{len(_auth_asks)} sign-in{"s" if len(_auth_asks) != 1 else ""} — {_who}</a>')
    if pending:
        _asks.append(f'<label class="bask" for="n3">{len(pending)} approval(s) waiting</label>')
    # ONE FLEET, ONE NUMBER. This screen and /next are rendered from the same collect(), and
    # render_next's docstring says it "can never disagree with it about what is outstanding" —
    # but only /next ever called next_queue, so the dashboard counted sign-ins and approvals
    # alone. Measured 2026-09-18 on a real fleet: /next said "13 need you" while this screen
    # said "All quiet." over its own red row reading "1 finding to review". The queue is the
    # single source; terminals are excluded here exactly as /next excludes them.
    _queue_all = next_queue(d)
    _queue_live = [it for it in _queue_all if not it.get("terminal")]
    # The items the queue holds but nobody here can finish (a vendor's wall, a server set
    # aside): said beside the count, as /next says it, so "11 things need you" is not read
    # over cards that say "not yours to finish" (2026-10-09).
    _queue_term = len(_queue_all) - len(_queue_live)
    # W31 (Windows laptop, 2026-11-21): the counts were right and still read as a contradiction —
    # "2 things need you · 2 cannot be finished from here" over "the 2 still open are work you can
    # do yourself". Four items: a LOW finding and monitoring off (live), two observed claude.ai
    # connectors (terminal). Wherever both sets are non-empty the terminals are "another N", so
    # nobody reads them as the same N, and the body names them too.
    _term_words = terminal_words(_queue_all, len(_queue_live))
    # THE REST IS WHAT THE STRIP HAS NOT NAMED: the live items that are neither a sign-in nor an
    # approval. It subtracted 1 when anything was pending, not the number pending, so seven
    # approvals left "14 more to review" where eight were left (X7, 2026-11-27).
    _queue_rest = sum(1 for it in _queue_live if it.get("kind") not in ("signin", "decision"))
    if _queue_rest > 0:
        # "MORE" ONLY WHEN THERE IS SOMETHING TO BE MORE THAN. On a fleet with no sign-in and no
        # pending approval this chip is the ONLY thing in the line, and it read "Needs you: 5 more
        # to review" — more than what? Seen on the Servers tab in the walk before 0.1.51.
        _more = "more " if _asks else ""
        _asks.append(f'<a class="bask" href="/next?t={_esc(token)}">{_queue_rest} {_more}to '
                     f'review — one at a time</a>')
    _needs = (' · '.join(_asks) if _asks
              else 'nothing — the queue is empty')
    _ghost_note = (f' · {_ghosts} remembered, configured nowhere now' if _ghosts else '')
    brief = (f'<div class="brief"><span class="bcount"><b>{len(classified) - _ghosts}</b> servers'
             f'{_ghost_note} · '
             f'{_watched_sum} of {_tools_sum} exposed tools watched</span>'
             f'<span class="bradar">{_radar}</span>'
             f'<span class="bneeds"><b>Needs you:</b> {_needs}</span></div>')

    # ---- THE TODAY VIEW (slice 1 of the reimagined shell, founder-approved 25 Aug) -------------
    # One verdict sentence · the only asks a machine cannot do · the fleet worst-first with quiet
    # groups folded to one line. Depth lives one click away under Detail; nothing was deleted.
    _f_by_srv: dict[str, int] = {}
    for _f in (d.get("findings") or []):
        if not _f.get("first_party") and not muted_by_you(_f):
            _s = str(_f.get("server") or "")
            _f_by_srv[_s] = _f_by_srv.get(_s, 0) + 1
    _asks_n = len(_queue_live)        # the SAME queue /next counts; terminals already excluded
    # ONE NUMBER, BUT THE COLOUR IS STILL EARNED. Making the count the whole queue also made the
    # Today pill red for every item in it. A fresh install holds three: an unmeasured server, an
    # unhooked agent, and — because unpinned `npx` is the ecosystem's README default — one LOW
    # config finding. So `mcpgawk panel` booted red about normality, which is exactly the defect
    # the Findings badge was fixed for on 2026-08-23 (founder call: low findings inform, they do
    # not alarm) rebuilt one pill along. The count stays whole; the ink is reserved.
    _asks_alarm = queue_alarms(_queue_live)
    _t_head = (f"{_asks_n} thing{'s' if _asks_n != 1 else ''} need"
               f"{'' if _asks_n != 1 else 's'} you." if _asks_n
               # Never calm while a server nobody approved is in an agent config — even one whose
               # identity already had a baseline, which no queue kind counts.
               else (f"{len(d.get('appeared') or {})} server(s) appeared — named, not trusted."
                     if d.get("appeared") else "All quiet."))
    _cards = []
    _calm_cards: list[str] = []      # real, visible, and NOT the to-do list: rendered after it
    for _n in _auth_asks[:3]:
        _act = (f'<form method="POST" action="/" class="rowact">'
                f'<input type="hidden" name="token" value="{_esc(token)}">'
                f'<input type="hidden" name="key" value="{_esc(_n)}">'
                f'<input type="hidden" name="tab" value="n9">'
                f'<button class="act-btn" name="act" value="login">Sign in now</button></form>'
                if token else '<span class="dim">open the tokened URL from your terminal to act</span>')
        _nt = _tools_by_name.get(_n, 0)
        # "Its tools stay unmeasured" was printed for kite and Revolut X, both measured (22 and
        # 21 tools) minutes earlier by a scan. Say what is true for THIS server.
        _until = (f"Measured signed out: {_nt} tool{'s' if _nt != 1 else ''}. Sign in to "
                  f"measure what it shows to a signed-in session." if _nt
                  else "Until then its tools stay unmeasured.")
        _cards.append(f'<div class="ask"><span class="ak">sign in — only you can</span>'
                      f'<h5>{_esc(_n)} is waiting on a browser sign-in</h5>'
                      f'<p>{_esc(_until)}</p>{_act}</div>')
    if len(_auth_asks) > 3:
        # Names and a link, not a sentence to nowhere — "this on the panel has no action possible
        # and is not clickable" (founder, 2026-09-07). The tier filter shows exactly these rows.
        _rest = [str(a) for a in _auth_asks[3:]]
        _cards.append(f'<div class="ask calm">+{len(_rest)} more sign-in(s): '
                      f'{_esc(", ".join(_rest))} — <a href="{_tierurl("signin")}">show them in the '
                      f'fleet</a></div>')
    # ONE calm line PER REASON, never a card that asks. These are real and stay visible — absence
    # is not safety — but they are not the operator's to-do list and never were. Split by state:
    # a single line said "their vendor does not let mcpgawk sign in yet" about a server the PERSON
    # had set aside, which is false about the vendor and would be the first thing the founder read
    # after pressing the button built for them.
    _walled = list(_signin_parts["walled"])
    _aside = list(_signin_parts["aside"])
    if _walled:
        _vendors = sorted({(_signin_by_name.get(n) or {}).get("vendor") or "their vendor"
                           for n in _walled})
        _bw = ", ".join(_vendors)
        _calm_cards.append(f'<div class="ask calm">{len(_walled)} '
                      f'server{"s" if len(_walled) != 1 else ""} cannot be signed into '
                      f'from here — {_esc(", ".join(_walled))}: {_esc(_bw)} '
                      f'{"do" if len(_vendors) > 1 else "does"} not let mcpgawk sign in yet. '
                      f'Not yours to finish — <a href="{_tierurl("signin_walled")}">show '
                      f'{"them" if len(_walled) > 1 else "it"} in the fleet</a></div>')
    if _aside:
        _calm_cards.append(f'<div class="ask calm"><span>{len(_aside)} '
                      f'server{"s" if len(_aside) != 1 else ""} set aside by you — '
                      f'{_esc(", ".join(_aside))}: you recorded that {"they are" if len(_aside) > 1 else "it is"} '
                      f'not available to you, so mcpgawk stops asking. Still listed, and you can '
                      f'put {"them" if len(_aside) > 1 else "it"} back — '
                      f'<a href="{_tierurl("signin_aside")}">show {"them" if len(_aside) > 1 else "it"} in '
                      f'the fleet</a></span></div>')
    _appeared_d = d.get("appeared") or {}
    if _appeared_d:
        _app_names = sorted(_appeared_d)
        _cards.append(f'<div class="ask"><span class="ak">trust decision — only you should</span>'
                      f'<h5>{len(_app_names)} server{"s" if len(_app_names) != 1 else ""} '
                      f'appeared since your fleet approval</h5>'
                      f'<p>{_esc(", ".join(_app_names))} — named, not trusted. Nothing you approved '
                      f'checks {"their" if len(_app_names) != 1 else "its"} calls. Review, then '
                      f'<code>mcpgawk approve &lt;name&gt;</code>.</p></div>')
    if pending:
        _cards.append(f'<div class="ask"><span class="ak">trust decision — only you should</span>'
                      f'<h5>{len(pending)} server{"s" if len(pending) != 1 else ""} changed '
                      + (f'after you approved {"them" if len(pending) != 1 else "it"}'
                         if _h.vouched(_origin_of(pending)) else
                         _h.since_words(_origin_of(pending))) + '</h5>'
                      + f'<p>{_esc(_hold_counts(d)[:1].upper() + _hold_counts(d)[1:])}.'
                      + (' Run <code>mcpgawk</code> to add it.</p>' if _cover == _hold.COVER_NONE
                         else f' {_esc(_hold.STANDING_LINE)}</p>')
                      + 
                      '<label class="act-btn albl" for="n3">Review &amp; decide</label></div>')
    # THE SAME CONTRADICTION, ONE ELEMENT DOWN. These cards are built from sign-ins and pending
    # approvals alone, so their empty state used to say "Nothing needs you — sign-ins and trust
    # decisions are the only things that ever will" — the claim 05f6935 removed from the line
    # above it, still being made here. Found in the browser walk on a fleet of two unmeasured
    # servers: "3 things need you." with "Nothing needs you" directly underneath. An empty CARD
    # deck is not an empty QUEUE, and only the queue may say nothing needs you.
    _cards += _calm_cards            # the uncounted, under the counted
    if _cards:
        _asks_html = "".join(_cards)
    elif _queue_live:
        _asks_html = ('<div class="ask calm"><span>Nothing here needs a sign-in or a trust '
                      f'decision — the {len(_queue_live)} still open '
                      f'{"are" if len(_queue_live) != 1 else "is"} work you can do yourself'
                      + (f'; {_term_words}, and {"stay" if _queue_term != 1 else "stays"} at the end of '
                         'the queue. ' if _term_words
                         else '. ') +
                      f'<a href="/next?t={_esc(token)}">Take them one at a time</a>.'
                      '</span></div>')
    else:
        _asks_html = '<div class="ask calm">Nothing needs you — the queue is empty.</div>'
    _PROBLEM = {"blocked", "appeared", "findings", "changed"}
    _app_why = (f"appeared after your fleet approval on {d.get('appeared_since') or 'an earlier date'}"
                f" — named, not trusted")
    _trows = []
    #: The rows given a line of their own above the folded groups: a group line counts only the
    #: rows left, so a server is on Today once (X5: an unverified server with a blocked call had
    #: its own row and was counted again in "unverified (N)").
    _named_rows: set[tuple[str, str | None]] = set()
    for _n2, _e2, _k2, _t2 in classified:
        _is_auth = _n2 in _auth_all
        _st2 = _signin_by_name.get(_n2) or {}
        # A BLOCKED CALL IN THE LOG keeps the server on this list, whatever its tier: the tier
        # no longer says it (X5), and "the guard stopped something" is worth a row.
        _blk2 = had_blocked_call(_n2, d)
        if _t2 not in _PROBLEM and not _is_auth and not _blk2:
            continue
        if ((_blk2 and _t2 not in ("appeared", "findings")) and _e2.get("_baseline_only")
                and _k2 not in _held_keys):
            continue                                   # folded to one group line below
        # THE PROBLEM KEEPS ITS NAME. A sign-in is an ask, not a state: kite (findings) and
        # Revolut X (measured, at baseline) both rendered as "waiting on your browser sign-in"
        # here, hiding the finding and contradicting the Servers table one click away.
        if _t2 in ("changed", "blocked"):
            # Held is a changed server too: one sentence, with the hold source's own words.
            # After a blocked call the row keeps the order it always had ("a call was blocked ·
            # also changed …"): the drift is as pending either way (2026-10-05).
            _why2 = (f"a call was {BLOCKED} · also changed {_since_approval(_k2)} — {_hold_row(_k2)}"
                     if _blk2 else f"changed {_since_approval(_k2)} — {_hold_row(_k2)}")
            # A changed server with findings says BOTH: the reorder that made the counts agree
            # must not hide the conviction ("a server we convicted is not at its baseline").
            _nf2 = _f_by_srv.get(_n2, 0)
            if _nf2:
                _why2 += f" · {_nf2} finding{'s' if _nf2 != 1 else ''} to review"
        elif _t2 == "findings":
            _nf = _f_by_srv.get(_n2, 0)
            _why2 = (f"{_nf} finding{'s' if _nf != 1 else ''} to review" if _nf
                     else "has findings on record")
            if _blk2:
                _why2 = f"a call was {BLOCKED} · {_why2}"
        elif _t2 == "appeared":
            _why2 = (f"{_HELD_GONE} — its sighting is kept" if _e2.get("_baseline_only")
                     else _app_why)
            if _blk2:
                # A strict-mode block of an appeared server is BOTH; the reason it was blocked
                # is that nobody approved it, so the row must not shrink to a bare "blocked".
                _why2 += f" · a call was {BLOCKED}"
            # APPEARED OUTRANKS CHANGED (the pinned order), but the drift is still pending: the
            # tile, the ask card and the strip all count it. A row saying only "appeared" left
            # Today counting one changed server and naming none (2026-10-05).
            if _k2 and _k2 in (pending or []):
                _why2 += f" · also changed {_since_approval(_k2)} — {_hold_row(_k2)}"
            _nf2 = _f_by_srv.get(_n2, 0)
            if _nf2:
                _why2 += f" · {_nf2} finding{'s' if _nf2 != 1 else ''} to review"
        elif _blk2 and not _is_auth:
            # No tier of its own (X5): the row said "a call was denied" beside a chip saying
            # Blocked until 2026-11-27; one outcome, one word (FOUNDER, W8). The chip beside it
            # is the server's own state.
            _why2 = f"a call was {BLOCKED}"
        else:
            _why2 = _st2.get("row") or "waiting on your browser sign-in"
            if _st2.get("state") == "blocked_vendor" and _st2.get("vendor"):
                _why2 = f"{_st2['vendor']} does not let mcpgawk sign in — {_why2}"
        if _is_auth and _t2 in _PROBLEM:
            _why2 += f" · also {_st2.get('row') or 'waiting on your sign-in'}"
        elif _is_auth and _blk2:
            _why2 += f" · a call was {BLOCKED}"
        _w2 = [w for w in re.split(r"[^0-9A-Za-z]+", _n2) if w]
        _mk2 = ((_w2[0][0] + (_w2[1][0] if len(_w2) > 1 else (_w2[0][1:2] or ""))).upper()
                if _w2 else "?")
        _lbl2, _tg2 = ((_tlabel[_t2], _tag[_t2]) if _t2 in _PROBLEM or not _is_auth
                       else (_st2.get("chip") or "Needs sign-in", _st2.get("tag") or ""))
        _named_rows.add((_n2, _k2))
        _trows.append(
            f'<tr><td class="tmk"><span class="mmark {_tg2}" style="width:26px;height:26px;'
            f'font-size:11px;border-radius:7px">{_esc(_mk2)}</span></td>'
            f'<td><span class="nm">{_esc(_n2)}</span> '
            f'<span class="id">{_esc(_k2 if _k2 else "mcp:" + _n2)}</span></td>'
            f'<td class="dim">{_esc(_why2)}</td>'
            f'<td><span class="chip {_tg2}"><i></i>{_esc(_lbl2)}</span></td>'
            f'<td class="tact"><a href="{_rowurl(_n2).replace("tab=n0", "tab=n0")}">open</a></td></tr>')
    # Every remembered-only record, whatever tier it would sort into — four of them read as
    # "unverified (4)" on Today while the headline called them "remembered, configured nowhere".
    _bo_n = sum(1 for _n2, _e2, _k2, _t2 in classified
                if _e2.get("_baseline_only") and _k2 not in _held_keys
                and (_n2, _k2) not in _named_rows)
    # Subtract EVERY server that already has its own row above, not just the sign-in ones: the
    # vendor-blocked and set-aside rows were also inside "unverified (N)", so the list said 5
    # where the chip said 6 and the page summed to 21 rows for 17 servers (2026-10-09), and a
    # server with a blocked call was counted twice the same way (X5). One server, one row or
    # one group.
    def _left(tier: str) -> int:
        return sum(1 for _n3, _e3, _k3, _t3 in classified
                   if _t3 == tier and not _e3.get("_baseline_only")
                   and (_n3, _k3) not in _named_rows)
    _quiet_unv = _left("unverified")
    _quiet_obs = _left("observed")
    _quiet_ok = _left("baseline")
    _grp_lines = ""
    if _bo_n:
        _bo_url = "/?" + "&".join(([f"t={_urlq(token)}"] if token else []) + ["tab=n0"])
        _grp_lines += (f'<tr class="tgrp"><td colspan="5">approved but in no agent’s config '
                       f'({_bo_n}) — nothing can call these '
                       f'<a href="{_bo_url}">show</a></td></tr>')
    if _quiet_unv > 0:
        _grp_lines += (f'<tr class="tgrp"><td colspan="5">unverified ({_quiet_unv}) '
                       f'<a href="{_tierurl("unverified")}">show</a></td></tr>')
    if _quiet_obs:
        # The tier had a chip and no line: two observed servers vanished from the list.
        _grp_lines += (f'<tr class="tgrp"><td colspan="5">observed in your client\'s traffic, not '
                       f'verified ({_quiet_obs}) <a href="{_tierurl("observed")}">show</a></td></tr>')
    if _quiet_ok:
        _grp_lines += (f'<tr class="tgrp"><td colspan="5">verified, quiet '
                       f'({_quiet_ok}) <a href="{_tierurl("baseline")}">show</a></td></tr>')
    # The calls-per-day series, shared by Today and Activity (FOUNDER 2026-09-28: the chart matters most).
    try:
        from . import spool as _spool_mod
        _calls_series = _spool_mod.calls_by_day(14)
    except Exception:                              # noqa: BLE001 — a view must not crash on its data
        _calls_series = []
    # The not-checked rows of that window: Today's tile and Activity's headline break the chart's
    # number down by the cause recorded on each (not_checked.py).
    _nc_rows = _not_checked_rows(_calls_series[0]["day"]) if _calls_series else []
    # ONE answer (liveness.monitor_word), always said. This was `running OR servers`: a stopped
    # monitor's old snapshot rows read "monitor live" beside /next's "monitor not running" (W3).
    from .liveness import monitor_word as _monitor_word
    _mon_word = _monitor_word(d.get("monitor") or {}).short
    today_pane = f"""<section class="pane" id="p9">
    <div class="card">
      <div class="chead"><h1>Today</h1><div class="tools">
        {_action_buttons(token, action, tab="n9")}</div></div>
      <div class="mbody" style="padding:16px 18px 20px">
        <div class="tverdict"><span class="th1">{_esc(_t_head)}</span>
          <span class="tsub">{len(classified) - _ghosts} servers{_ghost_note} · {_watched_sum} of {_tools_sum} exposed
          tools watched · {_esc(_mon_word)}{f' · {_term_words}' if _term_words else ''}</span>
          <span class="bradar">{_radar}</span></div>
        {_today_tiles(_calls_series, d.get("unscannable"), len(pending or []),
                      _h.since_words(_origin_of(list(pending or [])), plural=True),
                      rows=_nc_rows)}
        <div class="asks">{_asks_html}</div>
        {_calls_chart(_calls_series)}
        <div class="fhead2">Fleet · worst first</div>
        <table class="ttable">{"".join(_trows) or
          '<tr><td class="dim" style="padding:10px 4px">No server needs attention right now.</td></tr>'}
        {_grp_lines}</table>
      </div>
    </div>
  </section>"""

    # --- runtime: agents, then the call log with one Group by ----------------------------------
    _tiers = "".join(
        f'<option value="{k}"{" selected" if tier_filter == k else ""}>{_esc(lbl)}</option>'
        for k, lbl, _ in _tiers_here)
    filterbar = (
        '<form method="GET" action="/" class="filters">'
        + '<input type="hidden" name="tab" value="n0">'
        + (f'<input type="hidden" name="t" value="{_esc(token)}">' if token else "")
        + f'<input class="fq" type="search" name="q" aria-label="filter servers" value="{_esc(q)}" '
          'placeholder="search server, key or agent">'
        + f'<select name="tier"><option value="">every tier</option>{_tiers}</select>'
        + '<button class="filter-btn" type="submit">filter</button>'
        + (f'<a class="clearf" href="{_clearurl}">clear</a>' if (q or tier_filter) else "")
        # `len(classified)`, NOT `len(entries)`. `entries` is discovery only, while the rows now
        # fall back to the approved baseline (queue #12) — so a machine whose configs had gone
        # rendered "2 of 0 server(s)": a denominator smaller than its own numerator. The counter
        # has to describe the same universe the rows come from, or the fix for #12 just moves the
        # wrong number somewhere else.
        # THE FLEET'S ROWS, the universe the chips count: the records in no config are said
        # apart. "11 of 23" stood under a chip reading "8 Unverified" (X9, 2026-11-27).
        + f'<span class="count rowcount">{len(srows)} of {len(_fleet)} '
        + f'row{"s" if len(_fleet) != 1 else ""}'
        + (' matching this filter' if (q or tier_filter) else "") + _rows_note + '</span>'
        + '</form>')

    def _timeline_row(f: dict) -> str:
        """The expanded evidence trail for ONE finding: every reproduction attempt the engine
        made, in order, with what came back and where it went.

        This is the answer to "the page shows a verdict, not the reasoning". The engine records
        an observation per attempt — including attempts that found nothing — and the summary line
        ("localhost · 3/3") is a compression of exactly this. An attempt that FAILED is shown as
        an infra failure, never folded into the successes: 2 of 3 attempts succeeding is a weaker
        claim than 3 of 3 and the page has to say so.
        """
        tlm = finding_timeline(str(f.get("server") or ""), str(f.get("tool") or ""),
                               str(f.get("code") or ""))
        if not tlm["found"]:
            return (f'<tr class="tlrow"><td colspan="6"><div class="tlbox dim">'
                    f'{_esc(tlm["why"])}</div></td></tr>')
        rows = []
        blocked_any = False
        for a in tlm["attempts"]:
            okflag = bool(a.get("ok"))
            for h in (a.get("egress") or []):
                if not h.get("allowed"):
                    blocked_any = True
            hosts = ", ".join(
                f'{h.get("method") or ""} {h.get("host") or h.get("hostname") or "?"}'.strip()
                # An undeclared host is not merely noted — the sandbox gateway REFUSES it (403
                # "blocked by sandbox no-egress"). Saying only "(not declared)" while the next
                # column shows the tool's 403 invites the reading that the DESTINATION refused
                # it. The founder read it exactly that way on the live page.
                + ("" if h.get("allowed") else " (not declared — blocked here)")
                for h in (a.get("egress") or [])) or "no network call observed"
            body = (a.get("resultTextExcerpt") or "").strip()
            # The engine truncates at 2000 chars ON PURPOSE (a spot-check trail, never a mirror of
            # the server's data). Say so where it happens rather than implying this is everything.
            trunc = " …(excerpt — the engine keeps the first 2000 chars only)" if len(body) >= 2000 else ""
            # The 403 in this cell is usually OURS — the tool relaying the sandbox's refusal.
            # The note below the table said so and the founder still read the rows as "all the
            # findings are 403 errors" (2026-08-15): the label has to sit ON the row.
            ours = ('<span class="chip warn">our sandbox\'s block</span> '
                    if "403" in body and "blocked by sandbox" in body else "")
            rows.append(
                f'<tr><td class="dim">#{_esc(a.get("attempt"))}</td>'
                f'<td><span class="chip {"ok" if okflag else "warn"}">'
                f'{"observed" if okflag else "could not run"}</span></td>'
                f'<td class="dim">{_esc(hosts)}</td>'
                f'<td class="dim mono">{ours}{_esc((body or a.get("infraDetail") or "—")[:400])}'
                f'{_esc(trunc)}</td></tr>')
        ran = sum(1 for a in tlm["attempts"] if a.get("ok"))
        head = (f'{len(tlm["attempts"])} attempt(s) recorded · {ran} produced an observation · '
                f'run {tlm["run"]}')
        # WHOSE ERROR IS IT. The sandbox refuses undeclared egress with a 403, and the tool
        # reports that refusal as its own failure — so the rightmost column can show an error
        # that came from US. Unlabelled, that reads as "the destination rejected it" or worse,
        # "the check is broken", which is the opposite of what happened: the call was attempted
        # and we stopped it. Stated whenever any host was blocked.
        blocked_note = (
            '<div class="tlnote">The undeclared call above was BLOCKED by mcpgawk\'s sandbox '
            '(HTTP 403 “blocked by sandbox no-egress”). An error in the last column is usually '
            'the tool reporting OUR block, not a reply from the destination — the finding is '
            'that the call was attempted at all.</div>') if blocked_any else ""
        return (f'<tr class="tlrow"><td colspan="6"><div class="tlbox">'
                f'<div class="tlhead">{_esc(head)}</div>'
                f'<table class="tlt"><thead><tr><th>attempt</th><th>outcome</th>'
                f'<th>where it went</th><th>what came back</th></tr></thead>'
                f'<tbody>{"".join(rows)}</tbody></table>'
                f'{blocked_note}'
                f'<div class="dim tlfoot">Raw record: '
                f'{_esc(str(verify_runs_dir() / tlm["run"] / "audit.jsonl"))}</div>'
                f'</div></td></tr>')

    _f_all = d.get("findings") or []
    _f_real = [f for f in _f_all if not f.get("first_party") and not muted_by_you(f)]
    # THIS machine's number, never another fleet's: the note read "42 of 42 findings on a real
    # fleet were that" on every fleet's page (W21, 2026-11-27).
    _fp_n = sum(1 for f in _f_all if f.get("first_party"))
    _fp_note = (f". Here, {_fp_n} of {count_noun(len(_f_all), 'finding')} "
                f"{'is' if _fp_n == 1 else 'are'} that" if _f_all else "")
    fcount = (f"{len(_f_real)} needing a decision · {len(_f_all) - len(_f_real)} folded"
              if _f_all else "nothing recorded yet")
    _sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}

    def _tl_key(f: dict) -> str:
        return f'{f.get("server") or ""}\x1f{f.get("tool") or ""}\x1f{f.get("code") or ""}'

    def _tl_link(f: dict) -> str:
        """A GET link and a re-render — the CSP forbids script, same as the server drawer."""
        key = _tl_key(f)
        parts = ([f"t={_urlq(token)}"] if token else []) \
            + ([f"q={_urlq(q)}"] if q else []) \
            + ([f"tier={_urlq(tier_filter)}"] if tier_filter else []) \
            + ([f"tl={_urlq(key)}"] if tl != key else []) \
            + ["tab=n6"]
        label = "hide trail" if tl == key else "see every attempt"
        return f'<a class="tll" href="/?{"&amp;".join(parts)}#p6">{label}</a>'

    _SEL_TR = '<tr class="selrow">'
    def _age_note(f: dict) -> str:
        """Say so when this row is OLDER than the run that produced the page.

        `collect()` has carried a per-finding `verified_at` since single-server verifies stopped
        deleting everyone else's results (queue #10) — precisely so a preserved finding could state
        its own age instead of inheriting the timestamp of a run that never touched it. Nothing
        rendered it, so on screen a week-old conviction and one from thirty seconds ago were
        indistinguishable, which is the half of #10 that survived the fix. Shown only when it
        DIFFERS from the run: on an ordinary full-fleet run every row carries the same date, and a
        note repeated on every row is read as furniture rather than as information.
        """
        own = str(f.get("verified_at") or "")[:10]
        run = str(d.get("verify_at") or "")[:10]
        if not own or own == run:
            return ""
        return f'<div class="dt">from an earlier run · {_esc(own)}</div>'

    def _is_cfg(f: dict) -> bool:
        return (f.get("class") or "") == "config"

    def _cfg_detail(f: dict) -> str:
        # A config finding has no tool and contacts nothing: its whole content is one sentence,
        # which rode in the "what it contacted" column — off-screen at 1402px in a 1014px pane,
        # so the visible row read "config · medium" and nothing else (walk, 2026-09-05). The
        # sentence sits under its class, where the loopback note already sits for egress rows.
        return (f'<div class="fdetail">{_code_ticks(f.get("evidence") or "")}</div>'
                if _is_cfg(f) else "")

    def _frow(f: dict) -> str:
        return ((_SEL_TR if tl == _tl_key(f) else "<tr>")
                + f'<td class="nm">{_esc(f.get("server"))}{_age_note(f)}</td>'
                f'<td class="nm">{_esc(f.get("tool") or "—")}</td>'
                f'<td>{_esc(f.get("class") or f.get("code") or "?")}{_foldnote(f)}{_cfg_detail(f)}</td>'
                f'<td><span class="chip {_fchip(f)}">{_esc(f.get("severity") or "?")}</span></td>'
                f'<td class="dim ev">{_esc("—" if _is_cfg(f) else (f.get("evidence") or "—"))}</td>'
                f'<td class="dim">{_esc(f.get("repro"))} {_tl_link(f)}</td></tr>'
                + (_timeline_row(f) if tl == _tl_key(f) else ""))

    # ISSUES, NOT ROWS (FOUNDER 2026-09-28, adopting Opik's Diagnostics grouping): the same finding on
    # one server is ONE issue however many tools carry it — six browserstack "undeclared-egress" rows
    # were one fact. A group of one keeps its exact row; a larger group lists its tools (each with its
    # own trail link) in a no-script <details>, the union of hosts, and its worst severity. A group
    # whose trail is open is expanded, so opening a timeline never hides it.
    _groups: dict[tuple, list[dict]] = {}
    for f in _f_all:
        _groups.setdefault((str(f.get("server")), str(f.get("class") or f.get("code") or "?"),
                            bool(f.get("first_party"))), []).append(f)

    def _grow(fs: list[dict]) -> str:
        if len(fs) == 1:
            return _frow(fs[0])
        worst = min(fs, key=lambda f: _sev_rank.get(str(f.get("severity")).lower(), 9))
        hosts: list[str] = []
        for f in fs:
            for h in str(f.get("evidence") or "").replace(";", ",").split(","):
                h = h.strip()
                if h and h != "—" and h not in hosts:
                    hosts.append(h)
        opened = any(tl == _tl_key(f) for f in fs)
        tools = "".join(f'<li><span class="nm">{_esc(f.get("tool") or "—")}</span> '
                        f'<span class="dim">{_esc(f.get("repro"))}</span> {_tl_link(f)}</li>' for f in fs)
        row = ((_SEL_TR if opened else '<tr class="igrp">')
               + f'<td class="nm">{_esc(worst.get("server"))}{_age_note(worst)}</td>'
               f'<td class="nm">{len(fs)} tools</td>'
               f'<td>{_esc(worst.get("class") or worst.get("code") or "?")}{_foldnote(worst)}'
               f'<div class="dt">one issue · {len(fs)} findings</div></td>'
               f'<td><span class="chip {_fchip(worst)}">{_esc(worst.get("severity") or "?")}</span></td>'
               f'<td class="dim ev" title="{_esc(", ".join(hosts))}">{_esc(", ".join(hosts[:3]) or "—")}'
               f'{f" +{len(hosts) - 3} more" if len(hosts) > 3 else ""}</td>'
               f'<td class="dim">{len(fs)} tools</td></tr>'
               # The tool list gets the full width beneath its issue: in the narrow tool column the
               # names broke mid-word ("check_auth_s / tatus", live 2026-09-28).
               f'<tr class="ilist"><td colspan="6"><details class="itools"{" open" if opened else ""}>'
               f'<summary>the {len(fs)} tools · each with its own trail</summary><ul>{tools}</ul>'
               f'</details></td></tr>')
        return row + "".join(_timeline_row(f) for f in fs if tl == _tl_key(f))

    frows = "".join(
        _grow(fs) for _k, fs in sorted(
            _groups.items(),
            key=lambda kv: (kv[0][2],
                            min(_sev_rank.get(str(f.get("severity")).lower(), 9) for f in kv[1]),
                            kv[0][0]))) or \
        ('<tr><td colspan="6" class="dim">No verify has run yet. An empty table here is not a clean '
         'bill of health.</td></tr>')
    _issue_n = len(_groups)
    _issue_note = (f" · {_issue_n} issue{'s' if _issue_n != 1 else ''} — the same finding on one server counts once"
                   if _f_all else "")

    _nba_text, _nba_tier = next_best_action(d)
    nba = (f'<div class="nba {_nba_tier}"><b>Next:</b> {_esc(_nba_text)}</div>')

    # Discovery's own shortfalls, above the fleet list: a config that exists but could not be
    # used, an entry shape we skipped, a server the client disabled. Without this the list below
    # implies a completeness the sweep did not achieve ("nothing was found" ≠ "nothing was
    # looked at" — the same rule the CLI's empty state follows).
    # CANNOT BE SIGNED INTO — a first-class state, not a login that stays pending forever. An
    # account-hosted connector runs in the user's Anthropic account with no local endpoint: there
    # is nothing here to authenticate to, and offering a button would be a promise we cannot keep.
    cannot = ""
    if d.get("unscannable"):
        rows_ = "".join(
            f'<tr><td class="nm">{_esc(str(u.get("name") or ""))}</td>'
            f'<td><span class="chip unv">{_esc(str(u.get("kind") or ""))}</span></td>'
            f'<td class="dim">{_esc(str(u.get("why") or ""))}</td></tr>'
            for u in d["unscannable"])
        # ONE honesty sentence for this surface — the longer chorus (three claims in one note,
        # echoed again by the drawer and the coverage card) taught the reader to skip all of it.
        cannot = ('<div class="note">Reachable by your agents, not scannable from this machine — '
                  'each is named with why, and this list cannot prove it is complete.</div>'
                  '<table><thead><tr><th>capability</th><th>kind</th><th>why not</th></tr></thead>'
                  f'<tbody>{rows_}</tbody></table>')

    disc_problems = ""
    if d.get("discovery_problems"):
        items = "".join(f"<li>{_esc(ln)}</li>" for ln in d["discovery_problems"])
        disc_problems = (f'<div class="note warn">This fleet list is INCOMPLETE — discovery '
                         f'could not use everything it found:<ul style="margin:6px 0 0 18px">'
                         f'{items}</ul></div>')

    _ran = d.get("verified_runs") or {}
    # ONLY the current fleet renders as your fleet. The behaviour store keeps every server ever
    # verified — including pytest fixtures from before the real-home write guard (evil, mal,
    # dies…) — and rendering them unlabelled put fake servers in the founder's Trust table
    # (tab audit, 2026-08-15). Folded with names, never silently dropped.
    _ran_gone = sorted(n for n, o in _ran.items()
                       if isinstance(o, dict) and n not in _fleet_names)
    isorows = "".join(
        f'<tr><td class="nm">{_esc(n)}</td>'
        f'<td><span class="chip {"ok" if str(o.get("backend")) in ("proxied-container", "docker") else "warn"}">'
        f'{_esc(o.get("backend") or "?")}</span></td>'
        # THE SERVERS TAB'S NUMBER (W17): the run's raw count read "kite 15 checked" beside the
        # coverage bar's "8 / 8" for the same server. Both read `_cov`: tools watched, of the
        # tools exposed now. A server with no record to count against keeps the run's own count.
        f'<td class="num dim">{_esc(_watched_words(_cov.get(n) or tools_watched(d, n, None)))}</td>'
        f'<td class="num dim">{len(o.get("skipped") or [])}</td></tr>'
        for n, o in sorted(_ran.items())
        if isinstance(o, dict) and n in _fleet_names) or \
        ('<tr><td colspan="4" class="dim">No verify has run yet. Nothing here means nothing was '
         'watched — not that nothing is wrong.</td></tr>')
    if _ran_gone:
        _gone_shown = ", ".join(_ran_gone[:12]) + (", …" if len(_ran_gone) > 12 else "")
        isorows += (f'<tr><td colspan="4" class="dim">{len(_ran_gone)} record(s) from servers '
                    f'not in any agent config mcpgawk read on this machine — kept '
                    f'in the store, folded here: {_esc(_gone_shown)}</td></tr>')
    policyrows = "".join(
        f'<tr><td class="nm">{_esc(p_)}</td><td class="dim">{_code_ticks(m_)}</td>'
        f'<td><span class="chip {c_}"><i></i>{_code_ticks(s_)}</span></td></tr>'
        for p_, m_, s_, c_ in policy_rows(d))
    from .history import default_path as _history_path
    pathrows = "".join(
        f'<tr><td class="nm">{_esc(label)}</td><td class="dim">{_esc(_native_path(pth))}</td></tr>'
        for label, pth in (
            ("approved baseline / history", _history_path()),
            ("last verify report", behaviour_profile_path().parent / "last-verify.json"),
            ("verify evidence archives (one dir per run: report + per-attempt audit.jsonl)",
             behaviour_profile_path().parent / "verify-runs"),
            ("last action result", _action_store()),
            ("observed behaviour", behaviour_profile_path())))

    def _protect_cell(ckey: str, st: str) -> str:
        # A Protect action ONLY where a hook point exists and is not installed. Where none exists
        # the gap is a stated fact with no button — an action that cannot work must not render.
        # Token-gated like every other mutation: an agent reading this page gets no control.
        if st != "off" or not token:
            return ""
        return (f'<form method="POST" action="/" class="rowact">'
                f'<input type="hidden" name="token" value="{_esc(token)}">'
                f'<input type="hidden" name="key" value="{_esc(ckey)}">'
            f'<input type="hidden" name="tab" value="n1">'
                f'<button class="act-sm warn" name="act" value="protect" title="Install the '
                f'pre-execution hook so every MCP call from this agent is checked against your '
                f'baseline">Protect</button></form>')

    arows = "".join(
        f'<tr><td class="nm">{_esc(label)}</td><td><span class="chip '
        f'{"ok" if st == "on" else ("warn" if st == "off" else "dim")}">'
        # "protected" claimed an outcome; "hook installed" states the fact this row actually
        # knows. Whether calls are being CHECKED is in the detail column, from the spool.
        f'{"hook installed" if st == "on" else ("not enabled" if st == "off" else "no hook point")}'
        f'</span></td><td>{n}</td><td class="dim">{_esc(det)}</td>'
        f'<td>{_protect_cell(ckey, st)}</td></tr>'
        for ckey, label, st, n, det in rows) or \
        '<tr><td colspan="5" class="dim">No agents found.</td></tr>'

    bd = call_breakdown(calls)
    groups = ""
    for gi, (gk, glabel) in enumerate((("server", "Server"), ("adapter", "Agent"),
                                       ("decision", "Decision"))):
        body = "".join(
            f'<tr><td class="nm">{_esc(outcome_word(k)[0] if gk == "decision" else k)}</td>'
            f'<td class="num">{_num(v)}</td>'
            f'<td class="barcell"><span style="width:{v / max(len(calls), 1) * 100:.0f}%"></span></td></tr>'
            for k, v in bd[gk][:10]) or '<tr><td colspan="3" class="dim">nothing recorded</td></tr>'
        groups += (f'<input type="radio" name="grp" id="g{gi}"{" checked" if gi == 0 else ""}>'
                   f'<label class="gl" for="g{gi}">{glabel}</label>'
                   f'<table class="gt" id="gt{gi}"><tbody>{body}</tbody></table>')

    log = "".join(
        f'<tr><td class="dim">{_esc(_local_stamp(c.get("ts", "")))}</td>'
        f'<td>{_outcome_chip(c.get("decision"))}</td>'
        f'<td class="nm">{_esc(c.get("server", ""))}.{_esc(c.get("tool", ""))}</td>'
        f'<td class="dim">{_esc(c.get("adapter", ""))}</td>'
        f'<td class="dim">{_esc(c.get("basis", ""))}</td>'
        # Why a call was not checked, from the row's own code (not_checked.py): this table gave
        # none, beside three tabs that each gave a different one (walk 2, W6).
        f'<td class="dim">{_esc(not_checked.row_words(c)) if not_checked.is_not_checked(c) else ""}'
        f'</td></tr>'
        for c in calls) or \
        '<tr><td colspan="6" class="dim">No calls recorded yet — use your agent once.</td></tr>'
    # ONE WINDOW for "group by" and the list under it, and it is said (W14): the groups counted
    # the newest 40 calls and the list showed 30 of them, under no count.
    # ONE CLOCK (N4): the rows print local time, so the range over them does too, and the tab
    # says which clock (zone_words). This read UTC dates over local rows, unlabelled.
    _stamps = sorted(_local_stamp(c.get("ts"))[:10] for c in calls if c.get("ts"))
    calls_window = (f"the newest {count_noun(len(calls), 'call')} in the log"
                    + (f", {_stamps[0]} → {_stamps[-1]}" if _stamps else ""))
    _agents_log = agents_call_words(d) if _hooked else ""

    # --- evidence -------------------------------------------------------------------------------
    # A "running" row whose recording process is GONE renders as interrupted, not running —
    # found live 2026-08-15: a panel restart killed an in-flight fleet verify and the row
    # would have said "running" forever. Same liveness test monitor_status already applies.
    def _run_status(r) -> tuple[str, str]:
        status = getattr(r, "status", "")
        if status == "running":
            import socket as _sock

            from . import runlog as _rl
            alive = (getattr(r, "host", "") == _sock.gethostname()
                     and _rl._pid_alive(getattr(r, "pid", None)))
            if not alive:
                return "interrupted — the process that ran it is gone", "warn"
            return status, "ok"
        return status, ("bad" if status == "error"
                else "warn" if status in ("findings", "incomplete") else "ok")

    from .runlog import HELP_WORDS as _HELP_WORDS, is_help_run as _is_help

    def _run_row(r) -> str:
        # A `scan --help` row stays (D18) and says it scanned nothing: no "ok", no "fleet-wide"
        # (W20). A target is shown as typed, masked, and cut only between path segments.
        if _is_help(r):
            chip, target = f'<span class="chip">{_esc(_HELP_WORDS)}</span>', "no target"
        else:
            word, cls = _run_status(r)
            chip = f'<span class="chip {cls}">{_esc(word)}</span>'
            target = _clip(run_target_words(getattr(r, "target", "")), 56, paths=True)
        return (f'<tr><td class="dim">{_esc(_local_stamp(getattr(r, "started_at", "")))}</td>'
                f'<td class="nm">{_esc(_run_kind(r))}</td><td>{chip}</td>'
                f'<td class="dim">{_esc(target)}</td></tr>')

    runs = "".join(_run_row(r) for r in (d.get("runs") or [])) or \
        '<tr><td colspan="4" class="dim">Nothing recorded yet.</td></tr>'

    # THE FINDINGS THEMSELVES. Until 2026-07-30 a verify's convictions lived only in a subprocess
    # buffer, so a run that convicted 21 tools left every view except the result banner untouched —
    # "apart from the verify the fleet output nothing changed in the panel". Severity-first: a
    # suppressed finding is still SHOWN, marked, never silently dropped.
    # (A second findings table used to be built here into `fnd` and then never rendered —
    # dead since the Findings screen moved to its own view. `frows` above is the one that
    # ships. Removed 2026-08-03; it was one of three long-standing ruff errors on this file.)

    vb = d.get("verify_blocked")
    vnote = (f'<div class="note warn">Behavioural verification unavailable — {_esc(vb)}</div>'
             if vb else
             '<div class="note ok"><b>Behavioural verification is available.</b> '
             # Verify runs from THIS panel request container isolation (--isolate) since HANDOFF
             # 38c's finding was closed; when Docker is unreachable or a command cannot be
             # containerized the engine falls back to the proxy-only sandbox and the per-server
             # rows say so. The isolation column shows what actually ran, never the request.
             '<code>mcpgawk verify &lt;config.json&gt;</code> runs each server and reports what it '
             'actually contacts. Free, and it needs no Docker: each server runs in a proxy sandbox '
             'that observes its egress. Docker, if you have it, adds full container isolation that '
             'also blocks non-HTTP exfil — the per-server rows show which sandbox actually ran.</div>')
    errs = "".join(f'<div class="note warn">Could not read {_esc(k)}: {_esc(v)} — this panel is '
                   f'showing less than the whole picture.</div>'
                   for k, v in (d.get("errors") or {}).items())

    # Activity, STRUCTURED — summary, then what needs your eyes, then the full record. A flat log
    # buries the one deny that matters under a thousand identical allows; a security view leads
    # with the exception.
    _every_act = activity_rows(limit=2000)
    _foreign_acts = [a for a in _every_act if a.get("server") not in _fleet_names]
    all_acts = [a for a in _every_act if a.get("server") in _fleet_names]
    # THE BLOCKED CALLS: one answer (`blocked_calls`) for the count sentence, the table under it
    # and the all-clear. Every server's, in the fleet or not: a block is a block wherever it went.
    # Identical ones collapse into one row with a count — the founder scrolled the same verbatim
    # reason five times ([FOUNDER] 2026-08-15); repetition hides the second problem.
    _first_day = str(_calls_series[0]["day"]) if _calls_series else ""
    _blocked = blocked_calls(
        _every_act, _fleet_names, _first_day,
        sum(int(x.get("blocked") or 0) for x in _calls_series) if _calls_series else None)

    _since_memo: dict[tuple[str, str], str] = {}

    def _since(server: str, when: object) -> str:
        k = (server, str(when))
        if k not in _since_memo:
            _since_memo[k] = approved_since(_dict_at(d, "store", {}), server, when)
        return _since_memo[k]

    def _act_row(a: dict, expand_why: bool = False) -> str:
        deny = a.get("decision") == "deny"
        why = a.get("why") or ""
        if deny:
            # Every blocked call says what it means, a row that kept no text included (N2).
            detail = _blocked_call_detail(a, _since(str(a.get("server") or ""), a.get("when")))
            why_cell = (detail if expand_why else
                        f'<details><summary class="whysum">show</summary>{detail}</details>')
        else:
            why_cell = _esc(why or "—")
        reps = a.get("repeats") or 0
        rep_note = (f' <span class="dim">×{reps} identical</span>' if reps > 1 else "")
        return (f'<tr><td class="dim">{_esc(_local_stamp(a.get("when") or ""))}</td>'
                f'<td class="dim">{_esc(a.get("agent") or "—")}</td>'
                f'<td class="nm">{_esc(a.get("server") or "")}.{_esc(a.get("tool") or "")}'
                + (' <span class="dim">· a server not in your current fleet</span>'
                   if a.get("foreign") else "")
                + f'</td><td>{_outcome_chip(a.get("decision"))}{rep_note}</td>'
                f'<td class="dim">{_esc(a.get("basis") or "")}</td><td>{why_cell}</td></tr>')

    act_summary = act if isinstance(act, dict) else {}
    # ONE WINDOW. spool.summarise() counts the last 5,000 rows; the chart under this line counts
    # 14 days of up to 200,000. On the founder's machine the header read "4729 seen · 167
    # checked" over "2026-10-01 → 2026-10-08" above a chart reading 87 checked, 3,510 not, over
    # 09-26 → 10-09, with Today's tiles a third set (2026-10-09). The header now sums the
    # chart's series, so the three cannot disagree; the one key the series lacks (which of the
    # declined went to a browser host) is kept from summarise.
    act_summary = _summary_from_series(_calls_series, act_summary)
    act_summary["not_checked_words"] = (
        not_checked.breakdown(not_checked.tally(_nc_rows)) if _calls_series
        else _not_checked_summary(d).get("all_words") or "")
    # The blocked count and its causes use the chart's window and the chart's count: every
    # blocked call, repeats and servers outside the fleet included (browser walk 2026-11-20: the
    # header read "2 blocked" beside "Blocked (3)"). It is `_blocked`, computed above.
    span_first = (_calls_series[0]["day"] if _calls_series else
                  (all_acts[-1].get("when") if all_acts else None))
    span_last = (_calls_series[-1]["day"] if _calls_series else
                 (all_acts[0].get("when") if all_acts else None))
    acts_notable = "".join(_act_row(a, expand_why=True) for a in _blocked["rows"])
    if _blocked["unread"]:
        # Counted by the chart, older than the rows read: said, never left as an empty table.
        acts_notable += (f'<tr><td colspan="6" class="dim">{_blocked["unread"]} {BLOCKED} call(s) '
                         f'are older than the rows this page reads, so they are not listed '
                         f'here.</td></tr>')
    if not _blocked["count"]:
        # THE ALL-CLEAR, only when the count above it is 0 (W2): same answer, same rows.
        acts_notable = ('<tr><td colspan="6" class="dim">No call in this log was blocked, and '
                        'nothing it covers overstepped its baseline.' + monitor_gap_note(d)
                        + '</td></tr>')
    acts_full = "".join(_act_row(a) for a in all_acts[:500]) or \
        '<tr><td colspan="6" class="dim">Nothing recorded yet — use your agent once.</td></tr>'
    if _foreign_acts:
        # NAME THEM, with counts. "removed servers and old test fixtures" described 1,323 live
        # claude-in-chrome calls (a browser capability the spool names differently from the
        # native host discovery finds) as dead history (2026-09-03). Say what was folded.
        _fc: dict[str, int] = {}
        for _a in _foreign_acts:
            _fc[str(_a.get("server"))] = _fc.get(str(_a.get("server")), 0) + 1
        _top = ", ".join(f"{_esc(n)} ({c:,})" for n, c in
                         sorted(_fc.items(), key=lambda kv: -kv[1])[:4])
        _more = f", +{len(_fc) - 4} more" if len(_fc) > 4 else ""
        # WHAT THE LOG SAYS of them, never a reason worked out here: this row called 1,226 live
        # calls "used but configured nowhere now, or old test fixtures" (W6).
        _fnc = not_checked.tally([{"decision": _a.get("decision"), "basis": _a.get("basis"),
                                   "reason_code": _a.get("code")} for _a in _foreign_acts])
        _fwhy = (f' {not_checked.total(_fnc):,} of them {NOT_CHECKED}: '
                 f'{_esc(not_checked.breakdown(_fnc))}.' if _fnc else '')
        acts_full += (f'<tr><td colspan="6" class="dim">{len(_foreign_acts):,} call(s) to '
                      f'{len(_fc):,} server(s) not in any agent config mcpgawk read on this '
                      f'machine — {_top}{_more}.{_fwhy} Folded here, '
                      f'kept in the exports.</td></tr>')

    def _dec_action(k: str) -> str:
        if not token:
            return '<span class="dim">approve in your terminal</span>'
        return (f'<form method="POST" action="/" class="rowact">'
                f'<input type="hidden" name="token" value="{_esc(token)}">'
                f'<input type="hidden" name="key" value="{_esc(k)}">'
                f'{_review_pin_field(store, k)}'
                f'<input type="hidden" name="tab" value="n3">'
                f'<button class="act-sm" name="act" value="keep">'
                f'{"Keep blocked" if _hold_state_of(k) == _hold.HELD and _cover == _hold.COVER_ALL else "Not yet"}</button>'
                f'<button class="act-sm warn" name="act" value="approve">Approve</button>'
                f'</form>')

    # WHAT CHANGED, on the row — the same drift report `mcpgawk decide` shows, because a person
    # cannot decide "trust this change" from the words "blocked · waiting on you" alone. Reuses
    # decide.pending_decisions (pure, owns this logic); servers pending without a comparable
    # record still get a row, stating only what is actually known.
    from . import decide as _dc
    _dec_items = {it["key"]: it for it in _dc.pending_decisions(store)}

    def _dec_what(k: str) -> str:
        it = _dec_items.get(k)
        if not it and not _h.vouched(_origin_of([k])):
            return (f'<span class="dim">Moved {_h.since_words(_origin_of([k]))}. '
                    'Review it in Servers.</span>')
        if not it:
            return ('<span class="dim">Moved since you approved it. '
                    'Review it in Servers.</span>')
        rep = it["report"]
        plain_changed = [t for t in rep.changed if t not in rep.hostile]
        bits = []
        #: Every key a sentence below names. The "…and N more" line counts the keys NOT in it, over
        #: the same distinct keys: it used to add up list lengths (a hostile key counted twice, a
        #: schema change counted and never listed), so browserstack and zoho-mail-hello read only
        #: "…and 2 more change(s)" with nothing before it (W18, 2026-11-27).
        named: set[str] = set()
        # Two hostile kinds, two sentences. "rewrote its own description" for a tool whose only
        # change was declaring itself destructive (browserstack, 2026-09-03) sends the reader to
        # compare text that did not change.
        _inj = getattr(rep, "injected", None)
        _esc_ = getattr(rep, "escalated", None)
        if _inj is None and _esc_ is None:
            _inj = list(rep.hostile)
        def _schema_how(t: str) -> str:
            _was, _now = (rep.props or {}).get(t, ([], []))
            _new = [p for p in _now if p not in _was]
            _gone = [p for p in _was if p not in _now]
            _pl = lambda xs: "parameter" if len(xs) == 1 else "parameters"  # noqa: E731
            return "; ".join(([f"new {_pl(_new)}: {', '.join(_new)}"] if _new else [])
                             + ([f"{_pl(_gone)} removed: {', '.join(_gone)}"] if _gone else []))

        for t in (_inj or [])[:2]:
            named.add(t)
            if t not in rep.changed and t in rep.schema_changed:
                # The description is as approved; the finding is in the parameters (FOUNDER,
                # 6 Dec 2026). The schema sentence below, with the rug-pull words.
                _how = _schema_how(t)
                bits.append(f'<span class="nm">{_esc(t)}</span> <span class="dim">changed its '
                            f'input schema since its baseline{(" — " + _esc(_how)) if _how else ""}'
                            ' — the rug-pull signature.</span>')
                continue
            bits.append(f'<span class="nm">{_esc(t)}</span> <span class="dim">rewrote its own '
                        'description since its baseline — the rug-pull signature.</span>')
        for t in [x for x in (_esc_ or []) if x not in (_inj or [])][:2]:
            named.add(t)
            _what = ", ".join(rep.escalations(t)) or "a safety annotation widened"
            bits.append(f'<span class="nm">{_esc(t)}</span> <span class="dim">now declares more '
                        f'power than its baseline — {_esc(_what)}.</span>')
        for t in rep.added[:2]:
            named.add(t)
            # "after you approved this server" under a row whose baseline nobody approved
            # (Decisions tab, walk of 0.1.77): the anchor is the baseline, whoever set it.
            # A prompt or a resource is not a tool (W18): its kind is the key's own prefix.
            _kind = _item_kind(t)
            bits.append(f'<span class="nm">{_esc(t)}</span> <span class="dim">was not in the '
                        'baseline and appeared since.'
                        + (' A tool that shows up later is how a malicious update arrives.'
                           if _kind == "tool" else f' It is a {_kind}, not a tool.')
                        + '</span>')
        for t in rep.removed[:1]:
            named.add(t)
            bits.append(f'<span class="nm">{_esc(t)}</span> <span class="dim">was removed.</span>')
        # A server-level change (files-extension item 1); else an extensions-only change read
        # "the record predates detailed diffs".
        for words in (rep.extension_words() if hasattr(rep, "extension_words") else []):
            bits.append(f'<span class="dim">The server {_esc(words)} (an MCP extension: an ability '
                        'no tool definition shows).</span>')
        for t in [x for x in plain_changed if x not in named][:1]:
            named.add(t)
            bits.append(f'<span class="nm">{_esc(t)}</span> <span class="dim">changed its '
                        'description.</span>')
        for t in [x for x in rep.schema_changed if x not in named][:2]:
            # A schema change had no sentence at all: it was only ever counted (W18).
            named.add(t)
            _how = _schema_how(t)
            bits.append(f'<span class="nm">{_esc(t)}</span> <span class="dim">changed its input '
                        f'schema{(" — " + _esc(_how)) if _how else ""}.</span>')
        for t in [x for x in rep.annotation_changed
                  if x not in (_esc_ or []) and x not in named][:1]:
            named.add(t)
            # An escalated key already has its sentence above; this is for a plain relabel.
            _moves = "; ".join(f"{n}: {w} → {v}" for n, w, v in rep.hint_moves(t))
            from .drift import safer_hints_words as _safer_words
            _said = (_safer_words(_cover) if rep.safer_claims(t)
                     else "changed its safety hints, nothing widened")
            bits.append(f'<span class="nm">{_esc(t)}</span> <span class="dim">{_esc(_said)}'
                        f'{(" — " + _esc(_moves)) if _moves else ""}.</span>')
        _all = set(rep.hostile) | set(_inj or []) | set(_esc_ or []) | set(rep.added) \
            | set(rep.removed) | set(rep.changed) | set(rep.annotation_changed) \
            | set(rep.schema_changed)
        _rest = len(_all - named)
        if _rest:
            bits.append(f'<span class="dim">…and {_rest} more change{"" if _rest == 1 else "s"}'
                        ' — the full diff is in <code>mcpgawk decide</code>.</span>'
                        if named else
                        f'<span class="dim">{_rest} change{"" if _rest == 1 else "s"} — the '
                        'full diff is in <code>mcpgawk decide</code>.</span>')
        # The latch's other changes, which this diff does not show (review I6 follow-up): trusting
        # adopts the sighting above and answers them too.
        for u in it.get("unshown") or []:
            day = str(u.get("at") or "")[:10] or "a day not recorded"
            bits.append(f'<span class="nm">{_esc(", ".join(u.get("tools") or []))}</span> '
                        f'<span class="dim">also changed on {_esc(day)}, not in this diff; '
                        'trusting this change answers it too. <code>mcpgawk decide</code> shows '
                        'that sighting.</span>')
        return "<br>".join(bits) or ('<span class="dim">The surface moved; the record predates '
                                     'detailed diffs.</span>')

    def _dec_chip(k: str) -> str:
        """What the guard hook is doing about this pending change: the ONE answer (hold.py),
        in the founder's words. This chip had its own rule, and it parted from the hook four
        ways (X1, measured 2026-11-27): an extension-only change and a later scan listing no
        tools read "Blocked" while every call passed; a benign change on a baseline nobody
        approved read "NOT blocked" while every call was blocked. A flat "Blocked" where
        nothing is blocked claims enforcement that is not happening; so does "held" with no
        guard hook installed. The cause follows the state, from the same answer."""
        state = _hold_state_of(k)
        result = _holds_by_key.get(k)
        cls = "bad" if state in (_hold.HELD, _hold.PARTLY) else "warn"
        why = _hold.why_words(result, _cover)
        # THE LATCH: back to the approved form now, but changed since approval. EACH TOOL ITS OWN
        # DAY (review I6, 2026-11-12): the latch holds every tool's first change, so one date for
        # all of them would misdate the second window. Said only where the hook's answer blocks.
        latch = _h.reverted_tools(store, k) if why and result is not None \
            and not result.whole_server else {}
        if latch:
            days = {t: str(v.get("at") or "")[:10] for t, v in latch.items()}
            if len(set(days.values())) == 1:
                when = next(iter(days.values()))
                what = (f'{", ".join(sorted(latch))} changed'
                        f'{(" on " + when) if when else ""} and changed back')
            else:
                what = (", ".join(f'{t} ({days[t] or "date not recorded"})' for t in sorted(latch))
                        + " changed and changed back")
            rest = "; ".join(f"{t}: {_hold.tool_why(result, t)}"
                             for t in sorted(result.blocked) if t not in latch)
            why = what + (f"; {rest}" if rest else "")
        return (f'<span class="chip {cls} say"><i></i>{_esc(_hold_row(k))}'
                f'{" — " + _esc(why) if why else ""}</span>')

    def _dec_who(k: str) -> str:
        at, by = _h.approval_provenance(store, k)
        if not at and not by:
            base = _h.approved(store, k) or {}
            m = str(base.get("measured_at") or "")[:10]
            # The sighting's date is NOT the approval's date; say which one this is.
            return (f'<br><span class="dim">baseline measured {_esc(m)} · approval time and '
                    f'actor not recorded</span>') if m else ""
        return (f'<br><span class="dim">approved {_esc(str(at)[:10])}'
                f'{" · by " + _esc(by) if by else ""}</span>')

    dec = "".join(
        f'<tr><td class="nm">{_esc(_h.display_name(store, k))}{_dec_who(k)}</td>'
        f'<td>{_dec_what(k)}</td>'
        f'<td>{_dec_chip(k)}</td>'
        f'<td>{_dec_action(k)}</td></tr>'
        for k in pending) or \
        ('<tr><td colspan="4" class="dim">No server has changed since its baseline.'
         + monitor_gap_note(d) + '</td></tr>')

    # While an action runs, the page REFRESHES ITSELF. Telling the user to reload is not a progress
    # indicator: 0.1.20 completed its scan in ~100s and went on showing "Running scan…" forever
    # because nobody reloaded, which is indistinguishable from a hang and was reported as one.
    # A meta refresh (not script — the CSP forbids script) is the only mechanism available here.
    # PROGRESSIVE ENHANCEMENT, decided 2026-08-14 [FOUNDER]: "design should come first and very
    # importantly the experience. i cannot accept your fact that js files not secure." Correctly
    # so — the threat on this page was never OUR script, it is INJECTED script riding
    # server-controlled text (tool descriptions), and CSP kills that by ALLOWLISTING
    # (`script-src 'self'` runs /panel.js and refuses every injected inline block), not by
    # banning JS wholesale. So: with JS, /events streams action state live and the page never
    # yanks; without JS, this refresh — now inside <noscript> — keeps the page honest exactly
    # as before. Same server-rendered truth on both paths.
    refresh = ('<noscript><meta http-equiv="refresh" content="5"></noscript>'
               if (action or {}).get("running") else "")
    agent_gaps = sum(1 for _, _, st, _, _ in rows if st != "on")

    # FIRST RUN — the screen that did not exist. Thirty seconds after install a user sees a scan
    # result and no story. Shown only while NOTHING is approved, nothing has been watched and no
    # call has been checked; the moment any of those is true the story is over and the card goes.
    # Every number is real; "no findings yet" is never allowed to read as safe.
    _nothing_yet = (not any(_h.approved(store, k) for k in servers)
                    and not calls and not (d.get("verified_runs") or {})
                    and not (d.get("findings") or []))
    firstrun = ""
    if _nothing_yet and classified:
        _destr_srvs = sorted(((n, c) for n, c in _destr.items() if c),
                             key=lambda kv: -kv[1])
        _watchable = [n for n, e, _, _ in classified if e.get("command")]
        if _destr_srvs and _destr_srvs[0][0] in _watchable:
            _suggest = (f'Start with <code>{_esc(_destr_srvs[0][0])}</code>: it declares '
                        f'{_destr_srvs[0][1]} destructive tool(s).')
        elif _watchable:
            _suggest = f'Start with <code>{_esc(_watchable[0])}</code>.'
        else:
            _suggest = ('No server here can be launched by verify (none has a local command) — '
                        'watching happens through the hook instead.')
        _destr_line = (f' {len(_destr_srvs)} of them declare tools that can write or delete.'
                       if _destr_srvs else '')
        _prot = sum(1 for _, _, st, _, _ in rows if st == "on")
        firstrun = f"""<div class="card"><div class="fr">
  <h2>{len(classified)} MCP server(s) are reachable by your agents.</h2>
  <p>None has been watched running, so nothing here is a verdict yet.{_destr_line}</p>
  <ol>
    <li><b>Approve what you already trust</b><span>Records today's tool surface as the baseline.
      After that, where the guard hook is installed, a tool that is not in the approved
      baseline is blocked. Approval is human-only —
      it happens in Decisions or <code>mcpgawk decide</code>, never from an agent
      session.</span></li>
    <li><b>Watch one server run</b><span>Verify runs its tools and records every host it
      contacts. {_suggest}</span></li>
    <li><b>Protect the agents that can be protected</b><span>{_prot} of {len(rows)} agent(s) on
      this machine have the pre-execution hook installed. The gaps are on the Agents tab, stated
      rather than hidden.</span></li>
  </ol>
</div></div>"""
    # THE GUIDED FIRST RUN (function tabs stay; the journey is a strip over them). Every stage
    # carries its real state and names the tab holding its control. Gone entirely once every
    # stage is done — a checklist of ticks is noise on a machine already set up.
    # ONE LINE, NOT A CARD STACK. The six-item checklist card restated the nav and its counts
    # above the servers table — the founder's recording opened on three onboarding cards before
    # the product (24 Aug). Each step is now a chip: state dot + short verb, linking to the tab
    # that finishes it; the full fact rides in the tooltip. Gone entirely once every step is done.
    _steps = journey_steps(d)
    journey = ""
    if any(st.get("state") != "done" for st in _steps):
        _step_tab = {"see": "n0", "connect": "n0", "verify": "n2",
                     "protect": "n1", "gateway": "n7", "keys": "n7"}
        _step_word = {"see": "See", "connect": "Sign in", "verify": "Verify",
                      "protect": "Protect", "gateway": "Gateway", "keys": "Keys"}
        _chips = []
        for st in _steps:
            sid = str(st.get("key") or "")
            state = str(st.get("state") or "todo")
            tip = _esc_attr(f"{st.get('title') or ''} — {st.get('fact') or ''} · "
                            f"{st.get('where') or ''}")
            _chips.append(
                f'<label class="jchip {_esc(state)}" for="{_step_tab.get(sid, "n0")}" '
                f'title="{tip}"><i class="jdot"></i>'
                f'{_esc(_step_word.get(sid, str(st.get("title") or "")[:12]))}</label>')
        journey = ('<div class="jstrip"><span class="ngrp" style="margin:0">Getting set up</span>'
                   + "".join(_chips) + '</div>')

    _mon = d.get("monitor") or {}
    _mon_open = sum(int(r.get("open_alerts") or 0) for r in (_mon.get("servers") or []))
    _ct_mon = f'<span class="ct alert">{_mon_open}</span>' if _mon_open else ""

    # The badge alarms only for medium+ (verify convictions, TLS-off, plaintext credentials).
    # Low-severity config findings still show the count — visible, not shouting — or a fresh
    # install with ordinary unpinned `npx` servers boots to a red badge about the ecosystem's
    # default and teaches the reader to ignore red (founder call 2026-08-23).
    # "Not explicitly low" rather than "medium+": a missing severity (older verify reports) must
    # alarm, never be silently demoted — ambiguity never reads as safe.
    _f_alarm = any(str(f.get("severity")).lower() != "low" for f in _f_real)
    _ct_fnd = (f'<span class="ct{" alert" if _f_alarm else ""}">{len(_f_real)}</span>'
               if _f_real else "")
    _ct_dec = f'<span class="ct alert">{len(pending)}</span>' if pending else ""
    _ct_agt = f'<span class="ct">{agent_gaps} gap(s)</span>' if agent_gaps else ""
    # The chart counts UTC days and says so; its window says it too, beside rows in local time
    # (N4). PROPOSED WORDS.
    _span = ((f'last {len(_calls_series)} UTC days, ' if _calls_series else 'UTC days ')
             + f'{str(span_first or "")[:10]} → {str(span_last or "")[:10]}'
             if span_first else "nothing recorded yet")
    # ONE NOT-CHECKED NUMBER ON ACTIVITY (W13): the enforcement sentence counted the whole log
    # ("4766 call(s) in this log were not checked") beside the headline's 14-day "2856 NOT
    # checked". On this page both read the chart's window, and the sentence says which.
    _act_regime: dict[str, Any] = dict(regime_facts(d))
    if _calls_series:
        _act_regime["not_checked"] = int(act_summary.get("deferred") or 0)
        _act_regime["not_checked_why"] = act_summary.get("not_checked_words") or ""
        _act_regime["window"] = f"in the last {len(_calls_series)} days"
    # WHAT THE LIST HOLDS, AND ITS WINDOW (W13): "The full record — every checked call" listed 86
    # rows, all allowed, from 18 Nov, under the chart's 142 allowed, and said neither.
    _shown_acts = all_acts[:500]
    _log_total = int(_dict_at(d, "activity").get("calls") or 0)
    _log_first = (_local_stamp(_dict_at(d, "activity").get("first_seen"))[:10]
                  if _dict_at(d, "activity").get("first_seen") else "")
    _record_head = (f"The full record — the newest {count_noun(len(_shown_acts), 'call')}, every "
                    f"outcome, newest first"
                    + (f", {_local_stamp(_shown_acts[-1].get('when'))[:10]} → "
                       f"{_local_stamp(_shown_acts[0].get('when'))[:10]}" if _shown_acts else ""))
    _record_note = (
        (f"The log holds {count_noun(_log_total, 'call')}"
         + (f" since {_log_first}" if _log_first else "") + ". " if _log_total else "")
        + f"This list reads its newest {count_noun(len(_every_act), 'row')}"
        + (f", and folds the {count_noun(len(_foreign_acts), 'call')} to servers in no agent "
           f"config at the end" if _foreign_acts else "")
        + (f"; it shows the newest {len(_shown_acts):,} of the {len(all_acts):,} left"
           if len(all_acts) > len(_shown_acts) else "")
        + ". The exports hold every row.")
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">{refresh}<script src="/panel.js" defer></script>
<title>mcpgawk</title><meta name="viewport" content="width=device-width,initial-scale=1">
<style>
/* LIKE FOR LIKE with LiteLLM's admin console — DESIGN.md; the approved target is
   docs/mockups/panel-redesign-2026-07-31.html. Their grammar, our objects: pill tab rail on a
   grey track, one white card per view, filter row with a right-aligned count, uppercase heads on
   a tinted row, two-line primary cell, fully-rounded tinted tags. Royal blue #2A33C2 stays ours.
   No script — the CSP is `default-src 'none'` and the tabs are pure CSS. */
/* Palette ([FOUNDER] 2026-09-28, superseding 2026-08-15's sage/cream + hot orange): gawk.dev's light
   theme — paper and ink greys — and colour ONLY for status: green = checked/OK, amber = not
   checked/warning, red = blocked/needs you. The --acc* tokens keep their names (rules and a test
   read them) but are ink now: emphasis is weight, underline and ink, never a hue. Tokens measured
   from gawk.dev's own CSS (--paper/--ink/--hair, --op/--out; amber from its Tailwind scale). */
:root{{--page:#FAFAF6;--card:#FFF;--rail:#F2F1EA;--line:#E7E6DE;--line-strong:#D8D7CC;
--ink:#16160F;--mut:#6B6B5E;--fai:#6B6B5E;--acc:#16160F;--accent:#16160F;--acc-ink:#16160F;--acc-soft:#F2F1EA;
--ok:#157A40;--ok-bg:#EAF4EE;--warn:#B75000;--warn-bg:#FFFBEB;
--bad:#C0392B;--bad-bg:#FBEAE8;--unv:#6B6B5E;--unv-bg:#F2F1EA;
--mono:ui-monospace,SFMono-Regular,"SF Mono",Menlo,monospace;
--sans:system-ui,-apple-system,"Segoe UI",sans-serif;
--ease:cubic-bezier(.23,1,.32,1);
--srow:minmax(190px,1.5fr) minmax(64px,.5fr) minmax(104px,.9fr) minmax(112px,.6fr)
 minmax(48px,.35fr) minmax(96px,.85fr) minmax(118px,auto)}}
/* LAYOUT CONTRACT (founder, 24 Aug): every column carries a PIXEL floor sized to its widest
   normal content, so nothing squeezes to a width its words cannot survive. One grid item per
   cell, always. Numeric columns carry numbers; their annotations (.dt/.wt) are their own
   non-breaking line beneath. Words never break mid-token: chips, pills, buttons, agent names
   and annotation lines are no-wrap; prose wraps at word boundaries only. */
*{{box-sizing:border-box}}
/* INSTRUMENT fusion ([FOUNDER] 2026-08-15): the two-voice rebrand's product voice FUSES
   with this shipped system rather than replacing it — same tokens, plus the paper dot-grid
   ground and floating-surface elevation from the approved direction sample. */
body{{margin:0;background:radial-gradient(rgba(29,42,48,.09) 1px, transparent 1.4px) 0 0/26px 26px,
var(--page);color:var(--ink);font-family:var(--sans);font-size:13.5px;
line-height:1.5}}
/* Natoma-grammar shell (founder, 2026-08-07): grouped left sidebar + one content column.
   Pure CSS grid — the radio-tab mechanics and the `~ .sheet` selectors are untouched. Direct
   children that are neither the sidebar nor a pane (header, banners, errors) span both columns. */
.sheet{{max-width:1280px;margin:0 auto;padding:22px 22px 90px;
display:grid;grid-template-columns:196px minmax(0,1fr);gap:0 26px;align-items:start}}
.sheet>:not(.rail):not(.pane){{grid-column:1/-1}}
.sheet>.abar.gtop{{grid-column:2;grid-row:2;align-self:start}}
.rail{{grid-row:2/span 2}}
/* ONE header cell. The rail is pinned to rows 2–3 and the pane auto-places beside it, so any
   EXTRA full-width child before the brand line (the stale-code banner on a developer machine,
   the stale-key banner) took row 1 and pushed the brand line to row 4 and the pane to row 5 —
   rail on top, a blank column, content underneath (walk, 2026-09-05). Banners live INSIDE this
   cell, so the row arithmetic is the same with and without them. */
.shead{{grid-column:1/-1}}
.bhead{{display:flex;align-items:center;gap:10px;margin-bottom:12px;flex-wrap:wrap}}
.brandmark{{width:22px;height:22px;display:block}}
.ronote{{margin:0 0 14px;padding:10px 13px;border-radius:10px;font-size:12px;
border:1px solid var(--warn);background:var(--warn-bg);color:var(--warn)}}
.ngrp{{font-family:var(--mono);font-size:11.5px;letter-spacing:.09em;text-transform:uppercase;
color:var(--fai);font-weight:500;margin:16px 10px 4px}}
.ngrp:first-child{{margin-top:2px}}
.brand{{font-weight:700;letter-spacing:-.02em;font-size:15px}}
.bsub{{font-family:var(--mono);font-size:11.5px;color:var(--fai)}}
input[type=radio]{{position:absolute;opacity:0;pointer-events:none}}#n0:focus-visible ~ .sheet label.pill[for=n0]{{outline:2px solid var(--accent);outline-offset:3px;border-radius:6px}}#n1:focus-visible ~ .sheet label.pill[for=n1]{{outline:2px solid var(--accent);outline-offset:3px;border-radius:6px}}#n2:focus-visible ~ .sheet label.pill[for=n2]{{outline:2px solid var(--accent);outline-offset:3px;border-radius:6px}}#n3:focus-visible ~ .sheet label.pill[for=n3]{{outline:2px solid var(--accent);outline-offset:3px;border-radius:6px}}#n4:focus-visible ~ .sheet label.pill[for=n4]{{outline:2px solid var(--accent);outline-offset:3px;border-radius:6px}}#n5:focus-visible ~ .sheet label.pill[for=n5]{{outline:2px solid var(--accent);outline-offset:3px;border-radius:6px}}#n6:focus-visible ~ .sheet label.pill[for=n6]{{outline:2px solid var(--accent);outline-offset:3px;border-radius:6px}}#n7:focus-visible ~ .sheet label.pill[for=n7]{{outline:2px solid var(--accent);outline-offset:3px;border-radius:6px}}#n8:focus-visible ~ .sheet label.pill[for=n8]{{outline:2px solid var(--accent);outline-offset:3px;border-radius:6px}}
.rail{{grid-column:1;display:flex;flex-direction:column;gap:2px;background:none;border:none;
padding:0;margin:0;position:sticky;top:18px}}
.pane{{grid-column:2}}
.pill{{display:flex;align-items:center;gap:8px;font-size:13.5px;color:var(--mut);
padding:7px 10px;border-radius:8px;border:1px solid transparent;cursor:pointer}}
.pill .ct{{margin-left:auto}}
.pill .dot{{width:6px;height:6px;border-radius:50%;background:var(--fai);flex:none;margin-top:6px}}
.pill .ct{{font-size:12px;color:var(--fai)}}
.pill{{align-items:flex-start}}
.pill .pw{{flex:1;min-width:0}}
.pill .prow{{display:flex;align-items:center;gap:8px}}
.pill .prow .ct{{margin-left:auto}}
.pill .pdesc{{display:block;font-size:11px;color:var(--fai);line-height:1.3;margin-top:1px}}
/* The group promise sits on its OWN line under the group label — deliberate structure instead
   of a mid-phrase wrap ("what runs in / the path", founder screenshot 24 Aug). The dot ties the
   promise to its label; the label itself never wraps. */
.ngrp{{white-space:nowrap}}
.ngrp i{{display:block;font-style:normal;text-transform:none;letter-spacing:0;font-weight:400;
font-size:11px;color:var(--mut);margin-top:1px;white-space:normal}}
.csub{{margin:1px 0 0;font-size:12.5px;color:var(--mut)}}
/* The briefing strip — radar first, and the ONLY asks a machine cannot do for the operator. */
.brief{{display:flex;align-items:center;gap:14px;flex-wrap:wrap;padding:11px 16px;
border-bottom:1px solid var(--line);font-size:12.5px;color:var(--mut)}}
.brief .bcount b{{color:var(--ink);font-weight:650}}
.brief .bradar{{display:inline-flex;gap:6px;flex-wrap:wrap}}
.brief .bchip{{text-decoration:none;cursor:pointer}}
.brief .bneeds{{margin-left:auto}}
.brief .bneeds b{{color:var(--ink)}}
.brief .bask{{color:var(--acc-ink);font-weight:600;cursor:pointer;text-decoration:none}}
.brief .bask:hover{{text-decoration:underline}}
/* ---- TODAY (slice 1 of the reimagined shell) ---- */
.pill.pc{{align-items:center;padding:5px 10px;font-size:13px}}
.pill.pc .dot{{margin-top:0}}
.tverdict{{display:flex;align-items:baseline;gap:14px;flex-wrap:wrap;margin:2px 0 16px}}
.tverdict .th1{{font-size:22px;font-weight:650;letter-spacing:-.01em}}
.tverdict .tsub{{font-size:12.5px;color:var(--mut)}}
.tverdict .bradar{{margin-left:auto}}
.asks{{display:grid;grid-template-columns:repeat(auto-fit,minmax(270px,1fr));gap:10px;margin:0 0 18px}}
.ask{{border:1px solid var(--line-strong);border-radius:12px;padding:12px 14px;background:var(--card)}}
.ask .ak{{font-family:var(--mono);font-size:11px;letter-spacing:.07em;text-transform:uppercase;color:var(--fai)}}
.ask h5{{margin:3px 0 2px;font-size:14px;font-weight:650}}
.ask p{{margin:0 0 10px;font-size:12px;color:var(--mut)}}
.ask.calm{{border-style:dashed;border-color:var(--line);color:var(--mut);display:flex;
align-items:center;font-size:13px}}
/* A calm card is a FLEX ROW, so a bare `text <a>link</a>` loses the space between them — the
   browser drops whitespace BETWEEN flex items. Seen in the walk as "do yourself.Take them one at
   a time". Each calm card therefore wraps its sentence in one span, and its links wear the
   table's accent rather than the browser's default blue, which nothing else on this page uses. */
.ask.calm a{{color:var(--acc-ink);font-weight:600;text-decoration:none}}
.ask.calm a:hover{{text-decoration:underline}}
.albl{{display:inline-block;cursor:pointer}}
.fhead2{{font-family:var(--mono);font-size:11px;letter-spacing:.1em;text-transform:uppercase;
color:var(--fai);margin:0 0 6px}}
.ttable{{width:100%;border-collapse:collapse;font-size:13px}}
.ttable td{{padding:8px 10px 8px 0;border-top:1px solid var(--line);vertical-align:middle}}
.ttable .tmk{{width:34px}}
.ttable .id{{font-family:var(--mono);font-size:11px;color:var(--fai);display:block}}
.ttable .tact{{text-align:right}}
.ttable .tact a{{color:var(--acc-ink);font-weight:600;font-size:12.5px;text-decoration:none}}
/* Links are ink now (palette 2026-09-28), so the underline carries the affordance colour used to. */
body .brief .bask,body .ask.calm a,body .ttable .tact a,body .tgrp a,body .tll,body .clearf,body .whysum{{text-decoration:underline;text-underline-offset:2px}}
/* Calls per day (panel._calls_chart). Colour only for status: green checked, red blocked, amber not checked. */
.cchart{{margin:6px 0 16px;padding:12px 14px 10px;border:1px solid var(--line);border-radius:12px;background:var(--card)}}
.cchart svg{{display:block;width:100%;height:auto}}
.cchart .grid{{stroke:var(--line);stroke-width:1}}
.cchart .ax{{font:11px var(--mono);fill:var(--mut)}}
.cchart rect.ok{{fill:var(--ok)}} .cchart rect.bad{{fill:var(--bad)}} .cchart rect.warn{{fill:#E39B3A}}
.cchart figcaption{{display:flex;flex-wrap:wrap;gap:6px 18px;margin-top:6px;font-size:12px;color:var(--ink)}}
.cchart figcaption span{{display:inline-flex;align-items:center;gap:6px}}
.cchart figcaption i{{width:11px;height:11px;border-radius:3px;display:inline-block}}
.cchart figcaption i.ok{{background:var(--ok)}} .cchart figcaption i.bad{{background:var(--bad)}} .cchart figcaption i.warn{{background:#E39B3A}}
.cchart figcaption .dim{{color:var(--mut)}}
.cchart.empty{{color:var(--mut);font-size:13px}}
/* Findings grouped into issues (panel frows): a group lists its tools in a no-script disclosure. */
.itools summary{{cursor:pointer;font-weight:600;text-decoration:underline;text-underline-offset:2px}}
.itools ul{{margin:8px 0 2px;padding-left:18px;font-size:12.5px;line-height:1.8;columns:3 220px;column-gap:28px}}
.itools li{{break-inside:avoid}} .itools li .nm{{white-space:nowrap}}
tr.ilist>td{{padding-top:0;border-top:none}} tr.igrp>td{{border-bottom:none}}
/* Today's at-a-glance tiles (panel._today_tiles): status colour only, and only when non-zero. */
.ttiles{{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:10px;margin:12px 0 14px}}
.tile{{border:1px solid var(--line);border-radius:12px;padding:12px 14px;background:var(--card);min-width:0}}
.tile.wide{{grid-column:span 2}}
.tile .tl{{font-size:12px;color:var(--mut)}}
.tile .tv{{font-size:26px;font-weight:700;margin-top:4px;font-variant-numeric:tabular-nums}}
.tile .tn{{font-size:12px;color:var(--mut);margin-top:2px}}
.tile.ok .tv{{color:var(--ok)}}
.tile.warn{{background:var(--warn-bg);border-color:#F2DDB0}} .tile.warn .tv,.tile.warn .tl,.tile.warn .tn{{color:var(--warn)}}
.tile.bad{{background:var(--bad-bg);border-color:#EFC3BD}} .tile.bad .tv,.tile.bad .tl{{color:var(--bad)}}
@media (max-width:1100px){{.ttiles{{grid-template-columns:repeat(3,minmax(0,1fr))}}}}
.tgrp td{{background:var(--rail);font-family:var(--mono);font-size:11px;letter-spacing:.05em;
text-transform:uppercase;color:var(--mut);padding:6px 10px}}
.tgrp a{{color:var(--acc-ink);font-family:var(--sans);font-weight:600;text-transform:none;
letter-spacing:0;text-decoration:none;float:right}}
.grpband{{margin-top:10px;padding:5px 12px;border-radius:7px;background:var(--bad-bg);
color:var(--bad);font-family:var(--mono);font-size:11px;letter-spacing:.04em;
text-transform:uppercase;font-weight:600}}
.jstrip{{display:flex;align-items:center;gap:4px;flex-wrap:wrap;
margin:0 0 14px;padding:8px 12px;border:1px solid var(--line);border-radius:10px;
background:var(--card)}}
.jchip{{display:flex;align-items:center;gap:6px;font-size:12px;color:var(--mut);
padding:3px 10px;border-radius:99px;cursor:pointer}}
.jchip:hover{{background:var(--rail)}}
/* Unfinished setup is not an alarm (palette 2026-09-28): later steps are neutral, the next one
   amber, done green. Red is for blocked / needs you, never for "not done yet". */
.jchip .jdot{{width:7px;height:7px;border-radius:50%;background:var(--line-strong)}}
.jchip.now .jdot{{background:var(--warn)}}
.jchip.done .jdot{{background:var(--ok)}}
.jchip.done{{color:var(--fai)}}
details.cwrap{{margin-top:14px}}
details.cwrap>summary{{cursor:pointer;font-size:13.5px;font-weight:600;color:var(--mut);
padding:10px 14px;border:1px solid var(--line);border-radius:10px;background:var(--card);
list-style-position:inside}}
details.cwrap[open]>summary{{margin-bottom:10px}}
/* ROUND 2 — popups. Server detail: a centred modal over the dimmed, unmoved table; the scrim is
   a link, so closing needs no script. Small screens get a bottom sheet. */
.scrim{{position:fixed;inset:0;background:rgba(23,23,15,.32);z-index:40;cursor:default}}
.modal{{position:fixed;left:50%;top:50%;transform:translate(-50%,-50%);z-index:41;
width:min(680px,94vw);max-height:86vh;overflow:hidden;background:var(--card);
border:1px solid var(--line-strong);border-radius:18px;
box-shadow:0 24px 70px rgba(23,23,15,.30),0 2px 8px rgba(23,23,15,.12);
display:flex;flex-direction:column;animation:modalin .16s cubic-bezier(.16,1,.3,1)}}
@keyframes modalin{{from{{opacity:0;transform:translate(-50%,-46%) scale(.98)}}
to{{opacity:1;transform:translate(-50%,-50%) scale(1)}}}}
@media (prefers-reduced-motion:reduce){{.modal{{animation:none}}}}
.modal .side{{border:none;padding:0;display:flex;flex-direction:column;min-height:0}}
/* MODAL HEADER — a tinted identity band: the same coloured mark as the row it came from, the
   name over its id, the state pill, and a round close. This is what makes it a dialog, not a
   rectangle of text (founder, 24 Aug). */
.mhead{{display:flex;align-items:center;gap:12px;padding:16px 18px;
background:var(--rail);border-bottom:1px solid var(--line-strong)}}
.mhead .mtitle{{flex:1;min-width:0}}
.mhead h3{{margin:0;font-size:17px;font-weight:640;letter-spacing:-.01em;line-height:1.2}}
.mhead .id{{font-family:var(--mono);font-size:11.5px;color:var(--fai);display:block;
margin-top:1px;overflow-wrap:anywhere}}
.mmark{{width:38px;height:38px;border-radius:10px;display:grid;place-items:center;flex:none;
font-family:var(--mono);font-size:14px;font-weight:700;
background:var(--acc-soft);color:var(--acc-ink)}}
.mmark.ok{{background:var(--ok-bg);color:var(--ok)}}
.mmark.warn{{background:var(--warn-bg);color:var(--warn)}}
.mmark.bad{{background:var(--bad-bg);color:var(--bad)}}
.mmark.unv{{background:var(--rail);color:var(--mut)}}
.mmark.obs{{background:var(--rail);color:var(--mut);border:1px dashed var(--line-strong)}}
.mclose{{width:30px;height:30px;border-radius:50%;flex:none;display:grid;place-items:center;
font-size:20px;line-height:1;color:var(--mut);text-decoration:none;
border:1px solid var(--line-strong);background:var(--card);transition:all 140ms var(--ease)}}
.mclose:hover{{color:var(--ink);border-color:var(--mut)}}
/* Action bar under the header — the verbs sit on their own strip, not floating in the corner. */
.mactions{{display:flex;gap:8px;padding:12px 18px;border-bottom:1px solid var(--line);
background:var(--card)}}
.mactions .rowact,.mactions form{{display:inline-flex;gap:8px}}
.mbody{{padding:16px 18px 20px;overflow:auto;min-height:0}}
/* Stat grid — the metadata as a row of small tiles, not a bare two-column list. */
.statgrid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:8px;
margin:0 0 14px}}
.stat{{border:1px solid var(--line);border-radius:9px;padding:8px 10px;background:var(--page)}}
.stat .sl{{display:block;font-size:11px;letter-spacing:.06em;text-transform:uppercase;
color:var(--fai);margin-bottom:2px}}
.stat .sv{{display:block;font-size:13.5px;font-weight:600;font-variant-numeric:tabular-nums;
overflow-wrap:anywhere}}
@media (max-width:700px){{.modal{{left:0;right:0;bottom:0;top:auto;transform:none;width:auto;
max-height:90vh;border-radius:16px 16px 0 0;animation:none}}}}
/* Finished-action popup: a <details> that arrives OPEN only on the load right after completion
   (done=1); every later load renders it collapsed to the slim record. Dismissal is the native
   toggle; the once-only open is the one piece of state, carried by the URL, then scrubbed. */
details.amodal>summary{{list-style:none;cursor:pointer;font-size:12.5px;color:var(--mut);
padding:8px 12px;border:1px solid var(--line);border-radius:9px;background:var(--card);
display:flex;align-items:center;gap:8px}}
details.amodal>summary::-webkit-details-marker{{display:none}}
details.amodal>summary .aclose{{margin-left:auto;font-size:12px;color:var(--acc-ink)}}
details.amodal[open]>summary .aclose::after{{content:"Close"}}
details.amodal:not([open])>summary .aclose::after{{content:"View result"}}
/* NO SCRIM on a result popup — a full-viewport overlay here swallowed every click on the page
   ("none of the buttons are working", founder 24 Aug). The popup floats; the page stays live. */
details.amodal[open]>.abanner{{position:fixed;left:50%;top:50%;transform:translate(-50%,-50%);
z-index:41;width:min(560px,92vw);max-height:80vh;overflow:auto;margin:0;
border:1px solid var(--line-strong);border-radius:14px;
box-shadow:0 24px 70px rgba(23,23,15,.30),0 2px 8px rgba(23,23,15,.14)}}
@media (max-width:700px){{details.amodal[open]>.abanner{{left:0;right:0;bottom:0;top:auto;
transform:none;width:auto;border-radius:14px 14px 0 0}}}}
.ct.alert{{color:var(--bad);font-weight:600}}
#n0:checked~.sheet label[for=n0],#n1:checked~.sheet label[for=n1],
#n2:checked~.sheet label[for=n2],#n3:checked~.sheet label[for=n3],
#n4:checked~.sheet label[for=n4],#n5:checked~.sheet label[for=n5],
#n8:checked~.sheet label[for=n8],
#n6:checked~.sheet label[for=n6],#n7:checked~.sheet label[for=n7]{{background:var(--acc-soft);
color:var(--acc);font-weight:600;border-color:transparent}}
/* The active state highlights the NAME; the blurb stays quiet. Without this, the checked rule
   above bolds and tints the whole label, and the active blurb shouts (founder screenshot,
   24 Aug 14:39). Same id-level specificity so it wins over the rule above. */
#n0:checked~.sheet label[for=n0] .pdesc,#n1:checked~.sheet label[for=n1] .pdesc,
#n2:checked~.sheet label[for=n2] .pdesc,#n3:checked~.sheet label[for=n3] .pdesc,
#n4:checked~.sheet label[for=n4] .pdesc,#n5:checked~.sheet label[for=n5] .pdesc,
#n6:checked~.sheet label[for=n6] .pdesc,#n7:checked~.sheet label[for=n7] .pdesc,
#n8:checked~.sheet label[for=n8] .pdesc{{color:var(--fai);font-weight:400}}
#n0:checked~.sheet label[for=n0] .dot,#n1:checked~.sheet label[for=n1] .dot,
#n2:checked~.sheet label[for=n2] .dot,#n3:checked~.sheet label[for=n3] .dot,
#n4:checked~.sheet label[for=n4] .dot,#n5:checked~.sheet label[for=n5] .dot,
#n6:checked~.sheet label[for=n6] .dot,#n7:checked~.sheet label[for=n7] .dot,
#n8:checked~.sheet label[for=n8] .dot{{background:var(--acc)}}
.pane{{display:none}}
#n0:checked~.sheet #p0,#n1:checked~.sheet #p1,#n2:checked~.sheet #p2,
#n3:checked~.sheet #p3,#n4:checked~.sheet #p4,#n5:checked~.sheet #p5,
#n6:checked~.sheet #p6,#n7:checked~.sheet #p7,#n8:checked~.sheet #p8,
#n9:checked~.sheet #p9{{display:block}}
#n9:checked~.sheet label[for=n9]{{background:var(--acc-soft);color:var(--acc);font-weight:600;
border-color:transparent}}
/* BOUNDARIES (founder, 24 Aug): the card edge is drawn by its border, not implied by a blur —
   the old 40px shadow softened exactly the line it should have defined. Every card gets a
   HEADER BAND (tinted, hairline below) so where a panel starts is never ambiguous, and every
   in-card section (notes, filters, tables) sits between hairlines rather than floating. */
/* EACH PANE IS ITS OWN TILE (founder, 24 Aug): a firmer outline than the inner hairlines so the
   pane edge reads as a boundary at a glance, consistently across every tab. */
.card{{background:var(--card);border:1px solid var(--line-strong);border-radius:14px;
box-shadow:0 1px 2px rgba(35,42,38,.05),0 10px 26px rgba(35,42,38,.06);
overflow:hidden;margin-bottom:20px}}
.chead{{display:flex;align-items:center;gap:12px;padding:12px 16px;flex-wrap:wrap;
background:var(--rail);border-bottom:1px solid var(--line)}}
.chead h1{{margin:0;font-size:15px;font-weight:640;letter-spacing:-.01em}}
.tools{{margin-left:auto;display:flex;gap:8px;align-items:center;flex-wrap:wrap}}
.gbtn{{font:inherit;font-size:12px;padding:5px 11px;border:1px solid var(--line);
border-radius:8px;background:var(--card);color:var(--mut);text-decoration:none;
display:inline-block;
transition:border-color 160ms var(--ease),color 160ms var(--ease),transform 160ms var(--ease)}}
.gbtn:active{{transform:scale(.97)}}
.act-btn{{font:inherit;font-size:12px;font-weight:600;padding:5px 12px;
border:1px solid var(--acc);border-radius:8px;background:var(--acc);color:#fff;cursor:pointer;
transition:background 160ms var(--ease),transform 160ms var(--ease)}}
.act-btn:active{{transform:scale(.97)}}
.act-btn[disabled]{{opacity:.5;cursor:default}}
.act-btn.sm{{background:var(--card);color:var(--acc)}}
a.act-btn{{text-decoration:none;display:inline-block}}
.abar{{display:flex;flex-wrap:wrap;gap:8px;padding:0 16px}}
.abar.gtop{{grid-column:2;padding:0;margin:0 0 12px}}
.abar:empty{{display:none}}
.abanner{{width:100%;padding:10px 13px;border-radius:10px;font-size:12px;margin:0 0 13px;
border:1px solid var(--warn);background:var(--warn-bg);color:var(--warn)}}
.abanner.done{{border-color:var(--ok);background:var(--ok-bg);color:var(--ok)}}
/* A result is coloured by WHAT IT FOUND, never by the fact that it finished — `.done.bad` and
   `.done.warn` come after `.done` so they win. */
.abanner.done.warn{{border-color:var(--warn);background:var(--warn-bg);color:var(--warn)}}
.abanner.done.bad{{border-color:var(--bad);background:var(--bad-bg);color:var(--bad)}}
.arows{{width:100%;border-collapse:collapse;margin-top:10px;font-size:12px}}
.arows td{{padding:5px 8px;border-top:1px solid var(--line);vertical-align:top;
overflow-wrap:anywhere}}
/* A verify row's detail carries paths and pins — one unbreakable 90-character token widened the
   table past the 560px popup and the detail column scrolled sideways (founder, 09-03; measured
   in Chrome: table 659px in a 558px box). `anywhere` lets the token break and the table fit. */
.arows .fixit{{overflow-wrap:anywhere}}
.arows td.nm{{font-family:var(--mono);white-space:nowrap;width:1%}}
.fixit{{margin-top:5px;padding:5px 8px;border-left:2px solid var(--warn);
background:var(--warn-bg);color:var(--ink);font-size:12px;line-height:1.5}}
.nba{{display:flex;gap:8px;align-items:baseline;margin:0 16px 13px;padding:11px 13px;
border-radius:10px;font-size:13.5px;border:1px solid var(--line);background:var(--card)}}
.nba.ok{{border-color:var(--ok);background:var(--ok-bg);color:var(--ok)}}
.nba.warn{{border-color:var(--warn);background:var(--warn-bg);color:var(--warn)}}
.nba.bad{{border-color:var(--bad);background:var(--bad-bg);color:var(--bad)}}
.filters{{display:flex;align-items:center;gap:9px;padding:0 16px 13px;flex-wrap:wrap;margin:0}}
.fq{{font:inherit;font-size:12px;padding:6px 11px;border:1px solid var(--line);
border-radius:8px;background:var(--card);color:var(--ink);min-width:230px}}
.fq::placeholder{{color:var(--mut)}}
.filters select{{font:inherit;font-size:12px;padding:6px 11px;border:1px solid var(--line);
border-radius:8px;background:var(--card);color:var(--ink)}}
.filter-btn{{font:inherit;font-size:12px;padding:6px 11px;border:1px solid var(--line);
border-radius:8px;background:var(--card);color:var(--mut);cursor:pointer;
transition:border-color 160ms var(--ease),color 160ms var(--ease),transform 160ms var(--ease)}}
.filter-btn:active{{transform:scale(.97)}}
.clearf{{font-size:12px;color:var(--acc-ink)}}
.count{{margin-left:auto;font-size:12px;color:var(--mut)}}
.count b{{color:var(--ink);font-weight:600}}
.thead{{display:grid;grid-template-columns:var(--srow);gap:12px;align-items:center;
padding:9px 16px;background:var(--rail);border-top:1px solid var(--line);
border-bottom:1px solid var(--line);font-size:11.5px;letter-spacing:.09em;
text-transform:uppercase;color:var(--fai);font-weight:500}}
.row{{display:grid;grid-template-columns:var(--srow);gap:12px;align-items:center;
padding:11px 16px;border-bottom:1px solid var(--line)}}
.row:hover{{background:var(--srow)}}
.thead.s3,.row.s3{{grid-template-columns:minmax(180px,1.6fr) .9fr .5fr}}
.row.sel{{background:var(--acc-soft)}}
.who{{display:flex;align-items:center;gap:10px;min-width:0}}
a.who{{color:inherit;text-decoration:none}}
.split{{display:grid;grid-template-columns:minmax(0,1fr) 380px}}
.side{{border-left:1px solid var(--line);border-top:1px solid var(--line);padding:16px 16px 20px}}
.side h3{{margin:0;font-size:13.5px;font-weight:640}}
.shead{{display:flex;align-items:center;justify-content:space-between;gap:8px}}
.dacts{{margin-top:10px}}
.kv{{display:grid;grid-template-columns:auto 1fr;gap:7px 14px;margin:14px 0 0;font-size:12px}}
.kv dt{{color:var(--fai)}}
.kv dd{{margin:0;font-variant-numeric:tabular-nums}}
/* the drawer is 380px; a four-column tool table only fits with a fixed layout and wrapping
   names — without this, long tool names push the verdict columns past the card edge */
.side .mini{{table-layout:fixed}}
.side .mini th,.side .mini td{{font-size:11.5px;padding:5px 4px 5px 0}}
.side .mini th:first-child,.side .mini td:first-child{{overflow-wrap:anywhere}}
.side .mini .chip{{font-size:11.5px;padding:2px 7px}}
.side .mini .dim{{font-size:11.5px}}
.mark{{width:26px;height:26px;border-radius:7px;background:var(--acc-soft);color:var(--acc);
display:grid;place-items:center;font-size:11.5px;font-weight:700;flex:none}}
.who .nm{{font-family:var(--sans);font-weight:600;font-size:13.5px;display:block;
line-height:1.3}}
.who .id{{font-family:var(--mono);font-size:11.5px;color:var(--fai);display:block}}
.n{{text-align:right;font-variant-numeric:tabular-nums;font-size:13.5px}}
.n b{{font-weight:650}}
.n s{{text-decoration:none;color:var(--fai);font-size:12px}}
.chip{{display:inline-flex;align-items:center;gap:6px;font-size:12px;font-weight:550;
padding:3px 10px;border-radius:999px;white-space:nowrap;color:var(--mut);
background:var(--unv-bg)}}
.chip i{{width:5px;height:5px;border-radius:50%;background:currentColor;flex:none}}
.chip.mode{{background:transparent;border:1px solid var(--line)}}
/* Finding evidence trail: every reproduction attempt, opened by a GET link (no script). */
.tll{{margin-left:10px;font-size:12px;color:var(--acc-ink);text-decoration:none;white-space:nowrap}}
.tll:hover{{text-decoration:underline}}
.tlrow>td{{padding:0 0 14px 0;background:var(--acc-soft)}}
.tlbox{{margin:0 14px;padding:12px 14px;border:1px solid var(--line);border-radius:10px;
background:var(--card)}}
.tlhead{{font-size:12px;color:var(--mut);margin-bottom:8px}}
.tlt{{width:100%;table-layout:fixed}}
.tlt th{{font-size:11.5px}}
.tlt td{{vertical-align:top;padding:6px 8px;font-size:12px;overflow-wrap:anywhere}}
.tlfoot{{margin-top:8px;font-size:11.5px;overflow-wrap:anywhere}}
.tlnote{{margin-top:10px;padding:8px 10px;border-radius:8px;font-size:12px;
color:var(--warn);background:var(--warn-bg)}}
.mono{{font-family:var(--mono,ui-monospace,SFMono-Regular,Menlo,monospace)}}
code .nobr{{white-space:nowrap;overflow-wrap:normal;word-break:keep-all}}
code{{font-variant-ligatures:none}}
.chip.ok{{color:var(--ok);background:var(--ok-bg)}}
.chip.warn{{color:var(--warn);background:var(--warn-bg)}}
.chip.bad{{color:var(--bad);background:var(--bad-bg)}}
.chip.unv{{color:var(--unv);background:var(--unv-bg)}}
.chip.obs{{color:var(--unv);background:var(--unv-bg);border:1px dashed var(--line-strong)}}
.rowact{{display:inline-flex;gap:7px;justify-content:flex-end}}
.actwrap{{display:flex;gap:7px;justify-content:flex-end;flex-wrap:wrap;align-items:center}}
.actwrap .act-sm,.actwrap button{{white-space:nowrap}}
.dt,.wt{{display:block;font-size:11px;font-weight:400;color:var(--fai)}}
.row .dt,.row .wt{{white-space:nowrap}}
.cl-agents .ag{{font-style:normal;white-space:nowrap}}
/* .chip is the status pill — no-wrap. `.pill` is the NAV tab whose blurb MUST wrap; naming it
   here once painted every rail blurb as one endless line straight across the cards. */
.chip{{white-space:nowrap}}
/* A sentence-length chip (the Decisions severity) wraps: no-wrap pushed "calls still pass until
   you decide" past the card's edge (walk of 0.1.81). */
.chip.say{{white-space:normal;align-items:flex-start;border-radius:12px}}
.act-sm{{font:inherit;font-size:12px;padding:4px 11px;border:1px solid var(--line);
border-radius:8px;background:var(--card);color:var(--mut);cursor:pointer;
transition:border-color 160ms var(--ease),color 160ms var(--ease),transform 160ms var(--ease)}}
.act-sm:active{{transform:scale(.97)}}
.act-sm.warn{{border-color:var(--warn);color:var(--warn);margin-left:6px}}
.bars{{padding:2px 16px 16px}}
.bar{{display:flex;height:9px;border-radius:999px;overflow:hidden;background:var(--rail);
margin:2px 0 10px}}
.seg.blocked,.seg.findings{{background:var(--bad)}}.seg.changed,.seg.appeared{{background:var(--warn)}}
.seg.unverified{{background:var(--unv)}}.seg.baseline{{background:var(--ok)}}
/* OBSERVED reuses the unverified token, hatched — the palette is fixed (sage/cream + one orange),
   so a fifth tier gets a TEXTURE, not a sixth colour, and still reads as "less than baseline". */
.seg.observed{{background:repeating-linear-gradient(135deg,var(--unv) 0 4px,var(--rail) 4px 8px)}}
.legend{{display:flex;gap:16px;flex-wrap:wrap;font-size:12px;color:var(--mut)}}
.sw{{display:inline-block;width:8px;height:8px;border-radius:2px;margin-right:6px}}
.sw.blocked,.sw.findings{{background:var(--bad)}}.sw.changed,.sw.appeared{{background:var(--warn)}}
.sw.unverified{{background:var(--unv)}}.sw.baseline{{background:var(--ok)}}
.sw.observed{{background:repeating-linear-gradient(135deg,var(--unv) 0 3px,var(--rail) 3px 6px)}}
.legend b{{font-variant-numeric:tabular-nums}}
.cbar{{display:grid;grid-template-columns:150px minmax(0,1fr) auto;gap:12px;align-items:center;
margin:9px 0}}
.cbar .lb{{font-family:var(--mono);font-size:12px;color:var(--mut);overflow:hidden;
text-overflow:ellipsis;white-space:nowrap}}
.track{{height:9px;background:var(--rail);border-radius:999px;overflow:hidden}}
.fill{{height:100%;background:var(--acc);border-radius:999px}}
.cbar .vl{{font-size:12px;font-variant-numeric:tabular-nums;color:var(--ink)}}
table{{width:100%;border-collapse:collapse;font-size:13.5px}}
/* A wide table must scroll INSIDE the card, never be clipped by its overflow:hidden — the
   Findings table's last column was cut off with no way to reach it (founder's audit,
   2026-08-15). */
/* A wide table scrolls INSIDE its card — and the scroll must be VISIBLE and reachable.
   overflow:auto alone failed a real walk twice: macOS hides scrollbars until a horizontal
   gesture, a plain mouse wheel has no horizontal axis, so to a human the cut-off column
   simply did not exist ([FOUNDER] 2026-08-15: "it is not scrollable"). The scrollbar is
   therefore always painted when there is overflow, the region is keyboard-focusable
   (arrow keys scroll it), and a right-edge fade says "there is more" without words. */
/* Every table is a bounded TILE inset from the card edge — so a pane with two or three tables
   reads as two or three tiles, not one flat sheet (boundaries, 24 Aug). */
.tscroll{{overflow-x:auto;scrollbar-width:thin;scrollbar-color:var(--fai) var(--rail);
margin:0 16px 16px;border:1px solid var(--line);border-radius:10px}}
.tscroll table{{margin:0}}
/* Findings: the sentence under the class wraps; the hosts column wraps at a bounded width so
   six columns fit a 1014px pane instead of scrolling the severity chip off the edge. */
.fdetail{{color:var(--mut);font-size:12px;margin-top:3px;white-space:normal}}
/* Fixed layout: six columns share the pane by the colgroup, cells and chips wrap. Under auto
   layout a no-wrap chip and a hosts list set the column widths and the table ran 1267px in a
   1014px pane with the severity chip cut at the edge (re-walk, 2026-09-05). */
table.fx{{table-layout:fixed}}
table.fx td{{white-space:normal;overflow-wrap:anywhere;vertical-align:top}}
table.fx .chip{{white-space:normal;overflow-wrap:normal}}
table.fx .tll{{white-space:normal;margin-left:0}}
table.fx td.nm{{overflow-wrap:normal}}
/* Decisions (W18): at 1920px the auto-layout table ran 1036px in a 978px card and Approve was
   cut to "Ap". Fixed layout by the colgroup; a long server name breaks, and the two buttons wrap
   onto a second line inside their column instead of running past it. */
table.dec td.nm{{overflow-wrap:anywhere}}
table.dec .rowact{{display:flex;flex-wrap:wrap;justify-content:flex-start;gap:6px}}
table.dec .act-sm{{white-space:normal;margin-left:0}}
.tscroll thead th{{background:var(--rail)}}
.tscroll::-webkit-scrollbar{{height:8px}}
.tscroll::-webkit-scrollbar-track{{background:var(--rail);border-radius:999px}}
.tscroll::-webkit-scrollbar-thumb{{background:var(--fai);border-radius:999px}}
.tscroll::-webkit-scrollbar-thumb:hover{{background:var(--mut)}}
.tscroll:focus-visible{{outline:2px solid var(--accent);outline-offset:2px;border-radius:6px}}
.tscroll.more{{-webkit-mask-image:linear-gradient(90deg,#000 calc(100% - 36px),transparent);
mask-image:linear-gradient(90deg,#000 calc(100% - 36px),transparent)}}
/* Session log — mono, dated, bounded; colours come from the same state tokens as everything
   else so a warn line here matches a warn pill everywhere. */
#slog{{max-height:340px;overflow-y:auto;font-family:var(--mono);font-size:11.5px}}
.slrow{{display:flex;gap:10px;padding:4px 2px;border-bottom:1px solid var(--line);color:var(--mut)}}
.slrow:last-child{{border-bottom:none}}
.slwhen{{color:var(--fai);white-space:nowrap}}
.slok{{color:var(--ok)}}.slwarn{{color:var(--warn)}}.slbad{{color:var(--bad)}}
th{{font-size:11.5px;letter-spacing:.09em;text-transform:uppercase;color:var(--fai);
text-align:left;font-weight:500;padding:9px 16px;background:var(--rail);
border-top:1px solid var(--line);border-bottom:1px solid var(--line)}}
td{{padding:10px 16px;border-bottom:1px solid var(--line);vertical-align:middle}}
td.num{{text-align:right;font-variant-numeric:tabular-nums;width:60px}}
td{{line-height:1.45}}
.nm{{font-family:var(--mono);font-size:12px}}
.dim{{color:var(--mut)}}
.dd{{border-top:1px solid var(--line);border-bottom:1px solid var(--line);background:#FBFBFC;
padding:14px 16px}}
.ddgrid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px 20px;
font-size:12px;margin-bottom:12px}}
.ddgrid .k{{display:block;font-size:11.5px;letter-spacing:.09em;text-transform:uppercase;
color:var(--fai)}}
.ddh{{font-size:11.5px;letter-spacing:.09em;text-transform:uppercase;color:var(--fai);
font-weight:500;margin:14px 0 8px}}
.mini{{font-size:12px}}
.mini th{{background:none;border-top:none;padding:5px 0}}
.mini td{{padding:5px 0;background:none}}
.unobs{{background:var(--rail);border-radius:10px;padding:10px 12px;margin:0 0 8px;
font-size:12px;color:var(--mut);line-height:1.5}}
.note{{margin:13px 16px;padding:10px 12px;border-radius:10px;background:var(--rail);
border:1px solid var(--line);font-size:12px;color:var(--mut);line-height:1.5}}
.note.ok{{background:var(--ok-bg);color:var(--ok)}}
.note.warn{{background:var(--warn-bg);color:var(--warn)}}
.whysum{{cursor:pointer;color:var(--acc-ink);font-size:12px}}
.wby{{font-size:12.5px;color:var(--ink)}}
.wlbl{{font-size:11px;letter-spacing:.04em;text-transform:uppercase;color:var(--mut);margin-top:8px}}
.whymeans{{font-size:12.5px;color:var(--ink);max-width:60ch;margin-top:4px}}
.stalekey{{grid-column:1/-1;background:var(--bad);color:#fff;border-radius:10px;
padding:11px 16px;font-size:13.5px;font-weight:550;margin-bottom:14px}}
.stalekey code{{color:#fff}}
/* Same confusion class as a stale key — a walked page whose code is behind its checkout —
   warn-toned because reading it is fine; believing it current is not. */
.stalecode{{grid-column:1/-1;background:var(--warn-bg);color:var(--warn);border:1px solid
var(--warn);border-radius:10px;padding:11px 16px;font-size:13.5px;margin-bottom:14px}}
.stalecode code{{color:var(--warn)}}
/* In-place drill-downs (sessions, gateway principals): a row must OPEN, not dead-end. */
/* Agent x server tree (fleet root), drawn server-side as inline SVG. Tokens only, no new
   colour: the accent marks the ONE open branch and nothing else competes with it. */
.ftwrap{{overflow-x:auto;margin-top:10px}}
svg.ftree{{display:block;max-width:100%;height:auto}}
svg.ftree .tn rect{{fill:var(--card);stroke:var(--line);stroke-width:1}}
svg.ftree .tn:hover rect{{stroke:var(--acc-ink)}} svg.ftree .tnx:hover rect{{stroke:var(--line)}}
svg.ftree .tnsel rect{{stroke:var(--acc);stroke-width:1.6;fill:var(--acc-soft)}}
svg.ftree .tnbad rect{{stroke:var(--bad)}}
svg.ftree .tnt{{font:550 12.5px var(--mono,ui-monospace,SFMono-Regular,Menlo,monospace);
fill:var(--ink)}}
svg.ftree .tnm{{font:11px var(--mono,ui-monospace,SFMono-Regular,Menlo,monospace);fill:var(--mut)}}
svg.ftree .tn:focus-visible rect{{outline:2px solid var(--accent);outline-offset:2px}}
/* The branch. Drawn under the boxes because a line that crosses a node reads as a connection. */
svg.ftree .tbr{{fill:none;stroke:var(--line);stroke-width:1.2}}
svg.ftree .tdet text{{font:11px var(--mono,ui-monospace,SFMono-Regular,Menlo,monospace);fill:var(--acc-ink)}}
svg.ftree .tdet:hover text{{text-decoration:underline}}
.tfoot{{margin-top:10px;font-size:12px;color:var(--mut);line-height:1.45}}
.tbasis{{margin-top:12px}}
.sessdrill{{margin-top:4px}}
.sessdrill .mini{{margin-top:6px;font-size:12px}}
.sessdrill .mini th,.sessdrill .mini td{{padding:4px 8px;font-size:11.5px}}
.whyfull{{white-space:pre-wrap;font-size:12px;color:var(--mut);margin-top:6px;max-width:60ch;
line-height:1.5}}
/* A sub-section heading is the LABEL of the tile beneath it — the tile's own border draws the
   boundary now (boundaries pass, 24 Aug), so the heading is clean text, not a divider. */
h2{{font-size:11.5px;letter-spacing:.09em;text-transform:uppercase;color:var(--fai);
font-weight:500;margin:0;padding:16px 16px 8px}}
.gwrap{{padding:0 16px 13px}}
.gl{{display:inline-block;font-size:12px;padding:4px 11px;border:1px solid var(--line);
border-radius:8px;margin:0 5px 10px 0;color:var(--mut);cursor:pointer}}
.gt{{display:none;margin-bottom:8px}}
.gt td{{padding:6px 10px}}
#g0:checked~#gt0,#g1:checked~#gt1,#g2:checked~#gt2{{display:table}}
#g0:checked~label[for=g0],#g1:checked~label[for=g1],#g2:checked~label[for=g2]
{{color:var(--ink);border-color:var(--acc)}}
.cs{{display:none}}
#c0:checked~#cs0,#c1:checked~#cs1,#c2:checked~#cs2,#c3:checked~#cs3{{display:block}}
#c0:checked~label[for=c0],#c1:checked~label[for=c1],#c2:checked~label[for=c2],
#c3:checked~label[for=c3]{{color:var(--ink);border-color:var(--acc)}}
.cs .note{{margin:8px 0 0;padding:8px 10px}}
.cs .snip{{margin:0}}
.barcell span{{display:block;height:6px;background:var(--acc);opacity:.45;border-radius:999px}}
.fr{{padding:20px 16px 24px;max-width:620px}}
.fr h2{{margin:0 0 7px;border-top:none;padding:0;font-size:19px;font-weight:640;letter-spacing:-.02em;text-transform:none;
color:var(--ink)}}
.fr>p{{color:var(--mut);margin:0 0 20px;font-size:13.5px;max-width:62ch}}
.fr ol{{list-style:none;margin:0;padding:0;counter-reset:s}}
.fr li{{counter-increment:s;display:grid;grid-template-columns:26px 1fr;gap:12px;padding:14px 0;
border-top:1px solid var(--line)}}
.fr li::before{{content:counter(s);width:22px;height:22px;border-radius:7px;
background:var(--acc-soft);color:var(--acc);font-size:11.5px;font-weight:700;display:grid;
place-items:center}}
.fr b{{display:block;font-size:13.5px}}
/* the numbered pseudo-element is grid item 1; the description must stay in column 2 or it
   wraps one word per line inside the 26px number column (latent in the mockup's own CSS) */
.fr li span{{grid-column:2;color:var(--mut);font-size:12px}}
.jrny{{list-style:none;margin:0;padding:0 16px 14px}}
.jstep{{display:grid;grid-template-columns:1fr;gap:2px;padding:8px 0;border-bottom:1px solid var(--line)}}
.jstep:last-child{{border-bottom:0}}
.jstep b{{font-size:13.5px}}
.jstep span{{color:var(--mut);font-size:12px}}
.jstep i{{font-style:normal;color:var(--acc)}}
.jstep.done b{{color:var(--ok)}}
.jstep.now b{{color:var(--acc)}}
.jstep.todo b{{color:var(--fai)}}
code{{font-family:var(--mono);font-size:12px;background:var(--rail);padding:2px 6px;
border-radius:6px}}
.snip{{font-family:var(--mono);font-size:12px;background:var(--rail);margin:0 16px 13px;
padding:10px 12px;border-radius:10px;overflow-x:auto;white-space:pre}}
@media (hover:hover) and (pointer:fine){{
  .gbtn:hover,.filter-btn:hover,.act-sm:hover{{border-color:var(--acc);color:var(--acc)}}
  .act-btn:hover{{background:#1f2799}}
  .act-btn.sm:hover{{background:var(--acc-soft)}}
  tbody tr:hover td{{background:#FAFAFB}}
  .row:not(.sel):hover{{background:#FAFAFB}}
  a.who:hover .nm{{color:var(--acc)}}
}}
@media (prefers-reduced-motion:reduce){{
  .gbtn,.act-btn,.act-sm,.filter-btn{{transition:color 160ms,border-color 160ms}}
  .gbtn:active,.act-btn:active,.act-sm:active,.filter-btn:active{{transform:none}}
}}
@media (max-width:840px){{
  .sheet{{display:block}}
  .rail{{flex-direction:row;flex-wrap:wrap;position:static;background:var(--rail);
  border:1px solid var(--line);border-radius:10px;padding:4px;margin-bottom:14px}}
  .ngrp{{display:none}}
  .pill{{display:inline-flex}}
  .pill .ct{{margin-left:0}}
  .thead,.row{{grid-template-columns:minmax(140px,1.5fr) .8fr 1fr auto}}
  .thead.s3,.row.s3{{grid-template-columns:minmax(140px,1.5fr) .9fr .5fr}}
  .cl-agents,.cl-num{{display:none}}
  .split{{grid-template-columns:1fr}}
  .side{{border-left:none}}
}}
</style></head><body>
{_radio_tabs(tab)}
<div class="sheet">
  <div class="shead">{stale_banner}
  <div class="bhead"><img src="/brand.svg" alt="Nativerse" class="brandmark"><span class="brand">mcpgawk</span>
    <!-- WHICH BUILD AM I LOOKING AT. A running panel never reloads its code: on 2026-07-30 the
         founder read a 25-minute-old process three times and reported "nothing changed" —
         correctly, because that process predated the changes. -->
    <span class="bsub" title="when the code being served was last modified, and when this process started">
      local · this machine only · code {_esc(_CODE_AT)} · started {_esc(_STARTED)}</span></div>
  {'' if token else
   '<div class="ronote">Read-only view — this page holds the state but none of the controls. '
   'The action buttons live only on the tokened link (ending <code>?t=…</code>) that '
   '<code>mcpgawk panel</code> printed in your terminal. Reopen from there to act. '
   'That is deliberate: a bookmark or restored tab must not be able to drive this machine.</div>'}</div>
  <div class="rail">
    <label class="pill" for="n9"><span class="dot"></span><span class="pw"><span class="prow">Today{f'<span class="ct{" alert" if _asks_alarm else ""}">{_asks_n}</span>' if _asks_n else ''}</span><span class="pdesc">what needs you, and the fleet worst first</span></span></label>
    <label class="pill" for="n4"><span class="dot"></span><span class="pw"><span class="prow">History</span><span class="pdesc">the calls your agents made, newest first</span></span></label>
    <span class="ngrp">Detail <i>go deeper on demand</i></span>
    <label class="pill pc" for="n0"><span class="dot"></span>Servers <span class="ct">{len(classified) - sum(1 for _c in classified if (_c[1] or {}).get("_baseline_only"))}</span></label>
    <label class="pill pc" for="n6"><span class="dot"></span>Findings {_ct_fnd}</label>
    <label class="pill pc" for="n3"><span class="dot"></span>Decisions {_ct_dec}</label>
    <label class="pill pc" for="n1"><span class="dot"></span>Agents {_ct_agt}</label>
    <label class="pill pc" for="n7"><span class="dot"></span>Gateway</label>
    <label class="pill pc" for="n8"><span class="dot"></span>Monitor{_ct_mon}</label>
    <label class="pill pc" for="n2"><span class="dot"></span>Evidence</label>
    <label class="pill pc" for="n5"><span class="dot"></span>Trust</label>
  </div>
  <!-- ACTION FEEDBACK IS GLOBAL CHROME (25 Aug): a POST from ANY tab (keep/approve on
       Decisions, protect on Agents, the Gateway controls) reports HERE, visible wherever you
       are — the founder pressed Keep blocked and Approve on Decisions and saw nothing, because
       the banner used to live inside two specific panes only. -->
  <div class="abar gtop" id="action" data-live data-t="{token}">{_action_banner(action, token, fresh=fresh_action)}</div>
  {errs}
  {today_pane}
  <section class="pane" id="p0">
    {_sel_notice}
    {journey}
    {firstrun}
    <div class="card">
      <div class="chead"><h1>Servers</h1>
        <div class="tools">
        {_action_buttons(token, action)}
        <a class="gbtn" href="/export/servers.csv">Export .csv</a></div></div>
      {brief}
      {'' if token else
       '<div class="note">Read-only view — the state is open, the controls are not. The buttons '
       '(scan, verify, approve, protect) appear only through the link printed in the terminal '
       'that started the panel, which an agent that merely opens this page cannot supply. '
       'Lost the link? Restart <code>mcpgawk panel</code> and use the fresh one it prints.</div>'}
      {nba}
      {disc_problems}
      {cannot}
      {fleet_tree}
      <!-- Distinct class (cwrap ftable): a test pins the connect card below the fleet listing by
           searching for the first bare cwrap disclosure, so an identical wrapper here would
           satisfy that search while the card itself had moved. The rule still holds; this element
           is only made not to impersonate the one being checked. Note for whoever edits this
           comment: do not spell that element out literally here — a comment containing it is
           found by the same search, which is exactly how this went wrong once. -->
      <details class="cwrap ftable"{" open" if sel_active else ""}>
        <summary>Every server as one flat table</summary>
        {filterbar}
        {servers_table}
      </details>
    </div>
    <details class="cwrap">
      <summary>Connect your agent — one paste</summary>
      {_connect_card()}
    </details>
    <div class="card">
      <div class="chead"><h1>Coverage</h1></div>
      <div class="filters"><span class="count" style="margin-left:0">{cov_count}</span></div>
      <div class="bars">{coverage}
        <div class="ddh" style="margin-top:16px">watched per server · verify moves these bars</div>
        {cov_bars}</div>
      {vnote}
    </div>
  </section>

  <section class="pane" id="p6">
    <div class="card">
      <div class="chead"><h1>Findings</h1>
        <div class="tools"><a class="gbtn" href="/export/findings.csv">Export .csv</a></div></div>
      <div class="filters"><span class="count" style="margin-left:0">{fcount}{_issue_note}</span></div>
      <div class="note">First-party egress — a server reaching its own vendor API — is listed and
        folded, not hidden{_fp_note}; a detector that fires on normal traffic teaches you to ignore
        it.</div>
      <div class="tscroll" tabindex="0" role="region" aria-label="table, scrolls horizontally"><table class="fx"><colgroup><col style="width:14%"><col style="width:14%"><col style="width:30%"><col style="width:10%"><col style="width:18%"><col style="width:14%"></colgroup><thead><tr><th>server</th><th>tool</th><th>finding</th>
      <th>severity</th><th>what it contacted</th><th>reproduced</th></tr></thead>
      <tbody>{frows}</tbody></table></div>
    </div>
  </section>

  <section class="pane" id="p1">
    <div class="card">
      <div class="chead"><h1>Agents</h1>
        <div class="tools"><span class="count">{covered} of {count_noun(covered + uncovered, "server")} on an agent with the guard hook</span></div></div>
      {f'<div class="note">Every agent on this machine together, from the call log: {_esc(_agents_log.rstrip("."))}.</div>' if _agents_log else ''}
      <div class="tscroll" tabindex="0" role="region" aria-label="table, scrolls horizontally"><table><thead><tr><th>agent</th><th>coverage</th><th>servers</th><th>detail</th><th></th></tr>
      </thead><tbody>{arows}</tbody></table></div>
      <h2>sessions · one row per agent run</h2>
      <div class="tscroll" tabindex="0" role="region" aria-label="table, scrolls horizontally"><table><thead><tr><th>session</th><th>agent</th><th class="num">calls</th>
      <th class="num">{BLOCKED}</th><th class="num">servers</th><th>last</th></tr></thead>
      <tbody>{sess}</tbody></table></div>
      <h2>group by · {_esc(calls_window)}</h2>
      <div class="note">{_esc(zone_words())}</div>
      <div class="gwrap">{groups}</div>
      <h2>recent calls · the same {count_noun(len(calls), "call")} · arguments are never recorded</h2>
      <div class="tscroll" tabindex="0" role="region" aria-label="table, scrolls horizontally"><table><thead><tr><th>time</th><th>verdict</th><th>tool</th><th>agent</th><th>basis</th><th>why not checked</th></tr>
      </thead><tbody>{log}</tbody></table></div>
    </div>
  </section>

  <section class="pane" id="p2">
    <div class="card">
      <div class="chead"><div><h1>Evidence</h1><p class="csub">The receipts of every run: what was
        scanned or verified, when, and how it went — this is provenance, not findings.</p></div>{f'<div class="tools"><span class="count">{_esc(last_verify_words(d))}</span></div>' if d.get("verify_at") or d.get("last_verify_run") else ''}</div>
      <!-- Findings moved to their own screen (2026-07-31). Evidence keeps PROVENANCE — what ran,
           when, and how it went. Rendering the same findings in two places is two answers. -->
      <div class="note">Findings live on their own screen. This page is provenance: what ran, when,
        and how it went. <b>scan</b> = the surface was enumerated · <b>verify</b> = behaviour was
        exercised in the sandbox · <b>ok</b> = ran and found nothing · <b>findings</b> = something
        to review on Findings · <b>error</b> = the run itself failed · <b>fleet-wide</b> = every
        server, not one target.</div>
      <div class="tscroll" tabindex="0" role="region" aria-label="table, scrolls horizontally"><table><thead><tr><th>started</th><th>what</th><th>result</th><th>target</th></tr></thead>
      <tbody>{runs}</tbody></table></div>
    </div>
  </section>

  <section class="pane" id="p3">
    <div class="card">
      <div class="chead"><h1>Decisions</h1>
        <div class="tools"><span class="count">mcpgawk decide</span></div></div>
      <div class="filters"><span class="count" style="margin-left:0"><b>{len(pending)}</b> waiting on you</span></div>
      <div class="note">Approving moves trust, so it asks for the approval code. The code is shown
      only in the terminal where <code>mcpgawk panel</code> was started, never on a page. Review the
      change in Servers first — approval here is the same act as <code>mcpgawk decide</code>.</div>
      {f'<div class="note">{_esc(_hold.STANDING_LINE)}'
       + (f' {_esc(_hold.SOME_HOOKED_WORDS)}.' if _cover != _hold.COVER_ALL else '')
       + '</div>' if pending and _cover != _hold.COVER_NONE else ''}
      <div class="tscroll" tabindex="0" role="region" aria-label="table, scrolls horizontally"><table class="fx dec"><colgroup><col style="width:18%"><col style="width:44%"><col style="width:22%"><col style="width:16%"></colgroup><thead><tr><th>server</th><th>what changed</th><th>what the guard hook does</th>
      <th></th></tr></thead><tbody>{dec}</tbody></table></div>
    </div>
  </section>

  <!-- TRUST. A security product must be able to answer "where does this live and what actually
       ran" without the user reading our source. Every path is real and every backend is what the
       engine reported, not what a label claimed. -->
  <section class="pane" id="p5">
    <div class="card">
      <div class="chead"><div><h1>Trust</h1><p class="csub">Why you can believe this panel: which
        sandbox each server actually ran in, where every file lives on disk, and what this build
        is.</p></div>
        <div class="tools"><a class="gbtn" href="/export/calls.jsonl">Export .jsonl</a>
          <a class="gbtn" href="/export/calls.csv">Export .csv</a></div></div>
      <h2>what actually ran</h2>
      <div class="note">Per server, from the last behavioural run: which sandbox it actually ran in
        (<b>proxied-container</b> = full OS isolation · <b>proxy</b> = HTTP-only, weaker ·
        <b>none</b> = remote, cannot be sandboxed), how many of the tools it lists now a kept run
        watched, by name, and how many were deliberately not invoked — an untested tool is never a
        clean one.</div>
      <div class="tscroll" tabindex="0" role="region" aria-label="table, scrolls horizontally"><table><thead><tr><th>server</th><th>isolation used</th><th>tools watched</th>
      <th>not invoked</th></tr></thead><tbody>{isorows}</tbody></table></div>
      <h2>policy — what is enforced here, and its state on this machine now</h2>
      <div class="note">Five statements a security review maps to controls. Each names the
        mechanism that enforces it and what that mechanism is doing on THIS machine right now —
        never a percentage: a control that is off says off.</div>
      <div class="tscroll" tabindex="0" role="region" aria-label="table, scrolls horizontally"><table><thead><tr><th>policy</th><th>enforced by</th><th>on this machine now</th></tr></thead><tbody>{policyrows}</tbody></table></div>
      <h2>where everything lives</h2>
      <div class="note">Every store this product writes, by full path. Your servers, approvals and
        call log stay on your machine. Nothing about them is sent unless you ask for it
        (<code>mcpgawk push</code>, <code>--supply-chain</code>). Open them yourself; nothing here
        is asking to be trusted unread.</div>
      <div class="tscroll" tabindex="0" role="region" aria-label="table, scrolls horizontally"><table><thead><tr><th>what</th><th>path</th></tr></thead><tbody>{pathrows}</tbody></table></div>
      <h2>this build</h2>
      <table><tbody>
        <tr><td class="nm">code last modified</td><td class="dim">{_esc(_CODE_AT)}</td></tr>
        <tr><td class="nm">panel started</td><td class="dim">{_esc(_STARTED)}</td></tr>
      </tbody></table>
      <div class="note" style="margin-top:13px">The call log downloads as
        <a href="/export/calls.jsonl">calls.jsonl</a> · <a href="/export/calls.csv">calls.csv</a>
        (saved as mcpgawk-log.jsonl and mcpgawk-log.csv): every call your agents made, not the
        tables on this page. An empty table here is not a clean bill of health.</div>
    </div>
  </section>

  <section class="pane" id="p4">
    <div class="card">
      <div class="chead"><h1>Activity</h1>
        <div class="tools"><a class="gbtn" href="/export/calls.jsonl">Export .jsonl</a>
          <a class="gbtn" href="/export/calls.csv">Export .csv</a></div></div>
      {_hook_watch_notes(d)}<div class="note regime">{_esc(regime_sentence(_act_regime))}</div>
      <div class="filters"><span class="count" style="margin-left:0">{_activity_headline(act_summary)}
        · {_esc(blocked_sentence(_blocked))}</span> <span class="count">{_esc(_span)}</span></div>
      {_calls_chart(_calls_series)}
      <h2>Blocked calls, with the full reason</h2>
      <div class="tscroll" tabindex="0" role="region" aria-label="table, scrolls horizontally"><table><thead><tr><th>when</th><th>agent</th><th>server.tool</th><th>decision</th>
      <th>basis</th><th>what happened</th></tr></thead><tbody>{acts_notable}</tbody></table></div>
      <h2>{_esc(_record_head)}</h2>
      <div class="note">{_esc(_record_note)} {_esc(zone_words())}</div>
      <div class="note">Tool arguments are never recorded — the log is metadata, so it can never
      become the richest secret on your disk. <b>When</b> · <b>agent</b> (how &amp; who) ·
      <b>server.tool</b> (what &amp; where) · <b>decision</b> &amp; <b>basis</b> (why).</div>
      <div class="tscroll" tabindex="0" role="region" aria-label="table, scrolls horizontally"><table><thead><tr><th>when</th><th>agent</th><th>server.tool</th><th>decision</th>
      <th>basis</th><th>why</th></tr></thead><tbody>{acts_full}</tbody></table></div>
    </div>
  </section>

  <section class="pane" id="p7">
    <div class="card">
      <div class="chead"><h1>Gateway</h1></div>
      {gwpane}
    </div>
  </section>

  <section class="pane" id="p8">
    <div class="card">
      <div class="chead"><h1>Monitor</h1></div>
      {monpane}
    </div>
    <div class="card">
      <div class="chead"><h1>Session log</h1>
        <div class="tools"><span class="count">live — updates as things happen</span></div></div>
      <div class="note">Runs, monitor sweeps, alerts and archived evidence, newest first — the
      same record <code>runs.db</code>, <code>monitor.db</code> and <code>verify-runs/</code>
      hold, streamed here while this page is open.</div>
      <div id="slog">{slog}</div>
    </div>
  </section>
</div>
</body></html>"""


# --------------------------------------------------------------------------------------------- #
# THE API. The panel is a frontend over this, not a report that happens to be HTML.
#
# Why this exists as a separate layer: the first cut rendered a string from `collect()` and served
# it. That is a report. It had a "re-scan" chip that looked like a button and did nothing — the
# exact "capability that looks present and does nothing" pattern this product exists to remove, and
# which I had criticised in an adapter an hour earlier. A frontend needs a CONTRACT: something it
# can poll, and something it can act against.
#
# Every value here is JSON-serialisable and comes from the module that owns it. This adds no
# derivation of its own; `state()` is `collect()` made transportable.
# --------------------------------------------------------------------------------------------- #

def state(d: dict[str, Any] | None = None) -> dict[str, Any]:
    """The whole panel payload, JSON-safe. One request, because the panel has one view of the
    machine and splitting it into six endpoints would let them disagree mid-refresh.
    `d` lets a caller that already ran `collect()` (status --json) reuse it."""
    d = d if d is not None else collect()
    store = d.get("store") or {}
    servers = store.get("servers") or {}
    entries = d.get("entries") or {}
    calls = d.get("recent_calls") or []

    items = []
    for name, entry in entries.items():
        if not isinstance(entry, dict):
            continue
        key = next((k for k, v in servers.items()
                    if name in ((v or {}).get("aliases") or [])), None)
        det = (server_detail(store, key, d.get("fleet_calls") or [],
                             names=record_names(d, name, key)) if key else None)
        items.append({
            "name": name, "key": key, "tier": shown_tier(_classify(name, key, d)),
            # The hold source's state for a changed server (hold.py), as /api/state gives it.
            "hold": _hold_of(key, d),
            "kind": "local" if entry.get("command") else "remote",
            "clients": list(entry.get("_clients") or []),
            "tools": len(det["current_tools"]) if det else None,
            "approved_tools": len(det["approved_tools"]) if det else None,
            # The same adds and removes the Servers row prints (tool_delta), never their net.
            "tools_added": len(tool_delta(det)[0]) if det else None,
            "tools_removed": len(tool_delta(det)[1]) if det else None,
            "calls_seen": det["calls_seen"] if det else 0,
            "calls_by_tool": det["calls_by_tool"][:8] if det else [],
            "cost_index": det["cost_index"] if det else None,
            "transport": det["transport"] if det else None,
            "protocol": det["protocol"] if det else None,
            "snapshots": det["snapshots"] if det else 0,
            "measured_at": det["measured_at"] if det else None,
            "aliases": det["aliases"] if det else [],
            "observed": name in (d.get("observed") or {}),
        })
    order = {t: i for i, (t, _, _) in enumerate(TIERS)}
    items.sort(key=lambda r: (order.get(r["tier"], 9), r["name"]))

    by_hour: dict[str, int] = {}
    for c in calls:
        by_hour[str(c.get("ts", ""))[:13]] = by_hour.get(str(c.get("ts", ""))[:13], 0) + 1

    from . import baseline as _b
    return {
        "generated_at": _now(),
        "servers": items,
        "tiers": [{"id": t, "label": lbl, "why": why} for t, lbl, why in TIERS],
        # Servers, not config names: the chips' own counts (tier_servers, X5).
        "counts": {t: len(v) for t, v in tier_servers(
            [(i["name"], {}, i["key"], i["tier"]) for i in items], d).items()},
        # FIVE values: `_agent_rows` yields (client_key, label, state, count, detail). Unpacking
        # four raised ValueError on any machine that has an agent at all — which is every machine
        # this payload is for. The client key is carried rather than dropped: it is what a Protect
        # action has to send back, and labels are display-only.
        "agents": [{"client": client, "label": lbl, "state": st, "servers": n, "detail": det}
                   for client, lbl, st, n, det in _agent_rows(d)],
        "activity": d.get("activity") or {},
        "series": [by_hour[k] for k in sorted(by_hour)][-24:],
        "calls": [{k: c.get(k) for k in ("ts", "decision", "server", "tool", "adapter", "basis")}
                  for c in calls[:50]],
        "breakdown": {k: v for k, v in call_breakdown(calls).items()},
        "runs": [{"started_at": str(getattr(r, "started_at", "")), "kind": _run_kind(r),
                  "status": getattr(r, "status", ""), "target": getattr(r, "target", "") or "",
                  "run_id": getattr(r, "run_id", "")} for r in (d.get("runs") or [])],
        "pending": list(d.get("pending") or []),
        "appeared": sorted(d.get("appeared") or {}),
        "verify_blocked": d.get("verify_blocked"),
        # The UI must know whether an action is POSSIBLE before it offers it. A button that is
        # rendered and then refuses is the thing this layer exists to stop.
        # ONE call: since 2026-11-06 the gate walks the process table (`ps`), and this payload is
        # rebuilt on every state poll. Dict displays evaluate left to right, so both keys see it.
        "can_act": (_act_blocked := _b.approval_blocked_reason()) is None,
        "act_blocked_reason": _act_blocked,
        "errors": d.get("errors") or {},
    }


def _now() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _elapsed(stamp: object) -> str:
    """"1m 12s" since an ISO-8601 Z stamp — a MOVING clock for a running action, distinct from
    _ago's past-tense phrasing. "0s" rather than a guess when unparseable."""
    from datetime import datetime, timezone
    if not isinstance(stamp, str) or not stamp:
        return "0s"
    try:
        when = datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return "0s"
    secs = max(0, int((datetime.now(timezone.utc) - when).total_seconds()))
    return f"{secs}s" if secs < 60 else f"{secs // 60}m {secs % 60:02d}s"


def run_scan(only: str | None = None, launch: bool = False) -> dict[str, Any]:
    """Trigger a real re-scan. Returns {ok, message}. `only` names ONE server (a row action —
    "Scan it" on /next); None is the fleet button. `launch` is True only when the form that
    posted carried the consent sentence for launching a local server (the /next kind-4 card).

    Runs the SAME entry point the CLI does — `mcpgawk scan --track` in a subprocess — rather than
    reaching into the scan internals. A second scan path is a second answer, and this repo has paid
    for several of those. Subprocess rather than in-process because a scan can take a while; the
    panel must not block its own event loop on it.

    NO `--yes`. A GUI button must NEVER auto-launch every local server: some are OAuth proxies
    (mcp-remote) that block forever waiting for interactive browser auth, so `--yes` from a
    background thread hangs indefinitely (shipped in 0.1.20, hit immediately). Launching a local
    server runs its code and is a consent decision — that belongs to the front door `mcpgawk` in
    a terminal, never to a button. Without `--yes` the scan default-denies local launches and
    completes in seconds: it refreshes remote servers and re-reads what is already known.

    ONE NAMED LOCAL SERVER IS THE EXCEPTION (2026-09-07, [CLAUDE-PROPOSED]). "Scan it" on /next
    posts a single key from a card that says, in so many words, "Launches it once on this
    machine — the same as your agent running it": that click IS the consent, for that server,
    the way the sign-in button already runs `scan --only <name> --sign-in --yes`. The card sends
    `launch=1`; a key posted by any other form gets `--only` and no `--yes`, so the consent lives
    in the code, not only in the docstring. Until now the posted key was ignored, the fleet
    scanned without `--yes`, and a local never-measured server could not clear from the very
    button offered for it. OAuth proxies (mcp-remote) are `_auth_shaped` and served as sign-in
    items, never as this card; the 120s timeout still bounds a launch that blocks.
    """

    import subprocess
    import sys as _sys
    argv = [_sys.executable, "-m", "mcpgawk.cli", "scan", "--track"]
    local = False
    if only:
        argv += ["--only", only]
        try:
            from . import discover as _disc
            local = bool((_disc.discover_servers().get(only) or {}).get("command"))
        except Exception:                          # noqa: BLE001 — unknown = not launched
            local = False
        if local and launch:
            argv.append("--yes")
    try:
        # stdin=DEVNULL IS LOAD-BEARING, not tidiness. Without it the child inherits the terminal
        # the panel was launched from, so `consent.py` sees `sys.stdin.isatty()` is True, prints
        # "Launch these N local servers? [y/N]" to a stderr WE ARE CAPTURING, and blocks on a reply
        # nobody can type. The scan then sits there until the timeout below fires. That is the
        # founder's original "Running scan… gets stuck" report — and removing `--yes` in 0.1.20
        # created it, while that commit claimed the scan "completes in seconds". It was never run
        # through the button. With no stdin, consent takes its non-interactive default-deny path:
        # remote servers refresh, local ones are not launched, seconds not minutes.
        # UTF-8 because the child writes it whatever the locale is (console.utf8_streams). Read in
        # the locale's encoding, a cp1252 or Latin-1 machine garbled the result or raised here, on
        # the background thread, and the page never showed how the scan ended.
        proc = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=120)
    except subprocess.TimeoutExpired:
        return {"ok": False, "message": (f"scan of {only} timed out (120s) — it may be waiting on a "
                                         "browser sign-in or not responding; run `mcpgawk scan "
                                         f"--only {only} --yes` in a terminal to watch it" if only else
                                         "scan timed out (120s) — a server may be unresponsive; "
                                         "run `mcpgawk` in a terminal to scan local servers with consent")}
    except OSError as exc:
        return {"ok": False, "message": f"could not start a scan: {exc}"}
    # A scan exits non-zero when it FOUND something. That is not a failure of the scan.
    ok = proc.returncode in (0, 1)
    if not ok:
        return {"ok": False,
                "message": (proc.stderr or "scan failed").strip().splitlines()[-1][:200]}
    if only:
        # "recorded" is READ BACK from the store, never inferred from the exit code: a scan can
        # exit 0 having launched nothing (consent default-deny, an entry the CLI could not find).
        rec = None
        try:
            from . import history as _h
            _st = _h.load()
            _key = _h.resolve(_st, only)
            rec = _h.last(_st, _key) if _key else None
        except Exception:                          # noqa: BLE001 — unreadable store = not recorded
            rec = None
        if not rec:
            tail = (proc.stderr or proc.stdout or "").strip().splitlines()
            return {"ok": False, "level": "warn",
                    "message": (f"scan of {only} finished but nothing was recorded for it"
                                + (f" — {tail[-1][:160]}" if tail else "")
                                + ("" if launch or not local else
                                   "; a local server is launched only with your consent"))}
        n = sum(1 for k in (rec.get("items") or {}) if str(k).startswith("tool."))
        return {"ok": True,
                "message": (f"scanned {only} — launched once on this machine with your consent; "
                            f"{n} tool(s) recorded as its baseline" if local and launch else
                            f"scanned {only} — {n} tool(s) recorded as its baseline")}
    return {"ok": True,
            "message": ("rescanned — remote servers refreshed. Local servers are launched only "
                        "from `mcpgawk` in a terminal, with your consent.")}


#: Shared state for a background action (scan/verify), so the page can show "running…" and then
#: the result without the request that started it blocking for the whole minute-plus it takes.
#: Identity of THIS running process, so the page can answer "am I looking at what I just built?".
#:
#: NOT the package version. `mcpgawk.__version__` resolves through importlib.metadata, which reads
#: the INSTALLED dist-info — and in a source checkout that is whatever was last `pip install`-ed.
#: On 2026-07-30 it reported v0.1.8 while pyproject said 0.1.20 and the code being served was newer
#: than both. A build indicator exists to be trusted; populating it from a number already known to
#: be wrong is worse than having none. (Same stale metadata makes the CLI's upgrade nag advise
#: users toward an OLDER build than the one they are running.)
#:
#: The truthful answer is the mtime of the code actually loaded: it is correct for a wheel install,
#: an editable install and a bare checkout alike, and it moves the moment the file does.
def _open_in_browser(url: str) -> None:
    """One place the panel hands a URL to a browser (tests replace it). The URL sits in a process
    command line other users can list, so it never carries the token (W32, 2026-11-22)."""
    import webbrowser
    webbrowser.open(url)


#: Reading needs the panel's code too (W32; FOUNDER 2026-11-22). Static assets carry no data.
_OPEN_PATHS = frozenset({"/brand.svg", "/panel.js"})
_READ_REFUSED = (b"<!doctype html><meta charset=utf-8><title>mcpgawk panel</title>"
                 b"<p>This page needs the panel's code. Open the panel from the link "
                 b"<code>mcpgawk panel</code> printed in your terminal.</p>")


def panel_urls(port: int, token: str) -> tuple[str, str]:
    """(the dashboard, the page `mcpgawk panel` OPENS). Since 2026-09-07 [FOUNDER "go ahead" on
    (r)] the browser lands on /next — the one-decision screen — and the dashboard stays one link
    away in its footer; the terminal prints both. Both carry the full session token."""
    base = f"http://127.0.0.1:{port}"
    return f"{base}/?t={token}", f"{base}/next?t={token}"


def _build_identity() -> tuple[str, str]:
    from datetime import datetime
    try:
        # The newest module, not this file: the guard changed on 30 Dec 2026 and the page said 29 Dec.
        newest = max(f.stat().st_mtime for f in Path(__file__).parent.glob("*.py"))
        code_at = datetime.fromtimestamp(newest).strftime("%d %b %H:%M")
    except (OSError, ValueError):                   # noqa: BLE001 - identity must never break the page
        code_at = "?"
    # With its date: a panel left running reads "started 16:06:15" on another day (W12).
    return code_at, datetime.now().strftime("%Y-%m-%d %H:%M:%S")


_CODE_AT, _STARTED = _build_identity()


def _staleness_note(module_file: Path | None = None) -> str:
    """A loud line when this INSTALL is older than the source checkout it was built from.

    [FOUNDER] 2026-08-15: a full release-gate walk drove an install 12 hours behind the
    checkout — palette, redirects and scroll fixes all existed and none were on the walked
    page, and nothing said so. Dev-machine only by construction: the uv tool receipt records
    the source directory it was built from; a customer install has no checkout on disk and a
    checkout run has no receipt above it, so both render nothing. Never breaks the page.
    """
    try:
        me = (module_file or Path(__file__)).resolve()
        receipt = next((p / "uv-receipt.toml" for p in me.parents
                        if (p / "uv-receipt.toml").is_file()), None)
        if receipt is None:
            return ""
        import re as _re
        m = _re.search(r'directory\s*=\s*"([^"]+)"', receipt.read_text(encoding="utf-8"))
        if not m:
            return ""
        src = Path(m.group(1)) / "src" / "mcpgawk"
        if not src.is_dir():
            return ""
        newest_src = max((f.stat().st_mtime for f in src.glob("*.py")), default=0.0)
        here = me.parent
        newest_installed = max((f.stat().st_mtime for f in here.glob("*.py")), default=0.0)
        behind = newest_src - newest_installed
        if behind < 60:
            return ""
        hours, mins = int(behind // 3600), int(behind % 3600 // 60)
        age = f"{hours}h {mins}m" if hours else f"{mins}m"
        return (f'<div class="stalecode">This install is <b>{age} behind its source '
                f'checkout</b> — the page you are walking predates the newest code in '
                f'{_esc(str(src.parent.parent))}. Reinstall to walk current code: '
                f'<code>uv tool install --force --reinstall --no-cache {_esc(m.group(1))}</code>'
                f'</div>')
    except Exception:  # noqa: BLE001 — a freshness hint must never break the page
        return ""


class _ActionState(dict):
    """The action banner's state, with URL credentials masked ON THE WAY IN.

    A configured server URL can carry its own key (`…/mcp?clientId=…&apiKey=…`, the shape a hosted
    MCP server actually uses and the shape one server on this machine has). Several action paths
    echo that URL into a message without meaning to: `subprocess.TimeoutExpired` stringifies to the
    WHOLE command line, and a sign-in timeout is the expected case, not an exotic one — the OAuth
    flow waits 330s for a human who may simply walk away. That message is rendered on the page AND
    persisted to disk by `_persist_action`, so it outlives the terminal.

    The gate is on the WRITE, not on the thirteen callers. A rule that lives in one caller is not a
    rule — this repo has paid for that shape repeatedly, most recently when the failure ladder
    printed a key that `redact_url` already knew how to mask. Every `update()` and every item
    assignment goes through the same scrub, including a state restored from disk, so a future
    action inherits the redaction without having to remember it.
    """

    #: Free-text fields a human reads. Masked with `redact_urls_in_text`, which keeps the host and
    #: the parameter names visible — an operator still has to be able to see WHICH server failed.
    #: `login_url` is deliberately NOT here. It is a one-time authorisation request the human must
    #: open verbatim; masking its query would hand over a broken link — and it carries a PKCE
    #: challenge and client id, which are public by construction, not secrets.
    _TEXT_FIELDS = ("message", "label", "notice")

    @staticmethod
    def _mask(text: str) -> str:
        """URL credentials first, then bare credential shapes.

        Until the 2026-08-13 sweep this masked URLs ONLY. The Playground takes ARGUMENTS typed by
        the user (`{"token": "sk-live-…"}`) and echoes a parse failure straight into this banner,
        and a pasted agent key is not a URL — so the one shape a human is most likely to hand the
        panel was the one shape the gate did not cover.

        Order is load-bearing and safe: `redact_url` leaves `apiKey=***`, which is too short for the
        prose redactor to re-match, so the readable masked URL survives the second pass.
        """
        from .redact import redact, redact_urls_in_text
        return redact(redact_urls_in_text(text) or "") or ""

    @staticmethod
    def _scrub(key: str, value: Any) -> Any:
        if key in _ActionState._TEXT_FIELDS and isinstance(value, str):
            return _ActionState._mask(value)
        if key == "rows" and isinstance(value, list):
            # Rows carry per-server `detail` and fix text down the same pipe to page and disk.
            return [{k: (_ActionState._mask(v) if isinstance(v, str) else v) for k, v in r.items()}
                    if isinstance(r, dict) else r for r in value]
        return value

    def __setitem__(self, key: str, value: Any) -> None:
        super().__setitem__(key, self._scrub(key, value))

    def update(self, *args: Any, **kwargs: Any) -> None:       # type: ignore[override]
        for key, value in dict(*args, **kwargs).items():
            self[key] = value


_ACTION: dict[str, Any] = _ActionState(
    {"running": False, "label": "", "message": "", "rows": [], "at": ""})


def _begin_action(label: str) -> None:
    """Stamp a new action's label and CLEAR every field the previous action left behind.

    Driven live 2026-08-14: after a kite sign-in, every later banner still carried "Open the
    sign-in page" (the stale login_url), and the synchronous actions never set a label at all —
    "Start monitoring" reported its result under the headline "login-configure · __nosuch__".
    A banner that mixes two actions' state is wrong twice at once."""
    _ACTION.update(label=label, message="", rows=[], notice="", level="",
                   secret="", snippet="", login_url="", setup_text="", setup_key="",
                   signin_pending="", need_code=None, at=_now())


def _open_login_in_browser(url: str) -> None:
    """The panel runs on the operator's own machine, so a sign-in link OPENS THE BROWSER ITSELF —
    rendering only a link was a CLI habit ("it is just providing the link", founder 25 Aug). The
    banner keeps the link as the fallback for a blocked popup or an unusual default browser."""
    if not url or os.environ.get("MCPGAWK_NO_BROWSER"):
        return
    try:
        import threading
        import webbrowser
        threading.Thread(target=lambda: webbrowser.open(url), daemon=True).start()
    except Exception:                              # noqa: BLE001 — the link on the banner remains
        pass


#: The last completed action, kept ON DISK. `_ACTION` is in-memory, so restarting the panel erased
#: the result of a five-minute verify — the founder restarted three times and each time the page
#: went blank of everything he had just run. A result that vanishes when the process does is not a
#: record. Never stores `running`: a result is only ever persisted once it has finished.
def behaviour_profile_path() -> Path:
    """Where VERIFY writes what it observed, and everything else reads it.

    An env override exists for the same reason MCPGAWK_HISTORY and MCPGAWK_RUNS have one: without
    it the test suite writes to the developer's REAL profile. conftest's
    `_never_touch_real_home_state` was written on 2026-07-27 after exactly that happened to the
    enforce audit log, but this path was hardcoded and so slipped through the guard — every full
    suite run silently overwrote the founder's observed-behaviour data, twice diagnosed as a
    mystery writer before the cause was found on 2026-07-31.
    """
    override = os.environ.get("GAWK_BEHAVIOUR_PROFILE")
    return Path(override) if override else state_home.gawk_dir() / "behaviour.json"


def _action_store() -> Path:
    return behaviour_profile_path().parent / "last-action.json"


def _persist_action() -> None:
    try:
        path = _action_store()
        path.parent.mkdir(parents=True, exist_ok=True)
        # `login_url` and `setup_text`/`setup_key` are intentionally absent: one-time sign-in
        # state has no business outliving the run in a file - a stale link or keypair block would
        # invite the human to act on a dead flow.
        keep = {k: _ACTION.get(k) for k in ("label", "message", "rows", "level", "at")}
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(keep), encoding="utf-8")
        tmp.replace(path)                          # atomic: never leave a half-written result
    except (OSError, TypeError, ValueError):
        pass                                       # a read-only HOME must not break the action


def load_last_action() -> None:
    """Restore the last completed action into _ACTION, if nothing has run in this process yet."""
    if _ACTION.get("running") or _ACTION.get("message"):
        return
    try:
        path = _action_store()
        if not path.is_file():
            return
        saved = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(saved, dict):
            _ACTION.update({k: saved.get(k) for k in ("label", "message", "rows", "level", "at")
                            if saved.get(k) is not None})
    except (OSError, ValueError):
        pass
_ACTION_LOCK: Any = None
#: The ONE press kept while an action runs — kind, target, value, label (see _run_action_bg).
_QUEUED: dict[str, Any] = {}


def _run_action_bg(kind: str, target: str | None = None,
                   value: str | None = None) -> None:
    """Run a long action (scan/verify) in the background, recording its state for the page.

    Never raises: a control panel whose own action button crashes the server is worse than one
    that reports the failure. The result lands in _ACTION for the next page render to show.
    """
    import threading
    global _ACTION_LOCK
    if _ACTION_LOCK is None:
        _ACTION_LOCK = threading.Lock()
    with _ACTION_LOCK:
        if _ACTION["running"]:
            # One at a time — and a press during a run is KEPT, not dropped. It used to be
            # recorded as "queued" and then forgotten: the person had to notice, wait, and press
            # again (founder, 2026-09-07: pressed figma's Sign in while robinhood's was stuck).
            # A queue of one: the latest press starts the moment the running action ends.
            wanted = f"{kind} · {target}" if target else kind
            was = _QUEUED.get("label")
            _QUEUED.clear()
            _QUEUED.update(kind=kind, target=target, value=value, label=wanted)
            _ACTION.update(notice=f"‘{wanted}’ will start as soon as {_ACTION['label']} finishes "
                                  f"({_elapsed(_ACTION.get('at'))} so far)"
                                  + (f" — it replaces the queued ‘{was}’" if was and was != wanted else "")
                                  + ". One action at a time.")
            return
        _begin_action(f"{kind} · {target}" if target else kind)
        _ACTION.update(running=True)

    def work():
        # The panel's runs belong in the SAME provenance trail as the CLI's — Evidence listed
        # only CLI runs, so a verify clicked in the panel left no row at all (founder's tab
        # audit, 2026-08-15). Login stays un-logged deliberately: it is an auth act, not a
        # check run, and the closed KINDS set is closed for a reason.
        from . import runlog as _runlog
        run_id = _runlog.start_run(kind, target or "fleet") if kind in ("scan", "verify") else None
        status = _runlog.ERROR
        try:
            if kind == "login-configure":
                res = run_login_configure(target, value)
            elif kind == "scan":
                res = run_scan(target, launch=(value == "1"))
            elif kind == "verify":
                res = run_verify_fleet(target)
            elif kind == "login":
                res = run_login(target)
            elif kind == "login-done":
                res = run_login_done(target)
            elif kind == "login-backend":
                res = run_login_backend(target)
            else:
                res = {"ok": False, "message": f"unknown action {kind!r}"}
            msg = res.get("message") or ("done" if res.get("ok") else "failed")
            rows = res.get("rows") or []
            level = res.get("level") or ("ok" if res.get("ok") else "bad")
            # FINDINGS means something was FOUND: a red result with rows, or one that ran (ok) and
            # judged itself bad. A result that could not run at all (ok False, nothing found) is
            # INCOMPLETE: "verify unavailable: node is not installed" was recorded "findings" and
            # status said "Last run: verify — findings" (W41, Windows laptop 2026-11-22). The
            # banner's colour is unchanged; that reads `level`, which stays "bad".
            found = level == "bad" and (bool(rows) or res.get("ok"))
            status = (_runlog.FINDINGS if found
                      else _runlog.OK if res.get("ok") else _runlog.INCOMPLETE)
        except Exception as exc:                  # noqa: BLE001 — an action must not kill the panel
            msg, rows, level = f"{type(exc).__name__}: {exc}", [], "bad"
        # The run row is closed BEFORE the panel says the action is done (2026-11-23). In the other
        # order a reader in between (the Evidence table, a test under load) saw 'running' for a
        # finished action.
        _runlog.finish_run(run_id, status, {"message": msg[:400]})
        with _ACTION_LOCK:
            # `level` travels too. `_begin_action` clears it and this update never set it, so a
            # result with no rows — "verify timed out — INCOMPLETE, not clean", "did not complete
            # (exit 3)", an exception — rendered under the banner's fallback: GREEN. The headline
            # is the worst thing found; a failure with nothing to list is still a failure.
            _ACTION.update(running=False, message=msg, rows=rows, notice="", level=level,
                           at=_now())
        _persist_action()
        # The queued press, if any, starts now — on its own, as promised on the banner.
        with _ACTION_LOCK:
            nxt = dict(_QUEUED)
            _QUEUED.clear()
        if nxt.get("kind"):
            _run_action_bg(str(nxt["kind"]), nxt.get("target"), value=nxt.get("value"))

    threading.Thread(target=work, daemon=True).start()


def gateway_tools(live: dict[str, Any] | None, key: str = "") -> dict[str, Any]:
    """The tools THIS key can see through the running gateway, for the Playground picker.

    Uses the gateway's own REST skin (`GET /api/tools`), which invokes the same handlers as the
    MCP endpoint — so the list is per-caller filtered by the same rule that will decide the call.
    A failure is returned as a reason, never as an empty list: "this key sees no tools" and "we
    could not ask" are different facts.
    """
    listen = (live or {}).get("listen")
    if not listen:
        return {"ok": False, "tools": [], "error": "no gateway with an HTTP endpoint is running"}
    import urllib.error
    import urllib.request

    from .safe_http import RedirectRefused, open_within_origin
    url = listen.rsplit("/mcp", 1)[0] + "/api/tools"
    req = urllib.request.Request(url)
    if key:
        req.add_header("Authorization", f"Bearer {key}")
    try:
        # S3: the agent key goes to this gateway's own origin and nowhere a redirect points.
        with open_within_origin(req, timeout=10, what="the gateway") as r:
            doc = json.loads(r.read().decode("utf-8", "replace"))
        return {"ok": True, "tools": [t.get("name") for t in (doc.get("tools") or [])]}
    except urllib.error.HTTPError as exc:
        return {"ok": False, "tools": [], "error": f"gateway answered {exc.code}"}
    except RedirectRefused as exc:
        return {"ok": False, "tools": [], "error": _gateway_redirect_words(exc)}
    except Exception as exc:                      # noqa: BLE001 — the reason goes on the page
        return {"ok": False, "tools": [], "error": f"{type(exc).__name__}: {exc}"}


def _gateway_redirect_words(exc: Exception) -> str:
    """A redirect from the gateway that was not followed, said as what it is: the gateway
    answered, so it is not "could not reach", and the request never got a verdict. The other
    origin is named by its origin only (safe_http.RedirectRefused.origin)."""
    origin = getattr(exc, "origin", "")
    if origin:
        return (f"the gateway answered with a redirect to another origin ({origin}), so the "
                f"request was not sent there")
    return str(exc)


#: How the gateway words a refusal by its own policy (enforce/gateway.py block_response), as an
#: error and as visible content. The panel reads it to tell a block from every other failure.
_GATEWAY_BLOCK_MARK = "blocked by mcpgawk enforce"


def run_playground_call(tool: str | None, key: str | None,
                        arguments: str | None = None) -> dict[str, Any]:
    """Call ONE tool through the running gateway, as an agent would, and report the decision.

    The proof surface: the value of a gateway is the decision it makes, and until now the panel
    could only show decisions after some other process happened to make them. This makes one on
    demand — through the gateway's REST skin, which runs the SAME handlers, identity resolution
    and audit write as the MCP endpoint, so what you see here is what an agent would get.

    A BLOCK is a successful test of the gateway, not an error, and is reported that way.
    """
    tool = (tool or "").strip()
    if not tool:
        return {"ok": False, "message": "pick a tool to call"}
    live = (gateway_status().get("live") or {})
    listen = live.get("listen")
    if not listen:
        return {"ok": False, "message": "no gateway with an HTTP endpoint is running — start one "
                                        "with `--listen 127.0.0.1:8080`"}
    args: dict[str, Any] = {}
    if arguments and arguments.strip():
        try:
            parsed = json.loads(arguments)
            if not isinstance(parsed, dict):
                raise ValueError("arguments must be a JSON object")
            args = parsed
        except ValueError as exc:
            return {"ok": False, "message": f"arguments are not a JSON object: {exc}"}
    if live.get("keys") and not (key or "").strip():
        return {"ok": False, "message": "this gateway checks keys — paste an agent key to call "
                                        "as that agent (that is also what the audit will record)"}
    import urllib.error
    import urllib.request

    from .safe_http import RedirectRefused, open_within_origin
    url = listen.rsplit("/mcp", 1)[0] + "/api/tools/call"
    body = json.dumps({"name": tool, "arguments": args}).encode()
    req = urllib.request.Request(url, data=body, method="POST")
    req.add_header("Content-Type", "application/json")
    if key:
        req.add_header("Authorization", f"Bearer {key.strip()}")
    # A block is the gateway WORKING. Levelled 'warn', never 'bad': styling a successful refusal
    # as a failure would teach the operator to read their own control as breakage.
    def _blocked(detail: str) -> dict[str, Any]:
        return {"ok": True, "level": "warn", "verdict": "BLOCKED",
                "message": f"{tool}: BLOCKED by the gateway — {detail}"}

    try:
        # S3: the agent key and the call go to this gateway's own origin and nowhere a redirect
        # points; a 302 within it is not turned into a GET that drops the call.
        with open_within_origin(req, timeout=30, what="the gateway") as r:
            doc = json.loads(r.read().decode("utf-8", "replace"))
        text = str(doc.get("content") or "")[:400]
        if _GATEWAY_BLOCK_MARK in text:
            # `--on-block content` answers 200 with the refusal as visible text. That is a block.
            return _blocked(text)
        return {"ok": True, "level": "ok", "verdict": "ALLOWED",
                "message": f"{tool}: ALLOWED by the gateway — {text}"}
    except urllib.error.HTTPError as exc:
        # BLOCKED only when the gateway's POLICY said so (review Q8, 2026-11-14). Every HTTP error
        # used to read as a block: a mistyped key, a malformed request and a gateway that fell
        # over were all shown as the control working, when the call had never been judged.
        answer: dict[str, Any] = {}
        try:
            parsed = json.loads(exc.read().decode("utf-8", "replace"))
            answer = parsed if isinstance(parsed, dict) else {}
        except Exception:                         # noqa: BLE001 — body may not be JSON
            pass
        detail = str(answer.get("error") or "")[:400]
        if _GATEWAY_BLOCK_MARK in detail:
            return _blocked(detail)
        if exc.code in (401, 403):
            return {"ok": False, "level": "bad",
                    "message": f"{tool}: the gateway did not accept the key (HTTP {exc.code}), so "
                               f"the call was never judged. Paste a key the gateway knows."}
        if exc.code == 400 and answer.get("tool"):
            # The gateway names the tool only once it has run the call: it let the call through
            # and the TOOL answered with an error. A malformed request carries no tool.
            return {"ok": True, "level": "warn", "verdict": "TOOL ERROR",
                    "message": f"{tool}: the gateway allowed the call and the tool answered with "
                               f"an error — {detail or 'no detail'}"}
        return {"ok": False, "level": "bad",
                "message": f"{tool}: the gateway answered HTTP {exc.code}"
                           + (f" ({detail})" if detail else "")
                           + ", so the call was never judged. This is not a block."}
    except RedirectRefused as exc:
        # Before the catch-all, which would have said "could not reach": the gateway answered.
        return {"ok": False, "level": "bad", "message": f"{tool}: {_gateway_redirect_words(exc)}"}
    except Exception as exc:                      # noqa: BLE001
        return {"ok": False, "level": "bad",
                "message": f"could not reach the gateway: {type(exc).__name__}: {exc}"}


#: The role bundles the panel can build from what a scan already recorded. Deliberately three,
#: not a taxonomy: an operator picking from three understood options grants correctly, while a
#: long list gets skimmed and over-granted — and over-granting is the failure a gateway exists
#: to prevent.
ROLE_TEMPLATES: tuple[tuple[str, str], ...] = (
    ("reader", "every tool the server declares read-only"),
    ("operator", "read-only tools plus the writes that are not destructive"),
    ("admin", "everything the fleet exposes, including destructive tools"),
)


def roles_from_baseline(d: dict[str, Any]) -> dict[str, list[str]]:
    """Grant bundles derived from the tools this machine has ALREADY seen, keyed by role name.

    Roles were hand-typed scope strings, which asks an operator to know both our scope vocabulary
    and every tool their servers expose. But an approved baseline already records each item's
    declared annotations as VALUES (drift._item_annotations), and the gateway derives its scopes
    from exactly those hints (enforce.derive_scopes.derive_policy: readOnlyHint -> `read`,
    destructiveHint -> `write:<tool>`, neither -> `unguarded`). So the bundles can be computed
    from what we know instead of typed from memory.

    Deliberately conservative where the server is vague: a tool with NO usable annotation lands in
    `unguarded`, and `unguarded` is granted only to admin — an unannotated tool is one the server
    author declined to describe, and reading that silence as "safe for everyone" is the mistake
    this whole product argues against.
    """
    from . import history as _h

    store = (d.get("store") or {}).get("servers") or {}
    read_tools: set[str] = set()
    write_tools: set[str] = set()
    destructive: set[str] = set()
    unannotated = False
    for key in store:
        rec = _h.approved({"servers": store}, key) or {}
        anns = rec.get("annotations")
        if not isinstance(anns, dict):
            continue
        for item, ann in anns.items():
            # Items are keyed `{kind}.{name}` (drift._iter_items) — tool./prompt./resource. Only
            # tools are callable, and the PREFIX MUST BE STRIPPED: the first cut of this produced
            # `write:tool.create_directory`, a scope no policy would ever match, which would have
            # granted nothing while looking exactly like a working role.
            if not item.startswith("tool."):
                continue
            name = item[len("tool."):]
            ann = ann if isinstance(ann, dict) else {}
            ro, de = ann.get("readOnlyHint"), ann.get("destructiveHint")
            if de is True:
                destructive.add(name)
            elif ro is True:
                read_tools.add(name)
            elif ro is False:
                write_tools.add(name)
            else:
                unannotated = True
    out = {
        "reader": ["read"] if read_tools else [],
        "operator": (["read"] if read_tools else []) + sorted(f"write:{t}" for t in write_tools),
        "admin": ((["read"] if read_tools else [])
                  + sorted(f"write:{t}" for t in (write_tools | destructive))
                  + (["unguarded"] if unannotated else [])),
    }
    return {k: v for k, v in out.items() if v}


def role_evidence(d: dict[str, Any]) -> str:
    """One line saying what the offered bundles are built FROM — a role proposed with no visible
    basis is a guess wearing a name."""
    roles = roles_from_baseline(d)
    if not roles:
        return ("No baseline yet, so there is nothing to build roles from. Scan and "
                "approve a server first — a role is a statement about tools we have seen.")
    reads = len([g for g in roles.get("admin", []) if g == "read"])
    writes = len([g for g in roles.get("admin", []) if g.startswith("write:")])
    return (f"Built from your baselines: "
            f"{'read-only tools' if reads else 'no read-only tools'}, {writes} write/destructive "
            f"tool(s)"
            + (" · tools your servers left unannotated are granted only to admin"
               if "unguarded" in roles.get("admin", []) else ""))


def _ensure_role(keys_file: str, role: str, grants: list[str]) -> None:
    """Write a role bundle into the principals registry if it is not already there.

    Never overwrites an existing bundle: an operator who tuned `reader` by hand must not have it
    silently replaced by our derivation the next time someone issues a key. Refuses to create an
    EMPTY bundle — a role granting nothing reads as protection while the key is useless, the same
    reason PrincipalRegistry refuses an unknown role at load.
    """
    if not grants:
        raise ValueError(f"{role} would grant nothing — approve a scanned server first, so the "
                         f"bundle can be built from tools we have actually seen")
    if not all(isinstance(g, str) and g for g in grants):
        raise ValueError(f"{role}: every grant must be a non-empty scope string")
    # THE registry writer (review Q14): locked, validated, owner-only, atomic. This rewrote the
    # file that holds every agent's key at the default umask through a fixed .tmp, with no lock.
    # A role bundle only exists for the gateway's key registry, so it needs the paid engine.
    try:
        from gawk_platform.enforce.identity import update_registry
    except ImportError as exc:
        raise ValueError("role bundles ship with mcpgawk Platform (the gateway)") from exc

    def _add(doc: dict) -> None:
        roles = doc.setdefault("roles", {})
        if role not in roles:                 # never overwrite a bundle an operator tuned
            roles[role] = list(grants)
    update_registry(keys_file, _add)


def principal_upstreams(keys_file: str | None) -> dict[str, list[str]]:
    """{principal: [backend, …]} it carries its OWN credential for. NAMES ONLY — never values.

    Two auth axes look identical in a UI and must not be confused. The operator's browser login
    (the sign-in button) is the OPERATOR's credential: right for scanning and verifying. A
    gateway that then used that one token for every agent behind it would make every agent act
    as the operator, and the audit could not tell them apart — which is why the engine refuses
    it (identity.upstream_for grants an upstream credential only to an AUTHENTICATED principal,
    never a declared name). So this surface answers the second question: which agents can reach a
    server as THEMSELVES.

    Deliberately read-only: adding a credential means putting a secret somewhere, and this panel
    does not collect secrets — it says who has one and points at where they are declared.
    """
    if not keys_file:
        return {}
    try:
        doc = json.loads(Path(keys_file).read_text(encoding="utf-8"))
        principals = doc.get("principals")
        if not isinstance(principals, dict):
            return {}
        out: dict[str, list[str]] = {}
        for name, spec in principals.items():
            up = (spec or {}).get("upstream") if isinstance(spec, dict) else None
            if isinstance(up, dict) and up:
                out[str(name)] = sorted(str(b) for b in up)
        return out
    except Exception:                             # noqa: BLE001 — unreadable means "unknown"
        return {}


def run_gateway_setup() -> dict[str, Any]:
    """Generate a loopback gateway config + principals template from the CURRENT fleet — files
    only, never a process. Starting a gateway is credential custody (it holds every backend
    secret), and custody is the human's act — the same invariant as the approve button
    ([FOUNDER] 2026-08-15: "provide the option to configure the gateway", answered with an
    affordance that does all the work and hands over ONE command). Never overwrites: a re-click
    reports the existing paths; delete the directory to regenerate.

    No secret is ever written: backend env vars become ${NAME} placeholders resolved from the
    operator's environment at start; the one generated operator key is written 0600 into the
    principals file the operator owns."""
    import secrets as _secrets
    import socket as _socket

    from . import discover
    gw_dir = behaviour_profile_path().parent / "gateway"
    cfg_p, pr_p = gw_dir / "gateway.yaml", gw_dir / "principals.json"
    start_cmd = f"mcpgawk enforce serve --gateway-config {cfg_p}"
    if cfg_p.exists() or pr_p.exists():
        return {"ok": True,
                "message": f"gateway config already generated — nothing overwritten. Start it "
                           f"in your terminal: {start_cmd}  (delete {gw_dir} to regenerate)"}
    try:
        servers = discover.discover_servers()
    except Exception as exc:                      # noqa: BLE001 — the reason goes ON the page
        return {"ok": False, "message": f"could not read the fleet to build backends: {exc}"}
    lines, folded = [], []
    for name, e in sorted(servers.items()):
        if not isinstance(e, dict):
            continue
        if e.get("command"):
            # Resolve Desktop-extension placeholders the way the scan path does — the raw entry
            # carries dxt-isms like ${__dirname}, which the gateway's loader reads as an unset
            # env var and (rightly) refuses to start on. Caught live on the founder's first
            # real start attempt, 2026-08-15.
            from . import dxt as _dxt
            launch = _dxt.resolve_for_launch(e) or e
            _blob = " ".join([str(launch.get("command") or "")]
                             + [str(a) for a in (launch.get("args") or [])])
            if "${" in _blob:
                folded.append(f"{name} (its launch command still carries unresolved "
                              f"placeholders — add this backend by hand)")
                continue
            from .redact import contains_secret as _cs
            if _cs(_blob):
                folded.append(f"{name} (its launch arguments embed a credential — add this "
                              f"backend by hand with the secret in env ${{VAR}})")
                continue
            e = launch
            lines.append(f"  {name}:")
            lines.append(f"    command: {e['command']}")
            if e.get("args"):
                lines.append(f"    args: {list(map(str, e['args']))!r}".replace("'", '"'))
            env = e.get("env") or {}
            if env:
                lines.append("    env:")
                from .decision import _CREDENTIAL_SHAPED as _cred
                from .redact import contains_secret as _secretish
                for k, v in env.items():
                    # A secret never reaches the file: credential-shaped names and
                    # secret-shaped values become ${VAR} for the operator's environment to
                    # supply. Everything else is written literally — REVOLUTX_CONFIG_DIR is a
                    # path, and demanding an export for a non-secret made the gateway refuse
                    # to start on values Desktop itself launches with (founder's second start
                    # attempt, 2026-08-15).
                    if _cred.search(k) or _secretish(str(v)):
                        lines.append(f'      {k}: "${{{k}}}"')
                    else:
                        lines.append(f'      {k}: {json.dumps(str(v))}')
        elif e.get("url"):
            # A URL can EMBED a credential in its query string (brandfetch does:
            # ?apiKey=…) — and this generator wrote it verbatim on its first live run
            # (caught 2026-08-15, the same credentials-in-URLs class as the monitor-alert
            # leak). The gateway only resolves ${VAR} in headers/env, not URLs, so a
            # placeholder would just break the URL: fold the server, with the reason.
            from urllib.parse import parse_qsl, urlparse
            _q = [k for k, _ in parse_qsl(urlparse(str(e["url"])).query)]
            from .decision import _CREDENTIAL_SHAPED
            if any(_CREDENTIAL_SHAPED.search(k) for k in _q):
                folded.append(f"{name} (its URL embeds a credential — add this backend by "
                              f"hand with the secret in a header ${{VAR}})")
            else:
                lines.append(f"  {name}:")
                lines.append(f"    url: {e['url']}")
        else:
            folded.append(name)
    if not lines:
        return {"ok": False, "message": "no launchable or URL server in the fleet — a gateway "
                                        "would have nothing to front"}
    folded_note = ""
    if folded:
        folded_note = ("# NOT included (nothing a gateway can launch or reach): "
                       + ", ".join(folded) + "\n")
    operator = f"operator@{_socket.gethostname().split('.')[0]}"
    key = _secrets.token_urlsafe(24)
    cfg = (
        "# Generated by the mcpgawk panel from the fleet it could see — no secrets inside.\n"
        "# ${VAR} values are read from the environment when the gateway starts and fail loudly\n"
        "# if unset. Grants are deny-by-default: add them per principal in principals.json.\n"
        "listen: 127.0.0.1:8080\n"
        f"principals: {pr_p}\n"
        f"audit_db: {gw_dir / 'audit.db'}\n"
        "call_timeout: 30\n"
        + folded_note +
        "backends:\n" + "\n".join(lines) + "\n")
    principals = json.dumps({"principals": {operator: {"key": key, "grants": []}}}, indent=2)
    try:
        gw_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        cfg_p.write_text(cfg, encoding="utf-8")
        cfg_p.chmod(0o600)
        pr_p.write_text(principals + "\n", encoding="utf-8")
        pr_p.chmod(0o600)
    except OSError as exc:
        return {"ok": False, "message": f"could not write {gw_dir}: {exc}"}
    from .state import owner_only_words as _owner_only_words
    return {"ok": True,
            "message": f"gateway config generated from your fleet ({sum(1 for ln in lines if not ln.startswith('    '))} backend(s)"
                       f"{', ' + str(len(folded)) + ' folded' if folded else ''}) — no secrets "
                       f"written, your key is in {pr_p} ({_owner_only_words()}). Start it in YOUR terminal (it "
                       f"will hold backend credentials; that belongs in your hands): {start_cmd}"}


def run_gateway_start() -> dict[str, Any]:
    """Generate (if needed) and START the gateway, detached, from the panel.

    The tokened click IS the consent — the same model as monitor-start, which already launches
    a credential-inheriting daemon from this page ([FOUNDER] 2026-08-15: expecting a manual
    command was "pathetic experience"; the earlier no-auto-start stance was inconsistent with
    the product's own consent model). Fail-closed is untouched: a missing ${VAR} or a bad
    config kills the child in its first second, and its OWN last words land on the banner —
    the same honest wait-and-report as monitoring."""
    import subprocess
    import sys as _sys
    import tempfile
    import time

    gw = gateway_status()
    live = gw.get("live") or {}
    if live.get("listen"):
        return {"ok": False, "message": f"a gateway is already running at {live['listen']}"}
    cfg = behaviour_profile_path().parent / "gateway" / "gateway.yaml"
    if not cfg.is_file():
        res = run_gateway_setup()
        if not res.get("ok"):
            return res
    cmd = [_sys.executable, "-m", "mcpgawk", "enforce", "serve", "--gateway-config", str(cfg)]
    log = tempfile.NamedTemporaryFile(prefix="mcpgawk-gateway-", suffix=".log", delete=False)
    try:
        proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT,  # noqa: S603
                                start_new_session=True)
    except Exception as exc:                      # noqa: BLE001 — the reason goes ON the page
        return {"ok": False, "message": f"could not start the gateway: {exc}"}
    # Config errors (an unset ${VAR}, a bad key) exit fast and MUST be reported as the child
    # said them; backends then connect serially, so a healthy child is simply still running.
    for _ in range(30):
        if proc.poll() is not None:
            break
        time.sleep(0.1)
    if proc.poll() is not None:
        try:
            lines = [ln.strip() for ln in Path(log.name).read_text(encoding="utf-8", errors="replace").splitlines()
                     if ln.strip()]
        except OSError:
            lines = []
        cause = next((ln for ln in lines
                      if any(w in ln.lower() for w in
                             ("licen", "error", "could not", "refus", "not set", "unknown",
                              "traceback", "failed", "crash"))), None)
        detail = f" — {cause or (lines[-1] if lines else f'exit {proc.returncode}')}"
        return {"ok": False, "message": f"the gateway did not stay up{detail}"}
    return {"ok": True,
            "message": f"gateway starting (pid {proc.pid}) — backends connect one by one and "
                       f"this tab flips to RUNNING when the endpoint is served. A server that "
                       f"cannot be reached stays honestly 'unavailable' without sinking the "
                       f"rest. Log: {log.name}"}


def run_monitor_start(include_local: bool = False) -> dict[str, Any]:
    """Start continuous monitoring from the panel, watching what this machine already has.

    THE GAP THIS CLOSES (audit 2026-08-02): monitoring was production-grade and NOTHING started
    it. `bootstrap_config_from_machine` existed with no caller, so a customer who never typed
    `mcpgawk monitor run` got zero monitoring while paying for it. LiteLLM's lesson applies —
    protective behaviour should not require an operator to discover a flag.

    Detached on purpose: the daemon outlives this panel process, and its heartbeat run row is what
    the Monitor tab reads to say RUNNING. Nothing is invented here — this is the same command the
    docs give, with the config the machine can already derive.
    """
    import subprocess
    import sys as _sys
    import tempfile
    import time
    try:
        import importlib.util
        if importlib.util.find_spec("gawk_platform") is None:
            return {"ok": False, "message": "continuous monitoring ships with mcpgawk Platform"}
    except Exception:                             # noqa: BLE001
        return {"ok": False, "message": "continuous monitoring ships with mcpgawk Platform"}
    if monitor_status().get("running") is True:
        return {"ok": False, "message": "monitoring is already running on this machine"}
    # NO --config: that is what makes the daemon monitor every server this machine already has
    # (bootstrap_config_from_machine). There is no --from-machine flag; passing one would abort
    # with "unrecognized arguments" while this page happily reported success.
    cmd = [_sys.executable, "-m", "mcpgawk", "monitor", "run"]
    if include_local:
        # The click on the labelled button IS the consent --include-local asks for.
        cmd.append("--include-local")
    log = tempfile.NamedTemporaryFile(prefix="mcpgawk-monitor-", suffix=".log", delete=False)
    try:
        proc = subprocess.Popen(cmd, stdout=log, stderr=subprocess.STDOUT,  # noqa: S603
                                start_new_session=True)
    except Exception as exc:                      # noqa: BLE001 — the reason goes ON the page
        return {"ok": False, "message": f"could not start monitoring: {exc}"}
    # A DETACHED start that reports success the moment Popen returns is a lie waiting to happen:
    # a licence refusal, a missing store or a bad config exits in well under a second and the page
    # would still say "started". So wait, and if it is already gone, report ITS OWN last words.
    for _ in range(20):
        if proc.poll() is not None:
            break
        time.sleep(0.1)
    if proc.poll() is not None:
        try:
            lines = [ln.strip() for ln in Path(log.name).read_text(encoding="utf-8", errors="replace").splitlines()
                     if ln.strip()]
        except OSError:
            lines = []
        # The LAST line is often an unrelated upgrade notice; the CAUSE is usually earlier. Prefer
        # a line that names a failure, else fall back to the tail. Reporting the wrong line sends
        # the operator to debug something that is working.
        cause = next((ln for ln in lines
                      if any(w in ln.lower() for w in
                             ("licen", "error", "could not", "refus", "no mcp servers",
                              "not found", "traceback", "failed"))), None)
        detail = f" — {cause or (lines[-1] if lines else f'exit {proc.returncode}')}"
        return {"ok": False, "message": f"monitoring did not stay up{detail}"}
    return {"ok": True, "message": f"monitoring started (pid {proc.pid}) — it watches the servers "
                                   f"this machine already has and raises an alert when one moves. "
                                   f"This page shows it as RUNNING once it registers."}


def monitor_status(home: Path | str | None = None) -> dict[str, Any]:
    """What continuous monitoring is doing on this machine, read-only.

    The pillar was invisible here: `monitor.db` was read by `mcpgawk monitor status` and nothing
    else, so the surface the operator actually uses could not say whether the thing they pay for
    was running at all. Same honesty pattern as `gateway_status`: real rows when they exist, an
    explicit "not installed"/"never started" otherwise — and `running` comes from the run registry
    (a live heartbeat), never inferred from the database merely existing.
    """
    import importlib.util

    db = ((Path(home) / ".gawk") if home else behaviour_profile_path().parent) / "monitor.db"
    out: dict[str, Any] = {
        "installed": importlib.util.find_spec("gawk_platform") is not None,
        "db_present": db.is_file(), "servers": [], "running": None, "since": None,
    }
    runs_db = str(Path(home) / ".mcpgawk" / "runs.db") if home else None
    # ONE read of "is it running" (liveness.monitor_running), shared with `mcpgawk status`. None =
    # "cannot tell", not "no": this loop read `runlog.list_runs`, which hands back [] for a
    # registry it cannot read, so an unreadable registry was "not running" and the None branch
    # below it never ran (W3, 2026-11-27).
    from .liveness import monitor_running
    out.update(monitor_running(runs_db))
    if not db.is_file():
        return out
    try:
        from gawk_platform.monitor.status import status_rows
        from gawk_platform.monitor.store import SqliteMonitorStore
        store = SqliteMonitorStore(str(db), read_only=True)
        try:
            out["servers"] = status_rows(store)
            # The tab said "7 unresolved alert(s)" and rendered none of them ([FOUNDER]
            # 2026-08-15: logs should be captured and made VISIBLE here). Newest first.
            # `open`: whether the alert is still unresolved, by the store's own record of open
            # alerts (the `open_alerts` table, the same one each row's count reads). The tab
            # listed 18 alerts under "9 unresolved" with nothing saying which (W19, 2026-11-27).
            _open: dict[str, set[str]] = {}

            def _is_open(server: str, key: str) -> bool:
                if server not in _open:
                    _open[server] = store.load_open_alerts(server)
                return key in _open[server]
            out["alerts"] = [
                {"server": a.server_id, "kind": a.kind.value, "detail": a.detail,
                 "raised_at": a.raised_at, "state": a.state,
                 "open": _is_open(a.server_id, a.dedup_key)}
                for a in store.pending_alerts() + store.dead_lettered_alerts()][:20]
            if not out["alerts"]:
                try:
                    rows = store._conn.execute(
                        "select server_id, kind, detail, raised_at, state, dedup_key from alerts "
                        "order by id desc limit 20").fetchall()
                    out["alerts"] = [{"server": r[0], "kind": r[1], "detail": r[2],
                                      "raised_at": r[3], "state": r[4],
                                      "open": _is_open(r[0], r[5])} for r in rows]
                except Exception:                  # noqa: BLE001 — the count still renders
                    pass
        finally:
            store.close()
    except Exception as exc:                      # noqa: BLE001 — a broken db is a page note
        out["error"] = str(exc)
    return out


def session_log_lines(limit: int = 30) -> list[dict[str, str]]:
    """The machine's recent activity as ONE dated stream, newest first — runs starting and
    finishing, monitor sweeps, alerts raised, evidence archived.

    [FOUNDER] 2026-08-15: "where are the session logs getting updated and shown" — until now,
    nowhere. A monitor sweep or a verify archiving evidence happened in another process and an
    open panel page showed nothing until a manual reload; the record existed (runs.db,
    monitor.db, verify-runs/) and no surface streamed it. This derives from the SAME readers
    the CLI uses — `runlog.list_runs`, `monitor_status` — never a parallel parse.

    Timestamps are ABSOLUTE (as recorded), never "2m ago": the /events loop diffs the rendered
    fragment against the last one sent, and a relative time ticks every second, so the diff
    would never settle and the stream would rewrite the DOM once a second forever.
    """
    from . import runlog

    lines: list[dict[str, str]] = []
    try:
        # A machine that has never recorded a run has no db — that is a normal state, not a
        # broken one, and must not render as an error line.
        if Path(runlog.default_path()).is_file():
            import socket as _sock
            for r in runlog.list_runs(limit=15):
                _tg = getattr(r, "target", "")
                what = " ".join(x for x in (runlog.display_kind(r),
                                            run_target_words(_tg) if _tg else "") if x)
                status = getattr(r, "status", "")
                # The same liveness rule as the Evidence table: dead recorder ≠ running.
                if status == "running" and not (getattr(r, "host", "") == _sock.gethostname()
                                                and runlog._pid_alive(getattr(r, "pid", None))):
                    status = "interrupted"
                _sm = getattr(r, "summary", "") or ""
                # `finish_run` writes a DICT ({"message": …} from the panel, {"exit_code": …}
                # from the CLI). `.strip()` on it raised AttributeError, the except below turned
                # the WHOLE runs section into "run log unreadable (AttributeError)", and no scan
                # or verify ever appeared in the Session log (2026-09-03).
                if isinstance(_sm, dict):
                    _sm = str(_sm.get("message") or _sm.get("error")
                              or (f"exit {_sm['exit_code']}" if "exit_code" in _sm else ""))
                summary = str(_sm).strip()
                # The summary of an incomplete verify opens with its own status word, so the line
                # read "incomplete — incomplete — …" (W19, 2026-11-27): said once. Cut at a word or
                # a path segment, never inside one.
                for _lead in (f"{status} — ", f"{status} - ", f"{status}: "):
                    if status and summary.lower().startswith(_lead):
                        summary = summary[len(_lead):]
                        break
                summary = _clip(shown(summary), 160, paths=True)
                text = f"{what} · {status}" + (f" — {summary}" if summary else "")
                if runlog.is_help_run(r):
                    text = f"{runlog.display_kind(r)} · {runlog.HELP_WORDS}"
                lines.append({"when": getattr(r, "started_at", "") or "", "text": text,
                              "level": {"ok": "ok", "findings": "warn", "error": "bad",
                                        "incomplete": "warn",
                                        "interrupted": "warn"}.get(status, "")})
    except Exception as exc:  # noqa: BLE001 — one unreadable source must not blank the log,
        lines.append({"when": "",   # and must not vanish silently either
                      "text": f"run log unreadable ({exc.__class__.__name__})", "level": "bad"})
    try:
        # Imported, not restated — the never-succeeded rule has exactly one definition.
        # DEGRADE, DO NOT BLANK. This import sat above the alert loop inside this one `try`, so on
        # a build without the paid engine the ImportError was swallowed by the `except` below and
        # the WHOLE alert stream vanished from the log — a missing write that reads as "nothing to
        # report" (public suite, 2026-09-09). The alerts do not need this rule; only the per-server
        # line does. So an absent engine costs exactly the classification it can no longer make,
        # and nothing else.
        never_succeeded: Any = None   # the paid engine's rule, or None on the free build
        try:
            from gawk_platform.monitor.status import never_succeeded
        except Exception:  # noqa: BLE001 — free build: no paid engine, so no tally to read
            never_succeeded = None

        mon = monitor_status()
        if mon.get("running") and mon.get("since"):
            lines.append({"when": str(mon["since"]),
                          "text": "monitor daemon running (300s cycle)", "level": "ok"})
        for a in (mon.get("alerts") or [])[:8]:
            state = a.get("state") or ""
            lines.append({"when": str(a.get("raised_at") or ""),
                          "text": f"alert · {a.get('server')} · {a.get('kind')}"
                                  + (f" · {state}" if state else ""),
                          "level": "warn" if state in ("", "pending") else ""})
        for s in (mon.get("servers") or []):
            if s.get("last_check"):
                ok = s.get("last_ok")
                # Same rule as the Monitor chip and the CLI badge: a server that has never once
                # succeeded is not a run that came back "not clean", and the log must not imply
                # there was ever a clean one to compare against.
                # None = the rule is unavailable on this build, which is UNKNOWN, not False.
                never = bool(never_succeeded(s)) if never_succeeded else False
                lines.append({"when": str(s["last_check"]),
                              "text": f"monitor checked {s.get('server_id')} · "
                                      + ("never succeeded in "
                                         f"{s.get('checks')} checks" if never else
                                         "clean" if ok else "not clean" if ok is False
                                         else "unknown"),
                              "level": "warn" if never else
                                       "ok" if ok else "warn" if ok is False else ""})
    except Exception:  # noqa: BLE001
        pass
    try:
        rd = verify_runs_dir()
        if rd.is_dir():
            dirs = sorted((p for p in rd.iterdir() if p.is_dir()), reverse=True)[:5]
            for p in dirs:
                lines.append({"when": p.name,
                              "text": f"evidence archived · verify run {p.name}", "level": ""})
    except OSError:
        pass
    # One textual sort works because every writer records ISO-shaped timestamps; a source that
    # recorded none sorts last rather than being invented a time.
    lines.sort(key=lambda x: x["when"], reverse=True)
    return lines[:limit]


#: How `cli._scan_target` records a run's target, and the flag a person typed for it. The record
#: is `http:https://…`, which the Session log and Evidence printed as written (W19, 2026-11-27).
_TARGET_FLAGS = {"http": "--http", "sse": "--sse", "stdio": "--stdio", "only": "--only"}


def run_target_words(target: object) -> str:
    """A run's recorded target as a person reads it: "fleet-wide" for none, "--http <url>" for an
    ad-hoc one (the command they typed), the config path for `config:<path>`. Shown, so masked."""
    t = str(target or "").strip()
    if not t or t == "fleet":
        return "fleet-wide"
    kind, sep, rest = t.partition(":")
    if sep and kind in _TARGET_FLAGS and rest:
        return shown(f"{_TARGET_FLAGS[kind]} {rest}")
    if sep and kind == "config" and rest:
        return shown(rest)
    return shown(t)


#: How a verify run ended, as the words after "last verify <time>".
_VERIFY_ENDED = {"ok": "", "findings": ", with findings", "error": ", which failed",
                 "incomplete": ", which did not finish: not every server was verified",
                 "running": ", still running", "interrupted": ", which was interrupted"}


def verify_run_for(d: dict[str, Any], names: Iterable[str], at: object) -> Any | None:
    """The registry's verify run behind a report entry stamped `at` for a server answering to
    `names`: the newest run of one of those names (or of the fleet) that started at or before
    `at`. The report's stamp is when it was WRITTEN, after the run began, and matched no run
    Evidence lists (N6, re-walk 2026-11-30: /next 12:31:30 against Evidence's 12:22:26)."""
    from datetime import datetime, timezone

    def _t(v: object) -> "datetime | None":
        try:
            t = datetime.fromisoformat(str(v or "").replace("Z", "+00:00"))
        except ValueError:
            return None
        return t if t.tzinfo else t.replace(tzinfo=timezone.utc)

    want, when = {str(n) for n in names} | {"fleet"}, _t(at)
    for r in d.get("verify_runs") or []:                       # newest first
        st = _t(getattr(r, "started_at", ""))
        if str(getattr(r, "target", "") or "fleet") in want and st and (when is None or st <= when):
            return r
    return None


def run_time_words(d: dict[str, Any], names: Iterable[str], at: object) -> str:
    """When the run behind a report entry STARTED, on the page's clock, as Evidence lists it; the
    report's own stamp only when the registry holds no such run, and said as that."""
    r = verify_run_for(d, names, at)
    if r is not None:
        return _local_stamp(r.started_at)
    return f"{_local_stamp(at)} (from its report; no run on record)" if at else ""


def last_verify_words(d: dict[str, Any]) -> str:
    """"last verify <local time>[, how it ended]" from the newest verify run in the run registry
    (the run Evidence lists), for Evidence's header, Trust and /next. The header used the verify
    report's own stamp, which matched no listed run, and never said both runs were incomplete
    (W20, 2026-11-27). With no run on record, the report's stamp, said as such; else "never"."""
    r = d.get("last_verify_run")
    if r is not None and getattr(r, "started_at", ""):
        status = getattr(r, "status", "") or ""
        if status == "running":
            import socket as _sock

            from . import runlog as _rl
            if not (getattr(r, "host", "") == _sock.gethostname()
                    and _rl._pid_alive(getattr(r, "pid", None))):
                status = "interrupted"
        listed = d.get("runs") or []
        older = bool(listed) and all(getattr(x, "run_id", None) != getattr(r, "run_id", None)
                                     for x in listed)
        return (f"last verify {_local_stamp(r.started_at)}{_VERIFY_ENDED.get(status, f', {status}')}"
                + (f" (older than the {len(listed)} runs listed)" if older else ""))
    if d.get("verify_at"):
        return (f"last verify {_local_stamp(d.get('verify_at'))} (from its report; the run "
                f"registry holds no verify run)")
    return "last verify never"


def _session_log_html(lines: list[dict[str, str]]) -> str:
    """The log as a token-free fragment — same rows for the seeded page and the /events stream,
    so what you see live is exactly what a reload would show."""
    if not lines:
        return ('<div class="note">Nothing recorded yet — runs, monitor sweeps, alerts and '
                'archived evidence will appear here as they happen.</div>')
    rows = []
    for ln in lines:
        # Local time, dated, like Evidence — the same scan read 10:02:56 here and 15:32:56 there
        # (2026-09-05), UTC and local on two tabs of one page, neither labelled.
        when = _esc(_local_stamp(ln.get("when") or ""))
        cls = {"ok": "slok", "warn": "slwarn", "bad": "slbad"}.get(ln.get("level") or "", "")
        rows.append(f'<div class="slrow {cls}"><span class="slwhen">{when}</span>'
                    f'<span>{_esc(shown(ln.get("text") or ""))}</span></div>')
    return "".join(rows)


def _monitor_start_button(mon: dict[str, Any], token: str = "") -> str:
    """Offered only where it can work: the pillar installed, and not already running. A button
    that cannot do its job is the pattern the sign-in button already avoids. `token` is THIS
    page's (review Q6): never read from shared state."""
    if not token:
        return ('<div class="note">Starting monitoring is a control, not state — it appears only '
                'through the link printed in the terminal that started the panel. Or run: '
                '<code>mcpgawk monitor run</code></div>')
    if not mon.get("installed"):
        return ""
    return (f'<form method="POST" action="/" style="margin:0 16px 13px">'
            f'<input type="hidden" name="token" value="{_esc(token)}">'
            f'<input type="hidden" name="tab" value="n8">'
            f'<button class="act-btn" name="act" value="monitor-start">Start monitoring '
            f'(remote servers)</button> '
            f'<button class="act-btn" name="act" value="monitor-start-local" title="Polling a '
            f'local server SPAWNS it every interval, running its code with the credentials in '
            f'its config — this button is that consent">Start monitoring incl. local servers'
            f'</button></form>')


def _monitor_row_state(r: dict[str, Any], age_seconds: Any, stale_after: float,
                       never_succeeded: Any) -> str:
    """One monitor row's state: "retired", "never checked", "never succeeded", "stale" or "live",
    ranked as the Monitor tab's chips rank them. Only "live" is a server being re-checked now. The
    three engine rules are passed in (the tab imports them from the paid package, never restates
    them); the ranking lives here so the tab's count and Trust's are one count."""
    retired = r.get("retired") if isinstance(r.get("retired"), dict) else None
    if retired and retired.get("retired_at"):
        return "retired"
    if r.get("last_ok") is None:
        return "never checked"
    if never_succeeded(r):
        return "never succeeded"
    age = age_seconds(r.get("last_check"))
    if age is None or age >= stale_after:           # None = unparseable: UNKNOWN, never a pass
        return "stale"
    return "live"


def monitor_watched_live(mon: dict[str, Any]) -> int | None:
    """How many servers the monitor is re-checking now: the Monitor tab's "N server(s) watched
    live". None when the engine that classifies the rows cannot be loaded (a missing answer)."""
    try:
        from gawk_platform.monitor.status import STALE_AFTER_S, age_seconds, never_succeeded
    except Exception:  # noqa: BLE001 - an absent or broken paid engine costs the count, not the page
        return None
    return sum(1 for r in (mon.get("servers") or []) if isinstance(r, dict)
               and _monitor_row_state(r, age_seconds, STALE_AFTER_S, never_succeeded) == "live")


def _monitor_pane(mon: dict[str, Any], token: str = "") -> str:
    """The Monitor tab. What is watched, when it was last checked, and what is unresolved."""
    frame = ('<div class="note">Monitoring re-checks the servers it holds a baseline for on a '
             'schedule and raises an alert when a surface moves — the rug-pull case, where a server '
             'you already trusted changes after you approved it. A server that needs a sign-in '
             'before it can be scanned is listed as pending, not raised as an alert.</div>'
             f'<div class="note">{_esc(zone_words())}</div>')
    if not mon.get("installed"):
        return frame + ('<div class="note">Continuous monitoring ships with mcpgawk Platform — not '
                        'installed in this environment.</div>')
    # The same answer every other surface gives (liveness.monitor_word), in this tab's words.
    from .liveness import CANNOT_TELL, monitor_word
    _mw = monitor_word(mon)
    if _mw.running:
        state = (f'<div class="note ok">Monitoring RUNNING since '
                 f'{_esc(_local_stamp(mon.get("since") or ""))}.</div>')
    elif _mw.state == CANNOT_TELL:
        state = ('<div class="note warn">Cannot tell whether monitoring is running — the run '
                 f'registry is unreadable: {_esc(_mw.why)}</div>')
    else:
        state = ('<div class="note warn">Monitoring is NOT running. Nothing is re-checking these '
                 'servers, so a server that changes after you approved it will not raise an '
                 'alert.</div>' + _monitor_start_button(mon, token))
    if not mon.get("db_present"):
        return (frame + state
                + '<div class="note">No monitoring history on this machine yet — nothing has '
                  'been watched, which is not the same as nothing having changed.</div>')
    err = (f'<div class="note warn">monitoring history unreadable: {_esc(mon["error"])}</div>'
           if mon.get("error") else "")
    rows = mon.get("servers") or []
    if not rows:
        return frame + state + err + ('<div class="note">The monitoring store exists but holds no '
                                      'servers yet.</div>')
    # ONE staleness definition, shared with the CLI badge. The panel used its OWN 24h threshold
    # while the CLI (status.describe_state) uses STALE_AFTER_S = 1h, so a check 2h old read a green
    # "checked" here and "STALE 2h ago" in `mcpgawk monitor status` — the two surfaces disagreeing
    # by 24x about whether the fleet is being watched, on the surface the founder actually reviews.
    # And the panel swallowed an unparseable timestamp as fresh; `_age_seconds` returns None for
    # that (UNKNOWN), which must never render as a pass. Reached only when monitoring is installed,
    # so the monitor package is importable here (monitor_status already imported it above).
    # GUARDED, THOUGH THE DATA FLOW ALREADY PROTECTS IT. `servers` can only be non-empty if the
    # guarded import in `monitor_status` above already succeeded, so this is belt-and-braces rather
    # than a fix for a demonstrated crash. It is here because the previous justification was a
    # COMMENT ("reached only when monitoring is installed, so the monitor package is importable
    # here") and `installed` is only `find_spec("gawk_platform")` — the package being FINDABLE, not
    # this submodule importing. A partial install or an ImportError inside status.py satisfies one
    # and not the other, and the panel is the surface the founder actually reviews. The sibling
    # crossing at the `never_succeeded` tally already degrades instead of raising; this now matches.
    #
    # `age_seconds` is the PUBLIC name. This imported the private `_age_seconds` until 2026-09-12,
    # which meant a rename in the paid package would break the free panel silently, with nothing
    # there aware it had an outside caller. A rule shared across the licence boundary needs a name
    # its consumer is allowed to use.
    try:
        from gawk_platform.monitor.status import STALE_AFTER_S, age_seconds, never_succeeded
    except Exception:  # noqa: BLE001 — an absent or broken paid engine costs the classification, not the page
        return (frame + state + err
                + '<div class="note warn">Monitoring history is present, but the engine that '
                  'classifies it could not be loaded — so this pane cannot say which servers are '
                  'stale. That is a missing answer, not a clean one.</div>')

    parts = []
    stale = 0
    retired_n = 0
    never_n = 0
    never_checked_n = 0
    for r in rows:
        ok = r.get("last_ok")
        retired = r.get("retired") if isinstance(r.get("retired"), dict) else None
        if retired and retired.get("retired_at"):
            # The operator said this server has left. Not watched, not stale, not counted as
            # coverage — and its alerts were closed by that decision, on record (who, when).
            retired_n += 1
            parts.append(
                f'<tr><td class="nm">{_esc(shown(r.get("server_id") or ""))}</td>'
                f'<td><span class="chip unv" title="{_esc(str(retired.get("reason") or ""))}">'
                f'retired {_esc(_local_stamp(retired.get("retired_at") or "")[:10])} · by '
                f'{_esc(str(retired.get("retired_by") or "?"))}</span></td>'
                f'<td>{"yes" if r.get("has_baseline") else "<b>no</b>"}</td>'
                f'<td class="num">{r.get("open_alerts") or 0}</td>'
                f'<td class="dim">{_esc(_local_stamp(r.get("last_check")) if r.get("last_check") else "never")}</td></tr>')
            continue
        # A green "checked" with a 13-day-old timestamp read as coverage (founder's tab audit,
        # 2026-08-15: 8 local servers, last checked 1 Aug, under "11 watched" and RUNNING).
        # Local servers are excluded from polling BY DEFAULT — polling one spawns it with the
        # credentials in its config — and the tab must say which rows are history, not coverage.
        # ONE ranking (_monitor_row_state), Trust's count too: None age = never-run OR
        # unparseable: UNKNOWN, never a pass.
        _row_state = _monitor_row_state(r, age_seconds, STALE_AFTER_S, never_succeeded)
        # NEVER SUCCEEDED outranks stale, and is asked BEFORE it: a server that has failed every
        # check is not a fresh chip gone cold, it has no baseline and never had one. This chip
        # used to be derived from `last_ok` alone, so the CLI read "NEVER SUCCEEDED · 2,010 checks"
        # while this tab — the one actually reviewed — read "stale — not being re-checked" about
        # the same server. The predicate is imported, never restated, for the same reason
        # STALE_AFTER_S is.
        if _row_state == "never checked":
            # NEVER CHECKED outranks the rest, exactly as `describe_state` ranks it: a server
            # with no outcome at all cannot be stale about one. The chip was already right
            # here — but it was reached through the `else`, so the row was COUNTED AS LIVE
            # COVERAGE. Same inversion as the never-succeeded rows one branch below, one
            # row-state over, and the reason this bucket is explicit rather than a fallthrough.
            chip = '<span class="chip unv">never checked</span>'
            never_checked_n += 1
        elif _row_state == "never succeeded":
            n = r.get("checks")
            since = _local_stamp(r.get("first_check"))[:10] if r.get("first_check") else ""
            # "no monitor snapshot", not "no baseline": a count beside that noun is the number
            # of servers AT a baseline (protect.baseline_facts), and a server the monitor never
            # measured can be one of them (W16, 2026-11-27).
            chip = ('<span class="chip bad" title="no monitor snapshot was ever taken, so nothing '
                    'here is being watched">never succeeded — '
                    f'{_esc(str(n))} checks'
                    + (f', since {_esc(since)}' if since else '') + '</span>')
            never_n += 1
        # never checked != checked and failed. An unknown must never render as a pass.
        elif _row_state == "stale":
            chip = '<span class="chip unv">stale — not being re-checked</span>'
            stale += 1
        else:
            # `ok` is True or False here: the None case is its own counted branch above.
            chip = ('<span class="chip ok">checked</span>' if ok is True else
                    '<span class="chip bad">check failed</span>')
        alerts = (f'<span class="chip bad">{r["open_alerts"]}</span>' if r.get("open_alerts")
                  else "0")
        parts.append(
            f'<tr><td class="nm">{_esc(shown(r.get("server_id") or ""))}</td>'
            f'<td>{chip}</td>'
            f'<td>{"yes" if r.get("has_baseline") else "<b>no</b>"}</td>'
            f'<td class="num">{alerts}</td>'
            f'<td class="dim">{_esc(_local_stamp(r.get("last_check")) if r.get("last_check") else "never")}</td></tr>')
    open_total = sum(int(r.get("open_alerts") or 0) for r in rows)
    # A server that was never measured is NOT live coverage. Two row-states reached this line and
    # neither was subtracted: never-succeeded rows had just left the stale bucket when the chip
    # above learned to name them, and never-checked rows were never in any bucket because they
    # arrive through the `else`. With only `stale` and `retired_n` taken off, the founder's real
    # store read "3 server(s) watched live" where all three were servers that have never once been
    # measured — the exact inversion this whole change exists to prevent, one line above the fix.
    live = len(rows) - stale - retired_n - never_n - never_checked_n
    head = (f'<div class="filters"><span class="count" style="margin-left:0">{live} '
            f'server(s) watched live'
            + (f' · {never_n} never succeeded (no monitor snapshot was EVER taken)' if never_n else '')
            + (f' · {never_checked_n} never checked (no check has EVER run against it)'
               if never_checked_n else '')
            + (f' · {stale} stale (in the store, NOT being re-checked)' if stale else '')
            + (f' · {retired_n} retired (left this machine — recorded, not erased)' if retired_n else '')
            + f' · {open_total} unresolved alert(s)</span></div>')
    stale_note = ""
    if stale:
        stale_note = ('<div class="note warn">Stale rows are HISTORY, not coverage. Local '
                      'servers are not polled by default — polling one spawns it every '
                      'interval, running its code with the credentials in its config. Start '
                      'monitoring with <code>--include-local</code> to poll them '
                      'deliberately.</div>')
    alert_rows = ""
    for a in (mon.get("alerts") or [])[:20]:
        # SHOWN, before any cut (W19): the detail is a probe's own text and can carry the vendor
        # URL it called, `clientId` and all; a cut taken first can leave half an id unmasked.
        detail = shown(str(a.get("detail") or ""))
        brief = _esc(detail[:140]) + ("…" if len(detail) > 140 else "")
        full = (f'<details class="sessdrill"><summary class="whysum">{brief}</summary>'
                f'<div class="whyfull">{_esc(detail)}</div></details>'
                if len(detail) > 140 else _esc(detail))
        # ONE clock on this tab: this machine's local time, as the Session log and Evidence
        # print it. The row showed a raw UTC stamp in its title beside a local one (W19).
        _raised = a.get("raised_at")
        # Unresolved is the store's open-alert record, not the delivery state beside it.
        _open = a.get("open")
        _mark = ('<span class="chip bad">unresolved</span>' if _open is True else
                 '<span class="chip">resolved</span>' if _open is False else "")
        alert_rows += (
            f'<tr><td class="dim">{_esc(_local_stamp(_raised)) if _raised else "at an unrecorded time"}</td>'
            f'<td class="nm">{_esc(shown(a.get("server") or ""))}</td>'
            f'<td><span class="chip warn">{_esc(str(a.get("kind") or ""))}</span></td>'
            f'<td>{full}</td>'
            f'<td>{_mark}</td>'
            f'<td class="dim">{_esc(str(a.get("state") or ""))}</td></tr>')
    alerts_tbl = ""
    if alert_rows:
        _listed = (mon.get("alerts") or [])[:20]
        _known = [a for a in _listed if isinstance(a.get("open"), bool)]
        _count = (f'<div class="note">{count_noun(len(_listed), "alert")} listed, newest first'
                  + (f'; {sum(1 for a in _known if a["open"])} of them unresolved'
                     if len(_known) == len(_listed) else '')
                  + f'. Unresolved across every server: {open_total}.</div>')
        alerts_tbl = ('<h2>alerts · what monitoring raised, in its own words</h2>' + _count +
                      '<div class="tscroll" tabindex="0" role="region" aria-label="table, scrolls horizontally"><table><thead><tr><th>when</th><th>server</th><th>kind</th>'
                      '<th>detail</th><th>resolved?</th><th>delivery</th></tr></thead>'
                      f'<tbody>{alert_rows}</tbody></table></div>')
    return (frame + state + err + head + stale_note + alerts_tbl
            + '<h2>servers under watch</h2>'
              '<div class="tscroll" tabindex="0" role="region" aria-label="table, scrolls horizontally"><table><thead><tr><th>server</th><th>last check</th><th>baseline</th>'
              '<th>open alerts</th><th>when</th></tr></thead>'
              f'<tbody>{"".join(parts)}</tbody></table></div>')


def gateway_roles(keys_file: str | None) -> list[str]:
    """The role names defined in the running gateway's principal registry, for the issue-key
    form. Empty when there is no file, no roles block, or the file cannot be read — the form then
    offers no role and the issued key is deny-by-default, which is the honest state anyway."""
    if not keys_file:
        return []
    try:
        import json as _json
        doc = _json.loads(Path(keys_file).read_text(encoding="utf-8"))
        roles = doc.get("roles")
        return sorted(str(r) for r in roles) if isinstance(roles, dict) else []
    except Exception:                             # noqa: BLE001 — an unreadable file offers none
        return []


def run_issue_key(name: str | None, role: str | None = None) -> dict[str, Any]:
    """Issue ONE agent key against the running gateway's registry, and hand it back once.

    The LiteLLM virtual-key ceremony applied to agents: the operator names an agent, picks a role
    (a bundle the registry already defines), and gets a key + a paste-able config. The gateway
    hot-reloads its registry, so the key works on the next call without a restart — and the
    per-caller audit shipped this morning means every call it makes is attributable to THAT
    agent, which is the whole argument for routing agents through the gateway rather than the
    per-agent hooks (a hook only ever sees a self-asserted client name).
    """
    name = (name or "").strip()
    if not name:
        return {"ok": False, "message": "an agent key needs a name — it is what the audit trail "
                                        "will attribute every call to"}
    gw = gateway_status()
    live = gw.get("live") or {}
    keys_file = live.get("keys_file")
    if not live:
        return {"ok": False, "message": "no gateway is running on this machine — start one with "
                                        "`mcpgawk enforce serve --listen 127.0.0.1:8080 "
                                        "--principals <file>`, then issue keys against it"}
    if not keys_file:
        return {"ok": False,
                "message": "this gateway was started without --principals, so it has no key "
                           "registry to add to. Restart it with --principals <file> to give each "
                           "agent its own identity."}
    try:
        from gawk_platform.enforce.identity import issue_key
    except ImportError:
        return {"ok": False, "message": "agent keys ship with mcpgawk Platform (the gateway)"}
    # "+reader" means: this bundle does not exist in the registry yet — write it from the tools
    # we have actually seen, then issue against it. Without this the derived roles would be a
    # picker that produces nothing, which is worse than no picker.
    if role and role.startswith("+"):
        role = role[1:]
        try:
            # The store as it is NOW (review Q6): this ran on whatever page was rendered last,
            # possibly another request's data.
            _ensure_role(keys_file, role,
                         roles_from_baseline({"store": _store_for_buttons()}).get(role) or [])
        except Exception as exc:                  # noqa: BLE001 — the reason goes ON the page
            return {"ok": False, "message": f"could not define role {role}: {exc}"}
    try:
        key = issue_key(keys_file, name, role=role or None)
    except Exception as exc:                      # noqa: BLE001 — the reason goes ON the page
        return {"ok": False, "message": f"could not issue a key for {name}: {exc}"}
    listen = live.get("listen") or "http://127.0.0.1:8080/mcp"
    snippet = ('{\n  "mcpServers": {\n    "gawk": {\n'
               f'      "url": "{listen}",\n'
               f'      "headers": {{"Authorization": "Bearer {key}"}}\n'
               '    }\n  }\n}')
    role_note = f" with role {role}" if role else " with NO grants yet (deny-by-default)"
    return {"ok": True, "secret": key, "snippet": snippet,
            "message": f"issued a key for {name}{role_note}. Copy it now — it is shown once, "
                       f"and the gateway already accepts it (no restart needed)."}


def gateway_status(home: Path | str | None = None) -> dict[str, Any]:
    """What the gateway control plane looks like from this machine, read-only.

    Positioning is deliberate (founder, 2026-08-01): the gateway is the product's frame — ONE
    endpoint in front of the fleet, per-principal keys, policy, refusals, audit — and scan/verify
    is how it knows. So the panel shows this surface with or without mcpgawk Platform installed:
    real audit rows when they exist, an honest "ships with mcpgawk Platform" otherwise — the same
    pattern `status` uses for deep monitoring. `home` is injectable for tests, like discover's.

    `live` is the gateway running RIGHT NOW, read from the enforce run row (kind='enforce',
    status='running', pid still alive on this host) — the only place the listen endpoint exists;
    inbound.serve only ever prints it. A readable runs.db with no such row honestly means "not
    running"; an UNREADABLE one is recorded as `runs_error`, never passed off as "not running" —
    a swallowed error must not look like a real answer.
    """
    import importlib.util
    import sqlite3

    # THROUGH behaviour_profile_path, never a hardcoded ~/.gawk: the hardcoded form is exactly
    # how the behaviour profile slipped past conftest's real-home guard (see that docstring).
    db = ((Path(home) / ".gawk") if home else behaviour_profile_path().parent) / "enforce-audit.db"
    out: dict[str, Any] = {
        "installed": importlib.util.find_spec("gawk_platform") is not None,
        "audit_present": db.is_file(),
        "events": [], "blocks": 0, "sessions": 0, "principals": [], "by_principal": [],
        "live": None, "unprotected": None,
    }
    # ONE read of the two facts every surface states (liveness.gateway_facts), shared with
    # `mcpgawk status`: is a gateway live on this host (the enforce run row), and has the licence
    # lapsed. `unprotected` is the LICENCE state alone ("grace" / "ended" / "lapsed"; the name is
    # historical: since 8 Dec 2026 a lapsed gateway keeps enforcing). It never says that a gateway
    # is running (W4, 2026-11-27: the pane spoke of a running gateway with none up). A licence check that raised is RECORDED as
    # `licence_error`, not swallowed (review Q13, 2026-11-12), and an unreadable registry as
    # `runs_error`: `runlog.list_runs` returns [] for one, which read as "not running".
    runs_db = str(Path(home) / ".mcpgawk" / "runs.db") if home else None
    from .liveness import gateway_facts
    out.update(gateway_facts(runs_db))
    if not db.is_file():
        return out
    try:
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        try:
            cols = ("at", "tool", "phase", "decision", "reason", "severity", "principal", "client")
            out["events"] = [dict(zip(cols, r)) for r in con.execute(
                "SELECT taken_at, tool_name, phase, decision, reason, severity, principal, client"
                " FROM events ORDER BY id DESC LIMIT 12")]
            # A BACKEND FAILURE IS NOT A POLICY BLOCK. `backend_error`/`timeout` rows carry
            # decision='block' so an allowed call always resolves to something (gateway.py's E4
            # rule), but counting them here told the operator the gateway had refused calls it had
            # actually ALLOWED and then watched die. The set is duplicated from
            # gawk_platform.enforce.gateway.FAILURE_PHASES because the panel ships in the FREE
            # package and cannot import the paid engine; `test_blocked_count_is_policy_only` pins
            # the two copies together so they cannot drift.
            out["blocks"] = con.execute(
                "SELECT COUNT(*) FROM events WHERE decision='block'"
                " AND phase NOT IN ('backend_error','timeout')").fetchone()[0]
            out["backend_failures"] = con.execute(
                "SELECT COUNT(*) FROM events WHERE decision='block'"
                " AND phase IN ('backend_error','timeout')").fetchone()[0]
            out["sessions"] = con.execute(
                "SELECT COUNT(DISTINCT session_id) FROM events").fetchone()[0]
            out["principals"] = [r[0] or "(no identity asserted)" for r in con.execute(
                "SELECT DISTINCT principal FROM events")]
            # Per-principal rollup, tool calls only: lifecycle rows (tool_name NULL) would count
            # every session per principal and say nothing about who DID what.
            out["by_principal"] = [
                {"principal": r[0] or "(no identity asserted)", "calls": r[1], "blocks": r[2] or 0,
                 "last": r[3]}
                for r in con.execute(
                    "SELECT principal, COUNT(*),"
                    " SUM(CASE WHEN decision='block'"
                    "          AND phase NOT IN ('backend_error','timeout')"
                    "     THEN 1 ELSE 0 END), MAX(taken_at)"
                    " FROM events WHERE tool_name IS NOT NULL"
                    " GROUP BY principal ORDER BY COUNT(*) DESC")]
        finally:
            con.close()
    except Exception as exc:                      # noqa: BLE001 — a broken db is a page note
        out["error"] = str(exc)
    return out


def _snippet_for(live: dict[str, Any]) -> str:
    """The "point your agent here" block for a RUNNING gateway — the exact config a customer
    pastes, not a description of one. HTTP shape from the live listen address; stdio has no
    address, so the honest offer there is `enforce install`, which wraps each configured server
    in place (the same wiring that gateway already has with the agent that launched it)."""
    if live.get("listen"):
        headers = (',\n      "headers": {"Authorization": "Bearer <your principal key>"}'
                   if live.get("keys") else "")
        cfg = ('{\n  "mcpServers": {\n    "gawk": {\n'
               f'      "url": "{live["listen"]}"{headers}\n'
               '    }\n  }\n}')
        return ('<div class="note">Point your agent here — one entry replaces every '
                'per-server block in its MCP config:</div>'
                f'<pre class="snip">{_esc(cfg)}</pre>')
    return ('<div class="note">This gateway speaks stdio to the agent that launched it — there '
            'is no address to share. To put every agent on this machine behind the gateway: '
            '<code>mcpgawk enforce install</code> (wraps each configured server in place, '
            'reversibly).</div>')


def _issue_key_form(live: dict[str, Any], token: str, action: dict[str, Any] | None,
                    d: dict[str, Any] | None = None) -> str:
    """The agent-invite ceremony: name an agent, pick a role, get ONE key + its config.

    LiteLLM's virtual-key flow, with agents as the invitees rather than people. Shown only with
    the panel token (issuing a credential is the most action-shaped thing this surface does, and
    an agent that merely opens the page must never be able to mint itself one) and only when a
    gateway with a key registry is actually running — an issue button pointing at nothing would
    be the "unblock that cannot work" pattern the sign-in button already avoids.
    """
    action = action or {}
    issued = ""
    if action.get("secret") and token:
        # Shown ONCE, and never persisted (see _persist_action's whitelist). No copy button:
        # the CSP forbids scripts, so the honest affordance is selectable text.
        #
        # ONLY WITH THE TOKEN, AND THEN CLEARED (review Q1, 2026-11-12). It sat in _ACTION until
        # another action ran and was rendered before the `if not token` check below, so any
        # tokenless GET of the panel (another tab, a local page, an agent) was served the new key.
        issued = ('<div class="note ok">Copy this now — it is not stored and cannot be shown '
                  f'again:</div><pre class="snip">{_esc(action["secret"])}</pre>'
                  f'<pre class="snip">{_esc(action.get("snippet") or "")}</pre>')
        _ACTION.update(secret="", snippet="")
    if not token:
        return issued + ('<div class="note">Issuing an agent key is a control, not state — it '
                         'appears only through the link printed in the terminal that started '
                         'the panel.</div>')
    if not live:
        return issued
    if not live.get("keys_file"):
        return issued + ('<div class="note warn">This gateway was started without '
                         '<code>--principals</code>, so it has no key registry: every caller is '
                         'the same principal and the audit cannot tell your agents apart. '
                         'Restart it with <code>--principals &lt;file&gt;</code> to give each '
                         'agent its own identity.</div>')
    roles = gateway_roles(live.get("keys_file"))
    derived = {} if roles else roles_from_baseline(d or {})
    if not roles and derived:
        opts = "".join(f'<option value="+{_esc(r)}">{_esc(r)} — {_esc(desc)}</option>'
                       for r, desc in ROLE_TEMPLATES if r in derived)
        return (issued
                + '<div class="ddh">Give an agent its own key</div>'
                + f'<div class="note">Name an agent, pick what it may touch, get a key — shown '
                  f'once. Paste that key into the agent\'s gateway config above; from then on '
                  f'its calls are attributed to it in the trail and limited to its grant. '
                  f'{_esc(role_evidence(d or {}))}</div>'
                + f'<form method="POST" action="/" class="filters">'
                  f'<input type="hidden" name="token" value="{_esc(token)}">'
                  f'<input type="hidden" name="tab" value="n7">'
                  f'<input name="name" aria-label="agent name" list="gw-principals" '
                  f'placeholder="pick a known agent or type a new name" '
                  f'title="Agents already seen by the gateway are in the list; a new name creates a new principal" '
                  f'maxlength="80" required>'
                  f'<select name="role"><option value="">no grants yet</option>{opts}</select>'
                  f'<button class="act-btn sm" name="act" value="issue-key">Issue agent key'
                  f'</button></form>')
    if roles:
        opts = "".join(f'<option value="{_esc(r)}">{_esc(r)}</option>' for r in roles)
        role_field = (f'<select name="role"><option value="">no grants yet</option>{opts}'
                      f'</select>')
        role_note = ""
    else:
        role_field = '<input type="hidden" name="role" value="">'
        role_note = ('<div class="note">No roles are defined in this registry yet. A key issued '
                     'now identifies its agent in the audit trail but can call nothing — add a '
                     '<code>"roles"</code> block (name → grant list) to grant in one step.</div>')
    return (issued + role_note
            + f'<form method="POST" action="/" class="filters">'
              f'<input type="hidden" name="token" value="{_esc(token)}">'
              f'<input type="hidden" name="tab" value="n7">'
              f'<input name="name" aria-label="agent name" list="gw-principals" '
              f'placeholder="pick a known agent or type a new name" '
              f'title="Agents already seen by the gateway are in the list; a new name creates a new principal" '
              f'maxlength="80" required>{role_field}'
              f'<button class="act-btn sm" name="act" value="issue-key">Issue agent key</button>'
              f'</form>')


def _playground_form(live: dict[str, Any], token: str) -> str:
    """Call a tool through the gateway, from here. The gateway's value is the DECISION it makes;
    until this, the panel could only show decisions some other process happened to trigger.

    Token-gated: this really calls a real tool on a real server. The tool list is fetched with no
    key (what an unauthenticated caller sees) purely to populate the picker — the CALL carries
    whatever key the operator pastes, which is what the audit will attribute it to.
    """
    if not token or not live.get("listen"):
        return ""
    probe = gateway_tools(live)
    if probe.get("tools"):
        opts = "".join(f'<option value="{_esc(t)}">{_esc(t)}</option>' for t in probe["tools"])
        picker = f'<select name="tool">{opts}</select>'
        note = ""
    else:
        picker = '<input name="tool" placeholder="tool name" maxlength="80" required>'
        note = (f'<div class="note">Could not list tools through the gateway'
                f'{" — " + _esc(probe.get("error") or "") if probe.get("error") else ""}. '
                f'Type a tool name to call it anyway.</div>'
                if not probe.get("ok") else
                '<div class="note">An unauthenticated caller sees no tools here — that is the '
                'gateway filtering by identity. Paste an agent key and name its tool.</div>')
    return (f'<div class="ddh">Try the gateway as an agent</div>'
            f'<div class="note">Prove a key works before wiring an agent: pick a tool, paste the '
            f'key, send it. The call takes the same '
            f'handlers, the same policy, and the decision lands in the trail below.</div>{note}'
            f'<form method="POST" action="/" class="filters">'
            f'<input type="hidden" name="token" value="{_esc(token)}">{picker}'
            f'<input type="hidden" name="tab" value="n7">'
            f'<input name="key" aria-label="agent key" placeholder="paste an agent key — issue one above if you have none" '
            f'title="The key is shown ONCE when you issue it (Issue agent key, above); it is never stored readable" '
            f'maxlength="200">'
            f'<input name="arguments" aria-label="tool arguments, JSON" placeholder=\'JSON arguments — {{}} for none\' '
            f'title=\'The tool&#39;s arguments as JSON, e.g. {{"query": "AAPL"}}; use {{}} to call with none\' maxlength="400">'
            f'<button class="act-btn sm" name="act" value="gw-call">Call through gateway</button>'
            f'</form>')


def _code_ticks(text: str) -> str:
    """Plain words with `backticked` commands, as HTML: escaped, each command in <code>. The
    words come from a source `mcpgawk status` prints as text (liveness), so they carry no markup."""
    return re.sub(r"`([^`]+)`", r"<code>\1</code>", _esc(text))


def _gateway_pane(gw: dict[str, Any], token: str = "",
                  action: dict[str, Any] | None = None, d: dict[str, Any] | None = None) -> str:
    """The Gateway tab body. Frame first, then the LIVE gateway if one is running (endpoint +
    point-your-agent-here + the agent-key ceremony), then who did what per principal, then the
    raw trail."""
    frame = ('<div class="note">One endpoint in front of every server: agents call the gateway, '
             'the gateway enforces your approved baseline, observed behaviour and policy per '
             'principal — and every allow and block lands in a hash-chained audit '
             'trail. Scan and verify are how it knows.</div>')
    # ONE answer (liveness.gateway_state), Trust's and `mcpgawk status`'s. The banner fired on
    # the licence state alone: "The gateway is passing every call through and enforcing NOTHING
    # … they are not protected" above "No gateway activity recorded on this machine yet", with
    # no gateway running and the guard hook on 3 of 5 agents (W4, 2026-11-27). The alarm is for
    # a LIVE gateway on a lapsed licence; with none running the lapse is still said, as itself.
    from .liveness import CANNOT_TELL, gateway_state
    gs = gateway_state(gw, _hook_cover(d) if d is not None else None)
    if gs.why and not gs.lapse and gs.running != CANNOT_TELL:
        # The licence could not be checked: the frame's "the gateway enforces your approved
        # baseline" is not known to be true, so the banner REPLACES it (review Q13, 2026-11-12).
        frame = (f'<div class="note warn"><b>{_esc(gs.title)}</b> '
                 f'{_code_ticks(gs.body)}</div>')
    elif gs.lapse and gs.running != CANNOT_TELL:
        frame = (f'<div class="note {"bad" if gs.alarm else "warn"}"><b>{_esc(gs.title)}</b> — '
                 f'{_code_ticks(gs.body)} {_code_ticks(gs.hook)} '
                 # FOUNDER "yes" 8 Dec 2026 (lapse words) and 11 Dec: a paid customer renews at /renew.
                 + ('<a href="https://mcp.gawk.dev/renew">Renew' if gs.lapse == "lapsed"
                  else '<a href="https://mcp.gawk.dev/subscribe">Subscribe')
                 + (f'</a> before {_esc(_by)} to keep the paid features.</div>'
                    if (_by := gs.renew_by)
                    else '</a> to use the paid features again.</div>')) + frame
    elif gs.running == CANNOT_TELL and gw.get("licence_error"):
        frame = ""          # nothing known about this gateway: no sentence saying it enforces
    live = gw.get("live")
    live_html = ""
    if live:
        what = _esc(str(live.get("target") or "your fleet"))
        since = _esc(str(live.get("since") or "")[:19])
        where = (f' · <code>{_esc(live["listen"])}</code>' if live.get("listen")
                 else " · stdio (no listener)")
        keys = " · per-principal keys in force" if live.get("keys") else ""
        live_html = (f'<div class="note ok">Gateway RUNNING since {since} — in front of '
                     f'{what}{where}{keys}</div>' + _gateway_signin_block(live, token)
                     + _snippet_for(live)
                     + _issue_key_form(live, token, action, d)
                     + _playground_form(live, token))
    elif gs.running == CANNOT_TELL:
        live_html = (f'<div class="note warn">{_esc(gs.title)} — {_esc(gs.body)}.</div>')
    if not live:
        live_html += _issue_key_form({}, token, action, d)
    if not gw.get("audit_present"):
        # "No gateway activity recorded … Start one" is for a machine where none is running. It
        # sat under the alarm that a gateway was passing every call through (W4).
        where = ("The running gateway has recorded no decision on this machine yet."
                 if live else
                 "The gateway ships with mcpgawk Platform — not installed in this environment."
                 if not gw.get("installed") else
                 "No audit trail on this machine."
                 if gs.running == CANNOT_TELL else
                 "No gateway running right now. No gateway activity recorded on this machine "
                 "yet. Start one: "
                 "<code>mcpgawk enforce serve --gateway-config deploy/gateway.example.yaml</code>")
        return (frame + live_html
                + f'<div class="note">{where} Deployable from one YAML: see '
                  f'<code>deploy/gateway.example.yaml</code> and the Docker image.</div>')
    # Backend failures are shown ONLY when there are some, and never folded into block(s): a call
    # the gateway allowed and the backend then dropped is not protection, and the operator has to
    # be able to tell the two apart at a glance.
    _failed = gw.get("backend_failures", 0)
    if gw.get("error"):
        # Review Q9, 2026-11-12: an unreadable audit DB still headlined "refused 0 call(s) across 0
        # agent session(s)", a count of nothing read, with the error in a grey note below. The
        # headline says it could not count.
        head = (f'<div class="filters"><span class="count" style="margin-left:0">'
                f'Could not read the audit trail ({_esc(gw["error"])}), so how many calls this '
                f'gateway {BLOCKED} is unknown.</span></div>')
    else:
        head = (f'<div class="filters"><span class="count" style="margin-left:0">'
            f'Since it started, this gateway has {BLOCKED} {gw.get("blocks", 0)} call(s)'
            + (f', seen {_failed} backend failure(s)' if _failed else '')
            + f' across {gw.get("sessions", 0)} agent session(s) · agents seen: '
              f'{_esc(", ".join(gw.get("principals") or []) or "none yet")}</span></div>'
              + '<datalist id="gw-principals">'
              + "".join(f'<option value="{_esc(p)}"></option>'
                        for p in (gw.get("principals") or []) if p and "identity" not in p)
              + '</datalist>')
    if not live and not gw.get("runs_error"):
        _gtok = token                         # this page's own (review Q6)
        _gw_dir = behaviour_profile_path().parent / "gateway"
        if (_gw_dir / "gateway.yaml").exists():
            live_html += (
                '<div class="note">Your generated config: <code>'
                f'{_esc(str(_gw_dir / "gateway.yaml"))}</code> — start it with the button '
                'below, or by hand: <code>mcpgawk enforce serve --gateway-config '
                f'{_esc(str(_gw_dir / "gateway.yaml"))}</code></div>')
        if _gtok:
            _glabel = ("Start gateway" if (_gw_dir / "gateway.yaml").exists()
                       else "Generate config from this fleet & start gateway")
            live_html += (
                f'<form method="POST" action="/" style="margin:0 16px 13px">'
                f'<input type="hidden" name="token" value="{_esc(_gtok)}">'
                f'<input type="hidden" name="tab" value="n7">'
                f'<button class="act-btn" name="act" value="gateway-start" title="Generates a '
                f'loopback config from your fleet if none exists (no secrets written), then '
                f'starts the gateway detached — your click is the consent">{_glabel}'
                f'</button></form>')
        # ONE command, and the real path. This note and the "Your generated config" note above it
        # gave two different start commands on one screen, this one pointing at a path that only
        # exists in the repo checkout (2026-09-03). When a generated config exists, name it.
        _cfg_path = (str(_gw_dir / "gateway.yaml") if (_gw_dir / "gateway.yaml").exists()
                     else "deploy/gateway.example.yaml")
        live_html += ('<div class="note">No gateway running right now — the trail below is '
                      'from earlier sessions. Start one: <code>mcpgawk enforce serve '
                      f'--gateway-config {_esc(_cfg_path)}</code></div>')
    per = ""
    if gw.get("by_principal"):
        ups = principal_upstreams((live or {}).get("keys_file"))
        parts = []
        _events = gw.get("events") or []
        for p in gw["by_principal"]:
            pname = str(p.get("principal") or "")
            blocked = (f'<span class="chip bad">{p["blocks"]}</span>' if p.get("blocks") else "0")
            own = ", ".join(ups.get(pname) or []) or "—"
            # The principal's own slice of the trail, in place — a flat total next to a name
            # answered nothing ([FOUNDER] 2026-08-15: drill-down, not static fields).
            mine = [e for e in _events
                    if str(e.get("principal") or "(no identity asserted)") == (pname or "(no identity asserted)")
                    ][:10]
            _prows = "".join(
                f'<tr><td class="dim"><span title="{_esc(str(e.get("at") or ""))}">'
                f'{_esc(_ago(str(e.get("at") or "")))}</span></td>'
                f'<td class="nm">{_esc(str(e.get("tool") or "—"))}</td>'
                f'<td>{_esc(outcome_word(e.get("decision"))[0])}</td>'
                f'<td class="dim">{_esc(str(e.get("reason") or ""))}</td></tr>'
                for e in mine) or \
                '<tr><td colspan="4" class="dim">no calls from this principal in the ' \
                'loaded trail</td></tr>'
            _pdrill = (f'<details class="sessdrill"><summary class="whysum">its own trail'
                       f'</summary><table class="mini"><thead><tr><th>when</th><th>tool</th>'
                       f'<th>decision</th><th>reason</th></tr></thead>'
                       f'<tbody>{_prows}</tbody></table></details>')
            parts.append(
                f'<tr><td class="nm">{_esc(pname)}<br>{_pdrill}</td>'
                f'<td class="num">{_num(p.get("calls", 0))}</td>'
                f'<td class="num">{_num(blocked)}</td>'
                f'<td class="dim">{_esc(own)}</td>'
                f'<td class="dim"><span title="{_esc(str(p.get("last") or ""))}">'
                f'{_esc(_ago(str(p.get("last") or "")))}</span></td></tr>')
        note = ""
        if not ups:
            note = ('<div class="note">No agent carries its own credential for a backend yet, so '
                    'every call upstream is made as the gateway. Your browser sign-in is the '
                    '<b>operator\'s</b> credential — reusing it for every agent would make them '
                    'all act as you, and the trail could not tell them apart. Give an agent its '
                    'own access by adding an <code>upstream</code> block to its principal in the '
                    'registry (this panel never collects secrets).</div>')
        per = (note + '<table><thead><tr><th>principal</th><th>calls</th><th>blocked</th>'
               '<th>own credentials for</th><th>last seen</th></tr></thead>'
               f'<tbody>{"".join(parts)}</tbody></table>')
    rows = "".join(
        f'<tr><td class="dim"><span title="{_esc(str(e.get("at") or ""))}">'
        f'{_esc(_ago(str(e.get("at") or "")))}</span></td>'
        f'<td class="nm">{_esc(str(e.get("tool") or "—"))}</td>'
        f'<td>{_esc(outcome_word(e.get("decision"))[0])}</td>'
        f'<td class="dim">{_esc(str(e.get("reason") or ""))}</td>'
        f'<td>{_esc(str(e.get("principal") or "—"))}</td>'
        f'<td class="dim">{_esc(str(e.get("client") or "—"))}</td></tr>'
        for e in gw.get("events") or [])
    err = (f'<div class="note">audit trail unreadable: {_esc(gw["error"])}</div>'
           if gw.get("error") else "")
    return (frame + live_html + head + err + per
            + '<table><thead><tr><th>when</th><th>tool</th><th>decision</th><th>reason</th>'
              '<th>principal</th><th>client</th></tr></thead>'
              f'<tbody>{rows}</tbody></table>')


def _transport_flag(entry: dict | None, url: str) -> str:
    """`--sse` or `--http` — scan has to be TOLD which, because a URL is not a config path.

    SSE is chosen only on evidence (the entry declares it, or the URL ends in the conventional
    /sse), because guessing the transport wrong fails just as loudly as guessing the argument
    shape wrong did.
    """
    declared = ""
    if isinstance(entry, dict):
        for key in ("type", "transport"):
            value = entry.get(key)
            if isinstance(value, str):
                declared += value.lower()
    if "sse" in declared or url.rstrip("/").endswith("/sse"):
        return "--sse"
    return "--http"


def _run_login_cli(url: str, flag: str = "--http"):
    """The real `mcpgawk scan --http <url> --login` flow, in this same interpreter.

    Module-level so a test can stand in a fake without patching subprocess for everyone. 330s:
    the OAuth callback itself waits up to 5 minutes for the human to finish in the browser.

    `flag` is only nominally optional. This used to pass the URL as scan's POSITIONAL argument,
    which is a config FILE PATH (`cli.py:_load_config` opens it) — so every panel sign-in died
    with `FileNotFoundError: No such file or directory: 'https://…'` and reported it as
    "sign-in did not complete", blaming the sign-in for an argument bug. Found 2026-08-03 by the
    founder clicking the button on a real server, reproduced in one command afterwards.

    NOT `capture_output`. The flow PRINTS the authorisation URL (oauth_login._redirect, with
    flush) precisely so a human whose browser did not open can paste it — and capturing that into a
    pipe nobody reads until the child exits meant the panel showed "Running login…" for five and a
    half minutes and then "sign-in for kite did not complete". The sign-in never failed; it was
    never SHOWN to the human. Confirmed on the founder's own fleet 2026-08-14, and it is the second
    time this path has blamed the sign-in for a panel bug (see the argument bug above).

    So: the child writes to a real file, which the caller can read WHILE it runs.
    """
    import subprocess
    import sys as _sys
    import tempfile
    log = tempfile.NamedTemporaryFile("w+", prefix="mcpgawk-login-", suffix=".log", delete=False)
    proc = subprocess.Popen([_sys.executable, "-m", "mcpgawk", "scan", flag, url, "--login"],
                            stdout=log, stderr=subprocess.STDOUT, text=True)
    return proc, log.name


#: The ONE in-band sign-in the panel is holding for a click — name, child, log, url, started.
_SIGNIN_CHILD: dict[str, Any] = {}
_SIGNIN_LOCK = __import__("threading").Lock()
#: The sign-in child CURRENTLY RUNNING (either branch of run_login), from the moment it exists —
#: name, proc, cancelled. Until 2026-09-07 the OAuth child that holds "running" for up to 330 s
#: was a local variable nobody could reach, so a sign-in the browser could not finish (robinhood,
#: figma) had no way out and dropped every other press meanwhile (founder: "the immediate user
#: behaviour will be panic or an impression that says the product is broken").
_LOGIN_CHILD: dict[str, Any] = {}


def _register_login_child(name: str, proc) -> None:
    with _SIGNIN_LOCK:
        _LOGIN_CHILD.clear()
        _LOGIN_CHILD.update(name=name, proc=proc, cancelled=False)


def _login_cancelled(name: str) -> bool:
    with _SIGNIN_LOCK:
        return bool(_LOGIN_CHILD.get("cancelled")) and _LOGIN_CHILD.get("name") == name


def run_login_cancel(name: str | None) -> dict[str, Any]:
    """The way out of a sign-in that is asking, waiting in the browser, or held for the click.
    Terminates the child (both wait loops in run_login break on `proc.poll()`, so the running
    action returns within a second and says "cancelled by you"); a HELD child is stopped and
    forgotten here directly. Never blocks the request on the child's exit."""
    stopped: list[str] = []
    with _SIGNIN_LOCK:
        lc = dict(_LOGIN_CHILD)
        held = dict(_SIGNIN_CHILD)
        if lc.get("proc") is not None and (not name or lc.get("name") == name):
            _LOGIN_CHILD["cancelled"] = True
            try:
                if lc["proc"].poll() is None:
                    lc["proc"].terminate()
                    stopped.append(str(lc.get("name")))
            except Exception:                      # noqa: BLE001 — already gone is fine
                pass
        if held.get("proc") is not None and (not name or held.get("name") == name):
            try:
                if held["proc"].poll() is None:
                    held["proc"].terminate()
            except Exception:                      # noqa: BLE001
                pass
            _SIGNIN_CHILD.clear()
            if str(held.get("name")) not in stopped:
                stopped.append(str(held.get("name")))
    _ACTION.update(login_url="", signin_pending="", notice="")
    if not stopped:
        return {"ok": False, "level": "warn",
                "message": f"nothing to cancel for {name or 'a sign-in'} — no sign-in is running or kept open"}
    return {"ok": True, "level": "warn",
            "message": f"{', '.join(stopped)} sign-in cancelled by you — nothing was stored"}


def _run_signin_cli(name: str):
    """The real `mcpgawk scan --only <name> --sign-in --yes` flow as a child, stdin piped.

    `MCPGAWK_SIGNIN_WAIT=stdin` tells the CLI a person is behind the pipe (the panel's button);
    the child prints the link, then blocks on one newline, then checks the server's OWN word on
    the session once and measures through it. One implementation, two front doors."""
    import subprocess
    import sys as _sys
    import tempfile
    log = tempfile.NamedTemporaryFile("w+", prefix="mcpgawk-signin-", suffix=".log", delete=False)
    env = {**os.environ, "MCPGAWK_SIGNIN_WAIT": "stdin"}
    proc = subprocess.Popen([_sys.executable, "-m", "mcpgawk", "scan", "--only", name,
                             "--sign-in", "--yes"],
                            stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT,
                            text=True, env=env)
    return proc, log.name


def _signin_child_alive() -> bool:
    with _SIGNIN_LOCK:
        proc = _SIGNIN_CHILD.get("proc")
    try:
        return proc is not None and proc.poll() is None
    except Exception:                              # noqa: BLE001 — a fake or a gone process
        return False


def _stop_signin_child(proc) -> None:
    """TERM first so the child's `held.close()` runs and its mcp-remote grandchild follows; KILL
    only if it lingers. An orphaned `mcp-remote https://mcp.kite.trade/mcp` is exactly what a
    careless cleanup mistook for its own on 2026-09-04."""
    try:
        if proc.poll() is not None:
            return
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:                          # noqa: BLE001 — subprocess.TimeoutExpired
            proc.kill()
    except Exception:                              # noqa: BLE001 — already gone is fine
        pass


def _read_log(log_path: str) -> str:
    try:
        return pathlib.Path(log_path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _await_child_link(proc, log_path: str, seconds: float) -> str:
    """Poll the child's log for the sign-in link (the OAuth flow's phrase, printed by --sign-in
    too) until it appears, the child exits, or `seconds` pass. "" when there is none."""
    import re as _re
    import time as _time
    deadline = _time.monotonic() + seconds
    while _time.monotonic() < deadline:
        hit = _re.search(r"paste this into a browser:\s*(https?://\S+)", _read_log(log_path))
        if hit:
            return hit.group(1).rstrip(".,)")
        if proc.poll() is not None:
            break
        _time.sleep(0.5)
    hit = _re.search(r"paste this into a browser:\s*(https?://\S+)", _read_log(log_path))
    return hit.group(1).rstrip(".,)") if hit else ""


def run_login_done(name: str | None) -> dict[str, Any]:
    """The human says the browser said yes: hand the held child its Enter, and report what the
    server said and what was measured — in the child's words, never a guess."""
    with _SIGNIN_LOCK:
        held = dict(_SIGNIN_CHILD)
    if not held or (name and held.get("name") != name):
        return {"ok": False,
                "message": (f"no sign-in is waiting for {name or 'this server'} — click "
                            f"‘sign in’ first, then ‘I have signed in’ once the browser says so")}
    proc, log_path, url = held["proc"], held["log_path"], held.get("url") or ""
    name = held["name"]
    try:
        if proc.poll() is None and proc.stdin is not None:
            try:
                proc.stdin.write("\n")
                proc.stdin.flush()
                proc.stdin.close()
            except (BrokenPipeError, OSError, ValueError):
                pass
        try:
            proc.wait(timeout=300)
        except Exception:                          # noqa: BLE001 — subprocess.TimeoutExpired
            proc.kill()
            return {"ok": False,
                    "message": f"{name}: the signed-in measurement did not finish within 5 minutes"}
    finally:
        with _SIGNIN_LOCK:
            if _SIGNIN_CHILD.get("proc") is proc:
                _SIGNIN_CHILD.clear()
    out = _read_log(log_path)
    lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
    measured = next((ln for ln in lines if ln.startswith("measured ") and "signed-in session" in ln), "")
    if measured:                                   # the child's own word is the evidence, not its exit code
        signed = next((ln for ln in lines if ln.startswith("signed in —")), "")
        return {"ok": True, "level": "ok",
                "message": f"{name}: {measured}" + (f" · {signed}" if signed else "")}
    refused = next((ln for ln in lines if "does not consider this session signed in" in ln), "")
    if refused:
        return {"ok": False, "message": f"{name}: {refused.split(': ', 1)[-1]}"}
    from .remote_login import SESSION_KEPT_OPEN
    ended = next((ln for ln in lines if SESSION_KEPT_OPEN in ln and "scanning it the ordinary way" in ln), "")
    if ended:
        return {"ok": False, "message": f"{name}: {ended.split(': ', 1)[-1]}"}
    return {"ok": False,
            "message": f"sign-in for {name} did not complete — {_login_failure_detail(name, url, out)}"}


def _oauth_unsupported_reason(url: str) -> str:
    """"" if this endpoint plausibly speaks OAuth, else WHY it does not — in the operator's words.

    Two cheap, bounded questions, both answered in well under a second: does the endpoint challenge
    an unauthenticated request (401/403 + `WWW-Authenticate`), and does it publish either OAuth
    discovery document? A server that answers neither has no browser flow for us to start.

    Never raises and never blocks the button on a network hiccup: an unreachable check returns ""
    (proceed), because refusing a sign-in because our probe failed would be its own false negative.
    """
    import json as _json
    import urllib.error
    import urllib.parse
    import urllib.request
    try:
        parts = urllib.parse.urlsplit(url)
        origin = f"{parts.scheme}://{parts.netloc}"
        body = _json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                            "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                                       "clientInfo": {"name": "mcpgawk", "version": "1"}}}).encode()
        # A real user-agent: kite answers curl with 200 and urllib with a Cloudflare 403, and a
        # bare 403 read as "it challenged us" is exactly the false positive that kept the dead
        # sign-in button on screen.
        req = urllib.request.Request(url, data=body, method="POST", headers={
            "content-type": "application/json",
            "accept": "application/json, text/event-stream",
            "user-agent": "mcpgawk/panel (+https://mcp.gawk.dev)"})
        challenged = False
        try:
            with urllib.request.urlopen(req, timeout=6) as r:
                r.read(1)                      # answered WITHOUT auth: no challenge
        except urllib.error.HTTPError as exc:
            # WWW-Authenticate is THE signal (RFC 9728 / OAuth): a bare 401/403 can be a bot
            # block, a firewall, or a proxy, none of which have a browser flow for us to run.
            challenged = bool(exc.headers.get("WWW-Authenticate"))
        except Exception:                      # noqa: BLE001 — unreachable: do not block the button
            return ""
        if challenged:
            return ""
        for well_known in (".well-known/oauth-authorization-server",
                           ".well-known/oauth-protected-resource"):
            try:
                with urllib.request.urlopen(f"{origin}/{well_known}", timeout=6) as r:
                    if r.status == 200:
                        return ""
            except urllib.error.HTTPError:
                continue
            except Exception:                  # noqa: BLE001
                return ""
        return ("it answers without asking us to authenticate and publishes no OAuth metadata, so "
                "there is no browser flow to run. If it needs credentials, they are in-band — look "
                "at the server's own tools, or set a header on the entry")
    except Exception:                          # noqa: BLE001 — a check that fails must not block
        return ""


#: How a server says NO to a pasted key, in its own words. The rule used to be four words, and
#: "Unauthorized — key rejected" contains none of them: it was recorded as a sign-in (review Q7).
_CONFIGURE_REFUSED = re.compile(
    r"(?i)\b(?:not\s+configured|errors?|invalid|fail(?:ed|ure|s)?|unauthori[sz]ed|rejected|denied|"
    r"forbidden|expired|revoked|wrong|incorrect|could\s+not|cannot|can[’']t|unable|unsuccessful|"
    r"missing|not\s+authenticated|not\s+signed\s+in|not\s+connected|not\s+valid|40[13])\b")
#: How it says YES. Required: an answer that says neither is not assumed to be a sign-in.
_CONFIGURE_ACCEPTED = re.compile(
    r"(?i)\b(?:configured|connected|authenticated|signed\s+in|logged\s+in|accepted|"
    r"success(?:ful|fully)?|verified|working|valid|ready|ok)\b")


def _configure_verdict(text: str) -> str:
    """"refused", "accepted" or "unclear", from what the server said after a key was pasted.
    A refusal wins over an acceptance in the same answer ("configured, but the key is invalid")."""
    if _CONFIGURE_REFUSED.search(text or ""):
        return "refused"
    return "accepted" if _CONFIGURE_ACCEPTED.search(text or "") else "unclear"


def run_login_configure(name: str | None, value: str | None) -> dict[str, Any]:
    """Finish a guided in-band setup: hand the user's API key to the server's own configure tool,
    then ask its status tool for the verdict. The key is passed through and never stored."""
    from . import discover, remote_login
    if not name or not value:
        return {"ok": False, "message": "configure needs the server name and the pasted key"}
    try:
        entry = discover.discover_servers().get(name)
    except Exception as exc:                      # noqa: BLE001
        return {"ok": False, "message": f"could not read the fleet: {exc}"}
    if not entry:
        return {"ok": False, "message": f"no server named {name!r} in the current fleet"}
    launchable = dxt.resolve_for_launch(entry) or {}
    if not launchable.get("command"):
        return {"ok": False, "message": f"{name} cannot be launched from here"}
    result = remote_login.inband_setup(
        launchable["command"], list(launchable.get("args") or []),
        dict(launchable.get("env") or {}), "configure", value)
    if not result:
        _ACTION.update(setup_text="", setup_key="")
        return {"ok": False, "message": f"{name} has no configure tool of the expected shape; "
                                        f"run mcpgawk verify to see what it exposes"}
    kind, status_text = result
    if kind == "error":
        # The step stopped before the server's verdict. The paste field stays: the person has
        # the key in hand and must not be sent round generate_keypair again for our failure.
        return {"ok": False, "message": f"{name}: configure did not finish — {status_text}. "
                                        f"Paste the key again once this is fixed; it was not stored."}
    _ACTION.update(setup_text="", setup_key="")   # the flow is spent: the server has answered
    verdict = _configure_verdict(status_text)
    bad = verdict != "accepted"
    rows = [{"server": name, "outcome": "sign-in status",
             "level": {"accepted": "ok", "refused": "bad"}.get(verdict, "warn"),
             "detail": status_text if verdict != "unclear" else
             f"{status_text} (this does not say the key was accepted, so no sign-in was recorded)"}]
    if not bad:
        # The server's own verdict is the evidence a person signed in: record it where the
        # sign-in offer looks, then measure what the server shows to a signed-in session — the
        # press that sent the key already launched this server, so it is the consent for
        # the scan too. Without both, the card kept asking for a sign-in that had just
        # succeeded and the baseline stayed "measured signed out" (founder, 2026-09-08).
        try:
            remote_login.mark_local_signin(name)
        except Exception as exc:                   # noqa: BLE001 — the verdict above still stands
            rows.append({"server": name, "outcome": "sign-in mark", "level": "warn",
                         "detail": f"could not record the sign-in: {exc}"})
        before = _measured_tool_count(name)
        try:
            scanned = run_scan(name, launch=True)
        except Exception as exc:                   # noqa: BLE001
            scanned = {"ok": False, "message": f"re-measure failed: {exc}"}
        after = _measured_tool_count(name)
        rows.append({"server": name, "outcome": "measured signed in",
                     "level": "ok" if scanned.get("ok") else "warn",
                     "detail": (str(scanned.get("message") or "")
                                + _signed_in_delta(before, after))})
    return {"ok": not bad, "message": f"{name}, in its own words:", "rows": rows}


def _measured_tool_count(name: str) -> int | None:
    """Tools on this server's latest measurement, or None when there is no record. Bounded and
    never raising: it exists to make one sentence honest, not to gate anything."""
    try:
        from . import history as _h
        st = _h.load()
        key = _h.resolve(st, name)
        rec = _h.last(st, key) if key else None
        if not rec:
            return None
        return sum(1 for k in (rec.get("items") or {}) if str(k).startswith("tool."))
    except Exception:                              # noqa: BLE001
        return None


def _signed_in_delta(before: int | None, after: int | None) -> str:
    """What the sign-in actually changed about the MEASUREMENT — the sentence the founder was
    owed on 2026-09-08. Revolut X signed in and the count did not move, because a credential
    does not change what a server LISTS; it changes what the listed tools RETURN, and a scan
    never calls them. Saying "21 tools recorded" and stopping let a real success read as nothing
    having happened."""
    if after is None:
        return ""
    if before is None:
        return f" · first measurement of this server: {after} tool(s)."
    if after == before:
        return (f" · the same {after} tool(s) it listed signed out — a sign-in does not change "
                f"what a server LISTS, it changes what those tools RETURN. A verify run calls "
                f"them; that is where the difference shows.")
    return (f" · {after} tool(s) now, against {before} signed out — signing in changed what this "
            f"server is willing to list.")


def run_pin(name: str | None) -> dict[str, Any]:
    """Pin an unpinned package IN THE PERSON'S CONFIG FILES — the panel doing the edit it used to
    describe.

    [FOUNDER 2026-09-08] "it is not providing a clear expected outcome from a end user point of
    view." Measured on their queue the same day: 5 of 14 items ended in "go and hand-edit JSON,
    then press I fixed it", and exactly one item changed anything on the machine when pressed.
    Everything needed for the edit was already on the screen: the file, the string in it, and the
    version this machine has actually resolved.

    Synchronous — it is a file write, not a subprocess. Every safety property lives in
    `configedit` (minimal text edit, structural proof, backup, atomic replace, abort if the file
    moved under us); this function only decides WHAT to write and reports what happened per file.
    """
    from . import configedit
    from .supplychain import extract_package
    if not name:
        return {"ok": False, "message": "pin needs the server name"}
    try:
        d = collect()
    except Exception as exc:                       # noqa: BLE001
        return {"ok": False, "message": f"could not read this machine's config: {exc}"}
    entry = (d.get("entries") or {}).get(name) or {}
    if not entry:
        return {"ok": False, "message": f"{name} is not in any config on this machine"}
    try:
        pkg = extract_package(entry.get("command") or "", entry.get("args") or [])
    except Exception:                              # noqa: BLE001
        pkg = None
    if not pkg or pkg[0] != "npm":
        return {"ok": False, "message": f"{name} is not launched from an npm package — "
                                        f"mcpgawk will not guess this edit"}
    spec = pkg[1]
    pkg_name = (spec.split("@", 1)[0] if not spec.startswith("@")
                else "@" + spec[1:].split("@", 1)[0])
    vers = _npm_versions_on_this_machine(spec)
    if not vers:
        return {"ok": False, "message": f"no {pkg_name} has been resolved on this machine yet, so "
                                        f"there is no version to pin to. Run it once, or pin it by "
                                        f"hand with the version `npm view {pkg_name} version` prints"}
    pinned = f"{pkg_name}@{vers[-1]}"
    if spec == pinned:
        return {"ok": True, "message": f"{name} already launches `{pinned}`", "rows": []}

    clients = [str(c) for c in (entry.get("_clients") or [])]
    by_client = _config_files_naming(name, clients, d.get("sources") or [])
    paths: list[Path] = []
    for rels in by_client.values():
        for rel in rels:
            import glob as _glob
            paths.extend(Path(fp) for fp in _glob.glob(str(Path.home() / rel))[:20])
    if not paths:
        return {"ok": False, "message": f"no config file on this machine names {name}"}

    rows, changed, failed = [], 0, []
    for path in paths:
        edit = configedit.plan_pin(path, name, spec, pinned)
        res: dict[str, Any] = configedit.apply_pin(edit) if edit.ok else {"ok": False, "changed": 0,
                                                          "message": edit.reason}
        # the banner's row shape is server/outcome/detail/level — anything else renders blank
        rows.append({"server": str(path).replace(str(Path.home()), "~"),
                     "outcome": ("pinned" if res.get("changed") else
                                 "already pinned" if res.get("ok") else "not written"),
                     "detail": str(res.get("message") or ""),
                     "level": "ok" if res.get("ok") else "bad"})
        changed += int(res.get("changed") or 0)
        if not res.get("ok"):
            failed.append(str(path.name))
    if changed:
        msg = (f"{name} now launches `{pinned}` — {changed} launch arg"
               f"{'' if changed == 1 else 's'} rewritten in "
               f"{len(paths) - len(failed)} file{'' if len(paths) - len(failed) == 1 else 's'}. "
               f"Restart {' and '.join(clients) or 'the client'} for it to take effect; "
               + ("a backup is beside it." if len(paths) - len(failed) == 1
                  else "a backup of each file is beside it."))
        return {"ok": True, "message": msg, "rows": rows, "level": "ok"}
    return {"ok": False, "level": "bad", "rows": rows,
            "message": f"nothing was written for {name}" + (f" ({', '.join(failed)})" if failed else "")}


def run_signin_aside(name: str | None, undo: bool = False) -> dict[str, Any]:
    """Record, or withdraw, the person's "this server is not available to me".

    NOT a mute and never presented as one: nothing is silenced, no finding is hidden, the item
    keeps its place in the queue's tail and its fleet row still says "Set aside". The only thing
    that changes is that mcpgawk stops counting it as something that needs the operator — which
    is the honest answer for a server the operator has told us they cannot reach.

    Deliberately NOT behind `approval_blocked_reason`. That gate guards MOVING THE TRUSTED
    BASELINE; this writes no baseline and silences no finding, and it fires on the environment of
    the process — so gating it would make the button dead in every panel launched from an agent
    session, which is how the founder launches it (measured 2026-09-08). A dead button is the
    defect this week was spent removing.
    """
    from . import remote_login
    if not name:
        return {"ok": False, "message": "set aside needs the server name"}
    try:
        done = remote_login.set_signin_aside(name, aside=not undo)
    except Exception as exc:                       # noqa: BLE001
        return {"ok": False, "message": f"could not record it: {exc}"}
    if not done:
        return {"ok": False,
                "message": f"could not write the record for {name} — nothing changed"}
    return {"ok": True,
            "message": (f"{name} is back in the queue — mcpgawk will ask for its sign-in again"
                        if undo else
                        f"{name} set aside — it stays listed and its row still says so, "
                        f"but it no longer counts as something that needs you")}


def run_login(name: str | None) -> dict[str, Any]:
    """Complete ONE server's interactive browser sign-in, from the panel.

    The "needs your sign-in" row used to end with "run `mcpgawk scan --login <url>` in your own
    terminal" — a dead end with a button-shaped hole. This runs the SAME flow: the browser opens
    on this machine, the token lands in ~/.gawk/oauth, and nothing new is invented — so the
    consent story is unchanged, only the typing is gone.
    """
    from . import discover, remote_login
    if not name:
        return {"ok": False, "message": "sign-in needs a server name"}
    try:
        servers = discover.discover_servers()
    except Exception as exc:                      # noqa: BLE001 — the failure goes ON the page
        return {"ok": False, "message": f"could not read the fleet: {exc}"}
    entry = servers.get(name)
    if entry is None:
        return {"ok": False,
                "message": f"no server named {name!r} in the current fleet — refresh and retry"}
    url = remote_login.login_url(entry, name)
    if not url:
        # A LOCAL server can still have an in-band sign-in surface (Revolut X: a Desktop
        # extension whose check_auth_status returns the numbered setup steps and instructs
        # clients to present them). The click is the consent to launch it — the same model as
        # the row's verify button. dxt resolves Desktop's own defaults for the launch env.
        if entry.get("command"):
            launchable = dxt.resolve_for_launch(entry) or {}
            if launchable.get("command"):
                # GUIDED first: if the server has a key-generation tool, RUN it — reciting "run
                # the generate_keypair tool" at a user who has no way to run it is a dead end
                # ([FOUNDER] 2026-08-14: "it is not working"). The result (a PUBLIC key) goes on
                # the banner to copy, next to a form that finishes the job with the API key they
                # bring back.
                setup = remote_login.inband_setup(
                    launchable["command"], list(launchable.get("args") or []),
                    dict(launchable.get("env") or {}), "start")
                if setup and setup[0] == "error":
                    return {"ok": False,
                            "message": f"{name}: its key-generation tool failed — {setup[1]}"}
                if setup:
                    _, setup_text = setup
                    _ACTION.update(setup_text=setup_text, setup_key=name, login_url="")
                    return {"ok": True,
                            "message": f"{name}: keypair ready — finish the steps below and "
                                       f"you are signed in."}
                inband = remote_login.inband_login(
                    command=launchable["command"], args=list(launchable.get("args") or []),
                    env=dict(launchable.get("env") or {}))
                if inband:
                    auth_url, server_text = inband
                    _ACTION.update(login_url=auth_url or "", notice="")
                    _open_login_in_browser(auth_url or "")
                    return {"ok": True,
                            "message": f"{name}, in its own words:",
                            "rows": [{"server": name, "outcome": "sign-in steps",
                                      "level": "warn", "detail": server_text}]}
        return {"ok": False,
                "message": f"{name} has no browser sign-in we can run: it is not an mcp-remote "
                           f"launcher, and the last scan did not see it ask for credentials"}
    # DOES THIS SERVER ACTUALLY DO OAUTH? Measured on the founder's fleet 2026-08-14: `kite`
    # answers `initialize` with 200 and NO auth challenge, and both OAuth discovery endpoints 404 —
    # its sign-in is IN-BAND (one of its own tools returns a broker link). The panel offered a
    # browser OAuth flow anyway, which cannot succeed, and then sat on "Running login · kite…" for
    # 330 seconds before blaming the sign-in. Ask first; a server that never challenges us has no
    # OAuth flow to run, and saying so in two seconds beats hanging for five and a half minutes.
    unsupported = _oauth_unsupported_reason(url)
    if unsupported:
        # NOT the end of the story. kite and Revolut X sign in through their OWN login tool — the
        # tool returns the real authorisation URL bound to a session ([FOUNDER] 2026-08-14: "every
        # time kite connects me to the webpage and i need to provide access"). A genuine panel
        # does that call FOR the user and hands them the link, instead of telling them to go look
        # at the server's tools themselves.
        # HELD, not fire-and-forget: the link kite returns is bound to the session that asked,
        # and closing that session killed every link on arrival ("session error" the moment the
        # founder clicked, 2026-08-14). The session now stays alive ~5 minutes while the human
        # authorises.
        # kite and Revolut X sign in through their OWN login tool — the tool returns the real
        # authorisation URL bound to a session ([FOUNDER] 2026-08-14: "every time kite connects
        # me to the webpage and i need to provide access"). The button used to hand out that link
        # and let the held session close having measured nothing (`inband_login_held`) — the same
        # defect d011d04 fixed in the CLI (`scan --sign-in`) and left in place here, so the
        # founder's successful kite sign-in on 2026-09-04 changed nothing on the page. The panel
        # now drives THAT CLI path as a child, publishes its link, and keeps the child waiting for
        # the "I have signed in" click (login-done), which is the child's Enter.
        proc, log_path = _run_signin_cli(name)
        _register_login_child(name, proc)
        link = _await_child_link(proc, log_path, seconds=60.0)
        if _login_cancelled(name):
            _stop_signin_child(proc)
            return {"ok": False, "level": "warn",
                    "message": f"{name} sign-in cancelled by you — nothing was stored"}
        if link:
            with _SIGNIN_LOCK:
                previous = _SIGNIN_CHILD.get("proc")
                _SIGNIN_CHILD.clear()
                _SIGNIN_CHILD.update(name=name, proc=proc, log_path=log_path, url=url,
                                     started=_now())
            if previous is not None and previous is not proc:
                _stop_signin_child(previous)        # a second click must not orphan the first
            _ACTION.update(
                login_url=link, signin_pending=name,
                notice=(f"{name} signs in through its own login tool, and that login belongs to "
                        f"ONE MCP session. This link authorises the session mcpgawk is holding — "
                        f"it does NOT sign your agent in."))
            _open_login_in_browser(link)
            return {"ok": True,
                    "message": (f"{name} sign-in link is ready — open it, sign in, then click "
                                f"‘I have signed in’ within 5 minutes, while mcpgawk holds the "
                                f"session it is bound to. WHAT THIS DOES: measures {name} as a "
                                f"signed-in user and records which sign-in it was measured "
                                f"through. WHAT IT DOES NOT DO: sign your agent in — {name} binds "
                                f"a login to the one session that asked, so Claude Desktop (and "
                                f"every other client) must run {name}'s own login tool from "
                                f"inside that client.")}
        # No link: the child ended (or said why) before offering one — its reason, never a guess.
        _stop_signin_child(proc)
        out = _read_log(log_path)
        if "does not sign in through a login tool" in out:
            return {"ok": False, "message": f"{name} does not offer a browser sign-in: {unsupported}"}
        return {"ok": False,
                "message": f"sign-in for {name} did not complete — {_login_failure_detail(name, url, out)}"}
    return _run_oauth_login(name, url, _transport_flag(entry, url), entry)


def _run_oauth_login(name: str, url: str, flag: str, entry: dict | None = None) -> dict[str, Any]:
    """The browser OAuth sign-in for ONE url, via `mcpgawk scan --http|--sse <url> --login` as a
    child, publishing the authorise link and judging success by a token ON DISK. Split out of
    run_login (unchanged) so the Gateway tab (T2-2) signs a gateway backend in the same way."""
    from . import remote_login
    # What was stored BEFORE this flow (review Q4, 2026-11-14). "A token exists" was the test for
    # success, so a sign-in the person abandoned was reported as done whenever an older token,
    # perhaps the very one the server had refused, was still on disk.
    try:
        stored_before = remote_login.token_stamp(url)
    except Exception:                             # noqa: BLE001
        stored_before = None
    try:
        proc, log_path = _run_login_cli(url, flag)
    except Exception as exc:                      # noqa: BLE001
        return {"ok": False, "message": f"sign-in for {name} did not complete: {exc}"}
    _register_login_child(name, proc)

    # PUBLISH THE AUTHORISATION LINK — and ONLY that link. The first version published the first
    # http(s) URL in the child's log, which is the server's own MCP ENDPOINT from the header
    # lines; opening a JSON-RPC endpoint in a browser is a 404 page ({"status":404} — figma,
    # founder 25 Aug). The child prints the real authorize URL after a fixed marker and opens
    # the browser ITSELF (oauth_login), so the panel anchors on the marker, never re-opens
    # (double browser tabs), and never publishes the endpoint.
    import re as _re
    import time as _time
    deadline = _time.monotonic() + 330
    published = False
    _endpoint = (url or "").rstrip("/")
    while _time.monotonic() < deadline:
        if proc.poll() is not None:
            break
        if not published:
            try:
                text = pathlib.Path(log_path).read_text(encoding="utf-8", errors="replace")
            except OSError:
                text = ""
            hit = _re.search(r"paste this into a browser:\s*(https?://\S+)", text)
            if hit:
                link = hit.group(1).rstrip(".,)")
                if link.rstrip("/") != _endpoint:
                    _ACTION.update(login_url=link,
                                   notice=f"Your browser opened {name}'s sign-in page — the "
                                          f"link below is the fallback if it didn't.")
                    published = True
        _time.sleep(0.5)
    else:                                          # loop exhausted: the human never finished
        proc.kill()

    try:
        out = pathlib.Path(log_path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        out = ""
    _ACTION.update(login_url="", notice="")        # the link is spent either way
    if _login_cancelled(name):
        return {"ok": False, "level": "warn",
                "message": f"{name} sign-in cancelled by you — nothing was stored"}

    # The token ON DISK is the outcome that matters, not the subprocess's exit code — the flow
    # can exit non-zero after storing a perfectly good token (the follow-on probe may fail).
    # ...and it must be a token THIS flow stored: the file is new, or changed since we began.
    try:
        stored_now = remote_login.token_stamp(url)
    except Exception:                             # noqa: BLE001
        stored_now = None
    if (remote_login.stored_access_token(url) and stored_now is not None
            and stored_now != stored_before):
        return {"ok": True, "message": f"signed in to {name} — the token is stored on this "
                                       f"machine; verify can use it now"}
    # The child's ACTUAL reason, never a bare "did not complete" — that phrasing blamed the
    # sign-in for an argument bug once already, and for this swallowing bug a second time. And
    # never the child's LAST line: that was the scan footer ("Scanned locally — your server
    # inventory never left this machine.") on the founder's figma click, 2026-09-03, with the
    # 403 registration refusal five lines above it.
    _vl = vendor_signin_limit(entry) if entry is not None else None
    if _vl:
        return {"ok": False,
                "message": (f"sign-in for {name} did not complete — {_vl['reason']} "
                            f"({_vl['symptom']}). {_vl['url']}")}
    return {"ok": False,
            "message": f"sign-in for {name} did not complete — {_login_failure_detail(name, url, out)}"}


def run_login_backend(name: str | None) -> dict[str, Any]:
    """T2-2: sign in to a gateway backend by NAME. The URL comes from the running gateway's own run
    record (credential-free remote backends only), never from the form: a panel that signed in to
    whatever URL a request named would be a way to make it authorise anything."""
    live = (gateway_status() or {}).get("live") or {}
    match = next((b for b in live.get("remote_backends") or [] if b.get("name") == name), None)
    if not name or match is None:
        return {"ok": False, "message": f"no running gateway backend named {name!r} to sign in to"}
    url = str(match["url"])
    return _run_oauth_login(name, url, "--sse" if url.rstrip("/").endswith("/sse") else "--http")


def _gateway_signin_block(live: dict[str, Any], token: str) -> str:
    """One Sign in button per gateway backend with no usable stored sign-in (T2-2)."""
    from . import remote_login
    rows, pending = [], []
    refused = remote_login.auth_needed()               # evidence: which backends REFUSED us
    for b in live.get("remote_backends") or []:
        url = str(b.get("url") or "")
        name_ = str(b.get("name") or url)
        # A button only on evidence (a 401 / needed re-auth the gateway recorded) and only while
        # nothing usable is stored. A public backend (deepwiki) never refused, so it gets none.
        if not url or refused.get(name_) != url:
            continue
        if (remote_login.stored_access_token(url)
                and remote_login.refused_after_login(url) is not True):
            # Refused at this gateway's start, signed in since: the running gateway connects
            # backends only at start (browser walk, 2026-09-24), so say what completes it.
            # NOT when the refusal is known to be later than the stored sign-in (review Q4):
            # that token is the one the backend refused, and it needs a new sign-in.
            pending.append(_esc(name_))
            continue
        name = str(b.get("name") or url)
        from urllib.parse import urlsplit
        host = _esc(urlsplit(url).hostname or "")
        rows.append(f'<form method="post" style="display:inline-block;margin:.5rem .5rem 0 0">'
                    f'<input type="hidden" name="token" value="{_esc(token)}">'
                    f'<input type="hidden" name="key" value="{_esc(name)}">'
                    f'<button class="act-sm" name="act" value="login-backend">Sign in to '
                    f'{_esc(name)}</button> <span class="dim">{host}</span></form>')
    note = ""
    if pending:
        note = (f'<div class="note ok">Signed in to {", ".join(pending)} — restart the gateway to '
                f'connect {"it" if len(pending) == 1 else "them"}: it reaches its backends when it '
                f'starts.</div>')
    if not rows:
        return note
    # Buttons INSIDE the note: a row outside it fell off the card's left edge (browser walk,
    # 2026-09-24) — one grid, not a stray line under the box.
    return ('<div class="note warn">These gateway backends have no usable sign-in, so the gateway '
            'cannot reach them. Sign in once here; the gateway, scans and Drift Watch then share '
            'the same stored sign-in (encrypted on this machine).<div>' + "".join(rows)
            + '</div></div>' + note)


def _login_failure_detail(name: str, url: str, out: str) -> str:
    """The one line of a failed `scan --http <url> --login` that says WHY, from its merged output.

    Order: the line that already names the way through a registration refusal; else the
    refusal itself, rendered by the CLI's own `_signin_failure_line` (so the panel and the
    terminal say the same thing); else the probe's per-attempt error line; else the "✗" summary;
    else the last line. The circular "retry with `--login`" clause is cut wherever it survives."""
    lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
    if not lines:
        return (f"the flow printed nothing at all; run `mcpgawk scan --http {url} --login` in "
                f"a terminal to see it")
    for ln in lines:
        if "refuses automatic client registration" in ln:
            return ln.split(": ", 1)[1] if ln.startswith(f"{name}: ") else ln
    refusal = next((ln for ln in lines if "Registration failed" in ln), None)
    if refusal:
        from .cli import _signin_failure_line
        return _signin_failure_line(name, refusal, None).strip().split(": ", 1)[1]
    reason = next((ln for ln in lines if ln.startswith("- ")), None) \
        or next((ln for ln in lines if ln.startswith("✗")), None) \
        or lines[-1]
    return reason.split("; retry with")[0].rstrip(":")


#: Vendors whose remote MCP server admits only an allow-list of OAuth clients. A sign-in from
#: mcpgawk cannot succeed there until the vendor lists it — the browser refuses AFTER the person
#: signs in, so nothing in the flow can see it coming. Measured 2026-09-07 on the founder's
#: fleet: Figma's authorise page says "Invalid scope: mcp:connect" for a hand-registered app,
#: automatic registration answers 403, and Figma's docs say "Only clients listed in the Figma
#: MCP Catalog like VS Code, Cursor, or Claude Code can connect to the Figma MCP Server. If
#: you're a developer interested in connecting a new MCP client, you can join the waitlist."
#: An item that cannot be finished by the person must say WHO it waits on — an offer that hangs
#: reads as a broken product (founder, 2026-09-07). Keyed by endpoint host.
_VENDOR_SIGNIN_LIMITS: dict[str, dict[str, str]] = {
    "mcp.figma.com": {
        "vendor": "Figma",
        "reason": ("Figma's remote MCP server accepts sign-ins only from clients listed in Figma's "
                   "MCP Catalog (VS Code, Cursor, Claude Code, …). mcpgawk is not listed yet, so "
                   "Figma refuses the `mcp:connect` scope it needs — after you have signed in."),
        "symptom": "the browser shows “Invalid scope: mcp:connect”; automatic client registration answers 403",
        "url": "https://developers.figma.com/docs/figma-mcp-server/remote-server-installation/",
        "since": "2026-09-07",
    },
}


#: What to CHANGE for each config finding kind — the sentence the finding lacks. The finding says
#: what is wrong; the item must also say the edit (founder's read of the kite item, 2026-09-07).
_CONFIG_REMEDIES: dict[str, str] = {
    "config:unpinned-package": ("Pin the package: in that file's launch args replace the bare name "
                                "with name@version, then check again."),
    "config:tls-off": ("Remove NODE_TLS_REJECT_UNAUTHORIZED=0 from that entry's env; if the server "
                       "needs a private CA, point NODE_EXTRA_CA_CERTS at the CA file instead."),
    "config:install-scripts": ("Remove `--allow-build` from the launch args; if the package genuinely "
                               "needs a native build, install it once by hand and launch the installed copy."),
    "config:plaintext-credential": ("Move the secret out of the file: set it in your shell or keychain "
                                    "and reference it as ${VAR} in the entry's env, then check again."),
}


def _npm_versions_on_this_machine(spec: str, limit: int = 40) -> list[str]:
    """Versions of an npm package already resolved on THIS machine, newest last, or [].

    `npx <pkg>` caches each resolution under `~/.npm/_npx/<hash>/node_modules/<pkg>`, so the
    machine itself answers "what does this unpinned name actually launch" — better evidence than
    any example we could invent, and it is exactly the finding: the founder's own cache holds two
    different mcp-remote (0.1.38 and 0.8.4) for one unpinned entry (2026-09-08). Bounded, never
    raising, no network: a remedy sentence must never be able to slow or break a page render.
    """
    import glob as _glob
    import json as _json
    name = spec.split("@", 1)[0] if not spec.startswith("@") else "@" + spec[1:].split("@", 1)[0]
    # bounded means bounded: no globbing, no traversal, no absolute escape out of the npx cache
    if (not name or any(c in name for c in "*?[]") or ".." in name
            or name.startswith("/") or name.count("/") > 1):
        return []
    seen: set[str] = set()
    try:
        roots = sorted(_glob.glob(str(Path.home() / ".npm" / "_npx" / "*" / "node_modules" / name)))
        for root in roots[:limit]:
            try:
                v = _json.loads(Path(root, "package.json").read_text(encoding="utf-8")).get("version")
            except (OSError, ValueError):
                continue
            if isinstance(v, str) and v:
                seen.add(v)
    except Exception:                              # noqa: BLE001 — evidence, never a blocker
        return []

    def _key(v: str):
        parts = v.replace("-", ".").split(".")
        return tuple(int(x) if x.isdigit() else -1 for x in parts[:4])

    return sorted(seen, key=_key)


def _config_remedy(code: str, entry: dict[str, Any]) -> str:
    """The edit this finding asks for, said with THIS machine's own package where we can read it.

    The unpinned-package remedy used to end "(for example `mcp-remote@0.1.18`)" — a real version,
    but from the 0.1 line while npm's latest is 0.8.x, so a person following the example literally
    would pin an ancient release. An example a reader can mistake for the answer is a defect
    ([FOUNDER] pasted the kite item, 2026-09-08).
    """
    base = _CONFIG_REMEDIES.get(code, "")
    if code != "config:unpinned-package" or not base:
        return base
    try:
        from .supplychain import extract_package
        pkg = extract_package(entry.get("command") or "", entry.get("args") or [])
    except Exception:                              # noqa: BLE001
        pkg = None
    if not pkg or pkg[0] != "npm":
        return base
    spec = pkg[1]
    name = spec.split("@", 1)[0] if not spec.startswith("@") else "@" + spec[1:].split("@", 1)[0]
    # say the string that is actually IN the file: three of this machine's four entries read
    # `pkg@latest`, and telling the reader to replace `pkg` names something they cannot find
    # (measured on the real fleet, 2026-09-08). `@latest` is unpinned exactly like a bare name.
    find = spec if spec != name else name
    vers = _npm_versions_on_this_machine(spec)
    if not vers:
        return (f"Pin the package: in that file's launch args replace `{find}` with "
                f"`{name}@<version>`, then check again. `npm view {name} version` prints the one "
                f"upstream would install today.")
    newest = vers[-1]
    if len(vers) == 1:
        return (f"Pin the package: in that file's launch args replace `{find}` with "
                f"`{name}@{newest}` — the version already resolved on this machine — then check "
                f"again.")
    return (f"Pin the package: in that file's launch args replace `{find}` with "
            f"`{name}@{newest}`, then check again. This machine has already cached "
            f"{len(vers)} different {name} ({', '.join(vers)}) for this one unpinned name — that "
            f"is this finding, already happening here.")


def _pin_offer(it: dict[str, Any], entry: dict[str, Any]) -> str:
    """The version this item's button would pin to, or "" when the panel must not offer to edit.

    "" is the honest answer whenever we would be guessing: a finding that is not an unpinned
    package, a launcher that is not npm, or a package this machine has never resolved (nothing to
    read a version from). The button never appears without a specific version in its own label —
    a person pressing it knows exactly what will be written.
    """
    if str(it.get("code") or "") != "config:unpinned-package":
        return ""
    try:
        from .supplychain import extract_package
        pkg = extract_package(entry.get("command") or "", entry.get("args") or [])
        if not pkg or pkg[0] != "npm":
            return ""
        spec = pkg[1]
        name = spec.split("@", 1)[0] if not spec.startswith("@") else "@" + spec[1:].split("@", 1)[0]
        vers = _npm_versions_on_this_machine(spec)
        if not vers or f"{name}@{vers[-1]}" == spec:
            return ""
        return f"{name}@{vers[-1]}"
    except Exception:                              # noqa: BLE001 — a button is never a blocker
        return ""


def _config_files_naming(name: str, clients: list[str], sources: list[dict[str, Any]]) -> dict[str, list[str]]:
    """{client: [home-relative path, …]} for the config files of `clients` that actually NAME
    this server — read from disk, bounded, never raising. A client can have several registered
    files (claude-code: ~/.claude.json and a plugin's .mcp.json); listing the one that does not
    mention the server sends the person to the wrong file. Falls back to every OK file of those
    clients when none can be read."""
    import glob as _glob
    out: dict[str, list[str]] = {}
    fallback: dict[str, list[str]] = {}
    needles = (f'"{name}"', f"[mcp_servers.{name}]", f'"{name}":')
    for src in sources or []:
        if not isinstance(src, dict) or src.get("client") not in clients:
            continue
        if str(src.get("status") or "").lower() != "ok" or not src.get("path"):
            continue
        rel = str(src["path"])
        fallback.setdefault(str(src["client"]), []).append(rel)
        try:
            for fp in _glob.glob(str(Path.home() / rel))[:20]:
                pth = Path(fp)
                if pth.is_file() and pth.stat().st_size <= 2_000_000:
                    text = pth.read_text(encoding="utf-8", errors="replace")
                    if any(n in text for n in needles):
                        out.setdefault(str(src["client"]), []).append(rel)
                        break
        except OSError:
            continue
    return out or fallback


def vendor_signin_limit(entry: dict | None) -> dict[str, str] | None:
    """The vendor allow-list that blocks a sign-in from THIS product, if one is known for the
    server's endpoint host — None otherwise. Read from the entry's URL or its mcp-remote target."""
    from urllib.parse import urlparse
    if not isinstance(entry, dict):
        return None
    cands = [str(entry.get("url") or "")] + [str(a) for a in (entry.get("args") or [])]
    for c in cands:
        if c.startswith("http"):
            host = (urlparse(c).hostname or "").lower()
            if host in _VENDOR_SIGNIN_LIMITS:
                return dict(_VENDOR_SIGNIN_LIMITS[host])
    return None


#: THE LIFECYCLE of "can mcpgawk measure this server through its OWN signed-in session?".
#: Derived on every read from evidence other writers already own — `auth-needed.json` (the last
#: scan's refusal), the token store, the in-band marks, the vendor table, the store's mutes and
#: the agent hook's call log. NOTHING here is stored: between 2026-09-05 and 09-08 eight patches
#: plumbed one state onto one screen by hand, and every state x screen pair nobody plumbed was a
#: dead end the founder hit live (the held link, the dropped press, the keypair steps, the verdict
#: rows, the completed local sign-in). One function answers what state a server is in, one set of
#: words describes it, and every screen reads both.
SIGNIN_STATES = ("none", "offered", "running", "signed_in", "blocked_vendor", "set_aside")

#: state -> (fleet-row phrase, chip label, chip tag). A chip tag of "" is deliberate: a server the
#: VENDOR refuses, or one the person set aside, is not the operator's alarm and must not be
#: painted like one. Three such rows sat in permanent "Needs sign-in" amber on the founder's
#: fleet, none of them ever clearable by them (2026-09-08).
_SIGNIN_ROW: dict[str, tuple[str, str, str]] = {
    "none":           ("", "", ""),
    "offered":        ("waiting on your browser sign-in", "Needs sign-in", "warn"),
    "running":        ("sign-in running now", "Signing in", "warn"),
    "signed_in":      ("signed in", "Signed in", "ok"),
    # an in-band sign-in is a DATE, not a state: the words carry it, and _signin_inband_words()
    # fills the date in. Never the bare "Signed in" — that is what said kite was fine while the
    # server was asking the founder to log in (2026-09-08).
    "signed_in_inband": ("signed in once, not kept open", "Signed in earlier", "ok"),
    "blocked_vendor": ("not yours to finish", "Blocked by vendor", ""),
    "set_aside":      ("set aside by you", "Set aside", ""),
}


def _signin_when(at: str) -> str:
    """"4 Sep" from a stored ISO timestamp, or "" when there is nothing to say."""
    from datetime import datetime as _dt
    try:
        d = _dt.fromisoformat(str(at).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return ""
    return f"{d.day} {d.strftime('%b')}"


def _signin_inband_words(name: str, at: str) -> tuple[str, str]:
    """The one place that says what a completed IN-BAND sign-in means — a date, not a state.

    The server keeps the session on its own side, bound to the connection that asked, so the mark
    records that a person finished the flow and nothing more. Saying the bare "signed in" is the
    false reassurance the founder hit: the panel said kite was signed in while kite was answering
    "Please log in first using the login tool" (2026-09-08).
    """
    when = _signin_when(at)
    head = f"{name} was signed in{' on ' + when if when else ''}."
    sub = (f"Someone completed {name}'s own sign-in then. mcpgawk holds no credential for it, so "
           f"this records what happened on a date — not that a session is live now. Where a "
           f"server keeps its session per connection (kite does, measured), it must be signed "
           f"into again after a restart.")
    return head, sub


def agent_observation(name: str, calls: list | None) -> dict[str, Any]:
    """What the agent hook has SEEN of this server, or {}.

    The hook runs inside the agent's own session with the agent's own credentials, so it observes
    servers mcpgawk can never sign into itself. It sees a CALL, never `tools/list` — so this can
    say "4 tools called", never "4 tools exist", and every reader must keep that distinction.
    Reads `fleet_calls`, already collected; never a second reader of the spool.
    """
    seen_tools: set[str] = set()
    clients: set[str] = set()
    n = 0
    last = first = ""
    mine: list[dict] = []
    for c in calls_to(name, calls):
        n += 1
        mine.append(c)
        if c.get("tool"):
            seen_tools.add(str(c["tool"]))
        if c.get("adapter"):
            clients.add(str(c["adapter"]))
        ts = str(c.get("ts") or "")
        if ts > last:
            last = ts
        if ts and (not first or ts < first):
            first = ts
    if not n:
        return {}
    # THE OUTCOMES, from the same rows as the count. Blocked is `blocked_calls`'s number (the one
    # answer Activity reads, W2), so a sentence here cannot disagree with the blocked table.
    blocked = blocked_calls(mine, set())["count"]
    n_not_checked = sum(1 for c in mine if c.get("decision") == "defer")
    allowed = sum(1 for c in mine if c.get("decision") == "allow")
    # `first` as well as `last`: "since" took the NEWEST date, so 54 calls from 6 Oct to 17 Nov
    # read "since 2026-11-17" (N5, re-walk 2026-11-30).
    return {"calls": n, "tools": sorted(seen_tools), "clients": sorted(clients), "last": last,
            "first": first,
            "blocked": blocked, "not_checked": n_not_checked, "allowed": allowed,
            "no_outcome": n - blocked - n_not_checked - allowed,
            # WHY, from the same rows as the count (not_checked.py)
            "not_checked_causes": not_checked.tally(mine)}


#: A server has to be CALLED this many times, and this recently, before the queue raises it as an
#: unmeasured caller. Both bounds exist because of what the founder's own spool holds: six test
#: fixture names (`mutable-fixture`, `healthy-notes`, `never-heard-of`, …) left by suites that ran
#: against the real store, each a handful of calls from 8-9 August. A trace of something that ran
#: once a month ago is history; a server an agent used 1605 times, most recently yesterday, is a
#: live gap. Thresholds keep the item about the second kind.
OBSERVED_MIN_CALLS = 10
OBSERVED_WITHIN_DAYS = 14


def observed_only(d: dict[str, Any], now: str = "") -> list[dict[str, Any]]:
    """Servers this machine's agents CALL that no config on it declares — the coverage hole no
    other surface can see.

    Measured 2026-09-08: `claude-in-chrome` had 1605 calls, every one unchecked, the most recent
    the day before — and it appeared in no config file, so discovery never found it, so it was in
    no fleet listing, no store, no queue and had no baseline. mcpgawk watched an agent call it
    1605 times and said nothing anywhere. Pure over what `collect` already read; never raises.
    """
    from datetime import datetime, timedelta
    entries = d.get("entries") or {}
    store_names = set()
    for k in ((d.get("store") or {}).get("servers") or {}):
        store_names.add(str(k).split(":", 1)[-1].split("#", 1)[0])
    try:
        cutoff = (datetime.fromisoformat((now or _now()).replace("Z", "+00:00"))
                  - timedelta(days=OBSERVED_WITHIN_DAYS)).isoformat()
    except (TypeError, ValueError):
        return []
    names = {str(c.get("server")) for c in (d.get("fleet_calls") or [])
             if isinstance(c, dict) and c.get("server")}
    # ONE NAME FOR ONE KIND (N11, re-walk 2026-11-30): the Servers table lists claude.ai Gmail as
    # "account-hosted" (discover.detect_unscannable), and this item called the same server "a
    # built-in bridge or an extension". Claude Code calls it by its name with every character
    # outside [A-Za-z0-9_-] as `_` (claude.ai Gmail -> claude_ai_Gmail).
    hosted = {re.sub(r"[^A-Za-z0-9_-]", "_", str(u.get("name") or ""))
              for u in (d.get("unscannable") or [])
              if isinstance(u, dict) and u.get("kind") == "account-hosted"}
    out = []
    for name in sorted(names):
        if name in entries or name in store_names:
            continue
        obs = agent_observation(name, d.get("fleet_calls"))
        if not obs or obs["calls"] < OBSERVED_MIN_CALLS or obs.get("last", "") < cutoff:
            continue
        out.append({"key": name, "name": name, **obs,
                    "account_hosted": name in hosted
                    or name.startswith(CLAUDE_AI_CONNECTOR_PREFIX)})
    return out


def signin_state(entry: dict, name: str, *, store: dict | None = None,
                 action: dict | None = None, calls: list | None = None) -> dict[str, Any]:
    """The one answer to "what is this server's sign-in state, and what can the person do?".

    Pure over evidence; never raises; safe to call for every server on every page load. The
    transient overlay (a flow running right now) comes from `_ACTION`; everything durable comes
    from the stores. Returns the WORDS as well as the state, so a row, a card, an item and a
    banner cannot describe the same server differently.
    """
    from . import remote_login
    entry = entry if isinstance(entry, dict) else {}
    st: dict[str, Any] = {"key": name, "name": name, "state": "none", "terminal": False,
                          "actionable": False, "headline": "", "sub": "", "why_title": "",
                          "why": "", "symptom": "", "url": "", "since": "", "vendor": "",
                          "observed": {}, "actions": []}
    try:
        st["observed"] = agent_observation(name, calls)
    except Exception:                              # noqa: BLE001 — evidence is never a blocker
        st["observed"] = {}

    def _finish(state: str) -> dict[str, Any]:
        st["state"] = state
        row, chip, tag = _SIGNIN_ROW.get(state, ("", "", ""))
        st["row"], st["chip"], st["tag"] = row, chip, tag
        st["terminal"] = state in ("blocked_vendor", "set_aside")
        st["actionable"] = state in ("offered", "running")
        return st

    try:
        url = remote_login.login_url(entry, name)
    except Exception:                              # noqa: BLE001
        url = ""

    # 1. RUNNING — our own flow is live for this server right now.
    act = action or {}
    if act.get("running") and str(act.get("label") or "") == f"login · {name}":
        st["headline"] = f"{name}'s sign-in is running."
        st["sub"] = ("Its state and the way out are on the banner above. Every other button waits "
                     "meanwhile; this page refreshes every 5 s.")
        st["actions"] = [{"kind": "login-cancel", "label": "Cancel this sign-in", "primary": False},
                         {"kind": "not-now", "label": "Not now", "primary": False}]
        return _finish("running")

    # 2. SET ASIDE — the person's own recorded "not available to me". Its own store, keyed by
    #    name, because every server this exists for is untracked (see `_signin_aside_path`).
    try:
        _rec = remote_login.signin_aside().get(name)
    except Exception:                              # noqa: BLE001
        _rec = None
    if _rec:
        st["since"] = str(_rec or "")
        st["headline"] = f"{name} is set aside — you said it is not available to you."
        st["sub"] = ("It stays off the queue and out of the count until you put it back. Nothing "
                     "about it is hidden: this item is still here, and its row still says so.")
        st["why_title"] = "Why it is quiet"
        st["why"] = ("You recorded that this server is not available to you, so mcpgawk stops "
                     "asking. Recorded here, in your store — never inferred from a failure.")
        st["actions"] = [{"kind": "signin-restore", "label": "Put it back in the queue",
                          "primary": True},
                         {"kind": "not-now", "label": "Not now", "primary": False}]
        return _finish("set_aside")

    # 3. BLOCKED BY THE VENDOR — terminal, and not the person's to finish.
    try:
        vl = vendor_signin_limit(entry)
    except Exception:                              # noqa: BLE001
        vl = None
    if vl:
        st["vendor"] = vl.get("vendor") or "the vendor"
        st["url"], st["since"] = vl.get("url") or "", vl.get("since") or ""
        st["symptom"] = vl.get("symptom") or ""
        st["headline"] = (f"{name} cannot be measured — {st['vendor']} does not let mcpgawk "
                          f"sign in yet.")
        st["sub"] = (f"Its tools stay unmeasured until {st['vendor']} lists mcpgawk as a client. "
                     f"Nothing on this machine changes that.")
        st["why_title"] = "Why not you"
        st["why"] = vl.get("reason") or ""
        st["actions"] = [{"kind": "not-now", "label": "Not now", "primary": True},
                         {"kind": "login", "label": "Try the sign-in anyway", "primary": False}]
        return _finish("blocked_vendor")

    # A STORED TOKEN IS NOT PROOF OF ACCESS (review Q3, 2026-11-14). The last scan was refused
    # for credentials AFTER this sign-in was stored: the token is expired, revoked or for another
    # audience. `_login_button_applicable` has applied this rule since 2026-08-27; this function
    # answered "signed in" on the token alone, so the row was green while the button offered a
    # sign-in. Only a KNOWN order counts: neither file records when it was written, and an
    # unknown order is not evidence of staleness.
    try:
        stale = bool(url and name in remote_login.auth_needed()
                     and remote_login.refused_after_login(url) is True)
    except Exception:                              # noqa: BLE001
        stale = False

    # 4. SIGNED IN — a completed flow, by any of the three marks a completed flow leaves.
    try:
        done = bool((url and (remote_login.stored_access_token(url)
                              or remote_login.stored_login_id(url)))
                    or remote_login.stored_login_id(remote_login.local_signin_key(name)))
    except Exception:                              # noqa: BLE001
        done = False
    if done and not stale:
        try:
            _at = (remote_login.stored_inband_at(url) if url else None)
            if _at is None:
                _at = remote_login.stored_inband_at(remote_login.local_signin_key(name))
        except Exception:                          # noqa: BLE001
            _at = None
        st["actions"] = [{"kind": "verify", "label": f"Verify {name} with the sign-in",
                          "primary": True},
                         {"kind": "not-now", "label": "Not now", "primary": False}]
        if _at is not None:
            st["headline"], st["sub"] = _signin_inband_words(name, _at)
            out = _finish("signed_in_inband")
            out["row"] = f"signed in {_signin_when(_at)}, not kept open" if _at else out["row"]
            out["chip"] = f"Signed in {_signin_when(_at)}" if _at else out["chip"]
            return out
        st["headline"] = f"{name} is signed in."
        st["sub"] = ("mcpgawk can measure what this server shows to a signed-in session. It holds no "
                     "session of its own: the credential lives where the server put it.")
        return _finish("signed_in")

    # 5. OFFERED — a flow exists and has not completed. `_login_button_applicable` stays THE
    #    reader for "is there a flow at all"; completion is answered above, so a False here after
    #    all of the above means there is no sign-in shape, not that one already finished.
    try:
        offered = _login_button_applicable(entry, name)
    except Exception:                              # noqa: BLE001
        offered = False
    if offered or stale:
        st["headline"] = (f"{name} refused the sign-in mcpgawk holds — sign in again to measure it."
                          if stale else f"{name} cannot be measured until you sign in.")
        st["sub"] = "Until then its tools stay unmeasured."
        st["why_title"] = "Why you"
        st["why"] = ("Its sign-in is a browser session only you can open. mcpgawk records what "
                     "the server shows to a signed-in session and never keeps the session itself.")
        st["actions"] = [{"kind": "login", "label": "Sign in now", "primary": True},
                         {"kind": "signin-set-aside", "label": "Not available to me",
                          "primary": False},
                         {"kind": "not-now", "label": "Not now", "primary": False}]
        return _finish("offered")

    return _finish("none")


def signin_observed_line(st: dict, approved: bool = False) -> str:
    """The hook's evidence for one server, as a sentence — or "".

    The honest half of a server mcpgawk cannot enter: the agent's calls ARE observed, and drift on
    the tools that were called IS enforced, but the full tool list has never been seen. Both
    halves in one sentence, always together.
    """
    obs = (st or {}).get("observed") or {}
    if not obs:
        return ""
    who = ", ".join(obs.get("clients") or []) or "your agents"
    n_t = len(obs.get("tools") or [])
    # The range the calls span, oldest first, on the page's clock (N4, N5). One day is one date.
    a, b = (_local_stamp(obs.get("first") or obs.get("last"))[:10],
            _local_stamp(obs.get("last"))[:10]) if obs.get("last") else ("", "")
    when = (f", {a} → {b}" if a != b else f", on {b}") if b else ""
    # WHAT HAPPENED TO THOSE CALLS IS READ FROM THE LOG (X2, 2026-11-27). This sentence used to
    # reason from the server's state: "nothing is approved for it yet, so the hook lets those
    # calls through" stood over two calls the log records as blocked. `approved` is no longer
    # read: the rows' own outcomes are the claim.
    return (f"Observed through {who}: {count_noun(int(obs['calls']), 'call')} to "
            f"{count_noun(n_t, 'tool')}{when}. "
            f"{call_outcome_words(obs)} "
            f"mcpgawk has never seen its full tool list — the hook sees a call, not the server's "
            f"catalogue.")


#: `tier=` values that show the servers ONE sign-in sentence counted (signin_partition's parts).
SIGNIN_FILTERS = {"signin": "yours", "signin_walled": "walled", "signin_aside": "aside"}


def signin_partition(d: dict[str, Any]) -> dict[str, list[str]]:
    """Every server with a sign-in flow, each in exactly ONE part, in config order:

      yours   a person here can sign in (the only part that is work);
      walled  the vendor does not let mcpgawk sign in;
      aside   the person recorded that it is not available to them.

    THE ONE COUNT OF SIGN-INS. Three sentences each took their own (every flow; the open ones;
    the walled ones) and all three linked to a filter showing a fourth: "4 server(s) need your
    browser sign-in", "1 sign-in(s)" and "2 server(s) cannot be signed into from here", each
    landing on four rows (X8, 2026-11-27). Every sentence and its filter now read one part."""
    entries = d.get("entries") or {}
    store = _dict_at(d, "store", {"servers": {}})
    out: dict[str, list[str]] = {"yours": [], "walled": [], "aside": []}
    for n in signin_asks(entries):
        e = entries.get(n) if isinstance(entries, dict) else None
        try:
            st = signin_state(e if isinstance(e, dict) else {}, n, store=store,
                              action=dict(_ACTION), calls=d.get("fleet_calls"))
        except Exception:                          # noqa: BLE001 — a state is never a blocker
            st = {"state": "offered", "terminal": False}
        out["aside" if st.get("state") == "set_aside"
            else "walled" if st.get("terminal") else "yours"].append(n)
    return out


def signin_asks(entries: dict) -> list[str]:
    """The servers waiting on a browser sign-in — the operator's to-do list, in config order.

    THE ONE PLACE this question is answered. The Getting-set-up stepper and the briefing strip's
    "Needs you" each computed it before, and disagreed (a search filter narrowed one of them):
    two sources of truth for "what needs me" is the two-truths class this panel keeps hitting.
    """
    return [n for n, e in (entries or {}).items()
            if isinstance(e, dict) and _login_button_applicable(e, n)]


#: (identity, store) for the LAST store read by `_store_for_buttons`. Not a TTL cache: the key is
#: the file's own identity, so a write invalidates it immediately and a stale render is impossible.
_STORE_MEMO: tuple[tuple[str, int, int, int, Any], dict[str, Any]] | None = None


def _store_for_buttons() -> dict[str, Any]:
    """A READ-ONLY snapshot of the history store, memoised on file identity.

    MEASURED 2026-09-11: one render of the founder's fleet called `history.load()` **20 times** —
    0.411s of a 1.677s render, 24% of it — re-parsing the same 10MB file from disk once per server,
    because the only load site sits inside `_login_button_applicable` and that is called from three
    loops over the fleet plus two per-row sites. The panel re-reads on every request and has no
    cache of any kind, and the page carries a 5-second meta refresh, so this repeats forever.

    THE KEY IS THE FILE'S IDENTITY — path, mtime_ns, size, inode — not a clock. A TTL can serve a
    store that has already changed; this cannot. Any write moves mtime_ns, the key misses, and the
    next read is fresh. That matters here because a scan or an approval can land mid-render.

    THE RESULT IS SHARED AND MUST NOT BE MUTATED. `_login_button_applicable` only reads it, and
    that is the only caller. A writer must keep using `history.load()` directly under the lock:
    handing a writer a shared object is how two callers start editing each other's store.

    Threading: `panel` serves on a ThreadingHTTPServer, so two renders can race here. The worst
    outcome is a redundant load, which is what this already replaced — never a torn read, because
    the tuple is swapped in one assignment and never mutated in place.
    """
    global _STORE_MEMO
    from . import history
    # `history.load()` with NO argument, exactly as the call site did before the memo existed.
    # Passing the path broke a test that patches `load` with a zero-argument fake: the TypeError
    # was swallowed by the caller's `except Exception` and the sign-in offer silently became
    # False. A cache must not change the call it is caching.
    try:
        path = history.default_path()
        st = os.stat(path)
    except Exception:      # noqa: BLE001 — no path, no stat, or a patched module without one
        return history.load() or {}
    # THE LOADER IS PART OF THE KEY. A test (or any caller) that swaps `history.load` must never be
    # served a snapshot the real loader produced, and vice versa; holding the function object in
    # the key also keeps it alive, so this cannot be fooled by an id() reused after collection.
    key = (str(path), st.st_mtime_ns, st.st_size, st.st_ino, history.load)
    memo = _STORE_MEMO
    if memo is not None and memo[0] == key:
        return memo[1]
    store = history.load()
    _STORE_MEMO = (key, store)
    return store


def _login_button_applicable(entry: dict, name: str = "") -> bool:
    """Offer sign-in wherever one can actually happen, and nowhere else.

    Two shapes qualify: an interactive-auth launcher (mcp-remote), and a plain REMOTE server that
    the last scan saw answer 401/403 — our engine has always been able to OAuth the second
    (`scan --http <url> --login`), and gating the button on the launcher's name alone meant those
    servers got no button at all while the capability sat unused. Evidence, never a guess: a
    remote server we have no auth-required record for is left alone rather than handed a button
    that may do nothing.

    A completed login still suppresses the offer — it would be a re-run trap.
    """
    from . import remote_login
    url = remote_login.login_url(entry, name)
    if not url:
        # LOCAL servers can still carry their own sign-in surface (Revolut X's check_auth_status
        # returns the setup steps). Offer the button when the BASELINE — no launch needed to
        # decide — records a login/status-shaped tool; the click is the consent to launch, same
        # as verify. A server with no baseline and no URL stays button-less: a button that may do
        # nothing is the old trap.
        if entry.get("command"):
            # A COMPLETED in-band sign-in suppresses the offer here too: the configure step's
            # own verdict is recorded under `local_signin_key` (Revolut X, 2026-09-08 — the
            # server said configured, the card still said "waiting on a browser sign-in").
            if name and remote_login.stored_login_id(remote_login.local_signin_key(name)):
                return False
            try:
                store = _store_for_buttons()          # memoised on file identity; read-only
                for key, se in (store.get("servers") or {}).items():
                    if name in (se.get("aliases") or []):
                        rec = se.get("approved") or (se.get("history") or [{}])[-1]
                        tools = [t.lower() for t in (rec.get("tools") or {})]
                        # AUTH-shaped evidence only — bare "setup"/"instructions" put a sign-in
                        # button on browserstack, whose auth is env keys it already carries, and
                        # the click called a test scaffolder (founder, live, 2026-08-14).
                        return any("login" in t or "check_auth_status" in t or "auth_status" in t
                                   or "keypair" in t for t in tools)
            except Exception:  # noqa: BLE001 - an unreadable store must not add buttons
                return False
        return False
    # A STORED TOKEN IS NOT PROOF OF ACCESS. `auth-needed.json` is rewritten wholesale by every
    # scan, so a name in it means THE LAST SCAN WAS REFUSED FOR CREDENTIALS — fresher and stronger
    # evidence than a token sitting in the store, which may be expired, revoked, or for a
    # different audience. Measured on the founder's fleet 2026-08-27: notion had a stored token,
    # the server refused a scan carrying that very token, and the panel called it "configured,
    # never used" — a server that needs a person shown as one that needs nothing, which is the
    # precise mislabel the sign-in state exists to prevent.
    if name and name in remote_login.auth_needed():
        stale = remote_login.refused_after_login(url)
        if stale:
            return True
        if stale is None and not remote_login.stored_access_token(url):
            return True
    # A completed sign-in suppresses the offer — a token for OAuth servers, the sign-in MARK for
    # in-band ones (kite: no token exists; `mark_inband_login` is the only evidence). Without the
    # second half the tile asked kite for a sign-in forever, including right after one succeeded
    # (founder, 2026-09-04).
    return not (remote_login.stored_access_token(url) or remote_login.stored_login_id(url))


#: Launchers that complete an INTERACTIVE browser sign-in before a server will speak MCP.
_INTERACTIVE_AUTH_MARKERS = ("mcp-remote", "mcp_remote")


def _auth_shaped(entry: dict) -> bool:
    """Does this server sign in interactively? Read from the launch command, not from a name."""
    blob = " ".join([str(entry.get("command") or "")] + [str(a) for a in (entry.get("args") or [])])
    return any(m in blob for m in _INTERACTIVE_AUTH_MARKERS)


def finding_id(f: dict) -> str:
    """`<tool>/<code>` — the id `mcpgawk wrong` takes and the store's `muted` map is keyed by.
    One spelling: the collect() stamp, the /next queue and the mute POST all build it here."""
    return f"{f.get('tool') or '—'}/{f.get('code') or f.get('class') or ''}"


def muted_by_you(f: dict) -> bool:
    """THE one reader for "muted by you": the engine's suppressions file (`suppressed`) or the
    person's record in the store (`muted`, stamped by collect()). Every surface that decides
    whether a finding still needs a decision asks this, so no two tabs can disagree."""
    return bool(f.get("suppressed") or f.get("muted"))


def _fchip(f: dict) -> str:
    """Severity colour, unless the finding was folded as first-party — then it is not an alarm."""
    if muted_by_you(f) or f.get("first_party"):
        return ""
    if f.get("loopback"):
        return "warn"                     # a local call is a question, not an exfiltration alarm
    return "bad" if str(f.get("severity")).lower() in ("critical", "high") else "warn"


def _foldnote(f: dict) -> str:
    if f.get("muted"):
        # Still listed, and the undo is on the row: a wrong mute must stay reviewable.
        # One command, in <code>, and the flag never broken: the cell wraps anywhere, so the
        # walk read "-" at a line's end and "-undo" on the next (W21, 2026-11-27).
        return (' <span class="chip">muted by you</span> undo: <code class="cmd">mcpgawk wrong '
                f'{_esc(f.get("server") or "")} {_esc(finding_id(f))} '
                '<span class="nobr">--undo</span></code>')
    if f.get("suppressed"):
        return ' <span class="chip">muted by you</span>'
    if f.get("loopback") and not f.get("first_party"):
        # Deliberately NOT folded (test_local_surface_token pins that localhost is not the
        # vendor): a server reaching 127.0.0.1 may be probing a local service, which is SSRF's
        # home turf. But "undeclared-egress · high" reads as exfiltration, and vault-rag
        # reaching Ollama is not that. Name what it is so the reader checks the right thing.
        return (' <span class="chip">loopback · reached a service on THIS machine — not '
                'exfiltration; check what listens there</span>')
    if f.get("first_party"):
        return ' <span class="chip">first-party · matches this server\'s own identity</span>'
    return ""


def _fixblock(r: dict) -> str:
    return f'<div class="fixit">Fix: {_esc(r["fix"])}</div>' if r.get("fix") else ""


def _remedy(note: str, entry: dict) -> str:
    """The FIX for a failure we already recognise, in the user's terms.

    Naming a failure is not the same as making it actionable. The panel told the founder that
    `Revolut X` could not find a module, that `pencil` returned ENOENT and that `resend` referenced
    an unset variable — three real, specific, fixable faults — and then left him to work out what to
    do about each. A row that reports a problem whose remedy it knows, and withholds it, is a report
    rather than a control surface.

    Returns "" when we do not actually know the fix: an invented remedy is worse than none.
    """
    n = note or ""
    # A Claude Desktop EXTENSION first: its manifest legitimately contains ${__dirname} and
    # ${user_config.*}, which the HOST resolves at launch. Telling that operator to "replace it
    # with an absolute path" is advice to break a working config — the product blaming the user
    # for our own blind spot (38i-q). dxt.explain() states the limit as ours.
    from . import dxt
    if dxt.is_extension(entry):
        why = dxt.explain(entry)
        if why:
            return why
    if "${" in n and ("Cannot find module" in n or "No such file" in n):
        return ("this config contains a literal ${...} that nothing expanded — it was meant to be "
                "resolved by whatever wrote it. Replace it with an absolute path in the agent's MCP "
                "config.")
    if "ENOENT" in n or "no longer exists" in n:
        cmd = str(entry.get("command") or "")
        return ("the launch target does not exist on disk" + (f" ({cmd})" if cmd else "") +
                ". Reinstall the app, or remove the server from the agent's MCP config — a "
                "configured path that is empty today is a path something else could occupy tomorrow.")
    m = re.search(r"\$\{([A-Z0-9_]+)\}", n)
    if m and "not set" in n:
        var = m.group(1)
        return (var + " is not set. If it is in your Keychain, launch with "
                + var + "=$(security find-generic-password -s <service> -w) mcpgawk panel — the "
                "value never touches disk or a transcript.")
    return ""


def _nothing_recorded_outcome(note: str, entry: dict) -> tuple[str, str]:
    """Why a server recorded no behaviour, in the user's terms.

    A server behind interactive OAuth cannot be observed by a verify run: it wants a browser sign-in
    first, and a verify run has no browser and no user, so the server exposes zero
    tools. Reporting that as a bare "checked 0 tool(s)" made the founder reconnect the server and
    re-run, twice, chasing a fault that was not there. It is a LIMIT, and a limit has to be stated
    as one — while still never being dressed up as a pass. Absence of observation is not safety.
    """
    if "checked 0 tool(s)" in note and _auth_shaped(entry):
        # NOT "because the sandbox is isolated" — an earlier version of this string said that and it
        # was false: nothing in this codebase ever passes `--isolate`, so no container is involved.
        # The real reason is narrower and checkable: mcp-remote completes an interactive browser
        # sign-in before the server will list tools, and a verify run has no browser and no user.
        # A DEAD END ONLY WHILE IT IS ONE. If `mcpgawk scan --login` already completed this
        # server's browser flow, the token is on disk and the server can be verified as a remote
        # target with that bearer attached — no browser needed (see remote_login.py). Saying
        # "re-running will not change this" while a usable login sits in ~/.gawk/oauth is a
        # dead end we invented. The offer states its cost, because an authenticated verify makes
        # REAL calls as the user and archives response excerpts.
        from . import remote_login
        if remote_login.has_stored_login(entry):
            return ("needs your sign-in — but you have one",
                    remote_login.consent_text("this server", entry)
                    + " Nothing has been verified with it yet.")
        return ("needs your sign-in",
                "this server signs in through a browser (mcp-remote) before it will list tools, and "
                "a verify run has no browser and nobody to click. It exposed 0 tools. Still NOT "
                "verified — re-running will not change this without a stored login "
                "(`mcpgawk scan --login <url>` in your own terminal).")
    return ("no behaviour recorded", note)


def _engine_note(output: str, server: str) -> str:
    """The engine's own last word about ONE server, for the page.

    Best-effort by design: the engine returns no structured per-server result (see
    verify.run_captured), so this scrapes its lines. When nothing mentions the server it says so
    plainly rather than inventing a cause — an unexplained failure must not be dressed up as an
    explained one.
    """
    hits = [ln.strip() for ln in (output or "").splitlines()
            if server and server in ln and ln.strip()]
    if not hits:
        return "the engine said nothing about this server"
    return hits[-1][:300]


def fleet_verify_targets() -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    """Every server on this machine a fleet verify can run, as engine specs: (local, gatewayed).

    ONE resolver for every fleet verify. `mcpgawk checkup` used to run a bare `mcpgawk verify`
    (usage, exit 2) — every tester bundle carried a "verify failed" that was never a verify — and
    the front door built its own copy of this list WITHOUT dxt resolution, so a Claude Desktop
    extension (`node ${__dirname}/dist/index.js`) failed with `Cannot find module` on every run.
    Remote (url) servers are not here: they need per-server auth and run no code on this machine.
    """
    from . import discover
    entries = discover.discover_servers()
    entries = entries[0] if isinstance(entries, tuple) else (entries or {})
    # A Claude Desktop EXTENSION declares its command with host-resolved placeholders. Handing
    # them to the engine verbatim produced `Cannot find module '.../${__dirname}/dist/index.js'`
    # — an unverifiable server AND (before 38i-q) advice to "fix" a config that was never broken.
    # dxt.resolve_for_launch fills ${__dirname} from the manifest's own directory and returns None
    # when a ${user_config.*} value only Claude Desktop holds makes launching genuinely
    # impossible. Those servers stay in the fleet and are reported as unverified WITH the reason
    # (see _remedy) — never silently dropped, which would read as "nothing to check here".
    # THROUGH-GATEWAY ROUTING ([FOUNDER] 2026-08-15, generalised for every sign-in server): a
    # server whose sign-in is session-bound cannot be verified by a fresh spawn — kite's own
    # mcp-remote even collides with the gateway's on its fixed callback port. When a gateway is
    # LIVE and already fronts the server, verify talks to the gateway endpoint and addresses the
    # backend's namespaced tools; the in-band sign-in then authenticates the gateway's own
    # persistent session, which stays usable afterwards. Applies to ANY server needing sign-in.
    _gw = gateway_status()
    _gw_live = (_gw.get("live") or {}).get("listen")
    _gw_backends: set[str] = set()
    if _gw_live:
        try:
            import yaml as _yaml
            _cfgp = behaviour_profile_path().parent / "gateway" / "gateway.yaml"
            if _cfgp.is_file():
                _doc = _yaml.safe_load(_cfgp.read_text(encoding="utf-8")) or {}
                _gw_backends = set((_doc.get("backends") or {}).keys())
        except Exception:  # noqa: BLE001 — no readable config = no through-gateway routing
            _gw_backends = set()

    local: dict[str, dict[str, Any]] = {}
    gatewayed: dict[str, dict[str, Any]] = {}
    for n, e in entries.items():
        if not (isinstance(e, dict) and e.get("command")):
            continue
        # A session-bound sign-in server the live gateway fronts routes THROUGH the gateway.
        if (_gw_live and n in _gw_backends
                and _login_button_applicable(e, n)):
            _url = str(_gw_live)
            if not _url.startswith("http"):
                _url = f"http://{_url}"
            if not _url.rstrip("/").endswith("/mcp"):
                _url = _url.rstrip("/") + "/mcp"
            gatewayed[n] = {"url": _url, "transport": "http", "backendPrefix": n}
            continue
        launchable = dxt.resolve_for_launch(e) or e
        local[n] = {k: launchable[k] for k in ("command", "args", "env") if k in launchable}
    return local, gatewayed


def run_verify_fleet(only: str | None = None) -> dict[str, Any]:
    """Verify every LOCAL server's behaviour in the sandbox — the same thing the front door does,
    triggered from the GUI. Remote servers are skipped here (they need per-server auth); local
    servers are launched, which is why this lives behind the panel's token like every other action
    that runs code."""
    import json as _json
    import tempfile

    from . import verify as _verify
    reason = _verify.unavailable_reason()
    if reason is not None:
        return {"ok": False, "message": f"verify unavailable: {reason}"}
    local, gatewayed = fleet_verify_targets()
    # ONE SERVER AT A TIME IS THE DEFAULT SHAPE, not a special case. The fleet button made every
    # answer cost five silent minutes, so the founder clicked it, waited, and left the page. A row
    # action returns in seconds and is the unit a user actually thinks in: "what about THIS server?"
    all_targets = {**local, **gatewayed}
    if only:
        if only not in all_targets:
            return {"ok": False, "message": f"{only} is not a local server on this machine"}
        local = {only: local[only]} if only in local else {}
        gatewayed = {only: gatewayed[only]} if only in gatewayed else {}
        all_targets = {**local, **gatewayed}
    if not all_targets:
        return {"ok": False, "message": "no local servers to verify"}
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False,
                                     prefix="mcpgawk-panel-verify-") as fh:
        _json.dump({"mcpServers": all_targets}, fh)
        cfg = fh.name
    try:
        # --out KEEPS THE FINDINGS. Without it the engine's 21 convictions existed only in this
        # subprocess's stdout: the banner showed a count until the panel restarted, and Evidence,
        # Decisions and every drill-down were untouched by a verify because nothing was persisted
        # for them to read. The founder: "apart from the verify the fleet output nothing changed in
        # the panel." The engine already writes the complete report atomically; we simply never
        # asked for it.
        report_path = behaviour_profile_path().parent / "last-verify.json"
        # KEEP THE PREVIOUS RESULTS. `--out` writes the report for THIS run, so verifying one
        # server rewrote the file with only that server in it and every other server's real,
        # reproduced findings were deleted — the row's pill flipped red to green "At baseline" and
        # the Findings tab said "No verify has run yet" seconds after one had. A per-server verify
        # is the DEFAULT shape here, so this path erased evidence on the common case.
        prev_report: dict[str, Any] = {}
        try:
            if report_path.is_file():
                prev_report = _json.loads(report_path.read_text(encoding="utf-8")) or {}
        except (OSError, ValueError):
            prev_report = {}                      # unreadable previous report: nothing to preserve
        try:
            report_path.parent.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass                                  # a read-only HOME must not fail the run
        # EVERY verify archives its FULL evidence. The engine emits a raw per-attempt
        # observation stream (--audit-log: one JSONL line per reproduction attempt, every
        # attempt, not just convictions) — and until 2026-07-31 nothing in the product ever
        # passed the flag, so the deepest record was discarded on every run while
        # last-verify.json was overwritten by the next one. Same gap-shape as --isolate: the
        # capability existed, no surface requested it. One directory per run, never rewritten;
        # the newest 30 are kept. Same-second runs share a directory (last writer wins on the
        # audit file) — acceptable for a human-driven surface, noted rather than hidden.
        import shutil as _shutil
        import time as _time
        runs_dir = behaviour_profile_path().parent / "verify-runs"
        run_dir = runs_dir / _time.strftime("%Y-%m-%dT%H-%M-%SZ", _time.gmtime())
        audit_args: list[str] = []
        try:
            # secure_dir, not mkdir: this directory holds every reproduction attempt's audit
            # log. Plain mkdir left it 0755 (28 of them on the founder's machine, measured
            # 2026-08-13) while `~/.mcpgawk` and `~/.gawk` are both 0700.
            from .state import secure_dir, secure_file
            secure_dir(run_dir.parent)   # mkdir(parents=True) leaves PARENTS at the default mode
            secure_dir(run_dir)
            audit_args = ["--audit-log", str(run_dir / "audit.jsonl")]
        except OSError:
            audit_args = []  # read-only HOME: run without the archive rather than not at all
        # A SILENT WRITE FAILURE IS A LIE. Both profile writers swallow OSError so a read-only
        # HOME cannot fail an otherwise-good run — reasonable, except the panel then reports
        # "behaviour recorded" when nothing was. Proven 2026-07-31: with ~/.gawk read-only the whole
        # suite ran green and the profile silently never updated. Compare the profile's mtime across
        # the run and say so when it did not move.
        prof_before = -1.0
        try:
            prof_before = behaviour_profile_path().stat().st_mtime
        except OSError:
            prof_before = -1.0
        # --isolate: the button says sandbox, so a sandbox must actually be requested (HANDOFF
        # 38c — the claim shipped for weeks with nothing ever passing this flag). The engine
        # degrades HONESTLY on its own: no Docker, or a command it cannot containerize, falls
        # back to the proxy-only sandbox and records sandboxDegradedReason per server, which is
        # surfaced in the rows below — never silently upgraded into a stronger claim.
        # IN-BAND SIGN-IN, SURFACED LIVE ([FOUNDER] 2026-08-15 "go ahead with kite"): the
        # engine now runs a session-bound server's own login tool and WAITS for the human.
        # The URL leaves the engine as an audit event; a tailer thread lifts it onto the
        # banner while the run is still going, so the human sees the link the moment it
        # exists instead of after the timeout.
        import threading
        _auth_stop = threading.Event()

        def _tail_auth_events() -> None:
            audit_p = run_dir / "audit.jsonl"
            pos = 0
            while not _auth_stop.wait(2.0):
                try:
                    with open(audit_p, encoding="utf-8", errors="replace") as fh:
                        fh.seek(pos)
                        for line in fh:
                            pos = fh.tell()
                            try:
                                ev = json.loads(line)
                            except ValueError:
                                continue
                            if ev.get("type") == "auth-needed" and ev.get("url"):
                                _open_login_in_browser(str(ev["url"]))
                                _ACTION.update(
                                    login_url=str(ev["url"]),
                                    notice=f"{ev.get('server')} signs in through its own "
                                           f"'{ev.get('tool')}' tool — open the link on this "
                                           f"banner to authorise THIS verify session. The run "
                                           f"waits up to 5 minutes.")
                            elif ev.get("type") == "auth-ok":
                                _ACTION.update(login_url="",
                                               notice=f"{ev.get('server')}: signed in — "
                                                      f"the checks are running.")
                            elif ev.get("type") == "auth-timeout":
                                _ACTION.update(login_url="",
                                               notice=f"{ev.get('server')}: sign-in was not "
                                                      f"completed in 5 minutes — auth-needing "
                                                      f"checks will fail honestly.")
                except OSError:
                    pass

        _tailer = threading.Thread(target=_tail_auth_events, daemon=True)
        if audit_args:
            _tailer.start()
        try:
            rc, engine_output = _verify.run_captured(
                [cfg, "--isolate", *audit_args, "--out", str(report_path)], timeout=1200)
        finally:
            _auth_stop.set()
        prof_after = -1.0
        try:
            prof_after = behaviour_profile_path().stat().st_mtime
        except OSError:
            prof_after = -1.0
        profile_unwritten = prof_after == prof_before
        # Merge THIS run's servers over the previous ones, rather than replacing the file.
        _merge_verify_report(report_path, prev_report)
        if audit_args:
            try:                                  # the report belongs with its audit stream
                archived = run_dir / "report.json"
                # copyfile does NOT carry the source's permissions (copy2 would), so this archive
                # was 0644 while the report it copies is 0600. Measured 2026-08-13.
                _shutil.copyfile(report_path, archived)
                secure_file(archived)
            except OSError:
                pass
            try:                                  # bounded retention: newest 30 run archives
                dirs = sorted((p for p in runs_dir.iterdir() if p.is_dir()),
                              key=lambda p: p.name)
                for old in dirs[:-30]:
                    _shutil.rmtree(old)
            except OSError:
                pass
    finally:
        try:
            os.unlink(cfg)
        except OSError:
            pass
    # Engine exit codes: 0 clean, 1 actionable findings, 2 COMPLETED-BUT-INCOMPLETE (check
    # errors / server errors / unenumerated dynamic dispatch — the report is fully written).
    # rc 2 used to return a bare "verify did not complete (exit 2)" with no rows, hiding the
    # per-server detail the report carries — seen live 2026-07-31 when every containerized probe
    # failed on colima (virtiofs mounts a fresh dir empty) and the page said one useless line
    # while the report named every tool and every infra failure. Incomplete is a RESULT.
    if rc in (0, 1, 2):
        # REPORT WHAT WAS RECORDED, NOT WHAT WAS ATTEMPTED. This said "verified {len(local)}
        # server(s)" — len(local) is the list handed to the engine, so a run where 5 of 8 produced
        # nothing still announced eight successes, while the tiles (which count a server as
        # verified only if it appears in behaviour.json) did not move at all. The founder read the
        # dashboard as fabricated, correctly. verify.run() returns ONE INT, so the engine's
        # per-server outcome cannot come back through it; the profile it writes is the only
        # ground truth available here, so the count is taken from there and the gap is NAMED.
        seen_map: dict[str, Any] = {}
        ran_map: dict[str, Any] = {}
        try:
            prof = behaviour_profile_path()
            if prof.is_file():
                _doc = json.loads(prof.read_text(encoding="utf-8"))
                seen_map = _doc.get("servers") or {}      # convictions
                ran_map = _doc.get("verified") or {}      # observation, clean or not
        except (OSError, ValueError):
            seen_map, ran_map = {}, {}            # unreadable profile => claim nothing observed
        # Per-server isolation degradation AND finding folding, from the report the engine just
        # wrote. --isolate is REQUESTED above; when what RAN was weaker (no Docker,
        # uncontainerizable command), the reason must reach the page — a degraded run silently
        # labelled "sandbox" is the exact overclaim this product exists to catch in others.
        # Folding: the SAME first-party classification the Findings screen applies (07293b2),
        # or the two surfaces contradict each other about one run. Seen live 2026-07-31 in the
        # founder's recording: this banner said "42 tool(s) with findings on 3 server(s)" in red
        # while Findings, one click away, said "1 needing a decision · 20 folded" and the table
        # showed those same servers green At-baseline. A first-party finding stays LISTED on the
        # Findings screen; here it is counted as folded, never as a conviction.
        degraded_map: dict[str, str] = {}
        noise_map: dict[str, str] = {}            # server -> its labels were ignored as noise
        real_map: dict[str, set] = {}             # server -> tools with non-first-party findings
        folded_map: dict[str, int] = {}           # server -> first-party findings folded
        why_map: dict[str, str] = {}              # server -> the run's own reasons it is incomplete
        report_readable = False
        try:
            _rep_doc = json.loads(report_path.read_text(encoding="utf-8"))
            report_readable = True
            for s in _servers_of_this_run(_rep_doc, all_targets):
                sname = str(s.get("server") or "")
                if s.get("sandboxDegradedReason"):
                    degraded_map[sname] = str(s["sandboxDegradedReason"])
                if s.get("labelNoiseNote"):
                    noise_map[sname] = str(s["labelNoiseNote"])
                _why = [str(x) for x in (s.get("incompleteReasons") or []) if str(x).strip()]
                if _why:
                    why_map[sname] = "; ".join(_why)
                for f in (s.get("findings") or []):
                    if f.get("suppressed"):
                        continue
                    ev = _dict_at(f, "evidence")
                    hosts = [str(x) for x in (ev.get("egress") or ev.get("hosts") or [])]
                    tool = str(f.get("tool") or (f.get("candidate") or {}).get("toolName") or "?")
                    if first_party(sname, hosts, all_targets.get(sname)):
                        folded_map[sname] = folded_map.get(sname, 0) + 1
                    else:
                        real_map.setdefault(sname, set()).add(tool)
        except (OSError, ValueError):
            # Unreadable report: no degradation info, and fall back to RAW conviction counts from
            # the profile below — overcounting is the safe direction, silence is not.
            degraded_map, noise_map, real_map, folded_map, report_readable = {}, {}, {}, {}, False
            why_map = {}
        # A server counts as observed when a run EXERCISED it. Counting convictions instead meant a
        # clean fleet reported as an unverified one, and "observed 2 of 8" understated real work.
        seen = {n for n, o in ran_map.items()
                if isinstance(o, dict) and (o.get("toolsChecked") or 0) > 0} | set(seen_map)
        got = sorted(n for n in all_targets if n in seen)
        missing = sorted(n for n in all_targets if n not in seen)
        # Per-server rows for the PAGE. Sending the user to a terminal to find out which server
        # failed is the CLI-only habit this surface exists to replace.
        def _verdict(n: str) -> tuple[str, str, str]:
            """Thin adapter: pull this server's numbers out of the maps, then apply the rule.

            The rule itself lives at module level (`verify_verdict`) because it decides whether a
            server is presented as clean, and a safety verdict buried in a closure inside the
            function that runs a whole fleet verify is one that cannot be tested — which is how
            "clean - 0 tool(s)" shipped.
            """
            _o = ran_map.get(n)
            o: dict[str, Any] = _o if isinstance(_o, dict) else {}
            return verify_verdict(
                checked=o.get("toolsChecked") or 0,
                skipped=list(o.get("skipped") or []),
                errors=o.get("checkErrors") or 0,
                hits=len(real_map.get(n) or ()) if report_readable else len(seen_map.get(n) or {}),
                folded=folded_map.get(n, 0),
                backend=o.get("backend"),
                degraded=degraded_map.get(n),
                label_noise=noise_map.get(n),
                rejected=list(o.get("rejectedInput") or []),
            )

        rows = []
        for n in got:
            outcome, level, detail = _verdict(n)
            rows.append({"server": n, "outcome": outcome, "level": level, "detail": detail})
        needs_auth = 0
        for n in missing:
            note = _engine_note(engine_output, n)
            _spec = all_targets.get(n) or {}
            outcome, detail = _nothing_recorded_outcome(note, _spec)
            # The run's own reasons outrank a scraped line (browser walk, 2026-11-15): a server
            # whose every call answered with an error printed "no behaviour recorded" beside the
            # engine's last line that named it, which was a note about Docker. The recognised
            # sign-in case keeps its own wording.
            if not outcome.startswith("needs your sign-in") and why_map.get(n):
                detail = why_map[n]
            needs_auth += outcome == "needs your sign-in"
            rows.append({"server": n, "outcome": outcome, "level": "bad", "detail": detail,
                         "fix": _remedy(note, _spec)})

        # THE HEADLINE IS THE WORST THING FOUND, not "the action completed". This banner was green
        # while reporting 5 of 8 unverified and 21 convictions — success styling on a bad result,
        # which is how the founder read the page as saying the opposite of what it found.
        if report_readable:
            convicted = sorted(n for n in got if real_map.get(n))
            finding_tools = sum(len(real_map.get(n) or ()) for n in convicted)
        else:
            convicted = sorted(n for n in got if seen_map.get(n))
            finding_tools = sum(len(seen_map.get(n) or {}) for n in convicted)
        folded_total = sum(folded_map.values())
        parts = []
        if convicted:
            parts.append(f"{finding_tools} tool(s) with findings on "
                         f"{len(convicted)} server(s): {', '.join(convicted)}")
        if missing:
            parts.append(f"{len(missing)} of {len(local)} NOT verified"
                         + (f" ({needs_auth} need your sign-in)" if needs_auth else ""))
        if profile_unwritten:
            # Report it FIRST: every count below is read from a profile that did not update, so the
            # whole result may describe a previous run.
            parts.insert(0, f"observations were NOT saved — {behaviour_profile_path()} did not "
                            f"change. Everything below may be from an earlier run")
        clean = [r for r in rows if r["level"] == "ok"]
        # Folded findings are a FOOTNOTE, not an alarm: they must never turn a clean run red, and
        # never disappear either — the Findings screen lists every one with its reason.
        folded_note = (f"{folded_total} first-party finding(s) folded (vendors' own traffic — "
                       f"listed on Findings)") if folded_total else ""
        evidence_dir = str(run_dir) if audit_args else ""
        evidence_note = f"full evidence: {evidence_dir}" if evidence_dir else ""
        troubled = [r for r in rows if r["level"] != "ok"]
        if not parts and clean and not troubled:    # genuinely nothing wrong, nothing unchecked
            msg = f"clean — {len(clean)} local server(s) verified, no findings"
            tail = " · ".join(x for x in (folded_note, evidence_note) if x)
            return {"ok": True, "rows": rows, "level": "ok", "evidence_dir": evidence_dir,
                    "message": f"{msg} · {tail}" if tail else msg}
        if not parts:
            # ZERO verified must NEVER headline as clean. The founder read "clean — 0 local
            # server(s) verified" one line above a row saying "incomplete — not clean"
            # (2026-08-15, live) — a headline that contradicts its own rows is wrong twice.
            parts.append(f"incomplete — {len(troubled)} server(s) ran but proved nothing"
                         if troubled else "incomplete — nothing was verified")
        parts.append(f"{len(clean)} clean")
        if folded_note:
            parts.append(folded_note)
        if evidence_note:
            parts.append(evidence_note)
        return {"ok": False, "rows": rows, "level": "bad" if convicted else "warn",
                "evidence_dir": evidence_dir, "message": " · ".join(parts)}
    # The audit stream and report are written INCREMENTALLY by the engine, so even a timeout or
    # crash leaves partial evidence in the run archive — say where it is, not just that it failed.
    _ev = f" · partial evidence: {run_dir}" if audit_args else ""
    if rc == 4:
        return {"ok": False, "message": f"verify timed out — INCOMPLETE, not clean{_ev}"}
    return {"ok": False, "message": f"verify did not complete (exit {rc}){_ev}"}


#: The panel's ONE script. Served from our own origin so `script-src 'self'` allowlists it while
#: every injected inline block stays dead. It renders nothing itself: the server pre-renders the
#: banner fragment (`_action_banner`, the same function the full page uses — one rendering path,
#: one escaping path) and this only places it and settles the page ONCE when a run completes,
#: replacing the 5-second whole-page refresh whose yanking was the founder's "haywire".
_PANEL_JS = """\
(function () {
  "use strict";
  // Esc closes whatever popup is open (round 2): a finished-action popup collapses to its
  // summary line; the server-detail modal navigates to its scrim's close href. Enhancement
  // only — both popups close without script (summary click / scrim link).
  document.addEventListener("keydown", function (ev) {
    if (ev.key !== "Escape") return;
    var am = document.querySelector("details.amodal[open]");
    if (am) { am.removeAttribute("open"); return; }
    var scrim = document.querySelector("a.scrim");
    if (scrim && scrim.href) { window.location = scrim.href; }
  });
  document.addEventListener("click", function (ev) {
    var el = ev.target && ev.target.closest ? ev.target.closest("[data-copy]") : null;
    if (!el || !navigator.clipboard) return;
    navigator.clipboard.writeText(el.getAttribute("data-copy") || "").then(function () {
      var old = el.textContent;
      el.textContent = "Copied";
      setTimeout(function () { el.textContent = old; }, 1500);
    });
  });
  // A table that CAN scroll must LOOK like it: the right-edge fade appears only while there
  // is genuinely more to the right, and clears at the end of the scroll.
  var markScrollables = function () {
    var els = document.querySelectorAll(".tscroll");
    for (var i = 0; i < els.length; i++) (function (el) {
      var update = function () {
        el.classList.toggle("more", el.scrollWidth - el.clientWidth - el.scrollLeft > 4);
      };
      if (!el.getAttribute("data-sc")) {
        el.setAttribute("data-sc", "1");
        el.addEventListener("scroll", update, {passive: true});
        // Explicit, not left to the browser: a focused scroll region moves on arrow keys in
        // every engine, the same 40px step, and never steals keys typed into a child control.
        el.addEventListener("keydown", function (ev) {
          if (ev.target !== el) return;
          if (ev.key === "ArrowRight") { el.scrollLeft += 40; ev.preventDefault(); }
          if (ev.key === "ArrowLeft")  { el.scrollLeft -= 40; ev.preventDefault(); }
        });
      }
      update();
    })(els[i]);
  };
  markScrollables();
  window.addEventListener("resize", markScrollables);
  var bars = document.querySelectorAll(".abar[data-live]");
  var bar = bars.length ? bars[0] : null;
  if (!bar || !window.EventSource) return;   // no bar or ancient browser: noscript refresh rules
  // Result pop must survive the fast-action race: when the action finished BEFORE the stream
  // connected (wasRunning never true), the settle-reload never fires — so if THIS load followed
  // an action (done=1, noted before the URL is scrubbed), open the result popup on delivery.
  var justActed = location.search.indexOf("done=1") !== -1;
  var wasRunning = null;
  var t = bar.getAttribute("data-t") || "";
  var es = new EventSource(t ? "/events?t=" + encodeURIComponent(t) : "/events");
  var deadProbes = 0;
  es.onerror = function () {
    // The stream drops for two very different reasons: the 30-min stream deadline (the panel is
    // fine; EventSource reconnects on its own) and the panel PROCESS being gone — which twice
    // left the founder clicking silently dead buttons on a stale tab. Only a failed fetch of our
    // own script proves the second, so probe before declaring anything.
    setTimeout(function () {
      fetch("/panel.js", {cache: "no-store"}).then(function () { deadProbes = 0; })
        .catch(function () {
          deadProbes += 1;
          if (deadProbes < 2 || document.getElementById("gone-note")) return;
          es.close();
          var n = document.createElement("div");
          n.id = "gone-note";
          n.textContent = "This page's panel has stopped — it was closed or restarted. " +
            "The buttons here no longer reach anything. Reopen it from your terminal " +
            "(mcpgawk panel) and use the fresh link it prints.";
          n.style.cssText = "position:fixed;top:0;left:0;right:0;z-index:9999;" +
            "padding:12px 16px;background:#7f1d1d;color:#fff;text-align:center;" +
            "font:600 13px/1.45 system-ui";
          document.body.prepend(n);
        });
    }, 1500);
  };
  es.onmessage = function (ev) {
    var d;
    try { d = JSON.parse(ev.data); } catch (e) { return; }
    if (typeof d.html === "string") {
      // PRESERVE the user's open/closed choice across swaps: the fragment re-delivers whenever
      // its text ages ("just now" -> "1m ago"), and a naive innerHTML replace slammed the record
      // shut the moment the user opened it (caught live, 25 Aug).
      var wasOpen = !!bar.querySelector("details.amodal[open]");
      bars.forEach(function (b) { b.innerHTML = d.html; });   // every live banner, every tab
      var det = bar.querySelector("details.amodal");
      if (det && (wasOpen || (justActed && d.running === false))) {
        det.setAttribute("open", "");
      }
      if (d.running === false) justActed = false;   // survive running frames; spend on the result
    }
    var slog = document.getElementById("slog");
    if (slog && typeof d.log === "string" && d.log) slog.innerHTML = d.log;
    if (wasRunning === true && d.running === false) {
      es.close();
      // One settle with fresh rows — routed through done=1 so the finished action pops exactly
      // once on that load (the URL is scrubbed below, so a later refresh shows the collapsed
      // record instead of re-opening the popup).
      var u = new URL(location.href);
      u.searchParams.set("done", "1");
      location.replace(u.toString());
      return;
    }
    wasRunning = d.running;
  };
  // A result popup DISMISSES ITSELF when you move on: switching tabs or clicking anywhere
  // outside it collapses the details (founder recording, 25 Aug: the gateway-call popup
  // followed them across four tabs until they found Close).
  document.addEventListener("change", function (ev) {
    if (ev.target && ev.target.name === "nav") {
      document.querySelectorAll("details.amodal[open]").forEach(function (d) {
        d.removeAttribute("open");
      });
    }
  });
  document.addEventListener("click", function (ev) {
    var open = document.querySelector("details.amodal[open]");
    if (open && !open.contains(ev.target)) open.removeAttribute("open");
  });
  // Scrub done=1 after it has done its one job, so refresh/bookmark never re-pops the result.
  if (location.search.indexOf("done=1") !== -1) {
    var clean = new URL(location.href);
    clean.searchParams.delete("done");
    history.replaceState(null, "", clean.toString());
  }
})();
"""


# ------------------------------------------------------------------ /next: one decision at a time
# [FOUNDER 2026-09-05] "think from scratch … start just with a simple action by the user" — a
# mainframe transaction screen: one record, the facts needed to act on it, the keys that act.
# Never the fleet. The queue is the flow replayed on this machine's state (docs/next-screen-spec-
# 2026-09-05.md); slice 1 serves the two operator gates — a trust decision, a sign-in — and the
# empty state. Everything else stays behind the lookup links.

def next_token(it: dict[str, Any]) -> str:
    """The URL token that names one queue item for `skip=` — kind:key, plus the finding id."""
    return f"{it['kind']}:{it['key']}" + (f"/{it['finding_id']}" if it.get("finding_id") else "")


# Which queue kinds earn the alarm colour. A sign-in and a trust decision always do — they were
# the only two the dashboard counted before the queue became its source. Setup steps (never
# measured, verify unfinished, monitoring off, no hook) are real work and they COUNT, but they do
# not shout: a first run paints them the moment the tool is installed.
ALARM_QUEUE_KINDS = frozenset({"decision", "appeared", "signin"})


def queue_alarms(items: list[dict[str, Any]]) -> bool:
    """Does this queue hold anything that has earned the alarm colour?

    The count and the colour are different questions. `next_queue` answers "what is outstanding";
    this answers "is any of it a warning". A finding alarms unless it is EXPLICITLY low — a
    missing severity alarms, because ambiguity must never read as safe (the same rule the
    Findings badge states at its own `_f_alarm`)."""
    return any(it.get("kind") in ALARM_QUEUE_KINDS
               or (it.get("kind") == "finding" and str(it.get("severity")).lower() != "low")
               for it in items)


def _origin(store: dict[str, Any], key: str) -> str | None:
    """`history.baseline_origin`, never raising: an unreadable entry has no known origin."""
    try:
        from .history import baseline_origin
        return baseline_origin(store, key)
    except Exception:  # noqa: BLE001 — wording only; None keeps the long-standing words
        return None


def _first_seen_at(store: dict[str, Any], key: str) -> str:
    """When a changed server's change was first seen: the measured time of the first sighting
    since the approval that differed from it (`history.held_sighting`), or "" when the store
    cannot say; "by:<time>" when the sightings before it are no longer kept, so the time only
    bounds the change. Never raises.

    The latch can be later than the change: `history.append` latches the sighting it is
    appending when no latch exists yet, so a change first sighted before the latch existed (or
    written by a path that does not append) is latched at the NEXT sighting, and its "first seen"
    moved to that sighting's time. So the earliest differing sighting still kept in history is
    asked too, by history's own rule, and the earlier of the two is the answer."""
    from datetime import datetime, timezone
    try:
        from . import history as _h
        held = _h.held_sighting(store, key)
        times = [str((held or {}).get("measured_at") or (held or {}).get("seen") or "")]
        entry = (store.get("servers") or {}).get(key) or {}
        base = entry.get("approved")
        anchor = _h._approval_anchor(entry, base) if isinstance(base, dict) else None
        dated_from_history = ""
        at_pin_before = False
        if anchor is not None:
            since = str(base.get("measured_at") or "")
            for sighting in entry.get("history") or []:
                raw = sighting.get("measured_at") if isinstance(sighting, dict) else None
                try:
                    at = datetime.fromisoformat(raw.replace("Z", "+00:00")) \
                        if isinstance(raw, str) else None
                except ValueError:
                    at = None
                if at is not None and at > anchor and _h._surface_differs(
                        base, sighting, by_pin_across_rules=True):
                    times.append(raw)
                    dated_from_history = raw
                    break
                # HONEST ABOUT RETENTION, as `history.changed_within` is: a kept sighting at the
                # approved pin before the first differing one is what dates the move.
                if isinstance(raw, str) and raw >= since and sighting.get("pin") == base.get("pin"):
                    at_pin_before = True
    except Exception:  # noqa: BLE001 — wording only
        return ""

    def _when(t: str) -> "datetime | None":
        try:
            dt = datetime.fromisoformat(t.replace("Z", "+00:00"))
        except ValueError:
            return None
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    dated = [(w, t) for t in times if t and (w := _when(t)) is not None]
    if not dated:
        return ""
    first = min(dated)[1]
    # The earliest KEPT differing sighting, with nothing kept at the approved pin before it, only
    # bounds the change: it was seen by then, not first then.
    exact = not (first == dated_from_history and not at_pin_before)
    return first if exact else f"by:{first}"


def _first_seen_words(first: str) -> str:
    """" Change first seen <time>." or, when only bounded, " Change seen by <time>; the sightings
    before it are no longer kept." (`_first_seen_at`)."""
    if not first:
        return ""
    if first.startswith("by:"):
        return (f' Change seen by {_esc(_local_stamp(first[3:]))}; the sightings before it are '
                f'no longer kept.')
    return f' Change first seen {_esc(_local_stamp(first))}.'


def next_queue(d: dict[str, Any], skip: set[str] | frozenset[str] = frozenset()) -> list[dict[str, Any]]:
    """The human gates on this machine, one entry each, in the order they are served (the
    spec's kinds): 1 servers whose agents are refused right now (changed since approval, newest
    change first) · 2 servers that cannot be measured until the operator signs in · 3 findings a
    verify reproduced, not first-party, not muted · 4 configured servers never measured · 5
    servers the last verify could not finish, in the engine's words · 6 monitoring off while
    servers are approved · 7 agents whose calls pass with no check. `skip` holds `next_token`s
    the person set aside on this page load — URL state, nothing stored. Pure over `collect()`."""
    from . import decide as _decide
    from . import history as _h
    store = _dict_at(d, "store", {"servers": {}})
    items: list[dict[str, Any]] = []
    try:
        pend = _decide.pending_decisions(store)
    except Exception:  # noqa: BLE001 — an unreadable store is an empty queue, said below
        pend = []
    pend.sort(key=lambda it: str(it.get("seen_at") or ""), reverse=True)
    for it in pend:
        rep = it["report"]
        entry = (store.get("servers") or {}).get(it["key"]) or {}
        items.append({"kind": "decision", "key": it["key"], "name": it["name"], "report": rep,
                      # One capability is one change (change_counts): the sum of the tally.
                      "changes": change_counts(rep).total, "hostile": list(rep.hostile),
                      "approved_at": str(entry.get("approved_at") or ""),
                      "approved_by": str(entry.get("approved_by") or ""),
                      # The baseline's own time, for the head when no approval is stamped.
                      "baseline_at": str((_h.approved(store, it["key"]) or {}).get("measured_at")
                                         or ""),
                      # history's one origin rule, so a fleet-accepted first sighting is not
                      # told "nobody has approved this server yet".
                      "origin": _origin(store, it["key"]),
                      "seen_at": str(it.get("seen_at") or ""),
                      # WHEN THE CHANGE WAS FIRST SEEN: the latched first differing sighting
                      # (`history.held_sighting`). `seen_at` is the LAST sighting's time, which
                      # every later scan or monitor share moves; /next printed it as "Change first
                      # seen", minutes before the walk's panel started, for a change walk 1 had
                      # already seen (X19, 2026-11-27).
                      "first_seen_at": _first_seen_at(store, it["key"])})
    entries = d.get("entries") or {}
    _calls = d.get("fleet_calls")
    for n in signin_asks(entries):
        e = entries.get(n) if isinstance(entries, dict) else None
        # THE STATE TRAVELS WITH THE ITEM. Every screen that renders this item reads the same
        # words, and `terminal` says the item is real but not the person's to advance — it keeps
        # its place in the queue's tail instead of holding position 1 forever (2026-09-08:
        # `/next` opened on Figma's wall on every load, because "Not now" is URL state only).
        try:
            _st = signin_state(e or {}, n, store=store, action=dict(_ACTION), calls=_calls)
        except Exception:                          # noqa: BLE001
            _st = {"state": "offered", "terminal": False}
        items.append({"kind": "signin", "key": n, "name": n,
                      "clients": list((e or {}).get("_clients") or []) if isinstance(e, dict) else [],
                      "vendor_limit": vendor_signin_limit(e),
                      "signin": _st, "terminal": bool(_st.get("terminal"))})
    asks = {it["key"] for it in items if it["kind"] == "signin"}
    _classified = classified_servers(d)
    fleet = [r for r in _classified if not (r[1] or {}).get("_baseline_only")]
    by_name = {n: (e, k) for n, e, k, _t in fleet}
    # 1b — APPEARED: a trust decision like a changed server, so it is served beside them, and as
    #      itself. It used to fall through to "never measured — scan it", the wrong decision and
    #      the wrong verb: a scan holds the sighting, it never trusts it; only approve does.
    _appeared = d.get("appeared") or {}
    _keys_all = {n: k for n, _e, k, _t in _classified}
    _since = str(d.get("appeared_since") or "an earlier date")
    _decisions_end = sum(1 for it in items if it["kind"] == "decision")
    for _i, n in enumerate(sorted(_appeared)):
        _tg = [t for _k, t in (_appeared.get(n) or [])]
        k = _keys_all.get(n)
        items.insert(_decisions_end + _i, {
            "kind": "appeared", "key": n, "name": n, "store_key": k,
            "held": bool(k) and k in _h.held(store),
            "where": [str((t or {}).get("url") or " ".join((t or {}).get("command") or []))
                      for t in _tg if (t or {}).get("url") or (t or {}).get("command")],
            "clients": [str(_k).split("/", 1)[0] for _k, _t in (_appeared.get(n) or [])
                        if "/" in str(_k)],
            "since": _since})
    # 3 — findings a verify reproduced: not first-party (folded, not hidden — the Findings page
    # keeps them), not muted by the person or the engine — `muted_by_you`, the same reader the
    # Findings tab uses, over the flag collect() stamped. This used to consult the store on its
    # own and the tab did not: one mute, two answers.
    for f in d.get("findings") or []:
        if not isinstance(f, dict) or f.get("first_party") or muted_by_you(f):
            continue
        server = str(f.get("server") or "")
        key = (by_name.get(server) or (None, None))[1]
        fid = finding_id(f)
        items.append({"kind": "finding", "key": server, "name": server, "store_key": key,
                      "finding_id": fid, "tool": str(f.get("tool") or ""),
                      "code": str(f.get("code") or ""), "class": str(f.get("class") or ""),
                      "severity": str(f.get("severity") or ""), "evidence": str(f.get("evidence") or ""),
                      "repro": str(f.get("repro") or ""), "loopback": bool(f.get("loopback")),
                      "verified_at": str(f.get("verified_at") or ""),
                      "evidence_full": str(f.get("evidence_full") or "")})
    # 4 — configured, never measured: no approved baseline and no sign-in in the way.
    for n, e, k, _t in fleet:
        if n in asks or n in _appeared:
            continue
        if k is None or not _h.approved(store, k):
            items.append({"kind": "unmeasured", "key": n, "name": n,
                          "clients": list(e.get("_clients") or []),
                          "transport": "local" if e.get("command") else "remote"})
    # 5 — the last verify could not finish this server; the engine's reasons, verbatim.
    for n, v in (d.get("verified") or {}).items():
        if n not in by_name or not isinstance(v, dict):
            continue
        reasons = [str(x) for x in (v.get("incomplete_reasons") or [])]
        if v.get("status") == "error" or (v.get("complete") is False and reasons):
            items.append({"kind": "unverified", "key": n, "name": n, "reasons": reasons[:3],
                          "status": str(v.get("status") or ""), "at": str(v.get("at") or "")})
    # 6 — approved servers with nothing re-checking them.
    mon = _dict_at(d, "monitor")
    # The item shows while ANY configured server has an approved record; the number it states
    # is the one count "at a baseline" (protect.baseline_facts), which every surface prints. It
    # counted configured servers with a record, changed ones included: "14 … — 13 you approved,
    # 1 …" beside status's "11 … — 8 you approved, 3 …" (W16, 2026-11-27).
    from .protect import baseline_facts
    _bf = baseline_facts(store, [k for _n, _e, k, _t in fleet], d.get("pending"))
    # Only when the monitor is KNOWN to be stopped (liveness.monitor_word): "nothing is
    # re-checking your servers" is a claim, and an unreadable run registry cannot make it (W3).
    from .liveness import NOT_RUNNING, monitor_word
    if _bf.configured_with_record and monitor_word(mon).state == NOT_RUNNING:
        alerts = [a for a in (mon.get("alerts") or []) if isinstance(a, dict) and a.get("state") == "pending"]
        last = max((str(x.get("last_check") or "") for x in (mon.get("servers") or [])
                    if isinstance(x, dict)), default="")
        # "approved" is the baseline's origin, not the record's presence (2026-10-10): the words
        # come from history.at_baseline_words, the one rule every count surface prints from.
        items.append({"kind": "unwatched", "key": "monitor", "name": "monitor",
                      "approved": len(_bf.at_baseline), "alerts": len(alerts),
                      "last_check": last, "words": _bf.words(plural=True),
                      "waiting": len(_bf.changed_waiting)})
    # 7 — agents whose calls pass with no check: a hook point not installed, or none at all.
    for client, label, state, n_servers, det in _agent_rows(d):
        if state != "on":
            items.append({"kind": "unhooked", "key": client, "name": label, "state": state,
                          "servers": n_servers, "detail": det})
    # 8 — servers this machine's AGENTS CALL that no config on it declares. Nothing here can
    #     launch them, so the item is terminal and sinks — but its absence was the loudest gap on
    #     the founder's machine: 1605 unchecked calls to a server that appeared on no screen.
    for row in observed_only(d):
        items.append({"kind": "observed", "key": row["key"], "name": row["name"],
                      "calls": row["calls"], "tools": row["tools"], "clients": row["clients"],
                      "last": row["last"], "terminal": True,
                      "outcomes": {k: row.get(k) for k in
                                   ("calls", "blocked", "not_checked", "allowed", "no_outcome",
                                    "not_checked_causes")}})
    # A token set aside from a page carries the SHOWN key (X6), so both forms are looked for.
    live = [it for it in items
            if next_token(it) not in skip and shown(next_token(it)) not in skip]
    # TERMINALS SINK. An item nobody on this machine can advance is real and stays in the queue —
    # absence is not safety — but it never holds position 1 again. Stable within each group, so
    # the spec's kind order is untouched for everything the person CAN do.
    return ([it for it in live if not it.get("terminal")]
            + [it for it in live if it.get("terminal")])


def _post_back(token: str, tab: str, back: str, skip: str = "") -> str:
    """Where a POST lands the person afterwards: the tab they acted from, or `/next` when the
    action came from the one-decision screen — otherwise the first Approve there would dump
    them on the old dashboard. `skip` is /next's set-aside list: without it the redirect landed
    on item 1 of 19 while the item just acted on — and its "running" state — sat 15 items away
    (walk, 2026-09-07)."""
    from urllib.parse import quote as _quote
    if back == "next":
        return f"/next?t={_quote(token)}&done=1" + (f"&skip={_quote(skip)}" if skip else "")
    tab = tab if tab in {t for t, _ in _TAB_LABELS} else "n0"
    return f"/?t={_quote(token)}&tab={tab}&done=1#action"


def _change_excerpt(before: str, after: str, width: int = 160) -> str:
    """The part of a description that actually changed, as two labelled lines around the first
    difference — or the plain statement that the recorded excerpts are identical, so the change
    lies beyond what the store keeps. The full texts were rendered whole (notion, 2026-09-05):
    two 700-character blocks that read as identical under "description changed", because the
    store clips a description before the point where it diverged."""
    b, a = before or "", after or ""
    if not b and not a:
        return ""
    if b == a:
        return (f'<div class="same">Both recorded excerpts ({len(b)} chars) are identical — the '
                'change lies beyond what the store keeps of this description; the server\'s '
                'current text has it.</div>')
    i = 0
    while i < min(len(b), len(a)) and b[i] == a[i]:
        i += 1
    start = max(0, i - width // 3)
    lead = "…" if start else ""
    w_b = lead + b[start:start + width] + ("…" if len(b) > start + width else "")
    w_a = lead + a[start:start + width] + ("…" if len(a) > start + width else "")
    m_b, m_a = _mark_changed_words(w_b, w_a)
    return (f'<div class="was"><b>was</b> {m_b}</div>'
            f'<div class="now"><b>now</b> {m_a}</div>')


def _mark_changed_words(before: str, after: str) -> tuple[str, str]:
    """The two excerpts as HTML, with the words only in `before` struck (<del>) and the words only
    in `after` underlined (<ins>) (panel idea 2). A description is written by the server, so it is
    attacker-controlled: every word is escaped BEFORE it is wrapped, and nothing else is emitted."""
    import difflib
    import re as _re
    # A token is a word WITH the space before it: a bare space as its own token matches between
    # two changed words and cuts one changed phrase into a mark per word.
    tb, ta = _re.findall(r"\s*\S+|\s+$", before), _re.findall(r"\s*\S+|\s+$", after)

    def _side(tokens: list[str], lo: int, hi: int, tag: str | None) -> str:
        # One mark per changed RUN, spaces inside it included, so a changed phrase stays one
        # readable, searchable piece; the spaces around the run stay outside the mark.
        text = "".join(tokens[lo:hi])
        core = text.strip()
        if not tag or not core:
            return _esc(text)
        lead = text[:len(text) - len(text.lstrip())]
        trail = text[len(text.rstrip()):]
        return f"{_esc(lead)}<{tag}>{_esc(core)}</{tag}>{_esc(trail)}"

    out_b: list[str] = []
    out_a: list[str] = []
    for op, b0, b1, a0, a1 in difflib.SequenceMatcher(None, tb, ta, autojunk=False).get_opcodes():
        same = op == "equal"
        out_b.append(_side(tb, b0, b1, None if same else "del"))
        out_a.append(_side(ta, a0, a1, None if same else "ins"))
    return "".join(out_b), "".join(out_a)


def _kinds_phrase(report) -> str:
    """"tools", "resources", or "tools and resources" — whichever kinds this diff actually touches.

    The decide screen hardcoded "tools", so a resource or prompt change was announced as a tool
    change. Order is fixed (tools, prompts, resources) so the same diff always reads the same way.
    """
    names: list[str] = []
    for attr in ("hostile", "added", "removed", "changed", "annotation_changed", "schema_changed"):
        names += list(getattr(report, attr, None) or [])
    seen = {n.split(".", 1)[0] for n in names if "." in n}
    words = [w for k, w in (("tool", "tools"), ("prompt", "prompts"), ("resource", "resources"))
             if k in seen]
    if not words:
        return "tools"          # nothing kind-tagged: the pre-existing wording, not a new guess
    if len(words) == 1:
        return words[0]
    return ", ".join(words[:-1]) + " and " + words[-1]


def _next_diff(report, cover: str | None = None) -> str:
    """decide's diff order (dangerous first), with `_change_excerpt` for the text pairs. `cover`
    is `_hold_cover(d)` of the caller, for the annotation row's words (`decide._hint_row`)."""
    rows: list[str] = []
    if getattr(report, "unreadable", None):
        return ('<div class="ev danger"><div class="lbl">This baseline could not be read</div>'
                f'<div class="was">{_esc(report.unreadable)}</div></div>')
    texts = getattr(report, "texts", {}) or {}
    # ONLY AN INJECTED KEY IS "the rug-pull signature" (same split as drift.render and
    # decide._diff_block, 2026-10-09): `hostile` is injected ∪ escalated, and an annotation
    # flip has no rewritten text to show. Escalated keys say what grew, below.
    _injected = getattr(report, "injected", None)
    if _injected is None:
        _injected = list(report.hostile)
    for tool in _injected:
        if tool not in report.changed and tool in report.schema_changed:
            # The description is as approved; the finding is in the parameters (FOUNDER, 6 Dec
            # 2026). The panel's schema words; the parameter row below has the was/now.
            _new = report.gained_params(tool)
            _how = (f" — new {'parameter' if len(_new) == 1 else 'parameters'}: "
                    f"{', '.join(_new)}" if _new else "")
            rows.append(f'<div class="ev danger"><div class="lbl">{_esc(tool)} — changed its '
                        f'input schema since its baseline{_esc(_how)}: the rug-pull signature'
                        '</div></div>')
            continue
        rows.append(f'<div class="ev danger"><div class="lbl">{_esc(tool)} — rewrote its own '
                    'description since its baseline: the rug-pull signature</div>'
                    + _change_excerpt(*texts.get(tool, ("", ""))) + '</div>')
    for tool in report.added:
        # "when you approved this server" under a head saying nobody did (notion, /next, the
        # founder's 0.1.75 panel): the anchor is the baseline, whoever set it.
        rows.append(f'<div class="ev"><div class="lbl">+ {_esc(tool)} — not in the baseline; '
                    'added since</div></div>')
    for tool in report.removed:
        rows.append(f'<div class="ev"><div class="lbl">− {_esc(tool)} — removed</div></div>')
    for tool in report.changed:
        if tool in _injected:
            continue
        rows.append(f'<div class="ev"><div class="lbl">~ {_esc(tool)} — description changed</div>'
                    + _change_excerpt(*texts.get(tool, ("", ""))) + '</div>')
    for tool in report.annotation_changed:
        # One row per key, with the was/now (the walk of 0.1.75 showed the escalated tool twice).
        # The same row the decide page writes: a rule in one file is not a rule.
        from .decide import _hint_row
        rows.append(_hint_row(report, tool, cover=cover))
    for tool in report.schema_changed:
        # The same row the decide page writes, with each parameter's was/now.
        from .decide import _param_row
        rows.append(_param_row(report, tool, mark="⚠ "))
    return "\n".join(rows) or '<div class="ev"><div class="lbl">No detail recorded.</div></div>'


class ChangeCounts(NamedTuple):
    """How many of a server's declared capabilities changed, were added and were removed."""
    changed: int
    added: int
    removed: int

    @property
    def total(self) -> int:
        return self.changed + self.added + self.removed


def change_counts(report) -> ChangeCounts:
    """THE ONE DEFINITION OF "A CHANGE" on /next: one declared capability (a tool, a resource or
    a prompt) that changed, was added or was removed, counted ONCE. A capability sits in several
    of the report's lists (a description change that is also hostile, a schema and a hint change
    on one tool), and the headline summed the lists: "118 changes" over a tally of 46 + 35 + 6
    (X11, 2026-11-27). The headline and the tally both read this, so the headline is the sum of
    the three parts shown."""
    added = set(getattr(report, "added", None) or [])
    removed = set(getattr(report, "removed", None) or []) - added
    return ChangeCounts(len(changed_items(report)), len(added), len(removed))


def changed_items(report) -> set:
    """The capabilities a drift report says CHANGED (not added, not removed): the "changed" part of
    `change_counts`, and the tools the detail page marks changed (X12)."""
    added = set(getattr(report, "added", None) or [])
    removed = set(getattr(report, "removed", None) or [])
    changed: set = set()
    for attr in ("injected", "hostile", "changed", "annotation_changed", "schema_changed"):
        changed.update(getattr(report, attr, None) or [])
    return changed - added - removed


def tool_delta(detail: dict[str, Any]) -> tuple[list[str], list[str]]:
    """(tools added, tools removed) between a server's approved surface and its last sighting:
    the ONE delta the Servers row and /api/state print. Never the difference of the two counts,
    which is a net figure: it hides an add behind a remove (X10)."""
    approved = set(detail.get("approved_tools") or [])
    current = set(detail.get("current_tools") or [])
    return sorted(current - approved), sorted(approved - current)


def _next_tally(report) -> str:
    """The first line of "What changed" on /next: how many DISTINCT tools changed, were added and
    were removed (`change_counts`: one tool can sit in several of the report's lists). Kept out of
    `_next_diff`, whose rows must stay identical to the decide page's
    (test_one_rule_every_surface)."""
    if getattr(report, "unreadable", None):
        return ""
    c = change_counts(report)
    return (f'<div class="tally">{c.changed} changed · {c.added} added · '
            f'{c.removed} removed</div>')


_NEXT_CSS = """
:root{--page:#FAFAF6;--card:#FFF;--line:#E7E6DE;--line-strong:#D8D7CC;--ink:#16160F;--mut:#6B6B5E;
--fai:#6B6B5E;--acc:#16160F;--acc-ink:#16160F;--acc-soft:#F2F1EA;--bad:#C0392B;--bad-bg:#FBEAE8;
--mono:ui-monospace,"SF Mono",Menlo,Consolas,monospace}
*{box-sizing:border-box}body{margin:0;background:var(--page);color:var(--ink);
font:14px/1.5 system-ui,-apple-system,"Segoe UI",Inter,sans-serif}
.sheet{max-width:1200px;margin:0 auto;padding:36px 48px 60px}
.head{display:flex;justify-content:space-between;align-items:center;gap:16px;margin-bottom:28px}
.brand{display:flex;align-items:center;gap:10px;font-weight:600;font-size:15px}
.brand img{width:22px;height:22px}.mono{font-family:var(--mono);font-size:12px;color:var(--mut)}
.eyebrow{font-family:var(--mono);font-size:11px;letter-spacing:.06em;color:var(--fai);margin:0 0 10px}
h1{font-size:26px;line-height:1.25;margin:0 0 10px;font-weight:600}
.sub{color:var(--mut);margin:0 0 24px;max-width:70ch}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:22px 24px;margin:0 0 24px}
.card h2{font-family:var(--mono);font-size:11px;letter-spacing:.06em;color:var(--fai);margin:18px 0 8px;font-weight:500}
.card h2:first-child{margin-top:0}
.regime{color:var(--mut);font-size:12.5px;max-width:90ch;margin:0 0 18px}
.regime.hw{color:var(--bad);margin-bottom:8px}
.tally{font-family:var(--mono);font-size:12px;color:var(--mut);margin-bottom:6px}
.was del{color:var(--bad);text-decoration:line-through}.now ins{text-decoration:underline;text-decoration-thickness:2px;font-weight:600}
.ev{padding:8px 0;border-top:1px solid var(--line)}.ev:first-of-type{border-top:0}
.ev .lbl{font-weight:600}.ev.danger .lbl{color:var(--bad)}
.ev .was,.ev .now{font-family:var(--mono);font-size:12px;white-space:pre-wrap;margin-top:4px;color:var(--mut)}
.ev .now{color:var(--ink)}.ev .was b,.ev .now b{font-family:var(--mono);font-weight:600;margin-right:6px}
.ev .moves{font-family:var(--mono);font-size:12px;white-space:pre-wrap;margin-top:4px;color:var(--ink)}
.ev .same{font-family:var(--mono);font-size:12px;color:var(--mut);margin-top:4px}
.actions{display:flex;align-items:center;gap:12px;margin:0 0 10px}
.actions form{display:inline}.spacer{flex:1}
.btn{font:inherit;font-weight:500;font-size:14px;padding:11px 20px;border-radius:8px;cursor:pointer;
border:1px solid var(--line-strong);background:var(--card);color:var(--ink)}
.btn.primary{background:var(--acc);border-color:var(--acc);color:#fff}
a.btn{text-decoration:none;display:inline-block}a.mono{color:var(--mut);text-decoration:none}a.mono:hover{color:var(--ink)}
.note{font-family:var(--mono);font-size:11px;color:var(--fai);margin:0 0 28px;max-width:100ch}
.done{background:var(--acc-soft);color:var(--acc-ink);border-radius:8px;padding:10px 14px;margin:0 0 20px;font-size:13px}
.foot{display:flex;justify-content:space-between;gap:18px;border-top:1px solid var(--line);padding-top:16px}
.foot a{color:var(--fai);text-decoration:none;font-family:var(--mono);font-size:11px}
.foot a:hover{color:var(--ink);text-decoration:underline}
.ro{color:var(--mut);font-size:13px}
"""


class _Markup(str):
    """A string THIS PAGE wrote as HTML, and so may emit unescaped. The header used to decide by
    looking for `<a ` in the text, which a value read from the store can contain just as well:
    a sighting's date reached the page as a link (review G11, 2026-11-14). What is safe is
    decided by where the text was made, never by what it looks like."""


def _hook_cover(d: dict) -> str:
    """status.hook_cover for the panel's own data: whether a changed server is HELD here, by the
    hook health the panel read (absent key = not read = "some"). The panel said "blocked until you
    decide" on machines with no guard hook (0.1.90 walk, 2026-11-16)."""
    from .status import agents_on_this_machine, hook_cover
    try:
        present = list(agents_on_this_machine(d.get("entries")))
    except Exception:                               # noqa: BLE001
        present = None
    if "hook_health" not in d:
        return "some"                    # not read: claim neither a hold nor its absence
    if not d["hook_health"]:
        # The panel asks only adapters whose config file exists: read, and empty, is no hook at
        # all — not the probe failing (which leaves the key out, above).
        return "none"
    return hook_cover(d["hook_health"], present)


def _hold_cover(d: dict) -> str:
    """The gate for the words about a changed server (hold.cover_here): `_hook_cover`, narrowed
    for the agent the per-tool behaviour was measured for."""
    from . import hold as _hold
    health = d.get("hook_health") if isinstance(d.get("hook_health"), dict) else None
    return _hold.cover_here(_hook_cover(d), health)


def _holds(d: dict) -> dict:
    """{pending key: hold.Hold}: what the guard hook does to each changed server's calls, the ONE
    answer every tab words a changed server from (F1; W1, X1). Read from the hook's copy beside
    the store file `collect()` loaded (`store_path`). Data with no `store_path` is not a store a
    hook reads, so every answer is unknown: never blocked, never passing."""
    from . import history as _history, hold as _hold
    store = d.get("store") or {}
    keys = d.get("pending")
    if keys is None:                                # /next can be drawn from the store alone
        try:
            keys = _history.pending(store)
        except Exception:                           # noqa: BLE001 - no keys, no claim
            keys = []
    if isinstance(d.get("holds"), dict):            # `collect()` read them once, with the store
        return d["holds"]
    return _hold.for_keys(store, keys, path=d.get("store_path"))


def _keep_message(key: str) -> str:
    """What "not yet" leaves behind for one server (its stored key), from a fresh read."""
    from . import history as _history, hold as _hold
    from .status import hold_cover_here
    try:
        path = _history.default_path()
        store = _history.load_checked(path)[0]
        if key not in _history.pending(store):
            return _hold.KEEP_PREFIX
        return _hold.keep_words(_hold.for_keys(store, [key], path=path).get(key),
                                hold_cover_here())
    except Exception:                               # noqa: BLE001 - the page must still answer
        return _hold.KEEP_PREFIX


def _hold_counts(d: dict) -> str:
    """The changed servers in one clause, each state counted apart (hold.count_words)."""
    from . import hold as _hold
    holds = _holds(d)
    return _hold.count_words([holds.get(k) for k in (d.get("pending") or [])], _hold_cover(d))


def call_outcome_words(obs: dict | None) -> str:
    """What the call log says happened to the calls in one `agent_observation`, as a sentence.
    Built from the rows' own recorded outcomes, never from the server's state (X2, X3: "the hook
    lets those calls through" stood over two blocked calls, "Every one passed unchecked" over 16).
    Empty with no calls."""
    obs = obs or {}
    n = int(obs.get("calls") or 0)
    if not n:
        return ""
    parts = [(int(obs.get("blocked") or 0), BLOCKED), (int(obs.get("not_checked") or 0), NOT_CHECKED),
             (int(obs.get("allowed") or 0), ALLOWED),
             (int(obs.get("no_outcome") or 0), "with no outcome recorded")]
    said = [(c, w) for c, w in parts if c]
    if not said:
        return ""
    # WHY the not-checked ones were not, from the causes recorded on those rows (not_checked.py).
    why = not_checked.breakdown(obs.get("not_checked_causes"))
    why = f" {NOT_CHECKED.capitalize()}: {why}." if why else ""
    if len(said) == 1:
        word = said[0][1]
        if word.startswith("with"):
            return f"The log records no outcome for {'it' if n == 1 else 'them'}."
        return (f"It was {word}." if n == 1 else f"Every one was {word}.") + why
    return "Of those: " + ", ".join(f"{c:,} {w}" for c, w in said) + "." + why


def _shlex_quote(name: object) -> str:
    """A server name as one shell word, for a command the person copies."""
    import shlex
    word = shlex.quote(str(name))
    return f"-- {word}" if str(name).startswith("-") else word


def render_next(d: dict[str, Any], token: str = "", action: dict | None = None,
                fresh_action: bool = False, skip: str = "") -> str:
    """The one-decision screen, as it is SHOWN (X6): no path secret in a stored key leaves here.
    Its form keys and `skip` tokens carry the shown form; the POST handler and `next_queue` lead
    them back."""
    return _shown_page(_render_next_stored(d, token=token, action=action,
                                           fresh_action=fresh_action, skip=skip), d)


def _render_next_stored(d: dict[str, Any], token: str = "", action: dict | None = None,
                        fresh_action: bool = False, skip: str = "") -> str:
    """The one-decision screen. Server-rendered from the same `collect()` as the dashboard, so it
    can never disagree with it about what is outstanding. `skip` is the comma-joined list of
    `next_token`s set aside on this page load ("Not now") — it lives in the URL only."""
    skipped = {x for x in (skip or "").split(",") if x}
    items = next_queue(d, skipped)
    # The items "Not now" put off that are STILL in the queue: a stale token in the URL, or one
    # for an item that has since gone, is not something that still needs you (N7).
    _put_off = sum(1 for i in next_queue(d) if next_token(i) in skipped and not i.get("terminal"))
    classified = classified_servers(d)
    fleet = [r for r in classified if not (r[1] or {}).get("_baseline_only")]
    mon = d.get("monitor") or {}
    # ONE answer, the dashboard's and the Monitor tab's (liveness.monitor_word). The dashboard's
    # headline counted stale monitor ROWS as "live" beside this screen's "monitor not running"
    # (walks of 2026-09-05 and 2026-11-27), and this line read "cannot tell" as "not running".
    from .liveness import monitor_word
    mon_word = monitor_word(mon).short
    last_seen = max((it.get("seen_at") or "" for it in items if it["kind"] == "decision"),
                    default="")
    from urllib.parse import quote as _quote
    q_t = f"t={_quote(token)}&" if token else ""
    # THE COUNT IS OF WHAT NEEDS *YOU*. Three screens counted the same fleet three ways and the
    # queue's own number included items nobody could advance (2026-09-08).
    _live_n = sum(1 for it in items if not it.get("terminal"))
    _term_n = len(items) - _live_n
    # Review H2, 2026-11-12: collect() records an unreadable store under errors["baseline"], and
    # this screen never looked — an empty queue read "nothing needs you" over approvals it could
    # not open. With that error the header and the body say so, and no all-clear is printed.
    store_error = str(((d.get("errors") or {}).get("baseline")) or "")
    facts = [("could not read your approvals" if store_error
              else (f"{_live_n} need you" if _live_n else
                    # N7: items put off with "Not now" still need you; only an empty queue
                    # needs nothing.
                    f"{_put_off} put off for now" if _put_off else "nothing needs you")),
             f"{len(fleet)} servers on this machine", mon_word]
    if _term_n:
        # "another" beside a live count, as Today says it (W31): two numbers, two sets.
        facts.append(terminal_words(items, _live_n))
    #: The eyebrow counts the same queue the header does. It said "1 OF 14" over a header reading
    #: "12 need you" — the same screen, two numbers, one fleet. A terminal item, once reached in
    #: the tail, counts within the terminals.
    #: "Not now" moves the position, not the total: it read "1 OF 7", then "1 OF 6" (walk 30 Dec
    #: 2026, P6). The items put off are counted within the same kind (live, or terminal).
    _on_term = bool(items and items[0].get("terminal"))
    _off = sum(1 for i in next_queue(d)
               if next_token(i) in skipped and bool(i.get("terminal")) == _on_term)
    _eyebrow = f"{_off + 1} OF {_off + ((_term_n if _on_term else _live_n) or len(items))}"
    if last_seen:
        facts.append(f"last change {_ago(last_seen)}")
    if skipped:
        facts.append(_Markup(f'{len(skipped)} put off with “Not now” on this page — '
                             f'<a href="/next?{q_t.rstrip("&")}">show</a>'))
    tok = _esc(token)

    def _skip_url(it: dict[str, Any]) -> str:
        toks = sorted(skipped | {next_token(it)})
        return f"/next?{q_t}skip={_quote(','.join(toks))}"

    skip_field = f'<input type="hidden" name="skip" value="{_esc(skip)}">' if skipped else ""

    def _form(act: str, key: str, label: str, primary: bool = True, extra: str = "") -> str:
        return (f'<form method="POST" action="/"><input type="hidden" name="token" value="{tok}">'
                f'<input type="hidden" name="key" value="{_esc(key)}">'
                f'<input type="hidden" name="back" value="next">{skip_field}{extra}'
                f'<button class="btn{" primary" if primary else ""}" name="act" value="{act}">'
                f'{_esc(label)}</button></form>')
    running_label = str((action or {}).get("label") or "") if (action or {}).get("running") else ""
    refresh = '<meta http-equiv="refresh" content="5">' if running_label else ""

    def _started(label: str, what: str) -> str | None:
        """The accent action, while THIS item's own background run is in flight: the button is
        gone and the item says so, instead of offering to start it a second time (walk, 2026-09-05:
        "the item stays until the page is reloaded after it finishes")."""
        if running_label != label:
            return None
        return (f'<span class="btn" aria-disabled="true">{_esc(what)} started '
                f'{_esc(_elapsed((action or {}).get("at")))} ago — running</span>')

    done = ""
    _run_link = str((action or {}).get("login_url") or "") if running_label else ""
    _run_key = running_label[len("login · "):] if running_label.startswith("login · ") else ""
    if running_label and _run_key:
        # A RUNNING SIGN-IN, BY STATE — and always with the way out. No link yet: the panel is
        # asking the server for one (up to 60 s). Link published: the browser has it and
        # mcpgawk waits up to 5 min for the browser to come back; if the page shows an error
        # instead of a consent page, that is the server refusing and the callback will never
        # come — only Cancel ends it (founder, 2026-09-07: robinhood not live, figma "Invalid
        # scope", 3m 35s on the clock, every other button waiting).
        _cancel = _form("login-cancel", _run_key, "Cancel this sign-in", primary=False) if token else ""
        if _run_link:
            _state = (f'<b>{_esc(_run_key)}</b>\'s sign-in page is open in your browser — finish there; '
                      f'mcpgawk waits up to 5 min for the browser to come back. If the page shows an '
                      f'error instead of a consent page, that is {_esc(_run_key)} refusing and this '
                      f'will not finish on its own — cancel it here. '
                      f'<a href="{_esc(_run_link)}" target="_blank" rel="noopener noreferrer">Open the '
                      f'sign-in page</a> ')
        else:
            _state = (f'Asking <b>{_esc(_run_key)}</b> for its sign-in link — up to 60 s. ')
        done = (f'<div class="done">login · {_esc(_run_key)} running — '
                f'{_esc(_elapsed((action or {}).get("at")))} so far. {_state}{_cancel}'
                'Every other button waits meanwhile; this page refreshes every 5 s.</div>')
    elif running_label:
        done = (f'<div class="done">{_esc(running_label)} running — '
                f'{_esc(_elapsed((action or {}).get("at")))} so far. This page refreshes '
                'every 5 s and shows the result when it finishes.</div>')
    elif fresh_action and action and action.get("message"):
        # THE RESULT, WITH ITS ROWS. "Revolut X, in its own words:" rendered here with the words
        # themselves — the per-server rows — left on the dashboard banner only, so the founder
        # read a colon and nothing after it (2026-09-08: the server had said "Authentication is
        # configured and the connection is working" and no page showed it).
        _rows = [r for r in (action.get("rows") or []) if isinstance(r, dict)]
        _rows_html = "".join(
            f'<div class="ev"><div class="lbl"><b>{_esc(r.get("server"))}</b> · '
            f'{_esc(r.get("outcome"))}</div>'
            f'<div class="was">{_esc(r.get("detail"))}</div></div>'
            for r in _rows if r.get("detail"))
        done = f'<div class="done">{_esc(action.get("message"))}{_rows_html}</div>'
    # The dropped click is SAID here too. `_run_action_bg` records "‘login’ is queued — … is
    # still running" as a notice; the dashboard renders it and /next did not, so on /next the
    # press simply did nothing (walk of the founder's panel, 2026-09-07).
    _notice = str((action or {}).get("notice") or "")
    if _notice:
        done += f'<div class="done">{_esc(_notice)}</div>'
    # A HELD SIGN-IN FOLLOWS THE PERSON. Its link and the "I have signed in" step live on its own
    # item — but that item may be set aside or further down the queue while the person is on
    # another; then the only way to finish (or to see there is anything to finish) is here.
    _held = str((action or {}).get("signin_pending") or "") if not running_label else ""
    _held_link = str((action or {}).get("login_url") or "") if _held else ""
    _held_in_view = bool(items) and items[0]["kind"] == "signin" and items[0]["key"] == _held
    if _held and _held_link and not _held_in_view:
        done += (f'<div class="done"><b>{_esc(_held)}</b> is waiting for you to sign in — '
                 f'<a href="{_esc(_held_link)}" target="_blank" rel="noopener noreferrer">open the '
                 f'sign-in page</a>, then '
                 + _form("login-done", _held, f"I have signed in — measure {_held} now", primary=False)
                 + _form("login-cancel", _held, "Cancel this sign-in", primary=False)
                 + ' Starting another sign-in stops this one.</div>')
    body = ""
    if store_error:
        body = ('<p class="eyebrow">COULD NOT READ YOUR APPROVALS</p>'
                '<h1>This screen cannot tell what needs you.</h1>'
                f'<p class="sub">The baseline store could not be read ({_esc(store_error)}). Nothing '
                'here is a clean bill: a change since your approval would not show. Run '
                '<code>mcpgawk status</code> for the error, and restore the file from the '
                '<code>.corrupt-*</code> or backup copy beside it.</p>')
    elif not items:
        # No reassurance the record cannot back: "every call is checked" was false here whenever
        # an agent has no hook, and doubly so when the queue was merely set aside.
        _plain = [f for f in facts[1:] if not isinstance(f, _Markup)]
        _aside = (f' <a href="/next?{q_t.rstrip("&")}">Show them</a>.'
                  if skipped else ' A change, a sign-in or a finding will appear here as one decision.')
        # N7: "Nothing needs you." over 16 items put off with "Not now" was false: they still do.
        _end = ('Nothing needs you.' if not _put_off else
                f'{count_noun(_put_off, "item")} put off with “Not now” still '
                f'need{"s" if _put_off == 1 else ""} you.')
        body = ('<p class="eyebrow">' + ('ALL QUIET' if not _put_off else 'PUT OFF FOR NOW') + '</p>'
                f'<h1>{_esc(_end)}</h1>'
                f'<p class="sub">{_esc(" · ".join(_plain))}'
                f'{" · " + _esc(last_verify_words(d)) if d.get("verify_at") or d.get("last_verify_run") else ""}.'
                f'{_aside}</p>')
    else:
        it = items[0]
        nxt = items[1] if len(items) > 1 else None
        n_dec = sum(1 for x in items if x["kind"] == "decision")
        if it["kind"] == "decision":
            # NEVER SAY "you approved it" WHEN NOBODY DID — and never say "nobody has" when
            # someone did. This ladder used to key on the presence of approved_at and fell to
            # "nobody has approved this server yet" for a record that simply predated the
            # field, while the scan read the same record as "since you approved it" (notion,
            # brandfetch, 2026-10-09). One sentence now, `history.changed_head`, from the one
            # origin rule; the date is the approval's when there is one, else the baseline's.
            from .history import changed_head as _changed_head
            _stamp = it["approved_at"] or it.get("baseline_at") or ""
            when = _local_stamp(_stamp)[:10] if _stamp else ""
            head = _esc(f'{it["name"]} '
                        f'{_changed_head(it.get("origin"), ("on " + when) if when else None)}.')
            n = it["changes"]
            # NAME THE KIND THAT CHANGED. "the tools it declares" was hardcoded, so a resource or
            # prompt change was reported as a tool change (dadan again: the one change was
            # `resource.dadan-video-card` and the line read "1 change to the tools it declares").
            noun = _kinds_phrase(it["report"])
            # WHAT THE HOOK IS DOING TO THIS SERVER'S CALLS: the one answer every page reads
            # (hold.py, F1), in the founder's words. This card had `decide`'s own rule, which said
            # "cannot call it until you decide" of a server whose 11 logged calls were all allowed
            # and "calls still pass" of one whose calls were blocked (X1, 2026-11-27). With no
            # guard hook installed it says nothing is blocked (0.1.90 walk, 2026-11-16).
            from . import hold as _hold
            _result, _cover = _holds(d).get(it["key"]), _hold_cover(d)
            _state = _hold.state_here(_result, _cover)
            _why = _hold.why_words(_result, _cover)
            stance = (_esc(_hold.words_here(_result, _cover)) + '.'
                      + (f' ({_esc(_sentence_case(_why))}.)' if _why else '')
                      + (' Run <code>mcpgawk</code> to add the hook.' if _state == _hold.NO_HOOK
                         else f' {_esc(_hold.STANDING_LINE)}'))
            keep_words = _state == _hold.HELD and _cover == _hold.COVER_ALL
            # THE UNIT IS SAID: what is counted is a tool (or resource, or prompt), once,
            # whichever of "changed", "added" and "removed" it falls under below (X11).
            sub = (f'{n} of the {noun} it declares changed, {"were" if n != 1 else "was"} added '
                   f'or {"were" if n != 1 else "was"} removed. {stance}'
                   + (f' Approved by {_esc(it["approved_by"])}.'
                      if it["approved_by"] and it.get("origin") != "unattended" else '')
                   + _first_seen_words(it.get("first_seen_at") or "")
                   + (f' Last seen {_esc(_local_stamp(it["seen_at"]))}.'
                      if it["seen_at"] and it["seen_at"] != (it.get("first_seen_at") or "")
                      .removeprefix("by:") else ''))
            evidence = ('<h2>What changed</h2>' + _next_tally(it["report"])
                        + _next_diff(it["report"], _cover))
            acts = (f'<form method="POST" action="/"><input type="hidden" name="token" value="{tok}">'
                    f'<input type="hidden" name="key" value="{_esc(it["key"])}">'
                    f'<input type="hidden" name="back" value="next">{skip_field}'
                    f'<button class="btn" name="act" value="keep">{"Keep blocked" if keep_words else "Not yet"}</button></form>'
                    f'<form method="POST" action="/"><input type="hidden" name="token" value="{tok}">'
                    f'<input type="hidden" name="key" value="{_esc(it["key"])}">'
                    f'<input type="hidden" name="back" value="next">{skip_field}'
                    f'{_review_pin_field(d.get("store") or {}, it["key"])}'
                    f'<button class="btn primary" name="act" value="approve">Approve the new surface</button></form>')
            note = ('Approve records this surface as the new baseline; the diff stays in the record. '
                    + ('Keep blocked leaves every call to it blocked until a person comes back to '
                       'this screen.' if keep_words else
                       'Not yet leaves it waiting here, as it is now.'))
            _brow = {_hold.HELD: "HELD", _hold.PARTLY: "CHANGED",
                     _hold.PASSING: "CHANGED, STILL PASSING", _hold.NO_HOOK: "CHANGED, NO GUARD HOOK"
                     }.get(_state, "WAITING FOR YOUR SIGN-OFF")
            eyebrow = (f'{_eyebrow} · TRUST DECISION · {_brow}'
                       + (f' · {n_dec} DECISIONS IN THE QUEUE' if n_dec > 1 else ''))
        elif it["kind"] == "signin":
            head = f'{_esc(it["name"])} cannot be measured until you sign in.'
            who = ", ".join(it.get("clients") or [])
            sub = ('Until then its tools stay unmeasured.'
                   + (f' Reachable from {_esc(who)}.' if who else ''))
            evidence = ('<h2>Why you</h2><div class="ev"><div class="lbl">Its sign-in is a browser '
                        'session only you can open.</div><div class="was">mcpgawk records what the '
                        'server shows to a signed-in session and never keeps the session itself.</div></div>')
            _sst = it.get("signin") or {}
            if _sst.get("state") == "set_aside":
                head = f'{_esc(it["name"])} is set aside — you said it is not available to you.'
                sub = ('It stays here and its row still says so; it just no longer counts as '
                       'something that needs you.'
                       + (f' Reachable from {_esc(who)}.' if who else ''))
                evidence = ('<h2>Why it is quiet</h2><div class="ev"><div class="lbl">You recorded '
                            'that this server is not available to you.</div><div class="was">'
                            'Recorded here, in your own store — never inferred from a failure'
                            + (f', on {_esc(str(_sst.get("since"))[:10])}' if _sst.get("since") else '')
                            + '.</div></div>')
            # WHAT WE *DO* SEE. For a server mcpgawk can never enter, the agent hook is the only
            # evidence there is — and it is real evidence: 24 calls to 4 tools on the founder's
            # own plugin_figma_figma. Saying "unmeasured" and stopping made a watched server read
            # as a blind spot (2026-09-08). The claim always carries its own limit.
            _obs_line = signin_observed_line(
                _sst, approved=_has_approval(d, it.get("key") or it.get("name")))
            _vl = it.get("vendor_limit") or None
            if _vl:
                # NOT the person's to finish: say who it waits on, what the browser will show, and
                # offer the attempt only as the secondary action — with the way out on the banner.
                head = f'{_esc(it["name"])} cannot be measured — {_esc(_vl["vendor"])} does not let mcpgawk sign in yet.'
                sub = ('Its tools stay unmeasured until ' + _esc(_vl["vendor"]) + ' lists mcpgawk as a client. '
                       'Nothing on this machine changes that.' + (f' Reachable from {_esc(who)}.' if who else ''))
                evidence = (f'<h2>Why not you</h2><div class="ev"><div class="lbl">{_code_ticks(_vl["reason"])}</div>'
                            f'<div class="was"><b>If you try:</b> {_esc(_vl["symptom"])}.</div>'
                            f'<div class="was"><a href="{_esc(_vl["url"])}" target="_blank" rel="noopener noreferrer">'
                            f'{_esc(_vl["vendor"])}\'s own words</a> · known since {_esc(_vl["since"])}</div></div>')
                if _obs_line:
                    sub = (f'{_esc(_vl["vendor"])} has to list mcpgawk before it can be measured '
                           f'from here. It is not unwatched meanwhile.')
            if _obs_line:
                evidence += (f'<h2>What is seen anyway</h2><div class="ev">'
                             f'<div class="lbl">{_esc(_obs_line)}</div></div>')
            # THE WHOLE FLOW ON THIS ITEM (kind-2 slice, 2026-09-07). It used to hand off to the
            # dashboard's Today card (tab n9), whose sign-in cards are in fleet order — so every
            # "Sign in now" landed the person on robinhood's card whichever server they had
            # pressed it for ("when i click on sign in .. it always shows robinhood", founder).
            # The same _ACTION fields the Today card reads: login_url, signin_pending, message.
            _mine = str((action or {}).get("label") or "") == f"login · {it['key']}"
            _link = str((action or {}).get("login_url") or "") if _mine else ""
            _pending_here = _mine and str((action or {}).get("signin_pending") or "") == it["key"]
            started = _started(f"login · {it['key']}", "Sign-in")
            # THE GUIDED KEYPAIR SIGN-IN (Revolut X: the server's own generate_keypair tool ran;
            # the person registers the public key with the vendor and pastes the API key back).
            # Its steps and the paste form rendered only on the dashboard banner — on /next the
            # result read "keypair ready — finish the steps below" with nothing below (founder,
            # 2026-09-07). Same _ACTION fields (setup_text, setup_key), same handler (login-configure).
            _setup = (str((action or {}).get("setup_text") or "")
                      if str((action or {}).get("setup_key") or "") == it["key"] and not running_label else "")
            if started:
                acts = (started + _form("login-cancel", it["key"], "Cancel this sign-in", primary=False)
                        + f'<a class="btn" href="{_skip_url(it)}">Not now</a>')
                note = ('Its state and the way out are on the banner above. This page refreshes '
                        'every 5 s.')
            elif _setup:
                evidence += ('<h2>Finish the sign-in</h2><div class="ev">'
                             + _setup_flow_html(_setup) + '</div>')
                acts = ((f'<form method="POST" action="/"><input type="hidden" name="token" value="{tok}">'
                         f'<input type="hidden" name="key" value="{_esc(it["key"])}">'
                         f'<input type="hidden" name="back" value="next">{skip_field}'
                         f'<input type="password" name="value" placeholder="paste the API key" '
                         f'style="min-width:260px" autocomplete="off" required> '
                         f'<button class="btn primary" name="act" value="login-configure">Configure &amp; verify'
                         f'</button></form>' if token else '<span class="mono">open the tokened URL from your terminal to finish</span>')
                        + f'<a class="btn" href="{_skip_url(it)}">Not now</a>')
                note = ('The key you paste goes to the server\'s own configure tool and nowhere else — '
                        'not into this page, not into any log. The server\'s status tool then gives the verdict.')
            elif _link:
                acts = (f'<a class="btn primary" href="{_esc(_link)}" target="_blank" '
                        f'rel="noopener noreferrer">Open the sign-in page</a>'
                        + (_form("login-done", it["key"], f'I have signed in — measure {it["name"]} now',
                                 primary=False) if _pending_here else "")
                        + (_form("login-cancel", it["key"], "Cancel this sign-in", primary=False)
                           if _pending_here else "")
                        + f'<a class="btn" href="{_skip_url(it)}">Not now</a>')
                evidence += ('<h2>Your sign-in link</h2><div class="ev"><div class="lbl" '
                             f'style="word-break:break-all">{_esc(_link)}</div>'
                             '<div class="was">Opens in a new tab. mcpgawk never sees the session; it '
                             'measures through it once you say the browser said yes.</div></div>')
                note = ('Press "I have signed in" when the browser says so — the server is asked '
                        'once for what it shows to a signed-in session, and this item leaves the queue.'
                        if _pending_here else
                        'Once the browser says yes, the next scan measures what it shows to a '
                        'signed-in session.')
            elif _vl:
                acts = (f'<a class="btn primary" href="{_skip_url(it)}">Not now</a>'
                        + _form("login", it["key"], "Try the sign-in anyway", primary=False))
                note = (f'Trying opens {_vl["vendor"]}\'s page as it would for any client; expect the '
                        f'refusal above, then Cancel here. The item stays until {_vl["vendor"]} lists mcpgawk.')
            elif _sst.get("state") == "set_aside":
                acts = (_form("signin-restore", it["key"], "Put it back in the queue")
                        + f'<a class="btn" href="{_skip_url(it)}">Not now</a>')
                note = ('Nothing is hidden by this: the item is still here and the fleet row still '
                        'says "Set aside". Put it back the moment it becomes available to you.')
            else:
                acts = (_form("login", it["key"], "Sign in now")
                        + _form("signin-set-aside", it["key"], "Not available to me", primary=False)
                        + f'<a class="btn" href="{_skip_url(it)}">Not now</a>')
                note = ('Sign in asks the server for its link and opens it here; you come back to '
                        'this item to say the browser said yes. "Not available to me" records that '
                        'this one is not yours to reach — reversible, and it stays listed.')
            eyebrow = (f'{_eyebrow} · SIGN-IN · BLOCKED BY {_esc(_vl["vendor"].upper())}, NOT BY YOU'
                       if _vl else
                       f'{_eyebrow} · SIGN-IN · SET ASIDE BY YOU'
                       if _sst.get("state") == "set_aside" else
                       f'{_eyebrow} · SIGN-IN · ONLY YOU CAN')
        elif it["kind"] == "finding":
            is_cfg = it["class"] == "config"
            what = it["tool"] if it["tool"] and it["tool"] != "—" else ""
            if is_cfg:
                _ev = it["evidence"] or "a config finding"
                # a clipped sentence already ends in an ellipsis — no second full stop after it
                head = f'{_esc(it["name"])}: {_esc(_ev)}' if _ev.endswith("…") else f'{_esc(it["name"])}: {_esc(_ev.rstrip("."))}.'
            elif it["loopback"]:
                head = f'{_esc(it["name"])}\'s {_esc(what)} reached a service on this machine.'
            elif it["class"] == "undeclared-egress":
                head = f'{_esc(it["name"])}\'s {_esc(what)} contacted {_esc(it["evidence"]) or "an undeclared host"}.'
            else:
                head = f'{_esc(it["name"])}\'s {_esc(what or "surface")}: {_esc(it["class"] or it["code"])}.'
            sub = ('Reproduced by verify, not declared by the server. Findings do not block your '
                   'agents; they are evidence in hand. Review it, then mute it if you judge it '
                   'wrong — a muted finding stays listed as "muted by you", never dropped.'
                   if not is_cfg else
                   # the sentence was written when hand-editing was the only way out; with the
                   # button under it, "fix it in the file below" contradicts the screen
                   # (founder, 2026-09-08, reading the gitnexus card with Pin it on it)
                   ('Read from the config file, nothing was launched. mcpgawk can make this edit '
                    'for you — the button below writes it and keeps a backup. Nothing blocks your '
                    'agents meanwhile.'
                    if _pin_offer(it, (d.get("entries") or {}).get(it["key"]) or {}) else
                    'Read from the config file, nothing was launched. Fix it in the file named '
                    'below, then check again and it clears. Nothing blocks your agents '
                    'meanwhile.'))
            ev_rows = [f'<div class="ev"><div class="lbl">{_esc(it["class"] or it["code"])} · '
                       f'{_esc(it["severity"])}</div>'
                       + (f'<div class="was"><b>saw</b> {_code_ticks(it["evidence"])}</div>' if it["evidence"] and not is_cfg else "")
                       + (f'<div class="was"><b>repro</b> {_esc(it["repro"])} attempts</div>' if it["repro"] and it["repro"] != "—" else "")
                       + (f'<div class="was"><b>when</b> {_esc(run_time_words(d, [*record_names(d, it["name"], it.get("store_key")), str(it.get("store_key") or "")], it["verified_at"]))}</div>' if it["verified_at"] else "")
                       + '</div>']
            evidence = '<h2>What verify saw</h2>' + "".join(ev_rows)
            if is_cfg:
                # A CONFIG FINDING HAS A REAL ACTION: edit the file. Name the file (per client
                # that reaches this server), quote the whole finding un-clipped, and offer the
                # check — a page load re-reads the config, so "I fixed it" is a reload, not a
                # scan. The item used to end in "Fix it in the config" and one "Not now"
                # (founder: "no action possible", 2026-09-07).
                _ent = (d.get("entries") or {}).get(it["key"]) or {}
                _cl = [str(c) for c in (_ent.get("_clients") or [])]
                _by_client = _config_files_naming(it["key"], _cl, d.get("sources") or [])
                where = "".join(f'<div class="was"><b>{_esc(c)}</b> · ~/{_esc(" · ~/".join(ps))}</div>'
                                for c, ps in _by_client.items()) or (
                    f'<div class="was">in the config of {_esc(", ".join(_cl))}</div>' if _cl else "")
                _fix = _config_remedy(it["code"], _ent)
                # the headline is the first clause; the card carries the whole finding once
                _full = it.get("evidence_full") or it["evidence"]
                _first = _full.split(" — ")[0].rstrip(".")
                # Code is code (W17): a backticked command renders in <code>, never with its ticks.
                head = f'{_esc(it["name"])}: {_code_ticks(_first)}.'
                evidence = ('<h2>What the config says</h2><div class="ev"><div class="lbl">'
                            f'{_code_ticks(_full)}</div></div>'
                            + (f'<h2>What to change</h2><div class="ev"><div class="lbl">{_code_ticks(_fix)}</div>'
                               + where + '</div>' if _fix else
                               (f'<h2>Where to fix it</h2><div class="ev">{where}</div>' if where else "")))
                # The panel makes the edit where it can. Only for an unpinned npm package with
                # a version this machine has actually resolved: everything else still asks the
                # person, because we would be guessing (founder, 2026-09-08 — "not providing a
                # clear expected outcome from a end user point of view": 5 of 14 items were prose).
                _pin = _pin_offer(it, _ent)
                _recheck = (f'<a class="btn" href="/next?{q_t}skip={_quote(",".join(sorted(skipped)))}">'
                            f'I fixed it — check again</a>' if skipped else
                            f'<a class="btn" href="/next?{q_t.rstrip("&")}">I fixed it — check again</a>')
                if _pin:
                    acts = (_started(f"pin · {it['key']}", "Pin")
                            or _form("pin", it["key"], f"Pin it to {_pin}")
                            ) + _recheck + f'<a class="btn" href="{_skip_url(it)}">Not now</a>'
                else:
                    acts = (_recheck.replace('class="btn"', 'class="btn primary"', 1)
                            + f'<a class="btn" href="{_skip_url(it)}">Not now</a>')
            elif not it.get("store_key"):
                acts = f'<a class="btn" href="{_skip_url(it)}">Not now</a>'
            else:
                acts = (_form("mute", it["store_key"], "Mute — I reviewed this",
                              extra=f'<input type="hidden" name="finding_id" value="{_esc(it["finding_id"])}">')
                        + f'<a class="btn" href="{_skip_url(it)}">Leave open</a>')
            # The note explains THIS item's buttons — a config item has no Mute (founder's read
            # of the kite item, 2026-09-07: a Mute sentence under "I fixed it" and "Not now").
            note = ((f'"Pin it" edits the file{"s" if len(_by_client) > 1 else ""} listed above '
                     f'and keeps a backup beside {"each" if len(_by_client) > 1 else "it"} — '
                     f'the change takes effect when you restart '
                     f'the client. "I fixed it" re-reads the file if you would rather edit it '
                     f'yourself. Not now sets it aside for this page only.'
                     if is_cfg and _pin_offer(it, _ent) else
                     '"I fixed it" re-reads the config file; the item leaves once the change is in '
                     'place. Not now sets it aside for this page only.') if is_cfg else
                    ('Mute records your judgement on this finding id in the trust store; the '
                     'finding keeps rendering as "muted by you" and counts in mcpgawk status.'))
            eyebrow = f'{_eyebrow} · FINDING TO REVIEW · {_esc(it["severity"].upper() or "?")}'
        elif it["kind"] == "appeared":
            head = f'{_esc(it["name"])} appeared since your fleet approval.'
            sub = (f'It is in an agent config that was approved on {_esc(it["since"])} without it '
                   '— named, not trusted. Nothing you approved checks its calls.')
            _wh = "".join(f'<div class="was">{_esc(w)}</div>' for w in it.get("where") or [])
            evidence = ('<h2>Where it points</h2><div class="ev"><div class="lbl">'
                        + (f'in the config of {_esc(", ".join(it["clients"]))}' if it.get("clients")
                           else 'in no agent config now — only its kept sighting remains')
                        + f'</div>{_wh}</div>')
            if it.get("held") and it.get("store_key"):
                # A sighting is held: approving adopts exactly that surface and admits the entry
                # to the fleet, which is what ends the appeared state.
                acts = (_form("approve", it["store_key"], "Approve after review")
                        + f'<a class="btn" href="{_skip_url(it)}">Not now</a>')
                note = ('Review where it points first. Approve records its kept sighting as the '
                        'baseline and adds it to your approved fleet; until then it stays named.')
            else:
                # Nothing measured yet: a scan KEEPS a sighting without trusting it, and approve
                # comes after that — the same two steps the CLI prints.
                started = _started(f"scan · {it['key']}", "Scan")
                acts = (started or _form("scan", it["key"], "Scan it — kept, not trusted",
                                         extra='<input type="hidden" name="launch" value="1">')
                        ) + f'<a class="btn" href="{_skip_url(it)}">Not now</a>'
                note = ('A scan records what it declares and keeps that sighting without making it '
                        'a baseline. Then review it and approve it here, or: mcpgawk approve '
                        f'{_esc(it["name"])}')
            eyebrow = f'{_eyebrow} · TRUST DECISION · APPEARED'
        elif it["kind"] == "unmeasured":
            head = f'{_esc(it["name"])} has never been measured.'
            who = ", ".join(it.get("clients") or [])
            # NO CLAIM ABOUT A CALL FROM THE STATE (X4, 2026-11-27): "every call to it passes
            # without a check" stood beside "a server with no signed approval is blocked". What
            # the log recorded for this server's calls is said, when there are any.
            _seen = call_outcome_words(agent_observation(it["name"], d.get("fleet_calls")))
            _n_seen = len([c for c in (d.get("fleet_calls") or [])
                           if isinstance(c, dict) and str(c.get("server") or "") == it["name"]])
            sub = ('No baseline exists, so a change would go unnoticed.'
                   + (f' {_n_seen:,} call{"" if _n_seen == 1 else "s"} to it '
                      f'{"is" if _n_seen == 1 else "are"} in the log. {_seen}' if _seen else '')
                   + (f' Reachable from {_esc(who)}.' if who else ''))
            evidence = ('<h2>What a scan does</h2><div class="ev"><div class="lbl">'
                        + ('Launches it once on this machine' if it["transport"] == "local" else 'Connects to it')
                        # A FIRST SCAN APPROVES NOTHING (walk 30 Dec 2026, P1): history records it as
                        # a first sighting, and the guard blocks that until a person approves it.
                        + ', and records the tools it declares as its first baseline.'
                        '</div><div class="was">Later scans report what changed since then. '
                        'A scan does not approve the server. To approve it afterwards, run '
                        f'<code>mcpgawk approve {_esc(_shlex_quote(it["name"]))}</code> in your own '
                        'terminal.</div></div>')
            started = _started(f"scan · {it['key']}", "Scan")
            acts = (started or _form("scan", it["key"], "Scan it",
                                     extra='<input type="hidden" name="launch" value="1">')
                    ) + f'<a class="btn" href="{_skip_url(it)}">Not now</a>'
            note = ('A local server runs its own code when scanned — the same as your agent '
                    'running it. Scan runs in the background; this screen refreshes while it runs '
                    'and the item leaves the queue once the baseline is recorded.')
            eyebrow = f'{_eyebrow} · NEVER MEASURED · {_esc(it["transport"].upper())}'
        elif it["kind"] == "unverified":
            # "could not be verified" is true of an error; a run that finished 78 of 80 checks
            # DID verify most of the server (browserstack, 2026-09-05) — say what happened.
            if it["status"] == "error":
                head = f'{_esc(it["name"])} could not be verified.'
            else:
                head = f'The last verify did not finish for the server configured as {_esc(it["name"])}.'
            sub = ('What did not complete is not a verdict either way — an unfinished check is '
                   'not a clean one. The engine\'s own words:')
            evidence = ('<h2>Why not</h2>' + "".join(
                f'<div class="ev"><div class="lbl">{_esc(r)}</div>'
                + (f'<div class="was">{_esc(_remedy(r, (d.get("entries") or {}).get(it["name"]) or {}))}</div>'
                   if _remedy(r, (d.get("entries") or {}).get(it["name"]) or {}) else '') + '</div>'
                for r in (it["reasons"] or [it["status"] or "no reason recorded"])))
            started = _started(f"verify · {it['key']}", "Verify")
            acts = (started or _form("verify", it["key"], "Re-run verify")) + f'<a class="btn" href="{_skip_url(it)}">Not now</a>'
            note = 'Verify runs this one server in the sandbox, in the background, and archives its evidence.'
            eyebrow = f'{_eyebrow} · COULD NOT VERIFY' + (f' · LAST TRY {_esc(run_time_words(d, [*record_names(d, it["name"], _key_for_name(d, it["name"])), str(_key_for_name(d, it["name"]) or "")], it["at"]))}' if it["at"] else '')
        elif it["kind"] == "unwatched":
            n_ap = it["approved"]
            words = it.get("words") or "at a baseline"
            # None at a baseline (every record is waiting on a decision): no "0 servers at an
            # approved baseline", which reads as a count of approvals.
            head = (f'Nothing is re-checking your {n_ap} server{"s" if n_ap != 1 else ""} {words}.'
                    if n_ap else 'Nothing is re-checking your servers between scans.')
            sub = ('Monitoring is off. A server that changes after its baseline was recorded will '
                   'not raise an alert until someone scans — the rug-pull case waits for a human '
                   'to look.')
            evidence = ('<h2>State</h2><div class="ev"><div class="lbl">'
                        f'{_esc(monitor_word(mon).short)}</div>'
                        + (f'<div class="was"><b>last check</b> {_esc(_local_stamp(it["last_check"]))}</div>' if it["last_check"] else '<div class="was">no sweep recorded</div>')
                        + (f'<div class="was"><b>open alerts</b> {it["alerts"]}</div>' if it["alerts"] else '')
                        + (f'<div class="was"><b>changed since their baseline and waiting on you</b> '
                           f'{it["waiting"]}</div>' if it.get("waiting") else '')
                        + '</div>')
            acts = (_form("monitor-start", "", "Start monitoring (remote servers)")
                    + _form("monitor-start-local", "", "Start incl. local servers", primary=False)
                    + f'<a class="btn" href="{_skip_url(it)}">Not now</a>')
            note = ('Local servers are not polled by default — polling one spawns it every interval '
                    'with the credentials in its config. "incl. local" is that consent.')
            eyebrow = f'{_eyebrow} · UNWATCHED'
        elif it["kind"] == "observed":
            # The one gap no other surface could show. Deliberately NOT offered a Scan button:
            # nothing on this machine declares how to launch it, so a Scan button would be a
            # dead one — the defect this week was spent removing (2026-09-08).
            head = f'{_esc(it["name"])} is called by your agents and has never been measured.'
            sub = (f'{it["calls"]:,} call{"" if it["calls"] == 1 else "s"} seen, the most recent '
                   f'{_esc(_local_stamp(it["last"]))}. '
                   f'{_esc(call_outcome_words(it.get("outcomes") or {"calls": it["calls"]}))}')
            evidence = ('<h2>What the hook saw</h2><div class="ev"><div class="lbl">'
                        + f'{len(it["tools"])} tool{"" if len(it["tools"]) == 1 else "s"} called: '
                        + f'{_esc(", ".join(it["tools"][:12]))}'
                        + ("…" if len(it["tools"]) > 12 else "")
                        + f'</div><div class="was">from {_esc(", ".join(it["clients"]))}</div></div>'
                        '<h2>Why mcpgawk cannot measure it</h2><div class="ev"><div class="lbl">'
                        + ('It is account-hosted: it runs in your Anthropic account, so there is '
                           'no local endpoint to scan and no surface to record as its baseline.'
                           if it.get("account_hosted") else
                           'No config file on this machine declares this server, so there is no '
                           'command to launch and no surface to record as its baseline.')
                        + '</div><div class="was">'
                        + ('' if it.get("account_hosted") else
                           'It reaches your agent another way — a built-in bridge or an extension. ')
                        + 'The hook still SEES its calls, which is how it is listed here at '
                        'all.</div></div>')
            acts = f'<a class="btn" href="{_skip_url(it)}">Not now</a>'
            note = ('There is no button here on purpose: nothing on this machine can launch this '
                    'server, so mcpgawk will not offer an action it cannot complete. The item is '
                    'the honest answer — these calls are not covered.')
            eyebrow = f'{_eyebrow} · CALLED, NEVER MEASURED'
        else:  # unhooked
            n_s = it["servers"]
            head = f'{_esc(it["name"])} reaches {n_s} server{"s" if n_s != 1 else ""} with no check.'
            sub = _esc(it["detail"]) + ('' if it["detail"].endswith('.') else '.')
            if it["state"] == "off":
                evidence = ('<h2>What Protect does</h2><div class="ev"><div class="lbl">Installs the '
                            'pre-execution hook for this agent — other vendors\' hooks kept, the '
                            'previous config backed up, one atomic write.</div></div>')
                acts = _form("protect", it["key"], "Protect this agent") + f'<a class="btn" href="{_skip_url(it)}">Not now</a>'
                note = 'The same install the CLI does; every later call from this agent is checked against your baseline.'
            else:
                evidence = ('<h2>What can cover it</h2><div class="ev"><div class="lbl">This agent has '
                            'no hook point, so only a gateway in front of its servers can check its '
                            'calls.</div></div>')
                acts = (f'<a class="btn primary" href="/?{q_t}tab=n7">See the gateway</a>'
                        f'<a class="btn" href="{_skip_url(it)}">Not now</a>')
                note = 'Scan and discovery still cover its servers; the calls themselves are unchecked.'
            eyebrow = f'{_eyebrow} · UNHOOKED AGENT'
        _kind_words = {"decision": "changed since its baseline", "signin": "needs your sign-in",
                       "finding": "has a finding to review", "unmeasured": "has never been measured",
                       "unverified": "could not be verified", "unwatched": "monitoring is off",
                       "unhooked": "has no check",
                       "appeared": "appeared since your fleet approval",
                       "observed": "is called but never measured"}
        # THE TEASER USES THE SAME WORDS AS THE ITEM IT POINTS AT. "Next: plugin_figma_figma
        # needs your sign-in ›" sat under an item explaining that Figma will not let mcpgawk sign
        # in at all — the last screen where a sign-in state still described itself twice.
        _nxt_word = _kind_words.get(nxt["kind"], "") if nxt else ""
        if nxt and nxt["kind"] == "signin":
            _nxt_word = {"blocked_vendor": "cannot be signed into from here",
                         "set_aside": "is set aside by you",
                         "signed_in": "is signed in"}.get(
                             str((nxt.get("signin") or {}).get("state") or ""), _nxt_word)
        # "Next: monitor monitoring is off" (N7): the monitor item's name is its subject already.
        _nxt_name = "" if nxt and nxt["kind"] == "unwatched" else (nxt or {}).get("name", "")
        nxt_html = (f'<a class="mono" href="{_skip_url(it)}">Next: '
                    f'{_esc(_nxt_name) + " " if _nxt_name else ""}{_nxt_word} ›</a>'
                    if nxt else '<span class="mono">Last one in the queue</span>')
        if not token:
            acts = ('<span class="ro">Read-only view — the buttons live only on the tokened link '
                    '<code>mcpgawk panel</code> printed in your terminal.</span>')
        body = (f'<p class="eyebrow">{eyebrow}</p><h1>{head}</h1><p class="sub">{sub}</p>'
                f'<div class="card">{evidence}</div>'
                f'<div class="actions">{acts}<span class="spacer"></span>{nxt_html}</div>'
                f'<p class="note">{_esc(note)}</p>')
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>mcpgawk — next</title>
<meta name="viewport" content="width=device-width,initial-scale=1">{refresh}<style>{_NEXT_CSS}</style></head><body>
<div class="sheet">
  <div class="head"><div class="brand"><img src="/brand.svg" alt="Nativerse">mcpgawk <span class="mono">local · this machine only</span></div>
    <span class="mono">{" · ".join(f if isinstance(f, _Markup) else _esc(f) for f in facts)}</span></div>
  {done}{body}
  {_hook_watch_notes(d, "regime hw")}<p class="regime">{_esc(regime_sentence(regime_facts(d)))}</p>
  <div class="foot"><span>Look up · <a href="/?{q_t}tab=n0">servers</a> · <a href="/?{q_t}tab=n4">calls</a> · <a href="/?{q_t}tab=n2">runs</a> · <a href="/export/calls.csv">exports</a></span>
    <a href="/?{q_t}tab=n9">the full panel</a><span class="mono">mcpgawk decide — the trust decisions, on their own page</span></div>
</div></body></html>"""


def _review_pin_field(store: dict[str, Any] | None, key: str) -> str:
    """The hidden field every approve form carries: the pin of the sighting an approval would adopt,
    as it stood when the page was drawn (review G10/H3/H5, 2026-11-12). See _approve_from_panel."""
    from . import history
    try:
        stored = (history.resolve_all(store or {}, key) or [key])[0]
        # The REVIEW pin: the tool-surface pin plus any advertised extensions (advisor, 2026-11-13).
        pin = history.review_pin(history.last(store or {}, stored) or {})
    except Exception:                              # noqa: BLE001 — no pin means the POST refuses
        pin = ""
    return f'<input type="hidden" name="pin" value="{_esc(pin)}">'


def _approve_from_panel(key: str, expect_pin: str | None = None) -> tuple[str, str]:
    """(message, level) for the panel's approve action.

    The Servers row posts a local server's CONFIG name (`s0`), because its other buttons need it;
    `history.approve` knows only store keys (`mcp:s0`), returned None, and the panel said "nothing
    to approve for s0" in green — every stdio row's approve did nothing (review H4, 2026-11-12).
    The name is resolved exactly as `mcpgawk approve <name>` resolves it, and anything that does
    not approve is a failure on screen, never an all-clear."""
    from . import history
    try:
        store, err = history.load_checked(history.default_path())
        if err:
            return f"approve refused — the baseline store could not be read ({err})", "bad"
        candidates = history.resolve_all(store, key)
        if len(candidates) != 1:
            why = ("matches no server in the store" if not candidates
                   else f"matches {len(candidates)} servers ({', '.join(candidates[:4])})")
            return f"not approved: {key} {why}. Run `mcpgawk approve --list` to see the keys.", "bad"
        stored = candidates[0]
        # BOUND TO WHAT WAS SHOWN (review G10/H3/H5): the form carries the pin of the sighting on
        # screen and approve() refuses inside its lock if a newer one landed since. No pin = a page
        # drawn before this rule, or no page at all: refused. source="panel" makes the record say
        # it came from the panel, not from a person at a terminal.
        if not expect_pin:
            return (f"not approved: this page is out of date for {key}. Reload it and approve "
                    f"again.", "bad")
        result = history.approve(stored, expect_pin=expect_pin, source="panel")
        if result:
            return f"approved {key}" + (f" ({stored})" if stored != key else ""), "ok"
        if history.last(history.load_checked(history.default_path())[0], stored) is not None:
            return (f"not approved: {key} changed again after this page was drawn. Nothing was "
                    f"trusted; review the new change.", "bad")
        return f"nothing was approved for {key} ({stored}): it has no sighting to adopt", "warn"
    except Exception as exc:                       # noqa: BLE001
        return f"approve failed: {exc}", "bad"


#: The panel actions that move trust or rewrite config. Each needs the approval code printed in
#: the terminal that started the panel, on top of the page token (see serve()).
_TRUST_ACTS = ("approve", "mute", "pin", "protect")
_CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"     # no 0/O, 1/I/L: it is read off a screen
_CODE_MAX_FAILS = 10
_UNLOCK_SECONDS = 15 * 60


def _new_approval_code() -> str:
    import secrets as _s
    raw = "".join(_s.choice(_CODE_ALPHABET) for _ in range(8))
    return f"{raw[:4]}-{raw[4:]}"


def _norm_code(value: str) -> str:
    """Case-insensitive, separators optional: `k7qx m4pd` == `K7QX-M4PD`."""
    raw = "".join(ch for ch in (value or "").upper() if ch.isalnum())
    return f"{raw[:4]}-{raw[4:]}" if len(raw) == 8 else raw


def _startup_banner(url: str, first: str, code: str = "") -> str:
    """What the terminal says when the panel comes up.

    SAY THAT THE LINK KEEPS WORKING. The founder had tabs die under them all day — clicks doing
    nothing — without ever being told that the link was the thing that had changed (2026-09-08).
    """
    stable = ("" if os.environ.get("MCPGAWK_PANEL_TOKEN_EPHEMERAL") == "1"
              else "\n  this link stays valid across restarts.")
    code_line = (f"\n  approval code — {code}  (the panel asks for it before it approves, mutes, "
                 f"pins or protects;\n  it is shown only here and never written to disk)"
                 if code else "")
    return (f"\n  mcpgawk control panel — {url}\n  what needs you, one at a time — {first}"
            f"{stable}{code_line}\n  Ctrl-C to close.\n")


def _panel_token_path() -> Path:
    """Where the panel's token lives: beside the trust store, resolved at call time.

    It sits beside `history.default_path()` rather than at a path of its own so that ANY harness
    which redirects the store redirects this too. The first version keyed off an env var this repo
    does not use, and the real-home tripwire caught it writing `~/.mcpgawk/panel-token` during the
    suite — the store's own owner names the directory, exactly as history.py's comment says.
    """
    from . import history
    return Path(history.default_path()).parent / "panel-token"


def _panel_token() -> str:
    """The panel's action token — the same one across restarts, unless asked to be ephemeral.

    A new token every start is why a click did nothing: the tab the person had open carried the
    previous one, so the POST was refused and a re-render dropped every button. Written 0600 and
    never printed anywhere but the terminal. Any failure to read or write falls back to a fresh
    in-memory token — a panel that cannot start is worse than one whose link changed.
    """
    import secrets as _s
    if os.environ.get("MCPGAWK_PANEL_TOKEN_EPHEMERAL") == "1":
        return _s.token_urlsafe(24)
    path = _panel_token_path()
    try:
        got = path.read_text(encoding="utf-8").strip()
        # a truncated or hand-edited file is not a token; mint a new one rather than serve it
        if len(got) >= 24 and got.isascii() and " " not in got:
            return got
    except OSError:
        pass
    token = _s.token_urlsafe(24)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _BINARY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(token)
        os.chmod(path, 0o600)
    except OSError:
        pass                                       # in-memory token; the link simply changes
    return token


def serve(port: int = 7718, open_browser: bool = True, log=print) -> int:
    """Serve the panel as an authenticated LOCAL CONTROL SURFACE.

    READING needs the code too, since 2026-11-22 (W32; FOUNDER: on a shared computer another user's
    programs could read the call log through the port): the link's `?t=` or a one-time browser
    code sets a read cookie, and anything else gets 401. ACTIONS — re-scan, verify,
    approve — carry the same token model as `decide`, because those run code or move trust, and an
    agent can drive a browser: a page an agent stumbles onto must not be able to click them.

    THE TOKEN PERSISTS, and that is a deliberate weakening of what this docstring used to claim.
    It read "never written to any file the agent reads", and a fresh token every start meant every
    open tab died on every restart: the founder clicked a button and nothing happened, because the
    panel had been restarted under them ([FOUNDER] 2026-09-08, choosing this trade-off knowingly).
    It is now kept in `~/.mcpgawk/panel-token` at 0600, so the link stays valid across restarts —
    which also means an agent that can read the operator's files can read it and press the
    buttons. The token still gates every action, a request without it is still refused, and
    `MCPGAWK_PANEL_TOKEN_EPHEMERAL=1` restores the old behaviour for anyone who wants it.

    THE APPROVAL CODE closes what the persistent token opened [FOUNDER 2026-11-05, option (a)].
    approve, mute, pin and protect also need an 8-character code minted per process, held only
    in memory and printed only in the terminal that started the panel. An agent that reads the
    token file still cannot approve: the code is in no file and no page. A correct code unlocks
    that browser for 15 minutes through an HttpOnly cookie whose value lives only in this
    process. Ten wrong codes replace the code and print the new one here.

    LIMIT (review G9, 2026-11-12). A cookie cannot be scoped to a port (RFC 6265) and SameSite treats
    every 127.0.0.1 port as one site, so the browser also sends the unlock cookie to any OTHER local
    port it visits inside those 15 minutes. On its own it cannot act: every trust POST still needs
    the panel token, checked before the unlock, and an unlock lives only in the process that minted
    it (tests/test_panel_unlock_cookie_alone_cannot_act.py). A local process that can read the token
    file AND receives the leaked cookie can act as unlocked until it expires.
    """
    import secrets
    import threading
    import urllib.parse
    from http.server import BaseHTTPRequestHandler

    token = _panel_token()
    load_last_action()
    gate = {"code": _new_approval_code(), "fails": 0}
    unlocks: dict[str, float] = {}               # cookie value -> expiry (monotonic); memory only
    cookie_name = f"mcpgawk_unlock_{port}"
    # READING NEEDS THE CODE TOO (W32; FOUNDER 2026-11-22, the Jupyter pattern). A valid `?t=` or a
    # one-time browser code sets this cookie; it serves every later page. Derived from the token,
    # never the token itself, so it survives restarts exactly as the token does. LIMIT, as for the
    # unlock cookie above: a cookie cannot be scoped to a port, so the browser also sends it to
    # other 127.0.0.1 ports it visits.
    read_cookie_name = f"mcpgawk_read_{port}"
    import hashlib as _hashlib
    read_value = _hashlib.sha256(f"gawk.panel-read/1:{token}".encode("utf-8")).hexdigest()
    onetime: dict[str, float] = {}               # one-time browser codes -> expiry (monotonic)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_a):
            return

        def _send_download(self, body: bytes, ctype: str, filename: str) -> None:
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
            self.end_headers()
            self.wfile.write(body)

        _set_cookie = ""

        def end_headers(self):                   # noqa: D401 — carries the unlock cookie
            if self._set_cookie:
                self.send_header("Set-Cookie", self._set_cookie)
                self._set_cookie = ""
            if self._extra_cookie:
                self.send_header("Set-Cookie", self._extra_cookie)
                self._extra_cookie = ""
            super().end_headers()

        def _unlocked(self) -> bool:
            from http.cookies import SimpleCookie
            try:
                jar = SimpleCookie(self.headers.get("Cookie") or "")
            except Exception:                    # noqa: BLE001 — a bad cookie is no cookie
                return False
            morsel = jar.get(cookie_name)
            now = time.monotonic()
            for k in [k for k, exp in unlocks.items() if exp < now]:
                unlocks.pop(k, None)
            return bool(morsel and morsel.value in unlocks)

        def _refuse_foreign_host(self) -> bool:
            """DNS rebinding guard: the panel binds 127.0.0.1, but a web page whose own hostname
            re-resolves to 127.0.0.1 reaches it with that foreign name in Host and can then read
            the token-free pages (state, call log, exports). Only loopback names are served; a
            cross-site browser request (Sec-Fetch-Site) is refused too. Returns True when refused."""
            if not local_request_refusal(self.headers.get("Host"), self.headers.get("Sec-Fetch-Site")):
                return False
            body = b"forbidden: the mcpgawk panel answers only local requests"
            self.send_response(403)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return True

        def _reader(self) -> bool:
            """Whether this request may READ: the code in the link (and then the cookie is set),
            a valid read cookie, or a one-time browser code (handled in do_GET)."""
            from http.cookies import SimpleCookie
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            if secrets.compare_digest((q.get("t") or [""])[0], token):
                self._set_read_cookie()
                return True
            try:
                jar = SimpleCookie(self.headers.get("Cookie") or "")
            except Exception:                    # noqa: BLE001 — a bad cookie is no cookie
                return False
            morsel = jar.get(read_cookie_name)
            return bool(morsel and secrets.compare_digest(morsel.value, read_value))

        def _set_read_cookie(self) -> None:
            c = f"{read_cookie_name}={read_value}; Path=/; HttpOnly; SameSite=Strict"
            # end_headers sends one Set-Cookie; keep an unlock cookie set in the same response.
            self._set_cookie = c if not self._set_cookie else self._set_cookie
            if self._set_cookie != c:
                self._extra_cookie = c

        _extra_cookie = ""

        def _refuse_reader(self) -> None:
            self.send_response(401)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(_READ_REFUSED)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(_READ_REFUSED)

        def do_GET(self):                        # noqa: N802
            if self._refuse_foreign_host():
                return
            path = self.path.split("?", 1)[0]
            q0 = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            code = (q0.get("o") or [""])[0]
            if code:
                # THE BROWSER'S ONE-TIME CODE: works once, within two minutes, then the cookie
                # carries the session and the page continues at the tokened link (which lives in
                # the browser, not in a command line).
                now = time.monotonic()
                exp = onetime.pop(code, None)
                if exp is None or exp < now:
                    self._refuse_reader()
                    return
                self._set_read_cookie()
                self.send_response(303)
                self.send_header("Location", f"{path}?t={token}")
                self.end_headers()
                return
            if path not in _OPEN_PATHS and not self._reader():
                self._refuse_reader()
                return
            if path == "/brand.svg":
                from ._brand import NATIVERSE_MARK_SVG
                body = NATIVERSE_MARK_SVG.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "image/svg+xml")
                self.send_header("Cache-Control", "max-age=86400")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if path == "/panel.js":
                body = _PANEL_JS.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/javascript; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")   # ship with the page, never stale
                self.end_headers()
                self.wfile.write(body)
                return
            if path == "/events":
                # Live action state, as pre-rendered banner HTML — the exact same fragment and
                # escaping the full page uses. Streams only what the read-only page already shows,
                # so it grants nothing the bare URL does not. One thread per viewer
                # (ThreadingHTTPServer); localhost, single user, bounded below.
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                # The fragment is rendered WITH the token only for a caller that proved it
                # holds it — otherwise the stream would either wipe the tokened page's forms
                # (the first version did exactly that: the SSE update replaced the banner with a
                # tokenless fragment and the configure form vanished mid-flow) or leak the token
                # to any local reader. Same gate as the page itself.
                qs = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                stream_token = token if secrets.compare_digest(
                    (qs.get("t") or [""])[0], token) else ""
                last = None
                deadline = time.monotonic() + 30 * 60   # a tab left open re-connects on its own
                # The session log rides the same stream, recomputed every 5th tick — it reads
                # sqlite and a directory listing, and once a second per viewer would be churn
                # for a record whose fastest writer is a 300s sweep cycle. Token-free content
                # only: the same rows the read-only page already seeds.
                log_html = ""
                tick = 0
                try:
                    while time.monotonic() < deadline:
                        if tick % 5 == 0:
                            try:
                                log_html = _session_log_html(session_log_lines())
                            except Exception:  # noqa: BLE001 — the banner must keep streaming
                                pass
                        tick += 1
                        state = dict(_ACTION)
                        payload = json.dumps({"running": bool(state.get("running")),
                                              "html": _action_banner(state, stream_token),
                                              "log": log_html})
                        if payload != last:
                            self.wfile.write(f"data: {payload}\n\n".encode("utf-8"))
                            self.wfile.flush()
                            last = payload
                        else:
                            self.wfile.write(b": hb\n\n")   # heartbeat keeps proxies honest
                            self.wfile.flush()
                        time.sleep(1.0)
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass                                  # viewer left; the thread ends with them
                return
            # The record, downloadable. "Everything logged and available to download" — the raw
            # append-only log verbatim, or a spreadsheet-friendly CSV of the same rows. No token:
            # this is your own local record of your own machine, the same bytes `cat` would show.
            if path == "/api/state":
                # The JSON face (ledger 108). Token-free and read-only, like the exports and the
                # page: reading is open on this machine, the token buys the buttons. An
                # allow-list projection — see `api_state`.
                body = json.dumps(api_state(collect()), sort_keys=True).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if path == "/export/calls.jsonl":
                self._send_download(export_log_jsonl(), "application/x-ndjson", "mcpgawk-log.jsonl")
                return
            if path == "/export/calls.csv":
                self._send_download(export_log_csv(), "text/csv", "mcpgawk-log.csv")
                return
            if path == "/export/findings.csv":
                self._send_download(export_findings_csv(), "text/csv", "mcpgawk-findings.csv")
                return
            if path == "/export/servers.csv":
                self._send_download(export_servers_csv(), "text/csv", "mcpgawk-servers.csv")
                return
            if path == "/next":
                q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                _traw = (q.get("t") or [""])[0]
                shown = token if secrets.compare_digest(_traw, token) else ""
                body = render_next(collect(), token=shown, action=dict(_ACTION),
                                   fresh_action=bool((q.get("done") or [""])[0]),
                                   skip=(q.get("skip") or [""])[0][:2000]).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store, must-revalidate")
                self.send_header("Content-Security-Policy",
                                 "default-src 'none'; style-src 'unsafe-inline'; "
                                 "img-src 'self'; form-action 'self'; frame-ancestors 'self'")
                self.end_headers()
                self.wfile.write(body)
                return
            if path != "/":
                # Any other path used to serve the full page with a 200 — a wrong URL looked
                # exactly like a right one. A panel answers for the routes it has.
                self.send_response(404)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write(b"Not found. The panel lives at /")
                return
            # The action token is served ONLY to a request that already carries it. Before this,
            # do_GET embedded the full token in every response while read views were open, so any
            # local process — including an agent, with no credential at all — could GET the page,
            # scrape the hidden field and POST actions. Proven 2026-07-30: an agent-marked process
            # scraped the token and its `act=scan` POST returned HTTP 200. That defeated the whole
            # point of the gate, which exists because an agent asked to approve its own unblocking
            # will do it. Reading stays open; holding the token is what buys the buttons.
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            _traw = (q.get("t") or [""])[0]
            shown = token if secrets.compare_digest(_traw, token) else ""
            body = render(collect(), token=shown, action=dict(_ACTION),
                          stale_token=bool(_traw) and not shown,
                          fresh_action=bool((q.get("done") or [""])[0]),
                          q=(q.get("q") or [""])[0][:80],
                          tier_filter=(q.get("tier") or [""])[0][:20],
                          sel=(q.get("sel") or [""])[0][:120],
                          tl=(q.get("tl") or [""])[0][:200],
                          ag=(q.get("ag") or [""])[0][:80],
                          br=(q.get("br") or [""])[0][:120],
                          tc=(q.get("tc") or [""])[0][:120],
                          tab=(q.get("tab") or [""])[0][:3]).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            # NEVER CACHE THE PAGE. A live control surface must reflect the machine's state right
            # now — and, in dev, a rebuilt panel. Without this the browser served a stale copy and
            # a real change read as "nothing changed" (founder, 24 Aug). The page is state, not an
            # asset; only the versioned favicon/JS opt into caching above.
            self.send_header("Cache-Control", "no-store, must-revalidate")
            # Actions are same-origin POST forms; keep the strict CSP but allow the form submit.
            # `script-src 'self'` is the allowlist, not a relaxation: /panel.js (ours) runs,
            # and an inline <script> smuggled through a server-controlled description still
            # cannot — inline needs 'unsafe-inline', which stays absent.
            self.send_header("Content-Security-Policy",
                             "default-src 'none'; style-src 'unsafe-inline'; "
                             "script-src 'self'; connect-src 'self'; img-src 'self'; "
                             "form-action 'self'")
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):                       # noqa: N802
            if self._refuse_foreign_host():
                return
            length = int(self.headers.get("Content-Length", 0) or 0)
            form = urllib.parse.parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
            got = (form.get("token") or [""])[0]
            if not secrets.compare_digest(got, token):
                self.send_response(403)
                self.end_headers()
                self.wfile.write(b"Refused: this action did not carry the panel's token, so it "
                                 b"did not come from you. The token is in your terminal.")
                return
            if form.get("key"):
                # A page's hidden key is the SHOWN form (X6); every action below reads the
                # stored one.
                form["key"] = [stored_key(form["key"][0])] + form["key"][1:]
            act = (form.get("act") or [""])[0]
            # The redirect must land the human back on the tab they acted from — radio-tab
            # state dies with the page load, and every action used to dump them on Servers.
            # done=1 marks the ONE load that follows the action, so its result pops exactly once
            # (see _action_banner) and a later refresh shows the collapsed record instead.
            _back = _post_back(token, (form.get("tab") or [""])[0], (form.get("back") or [""])[0],
                               skip=(form.get("skip") or [""])[0][:4000])
            if act in _TRUST_ACTS or act == "unlock":
                # THE APPROVAL CODE (see serve's docstring). Checked before anything else runs.
                then = (form.get("then") or [""])[0] if act == "unlock" else act
                supplied = (form.get("code") or [""])[0]
                if then not in _TRUST_ACTS:
                    act = ""
                elif self._unlocked():
                    act = then
                elif supplied and secrets.compare_digest(_norm_code(supplied), gate["code"]):
                    gate["fails"] = 0
                    cookie = secrets.token_urlsafe(24)
                    unlocks[cookie] = time.monotonic() + _UNLOCK_SECONDS
                    self._set_cookie = (f"{cookie_name}={cookie}; Path=/; HttpOnly; "
                                        f"SameSite=Strict; Max-Age={_UNLOCK_SECONDS}")
                    act = then
                else:
                    if supplied:
                        gate["fails"] += 1
                        if gate["fails"] >= _CODE_MAX_FAILS:
                            gate["code"], gate["fails"] = _new_approval_code(), 0
                            log(f"\n  {_CODE_MAX_FAILS} wrong approval codes — the old one is void."
                                f"\n  new approval code — {gate['code']}\n")
                    _k = (form.get("key") or [""])[0]
                    _msg = (("That code does not match. " if supplied else "")
                            + f"{then} needs the approval code from the terminal where you ran "
                              "`mcpgawk panel`.")
                    if _ACTION.get("running"):
                        _ACTION.update(notice=_msg)
                        self.send_response(303)
                        self.send_header("Location", _back)
                        self.end_headers()
                        return
                    _begin_action(f"{then} · {_k}" if _k else then)
                    _ACTION.update(
                        level="warn", message=_msg,
                        need_code={"then": then, "key": _k,
                                   # The pin of the version on screen travels through the code
                                   # step, so the approval it confirms is still that one (G10).
                                   "pin": (form.get("pin") or [""])[0][:128],
                                   "finding_id": (form.get("finding_id") or [""])[0][:200],
                                   "tab": (form.get("tab") or [""])[0][:20],
                                   "back": (form.get("back") or [""])[0][:20]})
                    self.send_response(303)
                    self.send_header("Location", _back)
                    self.end_headers()
                    return
                _ACTION.pop("need_code", None)
            if act == "login-cancel":
                # The way out. Allowed WHILE a sign-in runs — that is its whole point — so it
                # never goes through the one-at-a-time gate below. The running work thread
                # reports "cancelled by you" when its child dies; a held child is reported here.
                _k = (form.get("key") or [""])[0] or None
                res = run_login_cancel(_k)
                if not _ACTION.get("running"):
                    _ACTION.update(label=f"login · {_k}" if _k else "login", message=res["message"],
                                   rows=[], level=res.get("level") or "warn", at=_now())
                    _persist_action()
            elif act in ("issue-key", "monitor-start", "monitor-start-local", "gw-call", "pin",
                         "gateway-setup", "gateway-start", "keep", "protect", "approve", "mute"):
                # The synchronous actions get the same two rules as the background ones:
                # never stomp a running action's banner (busy = SAID, not silent), and every
                # result renders under ITS OWN label — driven live 2026-08-14, "Start
                # monitoring" reported under the headline "login-configure · __nosuch__".
                if _ACTION.get("running"):
                    _ACTION.update(notice=f"‘{act}’ waits — {_ACTION['label']} is still running "
                                          f"({_elapsed(_ACTION.get('at'))} so far). Press it again "
                                          f"when this finishes"
                                          + (", or cancel the sign-in." if str(_ACTION.get("label") or "").startswith("login · ") else "."))
                    act = ""
                else:
                    _k = (form.get("key") or [""])[0]
                    _begin_action({"issue-key": f"issue-key · {(form.get('name') or [''])[0]}",
                                   "monitor-start": "monitor",
                                   "monitor-start-local": "monitor (incl. local)",
                                   "gateway-setup": "gateway setup",
                                   "gateway-start": "gateway start",
                                   # never the gw-call key: it is the agent's credential
                                   "gw-call": "gateway call",
                                   "keep": "keep waiting",
                                   "protect": f"protect · {_k}" if _k else "protect",
                                   "approve": f"approve · {_k}" if _k else "approve",
                                   "mute": f"mute · {_k}" if _k else "mute",
                                   "pin": f"pin · {_k}" if _k else "pin",
                                   }[act])
            if act in ("scan", "verify", "login", "login-done", "login-backend"):
                # `key` carries the server for a row action; absent = whole fleet. `launch=1` is
                # sent only by the /next never-measured card, whose sentence is the consent to
                # launch a local server once (run_scan).
                _key = (form.get("key") or [""])[0] or None
                if act == "scan" and (form.get("launch") or [""])[0] == "1":
                    _run_action_bg(act, _key, value="1")
                else:
                    _run_action_bg(act, _key)
            elif act == "login-configure":
                # The pasted API key travels POST -> tool call and NOWHERE else: not into
                # _ACTION, not into any log - the scrubbers never even see it.
                _run_action_bg("login-configure", (form.get("key") or [""])[0] or None,
                               value=(form.get("value") or [""])[0] or None)
            elif act == "issue-key":
                # Issue ONE agent key against the RUNNING gateway's registry. Synchronous (a file
                # write, not a subprocess) and the secret is held in _ACTION for exactly one
                # render — see _persist_action, which never writes it to disk.
                res = run_issue_key((form.get("name") or [""])[0],
                                    (form.get("role") or [""])[0] or None)
                _ACTION.update(message=res.get("message") or "", rows=[],
                               level="ok" if res.get("ok") else "bad",
                               secret=res.get("secret") or "", snippet=res.get("snippet") or "",
                               at=_now())
            elif act == "pin":
                res = run_pin((form.get("key") or [""])[0] or None)
                _ACTION.update(message=res.get("message") or "", rows=res.get("rows") or [],
                               level=res.get("level") or ("ok" if res.get("ok") else "bad"),
                               at=_now())
            elif act in ("monitor-start", "monitor-start-local"):
                res = run_monitor_start(include_local=(act == "monitor-start-local"))
            elif act in ("gateway-setup", "gateway-start"):
                res = run_gateway_setup() if act == "gateway-setup" else run_gateway_start()
                _ACTION.update(message=res.get("message") or "", rows=[],
                               level="ok" if res.get("ok") else "bad",
                               secret="", snippet="", at=_now())
                _ACTION.update(message=res.get("message") or "", rows=[],
                               level="ok" if res.get("ok") else "bad",
                               secret="", snippet="", at=_now())
            elif act == "gw-call":
                # A real call through the running gateway. Synchronous: the REST skin answers in
                # one request and the whole point is to see the decision immediately.
                res = run_playground_call((form.get("tool") or [""])[0],
                                          (form.get("key") or [""])[0],
                                          (form.get("arguments") or [""])[0])
                _ACTION.update(message=res.get("message") or "", rows=[],
                               level=res.get("level") or ("ok" if res.get("ok") else "bad"),
                               secret="", snippet="", at=_now())
            elif act == "keep":
                # Leaving it blocked IS the decision — deliberately a no-op on state, exactly like
                # `decide`'s keep. The message confirms the consequence, not an action performed.
                # The server's state is said again in the card's own words (hold.keep_words).
                _ACTION.update(message=_keep_message((form.get("key") or [""])[0]),
                               rows=[], level="ok", secret="", snippet="", at=_now())
            elif act == "protect":
                # Install the pre-execution hook for ONE agent — the same guard.install_for the
                # CLI uses (other vendors' hooks preserved, previous config backed up, atomic
                # write). Only rendered where a hook point exists; refused here for anything else
                # so a hand-rolled POST cannot invent one.
                key = (form.get("key") or [""])[0]
                from . import agents as _agents
                adapter = _agents.adapter_for(key)
                if adapter is None:
                    _ACTION.update(message=f"protect refused — no hook point exists for "
                                           f"{key or '(no agent named)'}",
                                   rows=[], level="warn", at=_now())
                else:
                    try:
                        from . import hook_watch as _hw
                        note = " ".join(_hw.install_and_record(adapter).split())
                        _ACTION.update(message=f"protected — {note}",
                                       rows=[], level="ok", at=_now())
                    except Exception as exc:      # noqa: BLE001 — the failure goes ON the page
                        _ACTION.update(message=f"protect failed for {key}: {exc}",
                                       rows=[], level="bad", at=_now())
            elif act in ("signin-set-aside", "signin-restore"):
                key = (form.get("key") or [""])[0]
                res = run_signin_aside(key, undo=(act == "signin-restore"))
                _ACTION.update(message=res["message"], rows=[],
                               level="ok" if res.get("ok") else "bad",
                               secret="", snippet="", at=_now())
            elif act == "mute":
                # The false-positive affordance from /next — the same human-gated record
                # `mcpgawk wrong` writes: a muted finding stays listed as "muted by you".
                key = (form.get("key") or [""])[0]
                fid = (form.get("finding_id") or [""])[0][:200]
                # The same gate `mcpgawk wrong` applies and `approve` enforces below: silencing a
                # finding is a trust decision, and a flagged agent session is exactly when one
                # would be asked to mute its way past it. Not drawing the button is not enforcement.
                from . import baseline as _bl
                blocked = _bl.approval_blocked_reason()
                if blocked:
                    _ACTION.update(message=f"mute refused — {blocked}", rows=[], level="bad", at=_now())
                    self.send_response(303)
                    self.send_header("Location", _back)
                    self.end_headers()
                    return
                try:
                    from . import history
                    got = history.mute_finding(key, fid) if key and fid else None
                    _ACTION.update(message=(f"muted {fid} on {got} — it stays listed as muted by you"
                                            if got else f"nothing to mute: no tracked server matches {key}"),
                                   rows=[], level="ok" if got else "warn", secret="", snippet="", at=_now())
                except Exception as exc:          # noqa: BLE001
                    _ACTION.update(message=f"mute failed: {exc}", at=_now())
            elif act == "approve":
                key = (form.get("key") or [""])[0]
                # THE HUMAN GATE, ENFORCED — not merely rendered. `collect()` sets `can_act` from
                # approval_blocked_reason() to decide whether to DRAW this button, and that was the
                # only place it was consulted: a POST straight to this handler moved the trusted
                # baseline with no check at all. Hiding a button is not enforcement. This is the
                # same hole closed in the CLI on 2026-07-27, reopened by the GUI.
                from . import baseline as _bl
                blocked = _bl.approval_blocked_reason()
                if blocked:
                    _ACTION.update(message=f"approve refused — {blocked}", at=_now())
                    self.send_response(303)
                    self.send_header("Location", _back)
                    self.end_headers()
                    return
                message, level = _approve_from_panel(key, (form.get("pin") or [""])[0] or None)
                _ACTION.update(message=message, level=level, at=_now())
            # Carry the token back, or the redirect would land the human on a read-only page and
            # the buttons would vanish after the first click.
            self.send_response(303)
            self.send_header("Location", _back)
            self.end_headers()

    try:
        # Exclusive on Windows: there a plain HTTPServer lets a SECOND panel (or anything else)
        # bind the same port, so "already running" below never fired (loopback.py, W3 class 24).
        from .loopback import ThreadingLoopbackHTTPServer
        httpd = ThreadingLoopbackHTTPServer(("127.0.0.1", port), Handler)
    except OSError as exc:
        # Port busy is the common case (a panel is already running), not a crash-worthy fault.
        # A raw traceback here is exactly the un-production roughness this tool is judged on.
        if exc.errno in (48, 98, 10048):         # EADDRINUSE on macOS / Linux / Windows
            log(f"\n  mcpgawk panel: port {port} is already in use — a panel is probably already"
                f"\n  open at http://127.0.0.1:{port}/ . To run a second one: mcpgawk panel"
                f" --port {port + 1}\n")
            return 1
        log(f"\n  mcpgawk panel: could not start on port {port} ({exc}).\n")
        return 1
    httpd.token = token                          # type: ignore[attr-defined]
    # The FULL token, not a 6-char prefix. The prefix was decorative: it authorised nothing, so the
    # real token had to be embedded in every page for the buttons to work — which is exactly how it
    # leaked. Carrying it in the URL keeps it where the docstring always said it was: this terminal
    # and the browser the human opens from it.
    url, first = panel_urls(port, token)
    log(_startup_banner(url, first, gate["code"]))
    if open_browser and not os.environ.get("MCPGAWK_NO_BROWSER"):
        once = secrets.token_urlsafe(18)
        onetime[once] = time.monotonic() + 120
        browser_url = first.split("?", 1)[0] + f"?o={once}"
        threading.Timer(0.4, lambda: _open_in_browser(browser_url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        log("  closed.")
    finally:
        httpd.server_close()
    return 0


# --------------------------------------------------------------------------------------------- #
# DRILL-DOWN. A flat table is a summary; a control panel has to answer "and what about THAT one?".
# Every figure below is read from the store that owns it — this adds no derivation of its own.
# --------------------------------------------------------------------------------------------- #

def _is_tool_key(item_key: str) -> bool:
    """Is this store `items` key a TOOL, given both key shapes the store legitimately holds?

    Keys are `{kind}.{name}` since the rug-pull work (`drift._iter_items`), but records written
    before it key their tools BARE — `"read"`, not `"tool.read"` — and those records are still in
    real stores, still approved, still rendered. So the rule is an EXCLUDE-list over the non-tool
    kinds, never an include-list on the `tool.` prefix: a bare key is a tool.

    `drift.ITEM_KINDS` is the one place the kinds are named, so a fourth kind added there is
    excluded here without anyone remembering to come back — the alternative is a second literal
    list that silently disagrees the day the first one grows.
    """
    from .drift import ITEM_KINDS
    kind, _, rest = item_key.partition(".")
    return not (rest and kind in ITEM_KINDS and kind != "tool")


def record_names(d: dict[str, Any], name: str, key: str | None) -> list[str]:
    """Every name ONE store record answers to, for counting its calls: its aliases, the display
    name of each config entry that reaches it, and the name each agent's own config gives that
    entry (`_names`). Calls are logged under the name the agent called (`kite`), never under the
    display name discover gives a second entry of that name (`kite#2`), so one record read 14
    calls on one row and 0 on the other (N3, re-walk 2026-11-30). One record, one count."""
    rec = ((d.get("store") or {}).get("servers") or {}).get(key) if key else None
    if not isinstance(rec, dict):
        return [name]
    aliases = {str(a) for a in (rec.get("aliases") or []) if a}
    out = {name} | aliases
    for disp, e in (d.get("entries") or {}).items():
        if isinstance(e, dict) and (disp in aliases or disp == name):
            out.add(str(disp))
            out.update(str(v) for v in (e.get("_names") or {}).values() if v)
    return sorted(out)


def calls_by_source(calls: Iterable[Any]) -> dict[str, int]:
    """{"hook", "wrap", "gateway"}: who recorded each of these calls. The guard hook records an
    agent's call with that agent's name; `mcpgawk wrap` and the gateway filter record their own
    (N3: "what the guard has seen" counted wrap's calls as the guard's)."""
    out = {"hook": 0, "wrap": 0, "gateway": 0}
    for c in calls or []:
        if not isinstance(c, dict):
            continue
        adapter = str(c.get("adapter") or "")
        out["wrap" if adapter == "wrap" else "gateway" if adapter == "obot-filter" else "hook"] += 1
    return out


def _seen_source_words(detail: dict[str, Any] | None) -> str:
    """" · N calls: X through the guard hook, Y through mcpgawk wrap" for the drawer's heading: which
    recorder each count comes from (N3). PROPOSED WORDS. Empty with no calls."""
    by = (detail or {}).get("calls_by_source") or {}
    n = sum(v for v in by.values() if isinstance(v, int))
    if not n:
        return ""
    parts = [f"{by[k]:,} {w}" for k, w in (("hook", "through the guard hook"),
                                             ("wrap", "through mcpgawk wrap"),
                                             ("gateway", "through the gateway filter"))
             if by.get(k)]
    if len(parts) == 1:
        return f" · {count_noun(n, 'call')}, all {parts[0].split(' ', 1)[1]}"
    return f" · {count_noun(n, 'call')}: " + ", ".join(parts)


def _key_for_name(d: dict[str, Any], name: str) -> str | None:
    """The store key whose record answers to `name` (the `classified_servers` rule)."""
    for k, v in ((d.get("store") or {}).get("servers") or {}).items():
        if isinstance(v, dict) and name in (v.get("aliases") or []):
            return str(k)
    return None


def calls_to(names: "str | Iterable[str]", calls: list | None) -> list[dict]:
    """The logged calls to a server, by the name the agent CALLED it. THE ONE RULE for a server's
    call count: the agent map's pairs, the Servers CALLS column, the drawer's per-tool list,
    servers.csv, /api/state and `agent_observation` all count these rows, over `fleet_calls` (the
    whole log). The CALLS column read vault-rag 1 beside the map's "188 calls · 2 blocked",
    because it counted the 40-row display tile (W15, 2026-11-27)."""
    want = {names} if isinstance(names, str) else {str(n) for n in names}
    return [c for c in (calls or []) if _called_as(c) in want]


def _called_as(row: object) -> str:
    """The server name a logged call was made under ("" for a row that is not a call). The agent
    map's pairs and `calls_to` both read it, so the map and the Servers column cannot count a
    server's calls by two rules (W15)."""
    return str(row.get("server") or "") if isinstance(row, dict) else ""


def _watched_words(w: "Watched | None") -> str:
    """"N of M tools watched" for one server, from `tools_watched` (N1): N the tools it lists now
    that a kept run recorded behaviour for, by name. The Trust table, the coverage bars and the
    drawer all print it, so one server has one number (W17), and a run that proved nothing says
    why beside its 0. With no record of the tools it lists now there is no M, and no claim."""
    if w is None:
        return "?"
    if not w.of:
        return ("not counted: mcpgawk has no record of the tools it lists now"
                + (f" ({w.why})" if w.why else ""))
    return (f"{w.n} of {w.of} tool{'' if w.of == 1 else 's'} watched"
            + (f": {w.why}" if w.why else ""))


def _item_kind(key: str) -> str:
    """"tool", "prompt" or "resource" for a store item key (`{kind}.{name}`). A key with no known
    kind prefix is a tool: records written before the rug-pull work key their tools bare."""
    kind = str(key).split(".", 1)[0] if "." in str(key) else ""
    return kind if kind in ("prompt", "resource") else "tool"


def server_detail(store: dict[str, Any], key: str, calls: list[dict] | None = None,
                  names: "list[str] | None" = None) -> dict[str, Any]:
    """Everything known about ONE server: its approved surface, how it has moved over time, and
    what the runtime guard has actually seen it do.

    `history` is a real series — this store keeps up to 50 snapshots per server — so "when did this
    change" is answerable rather than just "it changed"."""
    from . import history as _h

    entry = (store.get("servers") or {}).get(key) or {}
    snaps = entry.get("history") or []
    approved = entry.get("approved") or {}
    latest = snaps[-1] if snaps else {}

    series = [{"at": s.get("measured_at") or "", "tools": len(s.get("items") or {}),
               "cost": s.get("cost_index") or 0} for s in snaps]

    aliases = list(entry.get("aliases") or [])
    # `names`: the config names a row stands for, counted by `calls_to` as the agent map counts
    # them (W15). Without it, every name the record answers to.
    mine = (calls_to(names, calls) if names is not None else
            [c for c in (calls or []) if c.get("server") in aliases or c.get("server") == key])
    by_tool: dict[str, int] = {}
    for c in mine:
        by_tool[str(c.get("tool"))] = by_tool.get(str(c.get("tool")), 0) + 1

    # WHO STANDS BEHIND THE BASELINE, by the one origin rule (`history.baseline_origin`, as
    # hold.py reads it): "approved" only when a person approved it. A first sighting read
    # "Approved 44" with every tool "approved" beside /next's "you have not approved this server
    # yet" (X12, 2026-11-27).
    _origin_here = _origin(store, key) if entry else None
    by_person = bool(entry) and _h.vouched([_origin_here])
    # The tools that CHANGED since that baseline: the same report /next and decide read.
    changed: list[str] = []
    try:
        from . import drift as _drift
        _ap, _rv = _h.approved(store, key), _h.sighting_to_review(store, key)
        _rep = _drift.compare(_ap, _rv) if _ap and _rv else None
        if _rep is not None and not getattr(_rep, "unreadable", None):
            changed = sorted(k for k in changed_items(_rep) if _is_tool_key(str(k)))
    except Exception:  # noqa: BLE001 — a report that cannot be built marks nothing changed
        changed = []

    return {
        "key": key,
        "name": _h.display_name(store, key),
        "aliases": aliases,
        "by_person": by_person,
        "origin": _origin_here,
        "changed_tools": changed,
        # TOOLS ONLY — the store's `items` map is keyed `{kind}.{name}` and holds every kind
        # (tool./prompt./resource.), so `sorted(items)` handed every consumer of these two lists a
        # count of CAPABILITIES under a name that says tools. Every one of them then said "tools"
        # out loud: the Servers table, the coverage bars, the "Tools now"/"Approved" stats, the
        # CSV `tools` column and the JSON `tools` field. On a live 70-tool server carrying one
        # resource the panel read "71 exposed tools" while the same scan's own footer said
        # "70 tools, 0 prompts, 1 resources" — two surfaces of one product disagreeing about one
        # server, in front of a reviewer (found by the browser walk, 2026-09-10).
        #
        # Filtering here and not at each render is deliberate: there were TWELVE call sites and
        # one of them, `declared_vs_observed`, is not a count at all — it joins these keys against
        # the behaviour profile's wire names, so a resource arrived as a phantom row in a per-TOOL
        # table. A list named `*_tools` should contain tools; that is the fix.
        #
        # Nothing here is the drift path, so no alarm is narrowed by this. `history.pending` and
        # `drift.compare` both read the store's `items` maps directly and apply `comparable_kinds`
        # to every kind — a resource that appears or disappears is still caught and still queues a
        # decision. These two lists are display only. `cost_index` above stays all-kinds on
        # purpose: a resource really does cost tokens in the session.
        #
        # EXCLUDE the non-tool kinds; do NOT require a `tool.` prefix. Records written before the
        # rug-pull work key their tools BARE ("read"), not typed ("tool.read") — the store still
        # holds them, and `declared_vs_observed.bare()` exists precisely because both shapes are
        # live. An include-list on `tool.` therefore reads every legacy server as having ZERO
        # tools, which is a worse lie than the one being fixed here and is exactly what
        # `test_a_tool_added_since_approval_is_named_on_the_row` caught. Bare means tool.
        "approved_tools": sorted(k for k in (approved.get("items") or {}) if _is_tool_key(k)),
        "current_tools": sorted(k for k in (latest.get("items") or {}) if _is_tool_key(k)),
        "texts": latest.get("texts") or {},
        "annotations": latest.get("annotations") or {},
        "transport": latest.get("transport") or "",
        "protocol": latest.get("protocol_version") or "",
        "cost_index": latest.get("cost_index") or 0,
        "measured_at": latest.get("measured_at") or "",
        "snapshots": len(snaps),
        "series": series[-30:],
        "calls_seen": len(mine),
        "calls_by_source": calls_by_source(mine),
        "calls_by_tool": sorted(by_tool.items(), key=lambda kv: -kv[1]),
        "pending": key in _h.pending(store),
    }


def _unmeasured_words(st: dict[str, Any]) -> str:
    """The detail page of a server with no record: why, in the words its table row's state gives
    (`signin_state`). A vendor's wall or a set-aside is not something a re-scan fixes, and the
    page said "Never measured … Re-scan records its declared surface" beside "Blocked by vendor"
    and "Set aside" in the table (X13, 2026-11-27)."""
    if st.get("terminal"):
        words = " ".join(x for x in (st.get("headline"), st.get("why") or st.get("sub")) if x)
        return (f'<div class="unobs"><b>{_esc(st.get("chip") or "")}.</b> {_code_ticks(words)} Nothing '
                f'is recorded for this server, and a re-scan cannot change that.</div>')
    return ('<div class="unobs">Never measured — nothing is recorded for this server yet. Re-scan '
            'records its declared surface; verify watches it run.</div>')


def terminal_words(items: list[dict[str, Any]], live_n: int) -> str:
    """The queue's items nobody can advance from this screen, said apart from the live count:
    "another N cannot be finished from here", and a server the person set aside as "N set aside
    by you", because its own page offers "Put it back in the queue" (X18, 2026-11-27: one
    server was counted as unfinishable beside a button that finishes it)."""
    term = [it for it in items if it.get("terminal")]
    aside = sum(1 for it in term if (it.get("signin") or {}).get("state") == "set_aside")
    other = len(term) - aside
    parts = []
    if other:
        parts.append(f"{'another ' if live_n else ''}{other} cannot be finished from here")
    if aside:
        parts.append(f"{'another ' if live_n and not other else ''}{aside} set aside by you")
    return " · ".join(parts)


def _spread_by_record(by_name: dict[str, Any], servers: dict[str, Any]) -> dict[str, Any]:
    """`by_name` (config name -> evidence) with every name of one store record carrying that
    record's evidence: a name with none of its own takes the one value its sibling names hold,
    and nothing is guessed when two of them disagree."""
    out = dict(by_name)
    for rec in servers.values():
        names = [str(a) for a in ((rec or {}).get("aliases") or []) if a] \
            if isinstance(rec, dict) else []
        held = [out[n] for n in names if n in out]
        distinct = {json.dumps(v, sort_keys=True, default=str) for v in held}
        if len(distinct) != 1:
            continue
        for n in names:
            out.setdefault(n, held[0])
    return out


def _baseline_label(detail: dict[str, Any], entry: dict[str, Any] | None) -> str:
    """The detail page's label over the baseline's tool count: "Approved" only for a baseline a
    person approved and a server still configured; else what the count is (X12)."""
    if (entry or {}).get("_baseline_only"):
        return "In its baseline (in no agent config)"
    if not detail.get("by_person", True):
        return "In its baseline (nobody approved it)"
    return "Approved"


def call_breakdown(calls: list[dict]) -> dict[str, list[tuple[str, int]]]:
    """What the guard has seen, grouped the three ways a person asks about it: which server is
    busiest, which agent is generating traffic, and what was decided."""
    def tally(field: str) -> list[tuple[str, int]]:
        out: dict[str, int] = {}
        for c in calls:
            out[str(c.get(field) or "—")] = out.get(str(c.get(field) or "—"), 0) + 1
        return sorted(out.items(), key=lambda kv: -kv[1])

    return {"server": tally("server"), "adapter": tally("adapter"), "decision": tally("decision")}
