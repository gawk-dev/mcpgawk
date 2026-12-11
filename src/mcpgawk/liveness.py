"""Is the monitor running; is a gateway running, and is it enforcing: ONE answer each, every surface.

The 0.1.95 release walk (W3, W4; 2026-11-27) found one machine, in one render, saying:

  * Today "monitor live", /next "monitor not running", the Monitor tab "Monitoring is NOT running".
    Today counted the monitor's old snapshot rows as the monitor being up.
  * The Gateway tab and `mcpgawk status`: "The gateway is passing every call through and enforcing
    NOTHING … they are not protected", with no gateway running. The sentence came from the licence
    state alone. Trust called a stdio gateway (live, no listen address) "not running", and called a
    live gateway on a lapsed licence "allowlists enforced".

Each surface derived the answer itself. This module is the one derivation: the READS
(`live_run`, `licence_lapse`, `gateway_facts`, `monitor_running`) and the WORDS (`monitor_word`,
`gateway_state`). The panel and status both call it, so they cannot disagree.

Three answers, never two: "cannot tell" (the run registry could not be read) is not "not running"
and is not "running". `runlog.list_runs` hands back [] for a registry it cannot read, which is how
"cannot tell" used to become "not running"; the reads here use `list_runs_checked`.

Standard library plus `runlog`, imported inside the functions: importable from the panel and from
status without a cycle. Words only describe; nothing here changes what is enforced.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

#: The three answers to "is it running".
RUNNING, NOT_RUNNING, CANNOT_TELL = "running", "not running", "cannot tell"


# ----------------------------------------------------------------------------------- the reads

def live_run(kind: str, runs_db: str | None = None) -> tuple[Any, str | None]:
    """`(run, error)`: the newest run of `kind` that is alive on THIS host right now, or None.
    `error` is why the registry could not be read; with an error, None means "cannot tell"."""
    import socket

    from . import runlog
    try:
        runs, err = runlog.list_runs_checked(kind=kind, limit=25, path=runs_db)
        if err:
            return None, err
        host = socket.gethostname()
        for r in runs:
            if r.status == runlog.RUNNING and r.host == host and runlog._pid_alive(r.pid):
                return r, None
        return None, None
    except Exception as exc:                       # noqa: BLE001 - recorded, never disguised
        return None, f"{type(exc).__name__}: {exc}"


def monitor_running(runs_db: str | None = None) -> dict[str, Any]:
    """`{"running": True | False | None, "since", "runs_error"?}` from the run registry. None is
    "cannot tell". Never inferred from the monitor's store existing or holding rows."""
    run, err = live_run("monitor", runs_db)
    out: dict[str, Any] = {"running": None if err else run is not None,
                           "since": run.started_at if run is not None else None}
    if err:
        out["runs_error"] = err
    return out


def licence_lapse() -> tuple[str | None, str | None]:
    """`(lapse, error)`. `lapse` is "grace" or "ended" for a trial that is over, "lapsed" for a paid
    licence that expired or was disabled after it was valid here (8 Dec 2026), else None.
    `error` is why the licence could not be checked: with an error, None is NOT "licence good".
    Both None on a build without the paid engine (there is no gateway to license)."""
    import importlib.util
    try:
        if importlib.util.find_spec("gawk_platform") is None:
            return None, None
        from gawk_platform.cli import ENDED, GRACE, LAPSED, laptop_dated_lapse, laptop_licence, license_state
        state, check = license_state()
        if state in (GRACE, ENDED, LAPSED):
            return state, None
        # A paid key Lemon Squeezy could not be asked about for 7 days after its last valid answer
        # counts as lapsed (spec-licence-lapse-degradation C20), as the gateway's audit rows say.
        return ("lapsed" if laptop_dated_lapse(laptop_licence(check=check)) else None), None
    except Exception as exc:                       # noqa: BLE001 - recorded, not swallowed
        return None, f"{type(exc).__name__}: {exc}"


def licence_renew_by() -> str | None:
    """The refusal date (ISO) of a paid licence that has lapsed but is still inside its renewal
    window (spec-licence-lapse-degradation-2026-12-10, RENEW_DUE): until then nothing paid is off,
    so a line saying "to use the paid features again" would be false. None otherwise, and on any
    error (the caller then says what it said before)."""
    import importlib.util
    try:
        if importlib.util.find_spec("gawk_platform") is None:
            return None
        from gawk_platform.cli import laptop_renew_by
        return laptop_renew_by()
    except Exception:                               # noqa: BLE001 - the older line is said instead
        return None


def gateway_facts(runs_db: str | None = None) -> dict[str, Any]:
    """The facts `gateway_state` reads, from the run registry and the licence: `live` (the enforce
    run alive on this host, as a dict, or None), `runs_error`, `unprotected`, `licence_error`."""
    out: dict[str, Any] = {"live": None, "unprotected": None}
    lapse, lic_err = licence_lapse()
    out["unprotected"] = lapse
    if lapse == "lapsed":
        out["renew_by"] = licence_renew_by()
    if lic_err:
        out["licence_error"] = lic_err
    run, err = live_run("enforce", runs_db)
    if err:
        out["runs_error"] = err
    if run is not None:
        s = run.summary if isinstance(run.summary, dict) else {}
        out["live"] = {"target": run.target, "since": run.started_at,
                       "listen": s.get("listen"), "keys": bool(s.get("keys")),
                       "keys_file": s.get("keys_file"),
                       "stdio": s.get("transport") == "stdio",
                       # T2-2: credential-free remote backends, for one-click sign-in.
                       "remote_backends": s.get("remote_backends") or []}
    return out


# ----------------------------------------------------------------------------------- the monitor

@dataclass(frozen=True)
class MonitorWord:
    state: str            # RUNNING, NOT_RUNNING or CANNOT_TELL
    short: str            # for a header or a chip: "monitor running"
    chip: str             # "ok" or "warn"
    why: str = ""         # for CANNOT_TELL: the registry's own error

    @property
    def running(self) -> bool:
        return self.state == RUNNING


def monitor_word(mon: dict[str, Any] | None) -> MonitorWord:
    """The answer for `panel.monitor_status()`'s dict (or `monitor_running()`'s). `running` must
    be exactly True or False to be an answer; None, or a dict that never asked, is "cannot tell".
    Rows in the monitor's store say what it once checked, never that it is running now."""
    mon = mon if isinstance(mon, dict) else {}
    running = mon.get("running")
    if running is True:
        return MonitorWord(RUNNING, "monitor running", "ok")
    if running is False:
        return MonitorWord(NOT_RUNNING, "monitor not running", "warn")
    return MonitorWord(CANNOT_TELL, "cannot tell whether the monitor is running", "warn",
                       str(mon.get("runs_error") or mon.get("error") or ""))


# ----------------------------------------------------------------------------------- the gateway

#: FOUNDER "yes" 8 Dec 2026 (lapse words): every user-facing string changed here. The renewal-due
#: title and sentences (11 Dec 2026) are PROPOSED, in the founder's two names.
#: The gateway's states. Two facts folded: is one running (yes / no / cannot tell) and what the
#: licence lets a running one do (enforce / pass everything through / could not be checked).
ENFORCING = "live and enforcing"
#: Kept for readers of old records: since 8 Dec 2026 (docs/design-licence-lapse-2026-12-08.md) a
#: lapse keeps the gateway enforcing, so no state below returns PASSING.
PASSING = "live but passing every call through"
LIVE_UNCHECKED = "live, licence could not be checked"
OFF_LAPSED = "not running, licence lapsed"
OFF = "not running"
UNKNOWN = "cannot tell"

#: What the free guard hook still does when the gateway enforces nothing, by `status.hook_cover`
#: ("all" / "some" / "none"; "some" also covers "could not be told", so it claims only the agents
#: the hook is installed on). The gateway is not the only check on a machine; "your agents are not
#: protected" was said with the hook on 3 of 5 agents.
_HOOK_STILL = {
    "all": "The free guard hook still checks calls on every agent here.",
    "some": "The free guard hook still checks calls for the agents it is installed on.",
    "none": "No guard hook is installed here either, so nothing checks a call "
            "(run `mcpgawk` to add the hook).",
}


@dataclass(frozen=True)
class GatewayState:
    state: str
    running: str          # RUNNING, NOT_RUNNING or CANNOT_TELL
    short: str            # for a chip: "gateway running — allowlists enforced"
    chip: str             # "ok", "warn" or "bad"
    alarm: bool           # True only when calls ARE passing through a live gateway unenforced
    title: str = ""       # the banner's bold words; "" when there is nothing to warn of
    body: str = ""        # the banner's sentence(s), plain text
    hook: str = ""        # what the guard hook still does; set when the licence has lapsed
    lapse: str | None = None   # "grace", "ended" or None
    #: The refusal date (ISO) while a lapsed paid licence is still renew-due: until then nothing
    #: paid is off (spec-licence-lapse-degradation, build step 5). None otherwise.
    renew_by: str | None = None
    why: str = ""         # the error behind a "cannot tell" / "could not check"

    @property
    def live(self) -> bool:
        return self.running == RUNNING

    @property
    def offers_subscription(self) -> bool:
        return self.lapse is not None


#: THE one renewal destination (wording review 11 Dec, I-3): the Lemon Squeezy checkout the site's
#: /subscribe redirects to, one of the places the price may appear. "Renew" for a lapse,
#: "Subscribe" only for someone who never paid.
SUBSCRIBE_URL = "https://mcp.gawk.dev/subscribe"
#: Where a PAID customer renews (FOUNDER 11 Dec: renewal continues the earlier subscription, never a
#: new purchase). The site redirects it to the payment provider's customer portal, so it outlives a
#: provider change.
RENEW_URL = "https://mcp.gawk.dev/renew"


def _due_title(renew_by: str) -> str:
    """FOUNDER 11 Dec 2026: "renewal due" is always said with the date refusals start (the body
    beside the title names it: "Everything keeps working until {renew_by}")."""
    return "Licence renewal due"


def _ended_words(lapse: str, renew_by: str | None = None) -> str:
    if lapse == "lapsed" and renew_by:
        return f"your licence renewal is due (everything keeps working until {renew_by})"
    if lapse == "lapsed":
        return "your licence has lapsed"
    return "your trial has ended" + ("" if lapse == "ended" else " (the grant is still valid)")


def _renew(lapse: str) -> str:
    return "renew" if lapse == "lapsed" else "subscribe"


def gateway_state(gw: dict[str, Any] | None, hook: str | None = None) -> GatewayState:
    """The answer for `panel.gateway_status()`'s dict (or `gateway_facts()`'s). `hook` is
    `status.hook_cover`'s "all" / "some" / "none" (None = not read, said as "some").

    The alarm, "passing every call through and enforcing NOTHING", is for a gateway that is LIVE
    on a lapsed licence, and nothing else. Every serve mode (single, fleet, stdio, http) opens an
    enforce run row before it takes a call (enforce/cli.py `_run_proxy`), so liveness is known from
    the registry; an old audit trail proves a gateway once ran, not that one is passing calls now,
    and is not used. With no gateway running a lapsed licence is still said, as what it is."""
    gw = gw if isinstance(gw, dict) else {}
    live = gw.get("live")
    lapse = gw.get("unprotected") if gw.get("unprotected") in ("grace", "ended", "lapsed") else None
    lic_err = str(gw.get("licence_error") or "")
    runs_err = str(gw.get("runs_error") or "")
    renew_by = gw.get("renew_by") if lapse == "lapsed" and isinstance(gw.get("renew_by"), str) else None
    hook_words = _HOOK_STILL.get(hook or "some", _HOOK_STILL["some"])
    if live:
        if lapse:
            ended = _ended_words(lapse, renew_by)
            # PROPOSED (wording review 11 Dec, I-7): while renewal is due the title says so, with
            # the date, as the CLI does; "Licence lapsed" only once it has.
            return GatewayState(
                ENFORCING, RUNNING,
                "gateway running — allowlists enforced; " + ended,
                "warn", False, _due_title(renew_by) if renew_by else ended[0].upper() + ended[1:],
                "The gateway keeps checking every call against what you approved. "
                + (f"Everything keeps working until {renew_by}; from then, no new servers can be "
                   "added to it until you renew." if renew_by else
                   f"No new servers can be added to it until you {_renew(lapse)}."),
                hook_words, lapse, renew_by=renew_by)
        if lic_err:
            return GatewayState(
                LIVE_UNCHECKED, RUNNING,
                "gateway running — could not check the licence",
                "warn", False, "Could not check the licence",
                f"({lic_err}). A running gateway checks every call against what you approved "
                "whatever the licence state. `mcpgawk enforce status` shows the licence state.",
                why=lic_err)
        return GatewayState(ENFORCING, RUNNING, "gateway running — allowlists enforced", "ok",
                            False)
    if not runs_err and "live" not in gw:
        # Nobody read the registry (the panel's collect failed, or a caller passed no facts):
        # that is "cannot tell" too, as `monitor_word` reads a dict with no `running`.
        runs_err = "its state was not read" + (f" ({gw['error']})" if gw.get("error") else "")
        body = "the gateway's state could not be read" + (f": {gw['error']}" if gw.get("error")
                                                          else "")
        unread = True
    else:
        body = f"the run registry is unreadable: {runs_err}"
        unread = False
    if runs_err:
        if lapse:
            ended = _ended_words(lapse, renew_by)
            body += (f". {ended[0].upper()}{ended[1:]}: a gateway, if one is up, keeps checking "
                     "calls against what you approved")
        if lic_err:
            body += f". mcpgawk also could not check the licence ({lic_err})"
        return GatewayState(
            UNKNOWN, CANNOT_TELL,
            "cannot tell whether a gateway is running — "
            + ("its state could not be read" if unread else "the run registry is unreadable"),
            "warn", False, "Cannot tell whether a gateway is running", body,
            lapse=lapse, why=runs_err)
    if lapse:
        # "nothing narrows what an agent may call" is about the gateway being off, true in every
        # licence state, so it stays beside the licence words (wording review I-7).
        return GatewayState(
            OFF_LAPSED, NOT_RUNNING,
            "gateway not running — " + _ended_words(lapse, renew_by)
            + "; nothing narrows what an agent may call",
            "warn", False,
            _due_title(renew_by) if renew_by else
            ("Licence lapsed" if lapse == "lapsed" else "Trial ended"),
            ("No gateway is running on this machine. A gateway started now checks calls against "
             f"what you approved. Everything keeps working until {renew_by}; from then, it takes "
             "no new servers until you renew." if renew_by else
             _ended_words(lapse) + ", and no gateway is running on this machine. A gateway "
             "started now checks calls against what you approved, but takes no new servers until "
             "you " + _renew(lapse) + "."),
            hook_words, lapse, renew_by=renew_by)
    if lic_err:
        return GatewayState(
            OFF, NOT_RUNNING, "gateway not running — nothing narrows what an agent may call",
            "warn", False, "Could not check the licence",
            f"({lic_err}). No gateway is running on this machine. `mcpgawk enforce status` shows "
            "the licence state.", why=lic_err)
    return GatewayState(OFF, NOT_RUNNING,
                        "gateway not running — nothing narrows what an agent may call", "warn",
                        False)


def gateway_trail_words(gs: GatewayState, audit_present: bool) -> tuple[str, bool]:
    """`(words, warn)` for the gateway's audit trail beside a gateway in state `gs`. An absent
    trail is nothing wrong when no gateway runs, and is a warning under one that does: Trust's
    green chip read "gateway trail absent" as a pass (W17)."""
    if gs.live:
        return (("gateway trail present", False) if audit_present
                else ("gateway running with NO audit trail", True))
    if gs.running == CANNOT_TELL:
        return (("gateway trail present" if audit_present else "no gateway trail on this machine"),
                False)
    return (("gateway trail present (no gateway running now)", False) if audit_present
            else ("no gateway running, so no gateway trail", False))
