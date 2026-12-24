"""Four separate checks for this machine: is the guard set up, and is it really working.

FOUNDER 2026-12-07 chose "1 and 2" from docs/research-codetelemetry-rollout-inspiration-2026-12-07.md;
this is item 2. FOUNDER "yes" 7 Dec 2026: the tick names, their states and every
word below.

  a. managed_file   for each agent the organisation's file can cover (Claude Code, Codex): our hook
                    is in that agent's managed settings and its command can run (the same readers
                    status uses: managed_policy and guard._still_runs);
  b. hook_fired     the call log has a row from that agent since the file was placed. A row does not
                    say which copy of the hook wrote it, so this says "a call was checked", nothing more;
  c. approved_list  the organisation's signed list is here, verifies and has not expired, accepted
                    exactly as the hook and the machine report accept it (org_sign.accept_catalogue,
                    stored=True);
  d. report_reached the last report reached the organisation (org_send's own record).

Each tick is True, False, or None (does not apply: no organisation here, for c and d). Each carries
when it was last true. For b and d that time is the evidence itself (the row, the last report sent);
for a and c it is what `remember` wrote the last time the 15-minute send found them true, and
"not recorded" when nothing was written. A time is never guessed.

Read-only, except `remember` (one file, org-ticks.json beside the store). The machine report carries
states and times only: never a path, a server name or a tool.
"""
from __future__ import annotations

import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

#: The agents an organisation's managed file can cover (org_managed: --agent claude-code | codex).
AGENTS = (("claude-code", "Claude Code", "claude"), ("codex", "Codex", "codex"))
#: How many call-log rows tick b reads, most recent first.
ROW_SCAN = 20000
FILE_NAME = "org-ticks.json"

#: Windows opens a file in TEXT mode unless asked: os.write then turns every "\n" byte into "\r\n".
_BINARY = getattr(os, "O_BINARY", 0)


def _iso(ts: float | None) -> str | None:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts)) if ts else None


def _epoch(text: Any) -> float | None:
    """A call-log or recorded time ("2026-12-07T14:02:00Z") as seconds; None when unreadable."""
    import calendar
    try:
        return float(calendar.timegm(time.strptime(str(text)[:19], "%Y-%m-%dT%H:%M:%S")))
    except (ValueError, TypeError):
        return None


def _path() -> Path:
    from . import history                          # the ONE module that knows where the store is
    return Path(history.default_path()).with_name(FILE_NAME)


#: Key prefix in org-ticks.json: when mcpgawk set an agent's own hook up for the organisation.
SET_UP_KEY = "hook_set_up:"


def _set_up_line(label: str, when: str) -> str:
    # APPROVED wording: FOUNDER 8 Dec 2026 "yes it is fine". One factual line.
    return (f"mcpgawk set up {label}'s guard hook for your organisation{when}: if it fails to "
            f"start, the call is now blocked.")


def set_hooks_up_for_organisation() -> list[str]:
    """guard.set_up_for_organisation, and remember when (org-ticks.json, never in the machine
    report). One line per agent rewritten, [] when nothing needed it. Never raises."""
    try:
        from . import guard
        done = guard.set_up_for_organisation()
    except Exception:                              # noqa: BLE001
        return []
    if not done:
        return []
    now_iso = _iso(time.time())
    try:
        doc = recorded()
        for adapter in done:
            doc[f"{SET_UP_KEY}{adapter.key}"] = now_iso or ""
        p = _path()
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_name(p.name + f".{os.getpid()}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _BINARY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, sort_keys=True)
        os.replace(tmp, p)
    except Exception:                              # noqa: BLE001 - a lost time is not a verdict
        pass
    return [_set_up_line(a.label, "") for a in done]


def recorded() -> dict[str, str]:
    try:
        doc = json.loads(_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {k: v for k, v in doc.items() if isinstance(k, str) and isinstance(v, str)} \
        if isinstance(doc, dict) else {}


# ------------------------------------------------------------------------------------- tick a #

def _placed_at(where: str) -> float | None:
    """When a managed file was last written; None for a source that is not a file (a device
    management profile, remote settings)."""
    p = Path(where)
    try:
        return p.stat().st_mtime if p.is_absolute() and p.is_file() else None
    except OSError:
        return None


def _found(agent: str) -> list[tuple[str, list[str], bool]]:
    """(where, our commands there, pinned on) for each source that carries OUR hook for `agent`."""
    from . import managed_policy
    try:
        if agent == "codex":
            return [(w, c, p) for w, c, p in managed_policy._codex_hooks_by_source() if c]
        return [(w, c, True) for w, c in managed_policy._our_hooks_by_source() if c]
    except Exception:                              # noqa: BLE001 - unreadable is not in place
        return []


def _agents_here() -> list[tuple[str, str, str]]:
    """The agents to check: each one on this machine or covered by a managed file; Claude Code
    when neither."""
    from . import agents
    out = []
    for key, name, fmt in AGENTS:
        adapter = agents.ADAPTERS.get(key)
        on_machine = adapter is not None and adapter.config.parent.is_dir()
        if on_machine or _found(key):
            out.append((key, name, fmt))
    return out or [AGENTS[0]]


def _print_command(agent: str) -> str:
    return "mcpgawk org managed-files --print" + (" --agent codex" if agent == "codex" else "")


def managed_file(agent: str, name: str) -> dict[str, Any]:
    from . import guard
    found = _found(agent)
    tick: dict[str, Any] = {"agent": agent, "placed_at": None, "where": [w for w, _c, _p in found]}
    times = [t for t in (_placed_at(w) for w, _c, _p in found) if t]
    if times:
        tick["placed_at"] = _iso(max(times))
    if not found:
        tick.update(state="missing", ok=False,
                    detail=f"no managed file carries mcpgawk's guard hook for {name}.",
                    fix=f"an administrator places it: {_print_command(agent)}")
    elif not any(p for _w, _c, p in found):
        tick.update(state="not-pinned", ok=False,
                    detail=f"the {name} file carries the hook but does not set hooks = true, so a "
                           f"user who turned hooks off runs none.",
                    fix="add hooks = true to the [features] table of that requirements.toml")
    elif not all(guard._still_runs(c) for _w, cmds, p in found if p for c in cmds):
        tick.update(state="not-runnable", ok=False,
                    detail=f"the {name} file is in place, but the Python or hook script it names "
                           f"is gone, so the hook cannot run.",
                    fix=f"keep mcpgawk installed where the file says, or place it again: "
                        f"{_print_command(agent)}")
    else:
        tick.update(state="in-place", ok=True,
                    detail=f"the {name} managed file carries mcpgawk's guard hook and it can run.",
                    fix=None)
    return tick


# ------------------------------------------------------------------------------------- tick b #

def _rows() -> list[dict[str, Any]]:
    from . import spool
    try:
        return spool.read(limit=ROW_SCAN)
    except Exception:                              # noqa: BLE001 - no rows is said, not raised
        return []


def hook_fired(agent: str, name: str, file_tick: dict[str, Any],
               rows: list[dict[str, Any]]) -> dict[str, Any]:
    tick: dict[str, Any] = {"agent": agent}
    if not file_tick.get("ok"):
        tick.update(state="waits-on-file", ok=False, last_true=None,
                    detail=f"cannot be checked until the {name} managed file is in place and runnable.",
                    fix=file_tick.get("fix"))
        return tick
    since = _epoch(file_tick.get("placed_at"))
    latest = None
    for row in rows:                               # most recent first
        if row.get("adapter") != agent:
            continue
        at = _epoch(row.get("ts"))
        if at is not None and (since is None or at >= since):
            latest = at
            break
    if latest is not None:
        after = "since the file was placed" if since is not None else \
            "(when the managed hook was placed is not known)"
        tick.update(state="fired", ok=True, last_true=_iso(latest),
                    detail=f"the guard hook checked a {name} call {after}.", fix=None)
    else:
        tick.update(state="not-fired", ok=False, last_true=None,
                    detail=f"the call log has no {name} call since the file was placed.",
                    fix=f"start a new {name} session and make one MCP call; a session that was "
                        f"already open does not load the file")
    return tick


# ------------------------------------------------------------------------------------- tick c #

def _no_organisation() -> bool:
    """No organisation on this machine: no organisation anchor at all, and not joined."""
    from . import org
    try:
        from .org_trust import read_org_anchor
        absent = read_org_anchor().status == "absent"
    except Exception:                              # noqa: BLE001
        absent = True
    return absent and org.joined() is None


NO_ORGANISATION = "there is no organisation on this machine, so this does not apply."


def now() -> datetime:
    """THE clock for the list checks here (licence lapse N8): tests replace it."""
    return datetime.now(timezone.utc)


def _clock() -> datetime:
    return now()


def approved_list(now: datetime | None = None) -> dict[str, Any]:
    if _no_organisation():
        return {"state": "no-organisation", "ok": None, "detail": NO_ORGANISATION, "fix": None}
    when = now if now is not None else _clock()
    from . import org_catalogue, org_sign
    from .org_trust import read_org_anchor
    anchor = read_org_anchor()
    if anchor.status == "absent":
        return {"state": "no-anchor", "ok": False,
                "detail": "this machine joined an organisation, but the organisation set-up that "
                          "device management installs is not here, so no signed list can apply.",
                "fix": "your administrator installs it with device management"}
    if anchor.status != "trusted":
        return {"state": "anchor-untrusted", "ok": False,
                "detail": f"this machine's organisation set-up cannot be trusted "
                          f"({anchor.why or anchor.status}).",
                "fix": "ask your IT team to reinstall it"}
    try:
        held = json.loads(org_catalogue._catalogue_file().read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"state": "no-list", "ok": False,
                "detail": "no approved list from your organisation is stored here yet.",
                "fix": "it arrives with the next report: mcpgawk org send"}
    except (OSError, ValueError):
        return {"state": "unreadable", "ok": False,
                "detail": "the stored approved list cannot be read.",
                "fix": "it is replaced with the next report: mcpgawk org send"}
    v = org_sign.accept_catalogue(held, anchor, seen=None, now=when, stored=True)
    version = v.seen.version if v.ok and v.seen else None
    if not v.ok:
        return {"state": "refused", "ok": False, "code": v.code,
                "detail": f"the stored approved list does not verify ({v.why}).",
                "fix": "an approver signs a new one: mcpgawk org sign"}
    if v.code == "grace":
        return {"state": "expired", "ok": False, "version": version, "expires_at": v.expires_at,
                "detail": f"approved list version {version} expired on {v.expires_at[:10]}; "
                          f"approved tools keep working until {v.grace_ends[:10]}.",
                "fix": "an approver signs it again: mcpgawk org sign --renew"}
    return {"state": "current", "ok": True, "version": version, "expires_at": v.expires_at,
            "detail": f"approved list version {version} verifies and is valid until "
                      f"{v.expires_at[:10]}.", "fix": None}


# ----------------------------------------------------------------------- the list's expiry #
# Licence lapse slice 4 (docs/design-licence-lapse-2026-12-08.md, decision 3): `org status` says when
# the stored list expires and from when every call is blocked (expiry + org_sign.GRACE).

def list_expiry(now: datetime | None = None) -> dict[str, Any] | None:
    """The stored list's dates, only for a list THIS machine's anchor verifies; None otherwise.
    state: "current", "grace" (expired, inside the grace) or "past-grace". A list past its grace no
    longer verifies at `now`, so it is checked as at the second before its expiry: the dates are
    said only for a list the organisation really signed."""
    when = now if now is not None else _clock()
    from datetime import timedelta
    from . import org_catalogue, org_sign
    from .org_trust import read_org_anchor
    try:
        anchor = read_org_anchor()
        held = json.loads(org_catalogue._catalogue_file().read_text(encoding="utf-8"))
    except Exception:                              # noqa: BLE001 - no list, nothing to say
        return None
    v = org_sign.accept_catalogue(held, anchor, seen=None, now=when, stored=True)
    state = "grace" if v.ok and v.code == "grace" else "current"
    if not v.ok:
        if v.code != "expired":
            return None
        try:
            expires = org_sign._when(held["catalogue"]["expires_at"])
        except (KeyError, TypeError):
            return None
        if expires is None:
            return None
        v = org_sign.accept_catalogue(held, anchor, seen=None, now=expires - timedelta(seconds=1),
                                      stored=True)
        if not v.ok:
            return None
        state = "past-grace"
    return {"state": state, "version": v.seen.version if v.seen else None,
            "expires_at": v.expires_at, "grace_ends": v.grace_ends}


def _day(iso: str) -> str:
    """"3 Mar 2027" (no %-d: Windows has none)."""
    from . import org_sign
    d = org_sign._when(iso)
    return f"{d.day} {d:%b %Y}" if d else iso[:10]


#: FOUNDER "yes" 8 Dec 2026 (lapse words): said under the existing
#: "agreement is past its renewal date" line when the last reply said `expired` and a list is here.
#: FOUNDER "yes" 8 Dec 2026 (re-sign words); "extend it unchanged" replaced on FOUNDER decision 5
#: (13 Dec 2026): a renewal may leave servers out. Exact words (W104):
#: FOUNDER "yes approve all with the later end date change" (23 Dec 2026); "for longer" became "with a later end date".
LAPSED_KEEPS_THE_LIST = ("Until your organisation renews, no new approved list can be signed; "
                         "this machine keeps using the one it has, and an approver can sign it "
                         "again with a later end date, with no new approvals: "
                         "`mcpgawk org sign --renew`.")
#: The same, when the list is past its grace: nothing is "kept using" any more (decision 3's end state).
#: FOUNDER "yes" 8 Dec 2026 (re-sign words).
LAPSED_PAST_THE_GRACE = ("Until your organisation renews, no new approved list can be signed. An "
                         "approver can sign the list again with a later end date, with no new "
                         "approvals "
                         "(`mcpgawk org sign --renew`), and calls run again.")


def expiry_words(e: dict[str, Any], cover: str | None) -> str:
    """The list's expiry and the day every call is blocked, said only as far as a guard hook is
    installed (hold.blocked_here, the cover rule, FOUNDER 7 Dec 2026). "blocked" is the word the
    hook's own hold already uses (org_mode: "Every MCP call is blocked until an approver signs a
    new one")."""
    from . import hold, org_sign
    # FOUNDER "yes" 8 Dec 2026 (lapse words): every sentence below.
    v, exp, grace = e["version"], _day(e["expires_at"]), _day(e["grace_ends"])
    days = org_sign.GRACE.days
    at = "every call to an MCP server is blocked"
    no_hook = "no call is blocked, because no guard hook is installed here (run `mcpgawk` to add it)"
    if e["state"] == "current":
        words = (f"Approved list version {v} expires on {exp}; after {grace} {at} until an "
                 f"approver signs a new one.")
        lead = f"Approved list version {v} expires on {exp}, with {days} days' grace to {grace}"
        return hold.blocked_here(words, cover, at=at, none=f"{lead}; {no_hook}.",
                                 other=f"{lead}; mcpgawk cannot say here which calls are blocked "
                                       f"after that.")
    if e["state"] == "grace":
        words = (f"Approved list version {v} expired on {exp}; approved tools keep working until "
                 f"{grace}, then {at} until an approver signs a new one.")
        lead = f"Approved list version {v} expired on {exp}; its {days} days' grace ends on {grace}"
        return hold.blocked_here(words, cover, at=at, none=f"{lead}; {no_hook}.",
                                 other=f"{lead}; mcpgawk cannot say here which calls are blocked "
                                       f"after that.")
    lead = f"Approved list version {v} expired on {exp} and its {days} days' grace ended on {grace}"
    return hold.blocked_here(f"{lead}, so {at} until an approver signs a new one.", cover, at=at,
                             none=f"{lead}; {no_hook}.",
                             other=f"{lead}; mcpgawk cannot say here which calls are blocked.")


def past_grace_words(cover: str | None, now: datetime | None = None) -> str:
    """What replaces "Protection here is unchanged" once the stored list is past its grace (no final
    full stop, so it fits where that clause stood); "" before then, or when no list verifies.
    FOUNDER "yes" 8 Dec 2026 (lapse words): these words."""
    try:
        e = list_expiry(now)
    except Exception:                              # noqa: BLE001 - say nothing rather than guess
        return ""
    if not e or e["state"] != "past-grace":
        return ""
    from . import hold
    lead = f"Your approved list's grace ended on {_day(e['grace_ends'])}"
    at = "every call to an MCP server is blocked"
    said = hold.blocked_here(
        f"{lead}, so {at} until an approver signs a new one", cover, at=at,
        none=f"{lead}; no call is blocked, because no guard hook is installed here "
             f"(run `mcpgawk` to add it)",
        other=f"{lead}; mcpgawk cannot say here which calls are blocked")
    # No final full stop, so it fits where "Protection here is unchanged" stood (COVER_PERSONAL
    # ends on the approved sentence's own).
    return said[:-1] if said.endswith(".") else said


# ------------------------------------------------------------------------------------- tick d #

def report_reached() -> dict[str, Any]:
    if _no_organisation():
        return {"state": "no-organisation", "ok": None, "last_true": None,
                "detail": NO_ORGANISATION, "fix": None}
    from . import org, org_send
    st = org_send.state() if org.joined() is not None else {}
    last = _iso(float(st["last_sent"])) if st.get("last_sent") else None
    tick: dict[str, Any] = {"last_true": last}
    if org.joined() is None:
        tick.update(state="not-joined", ok=False,
                    detail="this machine has not joined your organisation, so it sends no report.",
                    fix="it joins by itself at the next check: mcpgawk org send"
                    if org_send.managed_enrolment_key() else "mcpgawk org join")
    elif st.get("result") == "sent":
        tick.update(state="reached", ok=True, detail="the last report reached your organisation.",
                    fix=None)
    elif not st:
        tick.update(state="never-sent", ok=False, detail="no report has been sent yet.",
                    fix="mcpgawk org send")
    elif st.get("result") == "refused":
        # The short forms, with this machine's id put in: the token words (spec slice e, T7/T9 and
        # E4) name `plane machines readmit <id12>`, and the raw table carried a literal {id12}.
        tick.update(state="refused", ok=False,
                    detail=org_send._REFUSALS.get(str(st.get("refusal")),
                                                  "the last report was not accepted.")
                    .replace("{id12}", org_send._id12()),
                    fix=None)                      # the refusal's own words say what to do
    elif st.get("result") == "another-copy":
        tick.update(state="another-copy", ok=False, detail=org_send.another_copy_words(), fix=None)
    elif st.get("result") == "no-plane":
        tick.update(state="no-plane", ok=False, detail=org_send.NO_PLANE,
                    fix="your administrator sets it up with device management")
    else:
        tick.update(state="not-reached", ok=False,
                    detail="the last report could not reach your organisation or was not accepted.",
                    fix="check this machine can reach your organisation's plane, then run "
                        "mcpgawk org send")
    return tick


# -------------------------------------------------------------------------------- all of them #

def ticks(now: datetime | None = None) -> dict[str, Any]:
    """The four ticks for this machine, as it stands `now` (default: the clock). Read-only."""
    when = now if now is not None else _clock()
    seen = recorded()
    now_iso = _iso(when.timestamp())
    rows = _rows()
    files, fired = [], []
    for agent, name, _fmt in _agents_here():
        a = managed_file(agent, name)
        a["last_true"] = now_iso if a["ok"] else seen.get(f"managed_file:{agent}")
        files.append(a)
        fired.append(hook_fired(agent, name, a, rows))
    c = approved_list(now=when)
    c["last_true"] = now_iso if c["ok"] else seen.get("approved_list")
    return {"managed_file": files, "hook_fired": fired, "approved_list": c,
            "report_reached": report_reached()}


def remember(t: dict[str, Any] | None = None) -> dict[str, Any]:
    """Write when ticks a and c were last true (the 15-minute send calls this). Never raises."""
    t = t if t is not None else ticks()
    try:
        doc = recorded()
        for a in t["managed_file"]:
            if a.get("ok"):
                doc[f"managed_file:{a['agent']}"] = a["last_true"]
        if t["approved_list"].get("ok"):
            doc["approved_list"] = t["approved_list"]["last_true"]
        p = _path()
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_name(p.name + f".{os.getpid()}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _BINARY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, sort_keys=True)
        os.replace(tmp, p)
    except Exception:                              # noqa: BLE001 - a lost time is not a verdict
        pass
    return t


#: What the machine report carries of each tick: states and times, never a path or a sentence.
_REPORT_KEYS = ("agent", "state", "ok", "last_true", "placed_at", "version", "expires_at")


def for_report(t: dict[str, Any] | None = None) -> dict[str, Any]:
    t = t if t is not None else ticks()

    def keep(d: dict[str, Any]) -> dict[str, Any]:
        return {k: d[k] for k in _REPORT_KEYS if k in d}
    return {"managed_file": [keep(a) for a in t["managed_file"]],
            "hook_fired": [keep(b) for b in t["hook_fired"]],
            "approved_list": keep(t["approved_list"]), "report_reached": keep(t["report_reached"])}


def _when(iso: str | None) -> str:
    at = _epoch(iso)
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(at)) if at else ""


def lines(t: dict[str, Any] | None = None) -> list[str]:
    """The printed checks, one per tick and agent, the failing ones with their fix."""
    t = t if t is not None else ticks()
    names = dict((k, n) for k, n, _f in AGENTS)
    rows: list[tuple[str, str, dict[str, Any]]] = []
    for a, b in zip(t["managed_file"], t["hook_fired"]):
        rows.append(("a", f"{names[a['agent']]} managed file", a))
        rows.append(("b", f"{names[b['agent']]} hook in a real session", b))
    rows.append(("c", "Approved list", t["approved_list"]))
    rows.append(("d", "Last report", t["report_reached"]))
    out = ["  checks on this machine, each on its own:"]
    for kind, title, tick in rows:
        ok = tick.get("ok")
        text = f"    {({True: '✓', False: '✗', None: '–'})[ok]} {title}: {tick['detail']}"
        if tick.get("placed_at"):
            text += f" Placed {_when(tick['placed_at'])}."
        last = tick.get("last_true")
        if ok is None or tick.get("state") == "waits-on-file":
            pass                                   # does not apply, or cannot be told yet
        elif ok and kind in ("a", "c"):
            text += " Last true: now."
        elif last:
            text += f" Last true: {_when(last)}."
        else:
            text += " Last true: not recorded." if kind in ("a", "c") else " Last true: never."
        out.append(text)
        if ok is False and tick.get("fix"):
            out.append(f"      Fix: {tick['fix']}.")
    # What mcpgawk did by itself: an agent's own hook set up for the organisation (FOUNDER 8 Dec
    # 2026). Read from org-ticks.json, so a rewrite the 15-minute check made is still said here; said
    # only while it is still true (organisation machine, that agent's hook working).
    out.extend("  " + line for line in _set_up_lines())
    return out


def _set_up_lines() -> list[str]:
    try:
        from . import agents, guard
        if guard.install_mode() != "organisation":
            return []
        said = []
        for key, at in sorted(recorded().items()):
            if not key.startswith(SET_UP_KEY):
                continue
            adapter = agents.ADAPTERS.get(key[len(SET_UP_KEY):])
            if adapter is None or guard.hook_health_for(adapter) != "ok":
                continue
            when = _when(at)
            said.append(_set_up_line(adapter.label, f" on {when}" if when else ""))
        return said
    except Exception:                              # noqa: BLE001 - say nothing rather than guess
        return []
