"""The 15-minute job looks again at approved servers (spec plane phase 2, item B).

`guard watch` runs every 15 minutes in the developer's own account. On a laptop with a TRUSTED
organisation anchor it gains one step: look again at servers whose last sighting is getting old,
so a changed server shows up within hours without anyone acting. No new process, no privilege.

WHICH SERVERS (review blocker 3: nothing is started that nobody consented to). All must hold:
  1. the server's organisation id is on the signed list this laptop holds, verified against the
     anchor exactly as the hook verifies it (`org_mode.decide_call`);
  2. its entry comes from a settings file in the account's own home that an agent reads for every
     project (`discover.home_level_identities`), never from a project folder;
  3. for a LOCAL server, its launch line has the digest a person's scan left on the store entry
     (`history.LAUNCH_KEY`). A changed command waits for a person;
  4. it is not run through `wrap` (those are looked at whenever they are used);
  5. its last sighting is older than INTERVAL.
A REMOTE server is connected to, never started: rules 1, 2 and 5 only.

Unknown id, unknown origin, unknown earlier command, unreadable time: each is "do not start".
At most MAX_PER_PASS looks in one pass. A look that fails records nothing in the store and is
tried again after INTERVAL, not on every pass.

WHAT THIS DOES NOT DO. The record it writes is still the developer's own file: nothing here
protects it from a developer who rewrites it (case N11, a stated limit).

The top of this module imports the standard library only, and `job_covers` uses nothing else: the
guard hook's organisation decision may load this file by path to choose its words (S32).
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, NamedTuple

#: THE GATE (founder decision D3: "shipped on only if the measurement passes its mark").
#: False: the job starts NO local server by itself; remote servers are still looked at, since
#: that starts nothing. It stays False until the START-RATE MEASUREMENT has been run on real
#: servers (spec item B, "To measure on real machines before any claim": the founder's own
#: configuration, from the job's own environment, on macOS, Windows and one Linux). PASS MARK,
#: set before measuring: nine in ten of the servers a person's scan can look at are also looked
#: at by the job, and no browser window or keychain prompt appears. Measured so far: this
#: repository's fixture servers only. Real servers: UNMEASURED.
#: A constant in the code on purpose: never an environment variable, never a file a developer
#: can write (non-negotiable 8).
UNATTENDED_LOCAL_START = False

#: A server is looked at again once its last sighting is older than this (approved 25 Dec 2026 (the founder's "yes", plan D31), D3).
INTERVAL = timedelta(hours=6)

#: Looks per pass, so a laptop waking from sleep does not start everything at once (N9).
MAX_PER_PASS = 2

#: Beside the history store: which records the job covers (for the hook's words, S32) and which
#: looks failed and when (N7). The developer's own file. It decides no call and starts nothing:
#: a forged one changes a sentence, or delays or hastens a look that every rule above still gates.
STATE_FILE = "org-rescan.json"

#: `job_covers` believes the file only this long after the pass that wrote it: a job that was
#: removed (N10) must not leave "It does so automatically" standing. By the build, approved 25 Dec 2026 (the founder's "yes", plan D31), not in
#: the spec: four missed passes.
COVER_FRESH = timedelta(hours=1)

#: S31, `mcpgawk status`, per server (in the spec; approved 25 Dec 2026 (the founder's "yes", plan D31)).
S31_COMMAND_CHANGED = ("mcpgawk did not look at {server} again by itself: its command has changed "
                       "since you last scanned it. Run mcpgawk scan.")

#: The same for a remote server, whose address the job would otherwise contact with this
#: machine's stored sign-in (approved 25 Dec 2026 (the founder's "yes", plan D31); not in the spec, review 25 Dec 2026, L5). Also true of a
#: server scanned before the digest existed: nothing was recorded.
S31_ADDRESS_CHANGED = ("mcpgawk did not look at {server} again by itself: its address or its headers "
                       "are not what your last scan recorded. Run mcpgawk scan.")

#: S32, the hook's "not seen" hold for a server the job does not cover: a project entry, a changed
#: command, never scanned (in the spec; approved 25 Dec 2026 (the founder's "yes", plan D31)). The whole sentence, as org_guard would say it.
S32_NOT_COVERED = ("mcpgawk is blocking {server}.{tool}: this laptop has not checked this server "
                   "yet. Run mcpgawk scan to check it.")
#: The same, as the reason alone, for `org_guard._hold`, which adds the first and last words.
S32_NOT_COVERED_WHY = "this laptop has not checked this server yet. Run mcpgawk scan to check it."

#: S34, the guide (PROPOSED in the spec).
S34_GUIDE = ("On a managed laptop mcpgawk looks again at each approved server about every six "
             "hours, by starting it briefly in the developer's own account. It starts only servers "
             "your organisation approved, from the developer's own settings, with the command it "
             "saw last time. This keeps the laptop's picture fresh. It does not protect that "
             "picture from a developer who edits it.")

# Why an entry is, or is not, looked at.
DUE, FRESH, TRIED = "due", "fresh", "tried"
WRAPPED, PROJECT, UNKNOWN_ID, NOT_ON_LIST = "wrapped", "project-or-unknown-origin", "unknown-id", "not-on-list"
NEVER_SEEN, COMMAND_CHANGED, GATE_OFF = "never-seen", "command-changed", "gate-off"
#: The job covers these: every rule holds but, at most, the time. NOT a record whose last look
#: failed (TRIED): while every look fails, nothing looks at it "automatically".
COVERED = (DUE, FRESH)


class Candidate(NamedTuple):
    name: str                    # the config name
    entry: dict[str, Any]
    key: str | None              # the one store record this name answers to
    local: bool
    why: str
    last: datetime | None = None


def _utc(text: Any) -> datetime | None:
    if not isinstance(text, str):
        return None
    try:
        when = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def state_path(store_path: "str | os.PathLike") -> Path:
    return Path(store_path).with_name(STATE_FILE)


def _load_state(store_path: "str | os.PathLike", read=None) -> dict[str, Any]:
    try:
        p = state_path(store_path)
        doc = json.loads(read(p) if read is not None else p.read_text(encoding="utf-8"))
    except Exception:                               # noqa: BLE001 - absent or junk: nothing known
        return {}
    return doc if isinstance(doc, dict) else {}


def _save_state(store_path: "str | os.PathLike", doc: dict[str, Any]) -> None:
    p = state_path(store_path)
    tmp = p.with_name(p.name + f".{os.getpid()}.tmp")
    tmp.write_text(json.dumps(doc, sort_keys=True), encoding="utf-8")
    os.replace(tmp, p)


def job_covers(store_path: "str | os.PathLike", key: str, now: datetime, read=None) -> bool:
    """Does the 15-minute job look at the record `key` by itself? Standard library only, one small
    file: cheap enough for the hook. False on any doubt (no file, junk, an old pass), which gives
    the words that tell the person to scan (S32); it is a hold either way."""
    doc = _load_state(store_path, read)
    at = _utc(doc.get("at"))
    covers = doc.get("covers")
    if at is None or not isinstance(covers, list) or not isinstance(key, str):
        return False
    if not (timedelta(0) <= now - at <= COVER_FRESH) and not (timedelta(0) <= at - now <= timedelta(minutes=5)):
        return False
    return key in covers


def verified_list(store_path: "str | os.PathLike", now: datetime):
    """`(anchor, accepted catalogue)` for a laptop with a trusted anchor and a signed list that
    verifies against it, as `org_mode.decide_call` verifies it; else None."""
    from . import org_mode, org_sign, org_trust
    anchor = org_trust.read_org_anchor()
    if anchor.status != "trusted":
        return None
    if anchor.min_version is not None and org_mode._below_floor(anchor.min_version, "", "") is not None:
        return None                                 # the hook holds every call here: look at nothing
    try:
        signed = json.loads(org_mode.catalogue_path(Path(store_path)).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    verdict = org_sign.accept_catalogue(signed, anchor, seen=None, now=now, stored=True)
    if not verdict.ok or not isinstance(verdict.catalogue, dict):
        return None
    return anchor, verdict.catalogue


def _key_for_name(store: dict[str, Any], name: str) -> str | None:
    """The ONE record that lists config name `name` among its aliases; None when none or several
    do (unknown id: do not start)."""
    found = [str(k) for k, e in (store.get("servers") or {}).items()
             if isinstance(e, dict) and name in (e.get("aliases") or [])]
    return found[0] if len(found) == 1 else None


def classify(*, entries: dict[str, dict[str, Any]], home_idents: set, store: dict[str, Any],
             anchor: Any, catalogue: dict[str, Any], state: dict[str, Any],
             now: datetime) -> list[Candidate]:
    """Every configured entry with why it is, or is not, looked at. Starts nothing."""
    from . import configedit, discover, history, org_guard, org_report
    tried = state.get("tried") if isinstance(state.get("tried"), dict) else {}
    out: list[Candidate] = []
    for name, entry in entries.items():
        if not isinstance(entry, dict):
            continue
        local = bool(entry.get("command"))
        if not local and not entry.get("url"):
            continue

        def no(why: str, key: str | None = None, last: datetime | None = None) -> None:
            out.append(Candidate(str(name), entry, key, local, why, last))   # noqa: B023

        if local and configedit.is_wrapped(entry):
            no(WRAPPED)
            continue
        ident = discover.identity_of(entry)
        if ident is None or ident not in home_idents:
            no(PROJECT)
            continue
        key = _key_for_name(store, str(name))
        if key is None:
            no(UNKNOWN_ID)
            continue
        sid, also, _by_config = org_report.ids_in(store, key)
        if org_guard.entry_for_ids(catalogue, anchor.group, sid, also) is None:
            no(NOT_ON_LIST, key)
            continue
        record = (store.get("servers") or {}).get(key) or {}
        sightings = record.get("history")
        last = _utc(sightings[-1].get("measured_at")) if (
            isinstance(sightings, list) and sightings and isinstance(sightings[-1], dict)) else None
        if last is None:
            no(NEVER_SEEN, key)
            continue
        if local and not UNATTENDED_LOCAL_START:
            no(GATE_OFF, key, last)
            continue
        # What would be started, or contacted with this machine's stored sign-in, must be what a
        # person's scan saw: a changed command, environment, working folder, address or header
        # name waits for a person. No digest kept (scanned before this rule): the same.
        kept = record.get(history.LAUNCH_KEY)
        if not isinstance(kept, str) or kept != history.launch_digest(entry):
            no(COMMAND_CHANGED, key, last)
            continue
        if now - last <= INTERVAL:
            no(FRESH, key, last)
            continue
        failed = tried.get(key) if isinstance(tried.get(key), dict) else None
        failed_at = _utc(failed.get("at")) if failed else None
        if failed_at is not None and timedelta(0) <= now - failed_at <= INTERVAL:
            no(TRIED, key, last)
            continue
        no(DUE, key, last)
    return out


def _look(name: str, entry: dict[str, Any]):
    """One look: a remote server is connected to with the login this machine already holds (never
    a browser); a local one is started as a scan starts it. Tests replace this."""
    import asyncio
    from . import cli
    from .probe import probe
    target = entry if entry.get("command") else cli.with_stored_login(entry)
    return asyncio.run(probe(target, name))


def _survey(now: datetime):
    """`(store path, entries, candidates, state)`, or None on a laptop that rescans nothing: no
    trusted anchor, or no signed list that verifies. Nothing is discovered before that is known."""
    from . import discover, history
    store_path = history.default_path()
    trust = verified_list(store_path, now)
    if trust is None:
        return None
    anchor, catalogue = trust
    store, err = history.load_checked(store_path)
    if err:
        return None
    entries, _sources = discover.discover_report()
    state = _load_state(store_path)
    found = classify(entries=entries, home_idents=discover.home_level_identities(), store=store,
                     anchor=anchor, catalogue=catalogue, state=state, now=now)
    return store_path, entries, found, state


def run(now: datetime | None = None) -> list[dict[str, str]]:
    """The job's step. Returns what it did, one row per look (`name`, `key`, `outcome`); empty on
    an unmanaged laptop, where it reads no configuration and writes nothing."""
    from . import cli, history
    from .measure import measure
    now = now or datetime.now(timezone.utc)
    got = _survey(now)
    if got is None:
        return []
    store_path, entries, found, state = got
    due = sorted((c for c in found if c.why == DUE), key=lambda c: c.last)[:MAX_PER_PASS]
    tried = {k: v for k, v in (state.get("tried") or {}).items()
             if isinstance(v, dict)} if isinstance(state.get("tried"), dict) else {}
    stamp = now.isoformat(timespec="seconds")
    did: list[dict[str, str]] = []
    for c in due:
        outcome = "failed"
        try:
            if c.local and not UNATTENDED_LOCAL_START:
                continue                            # belt and braces: classify already said no
            snap = _look(c.name, c.entry)
            if history.should_record(snap):
                collided = cli._collisions([snap], configured=entries)
                store = history.load(store_path)
                if history.entry_key(store, snap, None, collided) != c.key:
                    # It now answers as another record than the one checked against the list: the
                    # job writes nothing it did not verify. A person's scan says what changed.
                    outcome = "identity-changed"
                else:
                    # THE one recorder. No `launch`: the digest this look was allowed by is never
                    # refreshed here. `hold`: an unattended look never adopts a baseline.
                    seen = cli._record_sighting(snap, measure(snap), now=stamp, collided=collided,
                                                hold=True)
                    outcome = "recorded" if seen is not None else "failed"
            else:
                outcome = str(getattr(snap, "error_kind", None) or "failed")
        except Exception as exc:                    # noqa: BLE001 - one server, never the pass
            outcome = type(exc).__name__
        if outcome == "recorded":
            tried.pop(c.key, None)
        else:
            tried[c.key] = {"at": stamp, "why": outcome[:60]}
        did.append({"name": c.name, "key": str(c.key), "outcome": outcome})
    # Still under every rule (so a failed look is remembered, not retried each pass) ...
    ruled = {c.key for c in found if c.why in (DUE, FRESH, TRIED) and c.key}
    tried = {k: v for k, v in tried.items() if k in ruled}
    # ... and covered: of those, the ones whose last look did not fail.
    covers = sorted({c.key for c in found if c.why in COVERED and c.key} - set(tried))
    _save_state(store_path, {"v": 1, "at": stamp, "covers": covers, "tried": tried})
    return did


def status_lines(now: datetime | None = None) -> list[str]:
    """One line per approved home-level server the job will not look at because what it would
    start or contact is not what a person's scan saw (or no scan has kept a digest yet: the
    migration case). S31 for a local server, and only while the gate is on: with it off the job
    starts no local server at all, and saying this of some would claim it looks at the others.
    A remote server's line is said either way: those are looked at with the gate off. Never raises."""
    try:
        got = _survey(now or datetime.now(timezone.utc))
        if got is None:
            return []
        changed = [(" ".join(c.name.split())[:80], c.local) for c in got[2] if c.why == COMMAND_CHANGED]
        return sorted((S31_COMMAND_CHANGED if local else S31_ADDRESS_CHANGED).format(server=n)
                      for n, local in changed if not local or UNATTENDED_LOCAL_START)
    except Exception:                               # noqa: BLE001 - a missing line, not a verdict
        return []
