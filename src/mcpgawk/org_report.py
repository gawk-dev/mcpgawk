"""The machine report an organisation's page is built from (organisation view, slice B).

What ONE machine knows, reduced to what an admin needs and nothing a developer would mind: which
agents are here and whether their guard hook is on, which MCP servers and whether each still matches
its baseline, and which changes are waiting for a person. FOUNDER 2026-11-20: the free CLI may send
this once a machine has joined an organisation. THIS MODULE SENDS NOTHING: it builds the report and
`mcpgawk org report --print` shows it. Joining and sending are later slices.

Never in the report: tool description text, the was/now text of a change, arguments, environment
values, credentials, file paths, the home folder or the user's name. A machine is a random id; the
hostname and tool names are included only when asked for. Servers are matched across machines by a
hash of their key and of their tool surface, not by sending the surface.

A server an agent here is CONFIGURED to use that mcpgawk has never scanned is sent by NAME ONLY, with
state "unchecked" (enterprise step 3, FOUNDER 8 Dec 2026). It is found by reading the agents' config
files (discover.discover_report), which launches nothing; its command, arguments, URL, environment,
headers and the file it was found in are never sent.
"""
from __future__ import annotations

import json

import hashlib
import os
import platform
import secrets
import time
from pathlib import Path
from typing import Any

SCHEMA = "gawk.org-report/1"
ID_ENV = "MCPGAWK_INSTALL_ID_FILE"

#: Windows opens a file in TEXT mode unless asked: os.write then turns every "\n" byte into "\r\n".
_BINARY = getattr(os, "O_BINARY", 0)


def _id_path() -> Path:
    override = os.environ.get(ID_ENV)
    if override:
        from . import state_home
        if not state_home._ignored():               # D8: not read on a managed machine
            return Path(override)
    from . import history                          # the ONE module that knows where the store is
    return Path(os.path.dirname(os.path.abspath(history.default_path()))) / "install-id"


def current_install_id() -> str | None:
    """This install's id if one was made, without making one (words that name the machine)."""
    try:
        got = _id_path().read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return got if len(got) >= 32 else None


def install_id() -> str:
    """A random id for THIS install, made once and kept beside the store. Not derived from the
    hostname, the user or the hardware: it identifies a row on the organisation's page and
    nothing about the machine."""
    return current_install_id() or new_install_id()


def new_install_id() -> str:
    """Make a NEW id for this install, replacing the old one (spec slice e, decision E4: a machine
    with no token that its plane refuses `machine-token` joins again as a new machine)."""
    path = _id_path()
    new = secrets.token_hex(16)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _BINARY, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(new + "\n")
    os.replace(tmp, path)
    return new


def server_id(key: str) -> str:
    """The same server gets the same id on every machine, without the id spelling its name.

    The store keys a server with a login as `mcp:<name>#<fingerprint of that login>`; the id is
    made from the part BEFORE the `#`, so two developers with their own tokens report one server.
    The fingerprint itself is never sent."""
    server = key.split("#", 1)[0]
    return hashlib.sha256(("gawk.org-report/server:" + server).encode("utf-8")).hexdigest()[:20]


_ID_RE_TEXT = r"^[a-f0-9]{20}$"


def org_ids(key: str, ref: Any) -> tuple[str, str | None, bool]:
    """`(organisation id, old id or None, named by config)` for the record under `key` whose entry
    carries `ref` (history.ORG_REF_KEY; FOUNDER 9 Dec 2026).

    A server that says its name (`mcp:` key) keeps `server_id(key)`, unchanged. A NAMELESS server
    known by its URL or package gets that digest, and its old config-name id as the second value.
    One known only by its config name keeps `server_id(key)` and is marked. A record not rescanned
    since this release carries no ref: today's id, and no claim either way.

    MIGRATION, one release: the old id is reported, signed and accepted beside the new one. Remove
    the old-id path in the release after next (FOUNDER 9 Dec 2026)."""
    import re
    old = server_id(key)
    if key.startswith("mcp:") or not isinstance(ref, dict):
        return old, None, False
    if ref.get("by") in ("url", "package") and isinstance(ref.get("id"), str) \
            and re.match(_ID_RE_TEXT, ref["id"]):
        return ref["id"], (old if old != ref["id"] else None), False
    return old, None, ref.get("by") == "config"


def ids_in(store: dict[str, Any], key: str) -> tuple[str, str | None, bool]:
    """org_ids for a record in a loaded store (the entry's `org_ref`, history.ORG_REF_KEY)."""
    entry = (store.get("servers") or {}).get(key)
    return org_ids(key, entry.get("org_ref") if isinstance(entry, dict) else None)


def _name_without_login(name: str) -> str:
    """The name a person calls the server, with any `#<login fingerprint>` removed. The store's
    display name can quote the whole key when two accounts share a name; the fingerprint is a
    digest of a credential and never leaves the machine (caught by a test, 2026-11-21)."""
    import re
    return re.sub(r"#[0-9A-Fa-f]{6,}", "", str(name))


#: The plane refuses a report with more servers than this (plane/clean.py MAX_SERVERS).
MAX_SERVERS = 500


def unchecked_id(name: str) -> str:
    """The id of a server known only by its config NAME. A scanned server's id hashes the name the
    server asserts (`server_id`), which an unscanned server has not said, so this is its own
    namespace: the same config name gets the same id on every machine, and can never be taken for
    a scanned server's id."""
    return hashlib.sha256(("gawk.org-report/unchecked:" + name).encode("utf-8")).hexdigest()[:20]


def _unchecked(store: dict[str, Any], room: int) -> list[dict[str, Any]]:
    """Servers an agent here is configured to use that the store holds no record of: name, id and
    state only. Reads config files; launches nothing. Never raises: a config that cannot be read
    leaves its servers out (the report says only what it knows)."""
    if room <= 0:
        return []
    import re
    try:
        from . import discover, history
        found, _sources = discover.discover_report(cwd=Path.home())
    except Exception:                              # noqa: BLE001 - a missing list, never a crash
        return []
    servers = store.get("servers") or {}
    out: dict[str, dict[str, Any]] = {}
    for disp, entry in found.items():
        if not isinstance(entry, dict):
            continue
        names = [n for n in (entry.get("_aliases") or []) if isinstance(n, str) and n] or [str(disp)]
        # DEDUPE (the store's own lookup): a server is "scanned" when ANY name a config gives it
        # resolves to a stored record (exact key, `mcp:<name>`, a recorded alias), or when it is
        # recorded under a nameless `<transport>:<name>` key.
        if any(history.resolve_all(store, n) or any(f"{t}:{n}" in servers for t in ("stdio", "http", "sse"))
               for n in names):
            continue
        name = sorted((entry.get("_names") or {}).values())[0] if entry.get("_names") else names[0]
        # discover keeps two same-named project servers apart as `<name> (<project folder>)`; the
        # folder is part of a path, so it is cut off (the two then report as one name).
        name = re.sub(r" \([^()]*\)$", "", _name_without_login(str(name))).strip()
        if not name:
            continue
        sid = unchecked_id(name)
        out.setdefault(sid, {"id": sid, "name": name, "state": "unchecked"})
    return [out[k] for k in sorted(out, key=lambda k: out[k]["name"])][:room]


def _agents() -> list[dict[str, Any]]:
    from . import agents, hook_watch
    out: list[dict[str, Any]] = []
    words = {"ok": "on", "missing": "removed", "removed-on-purpose": "removed-on-purpose",
             "never": "never", "blocked-by-policy": "blocked-by-policy"}
    for adapter in agents.ADAPTERS.values():
        if not adapter.config.parent.is_dir():
            continue                               # that agent is not on this machine
        try:
            state = hook_watch.state_for(adapter)
        except Exception:                          # noqa: BLE001 - one agent must not stop the rest
            state = "never"
        out.append({"agent": adapter.key, "hook": words.get(state, "never")})
    return out


def _machine(hostname: bool, member: str = "", checks: bool = True, *, member_source: str = ""
             ) -> dict[str, Any]:
    from . import __version__
    m: dict[str, Any] = {"install_id": install_id(), "version": str(__version__),
                         "os": platform.system().lower(),
                         "reported_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    try:
        from . import approval_lock
        m["locked"] = bool(approval_lock.locked())
    except Exception:                              # noqa: BLE001
        m["locked"] = False
    try:
        from . import hook_job
        m["background_check"] = hook_job.status()
    except Exception:                              # noqa: BLE001
        m["background_check"] = "absent"
    if hostname:
        import socket
        m["hostname"] = socket.gethostname()
    if member:
        m["member"] = member                       # the label the person gave at join, nothing derived
        # Who set it (org_send.member_source): "anchor" (device management) or "user". Spec v2 slice b.
        m["member_source"] = member_source if member_source in ("anchor", "user") else "user"
    try:
        from .org_catalogue import stored_catalogue_version
        m["catalogue_version"] = stored_catalogue_version()
    except Exception:                              # noqa: BLE001 - a missing number, never a crash
        m["catalogue_version"] = None
    try:
        # Catalogue v2: the strong list this laptop holds and verified. Present only when it holds
        # one, so a report from a laptop without one is the report it always sent.
        from .org_catalogue import stored_strong_version
        held2 = stored_strong_version()
        if held2 is not None:
            m["strong_list"] = held2
    except Exception:                              # noqa: BLE001
        pass
    if not checks:
        # A machine that joined before the checks were named, whose person has not seen them yet
        # (org.sends_checks): it sends exactly what it agreed to.
        return m
    try:
        # The four checks (org_ticks): states and times only. Additive; PROPOSED by Claude, NOT a
        # founder decision. The plane keeps only the fields it knows (plane/clean.py), so it drops
        # these until it learns them.
        from .org_ticks import for_report
        m["ticks"] = for_report()
    except Exception:                              # noqa: BLE001 - a missing check, never a crash
        m["ticks"] = None
    return m


def build(*, tool_names: bool = False, hostname: bool = False, member: str = "",
          checks: bool = True, unchecked: bool = True, member_source: str = "") -> dict[str, Any]:
    """The report for this machine, as it stands now. Reads the local store (and, with
    `unchecked`, the agents' config files, for servers never scanned); writes only the install id,
    once."""
    from . import decide, history
    store, _err = history.load_checked(history.default_path())
    pending = {p["key"]: p for p in decide.pending_decisions(store)}
    servers: list[dict[str, Any]] = []
    changes: list[dict[str, Any]] = []
    for key, entry in sorted((store.get("servers") or {}).items()):
        if not isinstance(entry, dict):
            continue
        approved = history.approved(store, key) or {}
        latest = history.last(store, key) or {}
        origin = history.baseline_origin(store, key)
        sid, also, by_config = ids_in(store, key)
        row: dict[str, Any] = {
            "id": sid,
            "name": _name_without_login(history.display_name(store, key)),
            "transport": str(latest.get("transport") or approved.get("transport") or ""),
            "tool_count": int(latest.get("tool_count") or len(latest.get("tools") or {})),
            "baseline": {"approve": "approved", "first-sighting": "first-seen",
                         "unsigned": "unsigned"}.get(str(origin), "unknown"),
            "approved_at": str(entry.get("approved_at") or approved.get("measured_at") or ""),
            "approved_surface": str(approved.get("pin") or ""),
            "current_surface": str(latest.get("pin") or ""),
            "state": "changed" if key in pending else "unchanged",
            # This row is one ACCOUNT on the server (two accounts are two rows of one id).
            "has_login": "#" in key,
        }
        if also:
            # MIGRATION: the old config-name id, for one release. Remove in the release after next
            # (FOUNDER 9 Dec 2026).
            row["also_id"] = also
        if by_config:
            row["named_by_config"] = True        # nameless, and nothing else to know it by
        servers.append(row)
        if key in pending:
            rep = pending[key]["report"]
            kinds = {"changed": len(set(rep.changed)), "added": len(set(rep.added)),
                     "removed": len(set(rep.removed)),
                     "schema": len(set(getattr(rep, "schema_changed", None) or [])),
                     "annotation": len(set(getattr(rep, "annotation_changed", None) or [])),
                     "hostile": len(set(getattr(rep, "hostile", None) or []))}
            change: dict[str, Any] = {"server_id": sid, "kinds": kinds,
                                      "seen_at": str(pending[key].get("seen_at") or ""),
                                      "outcome": "waiting"}
            if tool_names:
                names: set[str] = set()
                for attr in ("changed", "added", "removed", "schema_changed", "annotation_changed"):
                    names.update(getattr(rep, attr, None) or [])
                change["tools"] = sorted(names)
            changes.append(change)
    org = _org_view(store, tool_names)
    if org is not None:
        # A MANAGED laptop (trusted organisation anchor): what is held is decided by the organisation's
        # signed list, not by this machine's own baselines, so what is asked for is derived from that list
        # (W2: "a real request is made"). A server the list does not approve, or approves with other
        # tools, is a change waiting for the organisation's approver. Kinds and counts only (#10).
        by_sid, changes = org
        for sv in servers:
            if sv["id"] in by_sid:
                sv["state"] = "changed"
                sv["approved_surface"] = by_sid[sv["id"]]
            else:
                sv["state"] = "unchanged"
    if unchecked:
        # After the organisation view above, which would otherwise mark them "unchanged". No change
        # row: there is no surface for an approver to sign.
        servers.extend(_unchecked(store, MAX_SERVERS - len(servers)))
    return {"schema": SCHEMA, "machine": _machine(hostname, member, checks, member_source=member_source),
            "agents": _agents(),
            "servers": servers, "changes": changes}


def _org_view(store: dict[str, Any], tool_names: bool):
    """`({server_id: approved surface or ""}, changes)` on a machine with a trusted organisation
    anchor; None otherwise. Compares each server's latest sighting with the stored signed list the
    hook uses (accepted as the hook accepts it), by per-tool fingerprint."""
    try:
        from datetime import datetime, timezone
        from . import history, org_guard, org_mode, org_sign
        from .org_trust import read_org_anchor
        anchor = read_org_anchor()
        if anchor.status != "trusted":
            return None
        cat = None
        try:
            held = json.loads(org_mode.catalogue_path(Path(history.default_path())).read_text(
                encoding="utf-8"))
            v = org_sign.accept_catalogue(held, anchor, seen=None, now=datetime.now(timezone.utc),
                                          stored=True)
            cat = v.catalogue if v.ok else None
        except (OSError, ValueError):
            cat = None
    except Exception:                              # noqa: BLE001 - no organisation view, said nowhere
        return None
    by_sid: dict[str, str] = {}
    changes: list[dict[str, Any]] = []
    for key, entry in sorted((store.get("servers") or {}).items()):
        if not isinstance(entry, dict):
            continue
        latest = history.last(store, key) or {}
        sid, also, _by_config = ids_in(store, key)
        fp = org_guard.tool_fingerprints(latest) or {}
        # `also`: MIGRATION, the hook's own rule for an old-id entry (org_guard.entry_for_ids).
        approved = org_guard.entry_for_ids(cat, anchor.group, sid, also) if cat else None
        have = approved.get("tools") if isinstance(approved, dict) else None
        have = have if isinstance(have, dict) else {}
        # The table O1 to O4 (spec 2026-12-12 section 6), from the same function the hook asks.
        # O3 (the surface moved, every fingerprint agrees, nothing says which tool it was) holds
        # every tool, and O2 can name a tool the fingerprints cannot. Both are reported in the
        # EXISTING shape: a change row whose `changed` count is the tools held for it. No new
        # field: a plane that predates this would drop one (plane/clean.py).
        sightings = entry.get("history")
        candidates = org_guard.strong_candidates(sightings)
        state = (org_guard.surface_state(approved, fp, latest.get("pin"), candidates,
                                         org_guard.tool_digests(latest))
                 if isinstance(approved, dict) and fp else None)
        beyond: list[str] = []
        if state == org_guard.O3:
            beyond = sorted(fp)
        elif state == org_guard.O2:
            mine = org_guard.strong_for(approved, candidates) or {}
            now2 = org_guard.tool_digests(latest) or {}
            beyond = sorted(t for t in fp if t in have and have[t] == fp[t]
                            and mine.get(t) != now2.get(t))
        if approved is not None and have == fp and fp and not beyond:
            continue
        added = [t for t in fp if t not in have]
        removed = [t for t in have if t not in fp]
        changed = [t for t in fp if t in have and have[t] != fp[t]] + beyond
        if not (added or removed or changed) and not latest.get("tools"):
            # Phase A step A1 (9 Dec 2026): a server with no tools that the list does not approve
            # (probe-cfg) differs in nothing an approver could sign. Not a request. A server WITH
            # tools whose fingerprints are unreadable is still a request (it is held here).
            continue
        kinds = {"changed": len(changed), "added": len(added), "removed": len(removed),
                 "schema": 0, "annotation": 0, "hostile": 0}
        change: dict[str, Any] = {"server_id": sid, "kinds": kinds,
                                  "seen_at": str(latest.get("measured_at") or ""),
                                  "outcome": "waiting"}
        if tool_names:
            change["tools"] = sorted({t.split(".", 1)[-1] for t in added + removed + changed})
        changes.append(change)
        by_sid[sid] = str(approved.get("surface") or "") if isinstance(approved, dict) else ""
    return by_sid, changes
