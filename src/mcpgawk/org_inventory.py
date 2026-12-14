"""`mcpgawk org inventory`: the organisation's MCP servers, one row per server id with the names
machines give it (FOUNDER 9 Dec 2026; by name before), across every machine (enterprise
step 3, FOUNDER 8 Dec 2026).

Built on the approver's machine from what the plane already serves an approver (GET
/api/org/machines and the signed list from GET /api/org/requests); the plane does no aggregation and
gains no endpoint. Pure: the caller fetches, verifies the list and passes the time.

The four states of a server on one machine, worst first (the sort order):
  not-approved  the organisation's signed list has no entry for it; on a managed machine (one that
                reports a list version) a server it never checked is this too, since its hook holds it
  changed       the list approves it, but this machine sees another version (surface) of it
  unchecked     configured on an unmanaged machine, never scanned there
  approved      the list approves the version this machine sees
"Approved" is only ever the signed list's word, verified as `org sign` verifies it; a laptop's own
baseline is not the organisation's approval.
"""
from __future__ import annotations

import csv
import io
import re
from datetime import datetime, timezone
from typing import Any

NOT_APPROVED, CHANGED, UNCHECKED, APPROVED = "not-approved", "changed", "unchecked", "approved"
ORDER = (NOT_APPROVED, CHANGED, UNCHECKED, APPROVED)
SILENT_AFTER_S = 86400
NAMES_SHOWN = 5
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f  ‪-‮⁦-⁩]")


def _clean(text: Any, limit: int = 120) -> str:
    """One line of text from the plane, which relays laptops: never a terminal control."""
    return _CONTROL.sub(" ", str(text or ""))[:limit]


def machine_name(m: dict[str, Any]) -> str:
    """As `org machines` names a machine."""
    return _clean(m.get("member") or m.get("hostname") or str(m.get("install_id") or "")[:12])


def _managed(m: dict[str, Any]) -> bool:
    return m.get("catalogue_version") is not None


def state_of(row: dict[str, Any], m: dict[str, Any], cat: dict[str, Any] | None) -> str:
    """One server on one machine, against the verified signed list `cat` (None: no usable list)."""
    if row.get("state") == "unchecked":
        return NOT_APPROVED if _managed(m) else UNCHECKED
    entry = None
    if cat is not None:
        from .org_guard import entry_for_ids
        # `also_id`: MIGRATION, the laptop's own rule for an old-id entry. Remove in the release
        # after next (FOUNDER 9 Dec 2026).
        entry = entry_for_ids(cat, "*", str(row.get("id") or ""), str(row.get("also_id") or "") or None)
    if entry is None:
        return NOT_APPROVED
    want, now = str(entry.get("surface") or ""), str(row.get("current_surface") or "")
    if want and now:
        return APPROVED if want == now else CHANGED
    return CHANGED if row.get("state") == "changed" else APPROVED


def _approved_by(cat: dict[str, Any] | None, approvals: list[Any], ids: set[tuple[str, str | None]]
                 ) -> dict[str, Any] | None:
    """Who approved the list entry one server stands on: {"key_id", "email", "subject"}.

    The key id is the one the VERIFIED list names. The person is the plane's own record, shown
    beside it: taken only when the plane's row is for this entry, this surface and this key, so
    the plane cannot attach a person to a key the signed list does not name."""
    if cat is None:
        return None
    from .org_guard import entry_for_ids
    for sid, also in sorted(ids, key=str):
        entry = entry_for_ids(cat, "*", sid, also)
        if entry is None:
            continue
        key_id = _clean(entry.get("approved_by"), 80)
        out: dict[str, Any] = {"key_id": key_id, "email": None, "subject": None}
        for row in approvals:
            if (isinstance(row, dict) and row.get("group") == entry.get("group")
                    and row.get("server_id") == entry.get("server_id")
                    and row.get("surface") == entry.get("surface") and row.get("key_id") == entry.get("approved_by")):
                out["email"] = _clean(row["email"], 254) if isinstance(row.get("email"), str) else None
                out["subject"] = _clean(row["subject"], 254) if isinstance(row.get("subject"), str) else None
                break
        return out
    return None


def build(machines: list[dict[str, Any]], cat: dict[str, Any] | None, *, now: float,
          list_version: int | None = None, list_note: str = "",
          approvals: list[Any] | None = None, strong_entries: int | None = None) -> dict[str, Any]:
    # `strong_entries` (catalogue v2): how many servers the plane's strong list carries, counted
    # only after it verified beside the list (`org_approver.inventory`). None: the plane holds no
    # strong list that verifies here; nothing about it is added, and every output is as before.
    # `approvals` (oidc spec slice e): the plane's "approved_by" block, sent only while company
    # sign-in is on. None: nothing about who approved is added, and every output is as before.
    # ONE ROW PER SERVER, by its organisation id, not by the name each machine's config gives it
    # (FOUNDER 9 Dec 2026): "github" and "gh" on one URL are one server. A row from a laptop on the
    # earlier release carries only its old config-name id; it joins the server that claims that id
    # as its `also_id`, but only when exactly one server does (two URLs both called "x" share one
    # old id, and then it belongs to neither).
    # MIGRATION: drop the also_id join in the release after next.
    rows: list[tuple[dict[str, Any], dict[str, Any]]] = [
        (m, row) for m in machines for row in (m.get("servers") or []) if isinstance(row, dict)]
    claims: dict[str, set[str]] = {}
    for _m, row in rows:
        if row.get("also_id"):
            claims.setdefault(str(row["also_id"]), set()).add(str(row.get("id") or ""))

    def group_of(row: dict[str, Any]) -> str:
        sid = str(row.get("id") or "")
        if row.get("state") != "unchecked" and not row.get("also_id"):
            owners = claims.get(sid, set()) - {sid}
            if len(owners) == 1:
                return next(iter(owners))
        return sid or "name:" + _clean(row.get("name"))

    by_id: dict[str, dict[str, Any]] = {}
    for m, row in rows:
        who = machine_name(m)
        mid = str(m.get("install_id") or who)
        seen_at = {str(c.get("server_id")): str(c.get("seen_at") or "")
                   for c in (m.get("changes") or []) if isinstance(c, dict)}
        name = _clean(row.get("name")) or str(row.get("id") or "")
        sv = by_id.setdefault(group_of(row), {"tool_count": None, "_rows": {}, "_names": {},
                                              "named_by_config": False, "_ids": set()})
        if row.get("state") != "unchecked":
            sv["_ids"].add((str(row.get("id") or ""), str(row.get("also_id") or "") or None))
        sv["_names"].setdefault(name, set()).add(mid)
        if row.get("named_by_config") is True:
            sv["named_by_config"] = True
        st = state_of(row, m, cat)
        if row.get("state") != "unchecked":
            tc = row.get("tool_count")
            if isinstance(tc, int) and not isinstance(tc, bool):
                sv["tool_count"] = max(sv["tool_count"] or 0, tc)
        slot = sv["_rows"].setdefault(st, {"state": st, "machine_names": [], "since": None,
                                           "_ids": set()})
        if mid not in slot["_ids"]:                  # a machine is its install, not its label
            slot["_ids"].add(mid)
            slot["machine_names"].append(who)
        when = seen_at.get(str(row.get("id") or ""))
        if when and (slot["since"] is None or when < slot["since"]):
            slot["since"] = when
    servers = []
    for sv in by_id.values():
        # The name most machines use leads (ties: alphabetical); the others are listed after it.
        names = sorted(sv["_names"], key=lambda n: (-len(sv["_names"][n]), n.lower(), n))
        sv["name"], sv["also_names"] = names[0], sorted(names[1:], key=str.lower)
        states = [sv["_rows"][s] for s in ORDER if s in sv["_rows"]]
        for s in states:
            s["machine_names"].sort()
            s["machines"] = len(s["_ids"])
        note = ""
        if sv["tool_count"] == 0 and any(s["state"] != APPROVED for s in states):
            # org_approver.sign refuses an entry with no tool fingerprints ("lacks what a signed
            # entry needs"), so a server that lists no tools (probe-cfg style) cannot be signed yet.
            note = "no-tools"
        servers.append({"name": sv["name"], "also_names": sv["also_names"],
                        "tool_count": sv["tool_count"], "note": note,
                        "named_by_config": sv["named_by_config"],
                        "states": [{"state": s["state"], "machines": s["machines"],
                                    "machine_names": s["machine_names"], "since": s["since"]}
                                   for s in states]})
        by = _approved_by(cat, approvals, sv["_ids"]) if approvals is not None else None
        if by is not None:
            servers[-1]["approved_by"] = by
    servers.sort(key=lambda s: (ORDER.index(s["states"][0]["state"]) if s["states"] else len(ORDER),
                                s["name"].lower()))
    unprotected, silent = [], []
    for m in machines:
        bad = [{"agent": _clean(a.get("agent"), 40), "hook": _clean(a.get("hook"), 40)}
               for a in m.get("agents") or [] if isinstance(a, dict) and a.get("hook") != "on"]
        if bad:
            unprotected.append({"machine": machine_name(m), "install_id": str(m.get("install_id") or ""),
                                "agents": bad})
        last = m.get("last_seen_at")
        if isinstance(last, (int, float)) and not isinstance(last, bool) and now - last > SILENT_AFTER_S:
            silent.append({"machine": machine_name(m), "install_id": str(m.get("install_id") or ""),
                           "last_seen_at": datetime.fromtimestamp(last, timezone.utc)
                           .strftime("%Y-%m-%dT%H:%M:%SZ"),
                           "days_silent": int((now - last) // SILENT_AFTER_S)})
    unprotected.sort(key=lambda r: r["machine"].lower())
    silent.sort(key=lambda r: -r["days_silent"])
    out = {"machines": len(machines), "list_version": list_version, "list_note": list_note,
           "servers": servers, "unprotected_machines": unprotected, "silent_machines": silent}
    if strong_entries is not None:
        # Catalogue v2 (spec 2026-12-12 section 11): the plane holds a strong list for this list,
        # and these managed laptops hold the approved list without it. They are checked the
        # older way (the O-table). Without a strong list on the plane every laptop is, and
        # naming some of them would say something untrue about the rest.
        out["strong_entries"] = strong_entries
        out["older_check_machines"] = sorted(
            (machine_name(m) for m in machines
             if _managed(m) and m.get("strong_list") != m.get("catalogue_version")),
            key=str.lower)
    if approvals is not None:
        out["shows_who_approved"] = True                  # for the CSV's extra columns only
    return out


# APPROVED wording (FOUNDER 8 Dec 2026), every human-readable line below.
_STATE_WORDS = {NOT_APPROVED: "not approved", CHANGED: "changed since approved",
                UNCHECKED: "not yet checked", APPROVED: "approved"}
_HOOK_WORDS = {"never": "no guard hook", "removed": "guard hook removed",
               "removed-on-purpose": "guard hook removed on purpose",
               "no-hook-point": "agent has no hook point",
               "blocked-by-policy": "guard hook stopped by a managed setting"}


def label(sv: dict[str, Any]) -> str:
    """The server's name, and the other names machines give it. PROPOSED wording (Claude, 9 Dec
    2026), not yet a founder decision: "github (also: gh)"."""
    also = sv.get("also_names") or []
    return f"{sv['name']} (also: {', '.join(also)})" if also else sv["name"]


def _names(names: list[str]) -> str:
    more = len(names) - NAMES_SHOWN
    return ", ".join(names[:NAMES_SHOWN]) + (f", and {more} more" if more > 0 else "")


def text_lines(inv: dict[str, Any]) -> list[str]:
    out: list[str] = []
    if inv["list_note"]:
        out.append(f"  {inv['list_note']}")
    listed = f"approved list v{inv['list_version']}" if inv["list_version"] else "no approved list"
    # APPROVED wording (FOUNDER 8 Dec 2026)
    out.append(f"  MCP servers on {inv['machines']} machine(s), against {listed}:")
    if inv.get("strong_entries") is not None:
        # PROPOSED (catalogue v2, awaiting approval)
        n = inv["strong_entries"]
        out.append(f"  The plane stores the full-length record for this approved list, covering "
                   f"{n} server{'' if n == 1 else 's'}.")
    if inv.get("older_check_machines"):
        # PROPOSED (catalogue v2, awaiting approval)
        names = inv["older_check_machines"]
        out.append(f"  On the older check ({len(names)}): {_names(names)}. These laptops have the "
                   f"approved list but not its full-length record, so they compare each tool on "
                   f"the shorter record.")
    if not inv["servers"]:
        out.append("    no machine has reported a server yet.")                  # APPROVED wording (FOUNDER 8 Dec 2026)
    for sv in inv["servers"]:
        out.append(f"  {label(sv)}")
        for s in sv["states"]:
            since = f"  (since {s['since'][:10]})" if s["since"] else ""
            # APPROVED wording (FOUNDER 8 Dec 2026)
            out.append(f"    {_STATE_WORDS[s['state']]} on {s['machines']} machine(s): "
                       f"{_names(s['machine_names'])}{since}")
        by = sv.get("approved_by")
        if by and (by["email"] or by["subject"]):
            # APPROVED wording (FOUNDER 11 Dec 2026)
            out.append(f"    approved by {by['email'] or by['subject']} (key {by['key_id']})")
        elif by:
            # APPROVED wording (FOUNDER 11 Dec 2026)
            out.append(f"    approved with key {by['key_id']}; no company sign-in was recorded for it")
        if sv["note"] == "no-tools":
            # APPROVED wording (FOUNDER 8 Dec 2026)
            out.append("    it lists no tools, so `mcpgawk org sign` cannot approve it yet")
        if sv.get("named_by_config"):
            # APPROVED wording (FOUNDER 9 Dec 2026)
            out.append("    known only by its name in the agent's settings, so an approval reaches "
                       "only machines that use the same name")
    # APPROVED wording (FOUNDER 8 Dec 2026)
    out.append("\n  Machines whose agent runs without a working guard hook:")
    if not inv["unprotected_machines"]:
        out.append("    none.")                                                  # APPROVED wording (FOUNDER 8 Dec 2026)
    for r in inv["unprotected_machines"]:
        said = ", ".join(f"{a['agent']} ({_HOOK_WORDS.get(a['hook'], a['hook'])})" for a in r["agents"])
        out.append(f"    {r['machine']}: {said}")                                # APPROVED wording (FOUNDER 8 Dec 2026)
    # APPROVED wording (FOUNDER 8 Dec 2026)
    out.append("\n  Machines silent for more than a day:")
    if not inv["silent_machines"]:
        out.append("    none.")                                                  # APPROVED wording (FOUNDER 8 Dec 2026)
    for r in inv["silent_machines"]:
        # APPROVED wording (FOUNDER 8 Dec 2026)
        out.append(f"    {r['machine']}: last report {r['days_silent']} day(s) ago "
                   f"({r['last_seen_at'][:10]})")
    return out


CSV_HEADER = ("server", "state", "machines", "since", "machine_names", "tool_count", "note")
#: Added after CSV_HEADER only while the plane says who approved (company sign-in on). APPROVED wording (FOUNDER 11 Dec 2026)
CSV_APPROVER_COLUMNS = ("approved_by_key", "approved_by_email", "approved_by_subject")


def csv_text(inv: dict[str, Any]) -> str:
    """One row per (server, state). Written by csv.writer: names come from laptops."""
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    who = bool(inv.get("shows_who_approved"))
    w.writerow(CSV_HEADER + CSV_APPROVER_COLUMNS if who else CSV_HEADER)
    for sv in inv["servers"]:
        by = sv.get("approved_by") or {}
        extra = [_csv_safe(str(by.get(k) or "")) for k in ("key_id", "email", "subject")] if who else []
        for s in sv["states"]:
            w.writerow([_csv_safe(label(sv)), s["state"], s["machines"], s["since"] or "",
                        _csv_safe("; ".join(s["machine_names"])),
                        "" if sv["tool_count"] is None else sv["tool_count"], sv["note"], *extra])
    return buf.getvalue()


def _csv_safe(text: str) -> str:
    """A cell a spreadsheet would run as a formula starts with one of these: quote it as text."""
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text
