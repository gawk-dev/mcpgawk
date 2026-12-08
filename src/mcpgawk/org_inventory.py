"""`mcpgawk org inventory`: the organisation's MCP servers BY NAME, across every machine (enterprise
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
        from .org_guard import _entry_for
        entry = _entry_for(cat, "*", str(row.get("id") or ""))
    if entry is None:
        return NOT_APPROVED
    want, now = str(entry.get("surface") or ""), str(row.get("current_surface") or "")
    if want and now:
        return APPROVED if want == now else CHANGED
    return CHANGED if row.get("state") == "changed" else APPROVED


def build(machines: list[dict[str, Any]], cat: dict[str, Any] | None, *, now: float,
          list_version: int | None = None, list_note: str = "") -> dict[str, Any]:
    by_name: dict[str, dict[str, Any]] = {}
    for m in machines:
        who = machine_name(m)
        seen_at = {str(c.get("server_id")): str(c.get("seen_at") or "")
                   for c in (m.get("changes") or []) if isinstance(c, dict)}
        for row in m.get("servers") or []:
            if not isinstance(row, dict):
                continue
            name = _clean(row.get("name")) or str(row.get("id") or "")
            sv = by_name.setdefault(name, {"name": name, "tool_count": None, "_rows": {}})
            st = state_of(row, m, cat)
            if row.get("state") != "unchecked":
                tc = row.get("tool_count")
                if isinstance(tc, int) and not isinstance(tc, bool):
                    sv["tool_count"] = max(sv["tool_count"] or 0, tc)
            slot = sv["_rows"].setdefault(st, {"state": st, "machine_names": [], "since": None,
                                               "_ids": set()})
            mid = str(m.get("install_id") or who)
            if mid not in slot["_ids"]:              # a machine is its install, not its label
                slot["_ids"].add(mid)
                slot["machine_names"].append(who)
            when = seen_at.get(str(row.get("id") or ""))
            if when and (slot["since"] is None or when < slot["since"]):
                slot["since"] = when
    servers = []
    for sv in by_name.values():
        states = [sv["_rows"][s] for s in ORDER if s in sv["_rows"]]
        for s in states:
            s["machine_names"].sort()
            s["machines"] = len(s["_ids"])
        note = ""
        if sv["tool_count"] == 0 and any(s["state"] != APPROVED for s in states):
            # org_approver.sign refuses an entry with no tool fingerprints ("lacks what a signed
            # entry needs"), so a server that lists no tools (probe-cfg style) cannot be signed yet.
            note = "no-tools"
        servers.append({"name": sv["name"], "tool_count": sv["tool_count"], "note": note,
                        "states": [{"state": s["state"], "machines": s["machines"],
                                    "machine_names": s["machine_names"], "since": s["since"]}
                                   for s in states]})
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
    return {"machines": len(machines), "list_version": list_version, "list_note": list_note,
            "servers": servers, "unprotected_machines": unprotected, "silent_machines": silent}


# APPROVED wording (FOUNDER 8 Dec 2026), every human-readable line below.
_STATE_WORDS = {NOT_APPROVED: "not approved", CHANGED: "changed since approved",
                UNCHECKED: "not yet checked", APPROVED: "approved"}
_HOOK_WORDS = {"never": "no guard hook", "removed": "guard hook removed",
               "removed-on-purpose": "guard hook removed on purpose",
               "no-hook-point": "agent has no hook point",
               "blocked-by-policy": "guard hook stopped by a managed setting"}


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
    if not inv["servers"]:
        out.append("    no machine has reported a server yet.")                  # APPROVED wording (FOUNDER 8 Dec 2026)
    for sv in inv["servers"]:
        out.append(f"  {sv['name']}")
        for s in sv["states"]:
            since = f"  (since {s['since'][:10]})" if s["since"] else ""
            # APPROVED wording (FOUNDER 8 Dec 2026)
            out.append(f"    {_STATE_WORDS[s['state']]} on {s['machines']} machine(s): "
                       f"{_names(s['machine_names'])}{since}")
        if sv["note"] == "no-tools":
            # APPROVED wording (FOUNDER 8 Dec 2026)
            out.append("    it lists no tools, so `mcpgawk org sign` cannot approve it yet")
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


def csv_text(inv: dict[str, Any]) -> str:
    """One row per (server, state). Written by csv.writer: names come from laptops."""
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(CSV_HEADER)
    for sv in inv["servers"]:
        for s in sv["states"]:
            w.writerow([_csv_safe(sv["name"]), s["state"], s["machines"], s["since"] or "",
                        _csv_safe("; ".join(s["machine_names"])),
                        "" if sv["tool_count"] is None else sv["tool_count"], sv["note"]])
    return buf.getvalue()


def _csv_safe(text: str) -> str:
    """A cell a spreadsheet would run as a formula starts with one of these: quote it as text."""
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text
