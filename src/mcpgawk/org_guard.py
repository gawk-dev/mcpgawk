"""How a laptop in organisation mode decides one MCP call (enterprise plane, slice S3a).

Pure and stdlib-only, so the guard hook can load it by file path (S3b wires it in).

ONE comparator. `tool_fingerprints(sighting)` turns a full sighting record into one fingerprint per
tool. Each fingerprint covers the tool's description hash, its input-schema hash and its
annotations, plus the rules those were computed by. The approver's side (the catalogue entry's
`tools`) and the laptop's side (its own last sighting) both come from this one function. So a
schema-only widening or a dropped read-only marker counts as a change. Any axis missing means no
fingerprint, and no fingerprint means hold.

The decision for a call (`decide`) only ever allows a tool whose fingerprint on this laptop equals
the one the organisation approved for this laptop's group or its nearest parent. Everything else is
held, with the reason in plain words. Holds are per tool on this laptop: they never touch another
laptop, and the server's other approved tools keep working (FOUNDER 2026-11-21: a new device must
not bring the organisation to a halt).

The local side (the last sighting) is unsigned local state. Organisation mode catches a server
changing. It does not catch an agent forging the laptop's own record; that limit is stated in
docs/plan-enterprise-plane-build-2026-11-21.md.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

FINGERPRINT_VERSION = 1
#: The rules a sighting's hashes were minted by. Two records minted by different rules never
#: compare equal, whatever their hashes say.
_BASES = ("schema_version", "items_basis", "params_basis", "pin_basis")


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def tool_fingerprints(sighting: Any) -> dict[str, str] | None:
    """`{tool name: fingerprint}` for every tool in a sighting record, or None when the record lacks
    any axis (description, schema, annotations) or any basis field. Never a partial answer."""
    if not isinstance(sighting, dict):
        return None
    items, schemas, annotations = (sighting.get("items"), sighting.get("schemas"),
                                   sighting.get("annotations"))
    if not all(isinstance(x, dict) for x in (items, schemas, annotations)):
        return None
    bases = {b: sighting.get(b) for b in _BASES}
    if any(v is None for v in bases.values()):
        return None
    tools = [k for k in items if isinstance(k, str) and k.startswith("tool.")]
    out: dict[str, str] = {}
    for key in tools:
        if key not in schemas or key not in annotations:
            return None
        body = {"v": FINGERPRINT_VERSION, "bases": bases, "item": items[key],
                "schema": schemas[key], "annotations": annotations[key]}
        out[key[len("tool."):]] = hashlib.sha256(_canonical(body)).hexdigest()[:32]
    return out


def approved_props(sighting: Any) -> dict[str, list[str]]:
    """`{tool name: [parameter names]}` the approver saw, so the existing call-time check (a
    credential-shaped parameter the person never approved) keeps working in organisation mode."""
    props = sighting.get("props") if isinstance(sighting, dict) else None
    if not isinstance(props, dict):
        return {}
    return {k[len("tool."):]: [str(x) for x in v] for k, v in props.items()
            if isinstance(k, str) and k.startswith("tool.") and isinstance(v, list)}


@dataclass(frozen=True)
class Decision:
    allow: bool
    code: str
    reason: str = ""
    approved_props: list[str] | None = field(default=None)


def _entry_for(cat: dict[str, Any], group: str, server_id: str) -> dict[str, Any] | None:
    """The entry for this server in this group or its nearest parent ("*" is the organisation).
    The same rule as org_sign.approved_surface, which reads the same catalogues."""
    best: tuple[int, dict[str, Any]] | None = None
    for e in cat.get("entries") or []:
        if not isinstance(e, dict) or e.get("server_id") != server_id:
            continue
        g = e.get("group")
        if g == "*":
            depth = 0
        elif isinstance(g, str) and (group == g or group.startswith(g + "/")):
            depth = g.count("/") + 1
        else:
            continue
        if best is None or depth > best[0]:
            best = (depth, e)
    return best[1] if best else None


_TWIN_FIELDS = ("group", "surface", "tools", "props", "approved_by", "approved_at")


def entry_for_ids(cat: dict[str, Any], group: str, server_id: str,
                  also_id: str | None = None) -> dict[str, Any] | None:
    """The entry for `server_id`; failing that, for a re-keyed nameless server's OLD config-name id
    `also_id`, but only an entry an approver on the EARLIER release signed (FOUNDER 9 Dec 2026).

    An up-to-date approver signs a nameless server under its new id AND its old id, two entries alike
    in everything but the id. An old-id entry with such a twin was therefore signed for a server
    whose new id is another one (another URL or package under the same config name): it is never
    taken. One without a twin came from an earlier-release approver, who could sign nothing else.
    MIGRATION: remove the `also_id` path in the release after next."""
    entry = _entry_for(cat, group, server_id)
    if entry is not None or not also_id or also_id == server_id:
        return entry
    old = _entry_for(cat, group, also_id)
    if old is None:
        return None
    for e in cat.get("entries") or []:
        if (isinstance(e, dict) and e is not old and e.get("server_id") != also_id
                and all(e.get(f) == old.get(f) for f in _TWIN_FIELDS)):
            return None
    return old


def _hold(code: str, server: str, tool: str, why: str) -> Decision:
    return Decision(False, code, f"mcpgawk is blocking {server}.{tool}: {why} Your organisation's "
                                 f"security team approves it; your other approved tools keep working.")


#: What a never-approved hold says about the request, by whether this laptop reports to its
#: organisation (W2: the old text claimed "A request has been made" with nothing behind it).
NOT_APPROVED_REPORTING = ("your organisation has not approved this server yet. It is listed for your "
                          "administrator in this laptop's next report.")
NOT_APPROVED_SILENT = ("your organisation has not approved this server yet, and this laptop is not "
                       "reporting to its organisation, so no one has been told. Ask your IT team.")


def decide(cat: dict[str, Any] | None, *, group: str, server_id: str, tool: str,
           seen: dict[str, str] | None, server: str = "this server",
           reporting: bool = False, also_id: str | None = None) -> Decision:
    """Allow only a tool whose fingerprint on this laptop equals the approved one. `cat` is an
    ACCEPTED catalogue (org_sign.accept_catalogue), never a raw file; `seen` is
    tool_fingerprints() of this laptop's last sighting of the server. `also_id`: a re-keyed nameless
    server's old id (entry_for_ids)."""
    if not isinstance(cat, dict):
        return _hold("no-catalogue", server, tool,
                     "this laptop has no current approved list from your organisation.")
    entry = entry_for_ids(cat, group, server_id, also_id)
    if entry is None:
        return _hold("not-approved", server, tool,
                     NOT_APPROVED_REPORTING if reporting else NOT_APPROVED_SILENT)
    approved = entry.get("tools") if isinstance(entry.get("tools"), dict) else {}
    if tool not in approved:
        return _hold("added", server, tool, "this tool was added after the server was approved.")
    if not isinstance(seen, dict) or tool not in seen:
        return _hold("not-seen", server, tool,
                     "this laptop has not checked this server yet. It does so automatically.")
    if seen[tool] != approved[tool]:
        return _hold("changed", server, tool,
                     "this tool has changed since your organisation approved it.")
    props = entry.get("props") if isinstance(entry.get("props"), dict) else {}
    p = props.get(tool)
    return Decision(True, "approved", approved_props=list(p) if isinstance(p, list) else None)
