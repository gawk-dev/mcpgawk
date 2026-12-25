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
    from .decision import utf8
    return utf8(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False))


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


#: The rule a sighting's full-length digests were minted by (`surface_judge.STRONG_RULE`; this
#: module is loaded by file path and imports nothing of ours).
_STRONG_RULE = 1
#: How many of a server's most recent sightings are searched for full-length evidence, and how
#: many surfaces it is kept for.
_STRONG_LOOKBACK, _STRONG_KEPT = 50, 4


#: `surface_judge.LONE_SURROGATE_MARK` (this module imports nothing of ours): what a text, or a
#: name, holding a lone surrogate gets in place of a full-length digest.
_LONE_SURROGATE_MARK = "unverified:lone-surrogate"


def lone_marked(sighting: Any) -> bool:
    """Whether a sighting this build's scanner wrote carries the lone-surrogate mark in place of
    any full-length digest (a description or a name, of any item). Such a sighting has
    full-length digests that cannot vouch for it: never "no evidence" (second review, 13 Dec 2026,
    B1: the readers below returned None for it, and the server fell back to the older check).
    `schemas2` is read too, but no writer puts the mark there today: a schema is digested from
    `drift._canonical`, whose JSON escapes a lone surrogate (third review, m9). Kept so a future
    writer that marks a schema fails closed."""
    if not isinstance(sighting, dict) or sighting.get("strong_rule") != _STRONG_RULE:
        return False
    return any(isinstance(m, dict) and _LONE_SURROGATE_MARK in m.values()
               for m in (sighting.get("items2"), sighting.get("schemas2")))


def tool_digests(sighting: Any) -> dict[str, str] | None:
    """`{tool name: full sha256 of its description}` from a sighting this build's scanner wrote
    (`items2`, covering exactly the items it lists), else None. Spec 2026-12-12 section 6."""
    if not isinstance(sighting, dict) or sighting.get("strong_rule") != _STRONG_RULE:
        return None
    items, items2 = sighting.get("items"), sighting.get("items2")
    if not (isinstance(items, dict) and isinstance(items2, dict) and set(items) == set(items2)):
        return None
    out: dict[str, str] = {}
    for key, value in items2.items():
        if not (isinstance(key, str) and isinstance(value, str) and len(value) == 64):
            return None
        if key.startswith("tool."):
            out[key[len("tool."):]] = value
    return out


def tool_schemas2(sighting: Any) -> dict[str, str] | None:
    """`{tool name: full sha256 of its input schema}` beside `tool_digests`, else None."""
    if tool_digests(sighting) is None or not isinstance(sighting.get("schemas2"), dict):
        return None
    out: dict[str, str] = {}
    for key in sighting["items2"]:
        if key.startswith("tool."):
            value = sighting["schemas2"].get(key)
            if not (isinstance(value, str) and len(value) == 64):
                return None
            out[key[len("tool."):]] = value
    return out


def last_scan(table: Any, pin: Any) -> tuple[dict[str, str] | None, dict[str, str] | None]:
    """`(description digests, schema digests)` of the LAST scan from one record's `org_strong`
    table, for the strong list (spec section 11). `(None, None)` unless the writer marked the
    entry as the last scan's own (`of_last`): an earlier scan under the same pin is not it."""
    last = table.get(pin) if isinstance(table, dict) and isinstance(pin, str) else None
    if not (isinstance(last, dict) and last.get("of_last") is True
            and isinstance(last.get("items2"), dict) and isinstance(last.get("schemas2"), dict)):
        return None, None
    return last["items2"], last["schemas2"]


def strong_candidates(sightings: Any, keep: Any = ()) -> dict[str, dict[str, dict[str, str]]]:
    """`{pin: {"tools": fingerprints, "items2": digests}}` from this laptop's own recent sightings:
    what `org_strong` is taken from. Unsigned local state, like `org_seen`. Nothing here says the
    organisation approved that surface: `strong_for` checks it against the signed entry."""
    # `keep`: the surfaces the organisation's signed list names. A sighting of one of them is
    # NEVER dropped for the cap (review 12 Dec 2026, finding 4: four junk surfaces evicted the
    # approved one, and the swap was then judged on the short fingerprint). The cap is for the
    # rest.
    out: dict[str, dict[str, dict[str, str]]] = {}
    others = 0
    recent = sightings[-_STRONG_LOOKBACK:] if isinstance(sightings, list) else []
    for s in reversed(recent):
        pin = s.get("pin") if isinstance(s, dict) else None
        if not (isinstance(pin, str) and pin) or pin in out:
            continue
        if pin not in keep and others >= _STRONG_KEPT:
            continue
        digests = tool_digests(s)                   # first: an older sighting stops here, cheaply
        if digests is None:
            continue
        fps = tool_fingerprints(s)
        if fps is None or set(fps) != set(digests):
            continue
        out[pin] = {"tools": fps, "items2": digests}
        others += pin not in keep
    return out


def candidates_from(table: Any, pin: Any, seen: Any) -> tuple[Any, dict[str, str] | None]:
    """`(candidates, seen2)` from one record's `org_strong` table in the guard file. The writer
    leaves the last surface's fingerprints out (they are `org_seen`); they are put back here.
    `seen2` is the last sighting's own digests, or None when it has none."""
    if not isinstance(table, dict) or not (isinstance(pin, str) and pin):
        return table, None
    last = table.get(pin)
    if not isinstance(last, dict):
        return table, None
    if "tools" not in last and isinstance(seen, dict):
        table = {**table, pin: {**last, "tools": seen}}
    items2 = last.get("items2")
    return table, items2 if isinstance(items2, dict) else None


def strong_for(entry: dict[str, Any], candidates: Any) -> dict[str, str] | None:
    """`org_strong` for a signed entry: this laptop's own full-length digests, taken at a sighting
    whose pin equalled the signed `surface` with equal key sets and equal fingerprints. Else None."""
    surface, approved = entry.get("surface"), entry.get("tools")
    if not (isinstance(surface, str) and surface and isinstance(approved, dict)
            and isinstance(candidates, dict)):
        return None
    c = candidates.get(surface)
    if not isinstance(c, dict) or c.get("tools") != approved:
        return None
    items2 = c.get("items2")
    if not (isinstance(items2, dict) and set(items2) == set(approved)):
        return None
    return items2


#: The rows of spec 2026-12-12 section 6 (O5 is decided before this module is asked).
O1, O2, O3, O4 = "O1", "O2", "O3", "O4"


def surface_state(entry: dict[str, Any], seen: Any, pin: Any, candidates: Any = None,
                  seen2: Any = None) -> str | None:
    """Which row of the table this laptop is in for one signed entry, or None when it cannot be
    told (no pin for the last sighting: an older mcpgawk wrote the guard file; no `surface` in the
    entry; no sighting). None is judged exactly as before this table existed."""
    surface, approved = entry.get("surface"), entry.get("tools")
    if not (isinstance(surface, str) and surface and isinstance(pin, str) and pin
            and isinstance(approved, dict) and isinstance(seen, dict)):
        return None
    same = _same_fingerprints(approved, seen)
    if _surface_equal(pin, surface):
        return O1 if same else None
    if strong_for(entry, candidates) is not None and isinstance(seen2, dict):
        return O2
    return O3 if same else O4


def _repeat_of(plain: str) -> str | None:
    """`surface_judge.repeat_of`, word for word (this module is loaded by file path and imports
    nothing of ours): `x#3` -> `x` for a suffix the key builder writes, else None."""
    base, sep, n = plain.rpartition("#")
    if sep and base and n.isascii() and n.isdigit() and n[0] != "0" and int(n) >= 2:
        return base
    return None


def keys_for(tool: str, *maps: Any) -> set[str]:
    """Every key, in any of the maps, that may stand for the tool NAME `tool`
    (`surface_judge.names_of`): the key itself, and a key that reads as a repeat of one that is
    there (`x#2` beside `x` is the second `x`, or a tool of that very name). A call arrives under
    a name; every definition that name could reach has to be the approved one."""
    out: set[str] = set()
    for m in maps:
        if not isinstance(m, dict):
            continue
        for key in m:
            cur = str(key)
            while True:
                if cur == tool:
                    out.add(str(key))
                    break
                base = _repeat_of(cur)
                if base is None or base not in m:
                    break
                cur = base
    return out


def _surface_equal(pin: str, surface: str) -> bool:
    return pin == surface


def _same_fingerprints(approved: dict[str, Any], seen: dict[str, Any]) -> bool:
    """Equal key sets and every fingerprint equal: nothing the older check can itemise."""
    return set(approved) == set(seen) and all(seen[t] == approved[t] for t in approved)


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


#: S2 on a laptop that has never reported: `mcpgawk org send` asks for nothing there (approved 25 Dec 2026 (the founder's "yes", plan D31);
#: not in the spec, review 25 Dec 2026, L7).
STRONG_LIST_MISSING_SILENT = (
    "mcpgawk is blocking {server}.{tool}: your organisation requires the full-length record of "
    "each approved server, and this laptop has none for {server}. This laptop has not sent "
    "your organisation a report yet: run mcpgawk org status.")


def _hold(code: str, server: str, tool: str, why: str) -> Decision:
    return Decision(False, code, f"mcpgawk is blocking {server}.{tool}: {why} Your security team "
                                 f"can approve it; your other approved tools keep working.")


#: S32 (spec plane phase 2, item B): "not seen", for a server the 15-minute job does not look at
#: by itself (a project entry, a changed command, never scanned). The whole sentence. A copy of
#: `org_rescan.S32_NOT_COVERED`, kept here because this file is loaded by path and imports nothing
#: of ours; tests/test_the_not_seen_hold_says_who_looks_next.py pins the two equal.
NOT_SEEN_RUN_SCAN = ("mcpgawk is blocking {server}.{tool}: this laptop has not checked this server "
                     "yet. Run mcpgawk scan to check it.")


def _not_seen(server: str, tool: str, rescanned: Any) -> Decision:
    """The "not seen" hold. "It does so automatically" only where the job covers the record; any
    doubt (a question that raises, an answer that is not True) says to scan. A hold either way."""
    try:
        covered = rescanned() if callable(rescanned) else rescanned
    except Exception:                               # noqa: BLE001 - the words only; still a hold
        covered = False
    if covered is True:
        return _hold("not-seen", server, tool,
                     "this laptop has not checked this server yet. It does so automatically.")
    return Decision(False, "not-seen", NOT_SEEN_RUN_SCAN.format(server=server, tool=tool))


#: What a never-approved hold says about the request, by whether this laptop reports to its
#: organisation (W2: the old text claimed "A request has been made" with nothing behind it).
NOT_APPROVED_REPORTING = ("your organisation has not approved this server yet. mcpgawk lists it for "
                          "your security team in this laptop's next report.")
NOT_APPROVED_SILENT = ("your organisation has not approved this server yet, and this laptop is not "
                       "reporting to its organisation, so your security team has not been told. "
                       "Ask them to approve it.")


#: This build's own wording (awaiting approval). The whole server is held, so the sentence every
#: other hold ends on ("your other approved tools keep working") is not said.
SURFACE_UNVERIFIED = ("mcpgawk is blocking {server}.{tool}: for {server}, mcpgawk cannot confirm "
                      "which of its tools stayed the same since your organisation approved it, so "
                      "it blocks every call to {server} until your security team approves it "
                      "again.")
#: PROPOSED (second review, 13 Dec 2026, B1): the last scan found a tool name or description with
#: a character that cannot be checked; no approval vouches for it, so the remedy is the server's.
SURFACE_UNCHECKABLE = ("mcpgawk is blocking {server}.{tool}: a tool name or description of "
                       "{server} contains a malformed character mcpgawk cannot check, so mcpgawk "
                       "cannot confirm which of its tools stayed the same since your organisation "
                       "approved it. It blocks every call to {server} until the server stops "
                       "sending that character.")
#: Which sighting carried the mark (`org_lone` in the guard file): the last one, or one of the
#: surface the organisation signed.
LONE_LAST, LONE_SIGNED = "last", "signed"
#: Phase 2 string S2 (wording approved 25 Dec 2026 (the founder's "yes", plan D31); docs/spec-plane-phase2-2026-12-24.md, item D part 1): the
#: anchor requires the strong list and this laptop holds no verified strong entry for the server.
STRONG_LIST_MISSING = ("mcpgawk is blocking {server}.{tool}: your organisation requires the "
                       "full-length record of each approved server, and this laptop has none for "
                       "{server}. mcpgawk asks for it at its next report. Run mcpgawk org send to "
                       "ask now.")


def decide(cat: dict[str, Any] | None, *, group: str, server_id: str, tool: str,
           seen: dict[str, str] | None, server: str = "this server",
           reporting: bool = False, also_id: str | None = None,
           pin: str | None = None, strong: Any = None,
           seen2: dict[str, str] | None = None, signed2: Any = None,
           last2: Any = (None, None), lone: Any = None,
           require_strong: bool = False, rescanned: Any = True) -> Decision:
    """Allow only a tool whose fingerprint on this laptop equals the approved one. `cat` is an
    ACCEPTED catalogue (org_sign.accept_catalogue), never a raw file; `seen` is
    tool_fingerprints() of this laptop's last sighting of the server. `also_id`: a re-keyed nameless
    server's old id (entry_for_ids).

    `pin`, `strong`, `seen2` (spec 2026-12-12 section 6): the last sighting's pin, this laptop's
    `strong_candidates`, and the last sighting's `tool_digests`. With them the table O1 to O4
    applies; without a pin the answer is the one this function always gave.

    `lone` (`org_lone`): the last sighting, or a sighting of the signed surface, carries the
    lone-surrogate mark. The server is held whole, before either table: its full-length digests
    exist and cannot vouch for it, which is not the "older scanner" case (second review, B1).

    `require_strong` (the anchor's key, phase 2): a server with no verified strong entry in
    `signed2` is held, where the answer otherwise falls to the older check.

    `rescanned` (phase 2, item B, case N13): does the 15-minute job look at this record by itself?
    A bool, or a callable asked ONLY when the answer is about to be "not seen" (so an allowed call
    pays nothing for it). It chooses the words of that hold and nothing else."""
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
        return _not_seen(server, tool, rescanned)
    # BY NAME, over every definition the name could reach (review 12 Dec 2026, finding 1): a
    # server that lists `x` twice has two keys, and a call says only `x`.
    mine_keys = keys_for(tool, approved, seen)
    if any(k not in approved or k not in seen or seen[k] != approved[k] for k in mine_keys):
        return _hold("changed", server, tool,
                     "this tool has changed since your organisation approved it.")
    if lone == LONE_LAST:
        return Decision(False, "surface-unverified", SURFACE_UNCHECKABLE.format(server=server, tool=tool))
    if lone == LONE_SIGNED:
        return Decision(False, "surface-unverified", SURFACE_UNVERIFIED.format(server=server, tool=tool))
    mine2 = signed2.get((entry.get("group"), entry.get("server_id"))) if isinstance(signed2, dict) else None
    if not isinstance(mine2, dict) and require_strong:
        return Decision(False, "strong-list-missing",
                        (STRONG_LIST_MISSING if reporting else STRONG_LIST_MISSING_SILENT).format(
                            server=server, tool=tool))
    if isinstance(mine2, dict):
        # THE STRONG LIST (spec 2026-12-12 section 11, V1 to V5): the organisation signed whole
        # digests for this server. The last scan is judged against THOSE; nothing is read from
        # this laptop's history, so there is no O4.
        d2, s2 = last2 if isinstance(last2, tuple) and len(last2) == 2 else (None, None)
        if not (isinstance(d2, dict) and isinstance(s2, dict)):
            return _not_seen(server, tool, rescanned)
        a2, as2 = mine2["items2"], mine2["schemas2"]
        for k in mine_keys | keys_for(tool, a2, d2):
            if not (isinstance(a2.get(k), str) and a2.get(k) == d2.get(k)
                    and isinstance(as2.get(k), str) and as2.get(k) == s2.get(k)):
                return _hold("changed", server, tool,
                             "this tool has changed since your organisation approved it.")
        if pin != entry.get("surface") and a2 == d2 and as2 == s2 and _same_fingerprints(approved, seen):
            return Decision(False, "surface-unverified",
                            SURFACE_UNVERIFIED.format(server=server, tool=tool))
        props = entry.get("props") if isinstance(entry.get("props"), dict) else {}
        p = props.get(tool)
        return Decision(True, "approved", approved_props=list(p) if isinstance(p, list) else None)
    state = surface_state(entry, seen, pin, strong, seen2)
    if state == O3:
        # The measured attack: the surface moved and every fingerprint still agrees. Nothing here
        # can say which tool it was, so no tool of this server runs.
        return Decision(False, "surface-unverified",
                        SURFACE_UNVERIFIED.format(server=server, tool=tool))
    if state == O2:
        mine = strong_for(entry, strong)
        if any(not (isinstance(mine.get(k), str) and isinstance(seen2.get(k), str)
                    and seen2[k] == mine[k]) for k in mine_keys | keys_for(tool, mine, seen2)):
            return _hold("changed", server, tool,
                         "this tool has changed since your organisation approved it.")
        if mine == seen2 and _same_fingerprints(approved, seen):
            # DEFENCE IN DEPTH: the surface is not the signed one, and no digest and no
            # fingerprint of any tool differs. Something no key shows has moved: as O3.
            return Decision(False, "surface-unverified",
                            SURFACE_UNVERIFIED.format(server=server, tool=tool))
    props = entry.get("props") if isinstance(entry.get("props"), dict) else {}
    p = props.get(tool)
    return Decision(True, "approved", approved_props=list(p) if isinstance(p, list) else None)
