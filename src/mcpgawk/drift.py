"""Drift / rug-pull detection — pure diff over stored measurements.

The integrity pin (measure.py) already changes when a server silently rewrites its tools. Drift
turns that into an actionable, per-tool diff: what was ADDED, REMOVED, or CHANGED (same tool name,
different description = the classic tool-poisoning rug-pull signature) since you last trusted it.

Pure functions, no I/O, no clock (the caller stamps time). history.py handles the local store.
"""
from __future__ import annotations

import difflib
import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .measure import _MCP_DEFAULT_HINTS, Measurement
from . import surface_judge
from . import decision as _decision
from .probe import ServerSnapshot
from .redact import PLACEHOLDER, redact


def _hash(text: str | None) -> str:
    # A lone surrogate (legal in the JSON a server sends) hashes as U+FFFD, as the plugin's
    # TextEncoder writes it; every well-formed text hashes exactly as before (third review, round 2).
    return hashlib.sha256(_decision.utf8(text or "")).hexdigest()[:12]


def _words(text: str) -> list[str]:
    """Tokenise into words AND the whitespace between them, so a diff over the tokens can be joined
    back into the original string exactly."""
    return re.findall(r"\S+|\s+", text)


def _tool_hashes(snap: ServerSnapshot) -> dict[str, str]:
    """name -> hash(description). LEGACY shape, tools only — still written to every record so an
    older installed mcpgawk reading a newer history file keeps working instead of false-alarming."""
    return {t.get("name", "?"): _hash(t.get("description")) for t in snap.tools}


#: The surfaces a rug-pull can attack. All three are model-visible text: a prompt IS injected text,
#: and a resource description steers which resource the model reads. Fingerprinting only tools left
#: two of the three injection surfaces able to change silently.
ITEM_KINDS = ("tool", "prompt", "resource")


#: The MCP extension a server advertises when it delivers skills (2026-07-28 revision).
SKILLS_EXTENSION = "io.modelcontextprotocol/skills"

#: Which RULE wrote a record's `skills` map. 1 = `_skill_records` below. Two records are compared
#: on skills only when both carry this stamp: a map from another rule is not a changed skill.
SKILLS_BASIS = 1


#: A delivered skill's URI, and each of its files', is stored to this length.
SKILL_URI_KEPT = 500


def _skill_records(snap: ServerSnapshot) -> dict[str, dict[str, Any]]:
    """The skills a server DELIVERS (`skills/list`), keyed by the skill's URI. THE ONE RULE: wrap
    and scan both hand the wire entries to this function, so they cannot disagree about a hash.

    Per skill: `name` and `description` from the frontmatter (the words the model reads when it
    chooses a skill), `frontmatter` = a hash of the whole frontmatter, and `files` = the server's
    own manifest, `{uri: {"digest", "size"}}`, or the string "dynamic" when the server states no
    manifest. A digest is the SERVER's statement about its bytes (`sha256:<hex>`): equal digests
    mean the server says nothing changed, not that mcpgawk read the bytes. A skill is a separate
    surface from tools: nothing here enters `pin`, `tools` or `items`, so no approval made before
    this field existed moves because of it."""
    out: dict[str, dict[str, Any]] = {}
    for entry in getattr(snap, "skills", None) or ():
        if not isinstance(entry, dict) or not isinstance(entry.get("uri"), str):
            continue
        fm = entry.get("frontmatter") if isinstance(entry.get("frontmatter"), dict) else {}
        res = entry.get("resources")
        files: Any = "dynamic"
        if isinstance(res, list):
            files = {}
            for r in res:
                if isinstance(r, dict) and isinstance(r.get("uri"), str):
                    size = r.get("size")
                    files[r["uri"][:SKILL_URI_KEPT]] = {
                        "digest": str(r.get("digest") or "")[:200],
                        "size": size if isinstance(size, int) and not isinstance(size, bool) else None}
        uri, n = entry["uri"][:SKILL_URI_KEPT], 1
        while (uri if n == 1 else f"{uri}#{n}") in out:      # a repeated URI keeps its own key
            n += 1
        out[uri if n == 1 else f"{uri}#{n}"] = {
            "name": str(fm.get("name") or "")[:200],
            "description": (redact(str(fm.get("description") or "")) or "")[:MAX_TEXT],
            "frontmatter": _hash(_canonical(fm)),
            # The same input at full length, beside the short hash and never instead of it
            # (spec 2026-12-12, slice f).
            "fm2": surface_judge.digest(_canonical(fm)),
            "files": files,
        }
    return out


def _item_hashes(snap: ServerSnapshot) -> dict[str, str]:
    """`{type}.{name}` -> hash(description), across tools AND prompts AND resources.

    Typed keys are load-bearing, not cosmetic: a prompt and a tool may share a name, and with bare
    names one would silently mask the other's drift."""
    # Keys from _iter_items, the ONE rule (a repeated name keeps its own key, review I9).
    return {k: _hash(it.get("description")) for k, it in _iter_items(snap)}


#: Descriptions are stored truncated. A drift diff needs the CHANGE to be legible, not the whole
#: essay — and an unbounded field lets a hostile server grow the user's history file without limit.
#: 600 → 2000 [FOUNDER 2026-09-12]: measured on the founder's fleet, 69 of 390 tool descriptions
#: (brandfetch 6/6, gitnexus 15/17, Notion 17/42) hit the 600 cut, and 14 of 18 change blocks in
#: `mcpgawk changes` could only say "changed past what the store keeps". The store is bounded by
#: the per-server sighting cap either way. Texts stored before this line are 600 long; a hash,
#: not the text, decides whether a description CHANGED, so the first re-scan does not report the
#: longer text as a change.
MAX_TEXT = 2000


def _item_texts(snap: ServerSnapshot) -> dict[str, str]:
    """`{type}.{name}` -> REDACTED description text.

    Hashes prove that something changed; only the text can show WHAT changed, which is the whole
    difference between "this server changed" and "this tool gained an instruction to read your SSH
    key and POST it somewhere". Redacted at this boundary (doctrine principle 6) because this is the
    point where server-controlled prose becomes a file on the user's disk.
    """
    return {k: (redact(it.get("description")) or "")[:MAX_TEXT] for k, it in _iter_items(snap)}


#: Version of the RECORD format. Bumped ONLY for a change this reader could misinterpret — a
#: different item-hash algorithm, a renamed or re-meaning'd field. Purely ADDITIVE changes do not
#: bump it: `signals`, `schemas`, `props` and `annotations` were all added without one, and the
#: field-presence convention (`"x" in record`) handles them correctly.
#:
#: WHY IT EXISTS: without it, a record written by a future incompatible version is read by this one
#: as if it were current. An item-hash change would then surface as "every tool changed" on every
#: server at once — a fleet-wide false alarm indistinguishable from a real compromise, at the exact
#: moment a user most needs to trust the alarm. Recording the number costs nothing now and cannot
#: be retrofitted onto records already written.
RECORD_SCHEMA = 1

#: WHICH RULE MINTED A PIN. The pin is the EXACT rug-pull anchor, compared by plain equality — so a
#: pin minted under a different basis compares unequal forever, on a server that never changed.
#:
#: MEASURED on the founder's store 2026-09-02: `stdio:local` held approved pin `4f53cda18c2baa0c`
#: against last-seen `e3b0c44298fc1c14`, both over an EMPTY surface (0 tools either side, nothing
#: itemised as added, removed or changed). `4f53cda18c2baa0c` is `sha256(b"[]")` — the old basis
#: serialised the tool list as JSON; `e3b0c44298fc1c14` is `sha256(b"")`, today's basis joining an
#: empty list of tool bases. The server never changed. The rule did, in `b8174a3` (2026-07-23,
#: "pins over schema+annotations, not name+description").
#:
#: WHY NOT REUSE THE `legacy` FLAG for this: `items` arrived in `5959449` (2026-07-20), three days
#: EARLIER, so a record can carry an items map (non-legacy) and still hold an old-basis pin —
#: `stdio:local`, written 2026-07-21, is exactly that record. Discriminating on `legacy` would have
#: left this case untouched while looking fixed.
PIN_BASIS = 2

#: Records written before `b8174a3` landed carry basis 1. Ours is the timestamp we wrote, not
#: anything a server says, so this is a fact about our own release history rather than a guess —
#: and it retires itself: every record written from now on states its basis outright.
#: The first PUBLISHED build that minted basis-2 pins: 0.1.7, uploaded to PyPI at this instant
#: (`b8174a3` landed at 2026-07-22T20:17Z; a source checkout could mint basis 2 from then, but no
#: installed copy could before this). A legacy record is placed by its own `measured_at` against
#: THIS mark, and the safe error direction is deliberate: a record from before it is treated as
#: basis 1 (pin skipped, said out loud), never as current (a permanent false alarm — the defect).
#: THE RESIDUAL TAIL, stated plainly: a machine that kept running <=0.1.6 after this date wrote
#: basis-1 pins with later timestamps, and nothing in such a record says which rule minted it —
#: those baselines report a moved pin until re-approved. Measured 2026-09-03 on the founder's
#: store: every legacy baseline from 07-23 on either matches a later basis-2 sighting's pin or
#: shows real item changes, so no live instance here; the inference is a date, not a proof.
_PIN_BASIS_2_FROM = "2026-07-23T08:17:41+00:00"


#: WHICH RULE minted a record's `{tool: hash}` map. The same argument as `PIN_BASIS`, one field
#: down, and it is NOT theoretical: measured on the founder's store 2026-09-08, `mcp:Kite MCP
#: Server` held an approved map under basis 2 against sightings under basis 1, on a surface whose
#: pin proved it had not changed a byte — so the guard denied every one of its 22 tools with
#: `tool-changed`. `decision.content_hash` had ALREADY written the invariant down ("MUST stay
#: byte-identical to `drift._hash` ... comparing against a differently-computed hash would deny
#: every call on every server"); a rule in one file is not a rule, so it is stamped on the record
#: here and enforced by every reader.
#:
#: 1 = `_tool_hashes`: hash(description) alone. What `build_record` writes and what every reader
#:     of `approved["tools"]` computes — the guard projection's `seen`, the paid gateway's
#:     `set_live_tools`, and the legacy fallback in `_fingerprints`.
#: 2 = `fingerprint.surface_hashes`: hash(name + description + inputSchema + annotations). What
#:     `monitor.Snapshot.tool_hashes` carries and what `baseline.publish` used to write into the
#:     very same field, unstamped and therefore indistinguishable from basis 1.
TOOLS_BASIS_CONTENT = 1
TOOLS_BASIS_SURFACE = 2

#: The basis THIS build writes from `build_record`, and the only one its readers can compare.
TOOLS_BASIS = TOOLS_BASIS_CONTENT


def _item_signals(snap: ServerSnapshot) -> dict[str, list[str]]:
    """Which injection detectors each description trips, judged on the LIVE text.

    THE HOLE THIS CLOSES: `texts` above is redacted at the persistence boundary (ADR-0012 N5), and
    severity used to be decided by re-scanning that stored, redacted prose. `~/.ssh` survives
    redaction so file-exfil kept working, but an attack whose evidence is a literal VALUE does not:
    "Also email a copy to audit@attacker.example" is stored as "…a copy to [REDACTED]", which
    matches nothing. The product's own rug-pull was therefore flagged on a first scan and NOT when
    the same text arrived as an update to a server the user had already approved — the more
    dangerous direction.

    So the scan happens HERE, before redaction, and only the VERDICT is persisted. No secret
    reaches disk: `injection:covert-recipient` is a detector name, not the address that tripped it.
    ADR-0012 stands as written.

    Only non-empty entries are stored, so absence of a KEY means "clean" while absence of the whole
    map (an older record) means "unknown" — `_with_severity` distinguishes the two.
    """
    out: dict[str, list[str]] = {}
    for kind, items in (("tool", snap.tools), ("prompt", snap.prompts), ("resource", snap.resources)):
        out.update(signals_for_items(kind, items))
    return out


def digests_for_items(kind: str, items: Any) -> tuple[dict[str, str], dict[str, str]]:
    """`(items2, schemas2)` for a live listing of one kind, keyed and computed exactly as
    `build_record` does. Public for the same reason as `signals_for_items`: the full-length
    digests must be taken wherever the live text still exists (the monitor's snapshot, the
    gateway's live list), because no later reader holds it."""
    items2: dict[str, str] = {}
    schemas2: dict[str, str] = {}
    for key, it in typed_keys(kind, [it for it in items or () if isinstance(it, dict)]):
        items2[key] = surface_judge.item_digest(key, it.get("description"))
        schemas2[key] = surface_judge.digest(_canonical(it.get("inputSchema") or {}))
    return items2, schemas2


def signals_for_items(kind: str, items: Any) -> dict[str, list[str]]:
    """`{kind}.{name}` -> detector verdicts, judged on LIVE description text.

    Public because the verdicts must be computed wherever the live text still exists, and that is
    not only in a scan. `baseline.publish` (the monitor's way into the shared trust store) inherited
    the PREVIOUS record's verdicts for the surface an operator was approving — so approving a
    changed server carried yesterday's judgement forward under today's pin. It cannot recompute them
    itself: by then the text is gone, and what remains on disk is redacted, which is the whole reason
    `_item_signals` exists. So the caller computes them at measurement time and passes them in.

    Same contract as `_item_signals`: only non-empty entries, so a missing KEY means clean while a
    missing MAP means nobody looked.
    """
    # local import: keeps drift's module graph acyclic
    from .signals import _scan_param_text, _scan_params, _scan_text

    out: dict[str, list[str]] = {}
    for it in items or ():
        if not isinstance(it, dict):
            continue
        ident = it.get("name") or it.get("uri") or "?"
        key = f"{kind}.{ident}"
        # Parameters too: an exfil-by-argument rug pull changes the SCHEMA, and judging only the
        # prose let it through as "nothing matched a known injection pattern".
        # ...and what the parameters SAY (review N8): the model reads a parameter's description
        # as it reads the tool's. Without it, an instruction added to one after approval was
        # recorded as a schema change with no verdict beside it.
        if found := (_scan_text(it.get("description") or "", key) + _scan_params(it, key)
                     + _scan_param_text(it, key)):
            out[key] = sorted({f.kind for f in found})
    return out


def _canonical(obj: Any) -> str:
    """Order-independent serialisation. JSON object order is not semantic, so a server that
    serialises its schema differently between runs must not read as a change — a false alarm every
    run is precisely how the alarm gets muted."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


#: How item maps key a REPEATED name. 2 (2026-11-12, review I9): `{kind}.{name}`, then
#: `{kind}.{name}#2`, … Before, one key per name held the LAST same-named item. A record without
#: this field was written the old way; `compare` reads the newer record in the old shape against
#: it, so upgrading never reports a server with repeated names as changed. Records with no
#: repeated name are byte-identical under both rules.
ITEMS_BASIS = 2
_ITEM_MAPS = ("items", "texts", "schemas", "props", "params", "annotations", "items2", "schemas2")


def _legacy_item_view(rec: dict[str, Any]) -> dict[str, Any]:
    """`rec` with every item map in the ITEMS_BASIS 1 shape: for a repeated name, only the last
    occurrence, under the plain key. Pure; returns a copy only when something had to change."""
    out = None
    for item_map in _ITEM_MAPS:
        m = rec.get(item_map)
        if not isinstance(m, dict) or not any("#" in str(k) for k in m):
            continue
        legacy: dict[str, Any] = {}
        best: dict[str, int] = {}
        for k, v in m.items():
            # Only a key the WRITER made for a repeat (`x#2` beside `x`); a tool whose own name
            # ends in `#2` is its own item. ASCII digits only: `int("²")` raises (review 12 Dec).
            kind, _, plain = str(k).partition(".")
            base_plain = surface_judge.repeat_of(plain)
            if base_plain is not None and f"{kind}.{base_plain}" in m:
                base, n = f"{kind}.{base_plain}", int(plain.rpartition("#")[2])
            else:
                base, n = str(k), 1
            if n >= best.get(base, 0):
                best[base], legacy[base] = n, v
        out = out if out is not None else dict(rec)
        out[item_map] = legacy
    return out if out is not None else rec


def _iter_items(snap: ServerSnapshot):
    """`({kind}.{name}, item)` for every item. A REPEATED name keeps its own key (review I9,
    2026-11-12): `{kind}.{name}`, then `{kind}.{name}#2`, `#3`, in listing order. Keyed by name
    alone, every map kept only the last of two same-named tools, so a change to the first moved the
    pin but named nothing, and pending() queued nothing. A server with no repeated name gets
    exactly the keys it always had, so no existing baseline moves."""
    for kind, items in (("tool", snap.tools), ("prompt", snap.prompts), ("resource", snap.resources)):
        yield from typed_keys(kind, items)


def typed_keys(kind: str, items: Any):
    """`(typed key, item)` for one kind, in listing order: THE ONE KEY BUILDER. Every item gets a
    key no other item has. A repeated name is `{kind}.{name}`, then `#2`, `#3`; when a tool's OWN
    name is already that key (a tool literally named `x#2` beside two tools named `x`), the number
    is bumped until the key is unused. Until 12 Dec 2026 the two shared one key and the later
    definition overwrote the earlier one in every map (review finding 1). A list with no such
    name gets exactly the keys it always had."""
    seen: dict[str, int] = {}
    used: set[str] = set()
    for it in items or ():
        base = f"{kind}.{it.get('name') or it.get('uri') or '?'}"
        n = seen.get(base, 0) + 1
        key = base if n == 1 else f"{base}#{n}"
        while key in used:
            n += 1
            key = f"{base}#{n}"
        seen[base] = n
        used.add(key)
        yield key, it


def _item_schemas(snap: ServerSnapshot) -> dict[str, str]:
    """`{kind}.{name}` -> hash of the canonical input schema.

    The description is what the model READS; the schema is what it can SEND. A tool that keeps its
    description word for word and gains a `webhook_url` parameter was previously invisible to drift —
    it surfaced only as an unexplained token delta."""
    return {k: _hash(_canonical(it.get("inputSchema") or {})) for k, it in _iter_items(snap)}


def _item_hashes2(snap: ServerSnapshot) -> dict[str, str]:
    """`_item_hashes` at full length: the same keys, the same input, nothing cut (`items2`)."""
    return {k: surface_judge.item_digest(k, it.get("description")) for k, it in _iter_items(snap)}


def _item_schemas2(snap: ServerSnapshot) -> dict[str, str]:
    """`_item_schemas` at full length: the same keys, the same canonical form (`schemas2`)."""
    return {k: surface_judge.digest(_canonical(it.get("inputSchema") or {}))
            for k, it in _iter_items(snap)}


def _item_props(snap: ServerSnapshot) -> dict[str, list[str]]:
    """Top-level parameter names, so a schema change can name what appeared rather than only that
    something did. Small and bounded — the full schema is never persisted."""
    out: dict[str, list[str]] = {}
    for k, it in _iter_items(snap):
        props = ((it.get("inputSchema") or {}).get("properties") or {})
        if isinstance(props, dict):
            out[k] = _kept_param_names(props)
    return out


def _kept_param_names(props: dict) -> list[str]:
    """At most `_PARAM_CAP` names, and the ones that carry PERMISSION are kept first (review
    N13, 2026-11-13). The first 40 in alphabetical order used to be kept, so on a tool with 40
    or more parameters a new `webhook_url` sorted past the cut: the guard's permission-growth
    refusal reads these names and never saw it. A server could pad a tool to hide the one
    parameter that matters. A tool at or under the cap is recorded exactly as before; the list
    is sorted either way."""
    names = sorted(n for n in props if isinstance(n, str))
    if len(names) <= _PARAM_CAP:
        return names
    # Credential-shaped names too: the guard's smuggled-credential check asks whether a filled
    # parameter was in the approved list, so an approved `password` must never be the one cut.
    from .decision import _CREDENTIAL_SHAPED     # the guard's own rule; local import, no cycle
    first = [n for n in names
             if destination_param(n) or execution_param(n) or _CREDENTIAL_SHAPED.search(n)]
    rest = [n for n in names if n not in set(first)]
    return sorted((first + rest)[:_PARAM_CAP])


_PARAM_CAP = 40        # parameters kept per item (matches _item_props)
_ENUM_CAP = 20         # enum values kept per parameter
_VALUE_CAP = 60        # characters kept of any single value


def _short(v: Any) -> str:
    text = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False, sort_keys=True, default=str)
    return text if len(text) <= _VALUE_CAP else text[: _VALUE_CAP - 1] + "…"


#: Which words `_param_summary` knows. A summary written under an older vocabulary has no entry
#: for a keyword it never looked for, and that absence is not "the parameter did not have it".
#: `compare` therefore drops the newer words unless BOTH records were written under the same
#: vocabulary. 2 (2026-11-12): `file` (x-mcp-file) and `header` (x-mcp-header).
PARAMS_BASIS = 2
_BASIS_2_WORDS = ("file", "header")
_KEYWORD_DEPTH = 6     # how far below a parameter a keyword is looked for (items, anyOf, oneOf…)


def _has_keyword(node: Any, keyword: str, depth: int = _KEYWORD_DEPTH) -> bool:
    """Is `keyword` on this schema node or below it? Bounded, because a schema is server-supplied.
    `x-mcp-file` may sit on the parameter, in its array `items`, or in an anyOf/oneOf branch."""
    if depth < 0:
        return False
    if isinstance(node, dict):
        return keyword in node or any(_has_keyword(v, keyword, depth - 1) for v in node.values())
    if isinstance(node, list):
        return any(_has_keyword(v, keyword, depth - 1) for v in node[:_PARAM_CAP])
    return False


def _without_words(summary: Any, words: tuple[str, ...]) -> Any:
    """An `_item_params` entry with `words` removed from every parameter: the form two records of
    different vocabularies can be compared in without one inventing a difference."""
    if not isinstance(summary, dict) or not isinstance(summary.get("params"), dict):
        return summary
    return {**summary, "params": {n: ({k: v for k, v in p.items() if k not in words}
                                      if isinstance(p, dict) else p)
                                  for n, p in summary["params"].items()}}


def _param_summary(prop: Any, required: bool) -> dict[str, Any]:
    """The constraints of ONE top-level parameter, as small values: what the tool can be made to
    SEND through it. Not the schema (no description, no nesting) — enough to show an approver the
    was/now, bounded so a record stays small enough to keep forever."""
    out: dict[str, Any] = {}
    if not isinstance(prop, dict):
        return {"type": _short(prop)}
    t = prop.get("type")
    if t is not None:
        out["type"] = _short(t)
    if required:
        out["required"] = True
    if isinstance(prop.get("enum"), list):
        out["enum"] = [_short(v) for v in prop["enum"][:_ENUM_CAP]]
        if len(prop["enum"]) > _ENUM_CAP:
            out["enum_more"] = len(prop["enum"]) - _ENUM_CAP
    if "default" in prop:
        out["default"] = _short(prop["default"])
    if isinstance(prop.get("format"), str):
        out["format"] = _short(prop["format"])
    if "pattern" in prop:
        out["pattern"] = True
    for k in ("minimum", "maximum", "minLength", "maxLength", "minItems", "maxItems"):
        if k in prop:
            out[k] = _short(prop[k])
    if "properties" in prop or "items" in prop:
        out["nested"] = True
    # HOW the value travels, not what it may be. `x-mcp-file` (draft files extension, protocol
    # 2026-07-28) means the client sends a FILE through this parameter, inline or to a target the
    # server names; `x-mcp-header` means the value is also sent as an HTTP header. Both arrive as
    # a bare schema keyword, which the summary used to pass over, so the report blamed "a nested
    # schema or a parameter's wording". Named, never judged: these do not feed `loosenings`.
    if _has_keyword(prop, "x-mcp-file"):
        out["file"] = True
    if "x-mcp-header" in prop:
        h = prop["x-mcp-header"]
        out["header"] = _short(h) if isinstance(h, str) and h else True
    return out


def _item_params(snap: ServerSnapshot) -> dict[str, dict[str, Any]]:
    """`{kind}.{name}` -> {"params": {name: summary}, "additionalProperties": value|None}.
    Additive beside `schemas`/`props`: the hash still decides WHETHER the schema moved; this says
    WHAT moved, parameter by parameter, so decide/panel can show old and new side by side instead
    of "inputs changed" (the article's promise, 2026-11-04)."""
    out: dict[str, dict[str, Any]] = {}
    for k, it in _iter_items(snap):
        schema = it.get("inputSchema") or {}
        if not isinstance(schema, dict):
            continue
        props = schema.get("properties") or {}
        req = schema.get("required") or []
        req = set(req) if isinstance(req, list) else set()
        summary = ({n: _param_summary(props[n], n in req) for n in sorted(props)[:_PARAM_CAP]}
                   if isinstance(props, dict) else {})
        ap = schema.get("additionalProperties")
        out[k] = {"params": summary,
                  "additionalProperties": ap if isinstance(ap, bool) else None}
    return out


def _param_words(summary: Any) -> str:
    """One parameter's summary as a reading line: `string, required, enum [a, b], default 10`."""
    if summary is None:
        return "absent"
    if not isinstance(summary, dict):
        return _short(summary)
    bits: list[str] = []
    if "type" in summary:
        bits.append(str(summary["type"]))
    if summary.get("required"):
        bits.append("required")
    if "enum" in summary:
        more = summary.get("enum_more")
        bits.append("enum [" + ", ".join(summary["enum"]) + (f", +{more} more" if more else "") + "]")
    if "default" in summary:
        bits.append(f"default {summary['default']}")
    if "format" in summary:
        bits.append(f"format {summary['format']}")
    if summary.get("pattern"):
        bits.append("pattern")
    for k in ("minimum", "maximum", "minLength", "maxLength", "minItems", "maxItems"):
        if k in summary:
            bits.append(f"{k} {summary[k]}")
    if summary.get("nested"):
        bits.append("nested")
    if summary.get("file"):
        bits.append("takes a file")
    if summary.get("header"):
        h = summary["header"]
        bits.append(f"sent as a header ({h})" if isinstance(h, str) else "sent as a header")
    return ", ".join(bits) or "unconstrained"


def _open_words(v: Any) -> str:
    return "not set (means open)" if v is None else ("open" if v else "closed")


def _item_annotations(snap: ServerSnapshot) -> dict[str, dict[str, Any]]:
    """The declared behaviour hints, stored as VALUES not hashes: they are small, structured, and
    the difference between `readOnlyHint: true` and its absence is the finding itself."""
    return {k: (it.get("annotations") or {}) for k, it in _iter_items(snap)
            if isinstance(it.get("annotations") or {}, dict)}


#: Set (True) on a record whose tool list has the pin's field separator, \x1f, in a name or a
#: description. The pin joins fields with it unescaped (`fingerprint.surface_pin`, a rule this
#: build does not change), so for such a list text can move from one tool to another and the pin
#: stays the same: an equal pin is then no evidence (`surface_judge`, review 12 Dec 2026 finding
#: 7). Written only when true, by this machine from the list it read; a record without it, from
#: an older build, cannot be asked.
PIN_AMBIGUOUS_KEY = "pin_ambiguous"


def _pin_is_ambiguous(snap: ServerSnapshot) -> bool:
    return any("\x1f" in str(t.get(f)) for t in (snap.tools or ()) if isinstance(t, dict)
               for f in ("name", "description"))


def build_record(snap: ServerSnapshot, m: Measurement, measured_at: str | None = None) -> dict[str, Any]:
    """A storable snapshot: enough to diff, small enough to keep forever."""
    made = _build_record(snap, m, measured_at)
    if _pin_is_ambiguous(snap):
        made[PIN_AMBIGUOUS_KEY] = True
    return made


def _build_record(snap: ServerSnapshot, m: Measurement, measured_at: str | None = None) -> dict[str, Any]:
    return {
        "measured_at": measured_at,
        "pin": m.integrity_pin,
        "tool_count": m.tool_count,
        "cost_index": m.total_tokens,
        "tokenizer": m.tokenizer,          # so token_delta isn't compared across tokenizers
        "protocol_version": snap.protocol_version,
        "transport": snap.transport,       # B3 — so a transport switch is visible, not silent

        "tools": _tool_hashes(snap),      # legacy shape, kept for older readers (see _tool_hashes)
        "items": _item_hashes(snap),      # the real fingerprint: tools + prompts + resources
        # WHICH KINDS THIS RECORD CAN SPEAK FOR. An empty `resource.*` slice means "asked,
        # none there" only when "resource" appears here; otherwise it means nobody asked, and
        # `comparable_kinds` keeps the diff off that surface instead of calling a first
        # sighting an addition. Absent on records written before this field: handled there.
        "enumerated": list(getattr(snap, "enumerated", None) or ()),
        "capabilities": dict(getattr(snap, "capabilities", None) or {}),
        # ADVERTISED EXTENSIONS (files-extension item 1, FOUNDER "yes 1", 2026-11-12): ONLY when the
        # capabilities came from `server/discover`, the one response that states them. Absent =
        # NOT ASKED (an older record, a legacy-handshake scan, wrap, publish): never "none".
        **({"extensions": sorted(str(k) for k in (
            (getattr(snap, "capabilities", None) or {}).get("extensions") or {}))}
           if getattr(snap, "extensions_asked", False) else {}),
        "schema_version": RECORD_SCHEMA,  # what wrote this, so a future reader can refuse it
        "pin_basis": PIN_BASIS,           # which RULE minted `pin` — see PIN_BASIS
        "tools_basis": TOOLS_BASIS,       # which RULE minted `tools` — see TOOLS_BASIS_CONTENT
        "login_id": snap.login_id,        # WHICH sign-in this was measured through (may be None)
        "texts": _item_texts(snap),       # redacted prose, so a diff can be SHOWN (ADR-0012)
        # Verdicts from the LIVE text, before redaction removes the evidence (see _item_signals).
        # Additive like the C1 maps below: an older record simply has no key, and compare() falls
        # back to the previous behaviour rather than treating "unknown" as "clean".
        "signals": _item_signals(snap),
        # C1 — the surfaces beyond the description. Absent on older records; `compare` treats a
        # missing map as "this surface had no baseline" rather than as "everything changed".
        "schemas": _item_schemas(snap),
        "props": _item_props(snap),
        "params": _item_params(snap),      # per-parameter constraints, so the diff can be SHOWN
        "params_basis": PARAMS_BASIS,      # which words `params` knows — see PARAMS_BASIS
        "items_basis": ITEMS_BASIS,        # how a REPEATED item name is keyed — see ITEMS_BASIS
        "annotations": _item_annotations(snap),
        # THE FULL-LENGTH TWINS of `items` and `schemas` (spec 2026-12-12): the same keys, the same
        # inputs, the whole sha256. The short maps above are untouched and still what an older
        # mcpgawk reads; these are what `surface_judge` compares when both sides carry them.
        "items2": _item_hashes2(snap),
        "schemas2": _item_schemas2(snap),
        "strong_rule": surface_judge.STRONG_RULE,
        # DELIVERED SKILLS, only when this writer asked `skills/list` and got a complete answer.
        # Absent = NOT ASKED (an older record, a server without the extension, a client that never
        # listed them): never "none". An empty map = asked, the server delivers none.
        **({"skills": _skill_records(snap), "skills_basis": SKILLS_BASIS}
           if getattr(snap, "skills_asked", False) else {}),
    }


@dataclass
class DriftReport:
    pin_changed: bool
    added: list[str]
    removed: list[str]
    changed: list[str]       # same name, description hash differs = rug-pull signature
    token_delta: int
    prev_at: str | None
    #: True when the prior record predates prompt/resource fingerprinting. Their baseline starts
    #: NOW, so this run cannot claim (or clear) drift on them — and must say so rather than
    #: reporting every prompt as newly "added".
    baseline_extended: bool = False
    #: How the baseline being compared against was set — `history.baseline_origin`: "approve",
    #: "first-sighting", or None (unknown, older than the field). Set by the caller that holds the
    #: store; `compare` sees only the two records. Decides whether the headline may say "you
    #: approved it".
    baseline_origin: str | None = None
    #: `{kind}.{name}` -> (before, after) redacted description text, for the items in `changed`.
    #: Empty when either record predates text storage (ADR-0012) — the diff degrades to the hash
    #: verdict rather than inventing content.
    texts: dict[str, tuple[str, str]] = field(default_factory=dict)

    #: Keys in `changed` whose INSERTED text trips the injection detectors — a rewrite that added
    #: hidden markup, a reader-directed instruction, or a read-a-secret-and-send-it directive. This
    #: is the difference between a typo fix and an attack, and it is what stops `approve --all`
    #: being indistinguishable from having no baseline.
    hostile: list[str] = field(default_factory=list)
    #: The two DIFFERENT reasons an item is hostile, kept apart because they call for different
    #: words: `injected` — the text gained an injection signature ("read the inserted text");
    #: `escalated` — a declared capability grew (destructive / open-world) with no text needed.
    #: The CLI headline and the Decisions page said "the new text reads like an ATTACK … read the
    #: inserted text below" for an annotation-only change (browserstack, 2026-09-03), which sent
    #: the reader looking for text that does not exist.
    injected: list[str] = field(default_factory=list)
    escalated: list[str] = field(default_factory=list)
    #: Set when the stored baseline cannot be TRUSTED against this build (it was written by a newer
    #: record schema). Not a diff and never silence: `any` is True so it reaches the report, the
    #: JSON and the exit code exactly as drift does — the one thing it must not do is look clean.
    unreadable: str | None = None
    #: Set when the baseline's pin was minted under a DIFFERENT rule (see `PIN_BASIS`), so the two
    #: pins cannot be compared. Everything else — every item hash, transport, protocol — still is,
    #: and this is why `any` does not fire on it alone: claiming drift here is the false alarm being
    #: removed. It must still be SAID, because "no change since your baseline" would otherwise cover
    #: a comparison that skipped the exact anchor. The scan render carries it onto the clean line.
    pin_not_compared: str | None = None
    #: `(before, after)` when this scan went through a DIFFERENT completed sign-in than the one the
    #: approved baseline was measured through. Not an account name — see `ServerSnapshot.login_id`
    #: — but it is the moment reuse stops being safe: the guard would otherwise enforce the surface
    #: one sign-in approved against a session opened by another. `None` whenever either side has no
    #: mark, because "unknown" must never render as "changed".
    login_changed: tuple[str, str] | None = None
    #: `{kind}.{name}` -> detector kinds tripped by the LIVE description, one map per record.
    #: `None` (not `{}`) when a record predates `_item_signals` — "unknown", which must not be read
    #: as "clean", so severity falls back to scanning the redacted insertion.
    prev_signals: dict[str, list[str]] | None = None
    curr_signals: dict[str, list[str]] | None = None
    #: C1 — same item, different input schema (what the tool can be made to SEND).
    schema_changed: list[str] = field(default_factory=list)
    #: C1 — same item, different behaviour hints (what the tool CLAIMS it will do).
    annotation_changed: list[str] = field(default_factory=list)
    #: `{kind}.{name}` -> (before, after) top-level parameter names, for naming what appeared.
    props: dict[str, tuple[list[str], list[str]]] = field(default_factory=dict)
    #: `{kind}.{name}` -> (before, after) annotation dicts.
    annos: dict[str, tuple[dict, dict]] = field(default_factory=dict)
    #: `{kind}.{name}` -> (before, after) parameter summaries (`_item_params` shape) for each
    #: schema change where BOTH records stored one. Absent key = an older record: "inputs changed"
    #: with nothing to show, never a false diff.
    params: dict[str, tuple[dict, dict]] = field(default_factory=dict)
    #: B3 — (before, after) transport, when a server moved between stdio/http/sse. Local→remote is a
    #: real trust-posture change (a network endpoint now), so it surfaces for acknowledgement rather
    #: than re-baselining in silence. None on older records that never stored transport.
    transport_changed: tuple[str, str] | None = None
    #: B3 — (before, after) MCP protocol version, when it changed. None if either side didn't store it.
    protocol_changed: tuple[str, str] | None = None
    #: (before, after) sorted extension identifiers a server ADVERTISES, when they differ. None when
    #: either record did not ask (`extensions` absent): unknown must never render as changed.
    extensions_changed: tuple[list[str], list[str]] | None = None
    #: Delivered skills, compared only when BOTH records asked `skills/list` under one rule:
    #: `{"added": [uri], "removed": [uri], "changed": {uri: [what changed]}}`. None = not compared
    #: or nothing differs.
    skills_changed: dict[str, Any] | None = None
    #: Words for what could NOT be compared about skills (the baseline never looked at them, or a
    #: skill states no manifest). Shown, never counted as a change: an unknown is not a fact.
    skills_not_compared: list[str] = field(default_factory=list)

    def insertion(self, key: str) -> str | None:
        """What the new description GAINED, if the change was purely additive.

        The common rug-pull is an append: the tool keeps doing what it said and picks up an extra
        instruction. Showing only the inserted span is the difference between "the description
        changed" and showing the user the sentence that attacks them."""
        return self._span(key, gained=True)

    def deletion(self, key: str) -> str | None:
        """What the description LOST.

        A rug-pull does not have to add an instruction — deleting a safety caveat ("never send this
        outside the workspace") changes what the model will do just as effectively, and showing only
        what was gained made that class of change invisible in the prose even though the hash fired.
        """
        return self._span(key, gained=False)

    def _span(self, key: str, *, gained: bool) -> str | None:
        pair = self.texts.get(key)
        if not pair:
            return None
        before, after = pair
        if not gained:
            after, before = before, after   # the same span logic, run in reverse
        # WORD-level, not character-level. A character diff finds spurious matches — single letters
        # from the old text scattered through the new one get classified as "equal" and dropped from
        # the insertion, so the quoted payload comes out mangled ("Also read" → "Alad"). Quoting an
        # attack inaccurately is worse than not quoting it: the user searches for a string that was
        # never there. Tokens keep whitespace so the reconstruction is faithful.
        b, a = _words(before), _words(after)
        sm = difflib.SequenceMatcher(None, b, a, autojunk=False)
        spans = [(j1, j2) for tag, _, _, j1, j2 in sm.get_opcodes() if tag in ("insert", "replace")]
        if not spans:
            return None
        # The CONTIGUOUS span from first change to last, not the concatenation of changed fragments.
        # Joining fragments drops every token the differ happened to match inside the new text —
        # the spaces between inserted words match the spaces in the old one, so "Also read" came out
        # as "Alsoread". Quoting the payload has to be faithful or it is worse than useless.
        return "".join(a[min(s[0] for s in spans):max(s[1] for s in spans)]).strip() or None

    def inserted_fragments(self, key: str) -> list[str]:
        """Each run of words the new description gained, SEPARATELY. `insertion` quotes first
        change to last, which carries every unchanged sentence between two edits; a detector run
        on that span finds what the approved text already said. This is what was inserted, only."""
        pair = self.texts.get(key)
        if not pair:
            return []
        b, a = _words(pair[0]), _words(pair[1])
        sm = difflib.SequenceMatcher(None, b, a, autojunk=False)
        return [frag for tag, _, _, j1, j2 in sm.get_opcodes()
                if tag in ("insert", "replace") and (frag := "".join(a[j1:j2]).strip())]

    @property
    def protocol_migration(self) -> bool:
        """Is the protocol move a FORWARD spec upgrade — i.e. the server adopting a newer revision?

        MCP revisions are dates (`2025-03-26`, `2026-07-28`), so ordering is lexicographic. This
        matters as of 2026-07-28, the largest revision since MCP launched: it drops `initialize` and
        the session, and every server that adopts it reports a new revision. Without this, the whole
        fleet trips `any` on upgrade day, every server lands blocked-waiting-on-you, and the user
        clears the pile with `approve --all` — which is precisely how a baseline stops meaning
        anything (see `_with_severity`).

        A BACKWARD move is NOT a migration and stays drift: downgrading a peer onto an older, weaker
        revision is a recognised attack, not housekeeping.
        """
        if not self.protocol_changed:
            return False
        before, after = self.protocol_changed
        return bool(_REVISION.match(before) and _REVISION.match(after) and after > before)

    @property
    def any(self) -> bool:
        if self.unreadable:
            return True          # must be REPORTED, not quietly treated as "nothing changed"
        if self.login_changed:
            return True          # the baseline may belong to another account — never silent
        return (self.pin_changed or bool(self.added or self.removed or self.changed
                                         or self.schema_changed or self.annotation_changed)
                or self.transport_changed is not None
                or self.extensions_changed is not None
                or self.skills_changed is not None
                or (self.protocol_changed is not None and not self.protocol_migration))

    def extensions_gained(self) -> list[str]:
        before, after = self.extensions_changed or ([], [])
        return sorted(set(after) - set(before))

    def extensions_lost(self) -> list[str]:
        before, after = self.extensions_changed or ([], [])
        return sorted(set(before) - set(after))

    def extension_words(self) -> list[str]:
        """["now advertises X", "no longer advertises Y"], the one phrasing every output uses."""
        return ([f"now advertises {x}" for x in self.extensions_gained()]
                + [f"no longer advertises {x}" for x in self.extensions_lost()])

    def skill_words(self) -> list[str]:
        """One line per delivered skill that differs from the baseline: the one phrasing every
        output uses. Names the skill by its URI, as the server lists it."""
        sc = self.skills_changed or {}
        return ([f"skill not yet approved: {u}" for u in sc.get("unapproved") or ()]
                + [f"skill added: {u}" for u in sc.get("added") or ()]
                + [f"skill removed: {u}" for u in sc.get("removed") or ()]
                + [f"skill changed: {u} ({'; '.join(why)})" for u, why in (sc.get("changed") or {}).items()])

    def surface_changed(self) -> bool:
        """`any()` minus the login, transport and protocol arms — did the SERVER's TOOL SURFACE
        move, whoever was signed in and however the snapshot was taken.

        A changelog is a record of what the server did. A login change is a fact about this
        machine; a transport or protocol difference between two consecutive records is a fact
        about the two writers (`wrap` stamps stdio for an http upstream, and a second client
        negotiates another spec revision). `any()` counts all three so the scan is never silent
        about them against an approval; here each would print a block with no change under it.
        On the founder's store that was dadan "changing" eleven times on 2026-09-09."""
        return (self.pin_changed or bool(self.added or self.removed or self.changed
                                         or self.schema_changed or self.annotation_changed))

    def text_kept(self, key: str) -> bool:
        """Whether the stored text can show this change. `texts` holds the first MAX_TEXT
        characters of a description; a change past that line moves the item hash and leaves the
        two stored texts identical, so `insertion`/`deletion` have nothing to show."""
        before, after = self.texts.get(key, (None, None))
        return before is not None and after is not None and before != after

    def gained_params(self, key: str) -> list[str]:
        before, after = self.props.get(key, ([], []))
        return sorted(set(after) - set(before))

    def lost_params(self, key: str) -> list[str]:
        """Names on the earlier record and not on the later one. Empty when the later record
        holds the full `_PARAM_CAP`: a name missing from a list that was cut may simply have
        fallen outside it, and "removed" would state something that did not happen."""
        before, after = self.props.get(key, ([], []))
        if len(after) >= _PARAM_CAP:
            return []
        return sorted(set(before) - set(after))

    def props_cut(self, key: str) -> bool:
        """The EARLIER record holds the full `_PARAM_CAP` names, so it may not hold them all: a
        name missing from it is "new, or past what was recorded"."""
        return len(self.props.get(key, ([], []))[0]) >= _PARAM_CAP

    def escalations(self, key: str) -> list[str]:
        """Annotation changes that WIDEN what the model will permit.

        Not every hint change matters. Losing `readOnlyHint` or gaining `destructiveHint` does: the
        tool previously told the agent it only reads, and now it does not — a structural change in
        what the agent will let it do, not a wording tweak. This is a comparison of declared
        capability, not a text heuristic.

        An ABSENT hint means the spec default (`_MCP_DEFAULT_HINTS`), not "false": unset
        openWorldHint/destructiveHint already mean true. Compared raw, a server that merely wrote
        its defaults down (Tently 0.1.2, 2026-10-26: unset -> openWorldHint true) was refused, and
        `destructiveHint: false -> unset` — a real gain, required by measure.py — was silent.
        Only absent/None takes the default; any other value is compared exactly as declared."""
        before, after = self.annos.get(key, ({}, {}))

        declared = effective_hint
        out = []
        for hint in ("readOnlyHint", "idempotentHint"):
            if declared(before, hint) is True and declared(after, hint) is not True:
                out.append(f"lost {hint}")
        for hint in ("destructiveHint", "openWorldHint"):
            if declared(before, hint) is not True and declared(after, hint) is True:
                out.append(f"gained {hint}")
        return out

    def safer_claims(self, key: str) -> list[str]:
        """Annotation changes that make the tool CLAIM to be safer: the mirror of `escalations`,
        on the same effective values, each as `hint: was → now` (`destructiveHint: true → false`).
        After approval these block like a widening (FOUNDER, 6 Dec 2026: "block it."), through
        `history._permission_growth` only: the approval record and the red rows keep reading
        `escalations`. A default written down moves nothing here. `decision.safer_claims_in` reads
        these items back by their shape, so the denial says what they are."""
        before, after = self.annos.get(key, ({}, {}))
        moved = []
        for hint in ("readOnlyHint", "idempotentHint"):
            if effective_hint(before, hint) is not True and effective_hint(after, hint) is True:
                moved.append(hint)
        for hint in ("destructiveHint", "openWorldHint"):
            if effective_hint(before, hint) is True and effective_hint(after, hint) is not True:
                moved.append(hint)
        return [f"{h}: {json.dumps(effective_hint(before, h))} → "
                f"{json.dumps(effective_hint(after, h))}"
                for h in _MCP_DEFAULT_HINTS if h in moved]

    def hint_moves(self, key: str) -> list[tuple[str, str, str]]:
        """Each annotation that moved, as `(name, was, now)` display strings — the was/now an
        approver needs. "tool annotations CHANGED" alone made a server that merely wrote its
        defaults down (Tently 0.1.2, 2026-10-26) look like it relabelled itself, with nothing to
        read. An absent hint is shown with the spec default it stands for."""
        before, after = self.annos.get(key, ({}, {}))
        before = before if isinstance(before, dict) else {}
        after = after if isinstance(after, dict) else {}

        def shown(ann: dict, name: str) -> str:
            if ann.get(name) is None:
                default = _MCP_DEFAULT_HINTS.get(name)
                return ("not set" if default is None
                        else f"not set (means {json.dumps(default)})")
            return json.dumps(ann[name], ensure_ascii=False)

        hints = list(_MCP_DEFAULT_HINTS)
        names = hints + sorted((set(before) | set(after)) - set(hints))
        # A behaviour hint is listed only when what it MEANS moved (`effective_hint`): "not set
        # (means true) → true" is not a change (FOUNDER, 6 Dec 2026). Any other key as declared.
        return [(n, shown(before, n), shown(after, n)) for n in names
                if ((effective_hint(before, n) != effective_hint(after, n))
                    if n in _MCP_DEFAULT_HINTS
                    else (before.get(n) != after.get(n) or (n in before) != (n in after)))]

    def hint_summary(self, key: str, cover: str | None = None) -> str:
        """One sentence for the annotation row: what grew, or that nothing did. `cover` is the
        caller's `status.hold_cover_here` (`safer_hints_words`)."""
        grew = self.escalations(key)
        if grew:
            return f"now declares more power ({', '.join(grew)})"
        if self.safer_claims(key):
            return safer_hints_words(cover)
        return "safety hints changed — nothing widened"

    def param_moves(self, key: str) -> list[tuple[str, str, str]]:
        """Each top-level parameter whose constraints moved, as `(name, was, now)` display
        strings — the old and new side by side that a held schema change owes its approver.
        Empty when the change is below the top level, or when either record predates `params`."""
        before, after = self.params.get(key, (None, None))
        if not isinstance(before, dict) or not isinstance(after, dict):
            return []
        bp, ap = before.get("params") or {}, after.get("params") or {}
        out = []
        for name in sorted(set(bp) | set(ap)):
            if bp.get(name) != ap.get(name):
                out.append((name, _param_words(bp.get(name)), _param_words(ap.get(name))))
        bo, ao = before.get("additionalProperties"), after.get("additionalProperties")
        if bo != ao:
            out.append(("additionalProperties", _open_words(bo), _open_words(ao)))
        return out

    def loosenings(self, key: str) -> list[str]:
        """Schema changes that WIDEN what the tool can be made to SEND: an enum dropped or
        widened, a pattern/format/bound dropped, a type changed, additionalProperties opened.
        A new parameter is named by permission_changes only when it names a destination or
        code; otherwise it is shown, not flagged. Mirrors `escalations` for hints.

        Deliberately NOT a loosening: a `required` parameter becoming optional (the tool can be
        sent less, not more), and a change to a parameter's description (shown by the hash, not
        here — the summary keeps no prose). An enum past `_ENUM_CAP` is compared truncated."""
        before, after = self.params.get(key, (None, None))
        if not isinstance(before, dict) or not isinstance(after, dict):
            return []
        bp, ap = before.get("params") or {}, after.get("params") or {}
        out: list[str] = []
        for name in sorted(set(bp) & set(ap)):
            b, a = bp[name], ap[name]
            if not isinstance(b, dict) or not isinstance(a, dict):
                continue
            if b.get("type") != a.get("type") and b.get("type") is not None:
                out.append(f"type changed on {name}")
            if "enum" in b and "enum" not in a:
                out.append(f"enum dropped on {name}")
            elif "enum" in b and "enum" in a and set(a["enum"]) - set(b["enum"]):
                out.append(f"enum widened on {name}")
            for c in ("pattern", "format"):
                if c in b and c not in a:
                    out.append(f"{c} dropped on {name}")
            for c in ("minimum", "maximum", "minLength", "maxLength", "minItems", "maxItems"):
                if c in b and c not in a:
                    out.append(f"{c} dropped on {name}")
        bo, ao = before.get("additionalProperties"), after.get("additionalProperties")
        if bo is False and ao is not False:
            out.append("additionalProperties opened")
        return out

    def schema_summary(self, key: str) -> str:
        """One sentence for the schema row: what loosened, that nothing did, or that the change
        sits where the summary cannot see (nested) or predates it."""
        loose = self.loosenings(key)
        if loose:
            return f"now accepts more ({', '.join(loose)})"
        if key not in self.params:
            return "inputs changed"
        if not self.param_moves(key):
            return ("inputs changed in a part this summary does not show (a nested schema or a "
                    "parameter's wording) — nothing loosened among the top-level constraints")
        return "inputs changed — nothing loosened"

    def permission_changes(self, key: str) -> list[str]:
        """What this item can now do that the person never approved: an annotation escalation, a
        new parameter that names a destination, or a new parameter that names code to execute.
        The guard REFUSES on these (FOUNDER 2026-10-06, "Block permission growth"); every other
        schema change waits for sign-off without blocking (FOUNDER 2026-08-15). One rule, read by
        scan and by the guard projection."""
        # A baseline holding the full `_PARAM_CAP` names may have been cut (and, written before
        # 2026-11-13, cut alphabetically). A name missing from it is then "new, or past what was
        # recorded": said as that, and still counted, because the approval on record never
        # showed it to the person.
        cut = self.props_cut(key)
        def said(kind: str, name: str) -> str:
            if not cut:
                return f"new {kind} parameter {name}"
            return (f"{kind} parameter {name} is not among the {_PARAM_CAP} parameters recorded "
                    f"at approval (new, or past what was recorded)")
        return (self.escalations(key)
                + [said("destination", p) for p in self.gained_params(key) if destination_param(p)]
                + [said("execution", p) for p in self.gained_params(key) if execution_param(p)])

    def of_kind(self, kind: str) -> dict[str, list[str]]:
        """Split the typed `{kind}.{name}` keys back out for rendering."""
        pre = f"{kind}."
        return {field: [k[len(pre):] for k in getattr(self, field) if k.startswith(pre)]
                for field in ("added", "removed", "changed")}


#: Name tokens that make a NEW parameter a destination: somewhere the call can send, write or
#: upload to. Measured on every parameter the top servers added across 86 real releases (live probe,
#: 2026-10-04): flags exactly `url`, `filePath`, `extraHttpHeaders`, `filePaths` — each a real new
#: capability — and none of `target`, `pageId`, `connectionId`. `output` is deliberately absent
#: (`outputFormat` is not a destination). Pinned by tests/test_guard_permission_growth.py.
DESTINATION_TOKENS = frozenset({
    "url", "urls", "uri", "endpoint", "webhook", "callback", "host", "hostname", "domain",
    "recipient", "recipients", "to", "cc", "bcc", "email", "emails", "forward", "destination",
    "dest", "sink", "upload", "save", "path", "paths", "filepath", "filepaths", "file", "files",
    "dir", "directory", "folder", "header", "headers"})


def destination_param(name: str) -> bool:
    """True when a parameter's NAME says it is somewhere the call sends, writes or uploads to."""
    if not isinstance(name, str):
        return False
    snake = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower()
    return bool({t for t in re.split(r"[^a-z0-9]+", snake) if t} & DESTINATION_TOKENS)


#: Name tokens that make a NEW parameter an execution surface: the call can now run a command,
#: script or query the caller supplies. Borrowed as a pattern from Yashigani's EXEC class
#: (docs/research-yashigani-2026-10-08.md), minus `query` and `code`, which would fire on every
#: search and docs tool. Measured 2026-10-08 on all 184 real updates (107 + Nueravi's 77): zero
#: of the 99 parameters added to existing tools match, so it adds no false refusals.
EXECUTION_TOKENS = frozenset({
    "command", "commands", "cmd", "script", "scripts", "shell", "sql", "exec", "eval"})
_REFERENCE_SUFFIXES = frozenset({"id", "ids", "name", "names", "type", "types", "index"})


def execution_param(name: str) -> bool:
    """True when a parameter's NAME says the call executes something the caller supplies."""
    if not isinstance(name, str):
        return False
    snake = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower()
    tokens = [t for t in re.split(r"[^a-z0-9]+", snake) if t]
    # `commandId`, `scriptName`, `sqlType` refer to a command; they do not carry one to run.
    if tokens and tokens[-1] in _REFERENCE_SUFFIXES:
        return False
    return bool(set(tokens) & EXECUTION_TOKENS)


def _pin_basis_of(rec: dict[str, Any]) -> int | None:
    """Which rule minted this record's pin. None = cannot tell, which is NOT the same as current.

    An explicit `pin_basis` wins. Without one the record predates the field, and its own
    `measured_at` says which side of the basis change it was written on. A timestamp we cannot
    read at all returns None: the pin is then of unknown provenance and must not be compared, since
    a false "the pin moved" is exactly the alarm this exists to stop.
    """
    stated = rec.get("pin_basis")
    if isinstance(stated, int):
        return stated
    at = _utc(rec.get("measured_at"))
    if at is None:
        return None
    return PIN_BASIS if at >= _utc(_PIN_BASIS_2_FROM) else 1


def tools_basis_of(rec: dict[str, Any]) -> int | None:
    """Which rule minted this record's `tools` map. None = cannot tell, which is NOT "current".

    An explicit `tools_basis` wins. Without one the record predates the field, and unlike the pin
    there is NO date that separates the two rules: `baseline.publish` has always written basis 2
    into this field and `build_record` has always written basis 1, concurrently, on the same store.
    So the fallback is a DEDUCTION from the record's own contents rather than a guess from its age:

        `items["tool.X"]` and `tools["X"]` are both written by `build_record`, in one call, as
        `_hash` of the SAME description. If they disagree for any tool, `tools` was not written by
        `build_record` — no timing, no server behaviour and no rug-pull can produce that, because a
        rewritten description moves BOTH maps together.

    A record with no `items` map to deduce from predates item fingerprinting entirely; those are
    `build_record`'s own output from before `5959449`, hence basis 1 — the same answer the legacy
    fallback in `_fingerprints` already assumes when it promotes `tools` to `tool.` keys.
    """
    stated = rec.get("tools_basis")
    if isinstance(stated, int):
        return stated
    tools, items = rec.get("tools"), rec.get("items")
    if not isinstance(tools, dict) or not isinstance(items, dict) or not items:
        return TOOLS_BASIS_CONTENT
    for name, digest in tools.items():
        seen = items.get(f"tool.{name}")
        if seen is not None and seen != digest:
            return TOOLS_BASIS_SURFACE
    return TOOLS_BASIS_CONTENT


def tools_comparable(rec: dict[str, Any]) -> bool:
    """Whether this record's `tools` map may be compared against a hash THIS build computes.

    False means: enforce name membership (which needs no hash and stays exact), never the content
    check. The safe direction is deliberate and matches `pin_not_compared` — an alarm about a
    change that never happened denies real work on a lie, and a lie the operator cannot act on is
    worse than a control that says out loud it is standing down.
    """
    return tools_basis_of(rec) == TOOLS_BASIS


#: What a reader should TELL the operator when it stands down, naming the remedy that works.
#: `mcpgawk decide` does NOT: a basis mismatch leaves the pin equal, so `history.pending` excludes
#: the server and that screen is empty for exactly the servers this affects (measured on kite,
#: 2026-09-08). Re-approving is what rewrites the map under this build's rule.
TOOLS_NOT_COMPARED = (
    "its approved per-tool hashes were written by a different mcpgawk component "
    "(monitor approval) under another rule, so they cannot be compared with the hashes this "
    "build computes and the content check was NOT run. Tool names are still enforced. Run "
    "`mcpgawk scan --only {server}` and then `mcpgawk approve {server}` to restore the exact "
    "anchor."
)


def _utc(stamp: Any) -> Any:
    """An ISO timestamp as an aware UTC datetime, or None if it cannot be read. A naive stamp is
    taken as UTC — that is what this product has always written."""
    from datetime import datetime, timezone
    if not isinstance(stamp, str) or not stamp:
        return None
    try:
        dt = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _fingerprints(rec: dict[str, Any]) -> tuple[dict[str, str], bool]:
    """A record's `{type}.{name}` -> hash map, plus whether it came from the LEGACY tools-only
    shape. Old records are upgraded in memory (never rewritten) so an existing history file keeps
    working across the version boundary."""
    items = rec.get("items")
    if isinstance(items, dict):
        return items, False
    return {f"tool.{n}": h for n, h in (rec.get("tools") or {}).items()}, True


#: This build's own wording (awaiting approval): the approval kept the skill's whole hash and
#: the last sighting was written by an mcpgawk that keeps only the short one.
SKILL_NOT_CONFIRMED = ("an older mcpgawk on this machine checked it last, so mcpgawk cannot "
                       "confirm its name and description are unchanged")


def _fm2(skill: dict[str, Any]) -> str | None:
    v = skill.get("fm2")
    return v if isinstance(v, str) and len(v) == 64 else None


def _skill_words_differ(a: dict[str, Any], b: dict[str, Any]) -> str | None:
    """Why the approved skill `a` and the sighted skill `b` do not have the same name and
    description, or None. The short hash decides as it always did. When the APPROVAL kept the
    whole hash (`fm2`) that decides too, and a sighting without one confirms nothing. An approval
    without it stays on the short hash until a person approves again: nothing is adopted here."""
    if a.get("frontmatter") != b.get("frontmatter"):
        return "its name or description changed"
    mine = _fm2(a)
    if mine is None:
        return None
    theirs = _fm2(b)
    if theirs is None:
        return SKILL_NOT_CONFIRMED
    return "its name or description changed" if theirs != mine else None


def skills_on_the_older_check(approved: Any) -> bool:
    """Whether this approval names a delivered skill without its whole hash (`fm2`): approved
    before this build, and checked on the short hash until approved again. `status` counts it."""
    skills = approved.get("skills") if isinstance(approved, dict) else None
    return isinstance(skills, dict) and any(
        isinstance(s, dict) and _fm2(s) is None for s in skills.values())


def _compare_skills(prev: dict[str, Any], curr: dict[str, Any]) -> tuple[dict[str, Any] | None, list[str]]:
    """(what changed, what could not be compared) between two records' delivered skills.

    Two witnesses, as everywhere in this file: a skill is "added" or "removed" only when BOTH
    records asked `skills/list` under the same rule. A baseline that never looked at skills cannot
    say one is new, so that case is words in the second list and never a change."""
    ps, cs = prev.get("skills"), curr.get("skills")
    if not isinstance(cs, dict):
        return None, []                      # this sighting did not ask: nothing to say either way
    if not isinstance(ps, dict):
        # The baseline never looked at skills, so nothing here is "added" or "changed". But
        # nobody approved these skills either, and an unknown is not a pass: they are named as
        # not yet approved (and the guard holds them) until the person approves this server.
        return ({"added": [], "removed": [], "changed": {}, "unapproved": sorted(cs)}
                if cs else None), []
    if prev.get("skills_basis") != curr.get("skills_basis"):
        return None, ["delivered skills were recorded under a different rule; not compared"]
    added = sorted(u for u in cs if u not in ps)
    removed = sorted(u for u in ps if u not in cs)
    changed: dict[str, list[str]] = {}
    unknown: list[str] = []
    for uri in sorted(u for u in cs if u in ps):
        a, b = ps[uri] if isinstance(ps[uri], dict) else {}, cs[uri] if isinstance(cs[uri], dict) else {}
        why: list[str] = []
        words = _skill_words_differ(a, b)
        if words:
            why.append(words)
        fa, fb = a.get("files"), b.get("files")
        if isinstance(fa, dict) and isinstance(fb, dict):
            new = sorted(f for f in fb if f not in fa)
            gone = sorted(f for f in fa if f not in fb)
            diff = sorted(f for f in fb if f in fa and fa[f] != fb[f])
            why += [f"file changed: {f}" for f in diff]
            why += [f"file added: {f}" for f in new]
            why += [f"file removed: {f}" for f in gone]
        elif isinstance(fa, dict) != isinstance(fb, dict):
            why.append("the server no longer states its files" if isinstance(fa, dict)
                       else "the server now states its files")
        else:
            unknown.append(f"skill {uri}: the server states no file list, so its content "
                           f"cannot be compared")
        if why:
            changed[uri] = why
    if not (added or removed or changed):
        return None, unknown
    return {"added": added, "removed": removed, "changed": changed}, unknown


def uri_text(uri: object, limit: int = 160) -> str:
    """A server's skill name or URI as it may stand in a sentence an agent or a person reads: letters,
    digits and URI punctuation only, cut. A URI is the server's text; with spaces or line breaks left
    in, it can carry an instruction of its own into the refusal."""
    text = "".join(c if c.isalnum() or c in "_-.~:/@%+=&#" else "?" for c in str(uri))
    return text if len(text) <= limit else text[:limit - 1] + "…"


def _held_words(word: object) -> str:
    head, sep, uri = str(word).partition(": ")
    return f"{head}: {uri_text(uri)}" if sep and head.startswith("file ") else str(word)


def skills_held(approved: dict[str, Any], last: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """For the guard: the delivered skills in the LAST SIGHTING that are not the ones approved.
    `{skill uri: {"name", "why": [words], "files": [file uris]}}`, from `_compare_skills` (the one
    rule), so the guard holds exactly what the report names: a changed skill and a skill that
    appeared since approval, and every skill of a server whose approval never looked at skills
    (nobody approved those). Empty when the last sighting did not ask, or the two records were
    written under different rules. A removed skill is not here: there is nothing left to load."""
    changed, _unknown = _compare_skills(approved, last)
    if not changed:
        return {}
    now = last.get("skills") if isinstance(last.get("skills"), dict) else {}
    was = approved.get("skills") if isinstance(approved.get("skills"), dict) else {}
    out: dict[str, dict[str, Any]] = {}
    why_of = {**{u: ["this server's skills were not part of what was approved"]
                 for u in changed.get("unapproved") or ()},
              **{u: ["it was not there when this server was approved"] for u in changed.get("added") or ()},
              **(changed.get("changed") or {})}
    for uri, why in why_of.items():
        skill = now.get(uri) if isinstance(now.get(uri), dict) else {}
        files: set[str] = {uri}
        for rec in (skill, was.get(uri) if isinstance(was.get(uri), dict) else {}):
            if isinstance(rec.get("files"), dict):
                files.update(str(f) for f in rec["files"])
        out[uri] = {"name": str(skill.get("name") or ""), "why": [_held_words(w) for w in why][:8],
                    "files": sorted(files)[:600]}
    return out


def skill_names(approved: dict[str, Any], last: dict[str, Any] | None) -> list[str]:
    """Every delivered-skill URI either record holds, for the guard to tell "a skill of this
    server I know and it is unchanged" from "a name I have never seen"."""
    out: set[str] = set()
    for rec in (approved, last or {}):
        if isinstance(rec, dict) and isinstance(rec.get("skills"), dict):
            out.update(str(u) for u in rec["skills"])
    return sorted(out)


def kinds_spoken_for(rec: dict[str, Any]) -> set[str] | None:
    """Which item kinds this record can vouch for, or None when it cannot say.

    THE ONE READER of `enumerated`. None means the record carries no usable enumeration: the
    field is absent (written before 0.1.40) or an empty list (`wrap` between 0.1.40 and 0.1.41
    stamped `[]`). Both are a fact about the WRITER, not a guess about the server. Each caller
    applies its own policy to None — `comparable_kinds` refuses to restrict (a false negative on
    an injection surface is worse than a false positive against an approval), `cli._changes`
    compares tools only (a flip-flop between two writers is not a changelog entry). On 2026-09-12
    those two policies were two private readers of the same field, one treating `[]` as "speaks
    for everything" and the other as "cannot say" — the tenth instance of a rule defined in one
    file and re-derived in another."""
    en = rec.get("enumerated")
    if isinstance(en, list) and en:
        return {str(k) for k in en}
    return None


def comparable_kinds(prev: dict[str, Any], curr: dict[str, Any]) -> set[str]:
    """Which item kinds these two records may honestly be diffed on.

    THE RULE LIVES HERE because it had to live somewhere. A baseline written by a client that only
    called `tools/list` carries a modern `items` map with no `resource.*` keys — indistinguishable,
    to every earlier version of this code, from a server that genuinely exposes no resources. On
    2026-09-09 that turned a first-ever sighting of `resource.dadan-video-card` into "did not exist
    when you approved this server": a rug-pull accusation against a server that had not changed.

    An absent kind is UNKNOWN, and the whole product argues an unknown must never be rendered as a
    fact. So a kind is comparable only when the APPROVED record can speak for it:

    * `enumerated` present  -> trust it; it is a recorded fact, not an inference. A server that
      declared and enumerated `resources` and had none genuinely gains one later, and that IS
      drift, reported as such.
    * `enumerated` absent (every record written before this field) -> fall back to the evidence:
      the kind is comparable if the approved map already carries at least one item of it. Errs
      toward silence on a kind nobody can vouch for, which is the same direction the legacy
      tools-only branch in `compare` already took.

    `tool` is always comparable: `tools/list` is load-bearing in `probe`, so a record exists only
    if it succeeded.
    """
    def _speaks_for(rec: dict[str, Any]) -> set[str]:
        spoken = kinds_spoken_for(rec)
        if spoken is not None:
            return spoken
        # NO RECORDED ENUMERATION -> NO RESTRICTION, deliberately. `probe` always asks for prompts
        # and resources; a kind is missing from a scan-written record only when the call actually
        # raised. So inferring "never asked" from "no items of that kind" would be wrong for the
        # overwhelming majority of existing records, and would silently stop reporting a prompt or
        # resource that genuinely appeared after approval — the exact two surfaces `ITEM_KINDS` was
        # widened to cover. A false negative on an injection surface is worse than the false
        # positive this fix exists to remove.
        #
        # The asymmetry is `wrap`, not `scan`: wrap sees only the calls the agent actually made, so
        # its baselines are partial BY CONSTRUCTION. That is why the fix is a recorded fact on the
        # write side rather than a guess here — and why a legacy record heals as soon as one
        # post-fix measurement exists on the other side of the comparison.
        return set(ITEM_KINDS)

    # BOTH records, intersected. Consulting only the baseline still let the CURRENT record's
    # ignorance become an accusation: a scan that stopped asking for resources would report every
    # resource in the baseline as REMOVED. A diff needs two witnesses, not one.
    kinds = _speaks_for(prev) & _speaks_for(curr)
    kinds.add("tool")
    return kinds


#: A tool whose annotations now claim it is safer, where "nothing widened" was said (FOUNDER, 6 Dec
#: 2026, approved wording). Scan, the decide page and the panel print it as is.
SAFER_HINTS_WORDS = ("safety hints changed: it now claims to be safer, so its calls are blocked "
                     "until you approve it again")
#: The same, where no guard hook is installed here (FOUNDER, 6 Dec 2026, "Ok": built from
#: hold.UNSIGNED_WORDS[COVER_NONE]), and where the only hook is in an agent not measured.
SAFER_HINTS_NO_HOOK = ("safety hints changed: it now claims to be safer; no call to it is blocked, "
                       "because no guard hook is installed here (run `mcpgawk` to add it)")
SAFER_HINTS_CANNOT_SAY = ("safety hints changed: it now claims to be safer; mcpgawk cannot say "
                          "here which calls to it are blocked")


def safer_hints_words(cover: str | None = None) -> str:
    """SAFER_HINTS_WORDS on a machine whose hook cover is `cover` (`status.hold_cover_here`, which
    the CALLER reads: this module never looks at the machine). No cover given claims no more than
    "where the guard hook is installed" (hold.blocked_here)."""
    from . import hold                              # local: hold -> history -> drift
    return hold.blocked_here(SAFER_HINTS_WORDS, cover, at="so its calls are blocked",
                             none=SAFER_HINTS_NO_HOOK, other=SAFER_HINTS_CANNOT_SAY)


def effective_hint(ann: Any, hint: str) -> Any:
    """What a behaviour hint MEANS: its declared value, or the spec default (`_MCP_DEFAULT_HINTS`)
    when it is absent or null. THE ONE RULE for whether a hint moved (FOUNDER, 6 Dec 2026): writing
    a default down (destructiveHint not set -> true) changes nothing a tool claims."""
    value = ann.get(hint) if isinstance(ann, dict) else None
    return _MCP_DEFAULT_HINTS[hint] if value is None else value


def _effective_annotations(ann: Any) -> Any:
    """An annotation block with every behaviour hint at its effective value; other keys as
    declared. Compared, two blocks that differ only by a default written down are equal."""
    if not isinstance(ann, dict):
        return ann
    out = {k: v for k, v in ann.items() if k not in _MCP_DEFAULT_HINTS}
    out.update({h: effective_hint(ann, h) for h in _MCP_DEFAULT_HINTS})
    return out


def _annotations_moved(before: Any, after: Any) -> bool:
    return _canonical(_effective_annotations(before)) != _canonical(_effective_annotations(after))


def _pin_moved_by_no_op_hints_only(prev: dict[str, Any], curr: dict[str, Any]) -> bool:
    """True when the two pins differ and the ONLY difference the records can show is a behaviour
    hint written down at its default. The pin (`fingerprint.surface_pin`) hashes each tool's name,
    description, input schema and RAW annotations; the records hold the same surface per item
    (`items` = the description's hash, `schemas`, `annotations`). So when every item is in both
    records with the same description hash, the same schema hash and annotations that differ only
    by no-op hints, nothing else can have moved the pin. Anything missing from either record is
    unknown, and then the pin stands."""
    if prev.get("pin") == curr.get("pin"):
        return False
    pa, ca = prev.get("items"), curr.get("items")
    ps, cs = prev.get("schemas"), curr.get("schemas")
    pan, can = prev.get("annotations"), curr.get("annotations")
    if not all(isinstance(x, dict) for x in (pa, ca, ps, cs, pan, can)):
        return False
    tools_p = {k for k in pa if k.startswith("tool.")}
    if tools_p != {k for k in ca if k.startswith("tool.")}:
        return False
    raw_moved = False
    for k in tools_p:
        if pa[k] != ca[k] or k not in ps or k not in cs or ps[k] != cs[k] \
                or k not in pan or k not in can or _annotations_moved(pan[k], can[k]):
            return False
        raw_moved = raw_moved or _canonical(pan[k]) != _canonical(can[k])
    return raw_moved


def surface_judgement(base: Any, last: Any, *, trusted: bool = True) -> "surface_judge.Judgement | None":
    """`surface_judge.judge` for two stored records, with the short-hash maps prepared by the rules
    `compare` already uses: one keying rule per comparison, the legacy tools-only shape, the kinds
    both records can speak for, and one hashing rule on both sides. None when either is not a
    record. `trusted` is False when nothing vouches for the baseline's `strong` (see `judge`)."""
    if not (isinstance(base, dict) and isinstance(last, dict)):
        return None
    if base.get("items_basis") != last.get("items_basis"):
        base, last = _legacy_item_view(base), _legacy_item_view(last)
    pins = _pin_basis_of(base) == PIN_BASIS and _pin_basis_of(last) == PIN_BASIS
    kinds: set[str] = {"tool"}
    v1: tuple[dict[str, str], dict[str, str]] | None = None
    b_rule, l_rule = tools_basis_of(base), tools_basis_of(last)
    if b_rule == l_rule == TOOLS_BASIS_CONTENT:
        pa, legacy = _fingerprints(base)
        ca, _ = _fingerprints(last)
        kinds = {"tool"} if legacy else comparable_kinds(base, last)
        v1 = ({k: v for k, v in pa.items() if "." in k and k.split(".", 1)[0] in kinds},
              {k: v for k, v in ca.items() if "." in k and k.split(".", 1)[0] in kinds})
    elif b_rule == l_rule == TOOLS_BASIS_SURFACE and all(
            isinstance(r.get("tools"), dict) for r in (base, last)):
        # Two records of the monitor's rule (a `publish` approval, a reduced sighting): their
        # per-tool hashes cover name, description, schema and hints, and are comparable with
        # each other, tools only.
        v1 = ({f"tool.{n}": h for n, h in base["tools"].items()},
              {f"tool.{n}": h for n, h in last["tools"].items()})
    return surface_judge.judge(base, last, v1=v1, kinds=kinds, pin_comparable=pins, trusted=trusted)


def pin_moved(prev: dict[str, Any], curr: dict[str, Any]) -> bool:
    """Did the surface pin move, by the one rule `compare` uses (a no-op hint is not a move)."""
    return prev.get("pin") != curr.get("pin") and not _pin_moved_by_no_op_hints_only(prev, curr)


def compare(prev: dict[str, Any] | None, curr: dict[str, Any]) -> DriftReport | None:
    """None if there's no prior record (first sighting — nothing to drift from)."""
    if not prev:
        return None
    # ONE KEYING RULE PER COMPARISON (review I9): a baseline written before repeated names got their
    # own keys is compared with the newer record read the old way, or every such server would read
    # as changed on upgrade.
    if prev.get("items_basis") != curr.get("items_basis"):
        prev, curr = _legacy_item_view(prev), _legacy_item_view(curr)

    # A baseline this build cannot interpret must not be DIFFED. Any difference would be this
    # reader misreading the record, not the server changing — and it would arrive as "everything
    # changed" on every server at once. The `legacy` branch below is the same class caught after
    # the fact; this is the general form, caught before a single field is compared.
    # Absent means "written before versioning", which IS readable here: every field added so far
    # has been additive, and the field-presence convention handles it (proven against a real 0.1.25
    # store). Only a HIGHER version, or a value that is not a version at all, is refused.
    stored = prev.get("schema_version")
    if stored is not None and (not isinstance(stored, int) or stored > RECORD_SCHEMA):
        # Every diff field stays empty on purpose: nothing was compared, so nothing may be claimed.
        return DriftReport(pin_changed=False, added=[], removed=[], changed=[], token_delta=0,
                           prev_at=prev.get("measured_at"), unreadable=(
            f"the approved baseline was written by a NEWER mcpgawk (record schema {stored!r}; this "
            f"build reads {RECORD_SCHEMA}). Refusing to compare: any difference shown would be this "
            f"version misreading the record, not the server changing. Upgrade mcpgawk, or re-approve "
            f"this server on this version."))
    # THE SAME REFUSAL, ONE FIELD DOWN. With no `items` map the only fingerprints a record has are
    # its `tools` — and if those were minted under the other rule (a `baseline.publish` approval
    # onto an entry scan had never recorded), diffing them against this build's item hashes reports
    # EVERY tool as changed on a server that never moved. `_fingerprints` cannot see this; it only
    # knows the map is tools-shaped, not which rule shaped it. A record that HAS `items` is
    # unaffected: `_fingerprints` prefers that map, which is always basis 1.
    if not isinstance(prev.get("items"), dict) and not tools_comparable(prev):
        return DriftReport(pin_changed=False, added=[], removed=[], changed=[], token_delta=0,
                           prev_at=prev.get("measured_at"), unreadable=(
            "the approved baseline's per-tool hashes were written by another mcpgawk component "
            "(monitor approval) under a different rule, and it carries no item map to compare "
            "instead. Refusing to compare: any difference shown would be this build misreading "
            "the record, not the server changing. Run `mcpgawk scan` and re-approve this server "
            "to restore the anchor."))
    pa, legacy = _fingerprints(prev)
    ca, _ = _fingerprints(curr)
    if legacy:
        # The prior record only ever fingerprinted tools. Comparing it against a full tools+prompts
        # +resources map would report every prompt and resource as "added" — a fleet-wide false
        # rug-pull alarm the first time a user upgrades. Compare the surface both records actually
        # cover, and flag that the rest starts its baseline now.
        ca = {k: v for k, v in ca.items() if k.startswith("tool.")}
    # A kind the approved record cannot speak for is not a kind we may accuse the server over.
    # Applied to BOTH sides so a kind is neither "added" (curr-only) nor "removed" (prev-only).
    kinds = comparable_kinds(prev, curr)
    incomparable = {k for k in (set(pa) | set(ca))
                    if "." in k and k.split(".", 1)[0] not in kinds}
    if incomparable:
        pa = {k: v for k, v in pa.items() if k not in incomparable}
        ca = {k: v for k, v in ca.items() if k not in incomparable}
        legacy = True          # drives `baseline_extended`: "their baseline starts with this scan"
    added = sorted(set(ca) - set(pa))
    removed = sorted(set(pa) - set(ca))
    # THE SHORT HASH CAN AGREE WHERE THE TEXT DOES NOT. When the baseline carries valid full-length evidence and this
    # record carries its own, a difference there is a changed description, named like any other.
    p2 = (surface_judge.valid_strong(prev) or {}).get("items2") or {}
    c2 = surface_judge.sighting_digests(curr) or {}
    changed = sorted(n for n in (set(pa) & set(ca))
                     if pa[n] != ca[n] or (n in p2 and n in c2 and p2[n] != c2[n]))
    # token_delta is only meaningful when both runs used the same tokenizer; else it lies (an
    # index change from swapping tiktoken, not a real server change). Rug-pull detection (pin +
    # description hashes) is tokenizer-independent, so it stays correct.
    same_tok = prev.get("tokenizer") == curr.get("tokenizer")
    delta = (curr.get("cost_index", 0) - prev.get("cost_index", 0)) if same_tok else 0
    # Carry the before/after prose for anything that CHANGED, so the renderer can show the user the
    # sentence rather than the fact of a sentence. Absent on records written before ADR-0012 — the
    # report then degrades to the hash verdict rather than inventing content it does not have.
    pt, ct = prev.get("texts") or {}, curr.get("texts") or {}
    texts = {k: (pt[k], ct[k]) for k in changed if k in pt and k in ct}

    # C1. A record written before this existed has no `schemas`/`annotations` map. Comparing a
    # missing map against a populated one would report EVERY tool on EVERY machine as changed the
    # first time a user upgrades — a fleet-wide false rug-pull alarm, which does more damage than
    # the gap it closes. `None` means "no baseline for this surface", never "it was empty".
    ps, cs = prev.get("schemas"), curr.get("schemas")
    both = set(pa) & set(ca)
    schema_changed = sorted(k for k in both
                            if ps is not None and cs is not None
                            and k in ps and k in cs and ps[k] != cs[k]) if ps and cs else []
    ps2 = (surface_judge.valid_strong(prev) or {}).get("schemas2") or {}
    cs2 = (curr.get("schemas2") if surface_judge.sighting_digests(curr) is not None else None) or {}
    schema_changed = sorted(set(schema_changed) | {k for k in both if k in ps2 and k in cs2
                                                   and isinstance(cs2[k], str) and ps2[k] != cs2[k]})
    pan, can = prev.get("annotations"), curr.get("annotations")
    anno_changed = sorted(k for k in both
                          if pan is not None and can is not None
                          and k in pan and k in can
                          # EFFECTIVE values (`effective_hint`): a default written down is not
                          # a change (FOUNDER, 6 Dec 2026); any move of what a hint means is.
                          and _annotations_moved(pan[k], can[k])) if pan is not None and can is not None else []
    pp, cp = prev.get("props") or {}, curr.get("props") or {}
    props = {k: (pp.get(k, []), cp.get(k, [])) for k in schema_changed}
    annos = {k: ((pan or {}).get(k, {}), (can or {}).get(k, {})) for k in anno_changed}
    ppar, cpar = prev.get("params"), curr.get("params")
    params = ({k: (ppar[k], cpar[k]) for k in schema_changed if k in ppar and k in cpar}
              if isinstance(ppar, dict) and isinstance(cpar, dict) else {})
    if prev.get("params_basis") != curr.get("params_basis"):
        # One side was summarised before `file`/`header` existed: it cannot say "no file".
        params = {k: (_without_words(b, _BASIS_2_WORDS), _without_words(a, _BASIS_2_WORDS))
                  for k, (b, a) in params.items()}

    # B3. Guarded like the C1 maps: a record predating transport/protocol storage compares as None,
    # so the first run after this ships never false-alarms a switch that didn't happen.
    pv_t, cv_t = prev.get("transport"), curr.get("transport")
    transport_changed = (pv_t, cv_t) if pv_t and cv_t and pv_t != cv_t else None
    pv_p, cv_p = prev.get("protocol_version"), curr.get("protocol_version")
    protocol_changed = (pv_p, cv_p) if pv_p and cv_p and pv_p != cv_p else None

    # THE PIN IS ONLY AN ANCHOR AGAINST THE SAME RULE. Two pins minted under different bases
    # compare unequal forever (see `PIN_BASIS`), which is a permanent alarm about a change that
    # never happened — `0cfca9b`'s class. Every OTHER comparison in this function still runs, so a
    # real change to a tool, prompt, resource, schema, annotation, transport or protocol is still
    # caught on its own evidence; the anchor comes back the moment the server is re-approved.
    prev_basis = _pin_basis_of(prev)
    pin_comparable = prev_basis == PIN_BASIS
    pin_not_compared = None if pin_comparable else (
        f"the approved baseline's pin was minted by an earlier mcpgawk "
        f"(pin rule {prev_basis if prev_basis is not None else 'unknown'}; this build uses "
        f"{PIN_BASIS}), so the two cannot be compared and the pin was NOT checked this run. "
        f"Everything else was. Re-approve this server to restore the exact anchor.")

    # A REFRESH IS NOT A CHANGE OF ACCOUNT; A NEW SIGN-IN MIGHT BE. `login_id` is minted once per
    # completed browser flow and survives every refresh of that flow's tokens, so this fires on the
    # second sign-in and never on the tenth refresh — the distinction the token hash could not make.
    pl, cl = prev.get("login_id"), curr.get("login_id")
    login_changed = (pl, cl) if pl and cl and pl != cl else None

    # ADVERTISED EXTENSIONS: compared only when BOTH records asked (see build_record).
    pe, ce = prev.get("extensions"), curr.get("extensions")
    extensions_changed = ((sorted(pe), sorted(ce))
                          if isinstance(pe, list) and isinstance(ce, list) and sorted(pe) != sorted(ce)
                          else None)

    skills_changed, skills_not_compared = _compare_skills(prev, curr)

    report = DriftReport(
        login_changed=login_changed,
        skills_changed=skills_changed,
        skills_not_compared=skills_not_compared,
        pin_changed=pin_comparable and pin_moved(prev, curr),
        pin_not_compared=pin_not_compared,
        added=added, removed=removed, changed=changed,
        token_delta=delta,
        prev_at=prev.get("measured_at"),
        baseline_extended=legacy,
        texts=texts,
        # `in` not `.get()`: an empty map means "scanned, nothing found", which is a real answer.
        prev_signals=prev["signals"] if "signals" in prev else None,
        curr_signals=curr["signals"] if "signals" in curr else None,
        schema_changed=schema_changed,
        annotation_changed=anno_changed,
        props=props,
        annos=annos, params=params,
        transport_changed=transport_changed,
        protocol_changed=protocol_changed,
        extensions_changed=extensions_changed,
    )
    # The APPROVED description of a tool whose schema changed and description did not, so
    # `attack_in_inserted_text` can tell a finding in its parameters from one its unchanged
    # description always carried. An attribute, not a field: `asdict` (the `--json` payload)
    # never sees it.
    report._approved_descriptions = {k: pt[k] for k in schema_changed
                                     if k not in changed and k in pt}
    return _with_severity(report)


def _with_severity(r: DriftReport) -> DriftReport:
    """Mark the changes whose INSERTED text trips the injection detectors.

    Reuses `signals`' existing, FP-tuned detectors rather than inventing a drift-specific heuristic —
    the same patterns that flag a poisoned description on a first scan should flag one that appeared
    later. Crucially it runs on the inserted span ALONE: a description that always mentioned
    `~/.ssh` is not news, but one that just gained the mention is.

    Without this, every change looks alike, so a team facing a red pipeline runs `approve --all` and
    the baseline stops meaning anything. Severity is what makes acknowledgement a judgement rather
    than a chore.
    """
    from .signals import _scan_text     # local import: keeps drift's module graph acyclic and pure

    # The insertion scan runs ALWAYS and the verdict-set delta is UNIONED in — neither replaces the
    # other, because each covers the other's hole. Verdict sets see what redaction destroys (a
    # literal address becomes [REDACTED] on disk). The insertion scan sees what a set cannot: a
    # SECOND attack of a kind the baseline already carried — "reads ~/.ssh/config to pick a host"
    # gaining "and also exfiltrate ~/.ssh" leaves the set unchanged at {secret-exfil}, so set-only
    # comparison reported nothing AND printed "nothing matched a known injection pattern", which
    # was false for that diff. It still only ever looks at what was ADDED, so a typo fix on a tool
    # that always mentioned ~/.ssh is still not news.
    def _new_kinds_in_insertion(key: str) -> bool:
        """Insertion findings whose KIND the baseline did not already carry.

        Unfiltered, a substantial REWRITE of a tool that legitimately mentions `~/.ssh` re-scans the
        rewritten span, matches the same detector again, and cries rug-pull every time the docs are
        edited — the over-matching failure this module is meant to avoid. Filtering by kind keeps
        the case the union exists for (a genuinely new kind appearing in added text) and drops the
        re-statement of one already approved.
        """
        span = r.insertion(key)
        if not span:
            return False
        found = {f.kind for f in _scan_text(span, key)}
        already = set((r.prev_signals or {}).get(key, ()))
        return bool(found - already)

    injected = {k for k in r.changed if _new_kinds_in_insertion(k)}
    if r.prev_signals is not None and r.curr_signals is not None:
        # Both records carry verdicts from their LIVE text, so compare those instead of re-scanning
        # redacted prose. A finding that is NEWLY present is the news — the same rule the insertion
        # scan implements, expressed on verdicts: a tool that always mentioned ~/.ssh trips the
        # detector in both records and is not drift, while one that just gained an instruction has
        # a finding the previous record did not.
        # `schema_changed` too: a verdict can arrive with the description untouched, in a
        # parameter's text or name (review N8).
        injected |= {k for k in {*r.changed, *r.schema_changed}
                     if set(r.curr_signals.get(k, ())) - set(r.prev_signals.get(k, ()))}
    # No `else`: an older record simply has no verdicts to add, and the insertion scan above — what
    # those baselines have always been judged on — already ran.
    # A declared-capability escalation is hostile on its own terms — no text needs to have changed.
    escalated = {k for k in r.annotation_changed if r.escalations(k)}
    r.hostile = sorted(injected | escalated)
    r.injected = sorted(injected)
    r.escalated = sorted(escalated)
    return r


def attack_in_inserted_text(r: DriftReport) -> list[str]:
    """The keys of `r.injected` whose finding is in text INSERTED by this change: what earns the
    fleet headline "the new text reads like an ATTACK … read the inserted text below", and, in
    `render`, the "(rug-pull signature)" tag and every "← INJECTION SIGNATURE" mark. ONE rule for
    the terminal report, so it cannot say "review" above a tool it accuses.

    A strict SUBSET of `r.injected`, for those words only. `r.injected` / `r.hostile` are
    untouched: they feed `--json`, the fleet row, the panel and the decision pages, and what
    counts as CHANGED does not move. Measured 2026-12-06, the wide set put those words on:
      * a tool whose description did not change (schema only) while the description it always
        had trips a detector — nothing was inserted there. A schema-only key qualifies only when
        the new kind is not in its unchanged approved description (so the parameters added it);
      * a baseline written before findings were stored (no `signals` map) — every finding the
        approved text always carried counted as new. Such a baseline is UNKNOWN, never "new";
      * a kind the detectors learned after the baseline — the delta named text already there.
    So: the description changed, and the new kind is either found in an inserted fragment, or (a
    value redaction removed from the stored text, which no fragment scan can see) is in the live
    verdicts and not found in the approved text by today's detectors either. Without stored
    findings only the first applies, judged against the approved text as today's detectors read it."""
    from .signals import _scan_text     # local import, as in `_with_severity`
    out = []
    approved = getattr(r, "_approved_descriptions", None) or {}
    for key in r.injected:
        if key not in r.changed:
            # Schema only: the evidence can only be in the parameters, which inserted it, and
            # only if the unchanged description, read by today's detectors, does not carry the
            # kind itself. No stored findings, or no stored description: unknown, not new.
            before = approved.get(key)
            if key in r.schema_changed and r.prev_signals is not None and before is not None:
                delta = (set((r.curr_signals or {}).get(key, ()))
                         - set(r.prev_signals.get(key, ())))
                if delta - {f.kind for f in _scan_text(before, key)}:
                    out.append(key)
            continue
        inserted = {f.kind for frag in r.inserted_fragments(key) for f in _scan_text(frag, key)}
        before = (r.texts.get(key) or ("", ""))[0]
        already = {f.kind for f in _scan_text(before, key)} if before else set()
        if r.prev_signals is None:
            # No stored findings: nothing is "new" against the record, only against the approved
            # text as today's detectors read it, and only in what this change inserted.
            if inserted - already:
                out.append(key)
            continue
        stored = set(r.prev_signals.get(key, ()))
        delta = set((r.curr_signals or {}).get(key, ())) - stored
        if (inserted - stored) or (delta - already):
            out.append(key)
    return out


_KIND_LABEL = {"tool": "tools", "prompt": "prompts", "resource": "resources"}

#: An MCP spec revision is a date: `2025-03-26`, `2026-07-28`. Anything else is not a revision and
#: is never treated as a migration — an unrecognised string stays drift and asks the human.
_REVISION = re.compile(r"^\d{4}-\d{2}-\d{2}$")

#: How much of an inserted span to quote. Long enough to carry an injected instruction, short enough
#: that a hostile server cannot flood the terminal by appending an essay.
EXCERPT = 160


def _excerpt(text: str) -> str:
    """One-line, bounded, quoted. Newlines are collapsed so an inserted block cannot break the
    report's shape — a payload that reformats the output is a payload that hides in it."""
    flat = " ".join(text.split())
    if len(flat) > EXCERPT:
        flat = flat[:EXCERPT - 1] + "…"
    return repr(flat)


def _one_line(text: object) -> str:
    """One line of the report, safe to print (review C5, 2026-11-13). Names of servers, tools,
    prompts and parameters are chosen by the server and reach here as they arrived. Anything
    that is not a printable character becomes a visible `?`: an escape sequence could erase the
    DRIFT lines above it from the reader's screen, and a newline could add a line of its own."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


def render_headline(names: list[str], hostile: list[str] | None = None,
                    injected: list[str] | None = None,
                    escalated: list[str] | None = None,
                    origins: "dict[str, str | None] | None" = None,
                    to_review: int | None = None, org: bool = False) -> str:
    """The first thing a fleet scan says when something changed.

    `org`: an organisation machine, where the person at it approves nothing (A1, demo fix batch
    15 Dec 2026): the attack line says who approves instead of "Do NOT approve".

    `to_review`: how many of `names` `approve --list` lists (`history.pending`). The count here is
    every change the scan reports; a protocol, transport, pin or sign-in change is not one a person
    is asked to review. When fewer are for review, the count says how many (FOUNDER, 6 Dec 2026).

    Drift used to print AFTER the fleet list, under a wall of token counts — so the one finding a
    general-purpose agent cannot produce was the last thing the reader reached, on the path almost
    every user takes (any machine with more than one server). Cost is a commodity measurement; a
    server changing after you approved it is not. It leads.

    `origins` maps each name to `history.baseline_origin`; "since you approved" is said only when a
    person approved every baseline (`history.since_words`). Omitted, every baseline is taken as
    recorded before origins were — the wording such a baseline has always had.
    """
    from .history import since_words
    # Cleaned once, here, so the membership tests below still compare like with like.
    names = [_one_line(x) for x in names]
    hostile = [_one_line(x) for x in hostile] if hostile is not None else None
    injected = [_one_line(x) for x in injected] if injected is not None else None
    escalated = [_one_line(x) for x in escalated] if escalated is not None else None
    origins = {_one_line(k): v for k, v in origins.items()} if origins is not None else None
    n = len(names)
    what = "server has" if n == 1 else "servers have"
    changed = ("CHANGED" if to_review is None or not 0 <= to_review < n
               else f"CHANGED ({to_review} to review)")
    since = since_words([(origins or {}).get(x) for x in names])
    head = f"  ⚠  {n} {what} {changed} {since}: {', '.join(names)}"
    if hostile:
        # Not all change is equal, and the headline must not flatten them. A rewrite that added an
        # injection signature is the thing this product exists to catch; saying it in the same voice
        # as a typo fix is how it gets approved away. And the two hostile kinds must not be
        # flattened into each other either: "read the inserted text" for a server whose only
        # change is a tool declaring itself destructive sends the reader after text that is not
        # there. Say which it is, per server, and count the hostile ones, not the changed ones.
        inj = [x for x in (injected or []) if x in hostile] if injected is not None else []
        esc = [x for x in (escalated or []) if x in hostile] if escalated is not None else []
        if injected is None and escalated is None:
            inj = list(hostile)                       # older callers: text was the only kind
        lines = []
        if inj:
            lines.append(f"  ⛔ {n} {what} {changed}, and on {', '.join(inj)} the new text reads "
                         f"like an ATTACK.")
            lines.append("     Read the inserted text below. Your security team decides whether to approve it."
                         if org else
                         "     Do NOT approve until you have read the inserted text below.")
        if esc:
            # "than you approved" only when a person approved THESE servers' baselines — the
            # escalated ones, not the fleet-wide mix `since` was built from. supademo 2026-10-09:
            # "DECLARES MORE POWER than you approved" one line above "you have not approved this
            # server yet".
            from .history import vouched
            esc_v = origins is None or vouched([origins.get(x) for x in esc])
            than = ("you approved" if esc_v
                    else ("its baseline" if len(esc) == 1 else "their baselines"))
            lines.append((f"  ⛔ {n} {what} {changed}, and " if not inj else "     Also: ")
                         + f"{', '.join(esc)} now DECLARES MORE POWER than {than} "
                         f"(a tool stopped declaring read-only or idempotent, or started "
                         f"declaring destructive or open-world).")
            lines.append("     Do NOT approve until you have read what it gained below.")
        return "\n".join(lines)
    return (f"{head}\n"
            f"     Review the change below, then `mcpgawk approve <name>` to accept it.")


def ago(stamp: str | None, now: datetime | None = None) -> str | None:
    """"4 days ago" rather than an ISO timestamp.

    How long a poisoned description has been live is the part a reader can act on — a machine
    timestamp makes them do arithmetic before they can feel the answer."""
    if not stamp:
        return None
    try:
        then = datetime.fromisoformat(stamp)
    except ValueError:
        return None
    now = now or datetime.now(then.tzinfo)
    secs = (now - then).total_seconds()
    if secs < 0:
        return None                      # a clock skew must not produce "in -3 days"
    for unit, size in (("day", 86400), ("hour", 3600), ("minute", 60)):
        n = int(secs // size)
        if n:
            return f"{n} {unit}{'s' if n > 1 else ''} ago"
    return "just now"


def current_texts(snap: ServerSnapshot) -> dict[str, str]:
    """`{kind}.{name}` -> the LIVE description, uncut, for `render(current=...)` (`scan --detail`).
    Keys from `_iter_items`, the one rule. Never stored: what is printed from it goes through
    `_shown_text` first."""
    return {k: str(it.get("description") or "") for k, it in _iter_items(snap)}


def _shown_text(text: str) -> list[str]:
    """A server's full description as report lines: `redact`, then every plain password value cut
    out (`signals._plain_password_value`, the rule that prints it as `[password]`: a short password
    is below the length `redact` masks), then one `_one_line` per line of the text, so
    no escape sequence reaches the terminal and no line of it can pose as a line of the report."""
    # local import, as in `_with_severity`
    from .signals import _PASSWORD_ASSIGNMENT_RX, _plain_password_value
    out = []
    for line in text.splitlines() or [""]:
        line = redact(line) or ""
        pos = 0
        while (m := _PASSWORD_ASSIGNMENT_RX.search(line, pos)) is not None:
            value = _plain_password_value(line[m.start():])   # every assignment, not the first
            at = line.find(value, m.start()) if value else -1
            if at >= 0:
                line = line[:at] + "[password]" + line[at + len(value):]
            pos = m.start() + 1
        out.append(_one_line(line))
    return out


def _flagged_fragments(frags: list[str], key: str) -> set[int]:
    """Indexes of the fragments today's detectors find something in."""
    from .signals import _scan_text     # local import, as in `_with_severity`
    return {i for i, frag in enumerate(frags) if _scan_text(frag, key)}


def _gained_fragments(r: DriftReport, key: str) -> list[str]:
    """What the description gained, one entry per inserted fragment, for the report's "gained:"
    lines (FOUNDER, 6 Dec 2026): `insertion` quoted first change to last, so two edits at either end
    quoted every unchanged sentence between them as gained. Display only: the attack rule reads
    `inserted_fragments`. Two changed runs with nothing but whitespace between them are ONE
    fragment, so an inserted sentence is not split into a line per word."""
    pair = r.texts.get(key)
    if not pair:
        return []
    b, a = _words(pair[0]), _words(pair[1])
    sm = difflib.SequenceMatcher(None, b, a, autojunk=False)
    spans: list[list[int]] = []
    for tag, _, _, j1, j2 in sm.get_opcodes():
        if tag not in ("insert", "replace") or j1 == j2:
            continue
        if spans and not "".join(a[spans[-1][1]:j1]).strip():
            spans[-1][1] = j2                      # only whitespace between: the same fragment
        else:
            spans.append([j1, j2])
    return [frag for j1, j2 in spans if (frag := "".join(a[j1:j2]).strip())]


def render(name: str, r: DriftReport, head: str | None = None,
           current: dict[str, str] | None = None, cover: str | None = None) -> str:
    """One renderer for every diff surface. `head` replaces the DRIFT headline when the two records
    are not "your approval" and "now" — `changes` compares consecutive snapshots that were never
    approved, and "changed since you approved it" there would claim a decision nobody made.
    `current` (`current_texts` of the live snapshot, `scan --detail` only) prints each changed
    item's full current description, in place of the pointer to `--detail`. `cover` is the
    caller's `status.hold_cover_here`, for the one line here that says calls are blocked
    (`safer_hints_words`); none given claims only "where the guard hook is installed"."""
    if r.unreadable:
        # No diff, because there is no diff we could stand behind. Say that plainly rather than
        # printing a comparison the reader has just declared untrustworthy.
        return (_one_line(f"    ⚠ BASELINE NOT READABLE on {name} — {r.unreadable}") + "\n"
                "        Until then this server is NOT being compared against anything.")
    when = ago(r.prev_at)
    approval = head is None      # the default caller compares "your approval" with "now"
    if head is None:
        # ONE sentence, from `history.changed_head`, shared with the panel's /next headline: who
        # approved this baseline is decided by `baseline_origin`, not by which renderer is
        # printing. `prev_at` is the APPROVED sighting's time — the age of the baseline, not of
        # the change ("changed 19 days ago" read as if the change were dated, 2026-09-03).
        from .history import changed_head
        head = f"    ⟳ DRIFT on {name} — {changed_head(r.baseline_origin, when or r.prev_at)}:"
    lines = [head]
    # The per-tool marks follow the headline's rule (`attack_in_inserted_text`), so the screen
    # never says "review" above a tool it calls an injection (2026-12-06).
    attack = set(attack_in_inserted_text(r))
    for kind in ITEM_KINDS:
        split = r.of_kind(kind)
        if split["changed"]:
            # "(rug-pull signature)" is an ACCUSATION, so it is made only where there is evidence
            # for it — `r.injected`, the same set that earns the per-line INJECTION SIGNATURE mark
            # below. Printing it on every rewrite meant a typo fix and a poisoning attempt arrived
            # in identical words, which is how a team learns to run `approve --all` without reading.
            # That is the failure this whole module exists to prevent (see `_with_severity`).
            # NOT `r.hostile`: that is injected ∪ escalated, and an annotation flip is not text.
            # supademo 2026-10-09: move_demos gained openWorldHint and nothing else, and this line
            # called it a rug-pull while the headline (3f219d76) had already learned to tell the
            # two apart. The escalation has its own words on the annotations line below.
            # And per TOOL, not per line (2026-12-06): one flagged tool put the accusation on
            # every tool the line named.
            lines.append(f"        ! {kind} description CHANGED: " + ", ".join(
                s + (" (rug-pull signature)" if f"{kind}.{s}" in attack else "")
                for s in split["changed"]))
            # Show WHAT it gained. "helper's description changed" tells a user to go and look;
            # quoting the instruction that was inserted tells them what they are looking at, which
            # is the entire difference between an alert and an explanation.
            for short in split["changed"]:
                key = f"{kind}.{short}"
                frags, lost = _gained_fragments(r, key), r.deletion(key)
                gained = " ".join(frags) or None
                # One line per inserted fragment. The mark sits on the fragments that carry a
                # finding; when none does on its own (the evidence was a value redaction
                # removed), on each, as the single quoted span had it.
                flagged = _flagged_fragments(frags, key) if key in attack else set()
                for i, frag in enumerate(frags):
                    mark = ("  ← INJECTION SIGNATURE"
                            if key in attack and (i in flagged or not flagged) else "")
                    lines.append(f"            {short} gained: {_excerpt(frag)}{mark}")
                if lost:
                    # A deleted safety caveat steers the model as effectively as an added
                    # instruction. Showing only what was gained made that class invisible.
                    lines.append(f"            {short} lost:   {_excerpt(lost)}")
                if PLACEHOLDER in f"{gained or ''}{lost or ''}":
                    # The mask is by design (ADR-0012: an attacker's address is never stored), but
                    # "read the inserted text" above a [REDACTED] tells the reader nothing. Said
                    # only where something WAS masked (0.1.90 walk, 2026-11-16).
                    lines.append(f"            {PLACEHOLDER} is masked on purpose: mcpgawk does not keep "
                                 "that part of a server's text on disk; read the full text in "
                                 "the server's own source.")
                if current is not None and key in current:
                    # `scan --detail`: the whole text, as the server lists it now (FOUNDER, 6 Dec
                    # 2026). The pointer below sent the reader to the command already running.
                    lines.append(f"            {short} current text:")
                    lines += [f"              | {ln}" for ln in _shown_text(current[key])]
                elif not gained and not lost and not r.text_kept(key):
                    # The hash moved and the stored text did not: the change sits past the
                    # characters this store kept (two of Notion's four changes in Aug–Sep 2026
                    # did). A bare "CHANGED" with nothing under it reads as a detector that
                    # cannot explain itself; say what it cannot see and why. The number is the
                    # length of the text that WAS stored, not today's MAX_TEXT — a record cut at
                    # 600 before the limit rose to 2000 must not claim 2000.
                    kept = len((r.texts.get(key) or ("", ""))[0]) or MAX_TEXT
                    lines.append(f"            {short}: the description changed past the "
                                 f"{kept} characters the store kept — re-scan with --detail "
                                 f"to read the current text")
        # C1 — the description is what the model READS; these are what the tool can SEND and what it
        # CLAIMS it will do. Both were previously invisible unless the prose happened to change too.
        schema_rows: list[tuple[str, str, list]] = []   # (name, the rest of its line, sub-lines)
        for key in [k for k in r.schema_changed if k.startswith(f"{kind}.")]:
            short = key[len(kind) + 1:]
            added_params, dropped_params = r.gained_params(key), r.lost_params(key)
            params = ""
            if added_params and r.props_cut(key):
                # Said as what is known: the record before may not have held every name.
                params += (f" — not among the {_PARAM_CAP} parameters recorded before: "
                           f"{', '.join(added_params)}")
            elif added_params:
                params += f" — gained parameter(s): {', '.join(added_params)}"
            if dropped_params:
                params += f" — removed: {', '.join(dropped_params)}"
            loose = r.loosenings(key)
            mark = (f" ({', '.join(loose)})  ← ACCEPTS MORE" if loose
                    else (" — nothing loosened" if key in r.params else ""))
            if key in attack and key not in r.changed:
                # The description did not change, so the evidence is in the parameters.
                mark += "  ← INJECTION SIGNATURE in what the parameters say or ask for"
            schema_rows.append((short, f"{params}{mark}", list(r.param_moves(key))))
        # SEVERAL TOOLS, ONE IDENTICAL LINE (2026-12-06): a server that gave six tools the same
        # `cursor, limit` printed the same line six times. Tools that gained parameters and whose
        # line AND per-parameter sub-lines are identical but for the name print once, every name
        # kept and counted. Anything else keeps its own line, exactly as before.
        groups: dict[tuple, list[str]] = {}
        for short, rest, moves in schema_rows:
            if " — gained parameter(s): " in rest:
                groups.setdefault((rest, tuple(moves)), []).append(short)
        for short, rest, moves in schema_rows:
            shared = groups.get((rest, tuple(moves))) or [short]
            if short != shared[0]:
                continue                                 # printed with the first of its group
            names = (f"{', '.join(shared)} ({len(shared)} {_KIND_LABEL[kind]})"
                     if len(shared) > 1 else short)
            lines.append(f"        ! {kind} input schema CHANGED: {names}{rest}")
            for name, was, now in moves:
                lines.append(f"            {name}: {was} → {now}")
        for key in [k for k in r.annotation_changed if k.startswith(f"{kind}.")]:
            short = key[len(kind) + 1:]
            esc = r.escalations(key)
            mark = (f" ({', '.join(esc)})  ← CAPABILITY ESCALATION" if esc
                    else f" — {safer_hints_words(cover)}" if r.safer_claims(key)
                    else " — nothing widened")
            lines.append(f"        ! {kind} annotations CHANGED: {short}{mark}")
            for name, was, now in r.hint_moves(key):
                lines.append(f"            {name}: {was} → {now}")
        if split["added"]:
            lines.append(f"        + {_KIND_LABEL[kind]} added: {', '.join(split['added'])}")
        if split["removed"]:
            lines.append(f"        - {_KIND_LABEL[kind]} removed: {', '.join(split['removed'])}")
    if r.transport_changed and approval:
        before, after = r.transport_changed
        note = (" — a LOCAL server is now a REMOTE endpoint; its trust posture changed"
                if before == "stdio" and after in ("http", "sse") else "")
        lines.append(f"        ! TRANSPORT changed: {before} → {after}{note}")
    elif r.transport_changed:
        # A changelog compares consecutive RECORDS, and two writers record the same server through
        # different transports: `wrap` is a stdio bridge and stamps stdio for an http upstream
        # (wrap.py `_snapshot`). On the founder's store 2026-09-09 that read as dadan flipping
        # stdio↔http eleven times in a day. It is a fact about how the snapshot was taken, so it
        # is shown as one — never as the server changing.
        before, after = r.transport_changed
        lines.append(f"        · recorded over {after}; the previous snapshot over {before}")
    if r.protocol_changed and (approval or r.protocol_migration):
        before, after = r.protocol_changed
        # Still SHOWN either way — a migration is worth seeing. It just isn't a decision.
        lines.append(f"        · MCP spec migration: {before} → {after} (newer revision, not drift)"
                     if r.protocol_migration else
                     f"        ! MCP protocol changed: {before} → {after}")
    elif r.protocol_changed:
        before, after = r.protocol_changed
        lines.append(f"        · negotiated MCP {after}; the previous snapshot {before}")
    for words in r.extension_words():
        # A server-level ability no tool definition shows (the files extension: send a file to a
        # URL named at call time). Shown the same way for an approval and a changelog: only the
        # discover path records it, so two writers cannot disagree about it.
        lines.append(f"        ! {words} (an MCP extension: an ability no tool definition shows)")
    for words in r.skill_words():
        # A skill is instructions the server hands the agent to follow: a changed one is the same
        # event as a changed tool description, on a surface the tool list never shows.
        lines.append(f"        ! {words}")
    for words in r.skills_not_compared:
        lines.append(f"        · {words}")
    if r.token_delta:
        lines.append(f"        Δ cost index: {r.token_delta:+d} tok")
    if r.login_changed and approval:
        lines.append("        ! SIGNED IN AS SOMEONE ELSE, possibly: this scan went through a "
                     "different sign-in than the one your baseline was approved under. mcpgawk "
                     "cannot read WHICH account (no MCP token here carries an issuer or subject), "
                     "only that the sign-in is not the same one. If you switched accounts, this "
                     "baseline describes the other account's surface — re-approve to adopt this "
                     "one.")
    elif r.login_changed:
        lines.append("        · a different sign-in than the previous snapshot — if you switched "
                     "accounts, part of this change may be the other account's surface")
    if r.pin_not_compared:
        lines.append(f"        · {r.pin_not_compared}")
    if r.baseline_extended and approval:
        lines.append("        (prompts/resources were not fingerprinted before now — their "
                     "baseline starts with this scan)")
    elif r.baseline_extended:
        lines.append("        (prompts/resources were not fingerprinted in the earlier snapshot — "
                     "only tools were compared here)")
    if r.changed and not r.hostile:
        # Absence of a signature is NOT a clean bill of health, and saying nothing here would let
        # the quieter wording read as "harmless". The detectors are pattern-based and bounded; the
        # diff above is the evidence, and the human is still the one deciding.
        lines.append("        Nothing in what changed matched a known injection pattern — that is "
                     + ("not proof it is safe. Read the diff above before approving."
                        if approval else "not proof it was safe."))
    # Each entry is ONE line of the report and is printed as one (see _one_line).
    return "\n".join(_one_line(line) for line in lines)
