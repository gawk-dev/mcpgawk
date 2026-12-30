"""The one answer to "what did this server look like when I trusted it".

The product kept three memories of that: `history.py` (scan), `packages/verify/src/pins.ts`
(verify) and `monitor/store.py` (the daemon). You could approve a server in one and still be told
it had drifted by another, which is why no flow felt joined up — there wasn't one spine, there were
three.

This is the spine. It is deliberately a NARROW VIEW over the store that already exists
(`history.json`) rather than a fourth file: a new store would have to be migrated into, kept in
sync, and would itself become another memory to disagree with. The canonical record was already
there — `servers[key]["approved"]` — it simply had no name and no reader outside scan.

What makes one shared baseline possible at all is that the fingerprint is now identical everywhere:
`fingerprint.surface_pin` is computed by scan (through `measure`), by monitor, and — since the
schema-2.0 change — byte-for-byte by verify in TypeScript. Before that, sharing a baseline would
have meant sharing a number the three pillars each interpreted differently.

Shape (stable, and the contract other runtimes read through `mcpgawk baseline --json`):

    {"schema": "gawk.baseline/1",
     "servers": {"<key>": {"pin": "<16-hex>", "tools": {"<name>": "<hash>"},
                           "approved_at": "<iso8601>", "aliases": [...]}}}
"""

from __future__ import annotations

from typing import Any

from . import history

#: Bumped only when the exported shape changes incompatibly. Readers check it rather than guessing.
SCHEMA = "gawk.baseline/1"


# The human-presence gate now lives in `history`, beside the write it guards — a gate defined next
# to ONE of its callers is how `mcpgawk monitor approve` came to move the baseline without it. Kept as
# names here because every existing caller and the gate's own tests import them from `baseline`.
AGENT_ENV_MARKERS = history.AGENT_ENV_MARKERS
APPROVE_OVERRIDE_ENV = history.APPROVE_OVERRIDE_ENV
ApprovalBlocked = history.ApprovalBlocked
approval_blocked_reason = history.approval_blocked_reason
require_human_approval = history.require_human_approval


def approved_record(key: str, path: str | None = None) -> dict[str, Any] | None:
    """The full approved record for one server, or None if nothing has been approved yet."""
    store = history.load(path or history.default_path())
    return history.approved(store, key)


def approved_pin(key: str, path: str | None = None) -> str | None:
    """The approved whole-surface pin — the single value every pillar compares against.

    None means "never approved", which is NOT the same as "approved as empty": a caller that
    conflates them reports drift against a baseline that does not exist, on a server the operator
    has never looked at. Trust-on-first-use is scan's job (see history.record); this only reports.
    """
    rec = approved_record(key, path)
    return (rec or {}).get("pin")


def approved_pin_checked(key: str, path: str | None = None) -> tuple[str | None, str | None]:
    """`(pin, error)` — the approved pin, plus the reason the store came back empty.

    `approved_pin` reads through `history.load`, which degrades an unreadable store to
    `{"servers": {}}` and DISCARDS the reason — so "the operator approved nothing" and "the file
    holding every approval could not be read" both answered `None`. For most readers that is a
    display problem; for monitor's trust-on-first-use gate it re-enabled the exact adoption the
    gate exists to refuse, because `None` is the answer that says "adopt first sight".

    A missing file is NOT an error: a fresh machine has genuinely approved nothing, and
    `load_checked` already makes that distinction — this only stops discarding it.
    """
    store, err = history.load_checked_hardened(path or history.default_path())
    rec = history.approved(store, key)
    return (rec or {}).get("pin"), err


def approved_tools(key: str, path: str | None = None) -> dict[str, str]:
    """`{tool name: hash}` from the approved record. Empty dict when nothing is approved."""
    rec = approved_record(key, path) or {}
    tools = rec.get("tools")
    return dict(tools) if isinstance(tools, dict) else {}


def approved_annotations(key: str, path: str | None = None) -> dict[str, dict[str, Any]]:
    """`{tool name: annotations}` as they were WHEN APPROVED.

    The distinction that makes this worth having: `enforce` can already derive a policy from the
    annotations a server declares at connect time — but that is the server's CURRENT claim about
    itself. A server that quietly flips `readOnlyHint` to true would have the guard relax to match
    it. Deriving from the approved record instead means the policy reflects the operator's decision,
    and a server changing its story does not change what it is allowed to do.

    Records store typed keys (`tool.read_file`) because a prompt and a tool may share a name; only
    tools carry scopes, so only tools come back.
    """
    rec = approved_record(key, path) or {}
    raw = rec.get("annotations")
    if not isinstance(raw, dict):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for ident, ann in raw.items():
        if not isinstance(ident, str) or not ident.startswith("tool."):
            continue
        if isinstance(ann, dict):
            out[ident[len("tool."):]] = dict(ann)
    return out


def annotations_recorded(key: str, path: str | None = None) -> bool:
    """Did the approval that produced this record CAPTURE the tools' safety annotations?

    The distinction `approved_annotations` cannot make, and the one that matters: it returns `{}`
    both for "this server declares no safety hints" and for "whoever wrote this record never looked".
    Those are opposite facts. The first is a real, enforceable observation. The second is missing
    data — and a policy derived from missing data granted every scope, including `delete_invoice`
    (found 2026-08-02).

    The evidence is already in the store and needs no migration: `drift.build_record` ALWAYS writes
    an `annotations` key, empty or not, so its presence means somebody measured. `baseline.publish`
    wrote no such key, which is why every monitor-published approval was unenforceable.
    """
    rec = approved_record(key, path) or {}
    return isinstance(rec.get("annotations"), dict)


def export(path: str | None = None) -> dict[str, Any]:
    """The whole approved baseline, in the shape other runtimes read.

    Only APPROVED state crosses this boundary — never the sighting history. What a server looked
    like last Tuesday is scan's business; what the operator has agreed to trust is everyone's.
    """
    from . import drift, surface_judge   # local, like publish's: keeps the module graph acyclic
    store = history.load(path or history.default_path())
    lock = history._machine_lock()      # read once: every server is judged under the same lock
    out: dict[str, Any] = {}
    for key, entry in (store.get("servers") or {}).items():
        if not isinstance(entry, dict):
            continue
        rec = entry.get("approved")
        if not isinstance(rec, dict):
            continue  # seen but never approved — deliberately absent, not exported as empty
        # The approval's full-length evidence (spec 2026-12-12), only when it is valid AND this
        # machine may read it (`history.strong_trust`): a reader never compares against digests
        # the engine itself would not take on trust. Absent = a weak approval, and the reader
        # falls back to the pin, when `pin_comparable` says it was minted under today's rule.
        strong = (surface_judge.valid_strong(rec)
                  if history.strong_trust(entry, key, lock) == "trusted" else None)
        out[key] = {
            "pin": rec.get("pin"),
            "pin_comparable": drift._pin_basis_of(rec) == drift.PIN_BASIS,
            "items2": dict(strong["items2"]) if strong else None,
            "schemas2": dict(strong.get("schemas2") or {}) if strong else None,
            "strong_rule": surface_judge.STRONG_RULE if strong else None,
            "tools": dict(rec.get("tools") or {}),
            # WHICH RULE minted `tools` (drift.TOOLS_BASIS_*): 1 = hash(description) as scan writes
            # it, 2 = fingerprint.surface_hashes as the monitor spine publishes it. Without it a
            # reader cannot tell the two apart and diffs one against the other — verify did, and
            # would have called every tool of an unchanged scan-approved server changed. The
            # deduction (`tools_basis_of`), not the raw field, so a pre-field record still says.
            "tools_basis": drift.tools_basis_of(rec),
            # The approval's OWN time and actor when recorded (2026-09-03 on); before that the
            # sighting's measurement time stood in for it, and `approved_by` is honestly absent.
            "approved_at": entry.get("approved_at"),      # None until the approval itself is dated
            "approved_by": entry.get("approved_by"),
            # "approve" / "first-sighting" / None (older than the field). Additive.
            "baseline_origin": history.baseline_origin(store, key),
            # Why an "unattended" baseline had no person behind it (`history.unattended_reason`), or None.
            "unattended_reason": history.unattended_reason(store, key),
            # What the approval accepted against the previous one, and why if the person said.
            "approved_change": entry.get("approved_change"),
            "approved_reason": entry.get("approved_reason"),
            "measured_at": rec.get("measured_at"),        # the sighting's time — a different fact
            "aliases": list(entry.get("aliases") or []),
            "annotations": {
                ident[len("tool."):]: dict(ann)
                for ident, ann in (rec.get("annotations") or {}).items()
                if isinstance(ident, str) and ident.startswith("tool.") and isinstance(ann, dict)
            },
        }
    return {"schema": SCHEMA, "servers": out, "names": _names_index(store, out)}


def _names_index(store: dict[str, Any], exported: dict[str, Any]) -> dict[str, str]:
    """Every name another runtime may hold for an exported server -> its key in `servers`.

    `servers` is keyed by STORE IDENTITY (`mcp:<asserted name>`); verify knows only the CONFIG name
    from mcp.json, so its `servers[name]` lookup never hit and the shared baseline was silently
    never consulted. Resolution stays HERE, through `history.resolve` — the one rule approve, scan
    and the guard use — so a name that is ambiguous, or that resolves to a record with no approval,
    is absent rather than answered by first match. Entries are never duplicated under an alias:
    every consumer that iterates `servers` would double-count."""
    candidates: set[str] = set()
    for key, entry in (store.get("servers") or {}).items():
        candidates.add(key)
        if key.startswith("mcp:"):
            candidates.add(key[len("mcp:"):])
        if isinstance(entry, dict):
            candidates.update(a for a in entry.get("aliases") or [] if isinstance(a, str))
    index: dict[str, str] = {}
    for name in sorted(candidates):
        key = history.resolve(store, name)
        if key is not None and key in exported:
            index[name] = key
    return index


#: Re-exported so every pillar raises and catches ONE exception type, and so this stays a single
#: definition. The gate itself lives beside the write it guards, in `history.server_entry` — a rule
#: enforced in one file is not a rule; see tests/test_server_key_gate_invariant.py.
InvalidServerKey = history.InvalidServerKey
validated_server_key = history.validated_server_key


def publish(key: str, *, pin: str, tools: dict[str, str], approved_at: str,
            alias: str | None = None, path: str | None = None,
            annotations: dict[str, dict[str, Any]] | None = None,
            signals: dict[str, list[str]] | None = None,
            tools_basis: int | None = None, signer: Any = None) -> None:
    """Write an approval INTO the spine from another pillar.

    The read path (`export`) alone makes the spine a one-way mirror: verify and monitor could see
    what scan approved, but an operator approving a drift in `mcpgawk monitor approve` left scan still
    reporting it. A shared baseline that only one pillar can move is three memories again, with
    extra steps.

    Deliberately narrow — pin, per-tool hashes, when. A monitor Snapshot carries more (grade,
    signals, verification state) and that stays in monitor's own store: the spine is the answer to
    "what surface did we agree to trust", not a general-purpose replica.

    Gated like `history.approve`, and for the reason this function is the proof of: a second way in
    to the trust store is a second way past whatever guards the first. `mcpgawk monitor approve`
    reached this write with no human present and exited 0, while `mcpgawk approve` — the same
    decision, the same file — correctly refused at exit 4.
    """
    history.require_human_approval(signer=signer)
    evidence = history.approval_evidence("pillar")
    p = path or history.default_path()
    with history.locked(p):
        store = history.load(p)
        # Not `setdefault(key, {})`: this was the writer that minted the junk `s`/`srv` rows in the
        # real store from a bare monitor server_id. `server_entry` validates on creation.
        entry = history.server_entry(store, key)
        # SAY WHICH RULE MINTED THE MAP WE ARE WRITING. The spread carries the previous record's
        # fields forward, so without this line an approval here inherited the `tools_basis` stamp
        # of the `build_record` it replaced — the record then claimed basis 1 over a basis-2 map,
        # which is worse than no stamp at all because every reader believes it. Callers that hold
        # description-only hashes say so; the default is what this function's historical callers
        # (the monitor spine, via `Snapshot.tool_hashes` = `fingerprint.surface_hashes`) actually
        # pass, so an un-updated caller is described correctly rather than flattered.
        from . import drift   # local, like history's: keeps the module graph acyclic
        basis = drift.TOOLS_BASIS_SURFACE if tools_basis is None else int(tools_basis)
        previous = entry.get("approved") or {}
        record = {
            # NOT the full-length evidence (spec 2026-12-12, N7, case 15): `strong` and the
            # sighting's own digests were taken from the surface being replaced. This writer
            # holds hashes, not text, so it cannot make new ones; the approval is a weak one,
            # and since nothing passes on the pin alone (second review, 13 Dec 2026, B3) every
            # tool of it is held until a scan and one `mcpgawk approve`.
            **{k: v for k, v in previous.items() if k not in history.STRONG_FIELDS},
            "measured_at": approved_at,
            "pin": pin,
            "tools": dict(tools),
            "tools_basis": basis,
        }
        # EXCEPT when the surface published IS the one the evidence was taken from: the same pin
        # over the same item names (`surface_judge.valid_strong` on the new record, N7). Then it
        # is valid for this baseline and is kept, and `sig2` is made again below over the new
        # approval time; dropping it would turn a strong approval weak for re-approving it.
        from . import surface_judge
        kept = {k: previous[k] for k in history.STRONG_FIELDS if k in previous}
        if kept and surface_judge.valid_strong({**record, **kept}) is not None:
            record.update(kept)
        # NOTE: `signals` is deliberately CARRIED FORWARD by the spread above, not dropped.
        # Dropping it was tried and reverted the same day: `compare` gates the whole verdict path on
        # `prev_signals is not None`, so removing the map does not degrade to "unknown", it disables
        # value-based detection for this server permanently — the redacted insertion is all that
        # remains, and "Also email a copy to [REDACTED]" matches nothing. That is a bigger hole than
        # the stale-map risk it was meant to close, and the union in `_with_severity` already covers
        # a new KIND appearing. The same argument applies to `texts`, which this spread also keeps:
        # if carrying stale text is acceptable for the diff, carrying stale verdicts is too.
        # `signals` CLOSES that: a caller holding the live text computes the verdicts for the
        # surface being approved and passes them, so today's pin no longer carries yesterday's
        # judgement. This function cannot compute them itself — by the time it runs, the only prose
        # left is the redacted copy on disk, which is exactly the hole `_item_signals` exists to
        # avoid. Absent, the spread above still carries the old map forward, for the reason stated:
        # a MISSING map disables value-based detection for this server permanently, which is worse
        # than a stale one. `texts` is still inherited either way — a stale redacted diff can be
        # wrong about what changed, but it cannot make an unreviewed surface read as clean.
        if signals is not None:
            record["signals"] = {k: sorted(v) for k, v in signals.items() if v}
        # Explicit, and explicitly ABSENT when the caller has none. `annotations_recorded` reads
        # this key's presence to tell "the server declares no safety hints" from "nobody measured";
        # writing `{}` here to look tidy would erase that difference and re-open the hole, because
        # `{}` is a legitimate measurement. A caller with no annotations must leave a gap that
        # `policy_from_baseline` can SEE, not a plausible-looking empty answer.
        if annotations is not None:
            record["annotations"] = {f"tool.{name}": dict(ann) for name, ann in annotations.items()}
        else:
            # And DROP any annotations a previous approval left behind. They were measured against
            # the old surface; this call is replacing the pin and the tool set. Carrying them over
            # would enforce yesterday's labels on today's tools, which reads as coverage and is not.
            record.pop("annotations", None)
        history.keep_original(entry, record, "approve")
        entry["approved"] = record
        skill_marks, held = entry.get(history.REVIEW_SKILLS_KEY), entry.get(history.REVIEW_KEY)
        history.clear_review(entry)           # the held change is answered by this approval
        history.keep_skill_marks(entry, skill_marks, previous, held)   # but no skill was shown
        entry["approved_via"] = "approve"     # gated by require_human_approval above
        entry["approved_evidence"] = evidence
        # Signed on a locked machine over what is STORED (the reader recomputes from the same).
        if signer is not None:
            entry["approved_sig"] = signer.sign(
                history.approval_payload(key, record, entry.get("approved_at")))
        else:
            entry.pop("approved_sig", None)
        # `sig2` over the evidence as it now stands: made again when it was kept above (the
        # approval time is new), dropped when it was dropped or nothing can sign.
        history.sign_strong(entry, key, signer)
        if alias:
            entry["aliases"] = sorted(set(entry.get("aliases", [])) | {alias})
        # The same approval, so the same fleet admission: a monitor approve of an appeared server
        # must end its appeared state exactly as `mcpgawk approve` does.
        history.admit_to_fleet(store, key)
        history.save(store, p)


def record_observed(key: str, *, pin: str, tools: dict[str, str], measured_at: str,
                    alias: str | None = None, path: str | None = None,
                    annotations: dict[str, dict[str, Any]] | None = None,
                    tools_basis: int | None = None,
                    items2: dict[str, str] | None = None,
                    schemas2: dict[str, str] | None = None) -> None:
    """Record a server we MEASURED, without claiming anybody approved it.

    `items2`/`schemas2`: the full-length digests (`drift.build_record`'s, keyed `tool.<name>`), from
    a caller that holds the live text. Never derived here: this writer is handed hashes.

    UNGATED, deliberately, and the distinction from `publish` is the whole point of having two
    functions. `publish` MOVES a trusted baseline — a human decision, and gated as one. This records
    a sighting: `history.record` adopts a first sighting as the baseline (trust on first use, the
    same thing `scan --track` has always done) and leaves an existing approved record exactly where
    it is. Nothing here can overwrite a decision a person already made.

    WHY IT EXISTS. Monitoring discovered a server, registered it, baselined it in its own store and
    verified it — and wrote nothing here. So `policy_from_baseline` found nothing approved, returned
    None, and enforcement fell back to deriving policy from the annotations the SERVER declares
    about itself: trusting the subject, which is exactly what deriving from an approved baseline
    exists to avoid. An automatically-discovered server was therefore the LEAST governed one on the
    machine, which is the opposite of what a person would assume.

    `annotations` is passed only when they were genuinely measured. Absent means "nobody looked",
    and `annotations_recorded` reads that difference to refuse building a policy rather than
    granting every tool the unguarded scope — writing `{}` to look tidy would re-open that hole.
    """
    from . import drift  # noqa: F401  — kept out of module import time; history is the writer

    # STAMPED FOR THE SAME REASON `publish` IS, and this path needs it MORE. A reduced record
    # carries no `items` map, so `drift.tools_basis_of` has nothing to deduce from and must assume
    # basis 1 — and a first sighting here becomes the approved baseline by trust-on-first-use. An
    # unstamped surface-basis map adopted that way would deny every tool on the next scan, which is
    # exactly the kite failure by a second route.
    rec: dict[str, Any] = {"pin": pin, "tools": dict(tools), "measured_at": measured_at,
                           "tools_basis": (drift.TOOLS_BASIS_SURFACE if tools_basis is None
                                           else int(tools_basis))}
    if annotations is not None:
        rec["annotations"] = {f"tool.{name}": dict(ann) for name, ann in annotations.items()}
    if items2 is not None:
        from . import surface_judge
        rec["items2"] = dict(items2)
        if schemas2 is not None:
            rec["schemas2"] = dict(schemas2)
        rec["strong_rule"] = surface_judge.STRONG_RULE
    history.record(key, rec, path=path, alias=alias)


def last_pin(key: str, path: str | None = None) -> str | None:
    """The pin of the newest SIGHTING under `key` (approved or not), or None. Lets a writer that
    holds only a pin decide whether a full record for it already exists — the daemon's reduced
    sighting must never land on top of the full one intake just wrote (ledger 109)."""
    store = history.load(path or history.default_path())
    latest = history.last(store, key)
    return str(latest.get("pin")) if latest and latest.get("pin") else None


def last_review_pin(key: str, path: str | None = None) -> str | None:
    """The REVIEW pin (`history.review_pin`) of the newest sighting under `key`, or None: its pin
    plus the MCP extensions it advertises. Differs from `last_pin` only when the sighting
    advertises extensions, which a writer holding only tool hashes never showed anyone (advisor
    follow-up, 2026-11-13). `last_pin` stays the plain pin: the reduced-sighting guard keys on it."""
    store = history.load(path or history.default_path())
    latest = history.last(store, key)
    return (history.review_pin(latest) or None) if latest else None


def approve_full(key: str, *, expect_pin: str, path: str | None = None,
                 signer: Any = None) -> dict[str, Any] | None:
    """Adopt the newest FULL sighting as the approved baseline — but only if it is the one the
    operator reviewed (`expect_pin`). None when there is no such record: the caller then falls back
    to `publish`, which can only carry hashes. Gated like every approve."""
    return history.approve(key, path=path, expect_pin=expect_pin, signer=signer)


def resolve(name: str, path: str | None = None) -> str | None:
    """Map a name the user typed to the key the baseline is stored under.

    A server's identity key and the name it is configured under in an AI tool are not the same
    string, and the same server is routinely configured under different names in different tools.
    Without this, `approve slack` in one pillar and a lookup of `slack-mcp` in another miss each
    other and the shared baseline silently does nothing.
    """
    store = history.load(path or history.default_path())
    servers = store.get("servers") or {}
    if name in servers:
        return name
    # The asserted-identity form of a bare name, matching `history.resolve`. Without it the two
    # resolvers disagree: every key is now written `<scheme>:<name>`, so a caller holding only the
    # configured name (`derive_scopes`, `spine.approved_pin`) would miss a record that IS there and
    # fall back to "nothing approved" — absence rendered as safety, from a naming mismatch.
    if f"mcp:{name}" in servers:
        return f"mcp:{name}"
    for key, entry in servers.items():
        if isinstance(entry, dict) and name in (entry.get("aliases") or []):
            return key
    return None
