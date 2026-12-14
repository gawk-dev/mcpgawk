"""THE ONE JUDGE of "changed since approval" (docs/spec-full-strength-change-check-2026-12-12.md).

Until this module, "unchanged" rested on `sha256(text)[:12]`: 48 bits, too short to tell every
two descriptions apart. The rules stay the same and stop truncating: every axis that decides gains a 64-hex twin made from the same input, and this
module says what two records prove about each other.

    B = the approved baseline, L = the last sighting.
    S0   B carries valid full-length evidence (`strong`) and L carries its own: judged per item
         on the full-length values.
    S0x  B has it, L does not (an older build's sighting, a reduced one): the short hashes itemise;
         an item they call equal is `unverified` unless the pins and the key sets are equal too.
    S1   B has none: `ok` only when the pin (64 bits), every short hash (48 bits) and the key set
         all agree.
    S3   B has none and anything else: the short hashes itemise what they can; every item they
         call equal is `unverified`.
    S4   as S3, when the two pins were minted by different rules or one is missing.

`strong` is bound to the surface it was taken from (its pin and its key set) and is ignored when
that binding fails (N7): `baseline.publish` and every writer that spreads a record forward would
otherwise carry yesterday's evidence under today's pin.

Pure and stdlib only: no import from this package, so every caller, in or out of the package, can
load it. The callers prepare the two short-hash maps by their own existing rules
(`drift.surface_judgement`); nothing here knows about stores, hooks or signatures.
"""

from __future__ import annotations

import json

import hashlib
from dataclasses import dataclass, field
from typing import Any, Iterable

#: Per-item results.
OK = "ok"
CHANGED = "changed"
ADDED = "added"
REMOVED = "removed"
UNVERIFIED = "unverified"

#: States (spec section 4).
S0 = "S0"
#: The record key `drift.PIN_AMBIGUOUS_KEY` (this module imports nothing from drift).
PIN_AMBIGUOUS_KEY = "pin_ambiguous"

S0X = "S0x"
S1 = "S1"
S3 = "S3"
S4 = "S4"
#: RETIRED (second review, 13 Dec 2026, B3): two records hashed by different rules (a monitor
#: approval or reduced sighting against a scan) with equal pins over the same names were verified
#: on the pin alone, a 64-bit value the server's author can collide in about 2^32 work. No state
#: verifies on the pin alone now; such a pair is S3/S4 (held until one `mcpgawk approve`). The
#: name is kept so a reader that compares against it still imports.
PIN_ONLY = "pin-only"
#: The last sighting IS the approved record (every stored field equal, the time it was measured
#: included): nothing has been seen since the approval, and the verdict is today's (case 19).
#: Decides only for records with no usable pin (hand-made ones; every writer mints a pin): with
#: a pin, the same pair is already S0 or S1.
SAME_SIGHTING = "same-sighting"
_NOT_THE_SIGHTING = ("strong", "_redacted")


def _same_sighting(base: dict[str, Any], last: dict[str, Any]) -> bool:
    a = {k: v for k, v in base.items() if k not in _NOT_THE_SIGHTING}
    b = {k: v for k, v in last.items() if k not in _NOT_THE_SIGHTING}
    return bool(a) and a == b

#: The rule that mints `items2`/`schemas2`: the full sha256 hexdigest of exactly what `items` and
#: `schemas` hash. A record states it as `strong_rule`; a value this build does not know is not read.
STRONG_RULE = 1

_HEX = frozenset("0123456789abcdef")


#: What a text holding a lone surrogate gets in place of a full-length digest: never a digest, so it
#: equals no approved one and a record carrying it has no full-length map (third review, round 2,
#: 13 Dec 2026: the text is unverified; hashed as U+FFFD it would equal the U+FFFD text).
LONE_SURROGATE_MARK = "unverified:lone-surrogate"


def digest(text: str | None) -> str:
    """The full-length twin of `drift._hash`: same input, nothing cut. A text with a lone
    surrogate is unverified (`LONE_SURROGATE_MARK`)."""
    from .decision import lone_surrogate, utf8
    if lone_surrogate(text):
        return LONE_SURROGATE_MARK
    return hashlib.sha256(utf8(text or "")).hexdigest()


def item_digest(key: str, text: str | None) -> str:
    """`digest` of an item's description, unverified when its typed key (its name) holds a lone
    surrogate as well."""
    from .decision import lone_surrogate
    return LONE_SURROGATE_MARK if lone_surrogate(key) else digest(text)


def names_digest(keys: Iterable[str]) -> str:
    """sha256 of the sorted typed keys (`tool.x`, `prompt.y`, ...), one per line."""
    from .decision import utf8
    return hashlib.sha256(utf8("\n".join(sorted(str(k) for k in keys)))).hexdigest()


def _is_digest(v: Any) -> bool:
    return isinstance(v, str) and len(v) == 64 and set(v) <= _HEX


def _digest_map(m: Any) -> bool:
    return isinstance(m, dict) and all(isinstance(k, str) and _is_digest(v) for k, v in m.items())


def sighting_digests(rec: Any) -> dict[str, str] | None:
    """A sighting's own full-length description digests, or None when it has none this build can
    read: written by an older build, by another rule, or not covering exactly the items it lists."""
    if not isinstance(rec, dict) or rec.get("strong_rule") != STRONG_RULE:
        return None
    m = rec.get("items2")
    if not _digest_map(m):
        return None
    items = rec.get("items")
    if isinstance(items, dict) and set(items) != set(m):
        return None
    return m


def _sighting_schemas(rec: Any) -> dict[str, str]:
    m = rec.get("schemas2") if isinstance(rec, dict) else None
    return m if _digest_map(m) and rec.get("strong_rule") == STRONG_RULE else {}


def strong_of(rec: Any) -> dict[str, Any] | None:
    """The `strong` block an approval of this sighting carries: `{pin, names_digest, items2,
    schemas2}`. None when the sighting cannot give one (no pin, no item map, no full-length values
    for exactly its items): the approval is then a weak one, and says so."""
    m = sighting_digests(rec)
    if m is None:
        return None
    pin, items = rec.get("pin"), rec.get("items")
    if not (isinstance(pin, str) and pin and isinstance(items, dict)):
        return None
    return {"pin": pin, "names_digest": names_digest(items), "items2": dict(m),
            "schemas2": dict(_sighting_schemas(rec))}


def _pin_bound(strong: dict[str, Any], base: dict[str, Any]) -> bool:
    """N7: the evidence was taken from the surface this baseline's pin names."""
    pin = base.get("pin")
    return isinstance(pin, str) and bool(pin) and strong.get("pin") == pin


def _names_bound(strong: dict[str, Any], base: dict[str, Any]) -> bool:
    """N7: the evidence covers exactly the items this baseline lists."""
    items = base.get("items")
    return (isinstance(items, dict) and set(strong["items2"]) == set(items)
            and strong.get("names_digest") == names_digest(items))


def valid_strong(base: Any) -> dict[str, Any] | None:
    """The baseline's `strong` block when it is VALID, else None (treated as absent)."""
    strong = base.get("strong") if isinstance(base, dict) else None
    if not isinstance(strong, dict) or not _digest_map(strong.get("items2")):
        return None
    if not _digest_map(strong.get("schemas2") or {}):
        return None
    if not (_pin_bound(strong, base) and _names_bound(strong, base)):
        return None
    return strong


def repeat_of(plain: str) -> str | None:
    """THE ONE PARSE of a repeat suffix. `x#3` -> `x` when the suffix is one the key builder
    (`drift.typed_keys`) writes: `#`, then an ASCII number of 2 or more with no leading zero.
    None for anything else. `str.isdigit` alone also accepts `²`, which `int` rejects (review
    finding 3). Whether the key really IS a repeat is not decidable from the key: see `names_of`."""
    base, sep, n = plain.rpartition("#")
    if sep and base and n.isascii() and n.isdigit() and n[0] != "0" and int(n) >= 2:
        return base
    return None


def names_of(plain: str, present: Any) -> list[str]:
    """Every tool name the key `plain` may stand for, given the keys beside it: itself, and, while
    the key reads as a repeat of a key that is there, that one too. A key `x#2` beside `x` is
    either the second `x` or a tool named `x#2`; the keys cannot say which, so it answers for
    BOTH names. Over-inclusive on purpose: a change to any definition then changes the value
    under the name a call for it arrives with, whichever it was."""
    names, cur = [plain], plain
    while True:
        base = repeat_of(cur)
        if base is None or base not in present:
            return names
        names.append(base)
        cur = base


def tool_digests(items2: Any) -> dict[str, str]:
    """`{tool name: digest}` from a typed full-length map, the shape the guard's row carries
    (`tools2`, `seen2`). A name that one key alone answers for keeps that key's digest; a name
    that several keys may stand for (`names_of`) gets one value over all of them, so a change
    to any definition that could be reached under that name shows."""
    if not isinstance(items2, dict):
        return {}
    plain = {key[len("tool."):]: value for key, value in items2.items()
             if isinstance(key, str) and key.startswith("tool.") and isinstance(value, str)}
    parts: dict[str, list[tuple[str, str]]] = {}
    for key, value in plain.items():
        for name in names_of(key, plain):
            parts.setdefault(name, []).append((key, value))
    out: dict[str, str] = {}
    for name, seen in parts.items():
        if seen == [(name, seen[0][1])]:
            out[name] = seen[0][1]
        else:
            body = "\n".join(f"{k}\x1f{v}" for k, v in sorted(seen))
            from .decision import utf8
            out[name] = hashlib.sha256(utf8(body)).hexdigest()
    return out


@dataclass
class Judgement:
    """What the baseline and one sighting prove about each other."""
    state: str
    #: `{typed key: ok | changed | added | removed | unverified}`.
    keys: dict[str, str] = field(default_factory=dict)
    #: Keys whose full-length SCHEMA digests differ (S0 only). Reported, never a hold by itself
    #: (FOUNDER 2026-08-15, N1).
    schema_changed: list[str] = field(default_factory=list)
    #: True when no item rests on evidence this judge could not check: S0, or the pin test passed.
    verified: bool = False

    @property
    def differs(self) -> bool:
        """Something here is not proven equal to what was approved: a person has it to review."""
        return any(v != OK for v in self.keys.values())

    def distrusted(self) -> "Judgement":
        """This judgement with nothing taken on trust: every `ok` becomes `unverified`. For a
        baseline whose full-length evidence carries a signature that does not verify."""
        return Judgement(S3, {k: (UNVERIFIED if v == OK else v) for k, v in self.keys.items()},
                         list(self.schema_changed), verified=False)

    def named(self, *results: str) -> list[str]:
        return sorted(k for k, v in self.keys.items() if v in results)

    def of_tool(self, name: str) -> str | None:
        """The result for one tool by its plain name. A repeated name takes its worst result."""
        worst = None
        plain = {k[len("tool."):] for k in self.keys if k.startswith("tool.")}
        for key, value in self.keys.items():
            if not key.startswith("tool."):
                continue
            if name in names_of(key[len("tool."):], plain) and (worst is None or value != OK):
                worst = value
        return worst


def _of_kinds(m: dict[str, str], kinds: Any) -> dict[str, str]:
    if kinds is None:
        return dict(m)
    return {k: v for k, v in m.items() if "." in k and k.split(".", 1)[0] in kinds}


def _pins_equal(base: dict[str, Any], last: dict[str, Any], pin_comparable: bool) -> bool:
    """PLAIN equality of two pins minted by one known rule. Never `drift.pin_moved`: that forgives
    a behaviour hint written down at its default on short-hash evidence, which is the evidence in
    question."""
    a, b = base.get("pin"), last.get("pin")
    return bool(pin_comparable and isinstance(a, str) and a and isinstance(b, str) and a == b)


def _same_keys(a: Iterable[str], b: Iterable[str]) -> bool:
    """The pin is not injective (its separators are unescaped): two different tool lists can share
    one. An equal pin proves nothing unless the two lists name the same items."""
    return set(a) == set(b)


def _v1_equal(b1: dict[str, str] | None, l1: dict[str, str] | None) -> bool:
    """Every short hash agrees, under one rule. No rule in common is not agreement."""
    return b1 is not None and l1 is not None and b1 == l1


def _names(rec: dict[str, Any], kinds: Any) -> dict[str, str]:
    items = rec.get("items")
    if not isinstance(items, dict):
        tools = rec.get("tools")
        items = {f"tool.{n}": "" for n in tools} if isinstance(tools, dict) else {}
    return _of_kinds({str(k): "" for k in items}, kinds)


def hint_digests(annotations: Any) -> dict[str, str]:
    """`{typed tool key: full digest of its canonical annotations}`: the behaviour hints a pin
    covers, in the shape `tool_digests` maps to tool names. Empty when there is no map."""
    if not isinstance(annotations, dict):
        return {}
    return {k: digest(json.dumps(v or {}, sort_keys=True, separators=(",", ":"), default=str))
            for k, v in annotations.items()
            if isinstance(k, str) and k.startswith("tool.") and isinstance(v or {}, dict)}


def _tool_annotations(rec: dict[str, Any]) -> dict[str, Any] | None:
    m = rec.get("annotations")
    if not isinstance(m, dict):
        return None
    return {k: v for k, v in m.items() if isinstance(k, str) and k.startswith("tool.")}


def _short_schemas_changed(base: dict[str, Any], last: dict[str, Any]) -> list[str]:
    """Tool keys whose twelve-character INPUT SCHEMA hashes differ, where both records have one."""
    a, b = base.get("schemas"), last.get("schemas")
    if not (isinstance(a, dict) and isinstance(b, dict)):
        return []
    return sorted(k for k in set(a) & set(b) if str(k).startswith("tool.") and a[k] != b[k])


def explained(keys: dict[str, str], schema_changed: Any, base: dict[str, Any],
              last: dict[str, Any]) -> bool:
    """Whether something ITEMISED for a tool accounts for a pin that moved: a description, an
    added or removed tool, an input schema, or a behaviour hint (the four things the pin covers).
    Prompts and resources are not in the pin and explain nothing about it."""
    if any(v != OK and v != UNVERIFIED for k, v in keys.items() if k.startswith("tool.")):
        return True
    if any(str(k).startswith("tool.") for k in schema_changed or ()):
        return True
    a, b = _tool_annotations(base), _tool_annotations(last)
    return a is not None and b is not None and a != b


def judge(base: dict[str, Any], last: dict[str, Any], *,
          v1: tuple[dict[str, str], dict[str, str]] | None = None,
          kinds: Any = None, pin_comparable: bool = True, trusted: bool = True) -> Judgement:
    """Judge `last` against `base` (spec section 4).

    `v1`: the two records' typed short-hash maps as ONE rule minted them, already cut to the kinds
    both can speak for; None when no one rule covers both (the short hashes then itemise nothing).
    `kinds`: the item kinds the two records may be compared on; None for all.
    `pin_comparable`: both pins were minted by this build's pin rule.
    `trusted`: False when nothing vouches for the baseline's `strong` (a locked machine without a
    valid signature over it): it is then not read at all.
    """
    strong = valid_strong(base) if trusted else None
    l2 = sighting_digests(last)

    if strong is not None and l2 is not None:
        b2, c2 = _of_kinds(strong["items2"], kinds), _of_kinds(l2, kinds)
        keys = {k: (OK if b2[k] == c2[k] else CHANGED) for k in set(b2) & set(c2)}
        keys.update({k: ADDED for k in set(c2) - set(b2)})
        keys.update({k: REMOVED for k in set(b2) - set(c2)})
        bs, cs = strong.get("schemas2") or {}, _sighting_schemas(last)
        schema_changed = sorted(k for k in set(b2) & set(c2)
                                if k in bs and k in cs and bs[k] != cs[k])
        # DEFENCE IN DEPTH (review 12 Dec 2026). The digests are read through keys, and a key
        # rule can be wrong; the pin is over the tools themselves. A pin that is not the approved
        # one, with nothing itemised for any tool that explains it, means a tool changed and this
        # judge cannot say which: every tool is unverified, never ok.
        if not _pins_equal(base, last, pin_comparable) and not explained(keys, schema_changed,
                                                                         base, last):
            keys = {k: (UNVERIFIED if v == OK and k.startswith("tool.") else v)
                    for k, v in keys.items()}
            return Judgement(S0, keys, schema_changed, verified=False)
        return Judgement(S0, keys, schema_changed, verified=True)

    # A pin over a list with its own separator in the text is no evidence (finding 7 of the
    # review of 12 Dec 2026; `drift.PIN_AMBIGUOUS_KEY`): no S1, no S0x, no pin-only on it.
    # `pin_same` is the plain fact (did the pin move), `pins` is whether that is evidence.
    pin_same = _pins_equal(base, last, pin_comparable)
    pins = (pin_same and base.get(PIN_AMBIGUOUS_KEY) is not True
            and last.get(PIN_AMBIGUOUS_KEY) is not True)
    if v1 is not None:
        b1, l1 = v1
        keys = {k: (UNVERIFIED if b1[k] == l1[k] else CHANGED) for k in set(b1) & set(l1)}
        keys.update({k: ADDED for k in set(l1) - set(b1)})
        keys.update({k: REMOVED for k in set(b1) - set(l1)})
        same = _same_keys(b1, l1)
    else:
        b1 = l1 = None
        bn, ln = _names(base, kinds), _names(last, kinds)
        keys = {k: UNVERIFIED for k in set(bn) & set(ln)}
        keys.update({k: ADDED for k in set(ln) - set(bn)})
        keys.update({k: REMOVED for k in set(bn) - set(ln)})
        same = _same_keys(bn, ln)

    if strong is not None:
        # S0x. The baseline's own evidence is full length; the sighting is what cannot say. The
        # spec's row: an item the short hashes call equal is ok when the pins and the key sets are
        # equal, else unverified. With no short hash in common (a reduced monitor sighting) nothing
        # is "v1-equal" and the pin would decide alone: unverified (second review, B3).
        verified = pins and same and v1 is not None
        state = S0X
    else:
        # S1 needs all three: the pin, the key set, and every short hash under one rule.
        verified = pins and same and _v1_equal(b1, l1)
        state = S1 if verified else (S3 if pin_comparable and isinstance(base.get("pin"), str)
                                     and base.get("pin") and isinstance(last.get("pin"), str)
                                     and last.get("pin") else S4)
    if not verified and _same_sighting(base, last):
        verified, state = True, SAME_SIGHTING
    # NO SHORT-CHECK PASS (DECIDED in the second review of 12 Dec 2026, reversing a leniency):
    # an approval whose pin is from an older rule, or missing, is S4 and is held as S3. Nothing
    # here can tell an unchanged server from a prepared rewrite beyond twelve characters, so
    # every tool those call equal stays unverified until one `mcpgawk approve`.
    if verified:
        keys = {k: (OK if v == UNVERIFIED else v) for k, v in keys.items()}
    return Judgement(state, keys, [], verified=bool(verified))
