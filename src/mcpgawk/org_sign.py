"""The signed catalogue of approved servers (enterprise plane, slice S2).

An approver signs, on their OWN machine with their own key, the whole catalogue: the organisation, a
version that only goes up, when it was issued and when it expires, the approver's key id, and one
entry per approved server (group, server id, tool surface hash, who approved it and when). The plane
stores and hands out the signed document and holds no key (decision 2, non-negotiable 1).

A machine accepts a catalogue only when (`accept_catalogue`):
  * its organisation anchor is trusted (org_trust), and the catalogue names that organisation;
  * the key id is one of the anchor's keys, valid when the catalogue was issued AND now (retiring a
    key stops what it signed at once);
  * the signature over the canonical catalogue checks;
  * it was not issued in the future and has not expired;
  * its version is higher than the last one accepted (the same version only if byte-identical).

Revoking is a higher version without the entry. The plane can still withhold a newer catalogue;
the expiry (at most MAX_VALID_DAYS) bounds how long it can do that. Everything about the shape is
checked on signing AND on accepting, and anything unexpected is refused, never guessed.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any



def _sibling(name: str):
    """A sibling module of this package. The package's copy when it is loaded (in-process callers and
    tests share it, so patches apply), else the guard hook's copy, else loaded by file path the way
    guard_hook._load_sibling does: the hook runs this file with no parent package, where
    `from . import x` raises (tests/test_the_organisation_modules_load_the_way_the_hook_loads_them)."""
    import importlib
    import importlib.util
    import sys
    mod = sys.modules.get(f"mcpgawk.{name}") or sys.modules.get(f"_mcpgawk_{name}")
    if mod is not None:
        return mod
    if __package__:
        return importlib.import_module(f"{__package__}.{name}")
    path = Path(__file__).resolve().with_name(f"{name}.py")
    spec = importlib.util.spec_from_file_location(f"_mcpgawk_{name}", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


approval_lock = _sibling("approval_lock")

CATALOGUE_VERSION = 1
#: Every field of the catalogue and of an entry is inside the signature.
CATALOGUE_FIELDS = ("v", "organisation", "version", "issued_at", "expires_at", "key_id", "entries")
#: `tools` is {tool name: org_guard.tool_fingerprints} and `props` {tool name: [parameter names]}: what
#: a laptop compares per tool, so it can hold only the tools that changed (S3).
ENTRY_FIELDS = ("group", "server_id", "surface", "tools", "props", "approved_by", "approved_at")
MAX_VALID_DAYS = 90
MAX_ENTRIES = 5000
#: A machine whose clock is slightly behind the approver's must not refuse a fresh catalogue.
CLOCK_SKEW = timedelta(minutes=5)
#: FOUNDER 2026-11-21 "14 days' grace, then hold": a list this laptop ALREADY accepted keeps working this
#: long after it expires (approved tools keep working; changed and new tools are held as always); then
#: everything is held. A list that ARRIVES expired is refused, or an old one could be replayed.
GRACE = timedelta(days=14)
#: Warnings start this long before expiry. They only inform; they never hold anything.
WARN_BEFORE = timedelta(days=14)

_SERVER = re.compile(r"^[a-f0-9]{20}$")
_GROUP = re.compile(r"^(\*|[a-z0-9][a-z0-9._-]{0,63}(/[a-z0-9][a-z0-9._-]{0,63}){0,15})$")
_KEY_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_FINGERPRINT = re.compile(r"^[a-f0-9]{32}$")


def _stamp(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _when(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        t = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo is not None else None


def _check_entries(entries: Any) -> None:
    if not isinstance(entries, list) or len(entries) > MAX_ENTRIES:
        raise ValueError(f"entries must be a list of at most {MAX_ENTRIES}")
    seen: set[tuple[str, str]] = set()
    for e in entries:
        if not isinstance(e, dict) or set(e) != set(ENTRY_FIELDS):
            raise ValueError(f"an entry must have exactly these fields: {', '.join(ENTRY_FIELDS)}")
        if not isinstance(e["group"], str) or not _GROUP.match(e["group"]):
            raise ValueError(f"group {e.get('group')!r} is not a group path")
        if not isinstance(e["server_id"], str) or not _SERVER.match(e["server_id"]):
            raise ValueError("server_id is not a server id")
        if not isinstance(e["surface"], str) or not e["surface"] or len(e["surface"]) > 200:
            raise ValueError("surface must be a non-empty tool surface hash")
        tools, props = e["tools"], e["props"]
        if not isinstance(tools, dict) or not all(
                isinstance(k, str) and k and isinstance(v, str) and _FINGERPRINT.match(v)
                for k, v in tools.items()):
            raise ValueError("tools must map each tool name to its fingerprint")
        if not isinstance(props, dict) or not all(
                isinstance(k, str) and k in tools and isinstance(v, list)
                and all(isinstance(x, str) for x in v) for k, v in props.items()):
            raise ValueError("props must map approved tool names to lists of parameter names")
        if not isinstance(e["approved_by"], str) or not _KEY_ID.match(e["approved_by"]):
            raise ValueError("approved_by must be a key id")
        if _when(e["approved_at"]) is None:
            raise ValueError("approved_at must be a full date and time with a zone")
        k = (e["group"], e["server_id"])
        if k in seen:
            raise ValueError(f"server {e['server_id']} is approved twice for group {e['group']}")
        seen.add(k)


def _check(cat: Any, *, signed: bool) -> None:
    want = set(CATALOGUE_FIELDS) if signed else {"v", "organisation", "version", "entries"}
    extra = set(cat) - set(CATALOGUE_FIELDS) if isinstance(cat, dict) else set()
    if not isinstance(cat, dict) or not want <= set(cat) or extra:
        raise ValueError("the catalogue has missing or unexpected fields")
    if cat["v"] != CATALOGUE_VERSION:
        raise ValueError("the catalogue was written for an unknown version of mcpgawk")
    if not isinstance(cat["organisation"], str) or not cat["organisation"]:
        raise ValueError("the catalogue names no organisation")
    if not isinstance(cat["version"], int) or isinstance(cat["version"], bool) or cat["version"] < 1:
        raise ValueError("version must be a whole number from 1")
    if signed:
        if _when(cat["issued_at"]) is None or _when(cat["expires_at"]) is None:
            raise ValueError("issued_at and expires_at must be full dates and times with a zone")
        if not isinstance(cat["key_id"], str) or not _KEY_ID.match(cat["key_id"]):
            raise ValueError("key_id is malformed")
    _check_entries(cat["entries"])


def sign_catalogue(cat: dict[str, Any], signer: "approval_lock.Signer", key_id: str, *,
                   now: datetime, valid_days: int) -> dict[str, Any]:
    """The signed document `{"catalogue": ..., "sig": ...}`. Run on the approver's own machine."""
    if now.tzinfo is None:
        raise ValueError("the signing time needs a zone")
    if not 1 <= valid_days <= MAX_VALID_DAYS:
        raise ValueError(f"a catalogue is valid for 1 to {MAX_VALID_DAYS} days")
    body = {k: v for k, v in cat.items() if k in ("v", "organisation", "version", "entries")}
    _check(body, signed=False)
    if set(cat) - {"v", "organisation", "version", "entries", "issued_at", "expires_at", "key_id"}:
        raise ValueError("the catalogue has unexpected fields")
    if not _KEY_ID.match(key_id or ""):
        raise ValueError("key_id is malformed")
    full = {**body, "issued_at": _stamp(now), "expires_at": _stamp(now + timedelta(days=valid_days)),
            "key_id": key_id}
    _check(full, signed=True)
    return {"catalogue": full, "sig": signer.sign(full)}


@dataclass(frozen=True)
class Seen:
    """The last catalogue this machine accepted: its version and the digest of its signed bytes."""
    version: int
    digest: str


@dataclass(frozen=True)
class Verdict:
    ok: bool
    code: str = ""                 # "" = current, "grace" = expired but inside the grace
    why: str = ""
    catalogue: dict[str, Any] = field(default_factory=dict)
    seen: Seen | None = None
    days_left: int | None = None   # whole days until expiry (negative inside the grace)
    expires_at: str = ""
    grace_ends: str = ""


#: Phase 2 string S3 (wording approved 25 Dec 2026 (the founder's "yes", plan D31)): the reason kept when a list is below the anchor's floor.
BELOW_LIST_FLOOR_WHY = "version {n} is below version {floor}, the lowest your organisation allows on this laptop"


def _no(code: str, why: str) -> Verdict:
    return Verdict(False, code, why)


def accept_catalogue(signed: Any, anchor: Any, *, seen: Seen | None, now: datetime,
                     stored: bool = False, ignore_expiry: bool = False,
                     ignore_floor: bool = False) -> Verdict:
    """Whether this machine may use `signed`. Codes: no-anchor, malformed, wrong-organisation,
    unknown-key, bad-signature, not-yet-valid, expired, below-list-floor, older-version; and on
    success "" or "grace".

    `ignore_floor` (phase 2, item D part 1) is for the approver's own reads and the plane: the
    anchor's `min_list_version` is a LAPTOP setting. An approver must be able to read an old list
    to sign the next one, and the plane's copy of the anchor is never updated. Never use it to
    decide whether a laptop may USE a list.

    `stored` is True for the list this laptop already accepted (the guard re-checks it on every call):
    it alone may be used inside the grace after expiry. A list arriving now must be current.

    `ignore_expiry` is for ONE caller: the approver re-signing the plane's list unchanged
    (`mcpgawk org sign --renew`, decision 6, FOUNDER 8 Dec 2026), which is allowed past the grace.
    Every other check stands, the key valid when signed AND now included. Never use it to decide
    whether a machine may USE a list."""
    if getattr(anchor, "status", None) != "trusted":
        return _no("no-anchor", "this machine has no trusted organisation anchor")
    if now.tzinfo is None:
        return _no("malformed", "the time to check against has no zone")
    if not isinstance(signed, dict) or set(signed) != {"catalogue", "sig"}:
        return _no("malformed", "it is not a signed catalogue")
    cat = signed["catalogue"]
    try:
        _check(cat, signed=True)
    except ValueError as exc:
        return _no("malformed", str(exc))
    if cat["organisation"] != anchor.organisation:
        return _no("wrong-organisation", f"it is for {cat['organisation']!r}, not this organisation")
    issued, expires = _when(cat["issued_at"]), _when(cat["expires_at"])
    # The key must be valid when the catalogue was issued AND now. Retiring a key (not_after) stops
    # everything it signed at once, so a stolen key the security team retires stops working the same
    # day instead of for up to MAX_VALID_DAYS. Rotation is: sign with the new key, then retire the old.
    pub = anchor.key(cat["key_id"], at=issued)
    if pub is None or anchor.key(cat["key_id"], at=now) != pub:
        return _no("unknown-key", f"key {cat['key_id']!r} is not one of this organisation's approver "
                                  f"keys valid both when it was signed and now")
    if not approval_lock.verify(pub, cat, signed["sig"]):
        return _no("bad-signature", "the signature does not match the catalogue")
    if issued - CLOCK_SKEW > now:
        # Name the clock: a fresh, correct list is refused when THIS machine's clock is behind, and
        # "issued in the future" alone sends the admin to re-sign a list that was never wrong
        # (the Windows test laptop ran 29 minutes slow with a time service that never synced,
        # 2026-11-25).
        return _no("not-yet-valid",
                   f"it was issued at {cat['issued_at']}, which is after this machine's clock "
                   f"({_stamp(now)}). If the list is new, this machine's clock is probably behind: "
                   f"turn on automatic time and try again")
    grace_ends = expires + GRACE
    in_grace = False
    if expires <= now and not ignore_expiry:
        if not stored or now > grace_ends:
            return _no("expired", f"it expired at {cat['expires_at']}"
                                  + ("" if not stored else f" and the grace ended at {_stamp(grace_ends)}"))
        in_grace = True
    floor = getattr(anchor, "min_list_version", None)
    if floor is not None and not ignore_floor and cat["version"] < floor:
        return _no("below-list-floor", BELOW_LIST_FLOOR_WHY.format(n=cat["version"], floor=floor))
    digest = hashlib.sha256(approval_lock.canonical(signed)).hexdigest()
    if seen is not None and (cat["version"] < seen.version
                             or (cat["version"] == seen.version and digest != seen.digest)):
        return _no("older-version", f"version {cat['version']} is not newer than version "
                                    f"{seen.version} already accepted")
    days_left = int((expires - now).total_seconds() // 86400)
    return Verdict(True, code="grace" if in_grace else "", catalogue=cat,
                   seen=Seen(cat["version"], digest), days_left=days_left,
                   expires_at=cat["expires_at"], grace_ends=_stamp(grace_ends))


def expiry_notice(v: Verdict) -> str:
    """What a laptop and the admin page say about the list's expiry; "" when there is nothing to say
    (more than WARN_BEFORE away). Words only: nothing here holds a call."""
    if not v.ok or v.days_left is None:
        return ""
    if v.code == "grace":
        return (f"Your organisation's approved list expired on {v.expires_at[:10]}. Approved tools keep "
                f"working until {v.grace_ends[:10]}; after that every MCP call is blocked until an approver "
                f"signs a new list.")
    if v.days_left * 86400 <= WARN_BEFORE.total_seconds():
        return (f"Your organisation's approved list expires in {v.days_left} days ({v.expires_at[:10]}). "
                f"An approver renews it with one command.")
    return ""


def approved_surface(cat: dict[str, Any], group: str, server_id: str) -> str | None:
    """The tool surface approved for `server_id` in `group`: the entry for that group or its nearest
    parent ("*" is the whole organisation). A name that merely starts with a group's name is not
    inside it."""
    best: tuple[int, str] | None = None
    for e in cat.get("entries") or []:
        if e.get("server_id") != server_id:
            continue
        g = e.get("group")
        if g == "*":
            depth = 0
        elif group == g or group.startswith(g + "/"):
            depth = g.count("/") + 1
        else:
            continue
        if best is None or depth > best[0]:
            best = (depth, e["surface"])
    return best[1] if best else None


# --- the strong list: catalogue v2, a second signed document beside the v1 list ----------------- #
#
# Spec 2026-12-12 section 11. The v1 list cannot grow a key (the checks above are exact, and an
# older laptop or plane would refuse it), so full-length digests travel in their own signed
# document, bound to the one v1 list it names by that list's digest. It says nothing the v1 list
# does not: every entry must agree with a v1 entry's surface, tool names and fingerprints.

STRONG_VERSION = 2
STRONG_FIELDS = ("v", "organisation", "version", "list", "key_id", "issued_at", "entries")
STRONG_ENTRY_FIELDS = ("group", "server_id", "surface", "bases", "items2", "schemas2", "annotations")
#: `org_guard._BASES` and `org_guard.FINGERPRINT_VERSION` (this module imports nothing from it; a
#: test holds the two together).
_FP_BASES = ("schema_version", "items_basis", "params_basis", "pin_basis")
_FP_VERSION = 1
_DIGEST = re.compile(r"^[a-f0-9]{64}$")


def list_digest(signed: Any) -> str:
    """The digest that names one signed v1 document (`Seen.digest`)."""
    return hashlib.sha256(approval_lock.canonical(signed)).hexdigest()


def strong_entry(sighting: Any, group: str, server_id: str) -> dict[str, Any] | None:
    """The strong-list entry for a server from the APPROVER'S OWN scan, or None when that scan
    has no full-length digests for exactly its tools (an older scanner)."""
    if not isinstance(sighting, dict) or sighting.get("strong_rule") != 1:
        return None
    maps = [sighting.get(k) for k in ("items", "items2", "schemas2", "annotations")]
    if not all(isinstance(m, dict) for m in maps):
        return None
    items, items2, schemas2, annotations = maps
    bases = {b: sighting.get(b) for b in _FP_BASES}
    names = [k for k in items if isinstance(k, str) and k.startswith("tool.")]
    if (any(v is None for v in bases.values()) or not isinstance(sighting.get("pin"), str)
            or any(k not in items2 or k not in schemas2 or k not in annotations for k in names)):
        return None
    cut = len("tool.")
    return {"group": group, "server_id": server_id, "surface": sighting["pin"], "bases": bases,
            "items2": {k[cut:]: items2[k] for k in names},
            "schemas2": {k[cut:]: schemas2[k] for k in names},
            "annotations": {k[cut:]: annotations[k] for k in names}}


def _fingerprint2(entry: dict[str, Any], name: str) -> str:
    """The v1 fingerprint of one tool, recomputed from a strong entry (`org_guard.tool_fingerprints`)."""
    body = {"v": _FP_VERSION, "bases": entry["bases"], "item": entry["items2"][name][:12],
            "schema": entry["schemas2"][name][:12], "annotations": entry["annotations"][name]}
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:32]


def _check_strong_shape(body: Any) -> None:
    if not isinstance(body, dict) or set(body) != set(STRONG_FIELDS):
        raise ValueError("the full-length record has missing or unexpected fields")
    if body["v"] != STRONG_VERSION:
        raise ValueError("the full-length record was written for an unknown version of mcpgawk")
    if not isinstance(body["organisation"], str) or not body["organisation"]:
        raise ValueError("the full-length record names no organisation")
    if not isinstance(body["version"], int) or isinstance(body["version"], bool) or body["version"] < 1:
        raise ValueError("version must be a whole number from 1")
    if not isinstance(body["list"], str) or not _DIGEST.match(body["list"]):
        raise ValueError("list must identify a signed approved list")
    if not isinstance(body["key_id"], str) or not _KEY_ID.match(body["key_id"]):
        raise ValueError("key_id is malformed")
    if _when(body["issued_at"]) is None:
        raise ValueError("issued_at must be a full date and time with a time zone")
    entries = body["entries"]
    if not isinstance(entries, list) or len(entries) > MAX_ENTRIES:
        raise ValueError(f"entries must be a list of at most {MAX_ENTRIES}")
    for e in entries:
        if not isinstance(e, dict) or set(e) != set(STRONG_ENTRY_FIELDS):
            raise ValueError("a server entry has missing or unexpected fields")
        if not (isinstance(e["group"], str) and _GROUP.match(e["group"])
                and isinstance(e["server_id"], str) and _SERVER.match(e["server_id"])
                and isinstance(e["surface"], str) and e["surface"]):
            raise ValueError("a server entry names no server")
        if not (isinstance(e["bases"], dict) and set(e["bases"]) == set(_FP_BASES)):
            raise ValueError("a server entry does not say which rules made its record")
        for field_name in ("items2", "schemas2"):
            m = e[field_name]
            if not isinstance(m, dict) or not all(
                    isinstance(k, str) and k and isinstance(v, str) and _DIGEST.match(v)
                    for k, v in m.items()):
                raise ValueError(f"{field_name} must map each tool name to a whole digest")
        if not (isinstance(e["annotations"], dict)
                and set(e["items2"]) == set(e["schemas2"]) == set(e["annotations"])):
            raise ValueError("a server entry must list the same tools in every field")


def _strong_agrees(body: dict[str, Any], cat: dict[str, Any],
                   only: Any = None) -> dict[tuple[str, str], dict[str, Any]]:
    """Every strong entry against the v1 entry it stands beside; `{(group, server_id): entry}`.
    `only`: server ids; entries for other servers are skipped, not vouched for and not returned
    (the hook asks about one server per call and pays for that one)."""
    v1 = {(e["group"], e["server_id"]): e for e in cat["entries"]}
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for e in body["entries"]:
        k = (e["group"], e["server_id"])
        if only is not None and e["server_id"] not in only:
            continue
        mine = v1.get(k)
        if mine is None or k in out:
            raise ValueError(f"server {e['server_id']} must appear exactly once in the approved list")
        if e["surface"] != mine["surface"] or set(e["items2"]) != set(mine["tools"]):
            raise ValueError(f"server {e['server_id']} is not the server version or the tools the "
                             f"approved list approves")
        if any(_fingerprint2(e, name) != fp for name, fp in mine["tools"].items()):
            raise ValueError(f"server {e['server_id']} has a record that does not match the approved tools")
        out[k] = e
    return out


def strong_agrees(entry: Any, v1_entry: Any) -> bool:
    """Whether one strong entry may stand beside one entry of the list (same server, surface,
    tool names and fingerprints)."""
    try:
        body = {"entries": [entry]}
        _check_strong_shape({"v": STRONG_VERSION, "organisation": "x", "version": 1, "list": "0" * 64,
                             "key_id": "x", "issued_at": "2026-01-01T00:00:00Z", **body})
        _strong_agrees(body, {"entries": [v1_entry]})
    except (ValueError, KeyError, TypeError):
        return False
    return True


def sign_strong(signed: dict[str, Any], entries: list[Any], signer: "approval_lock.Signer",
                key_id: str, *, now: datetime, check: bool = True) -> dict[str, Any]:
    """The signed strong list `{"strong": ..., "sig": ...}` for the signed v1 document `signed`.
    `entries`: `strong_entry` results (None entries are left out). Run on the approver's machine.
    `check=False` is for tests of the accepting side only."""
    if now.tzinfo is None:
        raise ValueError("the signing time needs a zone")
    cat = signed["catalogue"]
    body = {"v": STRONG_VERSION, "organisation": cat["organisation"], "version": cat["version"],
            "list": list_digest(signed), "key_id": key_id, "issued_at": _stamp(now),
            "entries": [e for e in entries if e is not None]}
    _check_strong_shape(body)
    if check:
        _strong_agrees(body, cat)
    return {"strong": body, "sig": signer.sign(body)}


@dataclass(frozen=True)
class StrongVerdict:
    ok: bool
    code: str = ""
    why: str = ""
    version: int | None = None
    entries: dict[tuple[str, str], dict[str, Any]] = field(default_factory=dict)


def accept_strong(strong: Any, signed: Any, anchor: Any, *, now: datetime,
                  only: Any = None) -> StrongVerdict:
    """Whether this machine may use the strong list `strong` beside `signed`, a v1 document the
    caller has ALREADY accepted (`accept_catalogue`). Its expiry is that list's. Codes: no-anchor,
    malformed, wrong-organisation, wrong-list, unknown-key, bad-signature, disagrees."""
    def no(code: str, why: str) -> StrongVerdict:
        return StrongVerdict(False, code, why)
    if getattr(anchor, "status", None) != "trusted":
        return no("no-anchor", "this machine has no trusted organisation anchor")
    if not isinstance(strong, dict) or set(strong) != {"strong", "sig"}:
        return no("malformed", "it is not a signed full-length record")
    body = strong["strong"]
    try:
        _check_strong_shape(body)
    except ValueError as exc:
        return no("malformed", str(exc))
    cat = signed.get("catalogue") if isinstance(signed, dict) else None
    if not isinstance(cat, dict):
        return no("wrong-list", "there is no approved list for this full-length record to belong to")
    if body["organisation"] != anchor.organisation or body["organisation"] != cat.get("organisation"):
        return no("wrong-organisation", "it is not for this organisation")
    if body["version"] != cat.get("version") or body["list"] != list_digest(signed):
        return no("wrong-list", "it was signed for another version of the approved list")
    issued = _when(body["issued_at"])
    pub = anchor.key(body["key_id"], at=issued)
    if pub is None or anchor.key(body["key_id"], at=now) != pub:
        return no("unknown-key", f"key {body['key_id']!r} is not one of this organisation's "
                                 f"approver keys, valid both when it was signed and now")
    if not approval_lock.verify(pub, body, strong["sig"]):
        return no("bad-signature", "the signature does not match this full-length record")
    try:
        entries = _strong_agrees(body, cat, only)
    except (ValueError, KeyError, TypeError) as exc:
        return no("disagrees", str(exc))
    return StrongVerdict(True, version=body["version"], entries=entries)
