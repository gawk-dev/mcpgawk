"""The approver's own machine: their key, and signing the organisation's list (W5a; D2; #1;
docs/w5a-plane-contract-2026-11-24.md).

* The key is created and kept HERE, encrypted with the approver's passphrase (approval_lock's format and
  its unlock), in its own folder beside the store, so it never collides with this machine's personal
  approval-lock key. The private half never leaves this machine; the plane gets only signatures.
* What gets signed is the approver's OWN measurement: each entry's per-tool fingerprints come from this
  machine's scan of the server, and only when that scan's surface equals the version the laptops ask
  for. A laptop's report never supplies a fingerprint that is signed.

Not loaded by the agent hook.
"""
from __future__ import annotations

import base64
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from . import approval_lock as al

APPROVER_DIR = "org-approver"
ID_FILE = "approver.json"
VALID_DAYS = 30


class ApproverError(Exception):
    pass


def approver_dir(store_path: str) -> Path:
    return Path(store_path).parent / APPROVER_DIR


def _key_store(store_path: str) -> str:
    """A path INSIDE this folder: approval_lock.key_path/unlock take its parent, so the approver key
    file lands here and never beside the store, where this machine's own approval-lock key lives."""
    return str(approver_dir(store_path) / ID_FILE)


def identity(store_path: str) -> dict[str, Any] | None:
    try:
        doc = json.loads((approver_dir(store_path) / ID_FILE).read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) and isinstance(doc.get("id"), str) else None
    except (OSError, ValueError):
        return None


def create(store_path: str, key_id: str, passphrase: str, *, now: datetime) -> dict[str, Any]:
    """A new approver key. Returns the anchor's `keys[]` entry (public parts only)."""
    from . import org_trust
    if identity(store_path) is not None or al.key_path(_key_store(store_path)).exists():
        raise ApproverError(f"an approver key already exists in {approver_dir(store_path)}")
    if not org_trust._KEY_ID.match(key_id or ""):
        raise ApproverError("the key id may use letters, digits, '.', '_' and '-' (1 to 64)")
    doc, pub = al.create_key(passphrase)              # raises ValueError on a short passphrase
    al.write_key(doc, al.key_path(_key_store(store_path)))
    entry = {"id": key_id, "public_key": base64.b64encode(pub).decode("ascii"),
             "not_before": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "not_after": None}
    path = approver_dir(store_path) / ID_FILE
    path.write_text(json.dumps(entry), encoding="utf-8")
    path.chmod(0o600)
    return entry


def unlock(store_path: str, passphrase: str) -> tuple[al.Signer, str]:
    me = identity(store_path)
    if me is None:
        raise ApproverError("there is no approver key on this machine. `mcpgawk org key create` "
                            "makes one.")
    try:
        return al.unlock(passphrase, _key_store(store_path), require_anchor=False), me["id"]
    except (al.WrongPassphrase, al.NotTheAnchoredKey) as exc:
        raise ApproverError(f"{exc}") from None


def own_sighting(store: dict[str, Any], server_id: str) -> tuple[str, dict[str, Any]] | None:
    """This machine's latest scan of the server with this organisation id, as (key, sighting)."""
    from . import history, org_report
    for key in sorted((store.get("servers") or {})):
        if org_report.server_id(key) == server_id:
            latest = history.last(store, key)
            if isinstance(latest, dict):
                return key, latest
    return None


def _trusted(store_path: str, organisation: str, anchor_doc: dict[str, Any] | None, plane: str):
    """The keys this approver trusts, as an anchor: their own key, plus the organisation document's
    keys when one is given. Validated by the laptop's own parser."""
    from . import org_trust
    me = identity(store_path) or {}
    keys = [dict(me)] if me else []
    if anchor_doc is not None:
        parsed = org_trust._parse(anchor_doc)
        if parsed["organisation"] != organisation:
            raise ApproverError("the --anchor document is for another organisation")
        keys += [k for k in anchor_doc.get("keys", []) if k.get("id") != me.get("id")]
    doc = {"v": 1, "organisation": organisation, "plane": plane, "keys": keys}
    try:
        return org_trust.OrgAnchor("trusted", **org_trust._parse(doc))
    except org_trust._Bad as exc:
        raise ApproverError(f"cannot check the plane's list: {exc}") from None


def sign(plane: str, store_path: str, signer: al.Signer, key_id: str, *,
         ask: Callable[[str], str], say: Callable[[str], None],
         now: datetime | None = None, renew: bool = False,
         anchor_doc: dict[str, Any] | None = None) -> dict[str, Any]:
    """Fetch the requests, ask per request, sign the new list with this machine's own measurements,
    upload it. Returns {"version": n, "signed": [server_id...], "skipped": [...]}."""
    from . import history, org_guard, org_plane, org_sign
    now = now or datetime.now(timezone.utc)
    got = org_plane.call(plane, "GET", "/api/org/requests", signer=signer, key_id=key_id)
    organisation = got.get("organisation")
    if not isinstance(organisation, str) or not organisation:
        raise ApproverError("the plane did not say which organisation it serves")
    current = got.get("catalogue")
    cur = None
    past_grace = False
    if current is not None:
        # NEVER TRUST THE PLANE FOR CONTENT, here too: the entries carried forward are signed again
        # by THIS key, so the list they come from must verify against keys this machine trusts
        # (its own, plus any listed in the organisation document given with --anchor).
        trusted = _trusted(store_path, organisation, anchor_doc, plane)
        verdict = org_sign.accept_catalogue(current, trusted, seen=None, now=now, stored=True)
        if not verdict.ok and verdict.code == "expired" and renew:
            # Decision 6 (FOUNDER "yes", 8 Dec 2026): the list re-signed UNCHANGED is allowed past
            # its 14 days' grace. Signature and key (valid when signed and now) still checked.
            again = org_sign.accept_catalogue(current, trusted, seen=None, now=now, stored=True,
                                              ignore_expiry=True)
            if again.ok:
                verdict, past_grace = again, True
        if not verdict.ok:
            hint = (" Past the grace only the same list can be signed again: run `mcpgawk org sign "
                    "--renew`, then approve changes." if verdict.code == "expired" else
                    " If another approver signed it, pass the organisation's anchor document with "
                    "--anchor.")
            raise ApproverError(f"the plane's current list does not verify ({verdict.code}: "
                                f"{verdict.why}). Nothing was signed.{hint}")
        cur = verdict.catalogue
    entries = [dict(e) for e in (cur or {}).get("entries", [])]
    store, _err = history.load_checked(store_path)
    signed, skipped = [], []
    if past_grace:
        # Only the identical list: nothing is asked or approved in this run, so no entry is added,
        # changed or removed. Changes are approved in a later run, once this list is current.
        say("\n  The approved list is past its grace, so it is signed again unchanged. Approve "
            "changes after this, with `mcpgawk org sign`.")
        skipped = [str(r.get("server_id") or "") for r in got.get("requests") or []]
    for r in ([] if past_grace else got.get("requests") or []):
        sid, want = str(r.get("server_id") or ""), str(r.get("current_surface") or "")
        name = str(r.get("name") or sid)
        kinds = r.get("kinds") if isinstance(r.get("kinds"), dict) else {}
        said = ", ".join(f"{v} {k}" for k, v in kinds.items() if v) or "no tool changes counted"
        say(f"\n  {name}: {said}; changed on {r.get('machines', 0)} machine(s); version {want or '?'}")
        mine = own_sighting(store, sid)
        if mine is None:
            say(f"    not signed: this machine has never scanned {name}. Scan it here first.")
            skipped.append(sid)
            continue
        key, sighting = mine
        if str(sighting.get("pin") or "") != want:
            say(f"    not signed: your scan sees a different version of {name} than the machines "
                f"ask for. Scan it again here, then sign.")
            skipped.append(sid)
            continue
        tools = org_guard.tool_fingerprints(sighting)
        if not tools:
            say(f"    not signed: your scan of {name} lacks what a signed entry needs. Scan it again.")
            skipped.append(sid)
            continue
        if ask(f"    Approve {name} for the organisation, as your scan sees it? [y/N] ").lower() \
                not in ("y", "yes"):
            skipped.append(sid)
            continue
        entries = [e for e in entries if not (e.get("group") == "*" and e.get("server_id") == sid)]
        entries.append({"group": "*", "server_id": sid, "surface": want, "tools": tools,
                        "props": org_guard.approved_props(sighting), "approved_by": key_id,
                        "approved_at": now.strftime("%Y-%m-%dT%H:%M:%SZ")})
        signed.append(sid)
    if not signed and not (renew and cur is not None):
        return {"version": cur.get("version") if cur else None, "signed": [], "skipped": skipped,
                "expires_at": cur.get("expires_at") if cur else None}
    # RENEW: a list expires (VALID_DAYS); with nothing new approved it is re-signed unchanged, as the
    # next version, so managed laptops never fall into holding every call when it lapses.
    cat = {"v": 1, "organisation": organisation, "version": int((cur or {}).get("version") or 0) + 1,
           "entries": entries}
    doc = org_sign.sign_catalogue(cat, signer, key_id, now=now, valid_days=VALID_DAYS)
    put = org_plane.call(plane, "PUT", "/api/org/catalogue", signer=signer, key_id=key_id, body=doc)
    return {"version": put.get("version"), "signed": signed, "skipped": skipped,
            "expires_at": doc["catalogue"]["expires_at"]}


def machines(plane: str, signer: al.Signer, key_id: str) -> list[dict[str, Any]]:
    from . import org_plane
    return list(org_plane.call(plane, "GET", "/api/org/machines", signer=signer,
                               key_id=key_id).get("machines") or [])
