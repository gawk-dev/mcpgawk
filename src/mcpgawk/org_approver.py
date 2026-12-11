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
    """This machine's latest scan of the server with this organisation id, as (key, sighting).
    A nameless server is matched by its URL or package id (org_report.org_ids); its old config-name
    id matches too, for one release, but only when no record here has the id as its own.
    MIGRATION: remove the old-id match in the release after next (FOUNDER 9 Dec 2026)."""
    from . import history, org_report
    for pick in (0, 1):
        for key in sorted((store.get("servers") or {})):
            if org_report.ids_in(store, key)[pick] == server_id:
                latest = history.last(store, key)
                if isinstance(latest, dict):
                    return key, latest
    return None


def _record_with(store: dict[str, Any], key: str, tools: Any) -> dict[str, Any] | None:
    """This machine's newest stored record of the server whose per-tool fingerprints are `tools`:
    its own approval first, then its scans, newest first. None when no record here measured it."""
    from . import org_guard
    entry = (store.get("servers") or {}).get(key) or {}
    for rec in [entry.get("approved"), *reversed(entry.get("history") or [])]:
        fp = org_guard.tool_fingerprints(rec)
        if fp and fp == tools:
            return rec
    return None


def _previous_scan(store: dict[str, Any], key: str, now_fp: dict[str, str]) -> dict[str, Any] | None:
    """The newest earlier scan here that measured something other than the latest one."""
    from . import org_guard
    for rec in reversed(((store.get("servers") or {}).get(key) or {}).get("history") or []):
        fp = org_guard.tool_fingerprints(rec)
        if fp and fp != now_fp:
            return rec
    return None


def _changes_here(store: dict[str, Any], key: str, name: str, sighting: dict[str, Any],
                  fp: dict[str, str], approved: dict[str, Any] | None) -> list[str]:
    """F14 (FOUNDER option A, 8 Dec 2026): when the approver's OWN scan has moved off what the
    signed list approved (or, with no entry, off their own previous scan), the differences in the
    words `mcpgawk approve` uses on a personal machine (drift.compare, drift.render), before the
    question. Empty when nothing changed."""
    from . import cli, drift
    if approved is not None:
        if approved.get("tools") == fp:
            return []
        before = _record_with(store, key, approved.get("tools"))
        if before is None:
            # APPROVED wording (FOUNDER 8 Dec 2026)
            return [f"    your scan of {name} differs from what the signed list approves, and this "
                    "machine has no record of the approved version to show the differences."]
        # APPROVED wording (FOUNDER 8 Dec 2026)
        head = f"    ⟳ DRIFT on {name} — changed since the organisation's signed list approved it:"
    else:
        before = _previous_scan(store, key, fp)
        if before is None:
            return []
        # APPROVED wording (FOUNDER 8 Dec 2026)
        head = (f"    ⟳ DRIFT on {name} — changed since your previous scan of it; the organisation "
                "has not approved it yet:")
    report = drift.compare(before, sighting)
    if report is None or not report.any:
        # The fingerprints differ but the scan's comparison found nothing to show: say so, never
        # go straight to the question as if nothing had changed. PROPOSED wording
        return [f"    your scan of {name} differs from what it is compared with, but the differences "
                "cannot be shown here."]
    if approved is not None:
        # The list entry IS an approval: render it as `approve` does (head=None keeps every line
        # drift.render gates on an approval: transport, login, protocol), with only the headline
        # replaced, since the personal baseline's origin does not describe the organisation's list.
        lines = drift.render(name, report).splitlines()
        lines[0] = head
    else:
        lines = drift.render(name, report, head=head).splitlines()
    return cli._safe_lines(lines, indent="", cap=cli.APPROVAL_PREVIEW_LINES)


def _reported_tools_line(r: dict[str, Any]) -> list[str]:
    """The tool names the machines report changed, when the organisation chose to send them. The
    plane relays them from laptops, so they are printed as `approve` prints a server's words."""
    from . import cli, drift
    tools = r.get("tools")
    if not isinstance(tools, list):
        return []
    names = [drift._one_line(t) for t in tools if isinstance(t, str) and t]
    if not names:
        return []
    more = len(names) - cli.APPROVAL_NAMES_SHOWN
    listed = ", ".join(names[:cli.APPROVAL_NAMES_SHOWN]) + (f", and {more} more" if more > 0 else "")
    # APPROVED wording (FOUNDER 8 Dec 2026)
    return [cli._cut(f"    tools the machines report changed: {listed}")]


#: C7 (spec slice e, 10 Dec 2026): how many findings the injection line names before "and N more".
INJECTION_SHOWN = 5
#: Answers a person gives a y/N question by habit: never the word to type (P3, P7).
_HABIT_WORDS = {"y", "yes", "n", "no"}


def _injection_findings(sighting: dict[str, Any]) -> list[tuple[str, str]] | None:
    """C7 CarriesInjection, from the approver's OWN sighting: the (item, kind) pairs whose kind is an
    instruction finding (signals.is_instruction_finding). None when the sighting has no `signals` map,
    or one this reader cannot read: unknown is not clean (P4)."""
    from . import signals
    sig = sighting.get("signals")
    if not isinstance(sig, dict):
        return None
    out: list[tuple[str, str]] = []
    for item in sorted(sig, key=str):
        kinds = sig[item]
        if not isinstance(kinds, list) or not all(isinstance(k, str) for k in kinds):
            return None
        out += [(str(item), k) for k in kinds if signals.is_instruction_finding(k)]
    return out


def _item_words(item: str) -> str:
    """`tool.read_file` -> `read_file`; `prompt.x` -> `prompt x`. The name is the server's, so it is
    printed as `approve` prints a server's words."""
    from . import drift
    kind, _, name = item.partition(".")
    if not name:
        return drift._one_line(item)
    return drift._one_line(name) if kind == "tool" else f"{kind} {drift._one_line(name)}"


def _own_name(store: dict[str, Any], key: str) -> tuple[str, bool]:
    """P6: the name the APPROVER calls this server, from this machine's store only (never the plane's
    request row): `history.display_name` with any login fingerprint and trailing aside removed, as
    the report does (org_report). The flag says whether it is one of the approver's own config names;
    a name the server asserted (no config alias here) is the server's choice, not the approver's."""
    import re
    from . import history, org_report
    name = org_report._name_without_login(history.display_name(store, key))
    name = re.sub(r" (\([^()]*\)|\[[^\[\]]*\])$", "", name)
    aliases = ((store.get("servers") or {}).get(key) or {}).get("aliases") or []
    return name, name in aliases


def _typeable(name: str) -> bool:
    """P7: two to 64 printable ASCII characters, no spaces at either end (P8 trims them), and not an
    answer typed to a y/N question by habit."""
    return (2 <= len(name) <= 64 and all(" " <= c <= "~" for c in name) and name == name.strip()
            and name.lower() not in _HABIT_WORDS)


def _typed_confirmation(store: dict[str, Any], key: str, sighting: dict[str, Any], pin: str,
                        found: list[tuple[str, str]] | None, *,
                        ask: Callable[[str], str], say: Callable[[str], None]) -> bool:
    """C7 P1-P8: a surface that carries an injection signature, or cannot say it does not, is approved
    only by typing a word: the approver's own name for the server, or `approve-<pin8>`. Anything else
    (`y`, the wrong case, nothing) skips it."""
    from . import cli, drift
    own, from_config = _own_name(store, key)
    shown = cli._cut(drift._one_line(own or key), 80)
    word = own if from_config and _typeable(own) else f"approve-{pin[:8]}"
    say_word = f"type the server name ({shown})" if word == own else f"type {word}"
    if found is None:
        # PROPOSED wording (spec slice e, P4)
        question = (f"    {shown}'s scan predates the injection checks, so mcpgawk cannot say it is "
                    f"free of them. Scan it again here, or {say_word} to approve it anyway: ")
    else:
        listed = [cli._cut(f"{_item_words(i)}: {drift._one_line(k)}", 80)
                  for i, k in found[:INJECTION_SHOWN]]
        more = len(found) - INJECTION_SHOWN
        listed_s = ", ".join(listed) + (f", and {more} more" if more > 0 else "")
        # PROPOSED wording (spec slice e, P1)
        say(f"    {shown} carries an INJECTION SIGNATURE: {listed_s}. Machines that run it will be "
            f"allowed to use it.")
        # PROPOSED wording (spec slice e, P1, P7)
        question = (f"    To approve it anyway, type the server name ({shown}). Anything else skips "
                    f"it: " if word == own else f"    type {word} to approve it anyway: ")
    if (ask(question) or "").strip() != word:            # P8: exact, case-sensitive, trimmed
        say("    not signed: the name was not typed.")    # PROPOSED wording (P3)
        return False
    if found is None:
        say(f"    approved {shown}; its scan predates the injection checks.")   # PROPOSED wording
    else:
        say(f"    approved {shown} with an injection signature.")            # PROPOSED wording (P2)
    return True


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
    from . import history, org_guard, org_plane, org_report, org_sign
    now = now or datetime.now(timezone.utc)
    try:
        got = org_plane.call(plane, "GET", "/api/org/requests", signer=signer, key_id=key_id)
    except org_plane.PlaneError as exc:
        # The plane requires company sign-in and this approver is not signed in. A NEW approval
        # stops here, before any question is asked, with the plane's one instruction. A renewal
        # carries on without the queue (oidc spec N4: renewing an unchanged list never needs the
        # identity provider): the stored list alone is fetched and signed again as it is.
        if exc.code != "sign-in-required" or not renew:
            raise
        got = org_plane.call(plane, "GET", "/api/org/catalogue", signer=signer, key_id=key_id)
        got = {**got, "requests": []}
        # APPROVED wording (FOUNDER 11 Dec 2026)
        say("\n  You are not signed in, so mcpgawk renewed the list unchanged and did not read new "
            f"requests from machines. To review them, sign in: `mcpgawk org login --plane {plane}`.")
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
    done: set[str] = set()                         # ids already decided in this run
    refused: set[str] = set()                      # C7 P3: a typed confirmation refused this run
    for r in ([] if past_grace else got.get("requests") or []):
        sid, want = str(r.get("server_id") or ""), str(r.get("current_surface") or "")
        if sid in done:
            # MIGRATION: machines on two releases ask for one server under its new and its old id;
            # once signed under both in this run, the second request is already answered.
            continue
        if sid in refused:
            skipped.append(sid)
            continue
        name = str(r.get("name") or sid)
        kinds = r.get("kinds") if isinstance(r.get("kinds"), dict) else {}
        said = ", ".join(f"{v} {k}" for k, v in kinds.items() if v) or "no tool changes counted"
        say(f"\n  {name}: {said}; changed on {r.get('machines', 0)} machine(s); version {want or '?'}")
        for line in _reported_tools_line(r):
            say(line)
        mine = own_sighting(store, sid)
        if mine is None:
            say(f"    not signed: this machine has never scanned {name}. Scan it here first.")
            skipped.append(sid)
            continue
        key, sighting = mine
        tools = org_guard.tool_fingerprints(sighting)
        # The ids this server is signed under: its organisation id and, for a re-keyed nameless
        # server, its old config-name id. MIGRATION: sign the old id too for one release, so a laptop
        # on the earlier release still matches. Remove in the release after next (FOUNDER 9 Dec 2026).
        primary, also, _by_config = org_report.ids_in(store, key)
        ids = list(dict.fromkeys(i for i in (primary, also, sid) if i))
        # What the CURRENT signed list approves for this server (the list as fetched and verified,
        # not as edited by an earlier request in this run).
        approved = None
        for i in ids if cur else ():
            approved = org_guard._entry_for(cur, "*", i)
            if approved is not None:
                break
        if str(sighting.get("pin") or "") != want:
            if approved is not None and tools and approved.get("tools") == tools:
                # F14, APPROVED wording (FOUNDER 8 Dec 2026): the approver's copy is what was
                # approved, so the change is on the machines; "scan again, then sign" pointed a
                # real approver at approving a poisoned tool.
                say(f"    not signed: the machines see a different version of {name} than your "
                    f"scan does, and your scan still matches what your organisation approved. "
                    f"The change is on their machines, so find out what changed there before "
                    f"approving anything.")
            else:
                # The approver's own scan moved too, or nothing is approved yet: scanning again here
                # leads to the question, and the differences are shown before it (_changes_here).
                say(f"    not signed: your scan sees a different version of {name} than the machines "
                    f"ask for. Scan it again here, then sign.")
            skipped.append(sid)
            continue
        if not tools:
            say(f"    not signed: your scan of {name} lacks what a signed entry needs. Scan it again.")
            skipped.append(sid)
            continue
        for line in _changes_here(store, key, name, sighting, tools, approved):
            say(line)
        found = _injection_findings(sighting)
        if found is None or found:
            # C7 (spec slice e): an injection signature, or a scan that cannot say, is approved only
            # by a typed word; a refusal is not asked again this run (the old/new id pair).
            if len(want) < 8 or not _typed_confirmation(store, key, sighting, want, found,
                                                        ask=ask, say=say):
                if len(want) < 8:
                    say(f"    not signed: the version the machines ask for is too short to "
                        f"confirm. Scan {name} again here, then sign.")
                skipped.append(sid)
                refused.update(ids)
                continue
        elif ask(f"    Approve {name} for the organisation, as your scan sees it? [y/N] ").lower() \
                not in ("y", "yes"):
            skipped.append(sid)
            continue
        entries = [e for e in entries if not (e.get("group") == "*" and e.get("server_id") in ids)]
        for i in ids:
            entries.append({"group": "*", "server_id": i, "surface": want, "tools": tools,
                            "props": org_guard.approved_props(sighting), "approved_by": key_id,
                            "approved_at": now.strftime("%Y-%m-%dT%H:%M:%SZ")})
        signed.append(sid)
        done.update(ids)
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


def inventory(plane: str, store_path: str, signer: al.Signer, key_id: str, *,
              anchor_doc: dict[str, Any] | None = None, now: datetime | None = None) -> dict[str, Any]:
    """`mcpgawk org inventory`: the machines and the signed list, fetched with the approver's own
    signed calls (the same as `org machines` and `org sign`), aggregated here (org_inventory).

    NEVER TRUST THE PLANE FOR CONTENT: the list is verified against the keys this approver trusts,
    as `sign` verifies it. A list that does not verify approves nothing in the inventory."""
    from . import org_inventory, org_plane, org_sign
    now = now or datetime.now(timezone.utc)
    ms = machines(plane, signer, key_id)
    got = org_plane.call(plane, "GET", "/api/org/requests", signer=signer, key_id=key_id)
    current, cat, version, note = got.get("catalogue"), None, None, ""
    organisation = got.get("organisation")
    if current is None:
        # APPROVED wording (FOUNDER 8 Dec 2026)
        note = "There is no approved list on the plane yet, so no server is approved."
    elif not isinstance(organisation, str) or not organisation:
        raise ApproverError("the plane did not say which organisation it serves")
    else:
        try:
            trusted = _trusted(store_path, organisation, anchor_doc, plane)
            verdict = org_sign.accept_catalogue(current, trusted, seen=None, now=now, stored=True)
        except ApproverError as exc:
            verdict = org_sign._no("no-trusted-key", str(exc))
        if verdict.ok:
            cat, version = verdict.catalogue, verdict.catalogue.get("version")
        else:
            # APPROVED wording (FOUNDER 8 Dec 2026)
            note = (f"The plane's approved list does not verify here ({verdict.code}: {verdict.why}), "
                    "so no server is shown as approved. If another approver signed it, pass the "
                    "organisation's anchor document with --anchor.")
    # Who approved each entry: the plane's own record, sent only while company sign-in is on.
    approvals = got.get("approved_by") if isinstance(got.get("approved_by"), list) else None
    return org_inventory.build(ms, cat, now=now.timestamp(), list_version=version, list_note=note,
                               approvals=approvals)
