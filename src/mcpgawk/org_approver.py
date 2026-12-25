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


#: B5 (demo fix batch, 15 Dec 2026): the plane an approver last named, so `org inventory` and
#: `org machines` need `--plane URL` only once, and only while it is the plane a trusted anchor names
#: (cli._anchored_planes). `org sign` always needs --plane; it only records the plane here. Written
#: only after the plane answered.
PLANE_FILE = "plane.json"


def remembered_plane(store_path: str) -> str | None:
    try:
        doc = json.loads((approver_dir(store_path) / PLANE_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    url = doc.get("plane") if isinstance(doc, dict) else None
    return url if isinstance(url, str) and url.startswith(("https://", "http://")) else None


def remember_plane(store_path: str, plane: str) -> None:
    """Best effort: a plane that answered is kept for next time; failing to keep it loses nothing."""
    d = approver_dir(store_path)
    if not d.is_dir() or remembered_plane(store_path) == plane:
        return
    try:
        (d / PLANE_FILE).write_text(json.dumps({"plane": plane}) + "\n", encoding="utf-8")
    except OSError:
        pass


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


def _marked_surface(store: Any, e: dict[str, Any]) -> bool:
    """Whether this machine's own record of the entry's server at the entry's signed surface
    carries the lone-surrogate mark (`org_guard.lone_marked`): its approval or any kept scan whose
    pin is the entry's `surface`. Never raises."""
    from . import org_guard
    try:
        mine = own_sighting(store, str(e.get("server_id") or "")) if isinstance(store, dict) else None
        if mine is None:
            return False
        rec = (store.get("servers") or {}).get(mine[0]) or {}
        return any(isinstance(r, dict) and r.get("pin") == e.get("surface") and org_guard.lone_marked(r)
                   for r in [rec.get("approved"), *(rec.get("history") or [])])
    except Exception:                               # noqa: BLE001 - an unreadable record marks nothing
        return False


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
            # The fingerprints agree. That says "nothing changed" only when the SURFACE agrees too:
            # the same names and fingerprints under another surface is the colliding rewrite
            # (spec 2026-12-12 section 6, row O3), and it is shown before the question.
            return _same_fingerprints_other_surface(store, key, name, sighting, approved)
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


#: This build's own wording (awaiting approval).
CANNOT_SAY_WHICH = ("    {name} is not the version the signed list approves, and from what this "
                    "machine keeps, mcpgawk cannot say which tool changed. Read every tool as your "
                    "scan sees it now:")
NO_TEXT_KEPT = "(your scan kept no text for this tool)"


def _whole(label: str, text: object, indent: str = "      ") -> list[str]:
    """`label: text` with ALL of the text, over as many lines as it needs. The approver signs
    this text, so it is wrapped, never cut at one line's width (`cli._cut` would end it in "…")."""
    from . import cli, drift
    first = f"{indent}{label}: "
    rest = indent + "    "
    body = drift._one_line(text)
    room = max(40, cli.APPROVAL_LINE_WIDTH - len(first))
    parts = [body[i:i + room] for i in range(0, len(body), room)] or [""]
    return [first + parts[0], *(rest + part for part in parts[1:])]


def _same_fingerprints_other_surface(store: dict[str, Any], key: str, name: str,
                                     sighting: dict[str, Any],
                                     approved: dict[str, Any]) -> list[str]:
    """What to show when the approver's scan has the signed entry's tool names and fingerprints
    and a DIFFERENT surface. Empty only when the surface is the signed one.

    Where this machine holds a scan of the signed surface with full-length digests, the changed
    tool is named with its stored old and new text, in the words every drift report uses. Where
    it does not, that is said, and every tool's current description is shown."""
    from . import cli, drift, history, org_guard
    surface = approved.get("surface")
    if not (isinstance(surface, str) and surface) or sighting.get("pin") == surface:
        return []
    entry = (store.get("servers") or {}).get(key) or {}
    before = None
    for rec in [entry.get("approved"), *reversed(entry.get("history") or [])]:
        if (isinstance(rec, dict) and rec.get("pin") == surface
                and org_guard.tool_fingerprints(rec) == approved.get("tools")
                and org_guard.tool_digests(rec) is not None):
            before = rec
            break
    if before is not None and org_guard.tool_digests(sighting) is not None:
        report = drift.compare(history.with_strong(before), sighting)
        if report is not None and (report.changed or report.schema_changed or report.added
                                   or report.removed or report.annotation_changed):
            lines = drift.render(name, report).splitlines()
            # APPROVED wording (FOUNDER 8 Dec 2026), the headline `_changes_here` uses
            lines[0] = f"    ⟳ DRIFT on {name} — changed since the organisation's signed list approved it:"
            # Both stored texts in full, under the report's own lines (this build's own wording):
            # the approver signs the text, and reads it rather than a fragment of it.
            # They come first, under the headline: if the screen runs out of lines it is the
            # report's fragments that are counted as "more", never the texts being signed.
            whole: list[str] = []
            for item in sorted(report.texts):
                was, now = report.texts[item]
                tool = _item_words(item)
                whole += _whole(f"{tool}, as approved", was, indent="        ")
                whole += _whole(f"{tool}, as it is now", now, indent="        ")
            return cli._safe_lines([lines[0], *whole, *lines[1:]], indent="",
                                   cap=cli.APPROVAL_PREVIEW_LINES)
    texts = sighting.get("texts") if isinstance(sighting.get("texts"), dict) else {}
    lines = [CANNOT_SAY_WHICH.format(name=name)]
    for item in sorted(k for k in (sighting.get("items") or {}) if str(k).startswith("tool.")):
        text = texts.get(item)
        lines += _whole(item[len("tool."):], text if isinstance(text, str) and text else NO_TEXT_KEPT)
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


def _own_list_floor(organisation: str) -> int:
    """`min_list_version` from this machine's own organisation anchor, when it is trusted and for
    this organisation; else 0. An approver whose machine carries no floor numbers the next list as
    before (spec phase 2, case A4)."""
    try:
        from . import org_trust
        a = org_trust.read_org_anchor()
        if a.status == "trusted" and a.organisation == organisation and a.min_list_version:
            return int(a.min_list_version)
    except Exception:                               # noqa: BLE001 - no floor known, never a crash
        pass
    return 0


def sign(plane: str, store_path: str, signer: al.Signer, key_id: str, *,
         ask: Callable[[str], str], say: Callable[[str], None],
         now: datetime | None = None, renew: bool = False,
         anchor_doc: dict[str, Any] | None = None,
         withdraw: list[str] | None = None) -> dict[str, Any]:
    """Fetch the requests, ask per request, sign the new list with this machine's own measurements,
    upload it. Returns {"version": n, "signed": [server_id...], "skipped": [...]}.

    `withdraw` (`mcpgawk org sign --withdraw SERVER`, phase 1 item 1b): each named server's approval
    is taken off the list, asked per server, and the rest is signed again as the next version. A
    withdrawal run approves NOTHING: no request is read out or asked, so the list it signs only
    removes entries, which is the one shorter list a lapsed plane takes from any current key.
    Returns "withdrawn": the names taken off."""
    from . import history, org_guard, org_plane, org_report, org_sign
    now = now or datetime.now(timezone.utc)
    signed_out = False
    try:
        got = org_plane.call(plane, "GET", "/api/org/requests", signer=signer, key_id=key_id)
    except org_plane.PlaneError as exc:
        # The plane requires company sign-in and this approver is not signed in. A NEW approval
        # stops here, before any question is asked, with the plane's one instruction. A renewal
        # carries on without the queue (oidc spec N4: a renewal never needs the identity
        # provider): the stored list alone is fetched and signed again, for longer.
        if exc.code != "sign-in-required" or not renew:
            raise
        got = org_plane.call(plane, "GET", "/api/org/catalogue", signer=signer, key_id=key_id)
        got = {**got, "requests": []}
        signed_out = True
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
        verdict = org_sign.accept_catalogue(current, trusted, seen=None, now=now, stored=True, ignore_floor=True)
        if not verdict.ok and verdict.code == "expired" and renew:
            # Decision 6 (FOUNDER "yes", 8 Dec 2026): the list re-signed UNCHANGED is allowed past
            # its 14 days' grace. Signature and key (valid when signed and now) still checked.
            again = org_sign.accept_catalogue(current, trusted, seen=None, now=now, stored=True, ignore_floor=True,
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
    # CATALOGUE V2 (spec 2026-12-12 section 11). Strong entries carried forward come ONLY from a
    # strong list that verifies beside the current list against the same trusted keys: the plane
    # could otherwise hand back digests of its own choosing for this key to sign.
    carried2: dict[tuple[str, str], dict[str, Any]] = {}
    new2: dict[tuple[str, str], dict[str, Any]] = {}
    if current is not None and got.get("catalogue2") is not None:
        held2 = org_sign.accept_strong(got["catalogue2"], current, trusted, now=now)
        if held2.ok:
            carried2 = held2.entries
    entries = [dict(e) for e in (cur or {}).get("entries", [])]
    store, _err = history.load_checked(store_path)
    signed, skipped = [], []
    if past_grace:
        # Only the identical list: nothing is asked or approved in this run, so no entry is added,
        # changed or removed. Changes are approved in a later run, once this list is current.
        # FOUNDER decision 5 (13 Dec 2026): never "unchanged"; a renewal may leave servers out.
        # Exact words (W103): FOUNDER "yes approve all with the later end date change" (23 Dec 2026).
        say("\n  The approved list is past its grace, so mcpgawk signs it again with a later end "
            "date, with no new approvals. Approve changes after this, with `mcpgawk org sign`.")
        skipped = [str(r.get("server_id") or "") for r in got.get("requests") or []]
    done: set[str] = set()                         # ids already decided in this run
    refused: set[str] = set()                      # C7 P3: a typed confirmation refused this run
    for r in ([] if past_grace or withdraw else got.get("requests") or []):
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
        if org_guard.lone_marked(sighting):
            # Second review, 13 Dec 2026 (B1): such a surface has no full-length record that can
            # vouch for it, and laptops on this version block it whatever the list says. It was
            # signed and silently left out of the strong list. PROPOSED wording.
            say(f"    not signed: a tool name or description of {name} contains a malformed "
                f"character mcpgawk cannot check, so laptops would block it whatever the list says. "
                f"Ask its maintainer to remove that character, then run `mcpgawk scan` on this "
                f"machine and sign again.")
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
            mine2 = org_sign.strong_entry(sighting, "*", i)
            if mine2 is not None:
                new2[("*", i)] = mine2
        signed.append(sid)
        done.update(ids)
    withdrawn: list[str] = []
    if withdraw:
        # Named by its id on the list, or by the name THIS machine's own scan gives it. Never by a
        # name in a request: those are machine-reported and relayed by the plane, and a made-up row
        # could point a known name at another entry, so the run would drop the wrong server and say
        # it dropped the right one (NEVER TRUST THE PLANE FOR CONTENT). One server may sit under two
        # ids (the old and the new one).
        known = _names(store, entries, [])
        gone: set[str] = set()
        for want in dict.fromkeys(w.strip() for w in withdraw):
            ids = {str(e.get("server_id")) for e in entries
                   if want and want in (str(e.get("server_id")), known.get(str(e.get("server_id"))))}
            if not ids:
                # The ids come from the signed list this run already holds, so the line is true on
                # a lapsed plane too (which refuses `org inventory`).
                listed = sorted({f"{known[i]} ({i})" if known.get(i) else i
                                 for i in (str(e.get("server_id")) for e in entries)})
                raise ApproverError(WITHDRAW_UNKNOWN.format(
                    name=want, listed=", ".join(listed) if listed else "nothing"))
            if ask(WITHDRAW_ASK.format(name=want)).lower() in ("y", "yes"):
                gone |= ids
                withdrawn.append(want)
        if not withdrawn:
            return {"version": cur.get("version") if cur else None, "signed": [], "skipped": skipped,
                    "expires_at": cur.get("expires_at") if cur else None, "withdrawn": []}
        entries = [e for e in entries if str(e.get("server_id")) not in gone]
    elif not signed and not (renew and cur is not None):
        return {"version": cur.get("version") if cur else None, "signed": [], "skipped": skipped,
                "expires_at": cur.get("expires_at") if cur else None}
    # Third review, 13 Dec 2026 (MJ1): an entry carried forward whose approved surface, as this
    # machine scanned it, carries the lone-surrogate mark is left out. Laptops that never saw the
    # mark could not tell a hostile version without it from the approved one (spec O0, O4), so the
    # entry protected nothing. Left out, every laptop holds the server as not approved.
    marked = [e for e in entries if _marked_surface(store, e)]
    left: list[str] = []
    if marked:
        entries = [e for e in entries if e not in marked]
        names = _names(store, marked, got.get("requests") or [])
        left = list(dict.fromkeys(str(names.get(e["server_id"]) or e["server_id"]) for e in marked))
    # RENEW: a list expires (VALID_DAYS); with nothing new approved it is re-signed unchanged, as the
    # next version, so managed laptops never fall into holding every call when it lapses.
    # A4 (phase 2): a floor in THIS approver's own anchor above every list is signed past in one go.
    version = max(int((cur or {}).get("version") or 0) + 1, _own_list_floor(organisation))
    cat = {"v": 1, "organisation": organisation, "version": version, "entries": entries}
    doc = org_sign.sign_catalogue(cat, signer, key_id, now=now, valid_days=VALID_DAYS)
    try:
        put = org_plane.call(plane, "PUT", "/api/org/catalogue", signer=signer, key_id=key_id, body=doc)
    except org_plane.PlaneError as exc:
        # A lapsed plane takes the identical list from any key (decision 6 of 8 Dec), and, since
        # phase 1 item 1b (24 Dec 2026), a list that only removes entries from any current key: the
        # refusal for a key other than the stored list's own (LAPSED_LEFT_OUT, 13 Dec) is gone.
        # Where company sign-in is connected, the plane takes a list with servers left out only from
        # a signed-in approver (oidc spec section 4, 14 Dec 2026), on the signed-out and the lapsed
        # path alike. The bare sign-in line would not say why, nor that nothing was signed.
        if left and not signed and not withdrawn and exc.code == "sign-in-required":
            raise ApproverError(SIGN_IN_LEFT_OUT.format(names=", ".join(left), plane=plane)) from None
        if withdrawn and exc.code == "sign-in-required" and exc.detail:
            # A withdrawal refused for want of a session: the plane's own words (S10) say why, that
            # nothing was taken and what to run. The bare sign-in line would say none of that.
            raise ApproverError(exc.detail) from None
        raise
    if signed_out:
        # Approved 11 Dec 2026 (FOUNDER), "unchanged" dropped on FOUNDER decision 5 (13 Dec 2026,
        # exact words await the founder's yes, W102): since 14 Dec 2026 the plane refuses a signed-out renewal that leaves servers out where sign-in is connected (SIGN_IN_LEFT_OUT), so nothing is left out here. Said
        # once the plane took the list, never before a refusal.
        say(SIGNED_OUT_RENEWED.format(plane=plane))
    if left:
        # Said once the plane took the list (wording-pass code finding): before, a refused list
        # read "were left out of this list" above "Nothing was signed".
        say(STRONG_UNCHECKABLE.format(n=len(left), names=", ".join(left)))
    # The strong list goes in the same run (a withdrawal too: a new version starts with none at the
    # plane, and without it every kept server drops to the older check on every laptop). Carried
    # entries are signed again from the verified strong list beside the current list; no fresh scan
    # is needed for them.
    strong = _send_strong(plane, store, doc, entries, new2, carried2, signer, key_id, now, say,
                          _names(store, entries, got.get("requests") or []))
    out = {"version": put.get("version"), "signed": signed, "skipped": skipped,
           "expires_at": doc["catalogue"]["expires_at"], "strong": strong}
    if withdraw:
        out["withdrawn"] = withdrawn
    return out


#: Phase 1, item 1b (docs/spec-plane-phase1-2026-12-24.md, S13): LAPSED_LEFT_OUT ("the plane's
#: licence has lapsed, so it takes this list ... only from the key that signed the current list") is
#: removed. A lapsed plane no longer refuses a list that only removes entries for a current key.
#:
#: `mcpgawk org sign --withdraw SERVER`, S14-S16. Wording approved 24 Dec 2026 (the founder's "continue", plan D28).
WITHDRAW_ASK = ("Withdraw the organisation's approval of {name}? Every machine will block it from its "
                "next report. [y/N] ")
WITHDRAWN = ("Withdrawn: {names}. List version {n} signed; nothing new was approved. Machines block "
             "{names} from their next report.")
WITHDRAW_UNKNOWN = ("{name} is not on the approved list. Nothing was signed. The list holds: "
                    "{listed}.")
#: PROPOSED (14 Dec 2026, awaiting approval; wording list W113): a renewal that left out marked
#: servers (STRONG_UNCHECKABLE), refused because company sign-in is connected and this approver is
#: not signed in. Laptops keep the list they have.
SIGN_IN_LEFT_OUT = ("this list leaves out {names}, and because your plane uses company sign-in, it "
                    "takes a list with servers left out only from an approver who is signed in. "
                    "Nothing was signed, and machines keep the list they have. Sign in first: "
                    "`mcpgawk org login --plane {plane}`, then run `mcpgawk org sign --renew` again.")
#: Approved 11 Dec 2026 (FOUNDER); "renewed the list unchanged" replaced on FOUNDER decision 5
#: (13 Dec 2026); reworded to "renewed the list" to match the renewal line FOUNDER approved 15 Dec
#: 2026 (consistency change, same meaning): a renewal while
#: the approver is not signed in to a plane that requires it.
SIGNED_OUT_RENEWED = ("\n  You are not signed in, so mcpgawk renewed the list with no new approvals, "
                      "and did not read new requests from machines. To review them, "
                      "sign in: `mcpgawk org login --plane {plane}`.")
#: PROPOSED (catalogue v2, awaiting approval).
STRONG_MISSING = ("\n  {n} approved server(s) have no full-length record in this list, so laptops "
                  "stay on the older check for them. To add one: run `mcpgawk scan` on this "
                  "machine, then `mcpgawk org sign --renew`.")
#: PROPOSED (second review, 13 Dec 2026, B1; third review, MJ1): approved servers whose approved
#: surface, as this machine scanned it, has a tool name or description with a character that
#: cannot be checked. They are left out of the list (laptops could not tell a changed version from
#: the approved one), so they are held as not approved. No scan fixes that.
STRONG_UNCHECKABLE = ("\n  {n} approved server(s) left out of this list: {names}. Each has a tool "
                      "name or description with a malformed character mcpgawk cannot check, so "
                      "laptops could not tell a changed version from the approved one, and they "
                      "block these servers until you approve them again. Ask each server's "
                      "maintainer to remove that character, then run `mcpgawk scan` and approve "
                      "the server again.")
#: PROPOSED (wording pass W55, 13 Dec 2026): one sentence and one remedy per plane code. {why} is
#: the plane's own sentence (its `detail`), never its code. "Update the plane" only for a plane
#: that does not know the route (404): one older than this client.
STRONG_NOT_TAKEN = ("\n  The plane did not take the full-length record of the approved tools "
                    "({why}), so laptops stay on the older check. The approved list itself was "
                    "stored.")
STRONG_OLD_PLANE = ("\n  The plane is older than this mcpgawk and does not take the full-length "
                    "record of the approved tools, so laptops stay on the older check. The approved "
                    "list itself was stored. Update the plane, then run `mcpgawk org sign --renew`.")
STRONG_ALREADY = ("\n  The plane already stores a different full-length record for this version of "
                  "the list and kept it. The approved list itself was stored. To replace it, sign a "
                  "new version: `mcpgawk org sign --renew`.")
STRONG_NO_LIST = ("\n  The plane has no approved list for this full-length record to belong to, so "
                  "it did not take it, and laptops stay on the older check. To store both again: "
                  "`mcpgawk org sign --renew`.")
#: PROPOSED (12 Dec 2026, awaiting approval): a 402 from the plane. Its licence lapsed, and while it
#: is lapsed it takes a full-length record only when it is valid for the list it holds.
STRONG_LAPSED = ("\n  The plane's licence has lapsed, so it did not take the full-length record of "
                 "the approved tools, and laptops stay on the older check. The approved list itself "
                 "was stored. Renew the plane's licence, then run `mcpgawk org sign --renew`.")
#: PROPOSED (12 Dec 2026, awaiting approval): a 409 fewer-entries from the plane (second review,
#: finding 6). The plane kept the record it holds, which covers more servers.
STRONG_FEWER = ("\n  The plane kept the full-length record it already stores for this list, because "
                "this one leaves out {left}. Laptops keep the stronger check for "
                "those servers. To replace it: run `mcpgawk scan` on this machine so every approved "
                "server is scanned, then `mcpgawk org sign --renew`.")


def _send_strong(plane: str, store: dict[str, Any], doc: dict[str, Any], entries: list[dict[str, Any]],
                 new2: dict, carried2: dict, signer: al.Signer, key_id: str, now: datetime,
                 say: Callable[[str], None], names: dict[str, str] | None = None) -> int | None:
    """Sign and upload the strong list for the list just stored. Per entry, in this order: this
    run's own scan, a verified entry carried forward, this machine's latest scan when it IS the
    approved surface. Returns how many entries it carries; None when the plane did not take it."""
    from . import org_guard, org_plane, org_sign
    chosen = []
    for e in entries:
        k = (e["group"], e["server_id"])
        cand = new2.get(k) or carried2.get(k)
        if cand is None:
            mine = own_sighting(store, e["server_id"]) if isinstance(store, dict) else None
            if (mine is not None and mine[1].get("pin") == e["surface"]
                    and org_guard.tool_fingerprints(mine[1]) == e["tools"]
                    and not org_guard.lone_marked(mine[1])):    # (sign() left such entries out)
                cand = org_sign.strong_entry(mine[1], e["group"], e["server_id"])
        if cand is not None and org_sign.strong_agrees(cand, e):
            chosen.append(cand)
    if len(chosen) < len(entries):
        say(STRONG_MISSING.format(n=len(entries) - len(chosen)))
    if not chosen:
        return 0
    doc2 = org_sign.sign_strong(doc, chosen, signer, key_id, now=now)
    try:
        org_plane.call(plane, "PUT", "/api/org/catalogue2", signer=signer, key_id=key_id, body=doc2)
    except org_plane.PlaneError as exc:
        say(_strong_refused(exc, names))
        return None
    return len(chosen)


def _names(store: Any, entries: list[dict[str, Any]], requests: list[dict[str, Any]]) -> dict[str, str]:
    """{server id: the name the approver knows it by}: this run's requests first, then the
    approver's own scan of the server. Never raises."""
    from . import history
    out: dict[str, str] = {}
    for r in requests:
        if isinstance(r, dict) and r.get("server_id") and r.get("name"):
            out[str(r["server_id"])] = str(r["name"])
    for e in entries:
        sid = str(e.get("server_id") or "")
        if sid and sid not in out and isinstance(store, dict):
            try:
                mine = own_sighting(store, sid)
                if mine is not None:
                    out[sid] = history.display_name(store, mine[0])
            except Exception:                       # noqa: BLE001 - a name is a nicety
                pass
    return out


def fewer_left(missing: list[str], names: dict[str, str]) -> str:
    """What a fewer-entries refusal leaves out, by NAME where the approver knows one (W72), an id
    said as an id otherwise, and a sentence that still reads when the plane named none."""
    known = sorted({names[i] for i in missing if names.get(i)})
    unknown = sorted(i for i in missing if not names.get(i))
    parts = []
    if known:
        parts.append(f"{', '.join(known)}, which it covers")
    if unknown:
        parts.append(f"servers it covers that this machine has no name for (ids: "
                     f"{', '.join(unknown)})")
    return ", and ".join(parts) if parts else "some servers it covers"


def _strong_refused(exc: Any, names: dict[str, str] | None = None) -> str:
    """The approver's sentence for one plane refusal of the strong list (W55)."""
    if exc.status == 402:
        return STRONG_LAPSED
    if exc.status == 404:
        return STRONG_OLD_PLANE
    if exc.status == 409 and exc.code == "fewer-entries":
        missing = [m[1] for m in (getattr(exc, "doc", {}) or {}).get("missing") or []
                   if isinstance(m, (list, tuple)) and len(m) == 2 and isinstance(m[1], str)]
        return STRONG_FEWER.format(left=fewer_left(missing, names or {}))
    if exc.status == 409 and exc.code == "already-stored":
        return STRONG_ALREADY
    if exc.status == 409 and exc.code == "no-list":
        return STRONG_NO_LIST
    why = exc.detail or f"the plane answered {exc.status}"
    return STRONG_NOT_TAKEN.format(why=why)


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
    strong_entries: int | None = None
    organisation = got.get("organisation")
    if current is None:
        # APPROVED wording (FOUNDER 8 Dec 2026)
        note = "There is no approved list on the plane yet, so no server is approved."
    elif not isinstance(organisation, str) or not organisation:
        raise ApproverError("the plane did not say which organisation it serves")
    else:
        try:
            trusted = _trusted(store_path, organisation, anchor_doc, plane)
            verdict = org_sign.accept_catalogue(current, trusted, seen=None, now=now, stored=True, ignore_floor=True)
        except ApproverError as exc:
            verdict = org_sign._no("no-trusted-key", str(exc))
        if verdict.ok:
            cat, version = verdict.catalogue, verdict.catalogue.get("version")
            # Catalogue v2: counted only once the strong list verifies beside this list against
            # the same trusted keys; the plane's word alone counts nothing.
            if got.get("catalogue2") is not None:
                held2 = org_sign.accept_strong(got["catalogue2"], current, trusted, now=now)
                if held2.ok:
                    strong_entries = len(held2.entries)
        else:
            # APPROVED wording (FOUNDER 8 Dec 2026)
            note = (f"The plane's approved list does not verify here ({verdict.code}: {verdict.why}), "
                    "so no server is shown as approved. If another approver signed it, pass the "
                    "organisation's anchor document with --anchor.")
    # Who approved each entry: the plane's own record, sent only while company sign-in is on.
    approvals = got.get("approved_by") if isinstance(got.get("approved_by"), list) else None
    return org_inventory.build(ms, cat, now=now.timestamp(), list_version=version, list_note=note,
                               approvals=approvals, strong_entries=strong_entries)
