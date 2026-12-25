"""Sending this machine's organisation report. The only organisation module with network code.

Only a JOINED machine sends (`org.joined()`), and it joined because a person here saw what is sent
and said yes. The report is `org_report.build()` with the options chosen at join; the destination is
the plane named in the ROOT-OWNED organisation anchor (`org_trust.read_org_anchor().plane`, written by
device management; non-negotiable #8). There is deliberately NO environment override and no address in
code: a variable or a file an agent can write must not be able to send the organisation key elsewhere.

The reply is read as a handful of codes and numbers, plus at most one signed list. Every word a person
sees is written in this file. Nothing in a reply can change what this machine blocks or allows EXCEPT a
list signed by a key in the root-owned anchor, verified exactly as the hook verifies it
(org_catalogue.take_catalogue, the one writer of org-catalogue.json). The plane is never trusted for a
list's content. This module itself holds no signing or verifying code (non-negotiable #1).
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

#: The report route on the organisation's plane (docs/w5a-plane-contract-2026-11-24.md).
REPORT_PATH = "/api/org/report"
#: Set to any non-empty value to stop this machine sending. The test suite sets it.
OFF_ENV = "MCPGAWK_NO_ORG_SEND"
MIN_INTERVAL_S = 14 * 60
#: Over the band for this many days before the everyday `mcpgawk status` mentions it.
EVERYDAY_NOTICE_DAYS = 28

NO_PLANE = ("No organisation plane is set up on this machine. Your administrator sets this up with "
            "device management.")

#: Windows opens a file in TEXT mode unless asked: os.write then turns every "\n" byte into "\r\n".
_BINARY = getattr(os, "O_BINARY", 0)


def managed_enrolment_key() -> str | None:
    """The enrolment key in a TRUSTED organisation anchor, or None. Never from a file the agent can
    write: an untrusted anchor (wrong owner, writable by others) enrols nothing."""
    try:
        from .org_trust import read_org_anchor
        anchor = read_org_anchor()
    except Exception:                               # noqa: BLE001
        return None
    key = getattr(anchor, "enrolment_key", None)
    return key if getattr(anchor, "status", None) == "trusted" and isinstance(key, str) and key else None


def managed_member() -> str | None:
    """The person's label the TRUSTED organisation anchor sets for this laptop, or None. When set it
    is the organisation's: `org member` cannot change it and every report carries it."""
    try:
        from .org_trust import read_org_anchor
        anchor = read_org_anchor()
    except Exception:                               # noqa: BLE001
        return None
    label = getattr(anchor, "member", None)
    return label if getattr(anchor, "status", None) == "trusted" and isinstance(label, str) and label else None


def member_label(chosen: dict[str, Any] | None) -> str:
    """The label this machine's report carries: the anchor's when it sets one, else the one chosen
    at `org join --member` or `org member`. The ONE rule every reader uses (the report sent, `org
    report --print`, `org status`)."""
    return managed_member() or str((chosen or {}).get("member") or "")


def member_source(chosen: dict[str, Any] | None) -> str:
    """Where member_label's label came from, sent beside it as `machine.member_source` (spec v2 slice
    b, 9 Dec 2026): "anchor" when the trusted anchor sets it (device management, the organisation's),
    "user" when the person chose it, "" when there is none. The plane ignores a "user" label once
    it sends to Okta unless the organisation allows user labels. STATED LIMIT: the laptop reports
    this itself; the plane cannot prove which it was."""
    if managed_member():
        return "anchor"
    return "user" if str((chosen or {}).get("member") or "") else ""


def plane() -> str | None:
    """The plane address the trusted anchor names (what `endpoint` posts to, without the route)."""
    url = endpoint()
    return url[: -len(REPORT_PATH)] if url else None


def endpoint() -> str | None:
    """The report URL on the plane the root-owned anchor names; None when there is no trusted anchor
    with a plane (nothing is sent then)."""
    try:
        from .org_trust import read_org_anchor
        anchor = read_org_anchor()
    except Exception:                               # noqa: BLE001 - no plane is said, not raised
        return None
    plane = getattr(anchor, "plane", None)
    if getattr(anchor, "status", None) != "trusted" or not isinstance(plane, str) or not plane:
        return None
    return plane.rstrip("/") + REPORT_PATH


_REFUSALS = {
    "machine-removed": "Your organisation's admin removed this machine from its page, so it no "
                       "longer reports. Protection here is unchanged. Run `mcpgawk org leave` to "
                       "stop trying.",
    # Lapse spec §d: the enrolment refusals. Said through enrol_refused_words (with the date, and
    # what is blocked here); these are the short forms for the org status tick.
    # PROPOSED (wording review 11 Dec, I-2): the plane's own words for the count, and the founder's
    # name "lapsed" for the licence (the code was "licence-frozen" before release).
    "band-full": "This machine could not join your organisation: the organisation already has more "
                 "machines than its mcpgawk licence covers. Ask your admin.",
    "licence-lapsed": "This machine could not join your organisation: its mcpgawk licence has "
                      "lapsed. Ask your admin.",
    "agreement-ended": "Your organisation's agreement has ended, so reports are no longer taken. "
                       "Protection here is unchanged.",
    "unauthorized": "The organisation key this machine joined with is no longer accepted (revoked "
                    "or expired). Ask your admin for a new one and run `mcpgawk org join` again.",
    # Spec slice e (decision E4): a WRONG token is never repaired by the machine; leaving and joining
    # again brings the same token back (org-left.json), so these words no longer send the person there.
    "machine-token": "Your organisation's page does not recognise this machine's token, so it no "
                     "longer takes its reports. Protection here is unchanged. Ask your admin to run: "
                     "mcpgawk plane machines readmit {id12}.",
    # Spec slice e, T7 (PROPOSED wording).
    "token-conflict": "Your organisation's page has seen this machine's identity used twice (a restored "
                      "backup, a copied disk, or a copy of this machine's files). It stopped taking "
                      "reports from this machine. Ask your admin to run: mcpgawk plane machines readmit "
                      "{id12}.",
}

#: Phase 2, item C (docs/spec-plane-phase2-2026-12-24.md, S14; wording approved 25 Dec 2026 (the founder's "yes", plan D31)): 401 `unauthorized`
#: with the plane's fixed word `reason`. An older plane sends no reason and the words above are shown
#: (case E17). The expired form names the date the plane sent as `since`; without a readable date it
#: is said without one.
CODE_SPENT_WORDS = ("This machine could not join your organisation: its enrolment code has already joined "
                    "the machines it was made for. Ask your admin for a new code, then run mcpgawk org join.")
CODE_EXPIRED_WORDS = ("This machine could not join your organisation: its enrolment code expired on "
                      "{date}. Ask your admin for a new code, then run mcpgawk org join.")
CODE_EXPIRED_UNDATED_WORDS = ("This machine could not join your organisation: its enrolment code expired. "
                              "Ask your admin for a new code, then run mcpgawk org join.")
#: The only values of `reason` this machine reads.
CODE_REASONS = ("spent", "expired")

#: Phase 2, item D part 2 (decision D8, S11; wording approved 25 Dec 2026 (the founder's "yes", plan D31)): on a machine with a TRUSTED
#: organisation anchor the switch no longer stops the report, and `org send` / `org status` say so.
OFF_IGNORED_WORDS = ("MCPGAWK_NO_ORG_SEND is set, and this machine is managed by your organisation, so "
                     "mcpgawk sends the report anyway.")


def managed() -> bool:
    """This machine has a TRUSTED organisation anchor. Anything else (absent, untrusted, a reader
    that raised) is not managed here, and the switch is honoured as before."""
    try:
        from .org_trust import read_org_anchor
        return getattr(read_org_anchor(), "status", None) == "trusted"
    except Exception:                               # noqa: BLE001
        return False


def off_ignored() -> bool:
    """The switch is set and this machine is managed, so it is not honoured (S11)."""
    return bool(_off()) and managed()


#: Spec slice e, T7/T9 inside the 120 s window: the plane answered 409 `token-superseded` and this
#: machine's own org.json still holds the token it showed, so no send here rotated it: another copy
#: did. Said with this machine's id, as the token-conflict words are.
ANOTHER_COPY_WORDS = ("Another copy of this machine reported to your organisation with a newer token, so "
                      "this report was not taken. Two machines may share this id (for example a cloned "
                      "disk image). Ask your admin to run: mcpgawk plane machines readmit {id12}.")


def another_copy_words() -> str:
    return ANOTHER_COPY_WORDS.replace("{id12}", _id12())


def _stored_token() -> str | None:
    """The machine token org.json holds now; None when none, or it cannot be read."""
    try:
        from . import org
        doc = org.joined()
    except Exception:                              # noqa: BLE001 - unknown: never claim a copy
        return None
    tok = doc.get("machine_token") if isinstance(doc, dict) else None
    return str(tok) if tok else None


#: Spec slice e, R6 (PROPOSED wording): the machine-removed words when a stored list's dates are known.
REMOVED_WORDS = ("Your organisation's admin removed this machine, so it no longer reports. It keeps its "
                 "last approved list until {date}; after that MCP calls are blocked here. Run mcpgawk "
                 "org leave to stop trying.")
#: Spec slice e, J5: the same refusal on the first report after `org join`.
REJOIN_REMOVED_WORDS = ("Your organisation's admin removed this machine. Ask them to run mcpgawk plane "
                        "machines readmit {id12}.")
#: Spec slice e, T4 and T11 (PROPOSED wording).
TOKEN_NOT_SAVED = "could not save the new token; the next report retries"
JOINED_AS_NEW = ("This machine joined again as a new machine. Its old entry stays on your organisation's "
                 "page until the admin removes it.")


def _id12() -> str:
    from . import org_report
    return (org_report.current_install_id() or "")[:12] or "<machine id>"


def refusal_words(code: str, st: dict[str, Any] | None = None) -> str:
    """The words for a refusal code, with this machine's id and, for a removal, its list's dates.
    `st` (the saved state): the plane's `reason` for an `unauthorized`, when it gave one."""
    if code == "unauthorized" and isinstance(st, dict):
        if st.get("refusal_reason") == "spent":
            return CODE_SPENT_WORDS
        if st.get("refusal_reason") == "expired":
            date = _date(st.get("refusal_since"))
            return CODE_EXPIRED_WORDS.format(date=date) if date else CODE_EXPIRED_UNDATED_WORDS
    if code == "machine-removed":
        try:
            from . import org_ticks
            e = org_ticks.list_expiry()
        except Exception:                          # noqa: BLE001 - say it without a date
            e = None
        # Past the grace the date is behind it: the standing words, whose "Protection here is
        # unchanged" _true_state turns into what is blocked now.
        if e and e.get("grace_ends") and e.get("state") != "past-grace":
            from .org_ticks import _day
            return REMOVED_WORDS.format(date=_day(e["grace_ends"]))
    return _REFUSALS.get(code, "").replace("{id12}", _id12())


def _state_path() -> Path:
    from . import org
    return org.path().with_name("org-state.json")


def state() -> dict[str, Any]:
    try:
        doc = json.loads(_state_path().read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_state(doc: dict[str, Any]) -> None:
    p = _state_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + f".{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _BINARY, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, sort_keys=True)
    os.replace(tmp, p)


#: What a plane can say it takes, in its report reply's `accepts` (FOUNDER 8 Dec 2026, 2). An older
#: plane stores an "unchecked" server row as "unchanged, 0 tools", an all-clear, so those rows go
#: only to a plane whose LAST reply said "unchecked". Nothing else is read from the list.
ACCEPTS = ("unchecked",)


def plane_accepts(what: str, st: dict[str, Any] | None = None) -> bool:
    """Whether the plane's last report reply said it takes `what` (kept in org-state.json)."""
    got = (state() if st is None else st).get("accepts")
    return isinstance(got, list) and what in got


def _post(url: str, headers: dict[str, str], body: bytes) -> tuple[int, dict[str, Any]]:
    """The one outbound call. Returns (status, parsed JSON object or {}). S3: never to another
    origin. urllib re-sent the organisation key and the machine token on the GET it made of a
    301, 302 or 303 to any host; a refused redirect now raises (safe_http.RedirectRefused), which
    `send` records as failed, never as the organisation's refusal."""
    import urllib.error
    import urllib.request
    from .safe_http import open_within_origin
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with open_within_origin(req, timeout=15, what="the organisation plane") as resp:  # the anchor's plane
            status, raw = resp.status, resp.read(65536)
    except urllib.error.HTTPError as exc:
        status, raw = exc.code, exc.read(65536)
    try:
        doc = json.loads(raw or b"{}")
    except ValueError:
        doc = {}
    return status, doc if isinstance(doc, dict) else {}


def _int(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value < 10**7 else 0


def _date(value: Any) -> str:
    text = str(value or "")[:10]
    try:
        time.strptime(text, "%Y-%m-%d")
        return text
    except ValueError:
        return ""


def send(*, force: bool = False, now: float | None = None) -> dict[str, Any]:
    """Send one report if this machine has joined. Never raises. `result` is one of: not-joined,
    off, too-soon, another-copy, no-plane, sent, refused, failed.

    First, on an organisation machine, mcpgawk's own hook still set up for another mode is set up
    for the organisation (FOUNDER 8 Dec 2026, plane run): the 15-minute watch, `org join`, `org
    send` and auto-enrol all come through here. It follows the anchor, not the report, so it runs
    whatever happens to the report; what it did is `hooks_set_up` (one line per agent)."""
    said: list[str] = []
    try:
        from . import org_ticks
        said = org_ticks.set_hooks_up_for_organisation()
    except Exception:                              # noqa: BLE001 - the report must still go
        said = []
    out = _send(force=force, now=now)
    if said:
        out = {**out, "hooks_set_up": said}
    try:
        if off_ignored():
            out = {**out, "off_ignored": True}         # D8: callers say S11
    except Exception:                              # noqa: BLE001 - never raises
        pass
    return out


def _off() -> str | None:
    return os.environ.get(OFF_ENV)


def _send(*, force: bool, now: float | None, again: bool = True) -> dict[str, Any]:
    now = time.time() if now is None else now
    try:
        if _off() and not managed():
            # D8: the switch is honoured only where no trusted organisation anchor is in place.
            return {"result": "off"}
        from . import org, org_report
        chosen = org.joined()
        if chosen is None:
            # D3 (FOUNDER 2026-11-22; built 2026-11-24): a MANAGED laptop joins by itself. Its consent
            # is the organisation's, given through device management, which wrote the enrolment key
            # into the ROOT-OWNED anchor. An unmanaged laptop still joins only when a person says so.
            key = managed_enrolment_key()
            if key:
                org.join(key, member=managed_member() or "", via="device-management")
                chosen = org.joined()
        if chosen is None:
            return {"result": "not-joined"}
        st = state()
        if not force and now - float(st.get("last_try") or 0) < MIN_INTERVAL_S:
            return {"result": "too-soon"}
        # When ticks a and c were last true is written here, every 15 minutes (org_ticks).
        from . import org_ticks
        org_ticks.remember()
        report = org_report.build(tool_names=bool(chosen.get("tool_names")),
                                  hostname=bool(chosen.get("hostname")),
                                  member=member_label(chosen),
                                  member_source=member_source(chosen),
                                  checks=org.sends_checks(chosen),
                                  # The first report after a plane learns them sends none.
                                  unchecked=(org.sends_unchecked(chosen)
                                             and plane_accepts("unchecked", st)))
        headers = {"Authorization": f"Bearer {chosen['key']}", "Content-Type": "application/json",
                   "User-Agent": "mcpgawk-org"}
        shown = str(chosen["machine_token"]) if chosen.get("machine_token") else None
        if shown:
            headers["X-Gawk-Machine-Token"] = shown
        url = endpoint()
        # The time of the last report that reached the organisation survives a failed one: it is
        # tick d's "last true" (org_ticks). FOUNDER "yes" 7 Dec 2026.
        kept = {"last_sent": st["last_sent"]} if st.get("last_sent") else {}
        # What the plane last said it takes survives a report that did not reach it: only a reply
        # changes it.
        if isinstance(st.get("accepts"), list):
            kept["accepts"] = st["accepts"]
        if url is None:
            _save_state({"last_try": now, "result": "no-plane", **kept})
            return {"result": "no-plane"}
        st = {"last_try": now, **kept}
        try:
            status, reply = _post(url, headers, json.dumps(report).encode("utf-8"))
        except Exception:                          # noqa: BLE001 - offline is ordinary
            _save_state({**st, "result": "failed"})
            return {"result": "failed"}
        code = reply.get("error") if isinstance(reply.get("error"), str) else ""
        if status == 200 and reply.get("ok") is True:
            # `machine_token`: a plane enrolled or re-enrolled this machine (after `plane machines
            # readmit`), ignoring any token shown, so it replaces whatever is stored. A hosted handler
            # sends it on the first report only. `next_machine_token`: rotation (spec slice e, T1);
            # stored only while org.json still holds the token this report showed (org.replace_token).
            fresh = reply.get("machine_token")
            nxt = reply.get("next_machine_token")
            new = next((t for t in (fresh, nxt) if isinstance(t, str) and 32 <= len(t) <= 200), None)
            if new and new != shown:
                try:
                    if new is fresh:
                        org.remember(machine_token=new)
                    else:
                        org.replace_token(shown, new)
                except Exception:                  # noqa: BLE001 - T4: the same token comes back next time
                    st["token_note"] = TOKEN_NOT_SAVED
            band = reply.get("band") if isinstance(reply.get("band"), dict) else {}
            st.update(result="sent", last_sent=now,
                      band={"status": band.get("status") if band.get("status") in ("within", "near", "over") else "within",
                            "used": _int(band.get("used")), "size": _int(band.get("size")),
                            "over_since": _date(band.get("over_since"))},
                      renews_at=_date(reply.get("renews_at")), expired=reply.get("expired") is True,
                      accepts=[a for a in ACCEPTS if isinstance(reply.get("accepts"), list)
                               and a in reply["accepts"]])
            out: dict[str, Any] = {"result": "sent"}
            if not again:
                st["joined_as_new"] = True
                out["joined_as_new"] = True
            if "catalogue" in reply:
                from .org_catalogue import take_catalogue
                taken = take_catalogue(reply.get("catalogue"))
                st["catalogue"] = taken
                out["catalogue"] = taken
            if "catalogue2" in reply:
                # Catalogue v2, after the list it stands beside. A refusal is kept in words like
                # the list's; it never stops the list being used.
                from .org_catalogue import take_strong
                taken2 = take_strong(reply.get("catalogue2"))
                st["strong_list"] = taken2
                out["strong_list"] = taken2
            _save_state(st)
            return out
        if status == 409 and code == "token-superseded" and shown and _stored_token() == shown:
            # The plane answers 409 to a token retired under 120 s ago, and cannot tell why. Only
            # this machine can: had a send HERE rotated past the token shown (T6), org.json would no
            # longer hold it. It still does, so another copy of this machine, with the same id and
            # the same files, showed the newer token (T7/T9: a cloned disk image or a restored
            # backup). Nothing changed on the plane; at 120 s it puts the row in conflict.
            _save_state({**st, "result": "another-copy"})
            return {"result": "another-copy"}
        if status == 429 or (status == 409 and code == "token-superseded"):
            # 409 (T6): another send on this machine rotated the token first; the next tick reads it.
            _save_state({**state(), "last_try": now})
            return {"result": "too-soon"}
        if status == 401 and code == "machine-token" and not shown and again:
            # Decision E4 (T11, J4): no token at all here, and the plane knows this install id with
            # one. A new install id joins as a new machine; the old row still counts on the page.
            from . import org_report as _report
            _report.new_install_id()
            return _send(force=True, now=now, again=False)
        if status in (401, 402, 403) and code in _REFUSALS and (status == 402) == (code == "licence-lapsed"):
            # `reason`: a fixed word, read only for a 401 `unauthorized` (phase 2, S14).
            why = reply.get("reason") if status == 401 and code == "unauthorized" else None
            why = why if isinstance(why, str) and why in CODE_REASONS else None
            since = _date(reply.get("since")) if code == "licence-lapsed" or why == "expired" else None
            _save_state({**st, "result": "refused", "refusal": code,
                         **({"refusal_reason": why} if why else {}),
                         **({"refusal_since": since} if since else {})})
            return {"result": "refused", "refusal": code}
        _save_state({**st, "result": "failed"})
        return {"result": "failed"}
    except Exception:                              # noqa: BLE001 - the 15-minute check must go on
        return {"result": "failed"}


#: The refusals that keep a NEW machine out (lapse spec C3, C25): a FROZEN plane, or one over its
#: machine count for 42 days.
ENROL_REFUSED = ("licence-lapsed", "band-full")


def enrol_refused_words(code: str, st: dict[str, Any], cover: str | None = None) -> str:
    """Lapse spec §d (PROPOSED), replacing band-full's "Protection here is unchanged", which misleads
    on a managed laptop with no list: what is blocked here is said through hold.blocked_here, and
    only when no list is stored here."""
    since = _date(st.get("refusal_since"))
    if code == "licence-lapsed":
        # The machine is refused, not the licence (wording review I-2).
        reason = (f"its mcpgawk licence has lapsed, and the organisation has refused new machines "
                  f"since {since}" if since else "its mcpgawk licence has lapsed")
    else:
        reason = "the organisation already has more machines than its mcpgawk licence covers"
    lead = f"This machine could not join your organisation: {reason}."
    try:
        from . import org_ticks
        has_list = org_ticks.list_expiry() is not None
    except Exception:                              # noqa: BLE001 - say the no-list case
        has_list = False
    if has_list:
        return f"{lead} Protection here is unchanged; ask your admin."
    from . import hold
    no_list = "Until it joins it has no approved list"
    blocked = hold.blocked_here(
        f"{no_list}, so every call to an MCP server is blocked.", cover,
        at="every call to an MCP server is blocked",
        none=f"{no_list}; no call is blocked, because no guard hook is installed here (run `mcpgawk` to add it).",
        other=f"{no_list}; mcpgawk cannot say here which calls are blocked.")
    return f"{lead} {blocked} Ask your admin."


def _no_list_words(cover: str | None) -> str:
    """No list arrived: the hook blocks every call, as far as a hook is installed. The no-hook
    and cannot-say words are hold.py's (FOUNDER 7 Dec 2026, the cover rule), not new ones."""
    from . import hold
    lead = "No usable list is stored here yet"
    return hold.blocked_here(
        f"{lead}, so every call to an MCP server is blocked.", cover,
        at="every call to an MCP server is blocked",
        none=f"{lead}; no call is blocked, because no guard hook is installed here (run `mcpgawk` to add it).",
        other=f"{lead}; mcpgawk cannot say here which calls are blocked.")


def notice(*, always: bool = False, cover: str | None = None) -> str:
    """What a person should know from the last reply, in our words; "" when nothing. With
    `always` (the `org` commands) every state is said; without it (everyday `status`) only a
    refusal, an ended agreement, or a band that has been over for 28 days.

    `cover` is the caller's `status.hold_cover_here`: org mode installs no guard hook itself
    (managed_policy.py only reads managed settings), so "every call ... is blocked" is said only
    as far as a hook is installed (hold.blocked_here). None given claims "where the guard hook is
    installed"."""
    return _true_state(_notice(always=always, cover=cover), cover)


def _true_state(said: str, cover: str | None) -> str:
    """"Protection here is unchanged" is false once the stored list is past its 14 days' grace:
    every call is blocked then (licence lapse, decision 3). Said as it is instead."""
    if "Protection here is unchanged" not in said:
        return said
    from . import org_ticks
    instead = org_ticks.past_grace_words(cover)
    return said.replace("Protection here is unchanged", instead) if instead else said


def _notice(*, always: bool, cover: str | None) -> str:
    st = state()
    if st.get("result") == "refused" and st.get("refusal") in ENROL_REFUSED:
        return enrol_refused_words(str(st.get("refusal")), st, cover)
    if st.get("result") == "refused":
        return refusal_words(str(st.get("refusal")), st)
    if st.get("result") == "another-copy":
        return another_copy_words()
    if st.get("result") == "failed":
        return ("The last report to your organisation could not be reached or was not accepted; "
                "it will be tried again. Protection here is unchanged.") if always else ""
    band = st.get("band") if isinstance(st.get("band"), dict) else {}
    lines: list[str] = []
    if band.get("status") == "over":
        since = _date(band.get("over_since"))
        days = 0
        if since:
            days = int((time.time() - time.mktime(time.strptime(since, "%Y-%m-%d"))) // 86400)
        if always or days >= EVERYDAY_NOTICE_DAYS:
            lines.append(f"Your organisation is over its size band ({_int(band.get('used'))} of "
                         f"{_int(band.get('size'))})" + (f" since {since}" if since else "")
                         + ". Nothing is switched off; ask your admin to move up a band.")
    elif band.get("status") == "near" and always:
        lines.append(f"Your organisation is close to its size band ({_int(band.get('used'))} of "
                     f"{_int(band.get('size'))}).")
    cat = st.get("catalogue") if isinstance(st.get("catalogue"), dict) else {}
    if cat.get("result") == "refused":
        # A list refused ON ARRIVAL (P11, FOUNDER 2026-11-27): only its code used to be kept and
        # nothing said it, so a laptop whose clock was behind never learned why its new list did not
        # take. Said on every status: the machine may be running on an older list, or on none.
        why = str(cat.get("why") or "").strip().rstrip(".") or \
            f"its check failed ({cat.get('code') or 'no reason given'})"
        kept = cat.get("kept")
        lines.append(f"Your organisation's new approved list was refused: {why}. "
                     + (f"The list you already had (version {kept}) stays in use."
                        if isinstance(kept, int) and not isinstance(kept, bool) else
                        _no_list_words(cover)))
    if always and st.get("joined_as_new"):
        lines.append(JOINED_AS_NEW)
    if always and st.get("token_note"):
        lines.append(f"The last report went through, but this machine {st['token_note']}.")
    if st.get("expired") is True:
        lines.append("Your organisation's agreement is past its renewal date"
                     + (f" ({_date(st.get('renews_at'))})" if _date(st.get("renews_at")) else "")
                     + ". Protection here is unchanged.")
    return " ".join(lines)
