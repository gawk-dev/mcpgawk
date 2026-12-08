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
    "band-full": "Your organisation is over its size band and has stopped taking new machines, so "
                 "this one was not added. Protection here is unchanged; ask your admin.",
    "agreement-ended": "Your organisation's agreement has ended, so reports are no longer taken. "
                       "Protection here is unchanged.",
    "unauthorized": "The organisation key this machine joined with is no longer accepted (revoked "
                    "or expired). Ask your admin for a new one and run `mcpgawk org join` again.",
    "machine-token": "Your organisation's page does not recognise this machine any more. Run "
                     "`mcpgawk org leave` and join again.",
}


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
    off, too-soon, no-plane, sent, refused, failed.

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
    return out


def _send(*, force: bool, now: float | None) -> dict[str, Any]:
    now = time.time() if now is None else now
    try:
        if os.environ.get(OFF_ENV):
            return {"result": "off"}
        from . import org, org_report
        chosen = org.joined()
        if chosen is None:
            # D3 (FOUNDER 2026-11-22; built 2026-11-24): a MANAGED laptop joins by itself. Its consent
            # is the organisation's, given through device management, which wrote the enrolment key
            # into the ROOT-OWNED anchor. An unmanaged laptop still joins only when a person says so.
            key = managed_enrolment_key()
            if key:
                org.join(key, via="device-management")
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
                                  member=str(chosen.get("member") or ""),
                                  checks=org.sends_checks(chosen),
                                  # The first report after a plane learns them sends none.
                                  unchecked=(org.sends_unchecked(chosen)
                                             and plane_accepts("unchecked", st)))
        headers = {"Authorization": f"Bearer {chosen['key']}", "Content-Type": "application/json",
                   "User-Agent": "mcpgawk-org"}
        if chosen.get("machine_token"):
            headers["X-Gawk-Machine-Token"] = str(chosen["machine_token"])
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
            token = reply.get("machine_token")
            if isinstance(token, str) and 32 <= len(token) <= 200 and not chosen.get("machine_token"):
                org.remember(machine_token=token)
            band = reply.get("band") if isinstance(reply.get("band"), dict) else {}
            st.update(result="sent", last_sent=now,
                      band={"status": band.get("status") if band.get("status") in ("within", "near", "over") else "within",
                            "used": _int(band.get("used")), "size": _int(band.get("size")),
                            "over_since": _date(band.get("over_since"))},
                      renews_at=_date(reply.get("renews_at")), expired=reply.get("expired") is True,
                      accepts=[a for a in ACCEPTS if isinstance(reply.get("accepts"), list)
                               and a in reply["accepts"]])
            out: dict[str, Any] = {"result": "sent"}
            if "catalogue" in reply:
                from .org_catalogue import take_catalogue
                taken = take_catalogue(reply.get("catalogue"))
                st["catalogue"] = taken
                out["catalogue"] = taken
            _save_state(st)
            return out
        if status == 429:
            _save_state({**state(), "last_try": now})
            return {"result": "too-soon"}
        if status in (401, 403) and code in _REFUSALS:
            _save_state({**st, "result": "refused", "refusal": code})
            return {"result": "refused", "refusal": code}
        _save_state({**st, "result": "failed"})
        return {"result": "failed"}
    except Exception:                              # noqa: BLE001 - the 15-minute check must go on
        return {"result": "failed"}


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
    if st.get("result") == "refused":
        return _REFUSALS.get(str(st.get("refusal")), "")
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
    if st.get("expired") is True:
        lines.append("Your organisation's agreement is past its renewal date"
                     + (f" ({_date(st.get('renews_at'))})" if _date(st.get("renews_at")) else "")
                     + ". Protection here is unchanged.")
    return " ".join(lines)
