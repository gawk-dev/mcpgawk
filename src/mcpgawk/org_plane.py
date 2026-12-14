"""The approver's side of talking to the organisation plane (W5a; docs/w5a-plane-contract-2026-11-24.md).

FOUNDER 2026-11-24 "Sign with approval key": every approver call to the plane is signed with the
approver's own key. The plane checks it against the organisation's public keys. There is no admin token.

`request_message` is THE ONE definition of what is signed. The plane (gawk_platform.plane.app) imports
it from here, so the two sides cannot drift.

Not loaded by the agent hook. Runs on the approver's machine, never on a managed laptop's hot path.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import time
import urllib.error
import urllib.request
from typing import Any

from .safe_http import open_within_origin

SCHEME = "gawk.plane-request/1"
#: How far the approver's clock and the plane's may differ before a signed call is refused.
MAX_SKEW_S = 300
H_KEY, H_TIME, H_SIG = "X-Gawk-Approver", "X-Gawk-Time", "X-Gawk-Signature"
#: Sent with every signed call and inside the signed string (docs/spec-oidc-approver-sign-in-2026-12-11.md
#: section 4, "Replay"): the plane takes each one once, so a captured request cannot be sent again.
H_NONCE = "X-Gawk-Nonce"
#: The approver's session handle (oidc spec section 4, amended 11 Dec 2026): handed out by the plane
#: at sign-in, sent with every signed call and inside the signed string. A copied key and passphrase
#: do not have it (N6).
H_SESSION = "X-Gawk-Session"
#: A handle: 256 bits as base64url without padding.
SESSION_RE = re.compile(r"^[A-Za-z0-9_-]{43,86}$")
#: What the plane accepts as a nonce: base64url without padding, 128 bits at least.
NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{22,64}$")
#: How long the plane remembers a nonce: 15 minutes. A request stamped MAX_SKEW_S ahead of the
#: plane's clock still verifies 2 x MAX_SKEW_S (10 minutes) after it first arrives; the rest is margin.
NONCE_KEEP_S = 900
#: What a plane says, in its unauthenticated /health reply's `accepts`, when it takes a nonce (the
#: mechanism of org_send.plane_accepts, FOUNDER 8 Dec 2026). A plane from before the nonce says
#: nothing, and verifies only the earlier string: sent a nonce, it would refuse every call.
CAP_NONCE = "nonce"
#: ...and when it takes the session handle (H_SESSION) inside the signed string.
CAP_SESSION = "session"
#: plane address -> what it said it accepts. This process only: a file would outlive a plane upgrade.
_ACCEPTS: dict[str, frozenset[str]] = {}


def plane_accepts(plane: str, what: str) -> bool:
    """Whether this plane's /health reply lists `what`."""
    return what in accepted_by(plane)


def accepted_by(plane: str) -> frozenset[str]:
    """What this plane's /health reply says it accepts. Asked once per process and plane, with no
    approver header on the question. A readable reply that names no `accepts` is a plane from
    before the nonce: it accepts nothing new, and that is remembered.

    A question that FAILS (no answer, an error status, a refused redirect, an unreadable reply)
    raises OSError and is not remembered: every plane has had /health since it was built, so a
    failed question is a failed plane call, and the caller says "could not reach the plane". It
    is never read as "no nonce": since 0.1.105 the plane refuses that with "update mcpgawk",
    which is wrong for a current mcpgawk whose question failed once (0.1.105 proof table)."""
    base = plane.rstrip("/")
    if base not in _ACCEPTS:
        req = urllib.request.Request(base + "/health", headers={"User-Agent": "mcpgawk-org-approver"})
        with open_within_origin(req, timeout=30, what="the plane") as resp:   # OSError propagates
            raw = resp.read(65536)
        try:
            doc = json.loads(raw or b"{}")
        except ValueError:
            doc = None
        if not isinstance(doc, dict):
            # APPROVED (FOUNDER 14 Dec 2026, release 0.1.105 words d4).
            raise OSError("the plane's health reply could not be read")
        got = doc.get("accepts")
        _ACCEPTS[base] = frozenset(x for x in got if isinstance(x, str)) if isinstance(got, list) else frozenset()
    return _ACCEPTS[base]


def new_nonce() -> str:
    """128 random bits, as 22 base64url characters."""
    return secrets.token_urlsafe(16)


def request_message(method: str, path: str, ts: int, body: bytes, nonce: str | None = None,
                    session: str | None = None) -> dict[str, Any]:
    """What is signed, as a payload for approval_lock's canonical signing and `verify`.

    With no nonce this is exactly the string an mcpgawk from before the nonce signed (the plane
    still verifies those for now; see `_approver` in gawk_platform.plane.app)."""
    msg: dict[str, Any] = {"scheme": SCHEME, "method": method.upper(), "path": path, "ts": int(ts),
                           "body_sha256": hashlib.sha256(body).hexdigest()}
    if nonce is not None:
        msg["nonce"] = nonce
    if session is not None:
        msg["session"] = session
    return msg


def encode_sig(sig: dict[str, Any]) -> str:
    return base64.b64encode(json.dumps(sig, sort_keys=True).encode("utf-8")).decode("ascii")


def decode_sig(header: str) -> Any:
    try:
        return json.loads(base64.b64decode(header or "", validate=True))
    except ValueError:
        return None


def local_time(ts: float) -> str:
    """A time as this machine's local time with its UTC offset, e.g. 2026-12-09 14:03 +0000. The
    one format for a moment, on the plane (plane/events_cli.local_time is this) and on the
    approver's machine. The offset, not a zone name: Windows names zones in long words."""
    from datetime import datetime
    return datetime.fromtimestamp(ts).astimezone().strftime("%Y-%m-%d %H:%M %z")


def sign_in_words(plane: str) -> str:
    """The one instruction for an approver the plane refused for want of a sign-in (oidc spec case
    5), with the plane's real address. Printed alone: no command name, no error code.
    APPROVED wording (FOUNDER 11 Dec 2026)."""
    return (f"This plane requires company sign-in. Run `mcpgawk org login --plane {plane}`, "
            f"then try again.")


def _session_handle(plane: str) -> str | None:
    """The handle `mcpgawk org login` kept for this plane, while this machine's clock says the
    session still runs. None when there is none (or the store cannot be read)."""
    try:
        from . import history, org_login
        return org_login.handle(history.default_path(), plane)
    except Exception:   # noqa: BLE001 (no handle is never worse than an unreadable one)
        return None


def _forget_session(plane: str) -> None:
    try:
        from . import history, org_login
        org_login.forget(history.default_path(), plane)
    except Exception:   # noqa: BLE001
        pass


class PlaneError(Exception):
    def __init__(self, status: int, code: str, detail: str = "", doc: dict[str, Any] | None = None):
        super().__init__(f"{status} {code} {detail}".strip())
        self.status, self.code, self.detail = status, code, detail
        #: The refusal's whole reply, for a field beside `error` and `detail` (W55: `missing`).
        self.doc = doc if isinstance(doc, dict) else {}


def call(plane: str, method: str, path: str, *, signer: Any, key_id: str,
         body: dict[str, Any] | None = None, now: float | None = None) -> dict[str, Any]:
    """One signed call to the plane. Raises PlaneError on a refusal or an unreadable reply."""
    raw = json.dumps(body).encode("utf-8") if body is not None else b""
    ts = int(time.time() if now is None else now)
    # A nonce only to a plane that says it takes one: an older plane verifies the earlier string.
    accepts = accepted_by(plane)                      # one question, whatever it answers
    nonce = new_nonce() if CAP_NONCE in accepts else None
    # The session handle this machine keeps for this plane (`mcpgawk org login`), under the same rule.
    session = _session_handle(plane) if CAP_SESSION in accepts else None
    sig = signer.sign(request_message(method, path, ts, raw, nonce, session))
    headers = {H_KEY: key_id, H_TIME: str(ts), H_SIG: encode_sig(sig),
               "User-Agent": "mcpgawk-org-approver"}
    if nonce is not None:
        headers[H_NONCE] = nonce
    if session is not None:
        headers[H_SESSION] = session
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(plane.rstrip("/") + path, data=raw if body is not None else None,
                                 headers=headers, method=method.upper())
    # S3: never to another origin. urllib followed a GET to any host with the signature headers,
    # which a receiver could replay for MAX_SKEW_S. A refused redirect raises RedirectRefused (an
    # OSError, not a PlaneError: the plane did not refuse anything); the CLI says it in words.
    try:
        with open_within_origin(req, timeout=30, what="the plane") as resp:  # a plane the approver named
            status, reply = resp.status, resp.read(4 * 1024 * 1024)
    except urllib.error.HTTPError as exc:
        status, reply = exc.code, exc.read(65536)
    try:
        doc = json.loads(reply or b"{}")
    except ValueError:
        raise PlaneError(status, "unreadable-reply") from None
    if status != 200 or not isinstance(doc, dict):
        doc = doc if isinstance(doc, dict) else {}
        if doc.get("error") == "sign-in-required" and session is not None:
            # The plane says this session is gone (revoked, expired, signed out elsewhere): the
            # handle is of no further use, so this machine stops keeping it.
            _forget_session(plane)
        raise PlaneError(status, str(doc.get("error") or "refused"), str(doc.get("detail") or ""),
                         doc=doc)
    return doc
