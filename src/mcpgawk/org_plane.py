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
import time
import urllib.error
import urllib.request
from typing import Any

from .safe_http import open_within_origin

SCHEME = "gawk.plane-request/1"
#: How far the approver's clock and the plane's may differ before a signed call is refused.
MAX_SKEW_S = 300
H_KEY, H_TIME, H_SIG = "X-Gawk-Approver", "X-Gawk-Time", "X-Gawk-Signature"


def request_message(method: str, path: str, ts: int, body: bytes) -> dict[str, Any]:
    """What is signed, as a payload for approval_lock's canonical signing and `verify`."""
    return {"scheme": SCHEME, "method": method.upper(), "path": path, "ts": int(ts),
            "body_sha256": hashlib.sha256(body).hexdigest()}


def encode_sig(sig: dict[str, Any]) -> str:
    return base64.b64encode(json.dumps(sig, sort_keys=True).encode("utf-8")).decode("ascii")


def decode_sig(header: str) -> Any:
    try:
        return json.loads(base64.b64decode(header or "", validate=True))
    except ValueError:
        return None


class PlaneError(Exception):
    def __init__(self, status: int, code: str, detail: str = ""):
        super().__init__(f"{status} {code} {detail}".strip())
        self.status, self.code, self.detail = status, code, detail


def call(plane: str, method: str, path: str, *, signer: Any, key_id: str,
         body: dict[str, Any] | None = None, now: float | None = None) -> dict[str, Any]:
    """One signed call to the plane. Raises PlaneError on a refusal or an unreadable reply."""
    raw = json.dumps(body).encode("utf-8") if body is not None else b""
    ts = int(time.time() if now is None else now)
    sig = signer.sign(request_message(method, path, ts, raw))
    headers = {H_KEY: key_id, H_TIME: str(ts), H_SIG: encode_sig(sig),
               "User-Agent": "mcpgawk-org-approver"}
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
        raise PlaneError(status, str(doc.get("error") or "refused"), str(doc.get("detail") or ""))
    return doc
