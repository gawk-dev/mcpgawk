"""`mcpgawk org login --plane URL`: an approver signs in through the company's identity provider
(docs/spec-oidc-approver-sign-in-2026-12-11.md section 4, slice c).

Sign-in is a second requirement beside the approver key, never instead of it (spec section 2): this
module never makes, unlocks, exports or replaces a key (N2). Every request to the plane here is
signed with the approver key, so the passphrase is still asked.

The flow, in order:
  1. Ask the plane which provider it uses (`GET /api/org/oidc`, public).
  2. ISSUER TRUST, before the passphrase: the plane is never trusted for content. The provider must
     be the one in the organisation anchor's `oidc` block (root-owned, from device management).
     With no block, the provider's host is shown and the person is asked once; the answer is
     remembered. A plane that later names another provider is refused, naming both (case 17).
  3. Unlock the approver key; ask the plane for a sign-in nonce (`POST /api/org/session/start`).
  4. Authorisation code + PKCE on a loopback port, as a public client: no client secret is ever on
     a laptop. `max_age=0` asks the provider to authenticate the person now (case 15); the plane
     refuses a token whose `auth_time` is older than 15 minutes whatever the provider did.
  5. Exchange the code for an ID token and post it to the plane inside a signed request
     (`POST /api/org/session`): holds the key, and is this person, in one request.
  6. Keep nothing but the session's handle and expiry (the plane's answer), in an owner-only file,
     never the Keychain. The tokens and the code are never written anywhere. The handle goes in a
     signed header on every later request (org_plane.call): a copied key does not have it (N6).

There is no device flow in this build: a device-flow token carries no nonce, and the plane requires
one (N9).

Not loaded by the agent hook. Refused in an agent session and without a terminal by the caller
(cli._org, history.approval_blocked_reason), before anything here runs (N7, case 14).
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

from . import org_plane
from .safe_http import https_or_this_machine, open_within_origin

#: `groups` asks the provider for the claim the plane reads the approver group from.
SCOPE = "openid email groups"
#: How long the person has to finish in the browser.
WAIT_S = 300.0
SIGN_IN_FILE = "sign-in.json"


class LoginError(Exception):
    """Sign-in did not happen; the message is the whole sentence to print."""


# ── what this machine remembers: the provider per plane, and a session's expiry ─────────────────

def _file(store_path: str) -> Path:
    from .org_approver import approver_dir
    return approver_dir(store_path) / SIGN_IN_FILE


def remembered(store_path: str) -> dict[str, Any]:
    try:
        doc = json.loads(_file(store_path).read_text(encoding="utf-8"))
        return doc if isinstance(doc, dict) else {}
    except (OSError, ValueError):
        return {}


def _remember(store_path: str, plane: str, **fields: Any) -> None:
    p = _file(store_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    doc = remembered(store_path)
    plane = plane.rstrip("/")                       # one plane, with or without the closing slash
    entry = dict(doc.get(plane) or {})
    entry.update(fields)
    doc[plane] = {k: v for k, v in entry.items() if v is not None}
    tmp = p.with_name(p.name + f".{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, sort_keys=True)
    os.replace(tmp, p)


def handle(store_path: str, plane: str, *, now: float | None = None) -> str | None:
    """The session handle kept for this plane, while the session has not ended by this clock."""
    entry = remembered(store_path).get(plane.rstrip("/"))
    if not isinstance(entry, dict) or not isinstance(entry.get("handle"), str):
        return None
    t = time.time() if now is None else now
    return entry["handle"] if float(entry.get("expires") or 0) > t else None


def forget(store_path: str, plane: str) -> None:
    """Drop the handle and the expiry (the session is gone); the provider agreed to is kept."""
    if isinstance(remembered(store_path).get(plane.rstrip("/")), dict):
        _remember(store_path, plane, handle=None, expires=None)


def _plane_post(plane: str, path: str, body: dict[str, Any]) -> tuple[int, Any]:
    req = urllib.request.Request(plane.rstrip("/") + path, data=json.dumps(body).encode("utf-8"), method="POST",
                                 headers={"Content-Type": "application/json", "Accept": "application/json",
                                          "User-Agent": "mcpgawk-org-approver"})
    try:
        with open_within_origin(req, timeout=10, what="the plane") as resp:
            status, raw = resp.status, resp.read(65536)
    except urllib.error.HTTPError as exc:
        status, raw = exc.code, exc.read(65536) if exc.fp else b""
    try:
        return status, json.loads(raw or b"null")
    except ValueError:
        return status, None


def plane_says_live(plane: str, session: str, *, post: Callable[[str, str, dict[str, Any]], tuple[int, Any]]
                    | None = None) -> bool | None:
    """Ask the plane whether this handle still opens a session (`org login --status`). None: it
    could not be reached (or is a plane from before it answered this)."""
    try:
        status, doc = (post or _plane_post)(plane, "/api/org/session/check", {"session": session})
    except (OSError, ValueError):
        return None
    if status != 200 or not isinstance(doc, dict) or not isinstance(doc.get("live"), bool):
        return None
    return bool(doc["live"])


# ── http ─────────────────────────────────────────────────────────────────────────────────────────

def _get(url: str) -> tuple[int, Any]:
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "mcpgawk-org-approver"})
    try:
        with open_within_origin(req, timeout=30, what="sign-in") as resp:
            status, raw = resp.status, resp.read(1024 * 1024)
    except urllib.error.HTTPError as exc:
        status, raw = exc.code, exc.read(65536) if exc.fp else b""
    try:
        return status, json.loads(raw or b"null")
    except ValueError:
        return status, None


def _post_form(url: str, form: dict[str, str]) -> tuple[int, Any]:
    req = urllib.request.Request(url, data=urllib.parse.urlencode(form).encode("ascii"), method="POST",
                                 headers={"Content-Type": "application/x-www-form-urlencoded",
                                          "Accept": "application/json", "User-Agent": "mcpgawk-org-approver"})
    try:
        with open_within_origin(req, timeout=30, what="the identity provider") as resp:
            status, raw = resp.status, resp.read(1024 * 1024)
    except urllib.error.HTTPError as exc:
        status, raw = exc.code, exc.read(65536) if exc.fp else b""
    try:
        return status, json.loads(raw or b"null")
    except ValueError:
        return status, None


def _plane_get(plane: str, path: str) -> tuple[int, Any]:
    return _get(plane.rstrip("/") + path)


def _host(url: str) -> str:
    try:
        return urllib.parse.urlsplit(url).netloc or url
    except ValueError:
        return url


# ── steps 1 and 2 ───────────────────────────────────────────────────────────────────────────────

def plane_provider(plane: str, plane_get: Callable[[str, str], tuple[int, Any]] = _plane_get) -> dict[str, str]:
    """What the plane says its provider is: {"issuer", "client_id", "mode"}."""
    status, doc = plane_get(plane, "/api/org/oidc")
    # APPROVED wording (FOUNDER 11 Dec 2026) (both sentences)
    if status == 404:
        raise LoginError("this plane does not offer company sign-in (it runs an earlier mcpgawk). "
                         "Nothing changed.")
    if (status != 200 or not isinstance(doc, dict) or doc.get("mode") in (None, "off")
            or not isinstance(doc.get("issuer"), str) or not isinstance(doc.get("client_id"), str)):
        raise LoginError("this plane does not use company sign-in. Nothing changed.")
    return {"issuer": doc["issuer"], "client_id": doc["client_id"], "mode": str(doc["mode"])}


def trust_provider(plane: str, said: dict[str, str], store_path: str, *, anchor_oidc: dict[str, str] | None,
                   ask: Callable[[str], str]) -> None:
    """Step 2. Raises LoginError unless the provider the plane names is the trusted one."""
    issuer, client_id = said["issuer"], said["client_id"]
    if not https_or_this_machine(issuer):
        # APPROVED wording (FOUNDER 11 Dec 2026)
        raise LoginError(f"the plane names an identity provider that is not an https address "
                         f"({issuer}). Tell your administrator. Nothing changed.")
    if anchor_oidc is not None:
        if anchor_oidc.get("problem"):
            # APPROVED wording (FOUNDER 11 Dec 2026)
            raise LoginError(f"this machine's organisation anchor, which names the identity provider "
                             f"to trust, cannot be used ({anchor_oidc['problem']}). Ask your "
                             f"administrator to correct it. Nothing changed.")
        if (anchor_oidc["issuer"], anchor_oidc["client_id"]) != (issuer, client_id):
            # Case 17. APPROVED wording (FOUNDER 11 Dec 2026)
            raise LoginError(f"the plane names identity provider {issuer} (client ID {client_id}), and "
                             f"your organisation's anchor names {anchor_oidc['issuer']} (client ID "
                             f"{anchor_oidc['client_id']}). Sign-in goes only to the one in the "
                             f"anchor. Nothing changed. Tell your administrator.")
        return
    known = remembered(store_path).get(plane.rstrip("/")) or {}
    if known.get("issuer"):
        if (known["issuer"], known.get("client_id")) != (issuer, client_id):
            # Case 17. APPROVED wording (FOUNDER 11 Dec 2026)
            raise LoginError(f"the plane now names identity provider {issuer} (client ID {client_id}), "
                             f"and you agreed to {known['issuer']} (client ID {known.get('client_id')}) "
                             f"for this plane. Nothing changed. Check with your administrator before "
                             f"signing in anywhere else.")
        return
    # APPROVED wording (FOUNDER 11 Dec 2026)
    answer = ask(f"This plane signs approvers in through {_host(issuer)}.\n"
                 f"Is that your organisation's sign-in page? You are asked once for this plane. [y/N] ")
    if answer.strip().lower() not in ("y", "yes"):
        raise LoginError("not signed in. Sign-in goes ahead only after you confirm the identity provider. "
                         "Nothing changed.")  # APPROVED wording (FOUNDER 11 Dec 2026)
    _remember(store_path, plane, issuer=issuer, client_id=client_id)


def discover(issuer: str, get: Callable[[str], tuple[int, Any]] = _get) -> dict[str, str]:
    status, doc = get(issuer.rstrip("/") + "/.well-known/openid-configuration")
    ok = (status == 200 and isinstance(doc, dict) and doc.get("issuer") == issuer
          and all(isinstance(doc.get(k), str) and https_or_this_machine(doc[k])
                  for k in ("authorization_endpoint", "token_endpoint")))
    if not ok:
        # APPROVED wording (FOUNDER 11 Dec 2026)
        raise LoginError(f"the identity provider at {_host(issuer)} could not be read, or does not "
                         f"describe itself as {issuer}. Check your connection and try again; if it happens "
                         f"again, tell your administrator. Nothing changed.")
    return {"authorization_endpoint": doc["authorization_endpoint"], "token_endpoint": doc["token_endpoint"]}


# ── steps 3 to 6 ────────────────────────────────────────────────────────────────────────────────

def _listen(ports: tuple[int, ...], captured: dict[str, Any], done: threading.Event) -> Any:
    from .loopback import LoopbackHTTPServer
    from .oauth_login import _callback_handler     # the handler only: no MCP SDK flow is used here
    handler = _callback_handler(captured, done)
    for port in ports:
        try:
            return LoopbackHTTPServer(("127.0.0.1", port), handler)
        except OSError:
            continue
    # APPROVED wording (FOUNDER 11 Dec 2026)
    raise LoginError(f"none of the sign-in ports ({', '.join(map(str, ports))}) is free on this "
                     f"machine. Close the program using them and try again. Nothing changed.")


def _open_browser(url: str) -> None:
    import webbrowser
    webbrowser.open(url)


def login(plane: str, store_path: str, *, unlock: Callable[[], tuple[Any, str]], ask: Callable[[str], str],
          say: Callable[[str], None], anchor_oidc: dict[str, str] | None = None,
          open_browser: Callable[[str], Any] = _open_browser, call: Callable[..., dict[str, Any]] | None = None,
          plane_get: Callable[[str, str], tuple[int, Any]] = _plane_get,
          get: Callable[[str], tuple[int, Any]] = _get,
          post_form: Callable[[str, dict[str, str]], tuple[int, Any]] = _post_form,
          ports: tuple[int, ...] | None = None, wait_s: float = WAIT_S) -> dict[str, Any]:
    """The whole sign-in. Returns the plane's answer ({"expires", "email", maybe "moved_from"}).
    Raises LoginError (a sentence), org_plane.PlaneError, OSError."""
    call = call or org_plane.call
    if ports is None:
        from .oauth_login import CALLBACK_PORTS
        ports = CALLBACK_PORTS
    said = plane_provider(plane, plane_get)
    trust_provider(plane, said, store_path, anchor_oidc=anchor_oidc, ask=ask)
    endpoints = discover(said["issuer"], get)
    signer, key_id = unlock()
    started = call(plane, "POST", "/api/org/session/start", signer=signer, key_id=key_id, body={})
    nonce = started.get("nonce")
    if not isinstance(nonce, str) or not nonce or started.get("issuer") != said["issuer"]:
        raise LoginError("the plane did not start a sign-in. Try again; if it happens again, tell your "
                         "administrator. Nothing changed.")   # APPROVED wording (FOUNDER 11 Dec 2026)

    captured: dict[str, Any] = {}
    done = threading.Event()
    server = _listen(ports, captured, done)
    redirect = f"http://127.0.0.1:{server.server_address[1]}/callback"
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode()
    state = secrets.token_urlsafe(24)
    url = endpoints["authorization_endpoint"] + ("&" if "?" in endpoints["authorization_endpoint"] else "?") + \
        urllib.parse.urlencode({"response_type": "code", "client_id": said["client_id"], "redirect_uri": redirect,
                                "scope": SCOPE, "state": state, "nonce": nonce, "code_challenge": challenge,
                                "code_challenge_method": "S256", "max_age": "0"})
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # APPROVED wording (FOUNDER 11 Dec 2026)
        say(f"Opening {_host(said['issuer'])} in your browser to sign you in. If it does not open, "
            f"go to:\n  {url}")
        open_browser(url)
        if not done.wait(wait_s):
            # APPROVED wording (FOUNDER 11 Dec 2026)
            raise LoginError("not signed in. The browser sign-in was not finished in time. Nothing changed.")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    if captured.get("error") or not captured.get("code"):
        # APPROVED wording (FOUNDER 11 Dec 2026)
        raise LoginError(f"not signed in. The identity provider answered "
                         f"{captured.get('error') or 'with no code'}. Nothing changed.")
    if not secrets.compare_digest(str(captured.get("state") or ""), state):
        # APPROVED wording (FOUNDER 11 Dec 2026)
        raise LoginError("not signed in. The browser returned an answer for a different sign-in attempt. "
                         "Start again. Nothing changed.")
    status, doc = post_form(endpoints["token_endpoint"], {
        "grant_type": "authorization_code", "code": captured["code"], "redirect_uri": redirect,
        "client_id": said["client_id"], "code_verifier": verifier})
    token = doc.get("id_token") if isinstance(doc, dict) else None
    if status != 200 or not isinstance(token, str) or not token:
        # APPROVED wording (FOUNDER 11 Dec 2026)
        raise LoginError(f"not signed in. The identity provider did not hand over a sign-in token "
                         f"(HTTP {status}). Nothing changed.")
    got = call(plane, "POST", "/api/org/session", signer=signer, key_id=key_id,
               body={"id_token": token, "nonce": nonce})
    # Only the session's handle and expiry are kept (an owner-only file; never the Keychain). The
    # token, the code and the verifier go out of scope here, unwritten.
    _remember(store_path, plane, expires=float(got.get("expires") or 0),
              handle=got.get("session") if isinstance(got.get("session"), str) else None)
    return {k: v for k, v in got.items() if k != "session"}


def logout(plane: str, store_path: str, signer: Any, key_id: str, *,
           call: Callable[..., dict[str, Any]] | None = None) -> int:
    try:
        got = (call or org_plane.call)(plane, "DELETE", "/api/org/session", signer=signer, key_id=key_id)
    finally:
        forget(store_path, plane)           # whatever the plane said, this machine keeps no handle
    return int(got.get("ended") or 0)


def status_lines(store_path: str, *, now: float | None = None,
                 check: Callable[[str, str], bool | None] | None = None) -> list[str]:
    """`mcpgawk org login --status`: what this machine remembers, checked with each plane when
    `check` is given (the command gives `plane_says_live`). A session the plane says is gone
    (revoked, or ended elsewhere) has its handle deleted here."""
    t = time.time() if now is None else now
    out = []
    for plane, entry in sorted(remembered(store_path).items()):
        if not isinstance(entry, dict):
            continue
        exp = float(entry.get("expires") or 0)
        live = (check(plane, str(entry["handle"])) if check and exp > t and entry.get("handle") else True)
        if live is False:
            forget(store_path, plane)
            # APPROVED wording (FOUNDER 11 Dec 2026)
            out.append(f"{plane}: not signed in: the plane has ended that sign-in. "
                       f"`mcpgawk org login --plane {plane}` signs you in.")
            continue
        # APPROVED wording (FOUNDER 11 Dec 2026) (the three lines)
        if exp > t and entry.get("handle"):
            unasked = " The plane could not be reached, so this may be out of date." if live is None else ""
            out.append(f"{plane}: signed in until {org_plane.local_time(exp)} "
                       f"(through {_host(str(entry.get('issuer') or ''))}).{unasked}")
        else:
            out.append(f"{plane}: not signed in. `mcpgawk org login --plane {plane}` signs you in.")
    # APPROVED wording (FOUNDER 11 Dec 2026)
    return out or ["Not signed in to any plane. `mcpgawk org login --plane URL` signs you in."]
