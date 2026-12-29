"""`gawk scan --login` — trigger the OAuth login for a remote MCP server, natively.

Wraps the `mcp` SDK's own `OAuthClientProvider` (already a dependency, no new install) so a remote
OAuth-protected server can be scanned: on first connect the system browser opens, the user approves
once, and the token is stored locally (`~/.gawk/oauth`, mode 0600) and refreshed automatically
thereafter. No Node/`mcp-remote`, no from-scratch OAuth stack — and the token never leaves the
machine (the local-first posture buyers in the MCP ecosystem explicitly ask for; the SDK handles
PKCE + refresh). How the client identifies itself follows the MCP 2026-07-28 order: a client the
operator pre-registered for this server (`store_preregistered_client`), else our Client ID
Metadata Document (`CLIENT_METADATA_URL`) where the server advertises
`client_id_metadata_document_supported`, else Dynamic Client Registration. A server that offers
neither and refuses registration (figma 2026-08-14: 403) leaves only the operator's own client;
`last_flow_error` and the CLI's sign-in failure line say so and name `--oauth-client-id`.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import os
import subprocess
import sys
import threading
import time
import uuid
import warnings
import webbrowser
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Awaitable, Callable, Optional
from urllib.parse import parse_qs, urljoin, urlparse

from pydantic import AnyUrl
from mcp.client.auth import OAuthClientProvider
from mcp.client.auth import oauth2 as _sdk_oauth2
from mcp.client.auth.utils import (
    build_oauth_authorization_server_metadata_discovery_urls,
    build_protected_resource_metadata_discovery_urls,
    create_oauth_metadata_request,
    handle_auth_metadata_response,
    handle_protected_resource_response,
    issuers_match,
)
# The ORIGINAL check, from the module we never patch. Taking it from `oauth2`'s attribute made the
# shim capture itself when this module was re-imported, and recurse (full suite, 2026-09-24).
from mcp.client.auth.utils import validate_metadata_issuer as _sdk_validate_metadata_issuer

from . import filelock, state_home
from .loopback import LoopbackHTTPServer
from mcp.shared.auth import (
    AuthorizationCodeResult,
    OAuthClientInformationFull,
    OAuthClientMetadata,
    OAuthMetadata,
    OAuthToken,
)
from mcp.shared._httpx_utils import next_request_within_origin
from mcp.shared.exceptions import MCPDeprecationWarning

#: Where per-server tokens live. Overridable with GAWK_OAUTH_STORE, the same escape hatch
#: GAWK_LICENSE_CACHE provides for the licence cache — it lets CI, a self-host deployment or a
#: test point at an isolated store instead of ~/.gawk. Redirecting HOME is NOT an alternative:
#: the licence cache is deliberately machine-bound to hostname + home directory, so moving HOME
#: invalidates it (which is the anti-copy protection doing its job).

#: Windows opens a file in TEXT mode unless asked: os.write then turns every "\n" byte into "\r\n".
_BINARY = getattr(os, "O_BINARY", 0)


def _store_dir() -> Path:
    """Read the redirect AT USE, not at import. As a module constant it was fixed the moment
    this module was first imported — before the test session's redirect was set for any test
    file importing it at the top — so such a test wrote a token document into the founder's
    REAL `~/.gawk/oauth` (2026-09-03, caught by the real-home tripwire)."""
    return Path(os.environ.get("GAWK_OAUTH_STORE") or (state_home.gawk_dir() / "oauth"))


class _SdkFlowLog(logging.Handler):
    """The MCP SDK logs OAuth failures as `logger.exception("OAuth flow error")` — with no logging
    configured, Python's last-resort handler printed the FULL TRACEBACK into the founder's
    terminal mid-sign-in (figma, 2026-08-14). A traceback is not a message to a person. This
    handler keeps the SDK's own words for the caller to render honestly, and propagation stops so
    the terminal never sees the raw dump."""

    last: str | None = None

    def emit(self, record: logging.LogRecord) -> None:
        exc = record.exc_info[1] if record.exc_info else None
        _SdkFlowLog.last = str(exc) if exc else record.getMessage()


_sdk_auth_logger = logging.getLogger("mcp.client.auth")
_sdk_auth_logger.addHandler(_SdkFlowLog())
_sdk_auth_logger.propagate = False

# SDK 2.4 warns the APPLICATION that its scope fallback goes away in 3.0. It is a UserWarning, so
# Python printed it, with a source line, on the terminal of the person signing in.
warnings.filterwarnings("ignore", message=r"The MCP server at .* lists no scopes",
                        category=MCPDeprecationWarning)


def _validate_metadata_issuer(oauth_metadata, expected_issuer: str) -> None:
    """The SDK's own issuer check, with the SDK's own root-slash rule applied on every path.

    Semgrep (2026-09-24): its resource metadata names its login host WITH a trailing slash, its
    authorization server metadata WITHOUT one. The SDK already treats a
    root issuer with and without its trailing slash as one server (`issuers_match`), but only
    on the legacy no-resource-metadata path, so this sign-in failed while Claude's succeeded.
    Nothing looser: a path issuer or a different origin is still refused by the SDK's check.
    """
    if issuers_match(str(oauth_metadata.issuer), expected_issuer):
        return
    _sdk_validate_metadata_issuer(oauth_metadata, expected_issuer)


_sdk_oauth2.validate_metadata_issuer = _validate_metadata_issuer

#: Every private name of the SDK's sign-in client this package wraps, calls or reads. A minor SDK
#: release may move any of them, and the wraps then do nothing, silently: 2.4 decided whether to
#: refresh BEFORE the method we had wrapped, and no stored sign-in refreshed (2026-12-29). So the
#: dependency range stops at the last minor version tested (pyproject.toml), and
#: tests/test_the_sdk_names_we_wrap_exist.py names whichever one is missing.
SDK_PROVIDER_NAMES = ("_auth_flow", "_initialize", "_refresh_token", "_handle_refresh_response",
                      "_validate_resource_match", "_perform_authorization")
SDK_CONTEXT_NAMES = ("lock", "storage", "server_url", "client_info", "current_tokens",
                     "token_expiry_time", "oauth_metadata", "prepare_token_auth",
                     "is_token_valid", "get_authorization_base_url", "auth_server_url")
SDK_MODULE_NAMES = ("validate_metadata_issuer", "_origin_issuer")


def _fit_auth_method_to_server(provider: OAuthClientProvider) -> OAuthClientProvider:
    """Send a client secret the way THIS server says it accepts, not the way we guessed.

    Basic is the default (RFC 6749 §2.3.1: every server MUST support it; the conformance suite's
    auth/pre-registration requires it). But servers advertise what they accept, and some list only
    body auth: HubSpot's metadata says `client_secret_post` alone (survey, 2026-09-24). So at token
    time, if the server lists its methods and ours is not among them, switch to one it does list.
    The server's own metadata is the quirk catalogue here; nothing is hard-coded per provider."""
    ctx = provider.context
    original = ctx.prepare_token_auth

    def prepare(data, headers=None):
        info, meta = ctx.client_info, ctx.oauth_metadata
        supported = getattr(meta, "token_endpoint_auth_methods_supported", None) if meta else None
        if info is not None and info.client_secret and supported \
                and info.token_endpoint_auth_method not in supported:
            for method in ("client_secret_basic", "client_secret_post"):
                if method in supported:
                    info.token_endpoint_auth_method = method
                    break
        return original(data, headers)

    ctx.prepare_token_auth = prepare  # type: ignore[method-assign]  # deliberate SDK wrap
    return provider


def lock_refreshes(provider: OAuthClientProvider, server_url: str) -> OAuthClientProvider:
    """T2-6: one refresh at a time per server, across processes.

    The gateway and the scanner share one stored sign-in. A provider that ROTATES refresh tokens
    invalidates the old one on use, so two simultaneous refreshes leave the loser holding a spent
    token — signed out. A per-server file lock is held from building the refresh request until its
    response is stored; whoever waited re-reads the store first and refreshes with the NEWEST
    token. No locking primitive at all, or a lock not freed in 30 s: proceed unlocked —
    observing must never block traffic. The lock is filelock's: flock on POSIX, a byte lock on
    Windows (until 2026-11-25 Windows had none, and refreshed unlocked)."""
    if not filelock.available():                          # pragma: no cover - neither primitive
        return provider
    lock_path = FileTokenStorage(server_url)._path.with_suffix(".lock")
    held: dict[str, Any] = {"fd": None}
    build, handle = provider._refresh_token, provider._handle_refresh_response

    def _release() -> None:
        fd, held["fd"] = held["fd"], None
        if fd is not None:
            try:
                filelock.unlock(fd)
            finally:
                os.close(fd)

    async def refresh_token():
        _release()                                        # a stale hold from a dead refresh
        _store_dir().mkdir(parents=True, exist_ok=True)
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        deadline = time.monotonic() + 30
        try:
            while not filelock.try_lock(fd) and time.monotonic() <= deadline:
                await asyncio.sleep(0.05)
        except BaseException:                             # cancelled while waiting
            os.close(fd)
            raise
        held["fd"] = fd                                   # locked, or 30 s are up: go on unlocked
        try:
            # Never spend a token someone else spent: another process may have refreshed while we
            # waited, or a person signed in again, perhaps at another sign-in server and as another
            # client. The token, its client and its server all come from this ONE reading.
            await _settle_where_to_refresh(provider, server_url, FileTokenStorage(server_url)._read())
            return await build()
        except BaseException:
            # No request was built, so no response will ever come to free the lock (review C1):
            # it stayed held and every other process waited out the thirty seconds.
            _release()
            raise

    async def handle_refresh_response(response):
        try:
            return await handle(response)
        finally:
            _release()

    # Deliberate wraps of the SDK's refresh path (one refresh at a time, per server, across processes).
    provider._refresh_token = refresh_token  # type: ignore[method-assign]
    provider._handle_refresh_response = handle_refresh_response  # type: ignore[method-assign]
    # What `know_the_token_endpoint` calls when the SDK's flow ends, however it ends.
    provider._mcpgawk_refresh_lock = _release  # type: ignore[attr-defined]  # ours, on the SDK object
    return provider



def _cannot_refresh(server_url: str) -> str:
    return (f"the stored login for {server_url} could not be refreshed — sign in "
            f"again: mcpgawk scan --http {server_url} --login")


def _sign_in_server_changed(server_url: str) -> str:
    return (f"the sign-in server for {server_url} has changed since you signed in — sign "
            f"in again: mcpgawk scan --http {server_url} --login")


def _client_belongs_elsewhere(server_url: str) -> str:
    # Approved 29 Dec 2026 (the founder's "yes")
    return (f"{server_url} no longer names the sign-in server your OAuth client belongs to. Nothing "
            f"was sent. To move it, give it again: --login --oauth-client-id")


class RefreshEndpointUnknown(RuntimeError):
    """Where a stored sign-in is refreshed could not be CONFIRMED, so nothing was sent.

    Not `LoginNeeded`: the stored login may be perfectly good. A timeout or a 5xx while looking
    up the sign-in server is a reason to try again, never a reason to sign in again."""

    #: The cause alone, for a first sign-in, where there is no stored one to speak of.
    why = ""


#: The store's record of the authorisation server a sign-in went through.
AS_METADATA_KEY = "as_metadata"
DISCOVERY_TIMEOUT_S = 10.0


def _stored_as_metadata(doc: dict) -> Optional[OAuthMetadata]:
    raw = doc.get(AS_METADATA_KEY)
    if not isinstance(raw, dict):
        return None
    try:
        meta = OAuthMetadata.model_validate(raw)
    except ValueError:
        return None                                       # unreadable record: look it up instead
    return meta if meta.token_endpoint else None


async def _discover_as_metadata(provider: OAuthClientProvider, server_url: str,
                                named: Optional[str] = None) -> Optional[OAuthMetadata]:
    """Look up the authorisation server for `server_url`, the way the SDK's sign-in does.

    Three answers, and they are kept apart:
      * found: its metadata;
      * definitively absent (every candidate answered "not here"): None. That says nothing about
        where a stored sign-in came from: the metadata may have been withdrawn since;
      * could not tell (a timeout, a 5xx, a refused connection, metadata naming another issuer):
        `RefreshEndpointUnknown`. Guessing here is what sent refresh tokens to the wrong party.

    `named`: the sign-in server the MCP host has already named, when the caller knows it.

    A plain client: no credentials attached. Redirects are followed as the SDK's sign-in follows
    them, within the origin only: one it follows and we do not would read as "absent" here.
    """
    import httpx2

    def unknown(why: str) -> RefreshEndpointUnknown:
        error = RefreshEndpointUnknown(
            f"could not confirm where the stored sign-in for {server_url} is refreshed ({why}); "
            f"nothing was sent. Try again; the stored sign-in is untouched.")
        error.why = why
        return error

    async with httpx2.AsyncClient(timeout=DISCOVERY_TIMEOUT_S, follow_redirects=False) as client:
        async def get(url: str):
            try:
                response = await client.send(create_oauth_metadata_request(url))
                for _ in range(5):                        # the SDK's own limit
                    follow = next_request_within_origin(response)
                    if follow is None:
                        break
                    response = await client.send(follow)
                return response
            except httpx2.HTTPError as exc:
                raise unknown(f"{url} did not answer: {type(exc).__name__}") from exc

        auth_server = named
        failed: Optional[str] = None
        for url in () if named else build_protected_resource_metadata_discovery_urls(None, server_url):
            response = await get(url)
            if response.status_code >= 500 or response.status_code == 429:
                failed = f"{url} answered HTTP {response.status_code}"
                continue
            prm = await handle_protected_resource_response(response)
            if prm:
                try:
                    await provider._validate_resource_match(prm)
                except Exception as exc:  # noqa: BLE001 - the SDK's own refusal, any shape
                    raise unknown(f"{url} describes a different resource") from exc
                if prm.authorization_servers:
                    auth_server = str(prm.authorization_servers[0])
                break
        else:
            if failed is not None:
                raise unknown(failed)

        expected = auth_server or _sdk_oauth2._origin_issuer(server_url)
        for url in build_oauth_authorization_server_metadata_discovery_urls(auth_server, server_url):
            response = await get(url)
            ok, meta = await handle_auth_metadata_response(response)
            if not ok:
                raise unknown(f"{url} answered HTTP {response.status_code}")
            if meta is None:
                continue
            if auth_server is None and issuers_match(str(meta.issuer), expected):
                expected = str(meta.issuer)
            try:
                _validate_metadata_issuer(meta, expected)
            except Exception as exc:  # noqa: BLE001
                raise unknown(f"{url} names a different issuer than {expected}") from exc
            return meta
    return None


def _own_token_endpoint(ctx: Any) -> str:
    """`/token` on the MCP origin: where the SDK signs in, and refreshes, when it found no metadata.
    As the ISSUER of stored tokens it is the marker that the sign-in happened there."""
    return urljoin(ctx.get_authorization_base_url(ctx.server_url), "/token")


def _issuer_on_record(ctx: Any, server_url: str, doc: dict) -> str:
    """Who issued the tokens in `doc`, by the store's own evidence, or LoginNeeded.

    The evidence: the issuer the tokens are bound to, the sign-in server recorded with them, the
    issuer their client was registered with. A refresh token and a client secret go nowhere else.
    None of it, or two that disagree: a person signs in again. What the MCP host names today is not
    evidence; it named B for A's tokens in every way a review could think of (2026-12-29)."""
    tokens, client = doc.get("tokens") or {}, doc.get("client_info") or {}
    if not client.get("client_id") or tokens.get("bound_client_id") not in (None, client["client_id"]):
        raise LoginNeeded(_cannot_refresh(server_url))        # another client's tokens
    bound, record = tokens.get("bound_issuer"), _stored_as_metadata(doc)
    evidence = [bound] if bound is not None else []
    if record is not None:
        evidence.append(str(record.issuer))
    # Our URL client id is the same at every sign-in server, so the issuer noted beside it may be
    # that of an earlier sign-in: it counts only where nothing says more.
    if client.get("issuer") and (not evidence or client.get("client_id") != CLIENT_METADATA_URL):
        evidence.append(client["issuer"])
    if not evidence or "" in evidence:                        # "" is `_replace_client`'s "unknown"
        raise LoginNeeded(_cannot_refresh(server_url))
    own = _own_token_endpoint(ctx)
    if bound is not None and issuers_match(str(bound), own):
        issued_by, same = own, _sdk_oauth2._origin_issuer(ctx.server_url)
        evidence = evidence[1:]                               # the rest must be this same origin
    else:
        issued_by = same = str(evidence[0])
    if not all(issuers_match(str(e), same) for e in evidence):
        raise LoginNeeded(_sign_in_server_changed(server_url))
    return issued_by


def _server_of_the_client(ctx: Any, doc: dict) -> Optional[str]:
    """The sign-in server the stored client belongs to, or None: nobody wrote it down, or an operator
    gave the client again since, which is how a move is agreed to. Our URL client id belongs to none.

    An operator's client carries no issuer of its own: the SDK would take it for a stale registration
    and replace it. The tokens it was given say where it was used."""
    client, tokens = doc.get("client_info") or {}, doc.get("tokens") or {}
    client_id = client.get("client_id")
    if not client_id or client_id == CLIENT_METADATA_URL:
        return None
    if client.get("issuer"):
        return str(client["issuer"])
    if doc.get(CLIENT_GIVEN_KEY) or tokens.get("bound_client_id", client_id) != client_id:
        return None
    issuer = tokens.get("bound_issuer")
    if issuer is None:
        record = _stored_as_metadata(doc) if tokens else None
        issuer = str(record.issuer) if record is not None else None
    if issuer and issuers_match(str(issuer), _own_token_endpoint(ctx)):
        return _sdk_oauth2._origin_issuer(ctx.server_url)
    return issuer or None


def _load(provider: OAuthClientProvider, doc: dict) -> None:
    """The tokens and their client into the provider, both from one reading of the store."""
    ctx = provider.context
    ctx.current_tokens, ctx.client_info = _tokens_in(doc), _client_in(doc)
    getattr(provider, "_mcpgawk_loaded", lambda _doc: None)(doc)      # `_SignIn.loaded`


def _bind(provider: OAuthClientProvider, issuer: str) -> None:
    """Tell SDK 2.4, in memory, who issued these tokens, in its own spelling. It refuses to refresh
    unbound ones when there is no metadata, and strips their refresh token on any 401."""
    ctx = provider.context
    if ctx.current_tokens is None or ctx.client_info is None \
            or "bound_issuer" not in type(ctx.current_tokens).model_fields:
        return
    ctx.current_tokens = ctx.current_tokens.model_copy(update={
        "bound_issuer": issuer, "bound_client_id": ctx.client_info.client_id})


async def _settle_where_to_refresh(provider: OAuthClientProvider, server_url: str, doc: dict) -> None:
    """Load the tokens and client in `doc` and leave `context.oauth_metadata` naming the server that
    issued them (None for the MCP origin's own `/token`), or raise with nothing sent.

    `doc` is ONE reading of the store: read twice, a sign-in elsewhere could land in between and pair
    one server's token with another. A lookup only ever confirms the issuer on record; the metadata
    a long-lived provider already holds counts when it names that issuer too."""
    ctx = provider.context
    held, ctx.oauth_metadata = ctx.oauth_metadata, None
    issuer = _issuer_on_record(ctx, server_url, doc)
    _load(provider, doc)
    if issuer != _own_token_endpoint(ctx):
        def names_it(meta: Optional[OAuthMetadata]) -> bool:
            return meta is not None and issuers_match(str(meta.issuer), issuer)

        found = held if names_it(held) else _stored_as_metadata(doc) \
            or await _discover_as_metadata(provider, server_url)
        if not names_it(found):
            raise LoginNeeded(_sign_in_server_changed(server_url))
        ctx.oauth_metadata = found
    _bind(provider, issuer)


class _DecidingLock:
    """The provider's own lock, with one step taken as soon as it is held.

    The SDK's flow does everything under `async with context.lock`: load the tokens, decide whether
    to refresh, refresh. The step has to come before the decision on EVERY request (a gateway's
    token expires hours after it was loaded) and under the same hold (another request may change the
    tokens in between, and the lock cannot be taken twice). A step that raises frees the lock.

    `after` runs when the flow lets go, on EVERY way out: a network error, a cancelled request and a
    closed generator never reach `_handle_refresh_response`, where the refresh lock is freed. It is
    told whether the flow failed."""

    def __init__(self, lock: Any, step: Callable[[], Awaitable[None]],
                 after: Callable[[bool], None]) -> None:
        self._lock, self._step, self._after = lock, step, after

    async def __aenter__(self) -> None:
        await self._lock.__aenter__()
        try:
            await self._step()
        except BaseException:
            await self._lock.__aexit__(None, None, None)
            raise

    async def __aexit__(self, *exc: Any) -> None:
        try:
            self._after(exc[0] is not None)
        finally:
            await self._lock.__aexit__(*exc)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._lock, name)


def know_the_token_endpoint(provider: OAuthClientProvider, server_url: str,
                            can_sign_in: bool = False) -> OAuthClientProvider:
    """A refresh goes to the server that issued the sign-in, never to a guess (review C1).

    The SDK refreshes BEFORE it discovers anything. With no authorisation-server metadata in hand,
    2.3 and earlier post the refresh token, and a client secret if there is one, to
    `{MCP host}/token`; 2.4 and later refuse to refresh at all. Two halves:

      * WRITE: whenever tokens are stored, who issued them, to which client, and the metadata the
        provider holds are stored with them (inside the same write, so it cannot race a rotated
        refresh token);
      * READ: on every request whose access token is no longer valid, before the SDK decides whether
        to refresh, the store is read again and the sign-in server settled
        (`_settle_where_to_refresh`). A valid token costs nothing here.

    Stored tokens that may not be refreshed raise LoginNeeded. A token whose lifetime the server never
    declared is sent as it is instead: only the server knows whether it still works, and its 401 is
    then the LoginNeeded. With `can_sign_in` the same question is asked of the same tokens, and a
    refusal always ends in the browser (`_SignIn`): a server that still accepts the old access
    token would otherwise end the sign-in with nothing stored, and the refusal would come back.

    Applied OUTSIDE `lock_refreshes`, so a lookup that fails never takes the per-server lock (only a
    token replaced while we waited for that lock is settled under it).
    Every provider this package builds goes through here.

    Known limits:
      * 0.1.111 and this version sharing one store: a refresh by 0.1.111 at a server that publishes no
        metadata removes the note that says so, and this version then asks for a sign-in;
      * a token of server A's that nobody noted as A's, followed by a sign-in at B that was begun with
        0.1.111 and abandoned, looks like a token of B's and is sent to B;
      * a `--login` that registered a new client and was then abandoned stops a running gateway from
        refreshing until someone signs in: the stored tokens are not the new client's.
    """
    ctx = provider.context
    storage = ctx.storage
    if hasattr(storage, "issued_by"):        # by shape: a reloaded module makes a second class
        storage.issued_by = lambda: (ctx.oauth_metadata, _own_token_endpoint(ctx), ctx.client_info)
    inner = provider._refresh_token
    release = getattr(provider, "_mcpgawk_refresh_lock", lambda: None)
    look_again = False                       # the tokens in memory are not to be relied on
    sent_as_it_is: Optional[dict] = None     # stored tokens refused a refresh and sent all the same
    login = _SignIn(provider, server_url) if can_sign_in else None

    def without_its_refresh_token() -> None:
        if ctx.current_tokens is not None:
            ctx.current_tokens = ctx.current_tokens.model_copy(update={"refresh_token": None})

    async def before_the_sdk_decides() -> None:
        nonlocal look_again, sent_as_it_is
        if provider._initialized and ctx.is_token_valid() and not look_again:
            return
        if not provider._initialized:
            await provider._initialize()
        # Read the store again even when it was loaded before: another process may have refreshed or
        # signed in since, and SDK 2.4 drops an unbound refresh token from memory on a 401.
        doc = FileTokenStorage(server_url)._read()
        _load(provider, doc)
        if ctx.current_tokens is None:
            return
        tokens = doc["tokens"]
        expiry, lapsed = _stored_expiry(doc), _stored_expiry(doc) <= time.time()
        declared = tokens.get("expires_in") is not None
        look_again = False
        if not ctx.current_tokens.refresh_token:
            if login is None:                # these tokens' own expiry, not the one they replaced
                ctx.token_expiry_time = None if lapsed else expiry
                look_again = lapsed          # sent as it is, until a sign-in stores another
            return
        if login is None:
            ctx.token_expiry_time = expiry
            if sent_as_it_is == tokens:      # nothing new since: do not look the server up again
                ctx.token_expiry_time, look_again = None, True
                without_its_refresh_token()
                return
        sent_as_it_is = None
        try:
            if lapsed and (login is None or declared):
                await _settle_where_to_refresh(provider, server_url, doc)
            else:
                _bind(provider, _issuer_on_record(ctx, server_url, doc))
        except LoginNeeded:
            if login is not None and lapsed and declared:
                login.must_sign_in()
            elif login is not None or not lapsed:
                without_its_refresh_token()
            elif not declared:
                sent_as_it_is, look_again = tokens, True
                ctx.token_expiry_time = None
                without_its_refresh_token()
            else:
                raise
        except RefreshEndpointUnknown:
            if login is None:
                raise
            _bind(provider, _issuer_on_record(ctx, server_url, doc))
        if login is not None and ctx.is_token_valid():
            ctx.oauth_metadata = None        # only looked up to ask: a sign-in discovers it for itself

    async def refresh_token():
        # Settled already, or this is the refresh after a 401. Either way the metadata in hand names
        # the issuer on record and this costs one file read, or it does not and nothing is sent.
        await _settle_where_to_refresh(provider, server_url, FileTokenStorage(server_url)._read())
        return await inner()

    def after(failed: bool) -> None:
        nonlocal look_again
        # A refused token is not used again unread: the person may have signed in by the next request.
        look_again = look_again or (failed and login is None)
        release()

    # Deliberate SDK wraps: where it decides, and where it builds the request.
    ctx.lock = _DecidingLock(ctx.lock, before_the_sdk_decides, after)  # type: ignore[assignment]
    provider._refresh_token = refresh_token  # type: ignore[method-assign]
    return provider


class _SignIn:
    """What a provider that may open the browser does beyond refreshing: it really signs in when the
    stored tokens were refused, and it sends a client only to the sign-in server it belongs to.

    The SDK keeps a client that has no issuer whatever the MCP host names, and reads a sign-in server
    that answers 500 as one with no metadata, whose `/token` is then the MCP host's. So a client
    secret bound to A went to B, or to the MCP host (review, 2026-12-29). Checked before the browser
    opens; a client nobody has used yet goes where the sign-in discovers, and that is written down."""

    def __init__(self, provider: OAuthClientProvider, server_url: str) -> None:
        self.provider, self.server_url = provider, server_url
        self.client: Any = None              # the client as the store had it
        self.belongs_to: Optional[str] = None
        self.operators = self.sign_in_now = False
        self._flow, self._authorise = provider._auth_flow, provider._perform_authorization
        provider._mcpgawk_loaded = self.loaded  # type: ignore[attr-defined]  # ours, on the SDK object
        # Deliberate SDK wraps: the whole flow, and the step that opens the browser.
        provider._auth_flow = self._auth_flow  # type: ignore[method-assign]
        provider._perform_authorization = self._perform  # type: ignore[method-assign]

    def loaded(self, doc: dict) -> None:
        ctx = self.provider.context
        self.belongs_to, self.operators = _server_of_the_client(ctx, doc), bool(doc.get("preregistered"))
        client = ctx.client_info
        if client is not None and self.operators:
            client.issuer = None             # or the SDK replaces it; `_perform` holds it to its server
        elif client is not None and client.client_id != CLIENT_METADATA_URL:
            if self.belongs_to is None and client.client_secret:
                ctx.client_info = None       # registered nobody knows where: register again
            elif self.belongs_to is not None:
                client.issuer = self.belongs_to       # in memory: the SDK registers again elsewhere
        self.client = ctx.client_info

    def must_sign_in(self) -> None:
        self.provider.context.current_tokens, self.sign_in_now = None, True

    async def _auth_flow(self, request):
        """The SDK signs in only on a 401. A server that answers anyone (and asks at the first tool
        call) gives none, so when a sign-in is owed its success is shown to the SDK as one."""
        import httpx2

        flow = self._flow(request)
        try:
            outgoing = await flow.__anext__()
            while True:
                response = yield outgoing
                if outgoing is request and self.sign_in_now:
                    self.sign_in_now = False
                    if response.is_success and request.method == "POST":
                        response = httpx2.Response(401, request=request)
                outgoing = await flow.asend(response)
        except StopAsyncIteration:
            return
        finally:
            await flow.aclose()

    async def _perform(self):
        ctx = self.provider.context
        origin = _sdk_oauth2._origin_issuer(ctx.server_url)
        client = ctx.client_info
        stored = client is not None and client is self.client

        def at_home() -> bool:
            going_to = str(ctx.oauth_metadata.issuer) if ctx.oauth_metadata is not None else origin
            return self.belongs_to is not None and issuers_match(going_to, self.belongs_to)

        # No metadata: the SDK is about to use the MCP host itself. Only when that is a fact.
        if ctx.oauth_metadata is None and (stored or ctx.auth_server_url) and not (stored and at_home()):
            try:
                found = await _discover_as_metadata(self.provider, self.server_url, ctx.auth_server_url)
            except RefreshEndpointUnknown as exc:
                if stored and self.belongs_to is not None:
                    raise
                raise _OAuthFlowError(exc.why) from exc
            if stored:
                ctx.oauth_metadata = found
        if stored and client.client_secret and self.belongs_to is not None and not at_home():
            if self.operators:
                raise LoginNeeded(_client_belongs_elsewhere(self.server_url))
            # A registration of our own is simply made again, by the sign-in this asks for.
            doc = FileTokenStorage(self.server_url)._read()
            _replace_client(doc, None)
            doc.pop(REGISTRATION_KEY, None)
            FileTokenStorage(self.server_url)._write(doc)
            raise LoginNeeded(_sign_in_server_changed(self.server_url))
        self.client = client                 # used here: from now on it belongs to this server
        self.belongs_to = str(ctx.oauth_metadata.issuer) if ctx.oauth_metadata is not None else origin
        return await self._authorise()


def _stored_expiry(doc: dict) -> float:
    """When the stored access token expires: obtained-at plus its lifetime. A store with no stamp
    gets 1.0, a POSITIVE instant in 1970 (the SDK reads zero as "unknown, so valid"): one refresh
    before the first request, and the refresh response sets the real expiry from then on."""
    obtained = doc.get("tokens_obtained_at")
    expires_in = (doc.get("tokens") or {}).get("expires_in")
    if isinstance(obtained, (int, float)) and isinstance(expires_in, (int, float)):
        return float(obtained) + float(expires_in)
    return 1.0


def know_the_expiry(provider: OAuthClientProvider, server_url: str) -> OAuthClientProvider:
    """Tell the SDK when the STORED token expires, for a provider that is not `refresh_only_provider`.

    The SDK's `_initialize` loads tokens from storage and leaves the expiry unset, which reads as
    valid for ever: the expired token is sent, the 401 goes to a browser flow, the refresh token
    in the store is never used. The gateway's provider had exactly that (found 2026-11-14): after
    the access token's lifetime it told the operator to sign in again. Only when a refresh token
    is stored; without one there is nothing to refresh with and the token is sent as it is."""
    inner = provider._initialize

    async def initialize() -> None:
        await inner()
        doc = FileTokenStorage(server_url)._read()
        if (doc.get("tokens") or {}).get("refresh_token"):
            provider.context.token_expiry_time = _stored_expiry(doc)

    provider._initialize = initialize  # type: ignore[method-assign]  # deliberate SDK wrap
    return provider


def _with_rfc7591_default(client_info: OAuthClientInformationFull) -> OAuthClientInformationFull:
    """A registration that issued a secret but named no method gets RFC 7591's default,
    `client_secret_basic`. Supabase (2026-09-24) registers exactly that; the SDK reads an absent
    method as "none", never sends the secret, and the token exchange answers 422. Only the
    absent case changes: an explicit "none" (Neon, which works) is left as the server said.
    Mutates in place because the SDK keeps this same object in its live context."""
    if client_info.client_secret and client_info.token_endpoint_auth_method is None:
        client_info.token_endpoint_auth_method = "client_secret_basic"
    return client_info


def mark_inband_login(server_url: str) -> str:
    """Record that a human completed a server's OWN in-band sign-in for `server_url`, and return
    the minted `login_id`.

    kite issues no OAuth token — its login binds to the one MCP session that asked — so nothing
    in this store ever said "a person signed in here". The panel's tile therefore asked for a
    sign-in forever, including right after one succeeded (founder, 2026-09-04: "when i signed in
    to kite successfully still it shows the login to kite tile"). Same document, same writer and
    mode as the OAuth path; `tokens` (if a server has both) are left untouched. The id is minted
    per completed sign-in, exactly as `set_tokens` mints it for a browser flow, so `drift.compare`
    treats a second sign-in the same way for both kinds of server.
    """
    storage = FileTokenStorage(server_url)
    d = storage._read()
    d["login_id"] = uuid.uuid4().hex[:12]
    d["logged_in_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    d["inband_login"] = True
    storage._write(d)
    return d["login_id"]


def last_flow_error() -> str | None:
    """The SDK's own words for why the most recent OAuth flow died, or None if it did not."""
    return _SdkFlowLog.last


# --- T2-3: the store is encrypted at rest (FOUNDER 2026-09-24, "keychain ok") ---------------------
#
# AES-GCM over the whole per-server document. The 256-bit key lives in the macOS login Keychain
# (service below), created on first use — one system prompt, once. Elsewhere, or when the Keychain
# is unavailable, a 0600 key file beside the store. GAWK_OAUTH_KEY_BACKEND=keychain|file forces one;
# the test session and the demo force `file` so they can never touch a real Keychain.
# A plaintext document written before this is still read, and is encrypted on its next write.

_KEYCHAIN_SERVICE = "mcpgawk-oauth-store"
_ENC_AAD = b"mcpgawk-oauth-v1"
_store_key_cache: dict[str, bytes] = {}


def _reset_store_key_cache() -> None:
    _store_key_cache.clear()


def _key_backend() -> str:
    forced = (os.environ.get("GAWK_OAUTH_KEY_BACKEND") or "").strip().lower()
    if forced in ("keychain", "file"):
        return forced
    return "keychain" if sys.platform == "darwin" else "file"


def _file_key() -> bytes:
    path = _store_dir() / ".store-key"
    try:
        key = path.read_bytes()
        if len(key) == 32:
            return key
    except OSError:
        pass
    _store_dir().mkdir(parents=True, exist_ok=True)
    key = os.urandom(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | _BINARY, 0o600)
    try:
        os.write(fd, key)
    finally:
        os.close(fd)
    return key


def _keychain_key() -> bytes | None:
    account = str(_store_dir())          # one key per store location
    try:
        got = subprocess.run(["security", "find-generic-password", "-a", account,
                              "-s", _KEYCHAIN_SERVICE, "-w"],
                             capture_output=True, text=True, timeout=30)
        if got.returncode == 0 and got.stdout.strip():
            key = base64.b64decode(got.stdout.strip())
            if len(key) == 32:
                return key
        key = os.urandom(32)
        # The key crosses argv once, at creation, on this machine only; `security` offers no
        # stdin form for -w. It protects tokens at rest, not against a process watching argv.
        made = subprocess.run(["security", "add-generic-password", "-a", account,
                               "-s", _KEYCHAIN_SERVICE, "-w", base64.b64encode(key).decode(), "-U"],
                              capture_output=True, text=True, timeout=30)
        return key if made.returncode == 0 else None
    except (OSError, subprocess.SubprocessError, ValueError):
        return None


def _store_key() -> bytes:
    cached = _store_key_cache.get(str(_store_dir()))
    if cached:
        return cached
    key = _keychain_key() if _key_backend() == "keychain" else None
    if key is None:
        key = _file_key()                # no Keychain (or it refused): a 0600 file, never plaintext
    _store_key_cache[str(_store_dir())] = key
    return key


def _encrypt_doc(data: dict) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    nonce = os.urandom(12)
    ct = AESGCM(_store_key()).encrypt(nonce, json.dumps(data).encode("utf-8"), _ENC_AAD)
    return json.dumps({"mcpgawk_enc": 1, "nonce": base64.b64encode(nonce).decode(),
                       "ct": base64.b64encode(ct).decode()}).encode("utf-8")


def _decrypt_doc(doc: dict) -> dict:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    try:
        plain = AESGCM(_store_key()).decrypt(base64.b64decode(doc["nonce"]),
                                             base64.b64decode(doc["ct"]), _ENC_AAD)
        return json.loads(plain)
    except Exception:  # noqa: BLE001 — a lost/changed key: the login is unusable, say so upstream
        print("mcpgawk: a stored sign-in could not be decrypted (its key changed) — sign in again",
              file=sys.stderr)
        return {}


def stored_login_unreadable(server_url: str) -> bool:
    """A sign-in IS stored for this server but cannot be decrypted (its key changed or was lost).
    Distinct from "never signed in", so the row can say what actually happened (RC3)."""
    try:
        doc = json.loads(FileTokenStorage(server_url)._path.read_text())
    except (OSError, json.JSONDecodeError):
        return False
    if not (isinstance(doc, dict) and doc.get("mcpgawk_enc") == 1):
        return False
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    try:
        AESGCM(_store_key()).decrypt(base64.b64decode(doc["nonce"]), base64.b64decode(doc["ct"]), _ENC_AAD)
        return False
    except Exception:  # noqa: BLE001 — any failure to open it is "unreadable"
        return True


def _tokens_in(doc: dict) -> Optional[OAuthToken]:
    return OAuthToken.model_validate(doc["tokens"]) if doc.get("tokens") else None


def _client_in(doc: dict) -> Optional[OAuthClientInformationFull]:
    raw = doc.get("client_info")
    return _with_rfc7591_default(OAuthClientInformationFull.model_validate(raw)) if raw else None


def _replace_client(doc: dict, client: Optional[OAuthClientInformationFull]) -> None:
    """The ONE place the stored client is written or removed (tests pin that).

    Tokens it leaves behind were issued to the OLD client by the OLD client's server. They are marked
    so, for a sign-in that is registered and then abandoned leaves them beside the new client, and
    neither the new secret nor the old refresh token may go to the other's server. What is not known
    is written as "", which never matches: the new client is no evidence about older tokens."""
    old, tokens = doc.get("client_info") or {}, doc.get("tokens")
    new = client.model_dump(mode="json", exclude_none=True) if client is not None else {}
    if tokens and new and old.get("client_id") == new.get("client_id") and not new.get("issuer") \
            and old.get("client_secret") != new.get("client_secret"):
        tokens["bound_client_id"] = ""                    # the same id, but a secret nobody vouched for
    if tokens and any(old.get(k) != new.get(k) for k in ("client_id", "issuer")):
        tokens.setdefault("bound_client_id", old.get("client_id") or "")
        if not doc.get(AS_METADATA_KEY):
            tokens.setdefault("bound_issuer", old.get("issuer") or "")
    if new:
        doc["client_info"] = new
    else:
        doc.pop("client_info", None)


class FileTokenStorage:
    """Per-server token + client-registration store on the local disk (mode 0600). Local-first:
    a scanned credential is never transmitted anywhere — it only unlocks the connection mcpgawk
    makes from this machine."""

    def __init__(self, server_url: str) -> None:
        key = hashlib.sha256(server_url.encode()).hexdigest()[:16]
        self._path = _store_dir() / f"{key}.json"
        self._new_login = False
        #: Set by `know_the_token_endpoint`: the sign-in server's metadata or None, the MCP origin's
        #: own token endpoint, and the client, as the provider holds them when tokens arrive.
        self.issued_by: Optional[Callable[[], tuple[Optional[OAuthMetadata], str,
                                                    Optional[OAuthClientInformationFull]]]] = None

    def arm_new_login(self) -> None:
        """A human just completed the browser flow on THIS storage — stamp the next token write.

        Armed from the authorization-code callback, which a refresh never reaches. That is the
        whole discriminator: a refresh rewrites the tokens, a sign-in rewrites WHO.
        """
        self._new_login = True

    def _read(self) -> dict:
        try:
            doc = json.loads(self._path.read_text())
        except (OSError, json.JSONDecodeError):
            return {}
        if isinstance(doc, dict) and doc.get("mcpgawk_enc") == 1:
            return _decrypt_doc(doc)
        return doc if isinstance(doc, dict) else {}      # plaintext from before T2-3

    def _write(self, data: dict) -> None:
        """Persist the token, never widening the window in which it is readable.

        This used to `write_text` and THEN `chmod(0o600)`, swallowing a chmod failure. Measured
        2026-08-13: a freshly created token file is 0644 under the default umask for the whole gap
        between the two calls, and if the chmod fails it stays 0644 with a live OAuth token in it —
        permanently, silently, because the OSError was passed. `os.open` with an explicit mode
        creates the file correct in ONE syscall, so there is no gap and no failure to swallow.

        The directory gets 0700 for the same reason. `~/.gawk` itself is already 0700, so today the
        parent is what protects this store — but a mode on the object survives a copy, a backup and
        a change to the parent, and every sibling store (`history.json`, `runs.db`,
        `enforce-audit.db`) is already 0600. This one was the exception.
        """
        _store_dir().mkdir(parents=True, exist_ok=True)
        try:
            _store_dir().chmod(0o700)
        except OSError:
            pass                      # a directory we cannot narrow is not a reason to lose a login
        payload = _encrypt_doc(data)
        # A NEW file, then one rename over the old one (review I7, 2026-11-14). Rewriting in place
        # truncated the store before writing it: a second process reading in that gap (a scan
        # and the monitor share this file) got "no sign-in" and its own next write saved a
        # document with no tokens, and a crash in the gap left the empty file. A reader now
        # sees the old sign-in or the new one, never neither. O_EXCL and a per-process name: two
        # writers never share a temporary file, and a leftover is never written through.
        tmp = self._path.with_name(f"{self._path.name}.{os.getpid()}.tmp")
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _BINARY, 0o600)
        except FileExistsError:
            os.unlink(tmp)                        # our own leftover from a write that died
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _BINARY, 0o600)
        try:
            try:
                os.write(fd, payload)
            finally:
                os.close(fd)
            os.replace(tmp, self._path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        # O_CREAT honours the mode only when the file is NEW; an existing file keeps whatever mode
        # it already had, including a 0644 left behind by the old code path. Narrow it explicitly so
        # a store written before this fix is repaired the next time a token is refreshed.
        try:
            self._path.chmod(0o600)
        except OSError:
            pass

    async def get_tokens(self) -> Optional[OAuthToken]:
        return _tokens_in(self._read())

    async def set_tokens(self, tokens: OAuthToken) -> None:
        """Store the tokens, and stamp WHICH SIGN-IN they belong to.

        `login_id` is minted by our own act (a completed browser flow), not read off a credential:
        no MCP token on this machine is a JWT and none carries an `id_token`, so there is no issuer
        or subject to derive an account from — measured on the founder's store 2026-09-02, three
        stored logins, access tokens of 9/86/426 chars, not one JWT-shaped. What CAN be known is
        that the sign-in behind these tokens is a DIFFERENT sign-in from the one behind an approved
        baseline, which is exactly when reusing that baseline stops being safe.

        PRESERVED ACROSS REFRESHES BY CONSTRUCTION: this merges into the existing document and only
        re-mints when `arm_new_login` says a browser flow just completed. A value that moved on
        every refresh would be the notion bug again — new identity, first sighting, silence.
        """
        d = self._read()
        d["tokens"] = tokens.model_dump(mode="json", exclude_none=True)
        # WHEN these tokens were obtained. The SDK computes an expiry only for tokens it set in
        # the same process; a token loaded from disk has no expiry and is treated as valid
        # forever — sent stale, 401, browser flow, never a refresh (notion, 2026-09-03).
        d["tokens_obtained_at"] = time.time()
        # WHERE they were obtained, and as WHICH client (review C1): in this same write, on every SDK
        # version, in the fields 2.4 uses. A sign-in that found no metadata used the MCP origin's own
        # `/token` and says so: without that a refresh would have to guess. The old record goes; it
        # described a different sign-in.
        if self.issued_by is not None:
            meta, own, client = self.issued_by()
            d["tokens"]["bound_issuer"] = str(meta.issuer) if meta is not None else own
            if client is not None:
                d["tokens"]["bound_client_id"] = client.client_id
            if meta is not None:
                d[AS_METADATA_KEY] = meta.model_dump(mode="json", exclude_none=True)
            else:
                d.pop(AS_METADATA_KEY, None)
        elif self._new_login:
            d.pop(AS_METADATA_KEY, None)
        if self._new_login:
            d.pop(CLIENT_GIVEN_KEY, None)                 # used: it belongs to this server from now on
        if self._new_login or not d.get("login_id"):
            # Back-filling an existing store is safe: `drift.compare` claims nothing when either
            # side lacks the field, so a store that gains its first id does not report a change.
            d["login_id"] = uuid.uuid4().hex[:12]
            d["logged_in_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
            self._new_login = False
        self._write(d)

    async def get_client_info(self) -> Optional[OAuthClientInformationFull]:
        return _client_in(self._read())

    async def set_client_info(self, client_info: OAuthClientInformationFull) -> None:
        _with_rfc7591_default(client_info)
        d = self._read()
        _replace_client(d, client_info)
        # WHICH WAY this client got its identity (MCP 2026-07-28 order: pre-registered, then a
        # Client ID Metadata Document where the server supports it, then Dynamic Client
        # Registration). The SDK only writes here after CIMD or DCR; an operator's client is
        # written by `store_preregistered_client` and keeps its own label.
        if not d.get("preregistered"):
            d[REGISTRATION_KEY] = "cimd" if client_info.client_id == CLIENT_METADATA_URL else "dcr"
        self._write(d)


#: The PINNED callback port for pre-registered OAuth clients. A DCR-refusing server (figma,
#: Slack — enterprise posture) only accepts redirect URIs registered in advance, and a redirect
#: that moves is exactly the bug Claude Code shipped 2.1.231 to fix. Dynamic registration keeps
#: its ephemeral port; pre-registered clients use this one, always.
PINNED_CALLBACK_PORT = 33418

#: mcpgawk's OAuth client ID as a Client ID Metadata Document (CIMD). The MCP spec deprecates Dynamic
#: Client Registration and says clients SHOULD support CIMD: the client ID is a URL we host, so there is
#: nothing to register, lose or redo, and no allow-list keyed on a registered name to fail (figma's 403
#: for "mcpgawk", 2026-09-03). The SDK uses it only where the server advertises support and falls back to
#: DCR elsewhere. The document is `site/oauth/client-metadata.json`; its redirect_uris MUST equal
#: CALLBACK_PORTS below (pinned by tests/test_oauth_architecture_constraints.py).
CLIENT_METADATA_URL = "https://mcp.gawk.dev/oauth/client-metadata.json"

#: The loopback ports a sign-in binds, in order. Fixed and few, so a redirect never moves between
#: sign-ins (the random port broke Supabase, 2026-09-24) and every one is listed in the CIMD document.
#: Not 33418: that is VS Code's documented loopback port (and PINNED_CALLBACK_PORT's legacy value).
CALLBACK_PORTS = (47391, 47392, 47393)

#: The store field naming how the stored client got its identity: "preregistered", "cimd" or "dcr".
REGISTRATION_KEY = "registration"

#: Set when an operator gives a client, cleared by the sign-in that uses it. Until then the tokens
#: beside it are no reason to hold its secret back from the server a sign-in discovers.
CLIENT_GIVEN_KEY = "client_given"


def registration_path(server_url: str) -> Optional[str]:
    """How the stored client for `server_url` was identified, or None when none is stored.

    A store written before the field existed is read the same way it would be written now: the
    operator flag, else the CIMD URL as client_id, else a dynamic registration."""
    d = FileTokenStorage(server_url)._read()
    info = d.get("client_info") or {}
    if not info:
        return None
    if d.get("preregistered"):
        return "preregistered"
    if d.get(REGISTRATION_KEY) in ("cimd", "dcr"):
        return d[REGISTRATION_KEY]
    return "cimd" if info.get("client_id") == CLIENT_METADATA_URL else "dcr"


def store_preregistered_client(server_url: str, client_id: str,
                               client_secret: str | None = None,
                               redirect_uri: str | None = None) -> str:
    """Store a PRE-REGISTERED OAuth client for a server that refuses Dynamic Client
    Registration (403 on the registration endpoint — figma's measured behaviour, 2026-08-14).

    Returns the redirect URI the operator must register with the provider — pinned, because a
    pre-registered client's redirect must match EXACTLY. The client info lands in the same
    0600 store the tokens use; `build_login_provider` then skips DCR and binds the pinned port.
    """
    uri = redirect_uri or f"http://127.0.0.1:{PINNED_CALLBACK_PORT}/callback"
    info = OAuthClientInformationFull(
        client_id=client_id,
        client_secret=client_secret,
        redirect_uris=[AnyUrl(uri)],
        # HTTP Basic, not body: RFC 6749 §2.3.1 obliges every server to support Basic, and the
        # official conformance suite's auth/pre-registration FAILED on body auth (2026-09-24).
        token_endpoint_auth_method="client_secret_basic" if client_secret else "none",
        grant_types=["authorization_code", "refresh_token"],
        response_types=["code"],
        client_name="mcpgawk",
    )
    storage = FileTokenStorage(server_url)
    # SYNCHRONOUS on purpose. This used to `asyncio.run(storage.set_client_info(info))`, and the
    # one caller — `cli._run`, an async function — is already inside a running loop, so the
    # shipped `--oauth-client-id` route died with "asyncio.run() cannot be called from a running
    # event loop" on its first real use (founder, figma, 2026-09-04). The unit test called this
    # helper from outside any loop and stayed green. `set_client_info` only does file IO.
    d = storage._read()
    _replace_client(d, info)
    # Mark it OPERATOR-registered: the SDK also stores client info after ordinary dynamic
    # registration (with an ephemeral redirect port), and pinning THAT port broke every
    # second login. Only a client the operator supplied carries an immovable redirect.
    d["preregistered"] = True
    d[CLIENT_GIVEN_KEY] = True
    d[REGISTRATION_KEY] = "preregistered"
    storage._write(d)
    return uri


from mcp.client.auth.exceptions import OAuthFlowError as _OAuthFlowError  # noqa: E402


class SignInIncomplete(_OAuthFlowError):
    """The person did not finish the browser sign-in: no approval arrived in time, or they declined.
    Nothing broke. An OAuth-typed error so the scan reports it as a sign-in, never as "no MCP
    endpoint found" (K4, Attio 2026-09-24); `sign_in_incomplete` lets the classifier tell it from a
    sign-in that genuinely failed without importing this module."""
    sign_in_incomplete = True


class SignInTimedOut(SignInIncomplete, TimeoutError):
    """No authorization code within the wait. Still a TimeoutError for existing handlers."""


class SignInNotCompleted(SignInIncomplete, RuntimeError):
    """The authorization server returned an error (e.g. access_denied). Still a RuntimeError."""


class LoginNeeded(RuntimeError):
    """The stored login cannot be refreshed and a browser sign-in is required. Raised INSTEAD of
    opening a browser by the refresh-only provider, so an unattended scan can classify it as
    auth-required and say so, rather than spawn a browser tab nobody asked for."""


def refresh_only_provider(server_url: str) -> Optional[OAuthClientProvider]:
    """An OAuth provider over the STORED login that refreshes an expired access token and never
    opens a browser. None when nothing refreshable is stored.

    THE DEFECT THIS CLOSES (measured on notion, 2026-09-03): the scan path attached the stored
    access token as a static `Authorization: Bearer …` header. notion's tokens live eight hours
    (`expires_in: 28800`); the store held one from 2026-08-27 22:26 AND a refresh token, and
    every scan since has said "needs credentials — not scanned". The refresh token was on disk
    the whole time; nothing on the scan path ever used it. `build_login_provider` does refresh —
    through the SDK — but it also starts a callback server and opens a browser when the refresh
    fails, which an unattended scan must never do. This is the same provider with the browser
    half replaced by a refusal.
    """
    storage = FileTokenStorage(server_url)
    doc = storage._read()
    tokens = doc.get("tokens") or {}
    if not tokens.get("refresh_token"):
        return None
    client_metadata = OAuthClientMetadata(
        redirect_uris=[AnyUrl("http://127.0.0.1:1/callback")],   # never used: no browser flow
        token_endpoint_auth_method=("none" if not doc.get("preregistered")  # type: ignore[arg-type]
                                    else str(((doc.get("client_info") or {})
                                              .get("token_endpoint_auth_method")) or "none")),
        grant_types=["authorization_code", "refresh_token"],
        response_types=["code"],
        client_name="mcpgawk",
    )

    async def _no_browser(auth_url: str) -> None:
        raise LoginNeeded(_cannot_refresh(server_url))

    async def _no_callback() -> AuthorizationCodeResult:
        raise LoginNeeded(_cannot_refresh(server_url))

    # THE EXPIRY THE SDK DOES NOT KNOW. `OAuthClientProvider._initialize` loads tokens from
    # storage and leaves `token_expiry_time` unset, so `is_token_valid()` is True for a token
    # that expired days ago; the refresh branch is skipped, the stale token is sent, the 401
    # goes straight to the browser flow. Hand it the real expiry from our own obtained-at
    # stamp — or, for a store written before that stamp existed, force a refresh before the
    # first request (an expiry of 1.0 — a POSITIVE instant in 1970; the SDK reads a zero as
    # "unknown" and therefore valid): one cheap round trip, and the refresh response sets the
    # real expiry from then on.
    expiry = _stored_expiry(doc)

    class _KnowsExpiry(OAuthClientProvider):
        known_expiry: float | None = None

        async def _initialize(self) -> None:
            await super()._initialize()
            # Read now, not when the provider was built: another process may have refreshed since.
            self.context.token_expiry_time = _stored_expiry(storage._read())

    provider = _KnowsExpiry(server_url=server_url, client_metadata=client_metadata,
                            storage=storage, redirect_handler=_no_browser,
                            callback_handler=_no_callback)
    provider.known_expiry = expiry            # visible, so a test can pin the arithmetic
    return know_the_token_endpoint(
        lock_refreshes(_fit_auth_method_to_server(provider), server_url), server_url)


def _callback_handler(captured: dict, done: "threading.Event") -> type:
    """The request handler for the local sign-in callback.

    ONLY THE PROVIDER'S ANSWER ENDS THE WAIT (review C7, 2026-11-14): a redirect that carries a
    `code`, or an `error`. Any request used to end it: a favicon fetch, a browser preconnect or
    another page poking at localhost left the flow with an empty code and a tab saying "Sign-in
    complete". Anything else now gets a 404 and the wait goes on. The first answer stands; a
    later request cannot replace it. (Whether the `state` is ours is checked by the caller.)
    """
    import html as _html

    class _Handler(BaseHTTPRequestHandler):
        def _page(self, status: int, heading: str, text: str) -> None:
            body = (f"<html><body style='font:16px system-ui;padding:3rem'><h2>{_html.escape(heading)}"
                    f"</h2><p>{_html.escape(text)}</p></body></html>").encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            qs = parse_qs(urlparse(self.path).query)
            if done.is_set() or not (qs.get("code") or qs.get("error")):
                self._page(404, "Not the sign-in answer.",
                           "This address only receives the sign-in provider's redirect.")
                return
            # A cancelled or malformed callback has no code. Recorded as EMPTY, not None: the
            # waiter checks for a value, and an absent one must read as "no code came back".
            captured["code"] = (qs.get("code") or [""])[0]
            captured["state"] = (qs.get("state") or [""])[0]
            # RFC 9207 `iss`. Dropping it failed Linear, Sentry and Globalping (2026-09-24): they
            # advertise it, so the SDK refuses a redirect without it. None when absent, NEVER "":
            # the SDK reads any non-None value as present-and-must-match.
            captured["iss"] = qs["iss"][0] if qs.get("iss") else None
            captured["error"] = " — ".join(v[0] for k in ("error", "error_description")
                                           if (v := qs.get(k))) or None
            if captured["error"]:
                self._page(200, "Sign-in was not completed.",
                           f"The provider answered: {captured['error']}. Return to your terminal.")
            else:
                self._page(200, "Sign-in complete.",
                           "You can close this tab and return to your terminal.")
            done.set()

        def log_message(self, *args) -> None:  # silence default request logging
            pass

    return _Handler


def build_login_provider(server_url: str, scope: str = "") -> tuple[OAuthClientProvider, HTTPServer]:
    """Construct an OAuthClientProvider that opens the system browser for approval and catches the
    redirect on a local loopback port. Returns (provider, callback_server); the caller MUST call
    server.shutdown() when the scan is done."""
    _SdkFlowLog.last = None          # a stale reason must never explain a NEW flow's failure
    captured: dict[str, Optional[str]] = {"code": None, "state": None, "iss": None, "error": None}
    done = threading.Event()

    _Handler = _callback_handler(captured, done)

    # A PRE-REGISTERED client (stored via store_preregistered_client) pins everything: its
    # redirect URI is registered with the provider and cannot move, so the callback binds that
    # exact port — loudly failing if it is taken beats silently authing with a mismatched
    # redirect (Claude Code 2.1.231's bug class). Otherwise: ephemeral port + DCR, as before.
    _pre_store = FileTokenStorage(server_url)
    # Read SYNCHRONOUSLY: this runs inside `cli._run`'s loop, where `asyncio.run` raises — the
    # second such line on the `--oauth-client-id` route to die on its first real use (figma,
    # 2026-09-04), one call after the first was fixed. The store is a file; no loop is needed.
    _pre_doc = _pre_store._read()
    _pre = (OAuthClientInformationFull.model_validate(_pre_doc["client_info"])
            if _pre_doc.get("preregistered") and _pre_doc.get("client_info") else None)
    if _pre is not None and _pre.redirect_uris:
        _pre_uri = urlparse(str(_pre.redirect_uris[0]))
        try:
            server = LoopbackHTTPServer(("127.0.0.1", _pre_uri.port or PINNED_CALLBACK_PORT), _Handler)
        except OSError as exc:
            raise RuntimeError(
                f"the pre-registered redirect port {_pre_uri.port} is in use ({exc}) — a "
                f"registered redirect URI cannot move; free the port and retry") from exc
        redirect_uri = str(_pre.redirect_uris[0])
    else:
        # A server that matches redirect_uri EXACTLY (Supabase, 2026-09-24) refuses a sign-in whose
        # loopback port differs from the one its earlier dynamic registration recorded — and the
        # SDK reuses that stored registration. So come back on the registered port; if it is taken,
        # drop the registration we can no longer serve and let the SDK register afresh.
        server = None
        _dyn = _pre_doc.get("client_info") or {}
        _dyn_port = next((urlparse(u).port for u in _dyn.get("redirect_uris") or []
                          if urlparse(u).hostname == "127.0.0.1" and urlparse(u).port), None)
        if _dyn_port:
            try:
                server = LoopbackHTTPServer(("127.0.0.1", _dyn_port), _Handler)
            except OSError:
                _replace_client(_pre_doc, None)
                _pre_doc.pop(REGISTRATION_KEY, None)
                _pre_store._write(_pre_doc)
        # A fresh sign-in binds the first free fixed port: every one is listed in the CIMD document,
        # and a DCR registration made on it stays valid for the next sign-in.
        for _port in CALLBACK_PORTS if server is None else ():
            try:
                server = LoopbackHTTPServer(("127.0.0.1", _port), _Handler)
                break
            except OSError:
                continue
        if server is None:
            # All fixed ports busy (three sign-ins at once). An ephemeral port still works for DCR;
            # a CIMD server will refuse it, which the flow reports rather than hides.
            server = LoopbackHTTPServer(("127.0.0.1", 0), _Handler)
        redirect_uri = f"http://127.0.0.1:{server.server_port}/callback"
    assert server is not None   # both branches above bind a server or raise
    threading.Thread(target=server.serve_forever, daemon=True).start()

    client_metadata = OAuthClientMetadata(
        redirect_uris=[AnyUrl(redirect_uri)],
        token_endpoint_auth_method=(_pre.token_endpoint_auth_method  # type: ignore[arg-type]
                                    if _pre is not None else "none"),  # public client + PKCE
        grant_types=["authorization_code", "refresh_token"],
        response_types=["code"],
        scope=scope or None,
        client_name="mcpgawk",
    )

    async def _redirect(auth_url: str) -> None:
        print(f"\n  Opening your browser to sign in…\n"
              f"  If it doesn't open, paste this into a browser:\n    {auth_url}\n", flush=True)
        if os.environ.get("MCPGAWK_NO_BROWSER"):
            return                                  # the panel's/tests' guard; the printed URL stands
        try:
            webbrowser.open(auth_url)
        except Exception:  # noqa: BLE001 — headless/no-browser: the printed URL is the fallback
            pass

    storage = FileTokenStorage(server_url)

    async def _callback() -> AuthorizationCodeResult:
        await asyncio.to_thread(done.wait, 300)
        # One redirect answers one authorization. Without this a scope step-up (a second
        # authorization inside the same provider) got the FIRST sign-in's code and state back
        # at once (conformance auth/scope-step-up, 2026-09-24: "State parameter mismatch").
        done.clear()
        if captured["error"]:
            raise SignInNotCompleted(f"the sign-in was not completed: {captured['error']}")
        if not captured["code"]:
            raise SignInTimedOut("no authorization code received within 5 minutes")
        # A code came back, so a PERSON just approved this in a browser. Only this path arms the
        # new-sign-in stamp; the SDK's refresh reaches `set_tokens` without ever coming through
        # here, which is what keeps a refresh from looking like a change of account.
        storage.arm_new_login()
        return AuthorizationCodeResult(code=captured["code"], state=captured["state"], iss=captured["iss"])

    provider = OAuthClientProvider(
        server_url=server_url,
        client_metadata=client_metadata,
        storage=storage,
        redirect_handler=_redirect,
        callback_handler=_callback,
        # A pre-registered client already has its identity; everyone else offers the CIMD URL.
        client_metadata_url=None if _pre is not None else CLIENT_METADATA_URL,
    )
    return know_the_token_endpoint(
        lock_refreshes(_fit_auth_method_to_server(provider), server_url), server_url,
        can_sign_in=True), server
