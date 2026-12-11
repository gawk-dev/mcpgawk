"""OBSERVE — connect to an MCP server via the official `mcp` SDK and snapshot it.

We use the maintained protocol client (`ClientSession` + the stdio/streamable-http/sse
transports). The SDK negotiates the protocol version and tracks the spec by definition, so
mcpgawk rides protocol evolution instead of owning a stale fork. We are a *one-shot client*,
not a man-in-the-middle proxy — that keeps us off the runtime-enforcement lane.

Egress note: the only network here is the SDK talking to the server being scanned. Nothing
about the captured inventory is sent anywhere else.
"""
from __future__ import annotations

import asyncio
import re
import shutil
import sys
import time
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

if sys.version_info < (3, 11):
    # BaseExceptionGroup is a 3.11+ builtin; on 3.10 (our floor) use the `exceptiongroup` backport,
    # which is already present transitively via anyio (an mcp SDK dependency). Without this the
    # ExceptionGroup unwrapper below would NameError on 3.10.
    from exceptiongroup import BaseExceptionGroup

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.client.sse import sse_client
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client

from .credentials import fingerprint as credential_fingerprint
from .servercard import fetch_card
from .transport import Candidate as _Candidate

#: Where `cli.with_stored_login` parks the sign-in mark on the entry it hands to a probe.
LOGIN_ID_KEY = "_login_id"

#: Servers colour their output; a colour code inside an error message is noise, not information.
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


@dataclass
class ServerSnapshot:
    """Everything we captured from one server. Raw wire-shape tool dicts, so measurement
    sees exactly what a model's context would see."""
    name: str
    transport: str
    protocol_version: str | None
    tools: list[dict[str, Any]] = field(default_factory=list)
    prompts: list[dict[str, Any]] = field(default_factory=list)
    resources: list[dict[str, Any]] = field(default_factory=list)
    #: Skills the server DELIVERS (`skills/list`, the skills extension), as wire entries, and
    #: whether that list was asked for and read to its end. False = not asked or not answered:
    #: the record then says nothing about skills (never "none").
    skills: list[dict[str, Any]] = field(default_factory=list)
    skills_asked: bool = False
    server_info: dict[str, Any] = field(default_factory=dict)
    #: Which item kinds we ACTUALLY enumerated, not which came back non-empty. `resources: []`
    #: means "asked, got none"; a kind ABSENT here means "never asked / the call failed", and the
    #: two must never be conflated — that is what made a resource nobody had ever listed look like
    #: a tool that appeared after approval (dadan, 2026-09-09).
    enumerated: list[str] = field(default_factory=list)
    #: The server's own `initialize` capabilities. Previously discarded, which left no way to tell
    #: a server that declares `resources` from one that does not.
    capabilities: dict[str, Any] = field(default_factory=dict)
    #: True only when `capabilities` came from `server/discover`, the one response a server
    #: advertises MCP extensions in. MEASURED 2026-11-12: an SDK `MCPServer(extensions=[Apps()])`
    #: states no extensions on `initialize` and `io.modelcontextprotocol/ui` on a fresh
    #: `server/discover`. False = NOT ASKED: an absent `extensions` then proves nothing.
    extensions_asked: bool = False
    server_card: dict[str, Any] | None = None   # self-declared .well-known card (http/sse only)
    error: str | None = None
    # Typed failure classification (closed set) — for messaging and so tests/canaries can assert on
    # the KIND of failure, not scrape a string. "unreachable" (connect/timeout/protocol never
    # completed), "misconfigured" (the config entry can't even be dispatched), "not-an-mcp-endpoint"
    # (a live URL that isn't MCP — e.g. an HTML docs page), "auth-required" (a real MCP endpoint that
    # refused us 401/403 — the user needs `--login`/`--header`, NOT a different URL),
    # "command-missing" (a stdio entry whose program is not on disk — see probe(), and note this is
    # a DIFFERENT user action from "unreachable": the entry is stale, not the server down),
    # "server-error" (the endpoint answered HTTP 5xx — up but failing; try later, the URL is right),
    # "access-denied" (a 403 answering a request that carried a credential — signed in, not allowed),
    # and the sign-in kinds "sign-in-failed" / "sign-in-incomplete" / "registration-refused" /
    # "login-unreadable". None when there is no error.
    error_kind: str | None = None
    # Set by the permuting prober when the URL/transport that actually answered is NOT the one that
    # was declared (see transport.py). None means "the declaration was right" — the common case.
    resolved_url: str | None = None
    declared_transport: str | None = None
    # WHICH LOGIN this entry uses, as a digest (see credentials.py) — None when it carries none.
    # Carried on the SNAPSHOT rather than passed to `history.key_for` as an argument, deliberately:
    # an optional argument is a rule that every call site has to remember, and a call site that
    # forgets it silently reverts to conflating two accounts as one server. A field is correct by
    # construction everywhere, and a snapshot built without one (a CLI --stdio scan, a test) keeps
    # exactly the old identity.
    credential_fingerprint: str | None = None
    #: WHICH SIGN-IN this measurement was taken through, when it went through a stored OAuth login.
    #: Not an account name — no MCP token on this machine is a JWT or carries an `id_token`, so
    #: there is no issuer or subject to read (measured 2026-09-02). It is our own mark for one
    #: completed browser flow, stable across every refresh of that flow's tokens, so a LATER
    #: sign-in is distinguishable from a refresh. Never part of the store key: re-keying on a
    #: re-login would make it a first sighting, which is silence.
    login_id: str | None = None
    #: True only when a remote connection PROVABLY carried no credential: no header, no sign-in,
    #: no query string (a key can ride in the URL). None when unknown — stdio (env vars) or any
    #: header at all. It gates advice that presumes a token exists (T6, 2026-09-25).
    anonymous: bool | None = None
    #: WHAT A NAMELESS SERVER IS, for matching it across an organisation's machines
    #: (org_identity.ref_for; FOUNDER 9 Dec 2026): `{"by": "url"|"package", "id": <digest>}` or
    #: `{"by": "config"}`. None for a server that says its name (it keeps today's id) and for a
    #: snapshot not built from a config entry. A digest only: never the URL or the package.
    org_ref: dict[str, str] | None = None

    @property
    def transport_corrected(self) -> bool:
        """True when we only got a measurement by ignoring the declared transport/URL. The report
        must SAY so: silently succeeding at a different endpoint would leave the user with a config
        that still doesn't work everywhere else."""
        return self.resolved_url is not None

    @property
    def is_failure(self) -> bool:
        """True whenever the probe did not yield a real measurement. This is the load-bearing
        CLEAN-safety property: a failure must NEVER render as CLEAN — a security tool reporting
        'nothing write- or exfil-capable' on a server it never actually scanned is its cardinal
        sin. It is the TYPED replacement for label.py's old substring match on caveat text, which
        silently false-cleaned the instant the caveat wording drifted."""
        return self.error is not None


def _dump(items: list[Any]) -> list[dict[str, Any]]:
    """Pydantic model -> wire-shape dict (by_alias gives `inputSchema`, `readOnlyHint`, ...)."""
    out = []
    for it in items:
        if hasattr(it, "model_dump"):
            out.append(it.model_dump(by_alias=True, exclude_none=True, mode="json"))
        elif isinstance(it, dict):
            out.append(it)
    return out


def _capabilities_of(result: Any) -> dict[str, Any]:
    """The server's declared capabilities from an `initialize` or `server/discover` result, in
    wire form. Evidence, never load-bearing: anything unreadable is an empty dict."""
    caps = getattr(result, "capabilities", None)
    try:
        return (caps.model_dump(by_alias=True, mode="json", exclude_none=True)
                if caps is not None and hasattr(caps, "model_dump") else dict(caps or {}))
    except Exception:             # noqa: BLE001 — capabilities are evidence, never load-bearing
        return {}


#: Pages read from one list before the listing is called endless. Generous for any real server;
#: a bound is what keeps a hostile cursor from holding a scan for ever.
_MAX_LIST_PAGES = 100


#: How long one `skills/list` answer is waited for. The question goes to servers that never
#: heard of it; one that ignores an unknown method must cost a scan seconds, not its whole budget.
_SKILLS_WAIT_SECONDS = 5.0

#: The extension a server advertises when it delivers skills. Mirrors `drift.SKILLS_EXTENSION`
#: (drift imports this module, so the name is repeated here; a test pins them equal).
SKILLS_EXTENSION = "io.modelcontextprotocol/skills"


class ListingIncomplete(RuntimeError):
    """A paged list that did not finish: a repeated cursor, or more pages than _MAX_LIST_PAGES."""


async def _list_all(session: Any, method: str, attr: str) -> list:
    """Every page of a `tools/list` / `prompts/list` / `resources/list` (review I3, 2026-11-12).

    One call read page one only: a server that pages its tools was measured, pinned and approved on
    its first page, and a tool on page two was invisible to drift, the guard and every report.
    The cursor is followed to the end; a cursor seen twice, or more than _MAX_LIST_PAGES pages,
    raises ListingIncomplete, because a partial list presented as the whole surface is the one
    outcome this tool must never produce."""
    from mcp import types as _types
    items: list = []
    cursor = None
    seen: set[str] = set()
    for _ in range(_MAX_LIST_PAGES):
        params = _types.PaginatedRequestParams(cursor=cursor) if cursor is not None else None
        res = await getattr(session, method)(params=params) if params is not None \
            else await getattr(session, method)()
        items.extend(getattr(res, attr) or [])
        cursor = getattr(res, "next_cursor", None) or getattr(res, "nextCursor", None)
        if cursor is None:
            return items
        if cursor in seen:
            raise ListingIncomplete(f"{method} returned the same cursor twice; the listing would "
                                    f"never end, and a partial list is not the surface")
        seen.add(cursor)
    raise ListingIncomplete(f"{method} did not finish within {_MAX_LIST_PAGES} pages; a partial "
                            f"list is not the surface")


async def _list_skills(session: Any) -> list[dict[str, Any]]:
    """Every page of `skills/list` (the MCP skills extension), as wire dicts.

    The SDK has no typed call for an extension's method, so this sends the request through the
    session's own `send_request`, which stamps the protocol envelope a 2026-07-28 server requires
    exactly as it does for `tools/list`. Same ending rules as `_list_all`: a repeated cursor or
    too many pages raises, because a partial list is not the surface."""
    from typing import Literal

    from mcp import types as _types
    from pydantic import TypeAdapter

    class _SkillsList(_types.PaginatedRequest[Literal["skills/list"]]):
        method: Literal["skills/list"] = "skills/list"

    adapter = TypeAdapter(dict[str, Any])
    items: list[dict[str, Any]] = []
    cursor = None
    seen: set[str] = set()
    for _ in range(_MAX_LIST_PAGES):
        params = _types.PaginatedRequestParams(cursor=cursor) if cursor is not None else None
        res = await session.send_request(_SkillsList(params=params), adapter,
                                         request_read_timeout_seconds=_SKILLS_WAIT_SECONDS)
        skills = res.get("skills")
        if not isinstance(skills, list):
            raise ListingIncomplete("skills/list answered without a list of skills")
        items.extend(s for s in skills if isinstance(s, dict))
        cursor = res.get("nextCursor")
        if not cursor:
            return items
        if not isinstance(cursor, str) or cursor in seen:
            raise ListingIncomplete("skills/list returned the same cursor twice; a partial list "
                                    "is not the surface")
        seen.add(cursor)
    raise ListingIncomplete(f"skills/list did not finish within {_MAX_LIST_PAGES} pages")


async def list_all_tools(session: Any) -> Any:
    """`session.list_tools()`, every page: an object with `.tools` (the shape the gateway's startup
    code reads), so the enforce proxy and aggregator list a paging backend in full (review I3)."""
    from types import SimpleNamespace
    return SimpleNamespace(tools=await _list_all(session, "list_tools", "tools"))


#: A stdio server that hung, said at the step it stopped (FOUNDER-approved wording, 6 Dec 2026).
HUNG_AT_INITIALIZE = "it never answered initialize"
HUNG_AT_TOOLS_LIST = "it answered initialize, then never answered tools/list"

#: A server that answered the handshake and returned JSON-RPC "Method not found" (-32601) to
#: `tools/list`, as the scan prints it (FOUNDER, 6 Dec 2026).
REFUSED_TOOL_LIST = "the server refused the tool list (Method not found)"
_METHOD_NOT_FOUND = -32601


def _method_not_found(exc: BaseException) -> bool:
    """A JSON-RPC "Method not found" error from the server, by its CODE, never its message."""
    try:
        from mcp.shared.exceptions import MCPError
    except ImportError:                                   # pragma: no cover - an mcp dep
        return False
    return isinstance(exc, MCPError) and getattr(exc, "code", None) == _METHOD_NOT_FOUND


async def _snapshot(session: ClientSession, name: str, transport: str,
                    answered: list | None = None) -> ServerSnapshot:
    # LEGACY FIRST, modern as the fallback — deliberately, and the order matters twice over.
    # The 2026-07-28 revision replaces `initialize` with a stateless `server/discover`, and the
    # spec is backward-incompatible BOTH ways: a post-upgrade server may refuse `initialize`
    # outright (measured 2026-08-13 — before this change such a server scanned as "unreachable",
    # the exact wrong answer during the upgrade wave). But `server/discover` returns NO serverInfo,
    # and server IDENTITY — the history key every baseline hangs off — comes from serverInfo. A
    # discover-first policy silently changed the identity of every dual-mode SDK server and broke
    # cross-scan continuity (caught by the suite, not by reasoning). So: the legacy handshake wins
    # whenever the server still speaks it; `discover` is the door for servers that no longer do.
    protocol_version: str | None
    server_info: dict[str, Any]
    try:
        init = await session.initialize()
        # SDK v2 renamed the model attrs to snake_case; by_alias keeps the STORED shape on the
        # wire form (camelCase) so existing baselines and fingerprints do not all drift at once.
        protocol_version = init.protocol_version
        _si = init.server_info
        server_info = _si.model_dump(by_alias=True, mode="json") if _si else {}
        capabilities = _capabilities_of(init)
        extensions_asked = False  # initialize states no extensions (measured 2026-11-12)
    except Exception:             # noqa: BLE001 - "refused initialize" is the modern signature
        disc = await session.discover()
        protocol_version = (disc.supported_versions[0] if disc.supported_versions else None)
        server_info = {}          # server/discover carries capabilities, not serverInfo
        # ...and they were thrown away here until 2026-11-12, though this is the response the
        # 2026-07-28 revision states them in — `extensions` among them (the draft files
        # extension is advertised nowhere else). Kept as evidence, exactly as on the legacy path.
        capabilities = _capabilities_of(disc)
        extensions_asked = True
    if answered is not None:
        # The handshake was answered. A later failure (`tools/list` refused) is NOT a child
        # that exited before answering initialize, and the stdio wrapper must not say it was.
        # Each step answered is marked by name, so a hang can be said at the step it stopped.
        answered.append("initialize")
    snap = ServerSnapshot(
        name=name,
        transport=transport,
        protocol_version=protocol_version,
        server_info=server_info,
        capabilities=capabilities,
        extensions_asked=extensions_asked,
    )
    # tools/list is the load-bearing surface; prompts/resources are optional per server.
    # WHO IS ASKED FOR SKILLS. A server that states its extensions (the discover path) is asked
    # only when it advertises this one. After the LEGACY handshake nothing states them
    # (`initialize` carries no extensions, measured 2026-11-12), and the scan goes legacy-first,
    # so a dual-era server would never be asked: there the question is put to every server, with
    # a short wait. A server without skills answers "method not found", which is `skills_asked`
    # False: the record stays silent about skills instead of saying the server has none.
    advertised = SKILLS_EXTENSION in ((capabilities or {}).get("extensions") or {})
    no_tools: Exception | None = None
    try:
        snap.tools = _dump(await _list_all(session, "list_tools", "tools"))
        if answered is not None:
            answered.append("tools/list")
    except ListingIncomplete:
        raise
    except Exception as exc:      # noqa: BLE001 - re-raised below unless skills explain it
        if answered is not None:
            answered.append("tools/list")             # answered, with an error
        # A server that DELIVERS SKILLS AND DECLARES NO TOOLS answers `tools/list` with "method
        # not found", as the spec tells it to. That is "asked, none", not an unreachable server,
        # but only once its skills have actually been read (below). Otherwise: the old failure.
        if _method_not_found(exc):
            # Said in words where the error is printed (`_bounded`): the server answered the
            # handshake and refused this one request (FOUNDER, 6 Dec 2026). The exception itself,
            # and so its classification (`_kind_of`), is unchanged.
            exc.mcpgawk_refused_tool_list = True
        if "tools" in (capabilities or {}):
            raise
        no_tools = exc
    if advertised or not extensions_asked:
        try:
            snap.skills = await _list_skills(session)
            snap.skills_asked = True
        except Exception:         # noqa: BLE001 - an optional surface must never fail a scan
            snap.skills = []
    if no_tools is not None and not snap.skills_asked:
        raise no_tools
    snap.enumerated.append("tool")
    for attr, kind, method in (("prompts", "prompt", "list_prompts"),
                               ("resources", "resource", "list_resources")):
        try:
            setattr(snap, attr, _dump(await _list_all(session, method, attr)))
        except Exception:
            # Still degrades — an optional surface must never fail a scan. What changed is that
            # the failure is now RECORDED instead of swallowed: the kind stays out of
            # `enumerated`, so a later diff knows this record cannot speak for it. Swallowing it
            # made "we never asked" look identical to "the server has none", and a diff then
            # reported a first-ever sighting as a tool that arrived after approval.
            continue
        snap.enumerated.append(kind)
    return snap


# Per-server wall-clock bound. A hung / slow-loris server must degrade to ONE error row, never
# block the whole scan.
#
# TWO budgets by transport, deliberately: a cold stdio server (`npx`/`uvx` first run) legitimately
# needs ~90s to download+launch before it can even answer `initialize`. A REMOTE server has no such
# excuse — if an HTTP/SSE endpoint hasn't completed the MCP handshake in 20s it is unreachable for
# any practical purpose, and 90s there is exactly the "scan hangs a minute and a half on a non-MCP
# URL" bug (an HTML docs page accepts the socket and simply never speaks MCP). One timeout for both
# transports cannot be right; splitting them is the fix, not a shorter blanket value.
DEFAULT_TIMEOUT = 90.0   # stdio: room for a cold npx/uvx install
HTTP_TIMEOUT = 20.0      # http/sse: a live MCP endpoint answers well within this
# Transport-permutation budgets (see probe_url). A fallback ladder must never be able to cost more
# than a single generous probe would have: the DECLARED endpoint keeps the full HTTP_TIMEOUT, each
# speculative candidate gets a short one, and the whole ladder is capped. Worst case is bounded and
# small — otherwise "try harder" quietly becomes the hang F2 was written to kill.
FALLBACK_TIMEOUT = 6.0   # per speculative candidate (a wrong path refuses fast)
PERMUTE_BUDGET = 45.0    # hard cap on the whole ladder, from the first attempt
MIN_ATTEMPT = 2.0        # below this, don't start another attempt — report it as not attempted


def _unwrap(exc: BaseException) -> BaseException:
    """Dig the real cause out of an ExceptionGroup / TaskGroup wrapper. The mcp SDK runs its
    transport under a TaskGroup, so a plain connection refusal can surface as the useless
    'unhandled errors in a TaskGroup (1 sub-exception)'. Recurse to the first concrete leaf so the
    error row names what actually went wrong. (Ported from the hosted scan endpoint's unwrapper.)"""
    while isinstance(exc, BaseExceptionGroup) and exc.exceptions:
        exc = exc.exceptions[0]
    return exc


def _status_recorder() -> tuple[dict[str, int | None], Any]:
    """A response hook that remembers the last HTTP status the transport actually saw.

    Needed because the streamable-HTTP client converts a refused handshake into
    `MCPError("Server returned an error response")` — a JSON-RPC-shaped error carrying no status,
    no response and no `__cause__`. The 401 is simply not in the exception, so a 'needs a token'
    server is indistinguishable from a dead host unless we record the status at the moment it
    arrives. (The SSE client does raise the real status error; this is the streamable path's gap.)
    """
    seen: dict[str, Any] = {"status": None, "refused": None, "denied": None, "not_mcp": False}

    async def hook(response) -> None:
        code = response.status_code
        seen["status"] = code
        credentialed = "authorization" in {k.lower() for k in response.request.headers}
        if _not_mcp_answer(response, credentialed):
            # T1/T2 (2026-09-25): a web page answered. Only a 401, or a 403 that challenges or
            # answers a credential, is a sign-in refusal; the recorded status must not read as one.
            seen["not_mcp"] = True
            return
        # 0.1.58 RC (Axiom, 2026-09-25): a 403 answering a request that CARRIED a credential is
        # "signed in, not allowed" — not "needs credentials". Keep the server's own short reason:
        # the streamable client replaces it with "Server returned an error response".
        if code == 403 and credentialed:
            reason = ""
            ctype = (response.headers.get("content-type") or "").lower()
            if ctype.startswith(("text/", "application/json")) or not ctype:
                try:
                    body = (await response.aread()).decode("utf-8", "replace")
                    reason = " ".join(body.split())[:300]
                except Exception:  # noqa: BLE001 — a reason we cannot read is simply absent
                    reason = ""
            seen["denied"] = reason or True
        # D12 (2026-09-25): the 2026-08-13 discover fallback sends a SECOND request after a refused
        # initialize, and its 400 used to overwrite the 401 — agentic-news read as "no MCP endpoint".
        # Keep the refusal apart from the last status; any 2xx clears it, because the sign-in flow's
        # own first response is the 401 that starts it, and a later success means it was answered.
        if code in (401, 403):
            seen["refused"] = code
        elif 200 <= code < 300:
            seen["refused"] = None
            seen["denied"] = None
            seen["not_mcp"] = False

    return seen, hook


def _anonymous(url: str, headers: dict[str, str] | None, auth: Any) -> bool | None:
    """True when nothing that could be a credential went with the connection, else None (never
    False: a header we cannot classify is not proof that a token exists either)."""
    from urllib.parse import urlsplit
    return True if not headers and auth is None and not urlsplit(url).query else None


def _not_mcp_signal(seen: dict[str, Any]) -> bool:
    """A web-page answer was seen AND no sign-in refusal was: a recorded 401/403 refusal outranks a
    later page (D12 order — the discover fallback's second request must not undo the first)."""
    return bool(seen["not_mcp"]) and not seen["refused"]


#: The only bodies a Streamable HTTP server may answer a JSON-RPC request with (MCP spec,
#: transports: "Content-Type: text/event-stream … or Content-Type: application/json").
_MCP_CONTENT_TYPES = ("application/json", "text/event-stream")


def _not_mcp_answer(response, credentialed: bool) -> bool:
    """True when this response proves the URL is not an MCP endpoint's sign-in wall or answer.

    - An uncredentialed 403 with no `WWW-Authenticate`. The MCP authorization spec refuses with 401
      + `WWW-Authenticate` (RFC 9728), and its 403 (`insufficient_scope`) carries one too. Every
      recorded challenge-less 403 was a web page (npmjs.com, python.org) or a bot block, never an
      MCP server (T2, 2026-09-25). A credentialed 403 stays "signed in, refused" (Axiom).
    - A 404/405 to a POST that carried no Mcp-Session-Id: a wrong path (T1).
    - A 2xx to a POST whose body is neither JSON nor SSE: a page (pypi.org), not MCP (T1).
      202/204 carry no body by design (the spec's answer to a notification); no content type
      at all proves nothing."""
    headers = response.headers
    if response.status_code in (404, 405) and response.request.method == "POST":
        # The spec's only MCP 404 is an expired session, which needs an Mcp-Session-Id to expire.
        # Without one, the path serves no MCP (a wrong path, a page that takes no POST).
        return "mcp-session-id" not in {k.lower() for k in response.request.headers}
    if response.status_code == 403:
        return not credentialed and "www-authenticate" not in {k.lower() for k in headers}
    if 200 <= response.status_code < 300 and response.request.method == "POST" \
            and response.status_code not in (202, 204):
        ctype = (headers.get("content-type") or "").split(";")[0].strip().lower()
        # A page always names its type. A missing one is no signal: a non-compliant server may
        # answer `notifications/initialized` 200-empty (the spec says 202) and still be MCP.
        return bool(ctype) and ctype not in _MCP_CONTENT_TYPES
    return False


#: Wall-clock bound for the public server card, fetched AFTER the measurement (review N20).
CARD_TIMEOUT = 8.0


async def _card_after(url: str) -> Any:
    """The public server card, fetched after the MCP snapshot has completed and under its own bound.

    It used to be fetched inside the probe's time budget, so a card endpoint that hung cancelled a
    measurement that had already succeeded and the server was reported as "no MCP response". The
    card is optional evidence; a slow or failing one leaves it None and the snapshot stands."""
    try:
        return await asyncio.wait_for(fetch_card(url), CARD_TIMEOUT)
    except Exception:                              # noqa: BLE001 — None means "no card", as before
        return None


async def _bounded(coro_factory, name: str, transport: str, timeout: float,
                   status_hint: Any = None, not_mcp_hint: Any = None) -> ServerSnapshot:
    try:
        return await asyncio.wait_for(coro_factory(), timeout)
    except (asyncio.TimeoutError, TimeoutError) as e:
        if _oauth_failure(e) is not None:
            # A sign-in that timed out is also a TimeoutError; it is a sign-in, not a silent server.
            return ServerSnapshot(name=name, transport=transport, protocol_version=None,
                                  error=f"{type(e).__name__}: {e}", error_kind=_oauth_failure(e))
        # NOT "unreachable": something accepted the connection and then never answered. That is a
        # different fault with a different fix — look at the server's own logs, not at the address —
        # and it is the one the beta page describes as "sits there doing nothing".
        return ServerSnapshot(name=name, transport=transport, protocol_version=None,
                              error=f"no MCP response within {timeout:.0f}s: {type(e).__name__}",
                              error_kind="timed-out")
    except Exception as e:  # noqa: BLE001 — surface, never crash the scan
        real = _unwrap(e)
        status = status_hint() if status_hint is not None else None
        detail = (REFUSED_TOOL_LIST if getattr(real, "mcpgawk_refused_tool_list", False)
                  else f"{type(real).__name__}: {real}")
        if status is not None and status >= 400 and str(status) not in detail:
            # The streamable client drops the status from its error; say what the server answered.
            detail += f" (HTTP {status})"
        return ServerSnapshot(name=name, transport=transport, protocol_version=None,
                              error=detail, error_kind=_kind_of(
                                  real, status, transport,
                                  not_mcp=bool(not_mcp_hint and not_mcp_hint())))


def _oauth_failure(exc: BaseException) -> str | None:
    """'registration-refused' / 'sign-in-failed' when an MCP SDK OAuth error is anywhere in the
    chain (task groups wrap it, `raise from` hides it), else None. By type, never by message."""
    try:
        from mcp.client.auth.exceptions import OAuthFlowError, OAuthRegistrationError, OAuthTokenError
    except ImportError:                                   # pragma: no cover - an mcp dep
        return None
    seen: set[int] = set()
    stack: list[BaseException | None] = [exc]   # a missing cause is skipped below
    while stack:
        e = stack.pop()
        if e is None or id(e) in seen:
            continue
        seen.add(id(e))
        if isinstance(e, OAuthRegistrationError):
            return "registration-refused"
        if getattr(type(e), "sign_in_incomplete", False):
            return "sign-in-incomplete"
        if isinstance(e, (OAuthFlowError, OAuthTokenError)):
            return "sign-in-failed"
        stack.extend(getattr(e, "exceptions", ()) or ())
        stack.extend((e.__cause__, e.__context__))
    return None


def _kind_of(exc: BaseException, status: int | None = None, transport: str | None = None,
             not_mcp: bool = False) -> str:
    """Classify a probe failure by EXCEPTION TYPE, never by message text (F2's lesson). An
    HTTPStatusError means the host answered HTTP and then refused to speak MCP — that is a live URL
    that isn't an MCP endpoint (a docs page, a 404, a 405 on the wrong path), which is a different
    user action ("check the URL") from a dead host ("check the server is running").

    BOTH httpx and httpx2 are checked, and that is load-bearing. SDK v2's transports run on the
    httpx2 fork (see `_no_redirect_http_client`), so every status error raised by an actual MCP
    connection is an `httpx2.HTTPStatusError` — a type whose `__name__` is also "HTTPStatusError",
    which is why the ladder's error text looked right while the classification silently fell
    through to "unreachable". Only our own non-MCP fetches (the Server Card) raise the plain httpx
    type. Checking one fork is the same as checking neither."""
    oauth = _oauth_failure(exc)
    if oauth is not None:
        # OUR sign-in broke, on a live endpoint. Before this, an OAuth flow error fell through to
        # "not-an-mcp-endpoint" / "unreachable" and printed "no MCP endpoint found" — Linear,
        # Sentry, Globalping, Semgrep, Supabase all read as the server's fault (RCA RC3, 2026-09-24).
        return oauth
    types: list[type] = []
    for module in ("httpx", "httpx2"):
        try:
            types.append(__import__(module).HTTPStatusError)
        except ImportError:                               # pragma: no cover - both are mcp deps
            continue
    if types and isinstance(exc, tuple(types)):
        # 401/403 is the endpoint telling us it IS there and we are not allowed in. Reporting that
        # as "not an MCP endpoint" sends the user to check their URL when the real fix is a token —
        # observed live against a real hosted server, which is why this case is split out.
        response = getattr(exc, "response", None)
        if response is not None and getattr(response, "request", None) is not None \
                and _not_mcp_answer(response, "authorization" in {
                    k.lower() for k in response.request.headers}):
            return "not-an-mcp-endpoint"           # a web page's 403, not a sign-in wall (T2)
        if response is not None and getattr(response, "status_code", None) in (401, 403):
            return "auth-required"
        if response is not None and (getattr(response, "status_code", None) or 0) >= 500:
            # D13 (2026-09-25): a 502/503 is a live host failing, not "a docs page" — aarna and
            # agenticshelf were told their URL was not an MCP endpoint during an outage.
            return "server-error"
        return "not-an-mcp-endpoint"
    # Nothing in the exception, but the transport SAW a refusal (see `_status_recorder`). Only
    # 401/403 is read this way: those are the one case where the endpoint is provably live and the
    # user's next move is a credential, not a different URL. Any other recorded status is left to
    # the type-based rules above rather than guessed at from a number.
    if not_mcp:
        # The transport saw a web page answer (see `_not_mcp_answer`): the SDK only says
        # "Unexpected content type" or "error response", which used to read "unreachable" (T1).
        return "not-an-mcp-endpoint"
    if status in (401, 403):
        return "auth-required"
    if status is not None and status >= 500:
        # The streamable client turns any 5xx into MCPError("Server returned an error response")
        # with no status; the recorder saw it.
        return "server-error"
    try:
        from .oauth_login import LoginNeeded
        if isinstance(exc, LoginNeeded):
            return "auth-required"           # the refresh failed; the fix is a sign-in, not a URL
    except ImportError:                                   # pragma: no cover
        pass
    if transport == "stdio":
        # A LOCAL process — nothing here is an address. The child either could not be spawned
        # (the command is missing or not executable) or it spawned and died before answering
        # `initialize`, even with nothing on stderr. "unreachable" sent the user to check a URL
        # that does not exist ([FOUNDER 2026-09-05] ledger 113, brief §1c: three registry servers).
        if isinstance(exc, (FileNotFoundError, PermissionError)):
            return "command-missing"
        return "server-failed"
    if _host_not_found(exc):
        return "host-not-found"
    if _connect_failed(exc):
        return "connect-failed"
    return "unreachable"


def _host_not_found(exc: BaseException) -> bool:
    """Did the host NAME fail to resolve? A `socket.gaierror` in the cause chain, by type: the SDK
    raises httpx2.ConnectError <- httpcore2.ConnectError <- gaierror (measured 2026-09-26), the same
    outer type as a refused connection. Nothing was contacted, so "no MCP endpoint found" and the
    docs-URL hint were guesses about a server nobody reached (docfork, sweep 2026-09-25)."""
    import socket
    seen: set[int] = set()

    def _walk(e: BaseException | None) -> bool:
        if e is None or id(e) in seen:
            return False
        seen.add(id(e))
        if isinstance(e, socket.gaierror):
            return True
        if isinstance(e, BaseExceptionGroup) and any(_walk(sub) for sub in e.exceptions):
            return True
        return _walk(e.__cause__) or _walk(e.__context__)

    return _walk(exc)


def _connect_failed(exc: BaseException) -> bool:
    """Did the connection never get made — nothing accepted it? By type, as above: a
    `ConnectionRefusedError` anywhere in the cause chain (anyio folds several into an
    `ExceptionGroup`, httpcore wraps that, httpx wraps httpcore), or the httpx/httpx2/httpcore
    `ConnectError` both MCP transports raise around one. The distinction matters only in aggregate
    (see `_aggregate_failure`): on a LOOPBACK address it means nothing on this machine holds the
    port — DNS and routing cannot fail there, so a connect failure IS a refusal."""
    seen: set[int] = set()

    def _walk(e: BaseException | None) -> bool:
        if e is None or id(e) in seen:
            return False
        seen.add(id(e))
        if isinstance(e, ConnectionRefusedError):
            return True
        for module in ("httpx", "httpx2", "httpcore", "httpcore2"):
            try:
                if isinstance(e, __import__(module).ConnectError):
                    return True
            except (ImportError, AttributeError):
                continue
        if isinstance(e, BaseExceptionGroup) and any(_walk(sub) for sub in e.exceptions):
            return True
        return _walk(e.__cause__) or _walk(e.__context__)

    return _walk(exc)


def is_loopback_url(url: str) -> bool:
    """Is this URL's host this machine's own loopback? localhost, 127.0.0.0/8, ::1 — the addresses
    where "connection refused" means "no process holds that port", not "the network is down"."""
    import ipaddress
    from urllib.parse import urlsplit
    host = (urlsplit(url).hostname or "").strip("[]").lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


async def probe_stdio(name: str, command: str, args: list[str] | None = None,
                      env: dict[str, str] | None = None, timeout: float = DEFAULT_TIMEOUT) -> ServerSnapshot:
    """Launch a local MCP server and read its surface.

    The server's STDERR is captured rather than allowed through to the terminal. Two reasons, and
    the second is the one that matters: a first run showed a user npm deprecation warnings and a
    "new version of npm available" notice in the middle of a security report, which reads as a
    broken tool — while the ONE genuinely useful line ("can't open file '/opt/notes/server.py'")
    was discarded into the same noise and the failure was reported only as "no MCP endpoint found".
    So we swallow it on success and USE it on failure.
    """
    import tempfile

    answered: list = []
    with tempfile.TemporaryFile(mode="w+", encoding="utf-8", errors="replace") as errlog:
        async def _do():
            # F10: the server's own config env plus what a process needs to run; never the
            # agent's environment (launch_env.py).
            from .launch_env import server_env
            params = StdioServerParameters(command=command, args=args or [],
                                           env=server_env(env))
            async with stdio_client(params, errlog=errlog) as (read, write):
                async with ClientSession(read, write) as session:
                    return await _snapshot(session, name, "stdio", answered)

        snap = await _bounded(_do, name, "stdio", timeout)
        if snap.error_kind == "timed-out":
            # THE STEP IT HUNG AT (FOUNDER-approved wording, 6 Dec 2026), in place of "no MCP
            # response within Ns": the handshake, or the tool list after it. A hang later still
            # (prompts, resources, skills) keeps the general words.
            hung = (HUNG_AT_INITIALIZE if "initialize" not in answered
                    else HUNG_AT_TOOLS_LIST if "tools/list" not in answered else None)
            if hung:
                snap = replace(snap, error=hung)
        if snap.error:
            detail = _stderr_tail(errlog)
            if detail:
                # A server that PRINTED something before dying is a different animal from silence at
                # an address: it launched, it ran, and it told us what was wrong (missing module,
                # missing credential). Typing it separately is what lets the fleet row and the
                # next-step hint stop calling it "no MCP endpoint found" and pointing at URLs.
                # A HANG that also printed a startup banner is still a hang. Overwriting the kind
                # unconditionally relabelled it `server-failed` — "started, then failed … the launch
                # command itself is fine" — when the right advice is the timeout one (check its logs;
                # it may be waiting on a credential or a lock). Almost every real server prints
                # something on startup, so this hit the common case. Keep what it managed to say
                # either way: the words are useful, the CLASSIFICATION is what must not change.
                kind = "timed-out" if snap.error_kind == "timed-out" else "server-failed"
                hint = _cause_hint(detail)
                snap = replace(snap, error=f"{snap.error} — the server said: {detail}"
                                     + (f" — hint: {hint}" if hint else ""),
                               error_kind=kind)
            elif snap.error_kind == "server-failed" and not answered:
                # It spawned and died without a word. Say that, rather than leaving the bare
                # protocol message ("Connection closed") to be read as a network fault.
                snap = replace(snap, error=f"{snap.error} — the process exited before answering "
                                           f"initialize; it printed nothing")
        return snap


def _cause_hint(detail: str) -> str | None:
    """A next step for the two failure causes the registry crawl saw most (ledger 114, from
    mcpgawk-universe's 52-server run): six packages ship no console script named after
    themselves — uv prints the fix itself, so quote uv verbatim; and two servers die on
    `mcp.server.fastmcp`, which mcp 2.x renamed. Additive text only: `error_kind` and the
    "the server said:" prefix the crawl parses are untouched. None for everything else."""
    if not detail:
        return None
    for line in detail.split(" ⏎ "):
        stripped = line.strip()
        if stripped.startswith("Use `uvx --from ") and stripped.endswith("instead."):
            return stripped                       # uv's own sentence is the fix; do not paraphrase
    if "No module named 'mcp.server.fastmcp'" in detail:
        return ("the server imports FastMCP from mcp<2, which mcp 2.x renamed to "
                "`mcp.server.mcpserver`; run it with `mcp<2` pinned, or ask its publisher to migrate")
    return None


#: How much of a failed server's stderr survives into the label. The LAST line is usually a log
#: path (`npm error A complete log … debug-0.log`), a closing brace (`npm WARN EBADENGINE }`) or a
#: uv hint; the line that names the cause sits 2–30 lines above it. Keeping one line left 5 of 25
#: local registry failures undiagnosable (mcpgawk-universe crawl, 2026-09-04, brief §1a).
STDERR_LINES_KEPT = 20
STDERR_JOIN = " ⏎ "


def _stderr_tail(errlog, limit: int = 200, lines_kept: int = STDERR_LINES_KEPT) -> str:
    """The last `lines_kept` lines the server printed that look like real messages, each redacted
    and capped at `limit`, joined with `STDERR_JOIN` — the cause and the log path together.

    Only consulted when the probe FAILED, so package-manager chatter on a healthy start is never
    shown. Trailing blank lines and ANSI are stripped so the message reads as a sentence."""
    try:
        errlog.seek(0)
        raw = errlog.read()
    except (OSError, ValueError):
        return ""
    lines = [_ANSI.sub("", ln).strip() for ln in raw.splitlines()]
    lines = [ln for ln in lines if ln and "npm notice" not in ln.lower()]
    if not lines:
        return ""
    # REDACT AT CAPTURE. This is a failing server's stderr — untrusted, unbounded text that
    # routinely carries connection strings and tokens, and it is about to travel into a label that
    # can be exported as JSON and read by an agent. Redacting here means the raw text never
    # propagates, rather than relying on every downstream consumer to remember.
    from .redact import redact
    kept = [(redact(ln) or "")[:limit] for ln in lines[-lines_kept:]]
    return STDERR_JOIN.join(ln for ln in kept if ln)


def _no_redirect_http_client(headers=None, timeout=None, auth=None):
    """An MCP HTTP client that does NOT follow redirects — used ONLY on the authenticated (`--login`)
    scan path. A scanner must never let a credential ride a redirect to an attacker-controlled host.
    httpx already strips a static `Authorization` HEADER on a cross-origin redirect, but an httpx.Auth
    object (the SDK's OAuthClientProvider) re-runs its auth flow on the *redirected* request and could
    re-attach the OAuth token to the redirect target — a case header-stripping does NOT cover. So on
    the auth path we refuse redirects outright. Mirrors the SDK's client defaults otherwise.

    httpx2, not httpx: SDK v2's transports run on the httpx2 fork, and the client we hand them
    must match. Our own non-MCP fetches (the Server Card) stay on regular httpx."""
    import httpx2
    kwargs: dict[str, Any] = {
        "follow_redirects": False,
        "timeout": timeout if timeout is not None else httpx2.Timeout(30.0, read=60 * 5),
    }
    if headers is not None:
        kwargs["headers"] = headers
    if auth is not None:
        kwargs["auth"] = auth
    return httpx2.AsyncClient(**kwargs)


async def probe_http(name: str, url: str, headers: dict[str, str] | None = None,
                     timeout: float = HTTP_TIMEOUT, auth: Any = None) -> ServerSnapshot:
    """Streamable-HTTP transport — for hosted MCPs. `headers` carries a user-supplied bearer/OAuth
    token for the MCP connection ONLY; the public Server Card fetch never sees it (see servercard.py).
    `auth` is an optional httpx.Auth (e.g. the SDK's OAuthClientProvider from `--login`) that drives
    an interactive OAuth flow; the token it obtains stays on this machine. When `auth` is present we
    force a no-redirect client so an OAuth credential can't leak across a redirect (see factory)."""
    seen, record = _status_recorder()

    async def _do():
        # SDK v2: headers/auth no longer ride the transport call — they live on a caller-owned
        # http client. The auth path keeps the no-redirect client for the same credential-leak
        # reason as before; the plain path uses the SDK's own defaults.
        if auth is not None:
            http_client = _no_redirect_http_client(headers=headers or {}, auth=auth)
        else:
            http_client = create_mcp_http_client(headers=headers or {})
        # Watch the wire, because the exception won't tell us (see `_status_recorder`).
        http_client.event_hooks["response"] = [
            *http_client.event_hooks.get("response", []), record]
        async with http_client:
            async with streamable_http_client(url, http_client=http_client) as (read, write):
                async with ClientSession(read, write) as session:
                    snap = await _snapshot(session, name, "http")
        snap.anonymous = _anonymous(url, headers, auth)
        return snap
    snap = await _bounded(_do, name, "http", timeout, status_hint=lambda: seen["refused"] or seen["status"],
                          not_mcp_hint=lambda: _not_mcp_signal(seen))
    if not snap.error:
        snap.server_card = await _card_after(url)
    if snap.error and seen["denied"] and snap.error_kind == "auth-required":
        snap.error_kind = "access-denied"
        if isinstance(seen["denied"], str):
            snap.error += f' — the server says: "{seen["denied"]}"'
    return snap


async def probe_sse(name: str, url: str, headers: dict[str, str] | None = None,
                    timeout: float = HTTP_TIMEOUT, auth: Any = None) -> ServerSnapshot:
    async def _do():
        extra = {"httpx_client_factory": _no_redirect_http_client} if auth is not None else {}
        async with sse_client(url, headers=headers or {}, auth=auth, **extra) as (read, write):
            async with ClientSession(read, write) as session:
                snap = await _snapshot(session, name, "sse")
        snap.anonymous = _anonymous(url, headers, auth)
        return snap
    snap = await _bounded(_do, name, "sse", timeout)
    if not snap.error:
        snap.server_card = await _card_after(url)
    return snap


async def probe_url(name: str, url: str, headers: dict[str, str] | None = None,
                    timeout: float = HTTP_TIMEOUT, auth: Any = None,
                    declared: str = "http", permute: bool = True) -> ServerSnapshot:
    """Probe a remote server WITHOUT trusting the declared transport (roadmap principle 4).

    Tries the candidate matrix from `transport.candidates` in order and returns the first snapshot
    that actually completed an MCP handshake. Candidate #1 is always the declaration exactly as
    given, so a correct config costs one attempt — permutation is paid for only by a wrong one.

    Budgets, because a fallback ladder is exactly how you reinvent the 90s hang F2 killed:
      * candidate #1 gets the caller's full `timeout` (unchanged behaviour for the common case);
      * every fallback gets the short `FALLBACK_TIMEOUT` — a speculative guess does not deserve
        20s, and a live-but-wrong path refuses fast anyway;
      * the whole ladder is capped by `PERMUTE_BUDGET` measured from the first attempt, so total
        wall-clock is bounded no matter how many candidates exist. Candidates dropped to the cap are
        REPORTED as not-attempted rather than silently skipped (no silent caps).

    `permute=False` (used for the authenticated `--login` path) collapses this to a single attempt:
    an httpx.Auth OAuth provider re-runs its flow per attempt, so permuting would both re-open the
    browser repeatedly and offer a credential to speculative URLs the user never named. A scanner
    must not spray tokens at guesses.
    """
    from .transport import candidates as _candidates

    cands = _candidates(url, declared) if permute else [
        _Candidate(transport=(declared if declared in ("http", "sse") else "http"), url=url, declared=True)
    ]
    attempts: list[tuple[str, ServerSnapshot]] = []
    started = time.monotonic()
    skipped: list[str] = []

    for i, cand in enumerate(cands):
        if i == 0:
            budget = timeout
        else:
            remaining = PERMUTE_BUDGET - (time.monotonic() - started)
            if remaining < MIN_ATTEMPT:
                skipped.append(cand.label)
                continue
            budget = min(FALLBACK_TIMEOUT, remaining)
        probe_fn = probe_http if cand.transport == "http" else probe_sse
        snap = await probe_fn(name, cand.url, headers, budget, auth)
        if not snap.is_failure:
            if i != 0:
                snap.resolved_url = cand.url
                snap.declared_transport = declared
            return snap
        attempts.append((cand.label, snap))
        # T5 (2026-09-25): "signed in, refused" is the same proof of a live endpoint as a 401, and
        # carrying on offered the credential to every other path and printed their 404s under it.
        if snap.error_kind in ("auth-required", "access-denied"):
            # The endpoint answered "you're not allowed in" — it EXISTS. Guessing further paths
            # would be noise, and would offer any supplied credential to more URLs than the user
            # named. Stop and tell them the truth: get a token, don't change the URL.
            skipped.extend(c.label for c in cands[i + 1:])
            break

    return _aggregate_failure(name, declared, attempts, skipped, url=url)


def _aggregate_failure(name: str, declared: str, attempts: list[tuple[str, ServerSnapshot]],
                       skipped: list[str], url: str | None = None) -> ServerSnapshot:
    """One honest error for the whole ladder. Reporting only the last attempt's error would be a
    lie by omission — the user needs to see that we tried the other transport and the other paths,
    or they will chase a "server down" that is really a typo (and vice versa)."""
    kinds = {s.error_kind for _, s in attempts}
    # What the URL the user GAVE did, apart from the paths we guessed. Labels are "<transport>
    # <redacted url>" (transport.Candidate.label).
    given: set = set()
    if url:
        from .redact import redact_url, redact_url_for_display
        # Candidates label a bare host with its normalised `host/`; the config says `host`. Same URL.
        # The label masks a path key as well (review N19 follow-up), so its form joins here too.
        mine = {u.rstrip("/") for u in (url, redact_url(url) or url, redact_url_for_display(url) or url)}
        given = {s.error_kind for label, s in attempts if label.split(" ", 1)[-1].rstrip("/") in mine}
    # THE USER'S OWN URL TIMING OUT outranks a guessed path's web page (30-server rescan,
    # 2026-09-26): bureau's /mcp timed out once, `/` and `/sse` answered 405/404/HTML, and the
    # report said NOT AN MCP ENDPOINT, "It answered" — about paths nobody named. A re-run was CLEAN.
    own_url_timed_out = "timed-out" in given and "not-an-mcp-endpoint" not in given
    # And it outranks a guessed path's sign-in wall (Drift Watch, 2026-10-27): LastPing's own `/`
    # timed out once, the guessed `/mcp` said 401, and the report said "retry with --login" about a
    # URL that needs no sign-in. The 401 stays in the lines below; it just doesn't headline.
    guessed_auth = own_url_timed_out and not given & {"access-denied", "auth-required"}
    # Most specific, most actionable kind wins — each one sends the user somewhere different.
    if "registration-refused" in kinds:
        kind = "registration-refused"
    elif "sign-in-incomplete" in kinds:
        kind = "sign-in-incomplete"
    elif "sign-in-failed" in kinds:
        kind = "sign-in-failed"
    elif "access-denied" in kinds and not guessed_auth:
        kind = "access-denied"
    elif "auth-required" in kinds and not guessed_auth:
        kind = "auth-required"
        try:
            from .oauth_login import stored_login_unreadable
            if url and stored_login_unreadable(url):
                # A sign-in IS stored and could not be decrypted: "needs credentials" would hide it.
                kind = "login-unreadable"
        except Exception:  # noqa: BLE001 — a probe for a better label must never break the report
            pass
    elif "server-error" in kinds:
        # Above not-an-mcp-endpoint: one path answering 5xx says the service is there and failing;
        # the other paths' 404s say nothing about that.
        kind = "server-error"
    elif "not-an-mcp-endpoint" in kinds and not own_url_timed_out:
        kind = "not-an-mcp-endpoint"
    elif "timed-out" in kinds:
        # Above "unreachable" for the same reason as the two before it: a candidate that ACCEPTED
        # the connection and went quiet says more than the ones that refused outright, and sends
        # the user somewhere different.
        kind = "timed-out"
    elif url and kinds and kinds <= {"connect-failed"} and is_loopback_url(url):
        # EVERY attempt was refused at a loopback address: no process on this machine holds that
        # port. This is not "the server is down" — it is a stale entry, and the worse of the two
        # stale shapes (2026-09-02, `palmier-pro` at 127.0.0.1:19789 with the app uninstalled):
        # any process that binds the port answers AS this server to every client that already
        # trusts the name. No planted file, no privilege, a free port. A dangling COMMAND at least
        # needs a file written at a known path; this needs nothing. Named so the row can say it.
        kind = "nothing-listening"
    elif kinds == {"host-not-found"}:
        # Every attempt failed to resolve the name. One host is tried, so a mix means something
        # did answer, and the rules above decide.
        kind = "host-not-found"
    else:
        kind = "unreachable"

    # One attempt per LINE: httpx errors carry a "For more information check: <mdn url>" second line
    # that turns a 5-attempt ladder into an unreadable wall. Collapse each to a single line.
    # `or ""` is not defensive noise: this runs only when everything already failed, and an
    # attempt that somehow carries no message must not turn a readable failure ladder into an
    # AttributeError on the one path the user is relying on for an explanation.
    lines = [f"  - {label}: {' '.join((snap.error or 'no detail').split())}"
             for label, snap in attempts]
    if skipped:
        why = ("endpoint found, it refused this account" if kind == "access-denied"
               else "endpoint found, it needs credentials" if kind in (
                   "auth-required", "sign-in-failed", "sign-in-incomplete", "registration-refused",
                   "login-unreadable")
               else "a guessed path needs credentials" if guessed_auth and kinds & {
                   "access-denied", "auth-required"}
               else f"time budget {PERMUTE_BUDGET:.0f}s exhausted")
        lines.append(f"  - not attempted ({why}): " + ", ".join(skipped))
    if kind == "login-unreadable":
        head = ("a stored sign-in exists but cannot be decrypted (its key changed or was lost) — "
                "sign in again: `mcpgawk scan --http <url> --login`")
    elif kind == "sign-in-incomplete":
        head = ("sign-in not completed — the endpoint is live and asked you to sign in, but the "
                "browser approval did not come back (it timed out or was declined). Run the same "
                "command again and approve in the browser; the SDK said")
    elif kind == "sign-in-failed":
        head = ("sign-in failed — the endpoint is live and the sign-in broke, which may be "
                "mcpgawk's fault rather than the server's (the server's own client may work). "
                "`mcpgawk report` writes the details we need; the SDK said")
    elif kind == "registration-refused":
        head = ("the server refuses automatic client registration — sign in with a client you "
                "register with it yourself: `mcpgawk scan --http <url> --login --oauth-client-id <id>`")
    elif kind == "auth-required":
        head = ("authentication required — the endpoint is live but refused this scan; "
                "retry with `--login` or `--header \"Authorization: Bearer …\"`")
    elif kind == "access-denied":
        head = ("signed in, but the server refused access (HTTP 403) — the credential was accepted "
                "and this account is not allowed in; the server's own reason follows")
    elif kind == "server-error":
        head = ("the server is answering with errors (HTTP 5xx) — it is up but failing; the URL is "
                "right, try again later")
    elif kind == "timed-out":
        head = ("no answer within the time budget — the connection was accepted and the server "
                "never replied")
    elif kind == "nothing-listening":
        from urllib.parse import urlsplit
        where = urlsplit(url or "").netloc or "its loopback address"
        head = (f"nothing is listening on {where} — every attempt was refused. The entry is still "
                f"configured, so whatever binds that port next answers as this server")
    elif kind == "host-not-found":
        from urllib.parse import urlsplit
        where = urlsplit(url or "").hostname or "its host"
        head = f"the host name {where} does not resolve — nothing was contacted"
    else:
        head = (f"no MCP endpoint found — tried {len(attempts)} transport/path permutation"
                f"{'s' if len(attempts) != 1 else ''}")
    return ServerSnapshot(name=name, transport=declared, protocol_version=None,
                          error="\n".join([head + ":", *lines]), error_kind=kind)


def _missing_program(command: str) -> bool:
    """Is this stdio entry pointing at a program that is not on disk?

    Checked BEFORE launching, for two reasons. It is the difference between "your server crashed"
    and "this entry is stale", which are different user actions — and until this existed both
    collapsed into UNREACHABLE, because classification happened by exception type and a missing
    executable is not one of the typed cases.

    An absolute path is checked directly; a bare name is resolved on PATH the way a launch would.
    """
    if not command:
        return False
    if "/" in command or "\\" in command:
        return not Path(command).expanduser().exists()
    return shutil.which(command) is None


async def probe(entry: dict[str, Any], name: str) -> ServerSnapshot:
    """Dispatch a config entry (mcp.json shape) to the right transport.

    This is the ONE place a config entry becomes a snapshot, so it is the one place that can say
    which login the entry uses — stamped on every snapshot it returns, error paths included, so
    identity does not depend on whether the probe succeeded.
    """
    snap = await _probe(entry, name)
    return replace(snap, credential_fingerprint=credential_fingerprint(entry),
                   login_id=entry.get(LOGIN_ID_KEY), org_ref=_org_ref(snap, entry))


async def probe_held(session: ClientSession, entry: dict[str, Any],
                     name: str) -> ServerSnapshot:
    """Measure through a session SOMEONE ELSE opened and is holding — see `remote_login`.

    Servers that authenticate IN BAND (kite: a `login` tool returning a URL bound to the one
    session that asked) can only be observed signed-in from inside that same session. Every other
    path here opens its own, which is why the signed-in state has never been measured.

    It goes through `_snapshot` and stamps the credential fingerprint exactly as `probe` does, so
    a held-session measurement lands on the SAME store key as an ordinary scan of the same entry.
    A second, hand-rolled listing would key or pin differently and manufacture drift between two
    views of one server.
    """
    # The transport is what the held session actually SPEAKS, not what the entry declares:
    # `remote_login.held_session` opens a stdio pipe for a command and streamable HTTP for a URL,
    # never SSE. `probe_url` records the candidate that answered, so an entry declaring `sse`
    # over a server that speaks streamable HTTP is recorded as `http` by an ordinary scan — and
    # stamping the declared word here would make the held view differ from it (`transport_changed`
    # drift, or a different legacy key: manufactured drift between two views of one server, the
    # exact class this function's docstring promises to avoid).
    transport = "stdio" if entry.get("command") else "http"
    # Bounded and converted like every other measuring path: a server that hangs or errors AFTER
    # the sign-in must become an error row, not an exception thrown across the thread boundary
    # that kills the whole scan (`_measure_through_signin` runs this via a future).
    snap = await _bounded(lambda: _snapshot(session, name, transport), name, transport,
                          DEFAULT_TIMEOUT)
    return replace(snap, credential_fingerprint=credential_fingerprint(entry),
                   login_id=entry.get(LOGIN_ID_KEY), org_ref=_org_ref(snap, entry))


def _org_ref(snap: ServerSnapshot, entry: dict[str, Any]) -> dict[str, str] | None:
    """The organisation identity of a NAMELESS server (org_identity); None when it says its name,
    which keeps the id it has today. Decided from what the server said, never from the store key:
    a named server whose name collided is keyed by config name too, and keeps today's id."""
    asserted = (snap.server_info or {}).get("name")
    if isinstance(asserted, str) and asserted.strip():
        return None
    from .org_identity import ref_for
    return ref_for(entry)


async def _probe(entry: dict[str, Any], name: str) -> ServerSnapshot:
    if entry.get("command"):
        # Desktop EXTENSIONS launch through placeholders (`${__dirname}`, `${user_config.*}`).
        # verify has resolved them since 38i-q; the SCAN path never did, so an extension like
        # Revolut X launched the literal string `node ${__dirname}/dist/index.js`, failed, and
        # recorded UNREACHABLE — which then gated every downstream surface (no baseline → no
        # sign-in button → "the revolut login is not even starting", founder 2026-08-14). Resolve
        # with Desktop's OWN values (settings file, else manifest defaults) — the same launch
        # Desktop itself performs; an extension that genuinely cannot launch outside Desktop
        # still refuses honestly (resolve returns None → the raw entry → command-missing).
        from . import dxt as _dxt
        entry = _dxt.resolve_for_launch(entry) or entry
        command = entry["command"]
        if _missing_program(command):
            # Not launched: there is nothing to launch. Worth its own kind because a configured
            # entry pointing at a path that no longer exists is a standing, PRE-APPROVED execution
            # slot — whatever later lands at that path runs under every agent that still lists it,
            # with no fresh approval. Found by comparing this scanner against a general-purpose
            # agent, which flagged three clients still pointing at the same deleted binary.
            return ServerSnapshot(
                name=name, transport="stdio", protocol_version=None,
                error=f"the program this entry launches does not exist: {command}",
                error_kind="command-missing")
        return await probe_stdio(name, command, entry.get("args"), entry.get("env"))
    url = entry.get("url")
    if not url:
        return ServerSnapshot(name=name, transport="?", protocol_version=None,
                              error="entry has neither `command` (stdio) nor `url` (http/sse)",
                              error_kind="misconfigured")
    # A config entry's `transport` is a CLAIM, and a stale one more often than not — so it only sets
    # the order we try things in, never what we trust. See probe_url / transport.py.
    # Claude Code and VS Code spell it `type` ("sse" / "http" / "streamable-http"); reading only
    # `transport` tried every correctly declared SSE server as HTTP first and told the user to fix
    # a config that was right. `type: "local"` (opencode) is a command, not a transport claim.
    _type = str(entry.get("type") or "").lower().replace("_", "-")
    transport = entry.get("transport") or ("sse" if _type == "sse" else "http")
    headers = entry.get("headers")
    auth = None
    if entry.get("_refreshable_login"):
        # The stored login, able to REFRESH — and refusing to open a browser. With a provider the
        # permutation ladder is off, as it is for --login: a credential is offered to the URL the
        # config names, never to guesses.
        from .oauth_login import refresh_only_provider
        auth = refresh_only_provider(str(entry["_refreshable_login"]))
    if auth is None:
        return await probe_url(name, url, headers, declared=transport)
    # A refresh is one extra round trip to the token endpoint before the MCP handshake.
    return await probe_url(name, url, headers, HTTP_TIMEOUT * 2, auth, declared=transport,
                           permute=False)
