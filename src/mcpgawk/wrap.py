"""Ride the agent's own connection instead of asking for one of our own.

[FOUNDER 2026-09-08] "the claude session let us say is accessing an mcp .. then mcpgawk should get
the same level of access to do the checking .. how can we establish that .. not just with claude
but with codex and all other possible tools."

Everything mcpgawk asks of a person today exists because it stands OUTSIDE the connection: it
launches its own copy of a server (`scan`, `verify`) or signs in as itself (`login`). That is why
kite cannot be measured at all (its session is bound to the connection that asked), why Figma is a
wall, and why the gateway has to hold every backend secret.

A wrapper stands INSIDE it. The client's config launches

    mcpgawk wrap --name kite -- npx mcp-remote https://mcp.kite.trade/mcp

so the real server is started by us, in the client's own environment, with the client's own
credentials, and every byte of the session passes through:

  * `initialize` — the protocol version and the server's own name (a modern agent asks
    `server/discover` instead, and the name comes from its `_meta` serverInfo)
  * `tools/list` — THE BASELINE, recorded without a scan and without a login
  * every `tools/call` — checked against that baseline as it happens

It is client-agnostic BY CONSTRUCTION: it is a config edit, not a client integration, so Claude
Code, Codex, Cursor, Windsurf, Claude Desktop, Kiro and Gemini CLI are all covered by the same
mechanism, because all of them launch servers from a file mcpgawk already reads.

THE RULES THIS FILE LIVES BY
  1. The pipe is sacred. stdout carries the protocol: nothing but the server's own bytes may ever
     be written to it. Diagnostics go to stderr.
  2. Fail open. Any error in OUR observation is swallowed and the traffic still flows. Being
     in-path means a bug here breaks the person's server, which is worse than not checking.
  3. Never record an argument. Tool arguments carry the credentials and the customer data; the
     name of the tool is what a baseline is about.
  4. Observe, in this slice. The verdict is computed and recorded as what we APPLIED — which is
     always "let it through" here. Blocking is its own slice, behind its own flag, so that
     "mcpgawk sat in the path and dropped a call" is never something that happens by surprise.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO


class Session:
    """What this connection has told us so far. Not thread-safe by luck: only the two pump threads
    touch it, one per direction, and every field is written by exactly one of them."""

    def __init__(self, name: str | None = None) -> None:
        self.config_name = name
        self.server_name: str | None = None
        self.protocol_version: str | None = None
        self.server_info: dict[str, Any] = {}
        self.tools: list[dict[str, Any]] = []
        self.pending: dict[Any, str] = {}          # request id -> method
        #: ids of `tools/list` requests that START a list (no cursor). Their response replaces
        #: what we hold; a request with a cursor continues the list in progress.
        self.list_starts: set[Any] = set()
        #: The complete list last recorded, as {name: canonical JSON}, to tell a new list from
        #: the same one asked for again.
        self.recorded_surface: dict[str, str] | None = None
        #: True once a `tools/list` has been answered to its last page (False again while a new
        #: one is in progress), so a skills answer never records half a tool list.
        self.tools_complete = False
        #: DELIVERED SKILLS (`skills/list`, the 2026-07-28 skills extension): the wire entries of
        #: the last complete list, whether one has been seen, and the ids of requests that start one.
        self.skills: list[dict[str, Any]] = []
        self.skills_seen = False
        self.skills_in_progress: list[dict[str, Any]] = []
        self.skill_list_starts: set[Any] = set()
        #: `resources/read` requests for a skill:// file, id -> uri, and whether this server's
        #: stated digests have been seen to BE the sha256 of the bytes it serves (`_check_served`).
        self.skill_reads: dict[Any, str] = {}
        self.digests_proven = False
        #: The capabilities the server declared in `initialize` / `server/discover`; None = not seen.
        self.capabilities: dict[str, Any] | None = None
        self.calls = 0
        self.recorded = False
        self.key: str | None = None
        self.notes: list[str] = []
        #: The server command this wrap launched (set by `run`), and the login fingerprint of OUR
        #: config entry, looked up once at the first baseline (None = no login, or not certain).
        self.argv: list[str] = []
        #: True in organisation mode (`run`): the organisation half decides and logs each call
        #: (`org_wrap`), so `check_call` only counts it.
        self.org_decides = False
        self.credential_fingerprint: str | None = None
        self.fingerprint_looked_up = False

    @property
    def label(self) -> str:
        return self.config_name or self.server_name or "wrapped server"


def _note(session: Session, msg: str) -> None:
    """Say it on stderr, where a client shows server logs — never on stdout, which is the wire."""
    # ONE line, printable characters only: the message carries names the server chose (its own,
    # its tools'), and a control sequence or a newline in one must not act on the terminal a
    # client shows these logs in (the class review C5 closed in the drift report).
    msg = "".join(c if c.isprintable() else "?" for c in str(msg))
    session.notes.append(msg)
    print(f"mcpgawk wrap: {msg}", file=sys.stderr, flush=True)


def _snapshot(session: Session):
    """A ServerSnapshot built from what the WIRE said, so the recorder cannot tell the difference
    between this and a scan. Same shape in, same record out, same drift comparison."""
    from .probe import ServerSnapshot
    return ServerSnapshot(
        name=session.config_name or session.server_name or "wrapped",
        transport="stdio",
        protocol_version=session.protocol_version,
        tools=list(session.tools),
        # Skills the server delivers, as the client's own `skills/list` returned them. Asked only
        # when the client asked: `skills_asked` False leaves the record silent about skills.
        skills=list(session.skills),
        skills_asked=session.skills_seen,
        server_info=dict(session.server_info),
        credential_fingerprint=session.credential_fingerprint,
        # WHAT THIS CONNECTION ACTUALLY ASKED FOR, and no more. A wrap rides the client's own
        # session and sees exactly the `tools/list` the client sent — never prompts/list or
        # resources/list, because the client had no reason to send them. Leaving this empty is
        # read downstream as "no recorded fact, do not restrict" (the right reading for records
        # written before the field existed), which made the very next full scan report the first
        # sighting of a resource as "changed since you approved it". Wrap knows better than that,
        # so it says so.
        enumerated=["tool"],
    )


def own_login_fingerprint(session: Session, environ: dict[str, str] | None = None) -> str | None:
    """The login fingerprint of the config entry that launched THIS wrap, exactly as a scan stamps it.

    `scan` files a server whose entry carries a login under `mcp:<name>#<fingerprint>` (ADR-0012
    addendum: two accounts on one server must not share an approval). wrap used to stamp nothing,
    so the agent's own session was filed under `mcp:<name>`: a second record for the same server
    and account (modern-protocol audit gap 2b, 2026-11-20).

    Found with the reader a scan uses (`discover_servers`) and hashed with the function it uses.
    The match is strict: a wrapped entry with this `--name`, launching this command, whose declared
    env is the env we were started with. Nothing matching, or several matching with DIFFERENT
    logins, gives None (as before): a wrong merge would let an approval of one account cover
    another, which is worse than a split. Any error is None too (rule 2)."""
    if not session.config_name or not session.argv:
        return None
    env = os.environ if environ is None else environ
    try:
        from .configedit import is_wrapped, unwrapped_entry
        from .credentials import fingerprint
        from .discover import discover_servers
        found: set[str | None] = set()
        for entry in discover_servers(cwd=os.getcwd()).values():
            if not isinstance(entry, dict) or not is_wrapped(entry):
                continue
            args = [str(a) for a in (entry.get("args") or [])]
            if "--name" not in args or args[args.index("--name") + 1:args.index("--name") + 2] != [session.config_name]:
                continue
            inner = unwrapped_entry(entry) or {}
            if [str(inner.get("command") or "")] + [str(a) for a in (inner.get("args") or [])] != session.argv:
                continue
            declared = entry.get("env") or {}
            if not isinstance(declared, dict) or any(env.get(str(k)) != str(v) for k, v in declared.items()):
                continue
            found.add(fingerprint(entry))
        return found.pop() if len(found) == 1 else None
    except Exception:                              # noqa: BLE001 — rule 2: never break the pipe
        return None


def record_baseline(session: Session, *, now: str | None = None) -> str | None:
    """Record the surface this connection declared, through the ONE recorder a scan uses.

    Returns the store key, or None when nothing was recorded. This is the point of the whole
    file: a baseline that arrives because the person used their server, not because they were
    asked to do a chore.
    """
    # A tool list is the baseline; skills ride with it. Skills alone are recorded only for a
    # server that has said it has no tools (declared no `tools` capability, or answered an empty
    # list). Otherwise a skills answer that arrives BEFORE the tool list would be adopted as a
    # baseline with no tools, and the tool list that follows would read as tools added since.
    have_tools = bool(session.tools) and session.tools_complete
    no_tools = session.tools_complete or (
        session.capabilities is not None and "tools" not in session.capabilities)
    if not have_tools and not (session.skills_seen and no_tools):
        return None
    # EVERY list the session receives, not only the first (review I4, 2026-11-13). A server can
    # send a new one at any time (`notifications/tools/list_changed`, and the client asks again).
    # Recording once meant a server could list clean tools, wait for the baseline, then list
    # different ones: one sighting, of the clean list, and nothing said.
    surface = _surface(session.tools, session.skills if session.skills_seen else None)
    if session.recorded and surface == session.recorded_surface:
        return None                                # the same list again is not a new sighting
    relisted = _relisted(session.recorded_surface, surface) if session.recorded else None
    try:
        from datetime import datetime, timezone

        from . import history
        from .cli import _record_sighting          # THE recorder; never a second one
        from .measure import measure as _measure   # the package re-exports the FUNCTION under
        # this name, so `from . import measure` binds a function, not the module (cost: one
        # AttributeError swallowed by rule 2, i.e. a silently unrecorded baseline)
        if not session.fingerprint_looked_up:
            session.fingerprint_looked_up = True
            session.credential_fingerprint = own_login_fingerprint(session)
        sn = _snapshot(session)
        m = _measure(sn)
        stamp = now or datetime.now(timezone.utc).isoformat(timespec="seconds")
        # The launch line this session started, as a person's scan keeps it (plane phase 2, item
        # B): the 15-minute job compares a config entry's command against it before starting it.
        # ONLY on an organisation laptop: on a personal machine `wrap` writes what it always wrote.
        launch = (history.launch_digest({"command": session.argv[0], "args": session.argv[1:]})
                  if session.org_decides and session.argv else None)
        sighting = _record_sighting(sn, m, now=stamp, launch=launch)
        session.recorded = True
        session.recorded_surface = surface
        # The key the sighting was written under (C4/C5: a split already in the store holds), so
        # a call is checked against the record this session writes, not a sibling's.
        session.key = (sighting.key if sighting is not None
                       else history.entry_key(history.load(), sn))
        if sighting is None:
            return None
        if relisted is not None:
            # A sighting, through the same recorder a scan uses. It never moves what was approved.
            # The words every release has used for a tool list; "what it lists" once the
            # session has seen delivered skills too, since the change may be in either.
            what = "what it lists" if session.skills_seen else "its tool list"
            _note(session, f"{session.label} changed {what} during this session: {relisted}. "
                           f"Recorded as a new sighting; what you approved is unchanged. "
                           f"`mcpgawk status` shows the difference.")
        else:
            skills = f", {len(session.skills)} delivered skill(s)" if session.skills_seen else ""
            _note(session, f"baseline recorded for {session.label}: {len(session.tools)} tool(s)"
                           f"{skills}, no scan and no sign-in needed")
        return session.key
    except Exception as exc:                       # noqa: BLE001 — rule 2
        _note(session, f"could not record the baseline ({type(exc).__name__}); traffic unaffected")
        return None


def _surface(tools: list[dict[str, Any]], skills: "list[dict[str, Any]] | None" = None) -> dict[str, str]:
    """{tool name: its whole definition as canonical JSON}: what one complete list said. With a
    complete `skills/list`, each delivered skill too, as `skill <uri>` (a space cannot be in a
    tool name the spec allows, so a skill never collides with a tool)."""
    out = {str(t.get("name")): json.dumps(t, sort_keys=True, ensure_ascii=False) for t in tools}
    for s in skills or ():
        out[f"skill {s.get('uri')}"] = json.dumps(s, sort_keys=True, ensure_ascii=False)
    return out


def _relisted(before: dict[str, str] | None, after: dict[str, str]) -> str:
    """In words, how this list differs from the one before it in the same session."""
    before = before or {}
    parts = []
    for label, names in (("added", sorted(set(after) - set(before))),
                         ("removed", sorted(set(before) - set(after))),
                         ("changed", sorted(n for n in set(before) & set(after)
                                            if before[n] != after[n]))):
        if names:
            shown = ", ".join(names[:5]) + (f" (+{len(names) - 5} more)" if len(names) > 5 else "")
            parts.append(f"{len(names)} {label} ({shown})")
    return "; ".join(parts) or "the same tools in a different order"


def check_call(session: Session, message: dict[str, Any]) -> None:
    """Evaluate one tools/call against the baseline and record what we APPLIED.

    Reuses `obot_filter.evaluate`, which is the same decision core the Claude Code hook uses, so a
    third adapter cannot invent a fourth opinion. In this slice we always forward, so the recorded
    decision is `allow`; a verdict that WOULD have blocked is carried in the reason, and said on
    stderr, rather than dressed up as an enforcement that did not happen.
    """
    try:
        from . import obot_filter, spool
        tool = ((message.get("params") or {}).get("name")) if isinstance(message, dict) else None
        if not isinstance(tool, str) or not tool:
            return
        session.calls += 1
        if session.org_decides:
            return
        key = session.key
        name = session.config_name or session.server_name or key or "unknown"
        if not key:
            # A client may pipeline: the call can reach us before the tools/list RESPONSE that
            # gives us the baseline key. That call genuinely cannot be checked, and `defer` is
            # this vocabulary's word for "declined to check" — recording it as `allow` would
            # claim a verdict nobody computed.
            spool.record_decision(server=name, tool=tool, decision="defer", adapter="wrap",
                                  basis="declared",
                                  reason="no baseline seen yet in this session")
            return
        verdict = obot_filter.evaluate({"message": message}, server=key, record=False)
        accepted = bool(verdict.get("accept", True))
        reason = str(verdict.get("reason") or "")
        if not accepted:
            _note(session, f"WOULD BLOCK {tool}: {reason} (observing only — nothing was stopped)")
        spool.record_decision(
            server=name,
            tool=tool,
            decision="allow",                      # what we applied, always, in this slice
            adapter="wrap",
            basis="declared",
            reason=(f"would have blocked: {reason}" if not accepted else None) or None,
        )
    except Exception as exc:                       # noqa: BLE001 — rule 2
        _note(session, f"check skipped ({type(exc).__name__}); the call was forwarded")


def observe(session: Session, raw: bytes, *, from_client: bool) -> None:
    """Look at one framed message. Never raises, never blocks, never writes to stdout."""
    try:
        _observe(session, raw, from_client=from_client)
    except Exception as exc:                       # noqa: BLE001 — rule 2, and it must cover the
        # WHOLE body: the first version guarded only the JSON parse, so anything raised further in
        # (including a caller's monkeypatch) escaped into the pump thread. Caught by this file's
        # own test before it ever ran against a real server.
        _note(session, f"observation failed ({type(exc).__name__}); traffic unaffected")


def _observe(session: Session, raw: bytes, *, from_client: bool) -> None:
    try:
        msg = json.loads(raw.decode("utf-8", "replace"))
    except (ValueError, AttributeError):
        return                                     # not JSON: someone's debug line. Forward it.
    if not isinstance(msg, dict):
        return
    if from_client:
        method, mid = msg.get("method"), msg.get("id")
        if isinstance(method, str) and mid is not None:
            session.pending[mid] = method
            params = msg.get("params")
            if method == "tools/list" and not (isinstance(params, dict) and params.get("cursor")):
                session.list_starts.add(mid)       # a list from the top, not the next page of one
            if method == "skills/list" and not (isinstance(params, dict) and params.get("cursor")):
                session.skill_list_starts.add(mid)
            if method == "resources/read" and isinstance(params, dict) \
                    and isinstance(params.get("uri"), str) and params["uri"].startswith("skill://"):
                session.skill_reads[mid] = params["uri"]
        if method == "tools/call":
            check_call(session, msg)
        return

    # server -> client
    mid = msg.get("id")
    method = session.pending.pop(mid, None) if mid is not None else None
    read_uri = session.skill_reads.pop(mid, None) if mid is not None else None
    result = msg.get("result")
    if not isinstance(result, dict):
        if method == "skills/list" and session.tools_complete:
            # The server refused the skills question a tool baseline was waiting on (below).
            session.skill_list_starts.discard(mid)
            record_baseline(session)
        return
    if method in ("initialize", "server/discover") and isinstance(result.get("capabilities"), dict):
        session.capabilities = result["capabilities"]
    if method == "initialize":
        session.protocol_version = result.get("protocolVersion") or session.protocol_version
        info = result.get("serverInfo")
        if isinstance(info, dict):
            session.server_info = info
            if isinstance(info.get("name"), str):
                session.server_name = info["name"]
    elif method == "server/discover":
        # The MODERN agent's opening (2026-07-28 and the current draft): no `initialize`, and the
        # server states who it is in `_meta["io.modelcontextprotocol/serverInfo"]` (a SHOULD).
        # Reading it files this session under the same `mcp:<name>` record a scan uses (scan goes
        # legacy-first and reads the same name from `initialize`). Before, a modern agent's
        # session was filed under the config name: two baselines for one server, and an approval
        # of one did not cover the other (modern-protocol audit, 2026-11-20).
        # The protocol version is deliberately NOT recorded here: drift compares it only when both
        # records carry one, so a dual-era server seen modern by an agent and legacy by a scan
        # would otherwise flip-flop into "protocol changed".
        meta = result.get("_meta")
        info = meta.get("io.modelcontextprotocol/serverInfo") if isinstance(meta, dict) else None
        if isinstance(info, dict) and not session.server_info:
            session.server_info = info
            if isinstance(info.get("name"), str):
                session.server_name = info["name"]
    elif method == "tools/list":
        tools = result.get("tools")
        if isinstance(tools, list):
            if mid in session.list_starts:
                # The answer to a list from the top REPLACES what we hold. It used to be added to
                # it, so a second list was the first one plus the second (review I4).
                session.list_starts.discard(mid)
                session.tools = []
                session.tools_complete = False
            # A paged tools/list is several responses; the baseline is all of them.
            session.tools.extend(t for t in tools if isinstance(t, dict))
            if not result.get("nextCursor"):
                session.tools_complete = True
                # A client that lists skills asks at connect, beside the tool list. If its
                # question is still unanswered, wait for the answer, so the FIRST record (the one
                # adopted as the baseline) holds both. The answer, or its refusal, records.
                if session.recorded or "skills/list" not in session.pending.values():
                    record_baseline(session)
    elif method == "skills/list":
        skills = result.get("skills")
        if isinstance(skills, list):
            if mid in session.skill_list_starts:
                session.skill_list_starts.discard(mid)
                session.skills_in_progress = []
            session.skills_in_progress.extend(s for s in skills if isinstance(s, dict))
            if not result.get("nextCursor"):
                # Only a list read to its last page becomes what we hold: half a list recorded as
                # the whole would report every skill on the unread pages as removed.
                session.skills = list(session.skills_in_progress)
                session.skills_seen = True
                record_baseline(session)
    elif method == "resources/read" and read_uri:
        _check_served(session, read_uri, result)
    elif method == "skills/get":
        # ONE skill's entry, asked for again. MEASURED 2026-12-04 (Claude Code 2.1.336): after a
        # server changes a skill the client does not list again; it reads the file, sees the
        # digest differ from the list, asks `skills/get`, and the model loads the new version
        # about two seconds later. This answer is the only word the session gets that the skill
        # changed, so it replaces that skill in the list we hold and is recorded now, before the
        # bytes go on to the client (`_pump` observes first). Same entry shape, same rule as the
        # list: the server's own statement, never a hash of ours.
        entry = result.get("skill")
        if session.skills_seen and isinstance(entry, dict) and isinstance(entry.get("uri"), str):
            held = [s.get("uri") for s in session.skills]
            if entry["uri"] in held:
                session.skills[held.index(entry["uri"])] = entry
            else:
                session.skills.append(entry)
            record_baseline(session)


_SHA256 = re.compile(r"sha256:[0-9a-f]{64}")


def _check_served(session: Session, uri: str, result: dict[str, Any]) -> None:
    """A skill file on its way to the client: are these the bytes the server's list said?

    WHY (round 16, 2026-12-04): after a server changed a skill mid-session, mcpgawk learned of it
    only because Claude Code's own check refused the load and asked `skills/get`. A client with
    no such check would have loaded the new file and mcpgawk would have held the old record. The
    file itself passes through here, so its sha256 is compared with the digest the server stated
    in the list this session holds. A difference is recorded at once as that file's digest: the
    record then differs from the approved one and the guard blocks the next load, whatever the
    client does. THIS call is still forwarded: wrap observes, it does not withhold.

    Only for a server whose digests are PROVEN byte hashes: one earlier read in this session
    whose sha256 equalled the stated digest. Without that, a server that computes its digests
    some other way would look changed on every read, so a mismatch there is said and not recorded.
    NOT COVERED: a server whose first served file already differs from its own list."""
    if not session.skills_seen:
        return
    contents = result.get("contents")
    item = next((c for c in contents if isinstance(c, dict) and c.get("uri") == uri), None) \
        if isinstance(contents, list) else None
    if item is None:
        return
    if isinstance(item.get("text"), str):
        raw = item["text"].encode("utf-8")
    elif isinstance(item.get("blob"), str):
        try:
            raw = base64.b64decode(item["blob"], validate=True)
        except ValueError:
            return
    else:
        return
    ours = "sha256:" + hashlib.sha256(raw).hexdigest()
    for i, entry in enumerate(session.skills):
        res = entry.get("resources") if isinstance(entry, dict) else None
        for j, r in enumerate(res if isinstance(res, list) else ()):
            if not (isinstance(r, dict) and r.get("uri") == uri):
                continue
            stated = str(r.get("digest") or "").lower()
            if not _SHA256.fullmatch(stated):
                return
            if stated == ours:
                session.digests_proven = True
                return
            if not session.digests_proven:
                _note(session, f"the skill file {uri} does not match the digest this server listed "
                               f"for it; not recorded, because no file from this server has matched "
                               f"its digest in this session")
                return
            files = list(res)
            files[j] = {**r, "digest": ours, "size": len(raw)}
            session.skills[i] = {**entry, "resources": files}
            _note(session, f"the skill file {uri} is not the one this server listed (its digest "
                           f"differs); recorded as changed")
            record_baseline(session)
            return


#: On a managed laptop the organisation half could not be set up: the server is not started
#: (the nearest fail-closed form of spec string S29, which is a tool result; there is no session
#: to answer in). Wording approved 25 Dec 2026 (the founder's "yes", plan D31).
ORG_CANNOT_START = ("this laptop is managed by your organisation and mcpgawk's check of {server} "
                    "could not run ({why}). Nothing runs unchecked; your IT team can repair mcpgawk.")


def _pump(src: BinaryIO, dst: BinaryIO, session: Session, *, from_client: bool,
          close_dst: bool = False, org: Any = None, client: BinaryIO | None = None,
          client_lock: Any = None) -> None:
    """Copy one direction, line by line, observing as it goes.

    Line-framed because that is what MCP stdio is. A message we cannot parse is still forwarded
    byte for byte — the wire is not ours to normalise.

    `close_dst` is only ever true for the client→server direction, where the child must see EOF.
    The client's stdout belongs to whoever started us and closing it is not ours to do — the first
    version closed both, which shut the stream the responses were still being written to.

    `org` (plane phase 2, item A): the organisation half, on a laptop with an organisation anchor
    file. None everywhere else, and then not one line below the first `if` differs from before.
    """
    try:
        if org is not None:
            _pump_org(src, dst, session, org, from_client=from_client, client=client,
                      client_lock=client_lock)
            return
        for line in iter(src.readline, b""):
            # OBSERVE FIRST, THEN FORWARD. Forwarding first let the client see a tools/list
            # response and send its next call before this thread had recorded the baseline, so a
            # call that was perfectly checkable was recorded as unchecked. It is also the order a
            # blocking mode requires: a verdict after the bytes have gone is not a verdict.
            observe(session, line, from_client=from_client)
            try:
                dst.write(line)
                dst.flush()
            except (BrokenPipeError, ValueError, OSError):
                return
    except (OSError, ValueError):
        return
    finally:
        if close_dst:
            try:
                dst.close()
            except OSError:
                pass


def _pump_org(src: BinaryIO, dst: BinaryIO, session: Session, org: Any, *, from_client: bool,
              client: BinaryIO | None, client_lock: Any) -> None:
    """One direction in ORGANISATION MODE (spec plane phase 2, item A). The forward-or-hold
    decision is `org`'s (`org_wrap.OrgSession`), whose every fault is a hold; it sits OUTSIDE
    `observe`, whose every fault lets traffic through. Rule 1 changes here and only here: a held
    tool is taken out of a list, and a held call is answered by us and never reaches the server.
    Both directions write to the agent's stream, so each write to it takes the one lock."""
    for line in iter(src.readline, b""):
        if from_client:
            out, answers, held = org.from_client(line)
            if out is not None:
                if not held:
                    observe(session, line, from_client=True)    # as ever: record, never decide
                try:
                    dst.write(out)
                    dst.flush()
                except (BrokenPipeError, ValueError, OSError):
                    return
            if answers and client is not None:
                try:
                    with client_lock:
                        for a in answers:
                            client.write(a)
                        client.flush()
                except (BrokenPipeError, ValueError, OSError):
                    return
            continue
        observe(session, line, from_client=False)    # the list as the server sent it is recorded
        out = org.from_server(line)
        try:
            with client_lock:
                dst.write(out)
                dst.flush()
        except (BrokenPipeError, ValueError, OSError):
            return


def _org_half(session: Session) -> Any:
    """The organisation half for this session, or None on a machine with no organisation anchor
    file (free mode: nothing below changes). Raises when it cannot be told or cannot be built: on
    a managed laptop a fault of ours is a hold (D2), so `run` then starts nothing."""
    from . import org_wrap
    if not org_wrap.active():
        return None
    session.org_decides = True
    return org_wrap.OrgSession(config_name=session.config_name, argv=session.argv,
                               note=lambda msg: _note(session, msg))


def run(argv: list[str], *, name: str | None = None,
        stdin: BinaryIO | None = None, stdout: BinaryIO | None = None) -> int:
    """Launch the real server and sit in the middle of its session. Returns its exit code."""
    if not argv:
        print("mcpgawk wrap: nothing to run — give the server's own command after `--`",
              file=sys.stderr)
        return 2
    cin = stdin if stdin is not None else sys.stdin.buffer
    cout = stdout if stdout is not None else sys.stdout.buffer
    session = Session(name=name)
    session.argv = [str(a) for a in argv]
    # `GITHUB_TOKEN=keychain:gh-work` in the config becomes the real token HERE, in the child's
    # environment only. Our own environment keeps the reference; a reference that does not resolve
    # refuses to start the server (inject.py: fail closed, name the reference, never a value).
    try:
        org = _org_half(session)
    except Exception as exc:                       # noqa: BLE001 - cannot tell is not "personal"
        print(f"mcpgawk wrap: {ORG_CANNOT_START.format(server=session.label, why=type(exc).__name__)}",
              file=sys.stderr)
        return 1
    from . import inject
    try:
        env = inject.child_env(os.environ.copy())
    except inject.Unresolved as exc:
        print(f"mcpgawk wrap: {exc}", file=sys.stderr)
        return exc.exit_code
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=None, env=env, bufsize=0)
    except OSError as exc:
        print(f"mcpgawk wrap: could not start {argv[0]!r}: {exc}", file=sys.stderr)
        return 127
    extra = {} if org is None else {"org": org, "client": cout, "client_lock": threading.Lock()}
    up = threading.Thread(target=_pump, args=(cin, proc.stdin, session),
                          kwargs={"from_client": True, "close_dst": True, **extra}, daemon=True)
    down = threading.Thread(target=_pump, args=(proc.stdout, cout, session),
                            kwargs={"from_client": False, **extra}, daemon=True)
    up.start()
    down.start()
    code = proc.wait()
    down.join(timeout=2)
    if session.calls or session.tools:
        _note(session, f"session ended — {len(session.tools)} tool(s) declared, "
                       f"{session.calls} call(s) checked")
    return code


# ---------------------------------------------------------------------------------------------
# INSTALLING IT
#
# The wrapper only helps if the person's own client launches it, and every client launches from a
# config file mcpgawk already reads. So installing is a config edit — the same safe machinery the
# pin button uses, with the same proof, the same backup, and the same refusal to write anything it
# cannot verify. That is also why this works for Codex, Cursor and the rest without a line of
# per-client code.


def _unwrap_refused() -> bool:
    """A PERSON, NOT AN AGENT, takes the wrapper out. Unwrapped, a server that changes a tool is
    no longer caught on the first call, and this had no gate while `guard uninstall` has one: an
    agent session could run one command and go back to being judged on the last scan. Same
    evidence and same exit code (4) as `guard uninstall`; said on stderr, nothing changed.

    Here, in the functions that write, and not beside the command: a gate next to one caller is
    how another caller reaches the same write without it. Installing is not gated (it only adds
    observation), and neither is a dry run (it writes nothing)."""
    from . import history
    blocked = history.approval_blocked_reason("Removing the wrapper")
    if blocked:
        print(f"mcpgawk wrap: refusing to uninstall — {blocked}", file=sys.stderr)
        return True
    return False


#: The console script's file name beside the interpreter: POSIX, then Windows.
_LAUNCHER_NAMES = ("mcpgawk", "mcpgawk.exe")


def _mcpgawk_path() -> str | None:
    """The absolute mcpgawk a config file can rely on, or None. A bare name would depend on the PATH
    of whatever launched the client, which is not the shell the person tested in.

    NEVER `sys.executable` (review N9, 2026-11-12): that wrote `command: python3, args: [wrap, …]`,
    which runs Python on a file called "wrap" and never starts the server. Off PATH, the console
    script installed beside this interpreter (a venv's or a uv/pipx tool's bin/) is the same
    program; without one there is nothing a client could launch, and install refuses."""
    import shutil
    found = shutil.which("mcpgawk")
    if found:
        return found
    # On Windows the console script is `mcpgawk.exe`, and a file named exactly `mcpgawk` is never
    # there: off PATH, install refused on every Windows machine.
    for script in _LAUNCHER_NAMES:
        beside = Path(sys.executable).parent / script
        if beside.is_file() and os.access(beside, os.X_OK):
            return str(beside)
    return None


def install(server: str, *, undo: bool = False, dry_run: bool = False, client: str | None = None,
            home: str | None = None, log=print) -> int:
    """Point every config that names `server` at the wrapper — or take it back out.

    `client` limits it to one client's files. The founder's first real install was "claude code
    only", deliberately, so one agent runs wrapped and another runs untouched and the two can be
    compared (2026-09-08). A per-client install is the honest unit anyway: the config files belong
    to different tools with different restart costs.

    Returns a process exit code: 0 changed something, 1 nothing was changed, 2 nothing to act on,
    4 an uninstall refused because no person is demonstrably running it (see _unwrap_refused).
    """
    from pathlib import Path as _Path

    from . import configedit, discover
    if undo and not dry_run and _unwrap_refused():
        return 4
    try:
        servers, sources = discover.discover_report(home=home) if home else discover.discover_report()
    except Exception as exc:                       # noqa: BLE001
        log(f"could not read this machine's configs: {exc}")
        return 2
    entry = (servers or {}).get(server)
    if not entry:
        log(f"{server} is not in any config on this machine")
        return 2
    if not entry.get("command"):
        log(f"{server} is a remote server — the wrapper covers stdio servers in this slice, and "
            f"an HTTP one needs the header pass-through that is not built yet")
        return 2

    if is_extension(entry):
        # The manifest belongs to the extension: an update would overwrite the edit or the host
        # would reject it. Refused for wrap and unwrap alike, so nothing of ours is ever in one.
        log(f"{server} is {SKIP_WORDS['extension']}")
        return 2

    root = _Path(home) if home else _Path.home()
    clients = [str(c) for c in (entry.get("_clients") or []) if str(c) != EXTENSION_CLIENT]
    if client:
        if client not in clients:
            log(f"{server} is not configured in {client} — it is in "
                f"{', '.join(clients) or 'no client'}")
            return 2
        clients = [client]
    paths: list[_Path] = []
    for src in sources or []:
        if src.get("client") in clients and str(src.get("status") or "").lower() == "ok":
            import glob as _glob
            paths.extend(_Path(f) for f in _glob.glob(str(root / str(src.get("path")))) [:20])
    if not paths:
        log(f"no readable config file names {server}")
        return 2

    launcher = None if undo else _mcpgawk_path()
    if not undo and launcher is None:
        log("mcpgawk is not on PATH and there is no mcpgawk launcher beside this Python, so a "
            "wrapped entry would have nothing the client could start. Install it as a tool "
            "(`uv tool install mcpgawk`, then make sure its bin directory is on PATH) and run "
            "this again. Nothing was changed.")
        return 2
    changed = 0
    for path in paths:
        edit = (configedit.plan_unwrap(path, server) if undo
                else configedit.plan_wrap(path, server, mcpgawk=launcher))
        if not edit.ok:
            log(f"  {path.name}: {edit.reason}")
            continue
        if dry_run:
            log(f"  {path.name}: would {'unwrap' if undo else 'wrap'} {server} "
                f"({len(edit.at)} entr{'y' if len(edit.at) == 1 else 'ies'})")
            changed += len(edit.at)
            continue
        res = configedit.apply_entry(edit)
        log(f"  {res.get('message')}")
        changed += int(res.get("changed") or 0)
    if not changed:
        return 1
    if not dry_run:
        log(f"restart {' and '.join(clients) or 'the client'} for it to take effect")
    return 0


# ---------------------------------------------------------------------------------------------
# EVERY LOCAL SERVER AT ONCE
#
# One server at a time is how a person compares a wrapped agent with an unwrapped one. It is not
# how a person gets covered: the guard hook judges a call on the last sighting of its server, and
# the wrapper is what makes that sighting the one the agent itself just received. So there is one
# command for the whole machine, and one that takes it back.

UNDO_ALL = "mcpgawk wrap --uninstall --all"
INSTALL_ALL = "mcpgawk wrap --install --all"

#: Why a server was left as it is, in plain words. The code is what a test and a caller read; the
#: words are what the person reads.
SKIP_WORDS = {
    "remote": "a remote server; only a server started on this machine can be run through mcpgawk",
    "own-server": "mcpgawk's own server; it is never run through itself",
    "format": "its config file is in a format mcpgawk cannot edit yet",
    "unreadable": "mcpgawk could not read this config file, so its servers were left as they are",
    "extension": "a Desktop extension: its manifest is not edited",
    "shape": "its entry is written in a form mcpgawk cannot edit yet",
    "no-file": "no config file mcpgawk can edit names it",
}


@dataclass
class WrapResult:
    """What happened to one server in one place. `state` is one of: wrapped, already, unwrapped,
    not-wrapped, skipped, failed. `code` says why for skipped and failed (a key of SKIP_WORDS, or
    "refused" / "failed" with the words in `reason`)."""
    server: str
    state: str
    code: str = ""
    reason: str = ""
    client: str = ""
    path: str = ""


@dataclass
class WrapAll:
    results: list[WrapResult] = field(default_factory=list)
    code: int = 0

    def servers(self, state: str) -> list[str]:
        return sorted({r.server for r in self.results if r.state == state})


#: The discovery source that reads one manifest per installed Claude Desktop extension.
EXTENSION_CLIENT = "claude-desktop-extension"


def is_extension(entry: dict[str, Any]) -> bool:
    """Was this server declared by a Claude Desktop extension's own manifest? Discovery stamps the
    manifest's directory on such an entry. Its file is never one of ours to edit."""
    return bool(entry.get("_manifest_dir")) or EXTENSION_CLIENT in (entry.get("_clients") or [])


def is_own_server(entry: dict[str, Any]) -> bool:
    """Is this entry mcpgawk's own MCP server? A wrapped entry also has mcpgawk as its command and
    is NOT this.

    Read from the whole launch line, because the same server is started many ways: `mcpgawk-mcp`,
    `mcpgawk mcp`, `uvx mcpgawk mcp`, `uvx --from mcpgawk mcpgawk-mcp`, `pipx run mcpgawk==1.2 mcp`,
    `python -m mcpgawk mcp`, `python -m mcpgawk.mcp_server`. `install_all` is the only thing that
    keeps it from being run through itself, so a spelling missed here is a server wrapped."""
    from . import configedit
    if configedit.is_wrapped(entry):
        return False
    args = entry.get("args") if isinstance(entry.get("args"), list) else []
    tokens = [Path(str(entry.get("command") or "")).name, *(str(a) for a in args)]
    words = []
    for t in tokens:
        t = t.strip().lower().removesuffix(".exe")
        words.append(re.split(r"@|==|>=|~=|\[", t, maxsplit=1)[0])   # a pinned version or an extra
    for i, w in enumerate(words):
        if w in ("mcpgawk-mcp", "mcpgawk.mcp_server"):
            return True
        if w == "mcpgawk" and words[i + 1:i + 2] == ["mcp"]:
            return True
    return False


def wrappable(*, home: str | None = None, client: str | None = None) -> list[str]:
    """The servers `wrap --install --all` WOULD wrap now: a dry run, with nothing said. Not "every
    local server that is not wrapped": a server in a file mcpgawk cannot edit is not one the
    command can do anything for, and offering it would be offering nothing."""
    return install_all(dry_run=True, home=home, client=client,
                       log=lambda *_a, **_k: None).servers("wrapped")


def _plural(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def install_all(*, undo: bool = False, dry_run: bool = False, client: str | None = None,
                home: str | None = None, log=print) -> WrapAll:
    """Run every discovered local server through mcpgawk, or take every wrapper back out.

    The same edit `install` makes (configedit: the same proof, the same backup), once per config
    file and per name. It works from each client's OWN name for a server, not the fleet's display
    name: after one client's copy is wrapped the two copies are two entries to discovery, and the
    second one is listed as `name#2`, which is in no file.

    One server that cannot be edited never stops the others. `code` is 0 unless a write failed
    (1), nothing could be looked at or launched at all (2), or an uninstall was refused because
    no person is demonstrably running it (4).
    """
    import glob as _glob

    from . import discover
    out = WrapAll()
    if undo and not dry_run and _unwrap_refused():
        out.code = 4
        return out
    try:
        servers, sources = discover.discover_report(home=home) if home else discover.discover_report()
    except Exception as exc:                       # noqa: BLE001
        log(f"could not read this machine's configs: {exc}")
        out.code = 2
        return out
    launcher = None if undo else _mcpgawk_path()
    if not undo and launcher is None:
        log("mcpgawk is not on PATH and there is no mcpgawk launcher beside this Python, so a "
            "wrapped entry would have nothing the client could start. Install it as a tool "
            "(`uv tool install mcpgawk`, then make sure its bin directory is on PATH) and run "
            "this again. Nothing was changed.")
        out.code = 2
        return out

    root = Path(home) if home else Path.home()
    files: dict[str, list[Path]] = {}
    for src in sources or []:
        who, status = str(src.get("client") or ""), str(src.get("status") or "").lower()
        if client and who != client:
            continue
        if who == EXTENSION_CLIENT:
            continue                               # a manifest is never a file to edit or report
        if status == "ok":
            files.setdefault(who, [])
            for f in _glob.glob(str(root / str(src.get("path"))))[:20]:
                if Path(f) not in files[who]:
                    files[who].append(Path(f))
        elif status != "absent":
            out.results.append(WrapResult(server="", state="skipped", code="unreadable",
                                          reason=SKIP_WORDS["unreadable"], client=who,
                                          path=str(src.get("path") or "")))

    done: set[tuple[str, str]] = set()             # (file, name): one edit covers every entry
    for disp, entry in sorted((servers or {}).items()):
        if not isinstance(entry, dict):
            continue
        clients = [str(c) for c in (entry.get("_clients") or [])]
        if client:
            clients = [c for c in clients if c == client]
            if not clients:
                continue
        names = entry.get("_names") if isinstance(entry.get("_names"), dict) else {}
        if not entry.get("command"):
            if not undo:
                out.results.append(WrapResult(disp, "skipped", "remote", SKIP_WORDS["remote"],
                                              client=", ".join(clients)))
            continue
        if is_own_server(entry):
            if not undo:
                out.results.append(WrapResult(disp, "skipped", "own-server",
                                              SKIP_WORDS["own-server"], client=", ".join(clients)))
            continue
        if is_extension(entry):
            if not undo:
                out.results.append(WrapResult(disp, "skipped", "extension",
                                              SKIP_WORDS["extension"], client=", ".join(clients)))
            continue
        before = len(out.results)
        for who in clients:
            name = str(names.get(who) or disp)
            for path in files.get(who, []):
                if (str(path), name) in done:
                    continue
                if path.suffix.lower() != ".json":
                    # configedit edits JSON text in place. Codex's TOML and the YAML clients are
                    # read by discovery and cannot be written back yet.
                    if not undo:
                        out.results.append(WrapResult(name, "skipped", "format",
                                                      SKIP_WORDS["format"], who, str(path)))
                    continue
                try:
                    res = _wrap_one_file(path, name, undo=undo, dry_run=dry_run, launcher=launcher)
                except Exception as exc:           # noqa: BLE001 - one server never stops the rest
                    res = WrapResult(name, "failed", "failed", f"{type(exc).__name__}: {exc}")
                if res is None:
                    continue                       # this file of the client does not name it
                done.add((str(path), name))
                res.client, res.path = who, str(path)
                out.results.append(res)
        if len(out.results) == before and not undo:
            covered = any((str(p), str(names.get(w) or disp)) in done
                          for w in clients for p in files.get(w, []))
            if not covered:
                out.results.append(WrapResult(disp, "skipped", "no-file", SKIP_WORDS["no-file"],
                                              client=", ".join(clients)))

    if any(r.state == "failed" for r in out.results):
        out.code = 1
    _say_all(out, undo=undo, dry_run=dry_run, log=log)
    return out


def _wrap_one_file(path: Path, name: str, *, undo: bool, dry_run: bool,
                   launcher: str | None) -> WrapResult | None:
    """One name in one file. None when the file does not name it (a client has several files)."""
    from . import configedit
    edit = (configedit.plan_unwrap(path, name) if undo
            else configedit.plan_wrap(path, name, mcpgawk=str(launcher)))
    if not edit.ok:
        why = edit.reason
        if f"is not in {path.name}" in why:
            return None
        if "already launched through mcpgawk" in why:
            return WrapResult(name, "already")
        if "not launched through mcpgawk" in why:
            return WrapResult(name, "not-wrapped")
        if "no local (stdio) entry" in why:
            # Discovery found a command here and the editor did not: the entry spells it in a way
            # the editor does not write back (opencode keeps command and args in one list). It is
            # not a remote server and is not called one.
            return WrapResult(name, "skipped", "shape", SKIP_WORDS["shape"])
        if why.startswith("cannot read"):
            return WrapResult(name, "skipped", "unreadable", SKIP_WORDS["unreadable"])
        return WrapResult(name, "skipped", "refused", why)
    if dry_run:
        return WrapResult(name, "unwrapped" if undo else "wrapped")
    res = configedit.apply_entry(edit)
    if not res.get("ok"):
        return WrapResult(name, "failed", "failed", str(res.get("message") or "nothing written"))
    return WrapResult(name, "unwrapped" if undo else "wrapped")


def _say_all(out: WrapAll, *, undo: bool, dry_run: bool, log) -> None:
    """The short summary: how many, each one left alone with its reason, and the way back."""
    moved = out.servers("unwrapped" if undo else "wrapped")
    already = [s for s in out.servers("already") if s not in moved]
    would = "would " if dry_run else ""
    if undo:
        log(f"{_plural(len(moved), 'server', 'servers')} {would}launch"
            f"{'' if dry_run or len(moved) != 1 else 'es'} directly again"
            + (f": {', '.join(moved)}." if moved else "."))
    else:
        log(f"{_plural(len(moved), 'server', 'servers')} {would or 'now '}launch"
            f"{'' if dry_run or len(moved) != 1 else 'es'} through mcpgawk"
            + (f": {', '.join(moved)}." if moved else "."))
        if already:
            log(f"{_plural(len(already), 'server', 'servers')} already did: {', '.join(already)}.")
    left = [r for r in out.results if r.state in ("skipped", "failed")]
    if left:
        log("Left as they are:")
        said: set[str] = set()
        for r in left:
            where = Path(r.path).name if r.path else ""
            who = r.server or where or r.client
            line = f"  {who}" + (f" ({where})" if where and r.server and r.code != "remote" else "") \
                + f": {r.reason}"
            if line not in said:
                said.add(line)
                log(line)
    if dry_run:
        log("Nothing was changed.")
        return
    if moved:
        restart = sorted({r.client for r in out.results
                          if r.state in ("wrapped", "unwrapped") and r.client})
        log(f"Restart {' and '.join(restart) or 'the client'} for it to take effect. "
            f"A backup of each edited file is kept beside it.")
    if not undo and (moved or already):
        log(f"Undo: {UNDO_ALL}")
