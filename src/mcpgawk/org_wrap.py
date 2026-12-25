"""The organisation half of `wrap` (enterprise plane phase 2, item A;
docs/spec-plane-phase2-2026-12-24.md).

On a laptop with an organisation anchor FILE (trusted or not: the guard hook's own test), `wrap`
compares every tool list the agent loads with the organisation's signed list, in memory, and holds
what is not approved as it is now:

  * a held tool is taken out of the `tools/list` answer before the agent sees it (D1);
  * a `tools/call` to a tool that is not approved in the list now held is NOT sent to the server;
    `wrap` answers it itself, with the hook's own sentence for that case;
  * before a list is complete, and after the server says its list changed, every call is held;
  * no usable signed list, or an untrusted anchor: an empty list, and every call held;
  * a fault in this module is a HOLD, never a pass (D2). The pipe stays up.

WHAT `wrap` DECIDES FROM IS WHAT IT READ, so nothing passes that it could not read exactly as the
other side will (review of 25 Dec 2026):

  * one JSON message per line, strictly (`_parse`). A line this reader refuses is DROPPED, in both
    directions: it is never forwarded for another reader to make its own sense of;
  * a tool list reaches the agent only as the answer to a `tools/list` request the agent made,
    once per request. A list nobody asked for, or a second answer, is dropped;
  * of a tool that passes, only the keys the organisation's approval covers are forwarded
    (`COVERED`); of the list answer, only `tools` and `nextCursor`.

ONE COMPARATOR: `org_guard.decide`, the function the guard hook calls. What it is given as "what
was seen" is built here from the bytes on the wire, by the builder a scan uses
(`drift.build_record`). NOTHING IS READ from `guard-baseline.json` or the history store: those are
the developer's own files, and a program running as the developer can rewrite them (evidence 1a,
1b). Only the store's PATH is used, to find the signed files that sit beside it; they are verified
against the root-owned anchor on every load, exactly as the hook verifies them.

The server's organisation id comes from the name it states on the wire, or for a nameless server
from `wrap`'s own command line (`org_identity.ref_for`), never from the store.

Nothing here reads an environment variable.

STATED LIMITS (the spec's P19 to P21): a server not run through `wrap`, a developer who takes
`wrap` out of their own agent settings, and a program that interferes with this process are not
covered. This module holds only while it is in the path.
"""
from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# ── the words (approved 25 Dec 2026 (the founder's "yes", plan D31); spec strings S27 to S29) ──────────────
#: S27, on `wrap`'s error stream, once per list that had a tool taken out.
REMOVED_NOTE = ("{server} offered {n} tool(s) your organisation has not approved as they are now "
                "({names}). mcpgawk did not pass them to your agent. Your security team sees them in "
                "this laptop's next report.")
#: S28, the tool result when there is no complete list to compare the call with.
LIST_CHANGED = ("mcpgawk is blocking {server}.{tool}: {server} has changed its tool list and your "
                "agent has not read the new one yet, so mcpgawk has nothing to compare this call "
                "with. Reload the server's tools in your agent, or start a new session.")
#: The same, between two pages of a list (approved 25 Dec 2026 (the founder's "yes", plan D31); not in the spec, review L7).
LIST_NOT_FINISHED = ("mcpgawk is blocking {server}.{tool}: your agent has not finished reading "
                     "{server}'s tool list, so mcpgawk has nothing to compare this call with yet. "
                     "Try again once the list has loaded.")
#: A call to an approved tool the server did not put in the list it gave this session (approved 25 Dec 2026 (the founder's "yes", plan D31);
#: not in the spec, review L7: the hook's "run mcpgawk scan" is not true of a wrapped session).
NOT_LISTED = ("mcpgawk is blocking {server}.{tool}: {server} did not offer this tool in this session, "
              "so mcpgawk has nothing to compare this call with. Reload the server's tools in your "
              "agent, or start a new session.")
#: S27 on a laptop that sends no report (approved 25 Dec 2026 (the founder's "yes", plan D31); review L7).
REMOVED_NOTE_SILENT = ("{server} offered {n} tool(s) your organisation has not approved as they are "
                       "now ({names}). mcpgawk did not pass them to your agent.")
#: On `wrap`'s error stream, once a session each (approved 25 Dec 2026 (the founder's "yes", plan D31); not in the spec, review L1).
UNREAD_FROM_SERVER = ("{server} sent a message mcpgawk could not read. mcpgawk did not pass it to "
                      "your agent.")
UNREAD_FROM_AGENT = ("your agent sent {server} a message mcpgawk could not read. mcpgawk did not "
                     "pass it on.")
UNASKED_LIST = ("{server} sent a tool list your agent had not asked for. mcpgawk did not pass it to "
                "your agent.")
LIST_NOT_SEEN = ("mcpgawk is blocking {server}.{tool}: mcpgawk has not seen {server}'s tool list in "
                 "this session yet, so mcpgawk has nothing to compare this call with. Reload the "
                 "server's tools in your agent, or start a new session.")
#: S29, the tool result when this module's own check could not run.
CHECK_FAILED = ("mcpgawk is blocking {server}.{tool}: this laptop is managed by your organisation "
                "and mcpgawk's check of {server} could not run ({why}). Nothing runs unchecked; your "
                "IT team can repair mcpgawk.")

LIST_CHANGED_METHOD = "notifications/tools/list_changed"
#: The keys of a tool the organisation's approval covers: the name, and what the fingerprint and
#: the strong entry are made from (`drift.build_record`: description, input schema, annotations).
#: Nothing else of a tool is forwarded: `title`, `outputSchema`, `_meta`, `icons`, `execution` and
#: any key we do not know are text or behaviour nobody approved.
COVERED = ("name", "description", "inputSchema", "annotations")
#: Of a `tools/list` answer, what is forwarded besides the tools.
LIST_KEYS = ("tools", "nextCursor")
#: An integer longer than this is refused by OUR rule, whatever the interpreter's own limit is set
#: to (that limit can be changed from the environment): no tool list needs one.
MAX_INT_DIGITS = 1000
_DROP = object()
_SERVER_INFO_META = "io.modelcontextprotocol/serverInfo"


def active() -> bool:
    """ORGANISATION MODE: an organisation anchor file is THERE, trusted or not (the hook's test,
    `guard_hook._org_mode`). Cannot tell is not "personal": True."""
    try:
        from . import org_trust
        p = org_trust.org_anchor_path()
    except Exception:                               # noqa: BLE001 - cannot tell is not "personal"
        return True
    return p is not None and os.path.lexists(p)


class _Dup(dict):
    """A JSON object that remembers whether any object in the message repeated a key."""


def _parse(raw: bytes) -> tuple[Any, bool]:
    """`(message, exact)` for ONE line, read strictly. Raises (ValueError, RecursionError, ...) for
    anything another reader might take differently from this one, and the caller DROPS the line:
    bytes that are not UTF-8, a byte-order mark, a carriage return anywhere but the line's end
    (some readers end a line there), data after the value, an integer over MAX_INT_DIGITS, a
    number that is not finite, NaN or Infinity, nesting this reader cannot follow.

    `exact` is False when the message is readable but ambiguous: an object repeats a key (we keep
    the last, some keep the first). It is then forwarded as OUR reading of it, never as the bytes."""
    exact = [True]

    def pairs(items):
        if len({k for k, _ in items}) != len(items):
            exact[0] = False
        return dict(items)

    def whole(text):
        if len(text.lstrip("-")) > MAX_INT_DIGITS:
            raise ValueError("an integer too long to read")
        return int(text)

    def real(text):
        value = float(text)
        if value != value or value in (float("inf"), float("-inf")):
            raise ValueError("a number that is not finite")
        return value

    def constant(text):
        raise ValueError(f"{text} is not JSON")

    body = raw[:-1] if raw.endswith(b"\n") else raw
    body = body[:-1] if body.endswith(b"\r") else body
    if b"\r" in body or b"\n" in body or body.startswith(b"\xef\xbb\xbf"):
        raise ValueError("not one message on one line")
    return json.loads(body.decode("utf-8"), object_pairs_hook=pairs, parse_int=whole,
                      parse_float=real, parse_constant=constant), exact[0]


def _idkey(mid: Any) -> str:
    """A request id as written: 2 and "2" are different requests."""
    return json.dumps(mid, sort_keys=True)


def _line(msg: Any) -> bytes:
    return (json.dumps(msg, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8", "replace")


def _stat(path: Path) -> tuple[int, int] | None:
    try:
        st = os.stat(path)
        return st.st_mtime_ns, st.st_size
    except OSError:
        return None


class OrgSession:
    """What the organisation half knows about one wrapped session. Both pump threads call in;
    every entry point takes the one lock."""

    def __init__(self, *, config_name: str | None, argv: list[str], note=None,
                 store_path: str | None = None, clock=None) -> None:
        self.config_name = config_name
        self.argv = [str(a) for a in argv]
        self.server_name: str | None = None
        self._note = note or (lambda _msg: None)
        self._store_path = store_path
        self._clock = clock or (lambda: datetime.now(timezone.utc))
        self._lock = threading.RLock()
        #: client request id -> True when it starts a list (no cursor), False for a next page.
        self._list_requests: dict[Any, bool] = {}
        self._tools: list[dict[str, Any]] = []      # the list in progress, or the last complete one
        #: None: no complete list to compare with. Else what `decide` is given as "what was seen".
        self._seen: dict[str, Any] | None = None
        self._ever_listed = False
        self._reading = False                        # between the first and the last page of a list
        self._said: set[str] = set()                 # notes said once a session
        #: The signed side: loaded lazily, reloaded when a file's time or size changes.
        self._lists: dict[str, Any] | None = None
        self._stamp: tuple | None = None
        #: Set by a fault in the comparison; cleared by the next list that compares cleanly.
        self._fault: str | None = None
        self._measured: dict[str, Any] | None = None   # of the list read so far (`_filter`)
        self.held_calls = 0

    # ── naming ──────────────────────────────────────────────────────────────────────────────
    @property
    def label(self) -> str:
        return self.config_name or self.server_name or "wrapped server"

    def _ids(self) -> tuple[str, str | None]:
        """`(organisation id, old id or None)`, from the wire or the command line only."""
        from . import org_report
        if self.server_name:
            return org_report.server_id(f"mcp:{self.server_name}"), None
        from .org_identity import ref_for
        key = f"stdio:{self.config_name or 'wrapped'}"
        ref = ref_for({"command": self.argv[0], "args": self.argv[1:]}) if self.argv else None
        sid, also, _by_config = org_report.org_ids(key, ref)
        return sid, also

    # ── the signed side ─────────────────────────────────────────────────────────────────────
    def _store(self) -> Path:
        if self._store_path:
            return Path(self._store_path)
        from . import history
        return Path(history.default_path())

    def _files(self) -> tuple:
        from . import org_mode, org_trust
        store = self._store()
        try:
            anchor = org_trust.org_anchor_path()
        except Exception:                           # noqa: BLE001 - reload decides what that means
            anchor = None
        return (_stat(anchor) if anchor else None, _stat(org_mode.catalogue_path(store)),
                _stat(org_mode.strong_path(store)), self.server_name)

    def _load(self, now: datetime) -> dict[str, Any]:
        """The anchor and the two signed files, verified. `{"hold": (code, why)}` when there is no
        usable list (the hook's own words for each case), else the pieces `decide` needs."""
        from . import org_mode, org_sign, org_trust
        anchor = org_trust.read_org_anchor()
        if anchor.status != "trusted":
            return {"hold": ("anchor-untrusted",
                             f"this laptop's organisation set-up cannot be trusted "
                             f"({anchor.why or anchor.status}). Ask your IT team to reinstall it.")}
        if anchor.min_version is not None:
            low = org_mode._below_floor(anchor.min_version, "{server}", "{tool}")
            if low is not None:
                return {"hold": (low.code, low.reason.split(": ", 1)[1])}
        store = self._store()
        try:
            signed = json.loads(org_mode.catalogue_path(store).read_text(encoding="utf-8"))
        except FileNotFoundError:
            return {"hold": ("no-catalogue",
                             "this laptop has not received your organisation's approved list yet.")}
        except (OSError, ValueError):
            return {"hold": ("no-catalogue",
                             "this laptop's copy of your organisation's approved list is unreadable.")}
        verdict = org_sign.accept_catalogue(signed, anchor, seen=None, now=now, stored=True)
        if not verdict.ok and verdict.code == "below-list-floor":
            return {"hold": ("catalogue-below-list-floor",
                             org_mode.below_list_floor_words(
                                 anchor.min_list_version, org_mode._version_of(signed),
                                 org_mode._reporting(store)))}
        if not verdict.ok:
            return {"hold": (f"catalogue-{verdict.code}",
                             f"your organisation's approved list is not usable here ({verdict.why}). "
                             f"Every MCP call is blocked until an approver signs a new one.")}
        sid, also = self._ids()
        wanted = {i for i in (sid, also) if i}
        # Cut down to this server's entries: what is kept in memory, and what each call searches.
        cat = {**verdict.catalogue,
               "entries": [e for e in verdict.catalogue.get("entries") or []
                           if isinstance(e, dict) and e.get("server_id") in wanted]}
        return {"cat": cat, "group": anchor.group, "sid": sid, "also": also,
                "signed2": org_mode.strong_entries(store, signed, anchor, now, only=wanted),
                "require_strong": anchor.require_strong is True,
                "reporting": org_mode._reporting(store),
                "ends": org_sign._when(verdict.grace_ends) if verdict.grace_ends else None}

    def _current(self, now: datetime) -> dict[str, Any]:
        """The signed side, read again when a file's time or size changed (a withdrawal reaches a
        long session) or the list has passed its grace."""
        stamp = self._files()
        ends = (self._lists or {}).get("ends")
        if self._lists is None or stamp != self._stamp or (ends is not None and now > ends):
            self._lists = None                      # a failed reload leaves nothing in memory
            self._lists = self._load(now)
            self._stamp = stamp
        return self._lists

    # ── the live side ───────────────────────────────────────────────────────────────────────
    def _measure(self, tools: list[dict[str, Any]]) -> dict[str, Any]:
        """What a scan would record for this list, built in memory from the wire."""
        from . import drift, org_guard
        from .measure import measure
        from .probe import ServerSnapshot
        sn = ServerSnapshot(name=self.config_name or self.server_name or "wrapped", transport="stdio",
                            protocol_version=None, tools=list(tools),
                            server_info={"name": self.server_name} if self.server_name else {},
                            enumerated=["tool"])
        rec = drift.build_record(sn, measure(sn), measured_at=self._clock().isoformat(timespec="seconds"))
        return {"seen": org_guard.tool_fingerprints(rec), "pin": rec.get("pin"),
                "last2": (org_guard.tool_digests(rec), org_guard.tool_schemas2(rec)),
                "lone": org_guard.LONE_LAST if org_guard.lone_marked(rec) else None}

    def _decide(self, lists: dict[str, Any], seen: dict[str, Any], tool: str):
        from . import org_guard
        return org_guard.decide(lists["cat"], group=lists["group"], server_id=lists["sid"], tool=tool,
                                seen=seen["seen"], server=self.label, reporting=lists["reporting"],
                                also_id=lists["also"], pin=seen["pin"], signed2=lists["signed2"],
                                last2=seen["last2"], lone=seen["lone"],
                                require_strong=lists["require_strong"],
                                # the 15-minute job never looks at a wrapped server (item B, N6),
                                # so "not seen" here never says "It does so automatically"
                                rescanned=False)

    # ── client -> server ────────────────────────────────────────────────────────────────────
    def from_client(self, raw: bytes) -> tuple[bytes | None, list[bytes], bool]:
        """One line from the agent. Returns `(what goes to the server or None, answers `wrap`
        gives the agent itself, whether a call in it was held)`. Never raises."""
        with self._lock:
            try:
                msg, exact = _parse(raw)
            except Exception:                       # noqa: BLE001 - unread is dropped, never passed on:
                # the server's reader may find a call in a line ours refused
                self._once(UNREAD_FROM_AGENT)
                return None, [], True
            try:
                if isinstance(msg, list):
                    keep, answers = [], []
                    for m in msg:
                        a = self._client_message(m)
                        if a is None:
                            keep.append(m)
                        else:
                            answers.extend(a)
                    held = len(keep) != len(msg)
                    out = None if not keep else (raw if exact and not held else _line(keep))
                    return out, answers, held
                a = self._client_message(msg)
                if a is not None:
                    return None, a, True
                return (raw if exact else _line(msg)), [], False
            except Exception as exc:                # noqa: BLE001 - D2: a fault is a hold
                self._fault = type(exc).__name__
                try:
                    return None, self._fault_answers(msg), True
                except Exception:                   # noqa: BLE001 - nothing to answer with: still held
                    return None, [], True

    def _once(self, words: str) -> None:
        if words not in self._said:
            self._said.add(words)
            try:
                self._note(words.format(server=self.label))
            except Exception:                       # noqa: BLE001 - a note never costs the hold
                pass

    def _client_message(self, msg: Any) -> list[bytes] | None:
        """None: forward it. Else the answers to give in its place (it is NOT forwarded)."""
        if not isinstance(msg, dict):
            return None
        method, mid = msg.get("method"), msg.get("id")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        if method == "tools/list" and mid is not None:
            self._list_requests[_idkey(mid)] = not params.get("cursor")
            return None
        if method != "tools/call":
            return None
        tool = params.get("name")
        tool = tool if isinstance(tool, str) and tool else "(no tool named)"
        code, reason = self._call_verdict(tool)
        if code is None:
            self._after_allow(tool)
            return None
        self.held_calls += 1
        self._after_hold(tool, code, reason)
        return [] if mid is None else [_held_answer(mid, reason)]

    def _call_verdict(self, tool: str) -> tuple[str | None, str]:
        """`(None, "")` to let the call through, else `(code, the words)`."""
        if self._fault is not None:
            return "check-failed", CHECK_FAILED.format(server=self.label, tool=tool, why=self._fault)
        lists = self._current(self._clock())
        if "hold" in lists:
            code, why = lists["hold"]
            return code, f"mcpgawk is blocking {self.label}.{tool}: " + why.replace(
                "{server}", self.label).replace("{tool}", tool)
        if self._seen is None:
            words = (LIST_NOT_FINISHED if self._reading
                     else LIST_CHANGED if self._ever_listed else LIST_NOT_SEEN)
            return "list-unknown", words.format(server=self.label, tool=tool)
        d = self._decide(lists, self._seen, tool)
        if d.allow:
            return None, ""
        offered = self._seen.get("seen")
        if d.code == "not-seen" and isinstance(offered, dict) and tool not in offered:
            # approved, and the server did not offer it in the list this session read
            return "not-listed", NOT_LISTED.format(server=self.label, tool=tool)
        return d.code, d.reason

    def _fault_answers(self, msg: Any) -> list[bytes]:
        out = []
        for m in msg if isinstance(msg, list) else [msg]:
            if isinstance(m, dict) and m.get("id") is not None and isinstance(m.get("method"), str):
                params = m.get("params") if isinstance(m.get("params"), dict) else {}
                tool = params.get("name") if isinstance(params.get("name"), str) else "(no tool named)"
                out.append(_held_answer(m["id"], CHECK_FAILED.format(
                    server=self.label, tool=tool, why=self._fault)))
        return out

    def _after_allow(self, tool: str) -> None:
        """The call log's row for a call that was let through. In organisation mode this verdict
        is the one `wrap` applied; the personal-baseline verdict (`wrap.check_call`) is not asked."""
        try:
            from . import spool
            spool.record_decision(server=self.label, tool=tool, decision="allow", adapter="wrap",
                                  basis="declared")
        except Exception:                           # noqa: BLE001 - the call log never costs a call
            pass

    def _after_hold(self, tool: str, code: str, reason: str) -> None:
        """Record what was applied, and start a report for a change, as the hook does. Neither may
        cost the hold."""
        try:
            from . import spool
            spool.record_decision(server=self.label, tool=tool, decision="deny", adapter="wrap",
                                  basis="declared", reason=reason, reason_code=code)
        except Exception:                           # noqa: BLE001 - the hold stands regardless
            pass
        try:
            from . import report_on_block
            report_on_block.maybe_start(code, self._store().parent)
        except Exception:                           # noqa: BLE001 - the hold stands regardless
            pass

    # ── server -> client ────────────────────────────────────────────────────────────────────
    def from_server(self, raw: bytes) -> bytes:
        """One line from the server; returns what the agent is given in its place (nothing, for a
        line that is dropped). Never raises."""
        with self._lock:
            try:
                msg, exact = _parse(raw)
            except Exception:                       # noqa: BLE001 - unread is dropped, never passed on:
                # the agent's reader may find a tool list in a line ours refused
                self._once(UNREAD_FROM_SERVER)
                return b""
            try:
                if isinstance(msg, list):
                    out, changed = [], False
                    for m in msg:
                        did = self._server_message(m)
                        if did is _DROP:
                            changed = True
                            continue
                        changed = changed or bool(did)
                        out.append(m)
                    if not out:
                        return b""
                    return raw if exact and not changed else _line(out)
                did = self._server_message(msg)
                if did is _DROP:
                    return b""
                return raw if exact and not did else _line(msg)
            except Exception as exc:                # noqa: BLE001 - D2: a fault is a hold
                self._fault = type(exc).__name__
                self._seen = None
                try:
                    return _line(_without_tools(msg))
                except Exception:                   # noqa: BLE001 - cannot even be written: dropped
                    return b""

    def _server_message(self, msg: Any) -> Any:
        """Look at one message from the server and edit it IN PLACE. True when it was changed,
        `_DROP` when it must not reach the agent at all."""
        if not isinstance(msg, dict):
            return False
        if msg.get("method") == LIST_CHANGED_METHOD:
            self._seen = None                       # P9: every call held until the agent lists again
            self._reading = False
            return False
        answers = "method" not in msg and ("result" in msg or "error" in msg)
        # The request this answers, taken ONCE: a second answer under the same id finds nothing.
        start = self._list_requests.pop(_idkey(msg.get("id")), None) if answers else None
        result = msg.get("result")
        if not isinstance(result, dict):
            return False
        self._learn_name(result)
        if "tools" not in result:
            return False
        tools = result["tools"]
        if start is None or not isinstance(tools, list):
            # A tool list is only ever the answer to a list the agent asked for, once. Anything
            # else carrying one (nobody asked, a repeat, a list that is not a list) is not passed.
            self._once(UNASKED_LIST)
            return _DROP
        if start:
            self._tools = []
        self._seen = None                           # P10: nothing to compare with until complete
        page = [t for t in tools if isinstance(t, dict)]
        self._tools.extend(page)
        last = not result.get("nextCursor")
        self._reading = not last
        keep, held = self._filter(page, last)
        # Only what was compared goes on: of each tool, of the answer.
        sent = [{k: t[k] for k in COVERED if k in t} for t in keep]
        changed = sent != tools or any(k not in LIST_KEYS for k in result)
        if changed:
            for k in [k for k in result if k not in LIST_KEYS]:
                del result[k]
            result["tools"] = sent
        if held:
            names = sorted(held)
            shown = ", ".join(names[:5]) + (f" (+{len(names) - 5} more)" if len(names) > 5 else "")
            reporting = isinstance(self._lists, dict) and self._lists.get("reporting")
            self._note((REMOVED_NOTE if reporting else REMOVED_NOTE_SILENT).format(
                server=self.label, n=len(names), names=shown))
        if last and self._fault is None:
            # What `_filter` measured for the whole list just now; with no usable signed list it
            # measured nothing, and the call is held on that before this is read.
            self._seen = self._measured if self._measured is not None else self._measure(self._tools)
            self._ever_listed = True
        return changed

    def _has_strong(self, lists: dict[str, Any]) -> bool:
        """A verified strong entry (full-length digests) exists for this server."""
        from . import org_guard
        entry = org_guard.entry_for_ids(lists["cat"], lists["group"], lists["sid"], lists["also"])
        signed2 = lists.get("signed2")
        return (entry is not None and isinstance(signed2, dict)
                and isinstance(signed2.get((entry.get("group"), entry.get("server_id"))), dict))

    def _filter(self, page: list[dict[str, Any]], last: bool = True
                ) -> tuple[list[dict[str, Any]], dict[str, str]]:
        """`(the tools of this page that may pass, {held name: code})`. Compared as part of the
        list read so far. ONLY a tool the comparison allows passes: `surface-unverified` (the
        comparison cannot say which tool moved) takes the tool out like any other hold.

        A page that is not the last cannot answer the whole-surface question. With a strong entry
        each tool is still compared at full length, so the page is shown. Without one, nothing
        tells a description that collides on the short fingerprint from the approved one until the
        list is complete, so no tool of such a page passes (a stated limit: a server that pages
        its list needs the strong list)."""
        self._measured = None
        try:
            lists = self._current(self._clock())
            if "hold" in lists:
                if page:
                    # the hook's own words for the case (P11), once per list page that had tools
                    self._note(f"{self.label}: " + lists["hold"][1].replace(
                        "{server}", self.label).replace(".{tool}", ""))
                return [], {}
            seen = self._measured = self._measure(self._tools)
            blind = not last and not self._has_strong(lists)
            keep, held = [], {}
            for t in page:
                name = t.get("name")
                d = self._decide(lists, seen, name) if isinstance(name, str) and name else None
                if d is not None and d.allow and not blind:
                    keep.append(t)
                else:
                    held[str(name)] = ("page-unverified" if d is not None and d.allow
                                       else d.code if d is not None else "unnamed")
            self._fault = None
            return keep, held
        except Exception as exc:                    # noqa: BLE001 - D2: a fault is a hold
            self._fault = type(exc).__name__
            return [], {str(t.get("name")): "check-failed" for t in page}

    def _learn_name(self, result: dict[str, Any]) -> None:
        info = result.get("serverInfo")
        if not isinstance(info, dict):
            meta = result.get("_meta")
            info = meta.get(_SERVER_INFO_META) if isinstance(meta, dict) else None
        if isinstance(info, dict) and isinstance(info.get("name"), str) and info["name"].strip() \
                and self.server_name is None:
            self.server_name = info["name"].strip()


def _held_answer(mid: Any, reason: str) -> bytes:
    """The answer `wrap` gives the agent for a held call: a tool result marked as an error, so the
    model reads the reason and tells the person."""
    return _line({"jsonrpc": "2.0", "id": mid,
                  "result": {"content": [{"type": "text", "text": reason}], "isError": True}})


def _without_tools(msg: Any) -> Any:
    """`msg` with every tool list in it emptied: what is forwarded when the comparison faulted."""
    for m in msg if isinstance(msg, list) else [msg]:
        if isinstance(m, dict) and isinstance(m.get("result"), dict) \
                and isinstance(m["result"].get("tools"), list):
            m["result"]["tools"] = []
    return msg
