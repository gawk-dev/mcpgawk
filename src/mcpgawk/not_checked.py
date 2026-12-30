"""Why a call was not checked: ONE source, every surface.

The 0.1.95 release walk (W6) found four different causes on four pages for the same unchecked
calls: "no scan can baseline it" on Today, "run a scan" and "configured nowhere now, or old test
fixtures" on Activity, "removed servers and old test fixtures" on Agents, while the hook itself
had let them through because the server was allowed by name. Every page worked a cause out from
today's state and the server's name, and each worked out a different one.

The cause is a fact about the CALL, known only when the hook decides it. So the hook writes a
code on the row (`reason_code`, guard_hook.NOT_CHECKED_*), this module maps the code to the one
sentence, and every page calls it. A row with no code (written before the hook recorded one, or
by a writer that records none) reads `NO_CAUSE`: the log says nothing, and a page that guesses
is how four causes appeared.

The cause is read from the ROW'S OWN FIELDS only, never from the server's name or today's store.

This module is a leaf: standard library only, no package imports at load, so the panel, status
and any other surface can import it without a cycle. Display only: the log keeps what it recorded.
"""
from __future__ import annotations

from typing import Any, Iterable

#: The codes the hook writes on a row it did not check. guard_hook.py carries its own copies (it
#: runs by file path and cannot import this); tests/test_one_cause_for_a_call_not_checked.py holds
#: the two equal.
NAME_ONLY = "allowed-by-name"
AGENT_BUILTIN = "agent-builtin"
INTERNAL_ERROR = "internal-error"
#: The hook's code for a strict machine's stale copy (guard_hook.STRICT_STALE_CODE). The hook
#: BLOCKS such a call in every mode, so no row it writes reaches this module with it today; the
#: sentence is here so a writer that ever records it on a call it let through is read by the one
#: function, never as "no cause". blocked_cause.py words the blocked call.
STALE_COPY_STRICT = "stale-copy-strict"

#: code -> the sentence a person reads. PROPOSED WORDS (not founder decisions).
_CAUSES = {
    NAME_ONLY: "you allowed the server by name only, so its tools are not checked",
    AGENT_BUILTIN: "Claude Desktop's own built-in tool, not an MCP server you configured",
    INTERNAL_ERROR: "the guard hook hit an internal error and let the call through",
    STALE_COPY_STRICT: "the guard's copy of your approvals was out of date",
}

#: A row that carries no code. Never a guess.
NO_CAUSE = "the log records no cause"

#: The key a tally uses for rows with no code (JSON has no None key).
NO_CODE = ""

#: Rows written before the code existed still say two of the causes in their recorded `basis`: the
#: hook wrote that field itself, at the time, so reading it is not a guess.
_BASIS_IS_CAUSE = frozenset({AGENT_BUILTIN, INTERNAL_ERROR})


def is_not_checked(row: object) -> bool:
    return isinstance(row, dict) and row.get("decision") == "defer"


def cause_code(row: object) -> str | None:
    """The cause the hook RECORDED for this row, or None when it recorded none."""
    if not isinstance(row, dict):
        return None
    code = row.get("reason_code") or row.get("code")
    if isinstance(code, str) and code in _CAUSES:
        return code
    basis = row.get("basis")
    if isinstance(basis, str) and basis in _BASIS_IS_CAUSE:
        return basis
    return None


def words(code: str | None) -> str:
    """The one sentence for a code; `NO_CAUSE` for none or for a code this build does not know."""
    return _CAUSES.get(code or "", NO_CAUSE)


def cause_words(row: object) -> str:
    """Why this call was not checked, as every surface says it."""
    return words(cause_code(row))


def row_words(row: object) -> str:
    """The cause for one listed call. An internal error keeps the detail the hook recorded with
    it (which error), after the one sentence; no other stored text is shown as a cause, because
    older rows carry words a call is no longer described with."""
    said = cause_words(row)
    if cause_code(row) == INTERNAL_ERROR and isinstance(row, dict):
        detail = row.get("reason") or row.get("why")
        if isinstance(detail, str) and detail.strip():
            return f"{said}: {detail.strip()}"
    return said


def tally(rows: Iterable[Any]) -> dict[str, int]:
    """{code (NO_CODE for none): calls} over the rows that were not checked. Its values sum to the
    number of not-checked rows given, so a breakdown cannot disagree with the count beside it."""
    out: dict[str, int] = {}
    for r in rows or []:
        if is_not_checked(r):
            k = cause_code(r) or NO_CODE
            out[k] = out.get(k, 0) + 1
    return dict(sorted(out.items(), key=lambda kv: (-kv[1], kv[0])))


def tally_by_server(rows: Iterable[Any]) -> dict[str, dict[str, int]]:
    """{server: tally} over the not-checked rows, largest server first."""
    per: dict[str, list] = {}
    for r in rows or []:
        if is_not_checked(r):
            per.setdefault(str(r.get("server") or "?"), []).append(r)
    return {s: tally(rs) for s, rs in sorted(per.items(), key=lambda kv: (-len(kv[1]), kv[0]))}


def total(counts: object) -> int:
    return sum(v for v in counts.values() if isinstance(v, int)) if isinstance(counts, dict) else 0


def breakdown(counts: object) -> str:
    """A tally as words: "<cause> (N); <cause> (N)". Empty for an empty tally."""
    if not isinstance(counts, dict):
        return ""
    return "; ".join(f"{words(code)} ({n:,})" for code, n in counts.items()
                     if isinstance(n, int) and n)


def server_lines(by_server: object, top: int | None = None) -> list[str]:
    """One line per server, largest first: "N to <server>: <cause>", or with each cause counted
    when one server's calls have more than one. Cut at `top`, the last line says how many calls the
    servers left out hold, so the lines add up to the count beside them (walk 30 Dec 2026, P3)."""
    out, sizes = [], []
    for server, counts in (by_server.items() if isinstance(by_server, dict) else []):
        n = total(counts)
        if not n:
            continue
        said = words(next(iter(counts))) if len(counts) == 1 else breakdown(counts)
        out.append(f"{n:,} to {server}: {said}")
        sizes.append(n)
    if top is None or len(out) <= top:
        return out
    left = len(out) - top
    return [*out[:top], f"{sum(sizes[top:]):,} to {left} other server{'' if left == 1 else 's'}"]


def since(rows: Iterable[Any], first: str) -> list:
    """The rows stamped on or after `first` (an ISO day or instant), by the log's own stamp."""
    return [r for r in rows or [] if isinstance(r, dict) and str(r.get("ts") or "") >= first]


def summary(rows: Iterable[Any], window_days: int = 7, now: Any = None) -> dict[str, Any]:
    """The tallies beside spool.summarise's counts, over the same rows and the same window rule:
    `all` beside `deferred`, `window` beside `window_deferred`, `window_by_server` beside
    `window_deferred_by_server`."""
    from datetime import datetime, timedelta, timezone
    rows = [r for r in rows or [] if isinstance(r, dict)]
    cut = ((now or datetime.now(timezone.utc)) - timedelta(days=window_days)).isoformat()
    recent = since(rows, cut)
    counts, recent_counts = tally(rows), tally(recent)
    return {"all": counts, "all_words": breakdown(counts),
            "window": recent_counts, "window_words": breakdown(recent_counts),
            "window_by_server": tally_by_server(recent), "window_days": window_days}
