"""`mcpgawk decide` — the one screen a human is actually required for.

WHY A UI AT ALL, AND WHY ONLY THIS ONE. Everything else this product does is better as terminal
output or as something you never see: scanning, blocking, recording. The single moment that
genuinely needs a person is APPROVAL — deciding whether a server that changed after you trusted it
should be trusted again. Today that decision is made by reading a diff in a second terminal while
the agent sits blocked in the first, and the only UI in the product (`verify serve`) is paid, while
approval is free. So the free tier's hardest judgement call had no surface at all.

Deliberately NOT a dashboard. A dashboard is a thing you remember to visit; this opens *because
something is blocked*, shows ONE server at a time, and closes. Approving in bulk is how people
approve things they did not read.

SECURITY — the reason this file is more careful than it looks. `baseline.approval_blocked_reason`
refuses to let an agent approve: no agent-session marker, and a real TTY. A local web server
casually undoes that, because an agent with a shell can `curl localhost`. So:

  * every mutating request must carry a SESSION TOKEN printed once to the terminal, where a human
    reading their own screen sees it and an agent reading a hook denial does not;
  * the token never enters the spool, the audit log, the run registry, or any file the agent reads;
  * binds to 127.0.0.1 only — never a routable interface;
  * GET is read-only; approval is POST + token. A page load can never change trust.

This is a VIEW. It computes nothing: the pending list comes from `history.pending`, the diff from
`drift.compare`, the names from `history.display_name`. A second opinion about what changed is
exactly the drift this codebase keeps paying for.
"""
from __future__ import annotations

import html
import os
import secrets
import sqlite3
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, unquote_plus, urlparse

from . import baseline, drift, history, state_home

#: Loopback only. A security tool that opens a port on a routable interface has failed at its own
#: premise, and "it's only local" is how that happens.
HOST = "127.0.0.1"
DEFAULT_PORT = 7717


def pending_decisions(store: dict[str, Any],
                      path: "str | os.PathLike | None" = None) -> list[dict[str, Any]]:
    """One entry per server awaiting a human, so the page cannot disagree with `mcpgawk status`
    about what is outstanding.

    Each entry carries `hold`: what the guard hook does to that server's calls, from the ONE
    answer every page reads (`hold.blocked_tools`, F1). `path` is the file `store` was loaded
    from; the answer is read from the hook's copy beside it. With no `path` the store is not one
    a hook reads, and `hold` says unknown: never blocked, never passing."""
    from . import hold as _hold
    pending = history.pending(store)
    holds = _hold.for_keys(store, pending, path=path)
    out: list[dict[str, Any]] = []
    for key in pending:
        # The sighting to REVIEW, not merely the last: a change that reverted is still shown as the
        # change it was (history.sighting_to_review, the one rule pending() uses too).
        approved, latest = history.approved(store, key), history.sighting_to_review(store, key)
        if not approved or not latest:
            continue
        report = drift.compare(approved, latest)
        if report is None:
            continue
        entry = (store.get("servers") or {}).get(key) or {}
        out.append({
            "key": key,
            # The sighting an approval would adopt, as it stood when this page was drawn. The form
            # carries it back and approve() refuses if a newer one has landed since (review
            # G10/H3, 2026-11-12): without it, a change that arrived between the look and the
            # click was approved unseen.
            # The REVIEW pin, so an extension that lands after the look is refused too.
            "pin": history.review_pin(history.last(store, key) or {}),
            "name": history.display_name(store, key),
            "report": report,
            # The step (since the current approval) and the TOTAL (since the original baseline):
            # a widening in small steps is invisible in the step alone. None when they coincide.
            "since_last": history.approval_change(approved, latest),
            "since_original": history.since_original(entry, latest),
            # Every other change the latch holds that this diff does not show (review I6
            # follow-up): trusting adopts THIS sighting and answers those too, so each is named,
            # with its own diff while history still holds that sighting.
            "unshown": [{**u, "report": drift.compare(approved, u["record"])
                         if u["record"] is not None else None}
                        for u in history.unshown_changes(store, key)],
            "hostile": list(report.hostile),
            "hold": holds.get(key),
            # Sightings carry `measured_at`; `seen` is only in older test fixtures (audit
            # 2026-11-10, item H: this read `seen` alone, so it was always empty in real stores).
            "seen_at": latest.get("measured_at") or latest.get("seen") or "",
            # THE one sentence (history.changed_head) — "Changed after you approved it" was a
            # literal here for every origin (2026-10-09).
            "head": history.changed_head(
                history.baseline_origin(store, key),
                ("on " + str(entry.get("approved_at") or approved.get("measured_at") or "")[:10])
                if (entry.get("approved_at") or approved.get("measured_at")) else None
            )[:1].upper() + history.changed_head(
                history.baseline_origin(store, key),
                ("on " + str(entry.get("approved_at") or approved.get("measured_at") or "")[:10])
                if (entry.get("approved_at") or approved.get("measured_at")) else None)[1:],
        })
    return out


def uncovered(store: dict[str, Any], monitor_db: Path | str | None = None) -> dict[str, Any]:
    """What this page CANNOT speak for.

    `pending_decisions` compares an approved baseline against the latest scan, and skips any server
    that has no approved baseline — silently. The empty state then said "Every server your agents
    can reach matches the baseline you approved", which is a claim about servers it never examined.
    On the founder's own machine that sentence was shown while four servers had seven unaccepted
    monitor alerts, three of them with no baseline at all and one (`kite`) that had stopped
    answering entirely — a server that could not be measured is not a server that matches.

    Absence is not coverage. This returns the gaps so the page can name them instead of implying
    they do not exist. Read-only, tolerant of a missing/locked monitor DB: the FREE page must never
    require the paid monitor to render, and a DB it cannot read is reported as unknown, never as
    zero.
    """
    # NOT `history.approved()` — that deliberately falls back to a server's OLDEST sighting when
    # nobody ever approved anything (ADR-0012, so an upgrade cannot silently adopt a live state).
    # Which means the page can say "the baseline you approved" about a record the human never
    # approved. The honest test is whether an explicit approval exists.
    seen_unapproved = [history.display_name(store, k)
                       for k, entry in store.get("servers", {}).items()
                       if entry.get("history") and "approved" not in entry]
    out: dict[str, Any] = {"unapproved": sorted(seen_unapproved),
                           "alerts": None, "alert_servers": []}
    # Same resolution the panel uses (GAWK_BEHAVIOUR_PROFILE's parent, else ~/.gawk), NOT a
    # hardcoded ~/.gawk: the hardcoded form is how state paths escape test redirection.
    if monitor_db:
        db = Path(monitor_db)
    else:
        override = os.environ.get("GAWK_BEHAVIOUR_PROFILE")
        db = (Path(override).parent if override else state_home.gawk_dir()) / "monitor.db"
    if not Path(db).is_file():
        return out                                  # monitor never ran here — not "zero alerts"
    try:
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        try:
            rows = con.execute("SELECT server_id, COUNT(*) FROM open_alerts "
                               "GROUP BY server_id ORDER BY server_id").fetchall()
        finally:
            con.close()
        out["alerts"] = sum(n for _, n in rows)
        out["alert_servers"] = [s for s, _ in rows]
    except Exception:                               # noqa: BLE001 — unknown, and it says so
        pass
    return out


def _esc(text: object) -> str:
    return html.escape(str(text), quote=True)


def _diff_block(report: drift.DriftReport, cover: str | None = None) -> str:
    """The evidence, in the order a person needs it: what is dangerous, then what merely moved.
    `cover` is status.hold_cover for this machine (render_page's), for `_hint_row`."""
    rows: list[str] = []
    if report.unreadable:
        # There is no evidence to show, and the page must say so rather than fall through to
        # "No detail recorded" beside a Trust button — that reads as "we looked and found little",
        # when the truth is that nothing was compared at all.
        return ('<div class="ev danger"><div class="lbl">⚠ This baseline could not be read</div>'
                f'<div class="was">{_esc(report.unreadable)}</div>'
                '<div class="now">Nothing was compared, so there is no diff to judge. Approving '
                'here would trust a surface no one has seen.</div></div>')
    # ONLY AN INJECTED KEY IS "the rug-pull signature". `hostile` is injected ∪ escalated, and a
    # tool that merely gained openWorldHint has no inserted text to accuse (supademo, 2026-10-09:
    # three tools were shown as rug-pulls for an annotation flip). The escalated keys get their
    # own row below, saying what grew; the scan's per-line writer follows the same split.
    for tool in report.injected:
        before, after = report.texts.get(tool, ("", ""))
        rows.append(
            f'<div class="ev danger"><div class="lbl">⚠ {_esc(tool)} — '
            f'this is the rug-pull signature</div>'
            + (f'<div class="was">{_esc(before)}</div><div class="now">{_esc(after)}</div>'
               if before or after else "")
            + "</div>")
    for tool in report.added:
        rows.append(f'<div class="ev"><div class="lbl">+ {_esc(tool)} — not in the baseline; '
                    f'added since</div></div>')
    for tool in report.removed:
        rows.append(f'<div class="ev"><div class="lbl">− {_esc(tool)} — removed</div></div>')
    for tool in report.changed:
        if tool in report.injected:
            continue
        before, after = report.texts.get(tool, ("", ""))
        rows.append(f'<div class="ev"><div class="lbl">~ {_esc(tool)} — description changed</div>'
                    + (f'<div class="was">{_esc(before)}</div><div class="now">{_esc(after)}</div>'
                       if before or after else "") + "</div>")
    for tool in report.annotation_changed:
        rows.append(_hint_row(report, tool, mark="⚠ ", cover=cover))
    # A server-level change no tool row shows (files-extension item 1): without it an
    # extensions-only change read "No detail recorded." beside the Trust button.
    # A delivered skill that differs (the MCP skills extension): instructions the server hands
    # the agent, on a surface no tool row shows. Trusting this change adopts the skill as it is.
    for words in (report.skill_words() if hasattr(report, "skill_words") else []):
        rows.append(f'<div class="ev danger"><div class="lbl">⚠ {_esc(words)}</div>'
                    '<div class="now">A skill this server delivers to the agent. Trusting this '
                    'change adopts the skill as the server lists it now.</div></div>')
    for words in report.extension_words():
        rows.append(f'<div class="ev{" danger" if words.startswith("now ") else ""}"><div class="lbl">'
                    f'{"⚠ " if words.startswith("now ") else ""}{_esc(words)}</div>'
                    '<div class="now">An MCP extension: an ability the server declares that no tool '
                    'definition shows. Calls still go through; trusting this change adopts it.'
                    '</div></div>')
    for tool in report.schema_changed:
        rows.append(_param_row(report, tool, mark="⚠ "))
    return "\n".join(rows) or '<div class="ev"><div class="lbl">No detail recorded.</div></div>'


def _param_row(report: drift.DriftReport, tool: str, mark: str = "") -> str:
    """The schema row with each parameter's was/now — the old and new side by side that the
    article promises for a held tool (2026-11-04). Red only when a constraint loosened; a moved
    default or a new optional flag is shown as one plain line, never as danger. Same shape as
    `_hint_row`, and the panel imports it: a rule in one file is not a rule."""
    moves = report.param_moves(tool)
    widened = bool(report.loosenings(tool))
    cls = "ev danger" if widened else "ev"
    head = mark if widened else "~ "
    if not moves:
        body = ""
    elif widened:
        body = (f'<div class="was">{_esc(chr(10).join(f"{n}: {w}" for n, w, _ in moves))}</div>'
                f'<div class="now">{_esc(chr(10).join(f"{n}: {v}" for n, _, v in moves))}</div>')
    else:
        body = (f'<div class="moves">'
                f'{_esc(chr(10).join(f"{n}: {w} → {v}" for n, w, v in moves))}</div>')
    return (f'<div class="{cls}"><div class="lbl">{head}{_esc(tool)} — '
            f'{_esc(report.schema_summary(tool))}</div>{body}</div>')


def _hint_row(report: drift.DriftReport, tool: str, mark: str = "",
              cover: str | None = None) -> str:
    """The annotation row with its was/now. Red only when something widened: writing the spec
    defaults down is not a relabel, and calling it one taught approvers to fear honest servers."""
    moves = report.hint_moves(tool)
    widened = bool(report.escalations(tool))
    cls = "ev danger" if widened else "ev"
    head = mark if widened else "~ "
    # A widening keeps the struck-out/red was-now pair. Anything else is one plain line per hint:
    # red "now" text under "nothing widened" contradicted itself (walk of 0.1.81, Tently 0.1.2).
    if not moves:
        body = ""
    elif widened:
        body = (f'<div class="was">{_esc(chr(10).join(f"{n}: {w}" for n, w, _ in moves))}</div>'
                f'<div class="now">{_esc(chr(10).join(f"{n}: {v}" for n, _, v in moves))}</div>')
    else:
        body = (f'<div class="moves">'
                f'{_esc(chr(10).join(f"{n}: {w} → {v}" for n, w, v in moves))}</div>')
    return (f'<div class="{cls}"><div class="lbl">{head}{_esc(tool)} — '
            f'{_esc(report.hint_summary(tool, cover))}</div>{body}</div>')


def _unshown_block(unshown: Any, cover: str | None = None) -> str:
    """The changes the diff above leaves out (history.unshown_changes), each with its sighting's own
    diff, or the plain fact that its text is gone. Empty when there are none."""
    if not unshown:
        return ""
    parts = ['<div class="ev danger"><div class="lbl">⚠ Also changed since approval, and not in '
             'the diff above. Trusting this change answers these too.</div></div>']
    for u in unshown:
        day = str(u.get("at") or "")[:10] or "a day not recorded"
        tools = ", ".join(u.get("tools") or [])
        if u.get("report") is not None:
            parts.append(f'<div class="ev"><div class="lbl">{_esc(tools)} — the sighting of '
                         f'{_esc(day)}:</div></div>' + _diff_block(u["report"], cover))
        else:
            parts.append(f'<div class="ev"><div class="lbl">{_esc(tools)} — changed on {_esc(day)}'
                         '</div><div class="now">That sighting is no longer on record (the history '
                         'keeps the last 50), so its text cannot be shown: only the tool and the '
                         'day survive.</div></div>')
    return "\n".join(parts)


def _total_line(total: Any) -> str:
    """The change since the ORIGINAL baseline, under the step: what trusting this makes the server,
    measured from where it started. Empty when the step is the whole story."""
    words = history.original_words(total)
    return f'<p class="sub"><b>In total</b>, {_esc(words)}.</p>' if words else ""


def _cover_here() -> str:
    """status.hold_cover_here, never raising: a page that cannot tell claims only "where hooked"."""
    try:
        from .status import hold_cover_here
        return hold_cover_here()
    except Exception:                               # noqa: BLE001
        return "some"


def _keep_note(key: str = "") -> str:
    """What "not yet" leaves behind for `key`: nothing changes, and its state is said again in
    the same words the card used (hold.keep_words). A key that is not waiting gets no state."""
    from . import hold as _hold
    try:
        path = history.default_path()
        store = history.load_checked(path)[0]
        if key not in history.pending(store):
            return _hold.KEEP_PREFIX
        return _hold.keep_words(_hold.for_keys(store, [key], path=path).get(key), _cover_here())
    except Exception:                               # noqa: BLE001
        return _hold.KEEP_PREFIX


def render_page(items: list[dict[str, Any]], token: str, note: str = "",
                gaps: dict[str, Any] | None = None, store_error: str | None = None,
                cover: str = "some") -> str:
    """The whole UI. One file, no assets, no network — it must work on a machine with no internet
    and must never fetch anything, because a security tool that phones out to render itself is
    making a claim it cannot keep.

    `cover` is status.hold_cover for this machine. Each card says what the guard hook does to
    that server's calls in the founder's words, from the entry's own `hold` (hold.py, F1): never
    "held" where no hook is installed (0.1.90 walk, 2026-11-16), and never one word for a change
    the hook judges tool by tool. The default claims no more than "where the hook is installed"."""
    from . import hold as _hold
    if store_error:
        # Review H1, 2026-11-12: an unreadable store came back empty and this page said "Nothing is
        # waiting on you. Every server with a baseline still matches it." over a check that never
        # ran. It says what happened instead, and shows nothing that could be read as an all-clear.
        body = ('<div class="b"><h1>Could not read your approvals</h1>'
                f'<p>The baseline store could not be read ({_esc(store_error)}), so this page cannot '
                'say whether anything has changed. Nothing here is a clean bill.</p>'
                '<p>Run <code>mcpgawk status</code> to see the error, and restore the file from its '
                '<code>.corrupt-*</code> or backup copy beside it before deciding anything.</p></div>')
    elif not items:
        # SCOPED, not total. This page compares approved baselines against the latest scan; it
        # does not read the monitor's alerts and it cannot speak for a server that was never
        # approved. Claiming "every server your agents can reach matches" was a confident zero
        # over a set it never examined — shown on the founder's machine while seven monitor
        # alerts sat unaccepted. Say what was checked, then name what was not.
        g = gaps or {}
        notes = []
        if g.get("unapproved"):
            names = ", ".join(_esc(n) for n in g["unapproved"][:6])
            more = f" and {len(g['unapproved']) - 6} more" if len(g["unapproved"]) > 6 else ""
            notes.append(f'<p class="gap">{len(g["unapproved"])} server(s) have never been '
                         f'approved, so nothing here compares them: {names}{more}. '
                         f'Run <code>mcpgawk scan</code>, then approve what you trust.</p>')
        if g.get("alerts"):
            who = ", ".join(_esc(n) for n in g.get("alert_servers", [])[:6])
            notes.append(f'<p class="gap">Monitoring is holding <b>{g["alerts"]} unaccepted '
                         f'alert(s)</b> on {who}. This page does not cover those — a server that '
                         f'changed or stopped answering is not a server that matches. '
                         f'See <code>mcpgawk monitor status</code>.</p>')
        body = ('<div class="done"><h1>Nothing is waiting on you.</h1>'
                '<p>Every server with a baseline still matches it. '
                'This page opens when that stops being true.</p>'
                + "".join(notes) + '</div>')
    else:
        cards = []
        for it in items:
            r: drift.DriftReport = it["report"]
            danger = " danger" if it["hostile"] else ""
            state = _hold.state_here(it.get("hold"), cover)
            pill = "waiting on you"
            gate = _esc(_hold.words_here(it.get("hold"), cover)) + "."
            if state == _hold.NO_HOOK:
                gate += " Run <code>mcpgawk</code> to add it."
            keep = "Keep blocking" if state == _hold.HELD and cover == _hold.COVER_ALL else "Not yet"
            cards.append(f"""
<section class="card{danger}">
  <div class="head">
    <h2>{_esc(it['name'])}</h2>
    <span class="pill">{pill}</span>
  </div>
  <p class="sub">{_esc(it.get('head') or 'Changed since its baseline')}{(' · last seen ' + _esc(it['seen_at'])) if it['seen_at'] else ''}.
     {gate}</p>
  {_diff_block(r, cover)}
  {_total_line(it.get('since_original'))}
  {_unshown_block(it.get('unshown'), cover)}
  {(f'''<form method="POST" action="/decide">
    <input type="hidden" name="token" value="{_esc(token)}">
    <input type="hidden" name="key" value="{_esc(it['key'])}">
    <input type="hidden" name="pin" value="{_esc(it.get('pin') or '')}">
    <button name="action" value="keep" class="btn danger-btn">{keep}</button>
    <button name="action" value="approve" class="btn">Trust this change</button>
  </form>''') if token else
   '<p class="sub">Read-only view. Open the link printed in your terminal to decide.</p>'}
</section>""")
        # THE STANDING LINE, once over the list, where a hook is there to enforce it.
        standing = ("" if cover == _hold.COVER_NONE else
                    f'<p class="standing">{_esc(_hold.STANDING_LINE)}</p>')
        body = standing + "\n".join(cards)

    msg = f'<div class="note">{_esc(note)}</div>' if note else ""
    return f"""<!doctype html><html><head><meta charset="utf-8">
<title>mcpgawk — decide</title><meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{{--bg:#F6F6F4;--card:#FFF;--ink:#15181C;--muted:#5C6068;--rule:#DFDFDA;--accent:#A56A15;
--bad:#A83B31;--was:#EFEFEC;--mono:ui-monospace,SFMono-Regular,Menlo,monospace;
--sans:system-ui,-apple-system,"Segoe UI",sans-serif}}
@media(prefers-color-scheme:dark){{:root{{--bg:#101216;--card:#181B21;--ink:#E8EAED;--muted:#A0A5AE;
--rule:#2A2F38;--accent:#E0A33F;--bad:#E0665A;--was:#1E222A}}}}
*{{box-sizing:border-box}}
body{{background:var(--bg);color:var(--ink);font-family:var(--sans);margin:0;
padding:48px 20px 80px;line-height:1.55}}
.wrap{{max-width:760px;margin:0 auto}}
h1{{font-size:26px;letter-spacing:-.02em;margin:0 0 10px}}
h2{{font-size:20px;letter-spacing:-.015em;margin:0}}
.card{{background:var(--card);border:1px solid var(--rule);border-left:3px solid var(--rule);
padding:22px 24px;margin-bottom:18px}}
.card.danger{{border-left-color:var(--bad)}}
.head{{display:flex;align-items:baseline;gap:12px;flex-wrap:wrap}}
.pill{{font-family:var(--mono);font-size:11.5px;letter-spacing:.06em;text-transform:uppercase;
padding:2px 8px;border-radius:99px;border:1px solid var(--bad);color:var(--bad)}}
.sub{{color:var(--muted);font-size:15px;margin:6px 0 16px}}
.standing{{color:var(--muted);font-size:14px;margin:0 0 14px}}
.ev{{border-top:1px solid var(--rule);padding:12px 0}}
.lbl{{font-family:var(--mono);font-size:12.5px}}
.ev.danger .lbl{{color:var(--bad)}}
.was,.now{{font-family:var(--mono);font-size:12px;padding:8px 10px;margin-top:6px;
background:var(--was);white-space:pre-wrap;word-break:break-word}}
.was{{color:var(--muted);text-decoration:line-through}}
.now{{color:var(--bad)}}
.moves{{font-family:var(--mono);font-size:12px;padding:8px 10px;margin-top:6px;
background:var(--was);white-space:pre-wrap;word-break:break-word}}
form{{margin-top:18px;display:flex;gap:10px;flex-wrap:wrap}}
.btn{{font-family:var(--sans);font-size:14px;font-weight:600;padding:9px 16px;
border:1px solid var(--rule);background:var(--bg);color:var(--ink);cursor:pointer;border-radius:3px}}
.btn.danger-btn{{border-color:var(--bad);color:var(--bad)}}
.note{{background:var(--card);border:1px solid var(--accent);padding:12px 16px;margin-bottom:18px;
font-size:15px}}
.done{{background:var(--card);border:1px solid var(--rule);padding:28px 26px}}
.done p{{color:var(--muted);margin:0}}
.done p.gap{{margin-top:14px;padding-top:14px;border-top:1px solid var(--rule);color:var(--fg)}}
.done p.gap code{{font-family:var(--mono,ui-monospace,monospace);color:var(--muted)}}
.foot{{color:var(--muted);font-size:13px;margin-top:26px;font-family:var(--mono)}}
</style></head><body><div class="wrap">{msg}{body}
<div class="foot">local only · close the tab when you are done</div>
</div></body></html>"""


class _DecideServer(ThreadingHTTPServer):
    """The local server, with the two things the handler reads off it declared rather than bolted
    on at runtime. They were assigned onto a stock `ThreadingHTTPServer` behind two
    `type: ignore[attr-defined]`s, so nothing checked that the handler and the setup agreed about
    their names — a rename on one side would have failed at request time, on the page that carries
    the auth token."""

    token: str = ""
    signer: Any = None
    note: str = ""


class _Handler(BaseHTTPRequestHandler):
    def _decide_server(self) -> "_DecideServer":
        """`self.server` is typed as the stdlib's `BaseServer`; this one always IS a
        `_DecideServer`, and saying so once is what lets every read of `token`/`note` below be
        checked instead of each one carrying its own suppression."""
        assert isinstance(self.server, _DecideServer)
        return self.server

    server_version = "mcpgawk"

    def log_message(self, *_args):          # noqa: D102 - silence per-request stdout noise
        return

    def _send(self, code: int, body: str, ctype: str = "text/html; charset=utf-8") -> None:
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        # This page renders a hostile server's own prose. It must never be able to pull anything in.
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(raw)

    #: The refusal, in one line. Kept separate from `render_page` because a rejection is not a view
    #: of your fleet: returning the full page meant a curl user got 60 lines of CSS for a one-line
    #: answer, and — found in real use — the empty-state text rendered directly beneath "Refused",
    #: so the two read as contradicting each other.
    _REFUSAL = ("Refused: that request did not carry this session's token, so it did not come from "
                "the page. Approval needs the link printed in your terminal — this is what stops an "
                "agent approving its own unblocking.")

    def _wants_html(self) -> bool:
        """Answer in the caller's language. A browser form POST gets a page; curl gets a sentence.
        Absent/`*/*` Accept (curl's default) is treated as NOT a browser, deliberately."""
        return "text/html" in (self.headers.get("Accept") or "")

    def _refuse(self) -> None:
        if not self._wants_html():
            self._send(403, self._REFUSAL + "\n", "text/plain; charset=utf-8")
            return
        self._send(403, f"""<!doctype html><meta charset="utf-8"><title>mcpgawk — refused</title>
<style>body{{font-family:system-ui,-apple-system,sans-serif;background:#F6F6F4;color:#15181C;
margin:0;padding:64px 24px;line-height:1.55}}
@media(prefers-color-scheme:dark){{body{{background:#101216;color:#E8EAED}}}}
.b{{max-width:560px;margin:0 auto;border-left:3px solid #A83B31;padding:18px 22px}}
h1{{font-size:19px;margin:0 0 8px}} p{{margin:0;color:#5C6068}}
@media(prefers-color-scheme:dark){{p{{color:#A0A5AE}}}}</style>
<div class="b"><h1>Refused</h1><p>{html.escape(self._REFUSAL)}</p></div>""")

    def _foreign(self) -> bool:
        """The PANEL's own local-request check, not a copy (review G14, 2026-11-12): decide had no
        Host or Sec-Fetch-Site check, so a DNS-rebinding page could read the decide view. Returns
        True (and has answered 403) when the request is refused."""
        from .panel import local_request_refusal
        if not local_request_refusal(self.headers.get("Host"), self.headers.get("Sec-Fetch-Site")):
            return False
        body = b"forbidden: mcpgawk decide answers only local requests"
        self.send_response(403)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        return True

    def do_GET(self) -> None:               # noqa: N802 - BaseHTTPRequestHandler's API
        """READ-ONLY, always. A page load must never be able to change trust.

        And it must never HAND OUT the token either. do_POST's gate below exists precisely so that
        "an agent with a shell" cannot approve its own unblocking by POSTing to localhost — but
        this handler used to embed the full token in every unauthenticated response, so the agent
        only had to GET the page and read it out of the hidden field first. The token is served
        back only to a request that already proves it has it; everyone else gets the read view.
        """
        if self._foreign():
            return
        store, store_error = history.load_checked(history.default_path())
        q = parse_qs(urlparse(self.path).query)
        server = self._decide_server()
        shown = (server.token
                 if secrets.compare_digest((q.get("t") or [""])[0], server.token) else "")
        self._send(200, render_page(pending_decisions(store, history.default_path()), shown,
                                    getattr(self.server, "note", ""), uncovered(store),
                                    store_error=store_error, cover=_cover_here()))

    def do_POST(self) -> None:              # noqa: N802
        if self._foreign():
            return
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
        form: dict[str, str] = {}
        for pair in raw.split("&"):
            if "=" in pair:
                k, _, v = pair.partition("=")
                form[unquote_plus(k)] = unquote_plus(v)

        # THE GATE. Without this, an agent with a shell approves its own unblocking by POSTing to
        # localhost — undoing baseline.approval_blocked_reason entirely.
        if not secrets.compare_digest(form.get("token", ""), self._decide_server().token):
            self._refuse()
            return

        key, action = form.get("key", ""), form.get("action", "")
        note = ""
        if action == "approve" and key:
            note = _approve_reviewed(key, form.get("pin", ""), self._decide_server().signer)
        elif action == "keep":
            note = _keep_note(key)
        self._decide_server().note = note
        # Carry the token back: without it the human lands on the read view and the remaining
        # decisions become unclickable after the first approval.
        self.send_response(303)
        self.send_header("Location", f"/?t={quote(self._decide_server().token)}")
        self.end_headers()


def _approve_reviewed(key: str, pin: str, signer: Any = None) -> str:
    """Approve exactly the sighting this page showed, or say why not (review G10/H3, 2026-11-12).

    The form carries the pin of the sighting on screen; approve() refuses inside its lock if a
    newer one has landed since. A post without a pin is a page drawn before this rule, or not a
    page at all: refused. `source="decide"` records where the approval came from."""
    if not pin:
        return "Not approved: this page is out of date. Reload it and decide again."
    path = history.default_path()
    rec = history.approve(key, path=path, expect_pin=pin, source="decide", signer=signer)
    if rec:
        return f"Approved. {key} is trusted again and your agents can call it."
    now = history.last(history.load_checked(path)[0], key)
    if now is None:
        return f"Nothing recorded for {key} yet — scan it first."
    return (f"Not approved: {key} changed again after this page was drawn. Nothing was "
            f"trusted; the new change is shown below.")


def serve(port: int = DEFAULT_PORT, open_browser: bool = True, log=print) -> int:
    """Start the decide screen. Returns an exit code.

    Refuses in an agent session for the same reason `approve` does: this screen exists to put a
    HUMAN in front of the decision, and an agent that can start it can drive it."""
    blocked = baseline.approval_blocked_reason()
    if blocked:
        log(f"mcpgawk decide: refusing — {blocked}")
        return 4
    # LOCKED machine: the passphrase is typed once, here in the person's terminal, and the
    # unlocked key lives only in this process for as long as the screen is open (approval_lock).
    from .approval_lock import signer_for
    signer, say, refused = signer_for(history.default_path())
    for line in say:
        log(f"mcpgawk decide: {line}")
    if refused:
        return 4

    token = secrets.token_urlsafe(24)
    httpd = _DecideServer((HOST, port), _Handler)
    httpd.token = token
    httpd.signer = signer
    httpd.note = ""
    # The FULL token. A 6-char prefix authorised nothing, which is why the real one had to be
    # baked into every served page for the form to work — and that is how it leaked to any local
    # reader. In the URL it stays where this comment always claimed: the terminal and the browser.
    url = f"http://{HOST}:{port}/?t={token}"

    store, store_error = history.load_checked(history.default_path())
    waiting = len(pending_decisions(store))
    if store_error:
        # Review H1: "No server has changed since its baseline." was printed over an unreadable
        # store. Say what happened; never print the all-clear.
        log(f"\n  ⚠ Could not read your approvals ({store_error}).\n"
            f"    Nothing below is a clean bill. `mcpgawk status` shows the error.")
    elif waiting:
        log(f"\n  {waiting} server(s) waiting on a decision.")
    else:
        # The SAME scoping the page uses. This line is what a user reads before the browser even
        # opens, so an all-clear here is read exactly as hard as one on the page.
        gaps = uncovered(store)
        log("\n  No server has changed since its baseline.")
        if gaps.get("alerts"):
            who = ", ".join(gaps.get("alert_servers", [])[:6])
            log(f"  ⚠ monitoring is separately holding {gaps['alerts']} unaccepted alert(s) on "
                f"{who} — not covered here. `mcpgawk monitor status`")
    # The token is printed HERE and nowhere else: a human reading their own terminal sees it, and
    # an agent reading a hook denial or the spool never does.
    log(f"  {url}\n  Ctrl-C when you are done.\n")

    if open_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        log("  closed.")
    finally:
        httpd.server_close()
    return 0
