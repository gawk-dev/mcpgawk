"""Why a call was BLOCKED: one function, every surface, every row the hook has ever written.

Activity splits its blocked count by cause (panel idea 4, W2). It told a locked machine's block
apart by matching the row's recorded text against the hook's CURRENT words
(`guard_hook.LOCKED_REFUSAL`). 3b681c82 (29 Nov 2026) reworded those words ("refuses every call"
became "blocks every call"), and every row the older hook wrote stopped matching. The re-walk
(N2, 30 Nov) read "12 with no cause recorded" over nine locked blocks and three internal errors,
and under each one a cause the log never recorded: "its baseline did not cover this call. Review
it with `mcpgawk decide`".

A row's cause comes from what the hook RECORDED on it, in this order, and from nothing else:

  1. its code (`reason_code` on the row, or the code the decision core gives its recorded text).
     A code this build does not know is said as unrecorded, never folded into another cause;
  2. its basis, where the hook wrote the cause there (`internal-error`, `hostile-input`, ...);
  3. for a row with neither, its recorded text against EVERY text the hook has written for a
     cause it records no code for (`_LOCKED_TEXTS`, `_UNREADABLE_TEXTS`). FROZEN, as
     released_masking.py is for old store keys: a reword of the hook ADDS its new text here and
     never replaces an old one, because the rows written under the old text stay in the log;
  4. otherwise UNRECORDED: "the log records no cause". Never a guess from the server's name,
     today's state or the hook's current words.

The hook runs by file path and cannot import this module, so its constants are copied here.
tests/test_a_blocked_call_keeps_the_cause_the_hook_recorded.py holds the newest text of each cause
equal to the hook's constant: a reword that is not added here is a red test, not a silent "no
cause recorded".

Standard library only, no package import at load: the panel and any other surface can import it
without a cycle. Display only: the log keeps what it recorded.
"""
from __future__ import annotations

from typing import Callable

#: The cause keys, in the order a sentence names them.
LOCKED = "locked"
CHANGED = "changed"
UNVERIFIED = "unverified"
NO_BASELINE = "no_baseline"
STALE_COPY = "stale_copy"
NOT_APPROVED = "not_approved"
CALL = "call"
INTERNAL = "internal"
FAULT = "fault"
ORGANISATION = "organisation"
UNRECORDED = "unrecorded"

#: key -> the words after "N" in a count sentence. PROPOSED WORDS (not founder decisions) for
#: STALE_COPY, NOT_APPROVED, INTERNAL, FAULT and ORGANISATION; the others are the panel's words
#: since 20 Nov.
WORDS = (
    (LOCKED, "because this machine is locked and the server has no signed approval it can read"),
    (CHANGED, "because a tool changed or appeared since its baseline"),
    # PROPOSED (wording pass W11, 13 Dec 2026): never "changed": mcpgawk does not know that here.
    (UNVERIFIED, "because mcpgawk cannot confirm which tools of the server stayed the same"),
    (NO_BASELINE, "because the server had no baseline and the guard is strict"),
    (STALE_COPY, "because the guard's copy of your approvals was out of date and the guard is "
                 "strict"),
    (NOT_APPROVED, "because the server has not been approved on this machine"),
    (CALL, "because of what the call did or carried"),
    (INTERNAL, "because the guard hook hit an internal error, and this machine lets no call "
               "through unchecked"),
    (FAULT, "because the guard could not read the call or its own state"),
    (ORGANISATION, "because this machine's organisation rules blocked it"),
    (UNRECORDED, "with no cause recorded"),
)

#: The codes the decision core writes on a blocked row (decision.REASON_*), copied: this module
#: imports nothing from the package. The test holds the two equal. Plus the one code the hook
#: writes itself (guard_hook.STRICT_STALE_CODE, 0.1.95): a strict machine's stale copy. A row
#: written before it keeps the `no-baseline-strict` it recorded and reads as that.
_OF_CODE = {"tool-changed": CHANGED, "tool-added": CHANGED, "surface-unverified": UNVERIFIED,
            "no-baseline-strict": NO_BASELINE, "not-approved": NOT_APPROVED,
            "credential-smuggled": CALL, "toxic-flow": CALL,
            "stale-copy-strict": STALE_COPY}

#: The bases the hook writes on a blocked row that ARE its cause (guard_hook._fail, _FAULT_BASIS,
#: _org_hold). `declared` and the like say what the check rested on, not why it blocked.
_OF_BASIS = {"internal-error": INTERNAL,
             "hostile-input": FAULT, "agent-state": FAULT, "machine-mode": FAULT,
             "organisation": ORGANISATION}

#: EVERY text the hook has written for a locked machine's refusal (`guard_hook.LOCKED_REFUSAL`),
#: oldest first. Such a row carries no code: the hook issues it before the decision core loads.
#: FROZEN: never edit or drop one; a reword is appended.
_LOCKED_TEXTS = (
    # 50f723d6 (2026-11-06) to 3b681c82 (2026-11-29)
    "this machine is locked, and {server} has no approval signed with the approval passphrase "
    "that this machine can verify, so mcpgawk refuses every call to it until the person at this "
    "machine reviews and approves it.",
    # 3b681c82 (2026-11-29) on
    "this machine is locked, and {server} has no approval signed with the approval passphrase "
    "that this machine can verify, so mcpgawk blocks every call to it until the person at this "
    "machine reviews and approves it.",
)

#: EVERY text the hook has written for the same block in an account that holds no approval key
#: (`guard_hook.LOCKED_REFUSAL_NO_KEY`, 5 Dec 2026 on), oldest first. FROZEN, as above. The same
#: cause (LOCKED), with its own line for the person: that account cannot approve anything.
_LOCKED_NO_KEY_TEXTS = (
    "this machine is locked, and {server} has no approval signed with the approval passphrase "
    "that this machine can verify, so mcpgawk blocks every call to it. This account has no "
    "approval key: the lock was set from another account on this machine, and only that account "
    "has the key that signs approvals, so nothing can be approved from this account. Only the "
    "person at this machine can take this further.",
    # 6 Dec 2026 on (FOUNDER: drop "the lock was set from another account")
    "this machine is locked, and {server} has no approval signed with the approval passphrase "
    "that this machine can verify, so mcpgawk blocks every call to it. This account has no "
    "approval key, so nothing can be approved from this account. Only the person at this "
    "machine can take this further.",
)

#: EVERY text the hook has written for a locked machine that cannot read its approvals
#: (`guard_hook.LOCKED_UNREADABLE`), oldest first. FROZEN, as above.
_UNREADABLE_TEXTS = (
    # 736a64e6 (2026-11-10) to 3b681c82 (2026-11-29)
    "this machine is locked, and mcpgawk cannot read a current approval record for {server}: "
    "{cause}. It refuses every call to {server} until that copy is rebuilt from the signed "
    "approvals.",
    # 3b681c82 (2026-11-29) on
    "this machine is locked, and mcpgawk cannot read a current approval record for {server}: "
    "{cause}. It blocks every call to {server} until that copy is rebuilt from the signed "
    "approvals.",
)

#: The person's line for each, as the hook words it now (`guard_hook.LOCKED_HUMAN`,
#: `LOCKED_UNREADABLE_HUMAN`; neither has changed since it was written). The test holds them equal.
_LOCKED_HUMAN = ("mcpgawk blocked {server}.{tool} — this machine is locked and {server} has no "
                 "approval signed with your passphrase. Review it, then approve it in your own "
                 "terminal.")
#: The person's line in an account that holds no approval key (`guard_hook.LOCKED_HUMAN_NO_KEY`).
#: tests/test_a_keyless_account_on_a_locked_machine_is_told_the_truth_by_the_guard.py holds it equal.
_LOCKED_NO_KEY_HUMAN = ("mcpgawk blocked {server}.{tool} — this machine is locked and this "
                        "account has no approval key, so nothing can be approved from this "
                        "account.")
_UNREADABLE_HUMAN = ("mcpgawk blocked {server}.{tool} — this machine is locked and {cause}. "
                     "Run `mcpgawk scan` in your own terminal to rebuild it; that approves "
                     "nothing, it restores the copy of what you already signed.")
#: The person's line for a strict machine's stale copy, as the hook words it
#: (`guard_hook.STRICT_STALE_HUMAN`, unchanged since review G4). The test holds them equal.
_STALE_HUMAN = ("mcpgawk blocked {server}.{tool} — strict mode, and the guard's copy of your "
                "approvals is out of date. Run `mcpgawk scan` in your own terminal to rebuild "
                "it; that approves nothing.")

#: The person's line for a cause the decision core has no line for (decision.human_line words only
#: the changed, strict and call causes), for one recorded only in the basis, and for none. Each says
#: what the row recorded and prescribes nothing it did not record. PROPOSED.
_MEANS = {
    NOT_APPROVED: ("mcpgawk blocked {server}.{tool} — {server} has not been approved on this "
                   "machine{why}."),
    INTERNAL: ("mcpgawk blocked {server}.{tool} — the guard hook hit an internal error, and this "
               "machine lets no call through unchecked."),
    FAULT: ("mcpgawk blocked {server}.{tool} — the guard could not read the call or its own "
            "state, so it let nothing through."),
    ORGANISATION: "mcpgawk blocked {server}.{tool} under this machine's organisation rules.",
    STALE_COPY: _STALE_HUMAN,
    UNRECORDED: "mcpgawk blocked {server}.{tool}; the log records no cause.",
}

#: The hook's not-approved text (guard_hook.NOT_APPROVED, every version since b1cdf988) says why
#: in its own words right after this phrase, up to the next anchor: " (a claude.ai connector …)",
#: " (the guard's copy of your approvals is out of date …)" or nothing.
_NOT_APPROVED_AT = "has not been approved on this machine"
_NOT_APPROVED_END = ", so the call to '"

#: Reads a recorded text as a code, when the caller can load the decision core (the panel passes
#: decision.reason_code; this module cannot import it).
TextReader = Callable[[str], "str | None"]


def recorded_text(row: object) -> str:
    """The text the hook wrote on the row, "" when it wrote none. A panel row carries the log's
    text as `why` only when `why_recorded` says so; otherwise its `why` was worked out later and
    records nothing. A log row carries it as `reason`."""
    if not isinstance(row, dict):
        return ""
    if "why_recorded" in row:
        return str(row.get("why") or "") if row.get("why_recorded") else ""
    return str(row.get("reason") or "")


def _locked(row: dict) -> tuple[str, str] | None:
    """("refusal", ""), ("no-key", "") or ("unreadable", <cause>) when the row's recorded text is
    one of the hook's locked-machine blocks for its own server, in any version the hook has
    written."""
    text, server = recorded_text(row), str(row.get("server") or "")
    if not text:
        return None
    if any(text == t.format(server=server) for t in _LOCKED_TEXTS):
        return ("refusal", "")
    if any(text == t.format(server=server) for t in _LOCKED_NO_KEY_TEXTS):
        return ("no-key", "")
    for t in _UNREADABLE_TEXTS:
        head, tail = t.format(server=server, cause="\x00").split("\x00")
        if text.startswith(head) and text.endswith(tail) and len(text) > len(head) + len(tail):
            return ("unreadable", text[len(head):len(text) - len(tail)])
    return None


def code(row: object, read_text: TextReader | None = None) -> str:
    """The code a cause is read from: the one the row RECORDED, else (for a row whose basis is no
    cause) the decision core's reading of its recorded text. "" when there is neither."""
    if not isinstance(row, dict):
        return ""
    recorded = row.get("reason_code") or row.get("code")
    if isinstance(recorded, str) and recorded:
        return recorded
    if row.get("basis") in _OF_BASIS:
        return ""
    text = recorded_text(row)
    if text and read_text is not None:
        try:
            got = read_text(text)
        except Exception:                           # noqa: BLE001 - a reading is optional
            got = None
        if isinstance(got, str) and got:
            return got
    return ""


def cause(row: object, read_text: TextReader | None = None) -> str:
    """The cause key for one BLOCKED row, from its own fields only, in the module doc's order."""
    if not isinstance(row, dict):
        return UNRECORDED
    recorded = row.get("reason_code") or row.get("code")
    if isinstance(recorded, str) and recorded:
        return _OF_CODE.get(recorded, UNRECORDED)   # unknown to this build: never folded
    basis = row.get("basis")
    if isinstance(basis, str) and basis in _OF_BASIS:
        return _OF_BASIS[basis]
    read = code(row, read_text)
    if read:
        return _OF_CODE.get(read, UNRECORDED)
    return LOCKED if _locked(row) is not None else UNRECORDED


def counts(rows: object, read_text: TextReader | None = None) -> dict[str, int]:
    """{cause key: rows} over these blocked rows, every key present. Every row lands in exactly
    one, so the parts always sum to the rows given."""
    out = {key: 0 for key, _ in WORDS}
    for r in (rows if isinstance(rows, (list, tuple)) else []):
        out[cause(r, read_text)] += 1
    return out


def meaning(row: object, read_text: TextReader | None = None) -> str | None:
    """The person's one line for a blocked row whose cause the decision core has no line for: a
    locked machine (the hook's own line), a server not approved, a cause recorded only in the
    basis, and a row with no cause ("the log records no cause", never a guessed one). None for the
    changed, strict and call causes: the caller asks the decision core (decision.human_line)."""
    if not isinstance(row, dict):
        return None
    server, tool = str(row.get("server") or ""), str(row.get("tool") or "")
    key = cause(row, read_text)
    if key == LOCKED:
        kind, why = _locked(row) or ("", "")
        if kind == "refusal":
            return _LOCKED_HUMAN.format(server=server, tool=tool)
        if kind == "no-key":
            return _LOCKED_NO_KEY_HUMAN.format(server=server, tool=tool)
        return _UNREADABLE_HUMAN.format(server=server, tool=tool, cause=why)
    words = _MEANS.get(key)
    if words is None:
        return None
    why = ""
    if key == NOT_APPROVED:
        text = recorded_text(row)
        at = text.find(_NOT_APPROVED_AT)
        if at >= 0:
            rest = text[at + len(_NOT_APPROVED_AT):]
            why = rest.split(_NOT_APPROVED_END, 1)[0] if _NOT_APPROVED_END in rest else ""
    return words.format(server=server, tool=tool, why=why)
