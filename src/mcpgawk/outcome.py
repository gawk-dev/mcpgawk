"""The word a person reads for a call's outcome: ONE source, every surface.

The call log records the verdict as deny / defer / allow. A person reads "blocked", "not checked"
or "allowed", the same on every screen (FOUNDER, 27 Nov 2026): never "denied", "declined" or
"refused". The panel owned this table until the 0.1.95 release walk found `mcpgawk status` printing
"38 denied" beside the panel's "blocked": status could not import the panel's copy without loading
the whole panel, so it wrote its own word.

This module is a leaf: standard library only, no package imports, so the panel, status and any
other surface can import it without a cycle. Display only: the log, the exports and every
comparison keep the recorded values.
"""
from __future__ import annotations

#: `defer` is the guard NOT checking a call and letting it through: it wears the warning style,
#: never the quiet one an allowed call wears, because "we did not check this" must not read as
#: "this was fine".
_OUTCOME_WORDS = {"deny": ("blocked", "bad"), "defer": ("not checked", "warn"),
                  "allow": ("allowed", "dim"),
                  # the gateway's audit log records its own three values (enforce/model.py)
                  "block": ("blocked", "bad"), "redact": ("redacted", "warn")}


def outcome_word(decision: object) -> tuple[str, str]:
    """(the word a person reads, the chip style) for one recorded decision. An unknown value is
    shown as recorded rather than guessed at."""
    if not decision:
        return ("—", "dim")
    return _OUTCOME_WORDS.get(str(decision), (str(decision), "dim"))


#: The three words, for a sentence that names an outcome without a row in hand ("3 blocked").
#: Prose takes them from here, so a sentence and a chip cannot drift apart.
BLOCKED = outcome_word("deny")[0]
NOT_CHECKED = outcome_word("defer")[0]
ALLOWED = outcome_word("allow")[0]
