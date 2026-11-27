"""The `approvals lock` recommendation on a personal machine (W1 class H, step H1).

FOUNDER 2026-11-24 ("1,2 abd 3", docs/plan-2026-11-22.md §5 Q-F). On a personal machine class G
holds a server nobody approved, but the approval record lives in files a program running as the
person can write. `mcpgawk approvals lock` (one admin step, built since 0.1.84) signs every approval
with a passphrase and puts the key's anchor where only an administrator can write. First run and
`mcpgawk status` therefore recommend it, on a personal machine only, and only where a lock exists
(macOS and Linux: `approval_lock.anchor_path()` is None elsewhere).

Worded as what the lock adds, never as how a personal machine is defeated: an agent reads this
output too. It names no approval command (decision.py's rule); `approvals lock` itself refuses
under an agent.

Not loaded by the agent hook. It imports the hook's mode reader and the lock's anchor path, and
changes neither.
"""
from __future__ import annotations

LOCK_HINT = ("Approvals on this machine are not signed. To make every approval need a passphrase "
             "only you know, run `mcpgawk approvals lock` in your own terminal (one admin step).")


def lock_hint() -> str | None:
    """LOCK_HINT on a personal macOS or Linux machine; None everywhere else, and None when it
    cannot tell (an undecidable machine already holds every call and says why)."""
    try:
        from .guard_hook import _machine_mode
        from . import approval_lock
        if _machine_mode() != "personal" or approval_lock.anchor_path() is None:
            return None
    except Exception:                               # noqa: BLE001 - a missing hint, never a crash
        return None
    return LOCK_HINT
