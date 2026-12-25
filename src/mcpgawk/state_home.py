"""Where mcpgawk keeps its own state: one place that knows, and one variable that moves all of it.

FOUNDER 2026-11-26: "one root variable that moves every store". Each store had its own rule and
most had their own variable; a hand list of those variables missed two and wrote into a real home
(Windows laptop, round 8). `MCPGAWK_STATE_HOME` names a folder that stands in for the home for
mcpgawk's OWN state only: `<it>/.mcpgawk/...` and `<it>/.gawk/...`.

- A per-file variable (MCPGAWK_HISTORY, GAWK_BEHAVIOUR_PROFILE, ...) still wins for its file.
- It does not move agent or operating-system files (agent settings, background jobs): those are
  not mcpgawk's state and are found from the real home.
- The installed hook ignores it, as it ignores every MCPGAWK_* and GAWK_* variable: it runs with
  `-E`, drops them by prefix and takes the home from the account (guard_hook._not_steered). An
  agent that sets this variable does not move the store its own calls are judged against.
- The licence binding hashes the real home (licensing), never this folder.

tests/test_where_every_store_resolves.py records every store against this rule.
"""
from __future__ import annotations

import os
from pathlib import Path

ROOT_ENV = "MCPGAWK_STATE_HOME"


def state_home() -> Path:
    """The folder standing in for the home, for mcpgawk's own state. Absolute when overridden:
    a relative root would move with the working directory of whichever command read it."""
    root = os.environ.get(ROOT_ENV)
    if root and _ignored():
        root = None                                 # D8: not on a managed machine
    return Path(os.path.abspath(root)) if root else Path.home()


def _ignored() -> bool:
    """On a managed machine the variable is not read (org_trust.env_paths_ignored, D8)."""
    try:
        from . import org_trust
        return org_trust.env_paths_ignored()
    except Exception:                               # noqa: BLE001 - cannot tell: as before
        return False


def mcpgawk_dir() -> Path:
    """`~/.mcpgawk`: approvals, the call log, run history, organisation and sign-in notes."""
    return state_home() / ".mcpgawk"


def gawk_dir() -> Path:
    """`~/.gawk`: observed behaviour, stored sign-ins, the fetched runtime."""
    return state_home() / ".gawk"
